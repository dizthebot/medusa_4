"""Agent-file ownership and exit choices, using temporary files only."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libraries.cli.app import argument_parser, create_application, run_application_loop
from libraries.core.agent_files import cleanup_agent_files
from libraries.core.modules import Module
from libraries.platforms import android, ios


class AgentCleanupTests(unittest.TestCase):
    def test_failed_deletion_is_reported_and_not_claimed_as_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'owned_agent_script'
            path.touch()
            owned = {str(path): False}
            with patch.object(Path, 'unlink', side_effect=PermissionError('denied')):
                result = cleanup_agent_files(owned)
            self.assertEqual(result.removed, [])
            self.assertEqual(result.errors[path], 'denied')
            self.assertTrue(path.exists())

    def test_empty_cleanup_is_owned_only_and_respects_explicit_keep(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            empty, keep, other = [root / name for name in ('empty_agent_script', 'keep_agent_script', 'other_agent_script')]
            for path in (empty, keep, other):
                path.touch()
            owned = {str(empty): None, str(keep): True}
            result = cleanup_agent_files(owned)
            self.assertEqual(result.removed, [empty])
            self.assertTrue(keep.exists())
            self.assertTrue(other.exists())
            self.assertEqual(cleanup_agent_files(owned).removed, [])

    def test_failure_cleanup_preserves_nonempty_work_without_prompt(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'owned_agent_script'
            path.write_text('// keep on unexpected failure')
            owned = {str(path): None}
            self.assertEqual(cleanup_agent_files(owned).removed, [])
            self.assertTrue(path.exists())
            choose = Mock(return_value=False)
            cleanup_agent_files(owned, choose)
            choose.assert_called_once_with(path)
            self.assertFalse(path.exists())

    def test_android_exit_uses_instance_path_and_honors_keep_choice(self):
        for keep in (False, True):
            with self.subTest(keep=keep), tempfile.TemporaryDirectory() as directory:
                own, decoy = Path(directory) / 'own_agent_script', Path(directory) / 'other_agent_script'
                own.write_text('// own')
                decoy.write_text('// another session')
                parser = android.Parser()
                parser.agent_script_path = str(own)
                parser.state.session.agent_files[str(own)] = None
                parser.modManager.available.append(SimpleNamespace(Name='scratchpad', Code=''))
                with patch.object(android, 'agent_script', str(decoy)), patch.object(android, 'Polar') as polar, \
                        patch.object(android, 'logger'), contextlib.redirect_stdout(io.StringIO()):
                    polar.return_value.ask.side_effect = [False, keep]
                    with self.assertRaises(SystemExit):
                        parser.do_exit('')
                cleanup_agent_files(parser.state.session.agent_files)
                self.assertEqual(own.exists(), keep)
                self.assertTrue(decoy.exists())

    def ios_fixture(self, root, code=''):
        scratch_path = root / 'modules' / 'scratchpad.imed'
        scratch_path.parent.mkdir()
        Module(str(scratch_path), 'scratchpad', 'Fixture', '', code).save()
        parser = ios.Parser()
        parser.base_directory = str(root)
        parser.modManager.add(str(scratch_path))
        parser._before_cli_exit = Mock()
        return parser, scratch_path

    def test_ios_exit_handles_agent_keep_and_scratchpad_reset_independently(self):
        for keep in (False, True):
            for reset in (False, True):
                with self.subTest(keep=keep, reset=reset), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    parser, scratch_path = self.ios_fixture(root, '// operator work')
                    own, decoy = root / 'owned_agent_script', root / 'other_agent_script'
                    own.write_text('// owned')
                    decoy.write_text('// another session')
                    parser.agent_script_path = str(own)
                    parser.state.session.agent_files[str(own)] = None
                    with patch.object(ios, 'agent_script', str(decoy)), patch.object(ios, 'Polar') as polar, \
                            patch('builtins.input', side_effect=AssertionError('Unexpected filename prompt')), \
                            contextlib.redirect_stdout(io.StringIO()):
                        # Save setup, keep agent, reset nonempty scratchpad.
                        polar.return_value.ask.side_effect = [False, keep, reset]
                        with self.assertRaises(SystemExit):
                            parser.do_exit('')
                        self.assertEqual(polar.return_value.ask.call_count, 3)
                    parser._before_cli_exit.assert_called_once_with()
                    self.assertIs(parser.state.session.agent_files[str(own)], keep)
                    cleanup_agent_files(parser.state.session.agent_files)
                    self.assertEqual(own.exists(), keep)
                    if keep:
                        self.assertEqual(own.read_text(), '// owned')
                    self.assertEqual(decoy.read_text(), '// another session')
                    expected = '' if reset else '// operator work'
                    self.assertEqual(parser.modManager.getModule('scratchpad').Code, expected)
                    self.assertEqual(json.loads(scratch_path.read_text())['Code'], expected)

    def test_ios_fallback_agent_path_honors_keep_choice(self):
        for keep in (False, True):
            with self.subTest(keep=keep), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                parser, scratch_path = self.ios_fixture(root)
                path = root / 'agent_ios.js'
                path.write_text('// fallback agent')
                with patch.object(ios, 'agent_script', str(path)), patch.object(ios, 'Polar') as polar, \
                        patch('builtins.input', side_effect=AssertionError('Unexpected filename prompt')), \
                        contextlib.redirect_stdout(io.StringIO()):
                    polar.return_value.ask.side_effect = [False, keep]
                    with self.assertRaises(SystemExit):
                        parser.do_exit('')
                    # Empty scratchpad must not introduce another question.
                    self.assertEqual(polar.return_value.ask.call_count, 2)
                self.assertEqual(path.exists(), keep)
                if keep:
                    self.assertEqual(path.read_text(), '// fallback agent')
                self.assertEqual(json.loads(scratch_path.read_text())['Code'], '')
                parser._before_cli_exit.assert_called_once_with()

    def test_ios_exit_saves_recipe_before_agent_and_scratchpad_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parser, scratch_path = self.ios_fixture(root, '// saved operator work')
            parser.modManager.staged.extend([
                SimpleNamespace(Name='fixture/module'), parser.modManager.getModule('scratchpad'),
            ])
            own, recipe = root / 'owned_agent_script', root / 'saved recipe.session'
            own.write_text('// owned')
            parser.agent_script_path = str(own)
            parser.state.session.agent_files[str(own)] = None
            with patch.object(ios, 'Polar') as polar, patch('builtins.input', return_value=str(recipe)) as filename, \
                    contextlib.redirect_stdout(io.StringIO()):
                polar.return_value.ask.side_effect = [True, False, True]
                with self.assertRaises(SystemExit):
                    parser.do_exit('')
                filename.assert_called_once()
                self.assertEqual(polar.return_value.ask.call_count, 3)
            self.assertEqual(recipe.read_text(), 'MODULE fixture/module\n// saved operator work')
            self.assertFalse(own.exists())
            self.assertEqual(json.loads(scratch_path.read_text())['Code'], '')
            parser._before_cli_exit.assert_called_once_with()

    def test_ios_exit_with_empty_save_filename_continues_to_keep_prompt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parser, _ = self.ios_fixture(root)
            own = root / 'owned_agent_script'
            own.write_text('// keep')
            parser.agent_script_path = str(own)
            with patch.object(ios, 'Polar') as polar, patch('builtins.input', return_value=''), \
                    patch.object(parser, 'do_export') as export, contextlib.redirect_stdout(io.StringIO()):
                polar.return_value.ask.side_effect = [True, True]
                with self.assertRaises(SystemExit):
                    parser.do_exit('')
                export.assert_not_called()
            self.assertEqual(own.read_text(), '// keep')
            parser._before_cli_exit.assert_called_once_with()

    def test_exit_after_platform_switch_handles_both_owned_agents(self):
        for keep_previous in (False, True):
            with self.subTest(keep_previous=keep_previous), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                first_path, second_path, other_path = [root / name for name in (
                    'ios_agent_script', 'android_agent_script', 'unrelated_agent_script')]
                for path in (first_path, second_path, other_path):
                    path.write_text('// work')
                args = argument_parser().parse_args([])
                first = create_application('ios', SimpleNamespace(id='ios'), args, Mock())
                second = create_application('android', SimpleNamespace(id='android'), args, Mock())
                for app, path in ((first, first_path), (second, second_path)):
                    app.initialized = True
                    app.agent_script_path = str(path)
                    app.state.session.agent_files[str(path)] = None
                second.modManager.available.append(SimpleNamespace(Name='scratchpad', Code=''))
                def switch():
                    first.pending_switch = ('android', SimpleNamespace(id='android'))
                    return 0
                with patch.object(first, 'cmdloop', side_effect=switch), \
                        patch.object(second, 'cmdloop', side_effect=lambda: second.do_exit('')), \
                        patch.object(second, 'preloop'), \
                        patch('libraries.cli.app.create_application', return_value=second), \
                        patch('libraries.cli.app.Polar') as previous_choice, patch.object(android, 'Polar') as active_choice, \
                        patch.object(android, 'logger'), contextlib.redirect_stdout(io.StringIO()):
                    active_choice.return_value.ask.side_effect = [False, False]
                    previous_choice.return_value.ask.return_value = keep_previous
                    with self.assertRaises(SystemExit):
                        run_application_loop(first, 'ios', args, Mock())
                    previous_choice.return_value.ask.assert_called_once()
                self.assertEqual(first_path.exists(), keep_previous)
                self.assertFalse(second_path.exists())
                self.assertTrue(other_path.exists())


if __name__ == '__main__':
    unittest.main()
