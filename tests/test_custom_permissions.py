"""Manifest-only custom permission correlation and Mango report integration."""
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from libraries.custom_permissions import analyze_custom_permissions, protection_level
import test_mango_output as output_fixtures


def manifest(components='', declarations='', app_attrs='', target='35', minimum=None):
    sdk = '' if target is None and minimum is None else '<uses-sdk'
    if sdk:
        sdk += f' a:targetSdkVersion="{target}"' if target is not None else ''
        sdk += f' a:minSdkVersion="{minimum}"' if minimum is not None else ''
        sdk += '/>'
    return (f'<manifest xmlns:a="http://schemas.android.com/apk/res/android" package="test.app">'
            f'{sdk}{declarations}<application {app_attrs}>{components}</application></manifest>')


def declared(level='signature', name='test.ACCESS', extra=''):
    attr = '' if level is None else f' a:protectionLevel="{level}"'
    return f'<permission a:name="{name}"{attr} {extra}/>'


def service(permission='test.ACCESS', extra='', exported='true'):
    value = '' if permission is None else f'a:permission="{permission}"'
    exposed = '' if exported is None else f'a:exported="{exported}"'
    return f'<service a:name=".DataService" {exposed} {value} {extra}/>'


class ProtectionLevelTests(unittest.TestCase):
    def test_numeric_hex_and_symbolic_bases(self):
        for values, status, label in (
            ((0, '0', '0x0', '0x00000000', 'normal'), 'WARNING', 'normal'),
            ((1, '1', '0x1', 'dangerous'), 'REVIEW', 'dangerous'),
            ((2, '0x00000002', 'signature'), 'RESTRICTED', 'signature'),
            ((3, '0x3', 'signatureOrSystem'), 'RESTRICTED', 'signature|privileged'),
            ((4, '0x4', 'internal'), 'RESTRICTED', 'internal'),
        ):
            for value in values:
                with self.subTest(value=value):
                    result = protection_level(value)
                    self.assertEqual((result.status, result.level), (status, label))

    def test_combined_flags_are_retained(self):
        for raw in ('signature|privileged|appop', '0x52', 82):
            result = protection_level(raw)
            self.assertEqual(result.status, 'RESTRICTED')
            self.assertEqual(result.level, 'signature|privileged|appop')
        self.assertEqual(protection_level('signature|system').level, 'signature|privileged')
        self.assertEqual(protection_level('0x8000002').level, 'signature|knownSigner')

    def test_default_normal_applies_only_to_an_omitted_level(self):
        result = protection_level(None)
        self.assertEqual(result.status, 'WARNING')
        self.assertIn('omitted', result.level)
        for raw in ('', 'None', '@integer/guard', '?attr/level', 'not_a_level', '0x80000002', '-1', '15',
                    'normal|signature', 'signature|unknownFlag', 'knownSigner'):
            with self.subTest(raw=raw):
                self.assertEqual(protection_level(raw).status, 'UNRESOLVED')

    def test_unusual_and_legacy_grant_flags_require_review(self):
        self.assertEqual(protection_level('normal|privileged').status, 'REVIEW')
        for raw in ('signature|pre23', '0x82'):
            self.assertEqual(protection_level(raw).status, 'REVIEW')
            self.assertIn('below 23', protection_level(raw).message)


class CustomPermissionTests(unittest.TestCase):
    def analyze(self, *args, **kwargs):
        return analyze_custom_permissions(manifest(*args, **kwargs))

    def test_declared_but_unrequested_permission_is_correlated_to_component(self):
        result = self.analyze(service(), declared('normal'))
        self.assertEqual(len(result.guards), 1)
        guard = result.guards[0]
        self.assertEqual(guard.component, 'test.app.DataService')
        self.assertEqual(guard.permission, 'test.ACCESS')
        self.assertEqual(guard.protection.status, 'WARNING')
        self.assertEqual(guard.source, 'service android:permission')

    def test_unused_or_only_requested_permissions_do_not_create_component_warnings(self):
        self.assertEqual(self.analyze('', declared('normal')).guards, ())
        self.assertEqual(self.analyze('', '<uses-permission a:name="test.ACCESS"/>').guards, ())

    def test_absent_definition_remains_unresolved_even_if_requested(self):
        guard = self.analyze(service(), '<uses-permission a:name="test.ACCESS"/>').guards[0]
        self.assertEqual(guard.protection.status, 'UNRESOLVED')
        self.assertEqual(guard.protection.level, 'unresolved')
        self.assertIn('external ownership is unverified', guard.protection.message)

    def test_missing_protection_level_is_reported_as_default_normal(self):
        guard = self.analyze(service(), declared(None)).guards[0]
        self.assertEqual(guard.protection.status, 'WARNING')
        self.assertIn('omitted', guard.protection.level)

    def test_dangerous_is_distinguished_from_automatic_normal_grant(self):
        guard = self.analyze(service(), declared('dangerous')).guards[0]
        self.assertEqual(guard.protection.status, 'REVIEW')
        self.assertIn('User-granted', guard.protection.message)

    def test_signature_knownsigner_and_system_restrictions(self):
        for level, extra in [('signature', ''), ('signatureOrSystem', ''), ('0x12', ''),
                             ('signature|knownSigner', 'a:knownCerts="@array/partners"')]:
            with self.subTest(level=level):
                self.assertEqual(self.analyze(service(), declared(level, extra=extra)).guards[0].protection.status, 'RESTRICTED')
        guard = self.analyze(service(), declared('signature|knownSigner')).guards[0]
        self.assertEqual(guard.protection.status, 'REVIEW')

    def test_requested_prefix_exclusions_apply_to_all_component_guards(self):
        for permission in ('android.permission.CUSTOM', 'com.google.example.CUSTOM'):
            definitions = declared('normal', permission)
            nodes = service(permission) + f'<provider a:name=".P" a:exported="true" a:permission="{permission}"><path-permission a:path="/x" a:permission="{permission}"/></provider>'
            self.assertEqual(self.analyze(nodes, definitions).guards, ())
        self.assertEqual(len(self.analyze(service('com.googleish.ACCESS'), declared('normal', 'com.googleish.ACCESS')).guards), 1)

    def test_application_permission_is_inherited_and_component_override_wins(self):
        result = self.analyze(service(None), declared('normal'), 'a:permission="test.ACCESS"')
        self.assertEqual(result.guards[0].source, 'application android:permission')
        result = self.analyze(service('test.OTHER'), declared('normal') + declared('signature', 'test.OTHER'), 'a:permission="test.ACCESS"')
        self.assertEqual(result.guards[0].permission, 'test.OTHER')
        self.assertEqual(result.guards[0].protection.status, 'RESTRICTED')

    def test_empty_component_permission_clears_application_requirement(self):
        self.assertEqual(self.analyze(service(''), declared('normal'), 'a:permission="test.ACCESS"').guards, ())

    def test_alias_uses_its_own_permission_without_target_or_application_inheritance(self):
        target = '<activity a:name=".Target" a:exported="false" a:permission="test.ACCESS"/>'
        alias = '<activity-alias a:name=".Alias" a:targetActivity=".Target" a:exported="true"{}/>'
        for attr in ('', ' a:permission=""'):
            self.assertEqual(self.analyze(target + alias.format(attr), declared('normal'), 'a:permission="test.ACCESS"').guards, ())
        result = self.analyze(target + alias.format(' a:permission="test.ACCESS"'), declared('normal'))
        self.assertEqual(len(result.guards), 1)
        self.assertEqual(result.guards[0].component_type, 'activity-alias')
        self.assertEqual(result.guards[0].protection.status, 'WARNING')

    def test_explicit_private_disabled_components_and_disabled_app_are_excluded(self):
        for node, app in ((service(exported='false'), ''), (service(extra='a:enabled="false"'), ''),
                          (service(), 'a:enabled="false"')):
            self.assertEqual(self.analyze(node, declared('normal'), app).guards, ())

    def test_unknown_exported_and_enabled_values_are_conditional(self):
        guard = self.analyze(service(exported='@bool/exposed', extra='a:enabled="@bool/on"'), declared('normal')).guards[0]
        self.assertTrue(any('Enabled' in text for text in guard.conditions))
        self.assertTrue(any('reachability is unverified' in text for text in guard.conditions))

    def test_intent_filter_exported_default_depends_on_target(self):
        node = '<receiver a:name=".Receiver" a:permission="test.ACCESS"><intent-filter><action a:name="test.ACTION"/></intent-filter></receiver>'
        guard = self.analyze(node, declared('normal'), target='30').guards[0]
        self.assertIn('below 31', guard.conditions[0])
        guard = self.analyze(node, declared('normal'), target='35').guards[0]
        self.assertTrue(any('reachability is unverified' in text for text in guard.conditions))
        self.assertEqual(self.analyze(service(exported=None), declared('normal'), target='30').guards, ())

    def test_provider_exported_default_and_target_fallback(self):
        node = '<provider a:name=".P" a:permission="test.ACCESS"/>'
        self.assertEqual(len(self.analyze(node, declared(), target='16').guards), 2)
        self.assertEqual(self.analyze(node, declared(), target='17').guards, ())
        self.assertEqual(self.analyze(node, declared(), target=None, minimum='28').guards, ())
        guards = self.analyze(node, declared(), target='Preview').guards
        self.assertEqual(len(guards), 2)
        self.assertTrue(guards[0].conditions)

    def test_provider_read_write_override_generic_and_application_permissions(self):
        node = '<provider a:name=".P" a:exported="true" a:permission="test.COMMON" a:readPermission="test.READ"/>'
        definitions = declared('normal', 'test.READ') + declared('signature', 'test.COMMON') + declared('dangerous')
        result = self.analyze(node, definitions, 'a:permission="test.ACCESS"')
        self.assertEqual([(g.operation, g.permission, g.protection.status) for g in result.guards],
                         [('read', 'test.READ', 'WARNING'), ('write', 'test.COMMON', 'RESTRICTED')])

    def test_provider_empty_read_clears_only_that_operation(self):
        node = '<provider a:name=".P" a:exported="true" a:readPermission=""/>'
        result = self.analyze(node, declared('normal'), 'a:permission="test.ACCESS"')
        self.assertEqual([(g.operation, g.permission) for g in result.guards], [('write', 'test.ACCESS')])

    def test_path_permission_is_an_alternate_grant_and_preserves_provider_guard(self):
        node = '<provider a:name=".P" a:exported="true" a:permission="test.ACCESS"><path-permission a:pathPrefix="/shared/" a:readPermission="test.PATH"/></provider>'
        result = self.analyze(node, declared('signature') + declared('normal', 'test.PATH'))
        self.assertEqual(len(result.guards), 3)
        self.assertEqual([g.protection.status for g in result.guards], ['RESTRICTED', 'RESTRICTED', 'WARNING'])
        self.assertIn('alternate permission grant', result.guards[2].scope)
        self.assertEqual(result.guards[2].operation, 'read')

    def test_path_operation_override_and_selector_precedence(self):
        node = '<provider a:name=".P" a:exported="true"><path-permission a:path="/unused" a:pathPrefix="/selected" a:permission="test.ACCESS" a:writePermission="test.WRITE"/></provider>'
        result = self.analyze(node, declared('normal') + declared('signature', 'test.WRITE'))
        self.assertEqual([(g.operation, g.permission) for g in result.guards], [('read', 'test.ACCESS'), ('write', 'test.WRITE')])
        self.assertTrue(all('pathPrefix' in g.scope and '/unused' not in g.scope for g in result.guards))

    def test_path_without_scope_is_not_reported_as_a_global_grant(self):
        node = '<provider a:name=".P" a:exported="true"><path-permission a:permission="test.ACCESS"/></provider>'
        result = self.analyze(node, declared('normal'))
        self.assertEqual(result.guards, ())
        self.assertTrue(result.notes)

    def test_duplicate_declarations_and_resource_names_are_unresolved(self):
        guard = self.analyze(service(), declared('normal') + declared('signature')).guards[0]
        self.assertEqual(guard.protection.status, 'UNRESOLVED')
        guard = self.analyze(service('@string/custom_permission')).guards[0]
        self.assertIn('resource reference', guard.protection.message)

    def test_invalid_missing_or_wrong_manifest_fails_explicitly(self):
        for xml in (None, '', '<manifest>', '<resources/>', '<manifest/>', '<manifest><application/><application/></manifest>'):
            with self.subTest(xml=xml), self.assertRaises(ValueError):
                analyze_custom_permissions(xml)

    def test_input_order_and_input_bytes_give_consistent_results(self):
        xml = manifest(service(), declared('normal'))
        self.assertEqual(analyze_custom_permissions(xml), analyze_custom_permissions(xml.encode()))


class CustomPermissionOutputTests(unittest.TestCase):
    def setUp(self):
        output_fixtures.MangoOutputTests.setUp(self)

    def test_show_exposure_uses_stored_manifest_and_redirects_findings(self):
        xml = manifest(service(), declared('normal'))
        self.app.manifest = [(xml.encode(),)]
        self.app.permissions = []  # Guard need not be requested by the app.
        path = self.root / 'exposure.txt'
        with patch('subprocess.run', side_effect=AssertionError('no external command expected')):
            self.app.onecmd_plus_hooks(f'show exposure > "{path}"')
        report = path.read_text()
        self.assertIn('[WARNING] service test.app.DataService (start/bind)', report)
        self.assertIn('Custom permission: test.ACCESS', report)
        self.assertNotIn('\x1b', report)
        self.assertEqual(self.console.getvalue(), '')
        self.app.database.execute_update.assert_not_called()

    def test_missing_definition_and_exclusions_are_visible_in_actual_report(self):
        self.app.manifest = [(manifest(service() + service('android.permission.CUSTOM') + service('com.google.foo.ACCESS')).encode(),)]
        self.app.print_permissions(True)
        report = self.console.getvalue()
        self.assertIn('[UNRESOLVED]', report)
        self.assertIn('external ownership is unverified', report)
        self.assertNotIn('Custom permission: android.permission.', report)
        self.assertNotIn('Custom permission: com.google.', report)

    def test_existing_database_manifest_can_be_analyzed_without_schema_or_data_changes(self):
        connection = sqlite3.connect(':memory:')
        self.addCleanup(connection.close)
        connection.execute('CREATE TABLE Application (sha256 TEXT, androidManifest BLOB)')
        connection.execute('CREATE TABLE Notes (text TEXT)')
        connection.execute('INSERT INTO Application VALUES (?,?)', ('sha', manifest(service(), declared('normal')).encode()))
        connection.execute('INSERT INTO Notes VALUES (?)', ('operator notes',))
        before = '\n'.join(connection.iterdump())
        self.app.manifest = connection.execute('SELECT androidManifest FROM Application WHERE sha256=?', ('sha',)).fetchall()
        self.app.print_custom_permission_exposure()
        self.assertIn('test.app.DataService', self.console.getvalue())
        self.assertEqual('\n'.join(connection.iterdump()), before)

    def test_invalid_manifest_is_reported_without_claiming_no_issues(self):
        self.app.manifest = [(b'<manifest>',)]
        self.app.print_permissions(True)
        self.assertIn('analysis unavailable', self.console.getvalue())
        self.assertNotIn('No custom-permission guards', self.console.getvalue())

    def test_regular_permissions_listing_keeps_existing_database_behavior(self):
        self.app.manifest = []
        self.app.print_permissions(False)
        self.assertIn('test.fixture.CUSTOM', self.console.getvalue())
        self.assertNotIn('analysis unavailable', self.console.getvalue())


@unittest.skipUnless(os.environ.get('MANGO_APK_INTEGRATION') == '1', 'set MANGO_APK_INTEGRATION=1 for binary manifest fixtures')
class BinaryPermissionManifestTests(unittest.TestCase):
    def test_existing_apk_parser_retains_declarations_levels_and_component_references(self):
        from androguard.core.apk import APK
        components = (service('test.NORMAL')
                      + '<receiver a:name=".R" a:exported="true" a:permission="test.EXTERNAL"/>'
                      + '<provider a:name=".P" a:authorities="test.app.provider" a:exported="true" '
                        'a:readPermission="test.NORMAL"><path-permission a:pathPrefix="/shared/" '
                        'a:readPermission="test.DANGEROUS"/></provider>')
        declarations = declared(None, 'test.NORMAL') + declared('signature|privileged') + declared('dangerous', 'test.DANGEROUS')
        xml = manifest(components, declarations, 'a:permission="test.ACCESS" a:hasCode="false"')
        with tempfile.TemporaryDirectory(prefix='mango-custom-permissions-') as directory:
            root = Path(directory)
            source, apk = root / 'AndroidManifest.xml', root / 'fixture.apk'
            source.write_text(xml)
            framework = Path(os.environ['ANDROID_HOME']) / 'platforms/android-35/android.jar'
            subprocess.run([shutil.which('aapt2'), 'link', '-I', str(framework), '--manifest', str(source), '-o', str(apk)],
                           check=True, capture_output=True, timeout=30)
            stored_xml = APK(str(apk)).get_android_manifest_axml().get_xml()
            report = analyze_custom_permissions(stored_xml)
            actual = {(g.component_type, g.operation, g.permission): g.protection.status for g in report.guards}
            self.assertEqual(actual, {
                ('service', 'start/bind', 'test.NORMAL'): 'WARNING',
                ('receiver', 'send broadcast', 'test.EXTERNAL'): 'UNRESOLVED',
                ('provider', 'read', 'test.NORMAL'): 'WARNING',
                ('provider', 'write', 'test.ACCESS'): 'RESTRICTED',
                ('provider', 'read', 'test.DANGEROUS'): 'REVIEW',
            })


if __name__ == '__main__':
    unittest.main()
