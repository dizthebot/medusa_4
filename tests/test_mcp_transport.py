"""Real HTTP and signal tests on isolated MCP processes; never attach to apps."""
import json
import asyncio
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from unittest.mock import Mock, patch

from libraries.integrations import mcp_transport


CHILD = '''
import os, signal, threading
from pathlib import Path
import libraries.core.paths as paths
paths.ROOT = Path(os.environ['FIXTURE_ROOT'])
from libraries.integrations import mcp_android as adapter
@adapter.mcp.tool()
def transport_echo(value: str) -> dict[str, str]:
    return {'value': value}
@adapter.mcp.tool()
def transport_block() -> dict[str, str]:
    (paths.ROOT / 'entered').touch()
    threading.Event().wait()
    return {}
if os.getenv('FIXTURE_BLOCK_CLEANUP') == '1':
    adapter.bridge.cleanup = lambda: threading.Event().wait()
if os.getenv('FIXTURE_BASELINE') == '1':
    signal.signal(signal.SIGINT, adapter._handle_termination)
    signal.signal(signal.SIGTERM, adapter._handle_termination)
    adapter.mcp.run(transport='streamable-http', host='127.0.0.1', port=int(os.environ['MEDUSA_MCP_PORT']), json_response=True)
else:
    adapter.main()
'''


class HTTPTransportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='medusa-http-test-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.headers = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}
        self.counter = 0

    def start(self, *, transport='streamable-http', block_cleanup=False, baseline=False):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        self.url = f'http://127.0.0.1:{port}'
        env = dict(os.environ, MEDUSA_MCP_PORT=str(port), MEDUSA_MCP_TRANSPORT=transport,
                   MEDUSA_MCP_JSON_RESPONSE='1', FIXTURE_ROOT=str(self.root),
                   FIXTURE_BLOCK_CLEANUP='1' if block_cleanup else '0', FIXTURE_BASELINE='1' if baseline else '0')
        self.log = (self.root / 'server.log').open('w+')
        self.addCleanup(self.log.close)
        self.process = subprocess.Popen([sys.executable, '-B', '-c', CHILD], env=env,
                                        cwd=Path(__file__).resolve().parents[1], stdout=self.log, stderr=self.log)
        self.addCleanup(self.stop, self.process)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self.fail((self.root / 'server.log').read_text())
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.1):
                    return
            except OSError:
                time.sleep(.02)
        self.fail('isolated MCP server did not start')

    def stop(self, process):
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)

    def rpc(self, method, params=None, *, notification=False):
        self.counter += 1
        body = {'jsonrpc': '2.0', 'method': method}
        if not notification:
            body['id'] = self.counter
        if params is not None:
            body['params'] = params
        request = urllib.request.Request(self.url + '/mcp', data=json.dumps(body).encode(), headers=dict(self.headers))
        with urllib.request.urlopen(request, timeout=5) as response:
            session = response.headers.get('mcp-session-id')
            if session:
                self.headers['mcp-session-id'] = session
            data = response.read()
            if data:
                self.assertEqual(response.headers.get_content_type(), 'application/json')
                return json.loads(data)
            return {}

    def initialize(self):
        result = self.rpc('initialize', {'protocolVersion': '2025-03-26', 'capabilities': {},
                                        'clientInfo': {'name': 'medusa-http-test', 'version': '1'}})
        self.headers['mcp-protocol-version'] = result['result']['protocolVersion']
        self.rpc('notifications/initialized', notification=True)

    def test_json_results_remain_complete_and_server_survives_client_disconnect(self):
        self.start()
        self.initialize()
        for size in (1, 8192, 131072):
            result = self.rpc('tools/call', {'name': 'transport_echo', 'arguments': {'value': 'x' * size}})
            self.assertEqual(result['result']['structuredContent']['value'], 'x' * size)
        stream = urllib.request.urlopen(urllib.request.Request(self.url + '/mcp', headers=self.headers), timeout=3)
        stream.close()
        self.assertIn('result', self.rpc('ping'))
        with urllib.request.urlopen(urllib.request.Request(self.url + '/mcp', headers=self.headers, method='DELETE'), timeout=3):
            pass
        self.headers.pop('mcp-session-id')
        self.initialize()
        self.assertIn('result', self.rpc('tools/list'))

    def test_sdk_client_negotiates_and_reads_complete_tool_result(self):
        from mcp import ClientSession
        from mcp.client.streamable_http import streamable_http_client
        self.start()
        async def exercise():
            async with streamable_http_client(self.url + '/mcp') as (read, write):
                async with ClientSession(read, write) as client:
                    await client.initialize()
                    result = await client.call_tool('transport_echo', {'value': 'SDK client'})
                    self.assertFalse(result.is_error)
                    self.assertEqual(result.structured_content['value'], 'SDK client')
        asyncio.run(asyncio.wait_for(exercise(), timeout=8))

    def test_sigint_and_sigterm_exit_despite_blocked_tool_cleanup_and_open_stream(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signum=signum):
                self.headers.pop('mcp-session-id', None)
                (self.root / 'entered').unlink(missing_ok=True)
                self.start(block_cleanup=True)
                self.initialize()
                stream = urllib.request.urlopen(urllib.request.Request(self.url + '/mcp', headers=self.headers), timeout=3)
                def blocked():
                    try:
                        self.rpc('tools/call', {'name': 'transport_block', 'arguments': {}})
                    except Exception:
                        pass  # The explicitly terminated server closes this request.
                caller = threading.Thread(target=blocked, daemon=True)
                caller.start()
                deadline = time.monotonic() + 3
                while not (self.root / 'entered').exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue((self.root / 'entered').exists())
                self.assertIn('result', self.rpc('ping'))
                started = time.monotonic()
                self.process.send_signal(signum)
                self.assertEqual(self.process.wait(timeout=4), 128 + signum)
                self.assertLess(time.monotonic() - started, 3.5)
                stream.close()
                caller.join(timeout=2)
                self.assertFalse(caller.is_alive())

    def test_legacy_sse_transport_exits_with_open_connection(self):
        self.start(transport='sse')
        stream = urllib.request.urlopen(self.url + '/sse', timeout=3)
        self.process.send_signal(signal.SIGINT)
        self.assertEqual(self.process.wait(timeout=4), 128 + signal.SIGINT)
        stream.close()


class TransportConfigurationTests(unittest.TestCase):
    def test_json_default_and_explicit_streaming_fallback(self):
        for value, expected in (('1', True), ('0', False)):
            server = Mock()
            server.settings.log_level = 'INFO'
            with patch.dict(os.environ, {'MEDUSA_MCP_JSON_RESPONSE': value}), \
                    patch.object(mcp_transport, 'MedusaHTTPServer') as runner:
                mcp_transport.run_http(server, 'streamable-http', 8111)
            server.streamable_http_app.assert_called_once_with(json_response=expected)
            config = runner.call_args.args[0]
            self.assertEqual(config.host, '127.0.0.1')
            self.assertEqual(config.port, 8111)
            self.assertEqual(config.timeout_graceful_shutdown, 2)
            runner.return_value.run.assert_called_once()

    def test_uvicorn_does_not_replace_medusa_signal_handlers(self):
        with patch.object(signal, 'signal') as install:
            with mcp_transport.MedusaHTTPServer(Mock()).capture_signals():
                pass
        install.assert_not_called()


if __name__ == '__main__':
    unittest.main()
