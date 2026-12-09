"""MCP HTTP serving with process-owned signals and bounded termination."""
from contextlib import contextmanager
import os
import threading

import uvicorn


class MedusaHTTPServer(uvicorn.Server):
    @contextmanager
    def capture_signals(self):
        # main() owns SIGINT/SIGTERM. Uvicorn's default handler replaces it and
        # waits for open SSE connections before the original handler can run.
        yield


def terminate_process(cleanup, signum, timeout=2.0):
    """Best-effort local cleanup; a stuck stream/lock must not prevent exit."""
    worker = threading.Thread(target=cleanup, daemon=True)
    try:
        worker.start()
        worker.join(timeout=timeout)
    finally:
        os._exit(128 + int(signum))


def run_http(server, transport, port):
    if transport == 'streamable-http':
        value = os.getenv('MEDUSA_MCP_JSON_RESPONSE', '1').strip().lower()
        if value not in {'1', 'true', 'yes', '0', 'false', 'no'}:
            raise ValueError('MEDUSA_MCP_JSON_RESPONSE must be 1/true/yes or 0/false/no')
        # Tool output is already returned through results and tail/recent_events.
        # JSON avoids the per-POST EventSourceResponse completion/cancellation path.
        app = server.streamable_http_app(json_response=value in {'1', 'true', 'yes'})
    elif transport == 'sse':
        app = server.sse_app()
    else:
        raise ValueError(f'Unsupported HTTP transport: {transport}')
    config = uvicorn.Config(app, host='127.0.0.1', port=port,
                            log_level=server.settings.log_level.lower(), timeout_graceful_shutdown=2.0)
    MedusaHTTPServer(config).run()
