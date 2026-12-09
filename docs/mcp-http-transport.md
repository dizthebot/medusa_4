# MCP HTTP responses and shutdown

Medusa's HTTP server keeps its own SIGINT/SIGTERM handler rather than allowing Uvicorn to replace it. On a termination signal it runs best-effort local cleanup in a daemon thread and allows up to two seconds for completion before exiting the MCP process. A second signal requests immediate exit. This prevents an open SSE connection, blocked tool worker, or cleanup/console lock from keeping an already-stopped listener's process alive indefinitely.

Stopping the MCP process closes its Frida connections. This does not execute an app restart, uninstall, account reset or data-clear command. In-flight tool responses can be interrupted when the operator terminates the server. As before, process termination cannot promise successful cleanup of every side effect created by arbitrary instrumentation scripts.

Streamable HTTP now returns complete JSON bodies for POST requests by default using the MCP SDK's supported `json_response` option. MCP sessions remain stateful; tool names, parameters, results and Medusa's file/event recording stay the same. GET event streams and the legacy `sse` transport remain supported. Medusa obtains runtime output through its existing `recent_events` and `tail_output` tools rather than per-request MCP progress streaming.

For clients that require the previous per-POST SSE mode, set `MEDUSA_MCP_JSON_RESPONSE=0`. This option affects only `streamable-http`. Standard input/output transport remains available through `MEDUSA_MCP_TRANSPORT=stdio`.

No package upgrade is performed by this change. The validation environment used Python 3.14.5, MCP SDK 2.3.0, Uvicorn 0.54.0, Starlette 1.10.0, AnyIO 4.16.0 and sse-starlette 3.7.0. Related upstream reports describe incomplete SSE responses and shutdown cancellation: https://github.com/modelcontextprotocol/python-sdk/issues/3494 and https://github.com/modelcontextprotocol/python-sdk/issues/2150. The ASGI warning by itself does not identify the cause of an unrelated Frida/tool hang.

## Validation

An isolated reproduction using the former SDK runner, an open GET stream and a deliberately blocked synchronous tool emitted `ASGI callable returned without completing response` and remained alive after SIGINT. The fixed runner exited within the two-second cleanup limit for SIGINT and SIGTERM, including deliberately blocked cleanup. Additional checks covered complete JSON results through 128 KiB, protocol-session reconnect, client disconnection, and legacy SSE termination. Tests never attach to an application.

```sh
/Users/ch0pin/Desktop/medusa/.venv/bin/python -B -m unittest discover -s /Users/ch0pin/Desktop/medusa/tests -p test_mcp_transport.py -v
```

An already-running server retains its loaded code. Stop that process and start a fresh MCP server to load this change; reconnect the client afterward. Existing startup examples for ports 8000, 8001 and 8002 remain valid.
