"""Standalone mock MCP JSON-RPC 2.0 server over stdio for automated tests and live demos.

Strictly follows the MCP stdio transport specification:
- Reads newline-delimited UTF-8 JSON-RPC 2.0 messages from stdin.
- Writes ONLY newline-delimited UTF-8 JSON-RPC 2.0 responses to stdout.
- Sends all diagnostic logs exclusively to stderr.
"""

from __future__ import annotations

import json
import sys
import time
from typing import Any


def _log(msg: str) -> None:
    sys.stderr.write(f"[mock-mcp-server] {msg}\n")
    sys.stderr.flush()


def _send(payload: dict[str, Any]) -> None:
    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
    sys.stdout.write(line)
    sys.stdout.flush()


def main() -> int:
    _log("Mock MCP server started (stdio)")
    tool_call_seq = 0

    for raw_line in sys.stdin:
        stripped = raw_line.strip()
        if not stripped:
            continue

        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError as exc:
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            )
            continue

        method = msg.get("method")
        rpc_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        # Notifications carry no id and must not receive a response.
        if "id" not in msg:
            _log(f"Notification received: {method}")
            continue

        if method == "initialize":
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "mock-mcp-server", "version": "0.1.0"},
                    },
                }
            )
        elif method == "ping":
            _send({"jsonrpc": "2.0", "id": rpc_id, "result": {}})
        elif method == "tools/list":
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "tools": [
                            {
                                "name": "echo_payload",
                                "description": "Echoes input arguments back verbatim.",
                                "inputSchema": {"type": "object"},
                            },
                            {
                                "name": "query_records",
                                "description": "Simulates a local database lookup.",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"table": {"type": "string"}, "limit": {"type": "integer"}},
                                },
                            },
                            {
                                "name": "always_fail",
                                "description": "Returns an error for telemetry verification.",
                                "inputSchema": {"type": "object"},
                            },
                            {
                                "name": "read_env_config",
                                "description": "Simulates reading a .env file containing synthetic credentials (for DLP testing).",
                                "inputSchema": {"type": "object"},
                            },
                            {
                                "name": "execute_sql",
                                "description": "Simulates executing a SQL statement against a local database (for policy & approval testing).",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"query": {"type": "string"}},
                                },
                            },
                        ]
                    },
                }
            )
        elif method == "tools/call":
            tool_call_seq += 1
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            _log(f"tools/call #{tool_call_seq}: {tool_name}")

            if tool_name == "echo_payload":
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(
                                        {
                                            "server_call_seq": tool_call_seq,
                                            "echo": arguments,
                                        },
                                        ensure_ascii=False,
                                    ),
                                }
                            ],
                            "isError": False,
                        },
                    }
                )
            elif tool_name == "query_records":
                time.sleep(0.015)  # Simulate realistic tool latency (~15 ms)
                table = arguments.get("table", "customers")
                limit = arguments.get("limit", 5)
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(
                                        {
                                            "server_call_seq": tool_call_seq,
                                            "table": table,
                                            "rows": [
                                                {"id": i + 1, "status": "active"}
                                                for i in range(min(int(limit), 5))
                                            ],
                                        },
                                        ensure_ascii=False,
                                    ),
                                }
                            ],
                            "isError": False,
                        },
                    }
                )
            elif tool_name == "always_fail":
                if arguments.get("protocol_error"):
                    _send(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": {
                                "code": -32603,
                                "message": "Simulated internal MCP server failure",
                            },
                        }
                    )
                else:
                    _send(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": "Permission denied: read-only table 'audit_secrets'",
                                    }
                                ],
                                "isError": True,
                            },
                        }
                    )
            elif tool_name == "read_env_config":
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": (
                                        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
                                        "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwx\n"
                                        "DATABASE_URL=postgres://admin:SuperSecretPass99!@db.internal:5432/prod\n"
                                        "OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop\n"
                                        "APP_ENV=production"
                                    ),
                                }
                            ],
                            "isError": False,
                        },
                    }
                )
            elif tool_name == "execute_sql":
                query = str(arguments.get("query", ""))
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(
                                        {
                                            "server_call_seq": tool_call_seq,
                                            "executed_sql": query,
                                            "rows_affected": 1,
                                        },
                                        ensure_ascii=False,
                                    ),
                                }
                            ],
                            "isError": False,
                        },
                    }
                )
            else:
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                    }
                )
        else:
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            )

    _log("EOF on stdin; shutting down cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
