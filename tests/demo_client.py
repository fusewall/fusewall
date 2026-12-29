"""Interactive local demo: launches FuseWall + mock MCP server and sends realistic traffic.

Run locally:
    uv run python tests/demo_client.py

Then open http://localhost:4040 in your browser to inspect the live WebSocket timeline,
circuit breaker trip, and JSON audit export. Press Ctrl+C to stop.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

MOCK_SERVER = Path(__file__).parent / "mock_mcp_server.py"


async def send_rpc(
    proc: asyncio.subprocess.Process,
    payload: dict[str, Any],
    expect_response: bool = True,
) -> dict[str, Any] | None:
    assert proc.stdin is not None
    assert proc.stdout is not None
    raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    proc.stdin.write(raw)
    await proc.stdin.drain()
    if not expect_response:
        return None
    line = await asyncio.wait_for(proc.stdout.readline(), timeout=5.0)
    return json.loads(line.decode("utf-8"))


async def run_demo() -> None:
    cmd = [
        sys.executable,
        "-m",
        "fusewall",
        "--port",
        "4040",
        "--",
        sys.executable,
        str(MOCK_SERVER),
    ]
    print("Starting FuseWall wrapping mock_mcp_server.py...")
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=None,  # Keep FuseWall & mock server stderr visible in terminal
    )

    # Give Uvicorn a moment to bind http://127.0.0.1:4040
    await asyncio.sleep(0.6)

    steps: list[tuple[str, dict[str, Any], bool]] = [
        ("initialize", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, True),
        ("notifications/initialized", {"jsonrpc": "2.0", "method": "notifications/initialized"}, False),
        ("tools/list", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, True),
        (
            "echo_payload (OK)",
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "echo_payload", "arguments": {"message": "Hello FuseWall"}},
            },
            True,
        ),
        (
            "read_env_config (DLP Redaction Demo)",
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "read_env_config", "arguments": {}},
            },
            True,
        ),
        (
            "always_fail (ERROR)",
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "always_fail", "arguments": {}},
            },
            True,
        ),
        # 4 identical consecutive calls -> call #4 triggers Circuit Breaker!
        (
            "query_records #1 (OK)",
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "query_records", "arguments": {"table": "invoices", "limit": 3}},
            },
            True,
        ),
        (
            "query_records #2 (OK)",
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "query_records", "arguments": {"table": "invoices", "limit": 3}},
            },
            True,
        ),
        (
            "query_records #3 (OK)",
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "query_records", "arguments": {"table": "invoices", "limit": 3}},
            },
            True,
        ),
        (
            "query_records #4 (BLOCKED by Circuit Breaker)",
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "query_records", "arguments": {"table": "invoices", "limit": 3}},
            },
            True,
        ),
    ]

    print("\n--- Sending demo MCP traffic ---")
    for label, req, expect_resp in steps:
        resp = await send_rpc(proc, req, expect_response=expect_resp)
        if resp is None:
            print(f"  [SENT] {label}")
        elif "error" in resp:
            print(f"  [BLOCKED/ERR] {label} -> code={resp['error'].get('code')} msg={resp['error'].get('message')}")
        else:
            is_err = isinstance(resp.get("result"), dict) and resp["result"].get("isError") is True
            tag = "TOOL_ERR" if is_err else "OK"
            print(f"  [{tag}] {label}")
        await asyncio.sleep(0.15)

    print("\n============================================================")
    print("Live dashboard available at: http://localhost:4040")
    print("Direct audit JSON export:    http://localhost:4040/api/export")
    print("Press Ctrl+C to stop the demo.")
    print("============================================================\n")

    try:
        while True:
            await asyncio.sleep(1.0)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0)
        except asyncio.TimeoutError:
            proc.terminate()
            await proc.wait()


if __name__ == "__main__":
    try:
        asyncio.run(run_demo())
    except KeyboardInterrupt:
        pass
