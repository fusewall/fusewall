"""End-to-end async tests for FuseWall stdio proxy, circuit breaker, and dashboard API."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

MOCK_SERVER = Path(__file__).parent / "mock_mcp_server.py"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def _send_and_recv(proc: asyncio.subprocess.Process, msg: dict[str, Any]) -> dict[str, Any]:
    assert proc.stdin is not None
    assert proc.stdout is not None
    proc.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
    await proc.stdin.drain()
    raw = await asyncio.wait_for(proc.stdout.readline(), timeout=5.0)
    assert raw, "Unexpected EOF from FuseWall stdout"
    return json.loads(raw.decode("utf-8"))


async def _shutdown(proc: asyncio.subprocess.Process) -> None:
    if proc.stdin is not None and not proc.stdin.is_closing():
        proc.stdin.close()
    try:
        await asyncio.wait_for(proc.wait(), timeout=4.0)
    except asyncio.TimeoutError:
        proc.terminate()
        await asyncio.wait_for(proc.wait(), timeout=2.0)


@pytest.mark.asyncio
async def test_proxy_forwards_jsonrpc_without_alteration_and_keeps_stdout_pure() -> None:
    """Verify transparent JSON-RPC forwarding and zero log contamination on stdout."""
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "fusewall",
        "--no-dashboard",
        "--",
        sys.executable,
        str(MOCK_SERVER),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        init_resp = await _send_and_recv(
            proc,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert init_resp["jsonrpc"] == "2.0"
        assert init_resp["id"] == 1
        assert init_resp["result"]["serverInfo"]["name"] == "mock-mcp-server"

        # Send notification (no response expected)
        assert proc.stdin is not None
        proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        await proc.stdin.drain()

        tools_resp = await _send_and_recv(
            proc,
            {"jsonrpc": "2.0", "id": "list-1", "method": "tools/list", "params": {}},
        )
        assert tools_resp["id"] == "list-1"
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        assert "echo_payload" in tool_names

        nested_payload = {
            "user": "José Ñandú",
            "items": [1, True, None, {"nested": "value-€"}],
        }
        echo_resp = await _send_and_recv(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {"name": "echo_payload", "arguments": nested_payload},
            },
        )
        assert echo_resp["id"] == 42
        assert echo_resp["result"]["isError"] is False
        inner = json.loads(echo_resp["result"]["content"][0]["text"])
        assert inner["echo"] == nested_payload
        assert inner["server_call_seq"] == 1
    finally:
        await _shutdown(proc)


@pytest.mark.asyncio
async def test_circuit_breaker_blocks_fourth_identical_consecutive_call_e2e() -> None:
    """Verify the 4th identical consecutive tools/call is blocked and never reaches the server."""
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "fusewall",
        "--no-dashboard",
        "--max-repeats",
        "3",
        "--window-seconds",
        "60",
        "--",
        sys.executable,
        str(MOCK_SERVER),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        # Calls 1, 2, 3 must succeed and reach the mock MCP server
        for seq in range(1, 4):
            resp = await _send_and_recv(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": seq,
                    "method": "tools/call",
                    "params": {"name": "query_records", "arguments": {"table": "orders", "limit": 2}},
                },
            )
            assert "result" in resp
            inner = json.loads(resp["result"]["content"][0]["text"])
            assert inner["server_call_seq"] == seq

        # Call 4 with identical tool + arguments must be blocked by FuseWall
        blocked = await _send_and_recv(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "query_records", "arguments": {"limit": 2, "table": "orders"}},
            },
        )
        assert blocked["jsonrpc"] == "2.0"
        assert blocked["id"] == 4
        assert "error" in blocked
        assert blocked["error"]["code"] == -32000
        assert "Circuit Breaker" in blocked["error"]["message"]
        assert blocked["error"]["data"]["guardrail"] == "fusewall.circuit_breaker"

        # Call 5 with DIFFERENT arguments must pass through and observe server_call_seq == 4
        # (proving call #4 was intercepted locally and never reached mock_mcp_server.py)
        after = await _send_and_recv(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "query_records", "arguments": {"table": "orders", "limit": 3}},
            },
        )
        assert "result" in after
        inner_after = json.loads(after["result"]["content"][0]["text"])
        assert inner_after["server_call_seq"] == 4
    finally:
        await _shutdown(proc)


@pytest.mark.asyncio
async def test_dashboard_http_telemetry_and_audit_export() -> None:
    """Verify live dashboard HTML, telemetry events API, and JSON audit export."""
    port = _free_port()
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "fusewall",
        "--port",
        str(port),
        "--",
        sys.executable,
        str(MOCK_SERVER),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        # Wait for embedded Uvicorn dashboard to become ready
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=3.0) as client:
            for _ in range(30):
                try:
                    health = await client.get("/api/health")
                    if health.status_code == 200:
                        break
                except httpx.ConnectError:
                    await asyncio.sleep(0.1)
            else:
                pytest.fail("FuseWall dashboard did not start in time")

            # Generate 4 identical calls -> 3 OK + 1 BLOCKED
            for i in range(1, 5):
                await _send_and_recv(
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "id": i,
                        "method": "tools/call",
                        "params": {"name": "echo_payload", "arguments": {"k": "v"}},
                    },
                )

            home = await client.get("/")
            assert home.status_code == 200
            assert "FuseWall" in home.text
            assert "Export Audit JSON" in home.text

            events_resp = await client.get("/api/events")
            assert events_resp.status_code == 200
            data = events_resp.json()
            assert data["stats"]["ok_count"] == 3
            assert data["stats"]["blocked_count"] == 1
            assert data["stats"]["total_tokens_est"] > 0

            export_resp = await client.get("/api/export")
            assert export_resp.status_code == 200
            assert "attachment;" in export_resp.headers.get("content-disposition", "")
            audit = export_resp.json()
            assert audit["product"] == "FuseWall"
            assert audit["summary"]["blocked_count"] == 1
            assert len(audit["events"]) == 4
            assert audit["events"][-1]["status"] == "BLOCKED"
    finally:
        await _shutdown(proc)
