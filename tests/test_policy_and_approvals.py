"""Tests for declarative YAML policy engine, Human-in-the-Loop approvals, and signed audit logs."""

from __future__ import annotations

import asyncio
import copy
import json
import socket
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from fusewall.cli import main as cli_main
from fusewall.dlp import DLPScanner
from fusewall.policy import PolicyEngine, parse_simple_yaml
from fusewall.telemetry import TelemetryStore, render_compliance_report_html, verify_audit_log

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_POLICY = REPO_ROOT / "examples" / "fusewall.yaml"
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
    raw = await asyncio.wait_for(proc.stdout.readline(), timeout=6.0)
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


def test_builtin_simple_yaml_parser_handles_example_policy() -> None:
    """Verify the zero-dependency YAML subset parser parses examples/fusewall.yaml accurately."""
    raw = EXAMPLE_POLICY.read_text(encoding="utf-8")
    parsed = parse_simple_yaml(raw)
    assert parsed["version"] == "1"
    assert parsed["circuit_breaker"]["max_identical_calls"] == 3
    assert parsed["dlp"]["enabled"] is True
    assert parsed["dlp"]["custom_rules"][0]["name"] == "INTERNAL_CORP_TOKEN"
    assert len(parsed["rules"]) == 3
    assert parsed["rules"][0]["name"] == "block-destructive-sql"
    assert parsed["rules"][0]["action"] == "block"
    assert parsed["rules"][2]["action"] == "approve"
    assert parsed["rules"][2]["timeout_seconds"] == 60


def test_policy_engine_blocks_destructive_sql_and_paths_allows_safe_queries() -> None:
    """Verify PolicyEngine evaluates block, approve, and allow decisions cleanly."""
    bundle = PolicyEngine.from_yaml_file(EXAMPLE_POLICY)
    engine = bundle.engine

    drop_dec = engine.evaluate(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "execute_sql", "arguments": {"query": "DROP TABLE users;"}},
        }
    )
    assert drop_dec.action == "block"
    assert drop_dec.rule_name == "block-destructive-sql"

    path_dec = engine.evaluate(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/etc/shadow"}},
        }
    )
    assert path_dec.action == "block"
    assert path_dec.rule_name == "block-sensitive-paths-and-rm"

    delete_dec = engine.evaluate(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "execute_sql", "arguments": {"query": "DELETE FROM sessions WHERE id = 9;"}},
        }
    )
    assert delete_dec.action == "approve"
    assert delete_dec.rule_name == "approve-data-mutations"

    select_dec = engine.evaluate(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "execute_sql", "arguments": {"query": "SELECT * FROM users LIMIT 5;"}},
        }
    )
    assert select_dec.action == "allow"


def test_custom_dlp_rule_from_yaml_redacts_internal_token() -> None:
    """Verify custom DLP rules declared in fusewall.yaml are applied alongside built-in detectors."""
    bundle = PolicyEngine.from_yaml_file(EXAMPLE_POLICY)
    scanner = DLPScanner.with_custom_rules(bundle.dlp_custom_rules)

    sanitized, findings = scanner.redact_payload(
        {"result": {"text": "token=FW_INTERNAL_ABC1234567890 ok"}}
    )
    assert "INTERNAL_CORP_TOKEN" in findings
    assert "[REDACTED:INTERNAL_CORP_TOKEN]" in sanitized["result"]["text"]
    assert "FW_INTERNAL_ABC1234567890" not in sanitized["result"]["text"]


def test_signed_audit_log_sha256_hmac_and_cli_verification(tmp_path: Path) -> None:
    """Verify SHA-256 and HMAC-SHA256 tamper detection, HTML report escaping, and --verify-audit CLI."""
    store = TelemetryStore(target_command=["python3", "/home/exampleuser/server.py"])
    store.record_client_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo_payload", "arguments": {"x": "<script>alert(1)</script>"}}},
        b'{"jsonrpc":"2.0","id":1}',
    )

    report = store.export_audit_log(policy={"dlp_enabled": True})
    assert report["schema_version"] == "1.1"
    assert report["integrity"]["algorithm"] == "SHA-256"
    assert verify_audit_log(report) is True

    # Tampering a single field must break SHA-256 integrity
    tampered = copy.deepcopy(report)
    tampered["summary"]["total_events"] = 999
    assert verify_audit_log(tampered) is False

    # HMAC-SHA256 signing & verification
    hmac_report = store.export_audit_log(policy={"dlp_enabled": True}, signing_key="super-secret-signing-key")
    assert hmac_report["integrity"]["algorithm"] == "HMAC-SHA256"
    assert verify_audit_log(hmac_report, signing_key="super-secret-signing-key") is True
    assert verify_audit_log(hmac_report, signing_key="wrong-key") is False

    # HTML compliance certificate must contain SHA-256 digest and mask /home/<user> to ~
    html_doc = render_compliance_report_html(report)
    assert report["integrity"]["canonical_json_sha256"] in html_doc
    assert "~/server.py" in html_doc
    assert "/home/exampleuser" not in html_doc

    # CLI --verify-audit returns 0 for valid and 1 for tampered
    valid_file = tmp_path / "valid-audit.json"
    valid_file.write_text(json.dumps(report), encoding="utf-8")
    assert cli_main(["--verify-audit", str(valid_file)]) == 0

    tampered_file = tmp_path / "tampered-audit.json"
    tampered_file.write_text(json.dumps(tampered), encoding="utf-8")
    assert cli_main(["--verify-audit", str(tampered_file)]) == 1


@pytest.mark.asyncio
async def test_e2e_policy_block_human_approval_approve_and_deny_plus_report() -> None:
    """Verify full E2E policy blocking, live HTTP Approve & Deny, and signed compliance report."""
    port = _free_port()
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "fusewall",
        "--port",
        str(port),
        "--policy",
        str(EXAMPLE_POLICY),
        "--",
        sys.executable,
        str(MOCK_SERVER),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=5.0) as client:
            for _ in range(40):
                try:
                    health = await client.get("/api/health")
                    if health.status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.05)

            home_resp = await client.get("/")
            assert home_resp.status_code == 200
            import re as _re

            token_match = _re.search(r'name="fusewall-token"\s+content="([^"]+)"', home_resp.text)
            assert token_match is not None
            csrf_token = token_match.group(1)

            # 1. Hard-blocked destructive SQL never reaches mock_mcp_server.py
            drop_resp = await _send_and_recv(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "execute_sql", "arguments": {"query": "DROP TABLE users;"}},
                },
            )
            assert drop_resp["error"]["code"] == -32001
            assert drop_resp["error"]["data"]["rule"] == "block-destructive-sql"

            # 2. Human-in-the-Loop APPROVE flow
            assert proc.stdin is not None
            assert proc.stdout is not None
            approve_req = {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "execute_sql", "arguments": {"query": "DELETE FROM sessions WHERE expired = 1;"}},
            }
            proc.stdin.write((json.dumps(approve_req) + "\n").encode("utf-8"))
            await proc.stdin.drain()

            pending_id = None
            for _ in range(40):
                res = await client.get("/api/approvals")
                pending = res.json()["pending"]
                if pending:
                    pending_id = pending[0]["event_id"]
                    break
                await asyncio.sleep(0.05)
            assert pending_id is not None

            # Reject unauthenticated CSRF POST without X-FuseWall-Token
            decide_unauth = await client.post(f"/api/approvals/{pending_id}/decide", json={"approved": True})
            assert decide_unauth.status_code == 403

            decide_ok = await client.post(
                f"/api/approvals/{pending_id}/decide",
                headers={"X-FuseWall-Token": csrf_token},
                json={"approved": True},
            )
            assert decide_ok.status_code == 200

            approved_line = await asyncio.wait_for(proc.stdout.readline(), timeout=5.0)
            approved_resp = json.loads(approved_line.decode("utf-8"))
            assert approved_resp["id"] == 11
            inner_ok = json.loads(approved_resp["result"]["content"][0]["text"])
            assert inner_ok["server_call_seq"] == 1
            assert "DELETE FROM sessions" in inner_ok["executed_sql"]

            # 3. Human-in-the-Loop DENY flow
            deny_req = {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "execute_sql", "arguments": {"query": "UPDATE users SET role = 'admin';"}},
            }
            proc.stdin.write((json.dumps(deny_req) + "\n").encode("utf-8"))
            await proc.stdin.drain()

            deny_id = None
            for _ in range(40):
                res = await client.get("/api/approvals")
                pending = res.json()["pending"]
                if pending:
                    deny_id = pending[0]["event_id"]
                    break
                await asyncio.sleep(0.05)
            assert deny_id is not None

            decide_no = await client.post(
                f"/api/approvals/{deny_id}/decide",
                headers={"X-FuseWall-Token": csrf_token},
                json={"approved": False},
            )
            assert decide_no.status_code == 200

            denied_line = await asyncio.wait_for(proc.stdout.readline(), timeout=5.0)
            denied_resp = json.loads(denied_line.decode("utf-8"))
            assert denied_resp["id"] == 12
            assert denied_resp["error"]["code"] == -32001
            assert denied_resp["error"]["data"]["decision"] == "denied"

            # 4. Safe query confirms server_call_seq == 2 (proving DROP & DENIED never hit server)
            safe_resp = await _send_and_recv(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {"name": "execute_sql", "arguments": {"query": "SELECT COUNT(*) FROM users;"}},
                },
            )
            inner_safe = json.loads(safe_resp["result"]["content"][0]["text"])
            assert inner_safe["server_call_seq"] == 2

            # 5. Signed JSON Audit Export & Printable HTML Compliance Report
            export_resp = await client.get("/api/export")
            assert export_resp.status_code == 200
            audit_json = export_resp.json()
            assert verify_audit_log(audit_json) is True

            html_resp = await client.get("/api/export/report")
            assert html_resp.status_code == 200
            assert "FuseWall — MCP Runtime Compliance Audit Report" in html_resp.text
            assert "Cryptographic Integrity Seal (SHA-256)" in html_resp.text
            assert "Rule: block-destructive-sql" in html_resp.text
            assert "Approval: APPROVED" in html_resp.text
            assert "Approval: DENIED" in html_resp.text
    finally:
        await _shutdown(proc)


def test_dashboard_blocks_dns_rebinding_csrf_clickjacking_and_unauth_ws() -> None:
    """Verify Host/Origin/Sec-Fetch-Site guards, clickjacking headers, CSRF token, and WS auth."""
    import re as _re

    from starlette.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect

    from fusewall.breaker import CircuitBreakerConfig
    from fusewall.policy import ApprovalManager
    from fusewall.server import create_dashboard_app
    from fusewall.telemetry import TelemetryStore

    app = create_dashboard_app(
        telemetry=TelemetryStore(target_command=["python", "mock.py"]),
        breaker_config=CircuitBreakerConfig(),
        approvals=ApprovalManager(interactive_enabled=True),
    )
    client = TestClient(app)

    # 1. DNS Rebinding blocked
    bad_host = client.get("/api/events", headers={"Host": "evil.attacker.com:4040"})
    assert bad_host.status_code == 403

    # 2. Cross-site browser probe blocked
    cross_site = client.get("/api/events", headers={"Sec-Fetch-Site": "cross-site"})
    assert cross_site.status_code == 403

    # 3. External & sandboxed-iframe ('null') origins blocked
    bad_origin = client.get("/api/events", headers={"Origin": "https://evil.attacker.com"})
    assert bad_origin.status_code == 403
    null_origin = client.get("/api/events", headers={"Origin": "null"})
    assert null_origin.status_code == 403

    # 4. Clickjacking headers & CSRF token injection on GET /
    home = client.get("/")
    assert home.status_code == 200
    assert home.headers.get("x-frame-options") == "DENY"
    assert "frame-ancestors 'none'" in (home.headers.get("content-security-policy") or "")
    token_match = _re.search(r'name="fusewall-token"\s+content="([^"]+)"', home.text)
    assert token_match is not None
    token = token_match.group(1)

    # 5. Mutating POST requires valid X-FuseWall-Token
    assert client.post("/api/approvals/evt-0001/decide", json={"approved": True}).status_code == 403
    assert (
        client.post(
            "/api/approvals/evt-0001/decide",
            headers={"X-FuseWall-Token": "wrong-token"},
            json={"approved": True},
        ).status_code
        == 403
    )
    # Valid token passes auth guard (404 because evt-0001 is not pending)
    assert (
        client.post(
            "/api/approvals/evt-0001/decide",
            headers={"X-FuseWall-Token": token},
            json={"approved": True},
        ).status_code
        == 404
    )

    # 6. WebSocket requires valid ?token= query parameter
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws"):
            pass

    with client.websocket_connect(f"/ws?token={token}") as ws:
        snapshot = ws.receive_json()
        assert snapshot["type"] == "snapshot"
