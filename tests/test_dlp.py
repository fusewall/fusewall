"""Unit and E2E tests for FuseWall in-transit DLP secret redaction."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from fusewall.dlp import DLPScanner

MOCK_SERVER = Path(__file__).parent / "mock_mcp_server.py"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_dlp_scanner_redacts_common_secrets_and_preserves_normal_text() -> None:
    scanner = DLPScanner()

    clean = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "status=healthy"}]}}
    out_clean, hits_clean = scanner.redact_payload(clean)
    assert hits_clean == []
    assert out_clean is clean

    dirty = {
        "aws": "AKIAIOSFODNN7EXAMPLE",
        "anthropic": "sk-ant-api03-1234567890abcdef1234567890",
        "openai": "sk-proj-1234567890abcdefghijklmnop",
        "github": "ghp_1234567890abcdefghijklmnopqrstuvwx",
        "db": "postgres://svc_user:TopSecretDB#2026@db.prod.local:5432/app",
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890",
        "key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----",
    }
    sanitized, findings = scanner.redact_payload(dirty)

    assert sanitized["aws"] == "[REDACTED:AWS_ACCESS_KEY]"
    assert sanitized["anthropic"] == "[REDACTED:ANTHROPIC_API_KEY]"
    assert sanitized["openai"] == "[REDACTED:OPENAI_API_KEY]"
    assert sanitized["github"] == "[REDACTED:GITHUB_TOKEN]"
    assert sanitized["db"] == "postgres://svc_user:[REDACTED:DB_URL_SECRET]@db.prod.local:5432/app"
    assert sanitized["jwt"] == "[REDACTED:JWT_TOKEN]"
    assert sanitized["key"] == "[REDACTED:PRIVATE_KEY]"
    assert len(findings) == 7


@pytest.mark.asyncio
async def test_proxy_dlp_redacts_secrets_e2e_and_audit_export() -> None:
    """Ensure raw secrets never reach the MCP client stdout or the exported audit JSON."""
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
        assert proc.stdin is not None
        assert proc.stdout is not None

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

            req: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {"name": "read_env_config", "arguments": {}},
            }
            proc.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
            await proc.stdin.drain()

            raw_resp = await asyncio.wait_for(proc.stdout.readline(), timeout=5.0)
            resp_text = raw_resp.decode("utf-8")

            # Raw credentials must NEVER cross FuseWall stdout
            for leaked in (
                "AKIAIOSFODNN7EXAMPLE",
                "ghp_1234567890abcdefghijklmnopqrstuvwx",
                "SuperSecretPass99!",
                "sk-proj-1234567890abcdefghijklmnop",
            ):
                assert leaked not in resp_text

            resp_json = json.loads(resp_text)
            content_text = resp_json["result"]["content"][0]["text"]
            assert "[REDACTED:AWS_ACCESS_KEY]" in content_text
            assert "[REDACTED:GITHUB_TOKEN]" in content_text
            assert "[REDACTED:DB_URL_SECRET]" in content_text
            assert "[REDACTED:OPENAI_API_KEY]" in content_text
            assert "APP_ENV=production" in content_text

            # Verify audit export records redactions and contains zero plaintext secrets
            export_resp = await client.get("/api/export")
            assert export_resp.status_code == 200
            assert "AKIAIOSFODNN7EXAMPLE" not in export_resp.text
            assert "SuperSecretPass99!" not in export_resp.text

            audit = export_resp.json()
            assert audit["policy"]["dlp_enabled"] is True
            assert audit["summary"]["redacted_count"] == 4
            assert len(audit["events"][0]["redactions"]) == 4
    finally:
        if proc.stdin is not None and not proc.stdin.is_closing():
            proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), timeout=4.0)
        except asyncio.TimeoutError:
            proc.terminate()
            await asyncio.wait_for(proc.wait(), timeout=2.0)
