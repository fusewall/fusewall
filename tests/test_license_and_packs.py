"""Tests for Polar.sh license validation, 7-day offline cache, and Enterprise Policy Packs."""

from __future__ import annotations

import json
import time
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from fusewall.cli import main as cli_main
from fusewall.dlp import DLPScanner
from fusewall.license import (
    CACHE_TTL_SECONDS,
    get_current_license_status,
    validate_license_online,
)
from fusewall.packs import ENTERPRISE_PACKS, load_enterprise_pack


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


def test_polar_license_validation_caches_for_7_days_and_supports_offline_grace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_file = tmp_path / "license.json"
    monkeypatch.setenv("FUSEWALL_LICENSE_CACHE", str(cache_file))
    monkeypatch.delenv("FUSEWALL_LICENSE_KEY", raising=False)

    fake_polar_ok = {
        "status": "granted",
        "display_key": "FW_PRO_...9999",
        "expires_at": None,
    }
    with patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(fake_polar_ok)) as mock_open:
        status = validate_license_online("FW_PRO_12345678909999", organization_id="org-test-uuid")
        assert status.active is True
        assert status.tier == "pro"
        assert status.display_key == "FW_PRO_...9999"
        assert status.source == "polar_api"
        assert mock_open.call_count == 1
        assert cache_file.is_file()

    # Subsequent call must hit local cache without calling network
    with patch("urllib.request.urlopen") as mock_open:
        cached_status = get_current_license_status()
        assert cached_status.active is True
        assert cached_status.tier == "pro"
        assert cached_status.source == "cache"
        assert mock_open.call_count == 0

    # Expire cache TTL and simulate offline laptop -> graceful cached fallback
    raw = json.loads(cache_file.read_text(encoding="utf-8"))
    raw["validated_at_unix"] = time.time() - (CACHE_TTL_SECONDS + 120)
    cache_file.write_text(json.dumps(raw), encoding="utf-8")

    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
        offline_status = get_current_license_status()
        assert offline_status.active is True
        assert offline_status.source == "cache"


def test_policy_pack_runs_free_without_license_and_optional_license_helpers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_file = tmp_path / "license.json"
    monkeypatch.setenv("FUSEWALL_LICENSE_CACHE", str(cache_file))
    monkeypatch.delenv("FUSEWALL_LICENSE_KEY", raising=False)

    def _close_coro(coro: Any) -> int:
        coro.close()
        return 0

    # --policy-pack runs freely under MIT without any license key
    with patch("fusewall.cli.asyncio.run", side_effect=_close_coro) as mock_run:
        rc = cli_main(["--policy-pack", "sql-prod", "--no-dashboard", "--", "python3", "dummy.py"])
        assert rc == 0
        assert mock_run.call_count == 1

    # --list-packs and --license-status succeed cleanly under MIT
    assert cli_main(["--list-packs"]) == 0
    assert cli_main(["--license-status"]) == 0

    # Revoked key fails activation
    revoked_resp = {"status": "revoked", "display_key": "FW_PRO_...0000", "expires_at": None}
    with patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(revoked_resp)):
        assert cli_main(["--activate-license", "FW_PRO_REVOKED_0000"]) == 1

    # Team key activates cleanly and reports status 0
    team_resp = {"status": "granted", "display_key": "FW_TEAM_...7777", "expires_at": None}
    with patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(team_resp)):
        assert cli_main(["--activate-license", "FW_TEAM_ACTIVE_7777"]) == 0
    assert cli_main(["--license-status"]) == 0
    assert get_current_license_status().tier == "team"


def test_all_four_enterprise_policy_packs_load_and_enforce_rules() -> None:
    assert set(ENTERPRISE_PACKS.keys()) == {"sql-prod", "pci-hipaa", "k8s-terraform", "workstation-strict"}

    # 1. sql-prod
    sql_bundle = load_enterprise_pack("sql-prod")
    assert sql_bundle.engine.evaluate(
        {"method": "tools/call", "params": {"name": "db", "arguments": {"sql": "TRUNCATE TABLE payments;"}}}
    ).action == "block"
    assert sql_bundle.engine.evaluate(
        {"method": "tools/call", "params": {"name": "db", "arguments": {"sql": "DELETE FROM sessions WHERE id=1;"}}}
    ).action == "approve"

    # 2. pci-hipaa custom DLP redacts Visa PAN & GCP key
    pci_bundle = load_enterprise_pack("pci-hipaa")
    scanner = DLPScanner.with_custom_rules(pci_bundle.dlp_custom_rules)
    sanitized, findings = scanner.redact_payload(
        {"text": "card=4111111111111111 ssn=123-45-6789 gcp=AIzaSyDummyKey1234567890123456789012345"}
    )
    assert "CREDIT_CARD_PAN" in findings
    assert "US_SSN" in findings
    assert "GCP_API_KEY" in findings
    assert "4111111111111111" not in sanitized["text"]

    # 3. k8s-terraform
    k8s_bundle = load_enterprise_pack("k8s-terraform")
    assert k8s_bundle.engine.evaluate(
        {"method": "tools/call", "params": {"name": "sh", "arguments": {"cmd": "terraform destroy -auto-approve"}}}
    ).action == "block"
    assert k8s_bundle.engine.evaluate(
        {"method": "tools/call", "params": {"name": "sh", "arguments": {"cmd": "kubectl get secret prod-db"}}}
    ).action == "approve"

    # 4. workstation-strict
    ws_bundle = load_enterprise_pack("workstation-strict")
    assert ws_bundle.engine.evaluate(
        {"method": "tools/call", "params": {"name": "read", "arguments": {"path": "~/.aws/credentials"}}}
    ).action == "block"
    assert ws_bundle.engine.evaluate(
        {"method": "tools/call", "params": {"name": "bash", "arguments": {"cmd": "ls -la"}}}
    ).action == "approve"
