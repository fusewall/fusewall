"""Polar.sh Customer Portal license key validation and 7-day offline cache for FuseWall Pro/Team."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

LicenseTier = Literal["community", "pro", "team"]
LicenseSource = Literal["none", "cache", "polar_api"]

# Public Polar.sh organization UUID & checkout URL (no secret tokens in public CLI).
DEFAULT_POLAR_ORG_ID = "86b5eab5-21cb-42ec-90b3-4726dc398764"
POLAR_VALIDATE_URL = "https://api.polar.sh/v1/customer-portal/license-keys/validate"
DEFAULT_UPGRADE_URL = "https://buy.polar.sh/polar_cl_jJQ6NE4Fsl4vMxUpaPyyBxmuG5H3G58cBnExM3eGLpj"
CACHE_TTL_SECONDS = 7 * 86400


@dataclass(slots=True)
class LicenseStatus:
    """Evaluated FuseWall license state."""

    active: bool
    tier: LicenseTier = "community"
    display_key: str | None = None
    expires_at: str | None = None
    source: LicenseSource = "none"
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "tier": self.tier,
            "display_key": self.display_key,
            "expires_at": self.expires_at,
            "source": self.source,
            "error": self.error,
        }


def get_polar_org_id() -> str:
    return (os.environ.get("FUSEWALL_POLAR_ORG_ID") or DEFAULT_POLAR_ORG_ID).strip()


def get_polar_validate_url() -> str:
    return (os.environ.get("FUSEWALL_POLAR_API_URL") or POLAR_VALIDATE_URL).strip()


def _license_cache_path() -> Path:
    override = os.environ.get("FUSEWALL_LICENSE_CACHE")
    if override:
        return Path(override)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".config")
    return base / "fusewall" / "license.json"


def _infer_tier(key: str | None, display_key: str | None) -> LicenseTier:
    probe = (key or display_key or "").strip().upper()
    if probe.startswith("FW_TEAM"):
        return "team"
    return "pro"


def _mask_key(key: str) -> str:
    clean = key.strip()
    if len(clean) <= 10:
        return "***"
    return f"{clean[:7]}...{clean[-4:]}"


def _is_expired(expires_at: str | None) -> bool:
    if not expires_at:
        return False
    try:
        iso = expires_at.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt <= datetime.now(timezone.utc)
    except ValueError:
        return False


def _save_cache(
    *,
    key: str,
    display_key: str,
    tier: LicenseTier,
    expires_at: str | None,
    organization_id: str,
) -> None:
    path = _license_cache_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "key": key.strip(),
            "display_key": display_key,
            "tier": tier,
            "expires_at": expires_at,
            "organization_id": organization_id,
            "validated_at_unix": time.time(),
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError:
        # Never crash CLI if filesystem config path is read-only
        pass


def _read_cache() -> dict[str, Any] | None:
    path = _license_cache_path()
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def validate_license_online(
    key: str,
    organization_id: str | None = None,
    timeout: float = 5.0,
) -> LicenseStatus:
    """Validate a Polar.sh license key against the public Customer Portal API."""
    clean_key = key.strip()
    if not clean_key:
        return LicenseStatus(active=False, tier="community", error="Empty license key.")

    org_id = (organization_id or get_polar_org_id()).strip()
    url = get_polar_validate_url()
    body = json.dumps({"key": clean_key, "organization_id": org_id}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "FuseWall-CLI/0.4.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            data = json.loads(raw)
    except urllib.error.HTTPError as exc:
        return LicenseStatus(
            active=False,
            tier="community",
            error=f"License validation rejected by Polar (HTTP {exc.code}).",
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return LicenseStatus(
            active=False,
            tier="community",
            error=f"Network error contacting Polar license server: {exc}",
        )
    except Exception as exc:
        return LicenseStatus(
            active=False,
            tier="community",
            error=f"Unexpected license validation error: {exc}",
        )

    status_val = str(data.get("status", "")).lower()
    expires_at = data.get("expires_at")
    display_key = str(data.get("display_key") or _mask_key(clean_key))

    if status_val != "granted":
        return LicenseStatus(
            active=False,
            tier="community",
            display_key=display_key,
            error=f"License key status is '{status_val or 'invalid'}' (must be 'granted').",
        )

    if _is_expired(expires_at):
        return LicenseStatus(
            active=False,
            tier="community",
            display_key=display_key,
            expires_at=expires_at,
            error="License key has expired.",
        )

    tier = _infer_tier(clean_key, display_key)
    _save_cache(
        key=clean_key,
        display_key=display_key,
        tier=tier,
        expires_at=expires_at,
        organization_id=org_id,
    )
    return LicenseStatus(
        active=True,
        tier=tier,
        display_key=display_key,
        expires_at=expires_at,
        source="polar_api",
    )


def get_current_license_status(explicit_key: str | None = None) -> LicenseStatus:
    """Return active license status from 7-day local cache (<0.1ms) or Polar API."""
    env_key = (explicit_key or os.environ.get("FUSEWALL_LICENSE_KEY") or "").strip()
    cached = _read_cache()
    now = time.time()

    if cached:
        cached_key = str(cached.get("key") or "").strip()
        cached_tier: LicenseTier = "team" if cached.get("tier") == "team" else "pro"
        cached_display = str(cached.get("display_key") or _mask_key(cached_key))
        cached_expires = cached.get("expires_at")
        validated_at = float(cached.get("validated_at_unix") or 0.0)
        key_matches = (not env_key) or (env_key == cached_key)

        if key_matches and cached_key and not _is_expired(cached_expires):
            if (now - validated_at) < CACHE_TTL_SECONDS:
                return LicenseStatus(
                    active=True,
                    tier=cached_tier,
                    display_key=cached_display,
                    expires_at=cached_expires,
                    source="cache",
                )
            # Cache TTL expired: attempt quick online refresh, fall back gracefully if offline
            refreshed = validate_license_online(cached_key, timeout=2.5)
            if refreshed.active:
                return refreshed
            if refreshed.error and refreshed.error.startswith("Network error"):
                return LicenseStatus(
                    active=True,
                    tier=cached_tier,
                    display_key=cached_display,
                    expires_at=cached_expires,
                    source="cache",
                )
            return refreshed

    if env_key:
        return validate_license_online(env_key, timeout=5.0)

    return LicenseStatus(active=False, tier="community", source="none")
