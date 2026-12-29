"""In-memory telemetry store, token estimator, and WebSocket event broadcaster."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from fusewall.models import TraceEvent


def estimate_tokens(raw: bytes | str) -> int:
    """Fast deterministic token approximation (~4 UTF-8 bytes per token, zero heavy deps)."""
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if not data:
        return 0
    return max(1, (len(data) + 3) // 4)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _rpc_key(rpc_id: Any) -> tuple[str, Any]:
    """Type-tagged dict key so Python never collides `1` with `True` or `'1'`."""
    return (type(rpc_id).__name__, rpc_id)


def _extract_tool_name(msg: dict[str, Any]) -> str | None:
    if msg.get("method") == "tools/call":
        params = msg.get("params")
        if isinstance(params, dict) and "name" in params:
            return str(params["name"])
    return None


class TelemetryStore:
    """Correlates JSON-RPC requests/responses, computes metrics, and fans out live events."""

    def __init__(self, target_command: list[str]) -> None:
        self.session_id: str = uuid.uuid4().hex[:12]
        self.started_at: str = _utc_now_iso()
        self.target_command: list[str] = list(target_command)
        self.events: list[TraceEvent] = []
        self._seq: int = 0
        self._pending: dict[tuple[str, Any], tuple[float, TraceEvent]] = {}
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    def _next_event_id(self) -> str:
        self._seq += 1
        return f"evt-{self._seq:04d}"

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        """Register a bounded subscriber queue so slow UI clients never stall stdio."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(queue)

    def _broadcast(self, payload: dict[str, Any]) -> None:
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(payload)
            except asyncio.QueueFull:
                # Drop oldest entry for lagging browser client rather than blocking proxy
                try:
                    queue.get_nowait()
                    queue.put_nowait(payload)
                except (asyncio.QueueEmpty, asyncio.QueueFull):
                    pass

    def record_client_message(self, msg: dict[str, Any], raw_bytes: bytes) -> TraceEvent:
        """Record an outgoing client->server JSON-RPC request or notification."""
        rpc_id = msg.get("id")
        method = str(msg.get("method", "unknown"))
        tool_name = _extract_tool_name(msg)
        req_tokens = estimate_tokens(raw_bytes)
        is_request = "id" in msg and rpc_id is not None and "method" in msg

        event = TraceEvent(
            event_id=self._next_event_id(),
            timestamp=_utc_now_iso(),
            rpc_id=rpc_id,
            direction="client->server",
            method=method,
            tool_name=tool_name,
            status="PENDING" if is_request else "OK",
            latency_ms=None if is_request else 0.0,
            request_tokens_est=req_tokens,
            response_tokens_est=0,
            total_tokens_est=req_tokens,
            request_payload=msg,
            response_payload=None,
        )
        self.events.append(event)
        if is_request:
            self._pending[_rpc_key(rpc_id)] = (time.monotonic(), event)

        self._broadcast(
            {
                "type": "event_upsert",
                "event": event.to_dict(),
                "stats": self.get_stats(),
            }
        )
        return event

    def record_blocked_request(
        self,
        msg: dict[str, Any],
        raw_req_bytes: bytes,
        error_resp: dict[str, Any],
        raw_resp_bytes: bytes,
        reason: str,
        policy_rule: str | None = None,
    ) -> TraceEvent:
        """Record a request intercepted and blocked locally by policy or circuit breaker."""
        rpc_id = msg.get("id")
        method = str(msg.get("method", "tools/call"))
        tool_name = _extract_tool_name(msg)
        req_tokens = estimate_tokens(raw_req_bytes)
        resp_tokens = estimate_tokens(raw_resp_bytes)

        event = TraceEvent(
            event_id=self._next_event_id(),
            timestamp=_utc_now_iso(),
            rpc_id=rpc_id,
            direction="client->server",
            method=method,
            tool_name=tool_name,
            status="BLOCKED",
            latency_ms=0.1,
            request_tokens_est=req_tokens,
            response_tokens_est=resp_tokens,
            total_tokens_est=req_tokens + resp_tokens,
            request_payload=msg,
            response_payload=error_resp,
            block_reason=reason,
            policy_rule=policy_rule,
        )
        self.events.append(event)
        self._broadcast(
            {
                "type": "event_upsert",
                "event": event.to_dict(),
                "stats": self.get_stats(),
            }
        )
        return event

    def record_approval_request(
        self,
        msg: dict[str, Any],
        raw_req_bytes: bytes,
        rule_name: str,
        reason: str,
    ) -> TraceEvent:
        """Record a tool call paused awaiting Human-in-the-Loop approval in the dashboard."""
        rpc_id = msg.get("id")
        method = str(msg.get("method", "tools/call"))
        tool_name = _extract_tool_name(msg)
        req_tokens = estimate_tokens(raw_req_bytes)

        event = TraceEvent(
            event_id=self._next_event_id(),
            timestamp=_utc_now_iso(),
            rpc_id=rpc_id,
            direction="client->server",
            method=method,
            tool_name=tool_name,
            status="AWAITING_APPROVAL",
            latency_ms=None,
            request_tokens_est=req_tokens,
            response_tokens_est=0,
            total_tokens_est=req_tokens,
            request_payload=msg,
            response_payload=None,
            block_reason=reason,
            policy_rule=rule_name,
            approval_status="PENDING",
        )
        self.events.append(event)
        self._broadcast(
            {
                "type": "event_upsert",
                "event": event.to_dict(),
                "stats": self.get_stats(),
            }
        )
        return event

    def mark_approval_approved(self, event: TraceEvent, msg: dict[str, Any]) -> None:
        """Transition an approved TraceEvent to PENDING and correlate its upcoming server response."""
        rpc_id = msg.get("id")
        is_request = "id" in msg and rpc_id is not None and "method" in msg
        event.status = "PENDING" if is_request else "OK"
        event.approval_status = "APPROVED"
        event.block_reason = None
        if is_request:
            self._pending[_rpc_key(rpc_id)] = (time.monotonic(), event)
        else:
            event.latency_ms = 0.0
        self._broadcast(
            {
                "type": "event_upsert",
                "event": event.to_dict(),
                "stats": self.get_stats(),
            }
        )

    def mark_approval_denied(
        self,
        event: TraceEvent,
        error_resp: dict[str, Any],
        raw_resp_bytes: bytes,
        reason: str,
        decision: Literal["DENIED", "TIMEOUT"],
        latency_ms: float,
    ) -> None:
        """Transition a denied or timed-out TraceEvent to BLOCKED."""
        resp_tokens = estimate_tokens(raw_resp_bytes)
        event.status = "BLOCKED"
        event.approval_status = decision
        event.response_payload = error_resp
        event.response_tokens_est = resp_tokens
        event.total_tokens_est = event.request_tokens_est + resp_tokens
        event.latency_ms = round(latency_ms, 2)
        event.block_reason = reason
        self._broadcast(
            {
                "type": "event_upsert",
                "event": event.to_dict(),
                "stats": self.get_stats(),
            }
        )

    def record_server_message(
        self,
        msg: dict[str, Any],
        raw_bytes: bytes,
        redactions: list[str] | None = None,
    ) -> TraceEvent:
        """Correlate a server->client JSON-RPC response or record a server notification."""
        resp_tokens = estimate_tokens(raw_bytes)
        rpc_id = msg.get("id")
        is_response = "id" in msg and rpc_id is not None and "method" not in msg
        redaction_list = list(redactions or [])

        if is_response:
            pending_entry = self._pending.pop(_rpc_key(rpc_id), None)
            if pending_entry is not None:
                start_mono, event = pending_entry
                event.latency_ms = round((time.monotonic() - start_mono) * 1000.0, 2)
                event.response_payload = msg
                event.response_tokens_est = resp_tokens
                event.total_tokens_est = event.request_tokens_est + resp_tokens
                event.redactions = redaction_list

                result_obj = msg.get("result")
                is_tool_error = isinstance(result_obj, dict) and result_obj.get("isError") is True
                event.status = "ERROR" if ("error" in msg or is_tool_error) else "OK"

                self._broadcast(
                    {
                        "type": "event_upsert",
                        "event": event.to_dict(),
                        "stats": self.get_stats(),
                    }
                )
                return event

        # Server-initiated notification or unmatched response
        event = TraceEvent(
            event_id=self._next_event_id(),
            timestamp=_utc_now_iso(),
            rpc_id=rpc_id,
            direction="server->client",
            method=str(msg.get("method", "response")),
            tool_name=None,
            status="ERROR" if "error" in msg else "OK",
            latency_ms=0.0,
            request_tokens_est=0,
            response_tokens_est=resp_tokens,
            total_tokens_est=resp_tokens,
            request_payload=None,
            response_payload=msg,
            redactions=redaction_list,
        )
        self.events.append(event)
        self._broadcast(
            {
                "type": "event_upsert",
                "event": event.to_dict(),
                "stats": self.get_stats(),
            }
        )
        return event

    def get_stats(self) -> dict[str, Any]:
        """Compute live summary metrics for the dashboard header and audit log."""
        ok_count = 0
        error_count = 0
        blocked_count = 0
        pending_count = 0
        awaiting_approval_count = 0
        redacted_count = 0
        redacted_events_count = 0
        total_tokens = 0
        latencies: list[float] = []

        for evt in self.events:
            total_tokens += evt.total_tokens_est
            if evt.redactions:
                redacted_events_count += 1
                redacted_count += len(evt.redactions)
            if evt.status == "OK":
                ok_count += 1
            elif evt.status == "ERROR":
                error_count += 1
            elif evt.status == "BLOCKED":
                blocked_count += 1
            elif evt.status == "PENDING":
                pending_count += 1
            elif evt.status == "AWAITING_APPROVAL":
                awaiting_approval_count += 1

            if evt.latency_ms is not None and evt.status not in ("PENDING", "AWAITING_APPROVAL"):
                latencies.append(evt.latency_ms)

        avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
        return {
            "total_events": len(self.events),
            "ok_count": ok_count,
            "error_count": error_count,
            "blocked_count": blocked_count,
            "pending_count": pending_count,
            "awaiting_approval_count": awaiting_approval_count,
            "redacted_count": redacted_count,
            "redacted_events_count": redacted_events_count,
            "avg_latency_ms": avg_latency,
            "total_tokens_est": total_tokens,
            "breaker_tripped": blocked_count > 0,
        }

    def export_audit_log(
        self,
        policy: dict[str, Any] | None = None,
        signing_key: str | None = None,
    ) -> dict[str, Any]:
        """Export cryptographically sealed compliance audit JSON (SHA-256 / HMAC-SHA256)."""
        core: dict[str, Any] = {
            "schema_version": "1.1",
            "product": "FuseWall",
            "session_id": self.session_id,
            "started_at": self.started_at,
            "exported_at": _utc_now_iso(),
            "target_command": self.target_command,
            "policy": policy or {},
            "summary": self.get_stats(),
            "events": [evt.to_dict() for evt in self.events],
        }
        canonical_bytes = json.dumps(
            core,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        sha256_hex = hashlib.sha256(canonical_bytes).hexdigest()

        key = signing_key if signing_key is not None else os.environ.get("FUSEWALL_SIGNING_KEY")
        hmac_hex: str | None = None
        if key:
            hmac_hex = hmac.new(key.encode("utf-8"), canonical_bytes, hashlib.sha256).hexdigest()

        core["integrity"] = {
            "algorithm": "HMAC-SHA256" if hmac_hex else "SHA-256",
            "canonical_json_sha256": sha256_hex,
            "hmac_sha256": hmac_hex,
            "standards": ["SOC2-CC6.1", "ISO27001-A.8.15", "EU-AI-ACT-Art12"],
        }
        return core


def verify_audit_log(payload: dict[str, Any], signing_key: str | None = None) -> bool:
    """Verify the SHA-256 (and optional HMAC-SHA256) integrity seal of an exported FuseWall log."""
    integrity = payload.get("integrity")
    if not isinstance(integrity, dict):
        return False

    expected_sha = integrity.get("canonical_json_sha256")
    if not isinstance(expected_sha, str) or len(expected_sha) != 64:
        return False

    core = {k: v for k, v in payload.items() if k != "integrity"}
    canonical_bytes = json.dumps(
        core,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    actual_sha = hashlib.sha256(canonical_bytes).hexdigest()
    if not hmac.compare_digest(actual_sha, expected_sha):
        return False

    expected_hmac = integrity.get("hmac_sha256")
    key = signing_key if signing_key is not None else os.environ.get("FUSEWALL_SIGNING_KEY")
    if expected_hmac is not None:
        if not key or not isinstance(expected_hmac, str):
            return False
        actual_hmac = hmac.new(key.encode("utf-8"), canonical_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(actual_hmac, expected_hmac):
            return False
    elif signing_key:
        # Caller explicitly required HMAC verification with a key, but report wasn't HMAC-signed
        return False

    return True


def _sanitize_home_path(text: str) -> str:
    """Replace `/home/<user>` or `/Users/<user>` with `~` in rendered reports."""
    import re

    return re.sub(r"/(?:home|Users)/[^/\s]+", "~", text)


def render_compliance_report_html(audit_payload: dict[str, Any]) -> str:
    """Render an XSS-safe, print-to-PDF ready Compliance Audit Certificate HTML page."""
    esc = html.escape
    session_id = esc(str(audit_payload.get("session_id", "unknown")))
    started_at = esc(str(audit_payload.get("started_at", "")))
    exported_at = esc(str(audit_payload.get("exported_at", "")))
    raw_cmd = " ".join(str(x) for x in (audit_payload.get("target_command") or []))
    safe_cmd = esc(_sanitize_home_path(raw_cmd))

    summary = audit_payload.get("summary") or {}
    integrity = audit_payload.get("integrity") or {}
    sha_digest = esc(str(integrity.get("canonical_json_sha256", "")))
    algo = esc(str(integrity.get("algorithm", "SHA-256")))
    hmac_digest = integrity.get("hmac_sha256")
    standards = ", ".join(esc(str(s)) for s in (integrity.get("standards") or []))

    rows_html: list[str] = []
    for evt in audit_payload.get("events") or []:
        ts = esc(str(evt.get("timestamp", "")))
        tool = esc(str(evt.get("tool_name") or evt.get("method") or ""))
        status = esc(str(evt.get("status", "")))
        lat = evt.get("latency_ms")
        lat_str = f"{lat} ms" if lat is not None else "—"
        notes: list[str] = []
        if evt.get("policy_rule"):
            notes.append(f"Rule: {evt['policy_rule']}")
        if evt.get("approval_status"):
            notes.append(f"Approval: {evt['approval_status']}")
        if evt.get("redactions"):
            notes.append(f"DLP redacted ({len(evt['redactions'])}): {', '.join(str(r) for r in evt['redactions'])}")
        if evt.get("block_reason"):
            notes.append(str(evt["block_reason"]))
        note_text = esc(" | ".join(notes)) if notes else "—"
        rows_html.append(
            f"<tr>"
            f"<td class='mono'>{ts}</td>"
            f"<td class='mono'><strong>{tool}</strong></td>"
            f"<td class='mono status-{status.lower()}'>{status}</td>"
            f"<td class='mono right'>{esc(lat_str)}</td>"
            f"<td>{note_text}</td>"
            f"</tr>"
        )

    table_body = "\n".join(rows_html) if rows_html else "<tr><td colspan='5'>No events recorded in session.</td></tr>"
    hmac_row = (
        f"<div><strong>HMAC-SHA256:</strong> <span class='mono'>{esc(str(hmac_digest))}</span></div>"
        if hmac_digest
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FuseWall Compliance Audit Report — {session_id}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; color: #111827; background: #F9FAFB; margin: 0; padding: 24px; }}
    .sheet {{ max-width: 960px; margin: 0 auto; background: #FFFFFF; border: 1px solid #E5E7EB; border-radius: 10px; padding: 32px; }}
    .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #111827; padding-bottom: 16px; margin-bottom: 20px; gap: 16px; }}
    h1 {{ margin: 0; font-size: 22px; }}
    .meta {{ font-size: 12px; color: #4B5563; margin-top: 6px; line-height: 1.5; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
    .print-btn {{ background: #111827; color: #FFFFFF; border: none; border-radius: 6px; padding: 9px 16px; font-size: 13px; font-weight: 600; cursor: pointer; }}
    .kpis {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 20px; }}
    .kpi {{ border: 1px solid #E5E7EB; border-radius: 8px; padding: 10px 12px; background: #F9FAFB; }}
    .kpi-label {{ font-size: 11px; text-transform: uppercase; color: #6B7280; }}
    .kpi-val {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
    .seal {{ border: 1px solid #10B981; background: #ECFDF5; border-radius: 8px; padding: 12px 14px; margin-bottom: 22px; font-size: 12px; line-height: 1.6; word-break: break-all; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    th, td {{ text-align: left; border-bottom: 1px solid #E5E7EB; padding: 8px 10px; vertical-align: top; }}
    th {{ background: #F3F4F6; text-transform: uppercase; font-size: 11px; color: #374151; }}
    .right {{ text-align: right; }}
    .status-ok {{ color: #059669; font-weight: 700; }}
    .status-blocked {{ color: #DC2626; font-weight: 700; }}
    .status-error {{ color: #D97706; font-weight: 700; }}
    .status-awaiting_approval {{ color: #B45309; font-weight: 700; }}
    @media print {{
      body {{ background: #FFFFFF; padding: 0; }}
      .sheet {{ border: none; padding: 0; }}
      .print-btn {{ display: none; }}
    }}
  </style>
</head>
<body>
  <div class="sheet">
    <div class="header">
      <div>
        <h1>FuseWall — MCP Runtime Compliance Audit Report</h1>
        <div class="meta">
          <div><strong>Session ID:</strong> <span class="mono">{session_id}</span> &nbsp;|&nbsp; <strong>Standards:</strong> {standards}</div>
          <div><strong>Started:</strong> {started_at} &nbsp;|&nbsp; <strong>Exported:</strong> {exported_at}</div>
          <div><strong>Target:</strong> <span class="mono">{safe_cmd}</span></div>
        </div>
      </div>
      <button class="print-btn" type="button" onclick="window.print()">Print / Save PDF</button>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="kpi-label">Total Events</div><div class="kpi-val">{int(summary.get('total_events', 0))}</div></div>
      <div class="kpi"><div class="kpi-label">Allowed (OK)</div><div class="kpi-val">{int(summary.get('ok_count', 0))}</div></div>
      <div class="kpi"><div class="kpi-label">Blocked</div><div class="kpi-val">{int(summary.get('blocked_count', 0))}</div></div>
      <div class="kpi"><div class="kpi-label">Secrets Redacted</div><div class="kpi-val">{int(summary.get('redacted_count', 0))}</div></div>
      <div class="kpi"><div class="kpi-label">Est. Tokens</div><div class="kpi-val">{int(summary.get('total_tokens_est', 0))}</div></div>
    </div>

    <div class="seal">
      <div><strong>Cryptographic Integrity Seal ({algo})</strong></div>
      <div><strong>Canonical JSON SHA-256:</strong> <span class="mono">{sha_digest}</span></div>
      {hmac_row}
      <div>Verify exported JSON with: <span class="mono">fusewall --verify-audit fusewall-audit-{session_id}.json</span></div>
    </div>

    <table>
      <thead>
        <tr>
          <th>Timestamp (UTC)</th>
          <th>Tool / Method</th>
          <th>Status</th>
          <th class="right">Latency</th>
          <th>Security &amp; Audit Notes</th>
        </tr>
      </thead>
      <tbody>
        {table_body}
      </tbody>
    </table>
  </div>
</body>
</html>"""
