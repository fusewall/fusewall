"""In-memory telemetry store, token estimator, and WebSocket event broadcaster."""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime, timezone
from typing import Any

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
    ) -> TraceEvent:
        """Record a request intercepted and blocked locally by the circuit breaker."""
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

            if evt.latency_ms is not None and evt.status != "PENDING":
                latencies.append(evt.latency_ms)

        avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
        return {
            "total_events": len(self.events),
            "ok_count": ok_count,
            "error_count": error_count,
            "blocked_count": blocked_count,
            "pending_count": pending_count,
            "redacted_count": redacted_count,
            "redacted_events_count": redacted_events_count,
            "avg_latency_ms": avg_latency,
            "total_tokens_est": total_tokens,
            "breaker_tripped": blocked_count > 0,
        }

    def export_audit_log(self, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        """Export full compliance-ready session audit JSON."""
        return {
            "schema_version": "1.0",
            "product": "FuseWall",
            "session_id": self.session_id,
            "started_at": self.started_at,
            "exported_at": _utc_now_iso(),
            "target_command": self.target_command,
            "policy": policy or {},
            "summary": self.get_stats(),
            "events": [evt.to_dict() for evt in self.events],
        }
