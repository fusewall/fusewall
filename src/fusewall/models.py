"""Typed telemetry and audit event models for FuseWall."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

EventStatus = Literal["PENDING", "AWAITING_APPROVAL", "OK", "ERROR", "BLOCKED"]
ApprovalStatus = Literal["PENDING", "APPROVED", "DENIED", "TIMEOUT"]
Direction = Literal["client->server", "server->client"]


@dataclass(slots=True)
class TraceEvent:
    """Single JSON-RPC interaction or notification captured on the MCP stdio pipe."""

    event_id: str
    timestamp: str
    rpc_id: int | str | None
    direction: Direction
    method: str
    tool_name: str | None
    status: EventStatus
    latency_ms: float | None
    request_tokens_est: int
    response_tokens_est: int
    total_tokens_est: int
    request_payload: Any = None
    response_payload: Any = None
    block_reason: str | None = None
    redactions: list[str] = field(default_factory=list)
    policy_rule: str | None = None
    approval_status: ApprovalStatus | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation suitable for WebSocket & audit logs."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "rpc_id": self.rpc_id,
            "direction": self.direction,
            "method": self.method,
            "tool_name": self.tool_name,
            "status": self.status,
            "latency_ms": self.latency_ms,
            "request_tokens_est": self.request_tokens_est,
            "response_tokens_est": self.response_tokens_est,
            "total_tokens_est": self.total_tokens_est,
            "request_payload": self.request_payload,
            "response_payload": self.response_payload,
            "block_reason": self.block_reason,
            "redactions": self.redactions,
            "policy_rule": self.policy_rule,
            "approval_status": self.approval_status,
        }
