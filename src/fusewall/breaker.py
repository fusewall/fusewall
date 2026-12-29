"""Deterministic loop-detection circuit breaker for MCP tools/call traffic."""

from __future__ import annotations

import json
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Literal

ErrorMode = Literal["jsonrpc", "tool"]


@dataclass(slots=True)
class CircuitBreakerConfig:
    """Policy thresholds controlling consecutive identical tool-call blocking."""

    max_identical_calls: int = 3
    window_seconds: float = 60.0
    error_mode: ErrorMode = "jsonrpc"

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_identical_calls": self.max_identical_calls,
            "window_seconds": self.window_seconds,
            "error_mode": self.error_mode,
        }


@dataclass(slots=True)
class BreakerDecision:
    """Result of evaluating a single incoming JSON-RPC client message."""

    allowed: bool
    consecutive_count: int
    reason: str | None = None
    error_response: dict[str, Any] | None = None


class LoopCircuitBreaker:
    """Detects and blocks repetitive consecutive `tools/call` loops within a sliding window.

    Non-`tools/call` messages (e.g. `ping`, `tools/list`, `initialize`) pass through
    transparently without resetting the active `tools/call` streak.
    """

    def __init__(
        self,
        config: CircuitBreakerConfig | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config or CircuitBreakerConfig()
        self._clock = clock
        self._current_key: tuple[str, str] | None = None
        self._timestamps: deque[float] = deque()

    def check(self, msg: dict[str, Any]) -> BreakerDecision:
        """Evaluate an incoming JSON-RPC message from the MCP client."""
        if msg.get("method") != "tools/call":
            return BreakerDecision(allowed=True, consecutive_count=0)

        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool_name = str(params.get("name", "<unknown>"))
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}

        try:
            canonical_args = json.dumps(
                arguments,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        except TypeError:
            canonical_args = repr(arguments)

        key = (tool_name, canonical_args)
        now = self._clock()

        if key != self._current_key:
            self._current_key = key
            self._timestamps.clear()

        # Drop timestamps outside the sliding window
        cutoff = now - self.config.window_seconds
        while self._timestamps and self._timestamps[0] <= cutoff:
            self._timestamps.popleft()

        self._timestamps.append(now)
        count = len(self._timestamps)

        if count > self.config.max_identical_calls:
            reason = (
                f"FuseWall Circuit Breaker triggered: tool '{tool_name}' called "
                f"{count} consecutive identical times within {self.config.window_seconds:.0f}s "
                f"(limit: {self.config.max_identical_calls}). Change arguments or stop retrying."
            )
            error_response = self._build_error_response(
                rpc_id=msg.get("id"),
                tool_name=tool_name,
                count=count,
                reason=reason,
            )
            return BreakerDecision(
                allowed=False,
                consecutive_count=count,
                reason=reason,
                error_response=error_response,
            )

        return BreakerDecision(allowed=True, consecutive_count=count)

    def _build_error_response(
        self,
        rpc_id: Any,
        tool_name: str,
        count: int,
        reason: str,
    ) -> dict[str, Any]:
        if self.config.error_mode == "tool":
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [{"type": "text", "text": reason}],
                    "isError": True,
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32000,
                "message": reason,
                "data": {
                    "guardrail": "fusewall.circuit_breaker",
                    "tool": tool_name,
                    "consecutive_calls": count,
                    "window_seconds": self.config.window_seconds,
                    "max_identical_calls": self.config.max_identical_calls,
                },
            },
        }
