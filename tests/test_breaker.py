"""Unit tests for the FuseWall LoopCircuitBreaker."""

from __future__ import annotations

from fusewall.breaker import CircuitBreakerConfig, LoopCircuitBreaker


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _tool_call(rpc_id: int, name: str, arguments: dict) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def test_blocks_fourth_identical_consecutive_call() -> None:
    clock = FakeClock()
    breaker = LoopCircuitBreaker(CircuitBreakerConfig(max_identical_calls=3, window_seconds=60.0), clock=clock)

    for i in range(1, 4):
        decision = breaker.check(_tool_call(i, "search_docs", {"q": "invoice"}))
        assert decision.allowed is True
        assert decision.consecutive_count == i

    blocked = breaker.check(_tool_call(4, "search_docs", {"q": "invoice"}))
    assert blocked.allowed is False
    assert blocked.consecutive_count == 4
    assert blocked.error_response is not None
    assert blocked.error_response["id"] == 4
    assert blocked.error_response["error"]["code"] == -32000
    assert "Circuit Breaker" in blocked.error_response["error"]["message"]


def test_canonical_json_key_order_treated_as_identical() -> None:
    clock = FakeClock()
    breaker = LoopCircuitBreaker(CircuitBreakerConfig(max_identical_calls=3, window_seconds=60.0), clock=clock)

    assert breaker.check(_tool_call(1, "query", {"a": 1, "b": 2})).allowed is True
    assert breaker.check(_tool_call(2, "query", {"b": 2, "a": 1})).allowed is True
    assert breaker.check(_tool_call(3, "query", {"a": 1, "b": 2})).allowed is True
    fourth = breaker.check(_tool_call(4, "query", {"b": 2, "a": 1}))
    assert fourth.allowed is False


def test_different_tool_or_arguments_resets_consecutive_streak() -> None:
    clock = FakeClock()
    breaker = LoopCircuitBreaker(CircuitBreakerConfig(max_identical_calls=3, window_seconds=60.0), clock=clock)

    for i in range(1, 4):
        assert breaker.check(_tool_call(i, "read_file", {"path": "/etc/hosts"})).allowed is True

    # Different argument resets the streak
    assert breaker.check(_tool_call(4, "read_file", {"path": "/tmp/a.txt"})).allowed is True
    # Returning to original call starts back at 1
    decision = breaker.check(_tool_call(5, "read_file", {"path": "/etc/hosts"}))
    assert decision.allowed is True
    assert decision.consecutive_count == 1


def test_sliding_window_expiration_allows_calls_again() -> None:
    clock = FakeClock()
    breaker = LoopCircuitBreaker(CircuitBreakerConfig(max_identical_calls=3, window_seconds=60.0), clock=clock)

    assert breaker.check(_tool_call(1, "fetch", {"id": 42})).allowed is True
    clock.advance(10.0)
    assert breaker.check(_tool_call(2, "fetch", {"id": 42})).allowed is True
    clock.advance(10.0)
    assert breaker.check(_tool_call(3, "fetch", {"id": 42})).allowed is True

    # Advance 45s -> call #1 (at t=0) is now 65s old and expires from the 60s window.
    clock.advance(45.0)
    decision = breaker.check(_tool_call(4, "fetch", {"id": 42}))
    assert decision.allowed is True
    assert decision.consecutive_count == 3


def test_non_tool_calls_pass_through_without_breaking_loop_detection() -> None:
    clock = FakeClock()
    breaker = LoopCircuitBreaker(CircuitBreakerConfig(max_identical_calls=3, window_seconds=60.0), clock=clock)

    assert breaker.check(_tool_call(1, "query", {"x": 1})).allowed is True
    assert breaker.check({"jsonrpc": "2.0", "id": 99, "method": "ping"}).allowed is True
    assert breaker.check(_tool_call(2, "query", {"x": 1})).allowed is True
    assert breaker.check({"jsonrpc": "2.0", "id": 100, "method": "tools/list"}).allowed is True
    assert breaker.check(_tool_call(3, "query", {"x": 1})).allowed is True

    fourth = breaker.check(_tool_call(4, "query", {"x": 1}))
    assert fourth.allowed is False
