"""Non-blocking asyncio stdio proxy for transparent MCP JSON-RPC 2.0 interception."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import time
from typing import Any, BinaryIO

from fusewall.breaker import LoopCircuitBreaker
from fusewall.dlp import DLPScanner
from fusewall.policy import ApprovalManager, PolicyEngine
from fusewall.telemetry import TelemetryStore

logger = logging.getLogger("fusewall.proxy")

# 16 MB line buffer prevents asyncio.LimitOverrunError on large MCP payloads (default is 64 KB).
STREAM_LIMIT = 16 * 1024 * 1024


class StdioProxy:
    """Bridges client stdin/stdout to a child MCP server subprocess with zero payload mutation."""

    def __init__(
        self,
        target_command: list[str],
        telemetry: TelemetryStore,
        breaker: LoopCircuitBreaker,
        dlp: DLPScanner | None = None,
        policy: PolicyEngine | None = None,
        approvals: ApprovalManager | None = None,
        client_stdin: BinaryIO | None = None,
        client_stdout: BinaryIO | None = None,
        client_stderr: BinaryIO | None = None,
    ) -> None:
        if not target_command:
            raise ValueError("target_command must contain at least one executable argument.")
        self.target_command = target_command
        self.telemetry = telemetry
        self.breaker = breaker
        self.dlp = dlp
        self.policy = policy
        self.approvals = approvals
        self._client_stdin = client_stdin or sys.stdin.buffer
        self._client_stdout = client_stdout or sys.stdout.buffer
        self._client_stderr = client_stderr or sys.stderr.buffer
        self._client_write_lock = asyncio.Lock()

    async def _write_to_client(self, data: bytes) -> None:
        async with self._client_write_lock:
            self._client_stdout.write(data)
            self._client_stdout.flush()

    async def _open_client_reader(self) -> tuple[asyncio.StreamReader, asyncio.Task[None] | None]:
        """Create an async StreamReader over client stdin, with thread fallback for regular files."""
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=STREAM_LIMIT)
        protocol = asyncio.StreamReaderProtocol(reader)

        try:
            await loop.connect_read_pipe(lambda: protocol, self._client_stdin)
            return reader, None
        except (OSError, PermissionError, ValueError, NotImplementedError):
            # Fallback when stdin is redirected from a regular file or non-selectable fd.
            async def _thread_feeder() -> None:
                try:
                    while True:
                        line = await asyncio.to_thread(self._client_stdin.readline)
                        if not line:
                            break
                        reader.feed_data(line)
                finally:
                    reader.feed_eof()

            feeder_task = asyncio.create_task(_thread_feeder(), name="fusewall-stdin-feeder")
            return reader, feeder_task

    async def _pump_client_to_server(
        self,
        client_reader: asyncio.StreamReader,
        server_stdin: asyncio.StreamWriter,
    ) -> None:
        try:
            while True:
                raw_line = await client_reader.readline()
                if not raw_line:
                    break

                stripped = raw_line.strip()
                if not stripped:
                    # Preserve empty/whitespace lines without breaking framing
                    server_stdin.write(raw_line)
                    await server_stdin.drain()
                    continue

                parsed: Any = None
                try:
                    parsed = json.loads(stripped.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    # Forward non-JSON bytes transparently so we never corrupt unexpected streams
                    server_stdin.write(raw_line)
                    await server_stdin.drain()
                    continue

                if isinstance(parsed, dict):
                    decision = self.breaker.check(parsed)
                    if not decision.allowed and decision.error_response is not None:
                        error_bytes = (
                            json.dumps(
                                decision.error_response,
                                ensure_ascii=False,
                                separators=(",", ":"),
                            ).encode("utf-8")
                            + b"\n"
                        )
                        self.telemetry.record_blocked_request(
                            msg=parsed,
                            raw_req_bytes=raw_line,
                            error_resp=decision.error_response,
                            raw_resp_bytes=error_bytes,
                            reason=decision.reason or "Circuit breaker triggered",
                        )
                        logger.warning("%s", decision.reason)
                        # Per JSON-RPC 2.0, only send a response if the request carried an "id".
                        if "id" in parsed:
                            await self._write_to_client(error_bytes)
                        continue

                    approved_event = None
                    if self.policy is not None:
                        p_dec = self.policy.evaluate(parsed)
                        params = parsed.get("params") if isinstance(parsed.get("params"), dict) else {}
                        tool_name = str(params.get("name", "<unknown>"))
                        if p_dec.action == "block":
                            rule_name = p_dec.rule_name or "policy-block"
                            reason = p_dec.reason or f"Blocked by FuseWall policy rule '{rule_name}'."
                            error_resp = self.policy.build_error_response(
                                rpc_id=parsed.get("id"),
                                tool_name=tool_name,
                                rule_name=rule_name,
                                reason=reason,
                                guardrail="fusewall.policy",
                                error_mode=self.breaker.config.error_mode,
                            )
                            error_bytes = (
                                json.dumps(error_resp, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                                + b"\n"
                            )
                            self.telemetry.record_blocked_request(
                                msg=parsed,
                                raw_req_bytes=raw_line,
                                error_resp=error_resp,
                                raw_resp_bytes=error_bytes,
                                reason=reason,
                                policy_rule=rule_name,
                            )
                            logger.warning("Policy blocked tool '%s' (rule=%s): %s", tool_name, rule_name, reason)
                            if "id" in parsed:
                                await self._write_to_client(error_bytes)
                            continue

                        if p_dec.action == "approve":
                            rule_name = p_dec.rule_name or "policy-approve"
                            reason = p_dec.reason or f"Policy rule '{rule_name}' requires human approval."
                            if self.approvals is None or not self.approvals.interactive_enabled:
                                deny_reason = (
                                    f"Policy rule '{rule_name}' requires human approval, "
                                    "but FuseWall dashboard is not active (fail-closed)."
                                )
                                error_resp = self.policy.build_error_response(
                                    rpc_id=parsed.get("id"),
                                    tool_name=tool_name,
                                    rule_name=rule_name,
                                    reason=deny_reason,
                                    guardrail="fusewall.policy_approval",
                                    error_mode=self.breaker.config.error_mode,
                                    decision="denied",
                                )
                                error_bytes = (
                                    json.dumps(error_resp, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                                    + b"\n"
                                )
                                self.telemetry.record_blocked_request(
                                    msg=parsed,
                                    raw_req_bytes=raw_line,
                                    error_resp=error_resp,
                                    raw_resp_bytes=error_bytes,
                                    reason=deny_reason,
                                    policy_rule=rule_name,
                                )
                                logger.warning("%s", deny_reason)
                                if "id" in parsed:
                                    await self._write_to_client(error_bytes)
                                continue

                            t0 = time.monotonic()
                            approved_event = self.telemetry.record_approval_request(
                                msg=parsed,
                                raw_req_bytes=raw_line,
                                rule_name=rule_name,
                                reason=reason,
                            )
                            logger.warning(
                                "Awaiting human approval in dashboard for %s (tool=%s, rule=%s)",
                                approved_event.event_id,
                                tool_name,
                                rule_name,
                            )
                            outcome = await self.approvals.wait_for_decision(
                                event_id=approved_event.event_id,
                                meta={
                                    "event_id": approved_event.event_id,
                                    "tool_name": tool_name,
                                    "rule": rule_name,
                                    "reason": reason,
                                    "arguments": params.get("arguments") or {},
                                },
                                timeout_seconds=p_dec.timeout_seconds,
                            )
                            if outcome != "APPROVED":
                                wait_ms = (time.monotonic() - t0) * 1000.0
                                final_reason = (
                                    f"Human approval timed out after {p_dec.timeout_seconds:.0f}s (rule '{rule_name}')."
                                    if outcome == "TIMEOUT"
                                    else f"Denied by operator in FuseWall Dashboard (rule '{rule_name}')."
                                )
                                error_resp = self.policy.build_error_response(
                                    rpc_id=parsed.get("id"),
                                    tool_name=tool_name,
                                    rule_name=rule_name,
                                    reason=final_reason,
                                    guardrail="fusewall.policy_approval",
                                    error_mode=self.breaker.config.error_mode,
                                    decision=outcome.lower(),
                                )
                                error_bytes = (
                                    json.dumps(error_resp, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                                    + b"\n"
                                )
                                self.telemetry.mark_approval_denied(
                                    event=approved_event,
                                    error_resp=error_resp,
                                    raw_resp_bytes=error_bytes,
                                    reason=final_reason,
                                    decision=outcome,
                                    latency_ms=wait_ms,
                                )
                                logger.warning("%s", final_reason)
                                if "id" in parsed:
                                    await self._write_to_client(error_bytes)
                                continue

                            self.telemetry.mark_approval_approved(approved_event, parsed)

                    if approved_event is None:
                        self.telemetry.record_client_message(parsed, raw_line)

                # Forward the exact original bytes untouched to the MCP server.
                server_stdin.write(raw_line)
                await server_stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            logger.debug("MCP server stdin closed.")
        finally:
            try:
                server_stdin.close()
                await server_stdin.wait_closed()
            except Exception:
                pass

    async def _pump_server_to_client(self, server_stdout: asyncio.StreamReader) -> None:
        try:
            while True:
                raw_line = await server_stdout.readline()
                if not raw_line:
                    break

                stripped = raw_line.strip()
                if stripped:
                    try:
                        parsed = json.loads(stripped.decode("utf-8"))
                        if isinstance(parsed, dict):
                            if self.dlp is not None:
                                sanitized_msg, findings = self.dlp.redact_payload(parsed)
                                if findings:
                                    redacted_bytes = (
                                        json.dumps(
                                            sanitized_msg,
                                            ensure_ascii=False,
                                            separators=(",", ":"),
                                        ).encode("utf-8")
                                        + b"\n"
                                    )
                                    self.telemetry.record_server_message(
                                        sanitized_msg,
                                        redacted_bytes,
                                        redactions=findings,
                                    )
                                    logger.warning(
                                        "DLP redacted %d secret(s) in response id=%s: %s",
                                        len(findings),
                                        parsed.get("id"),
                                        ", ".join(findings),
                                    )
                                    await self._write_to_client(redacted_bytes)
                                    continue

                            self.telemetry.record_server_message(parsed, raw_line)
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        pass

                # Forward exact original bytes untouched to the MCP client.
                await self._write_to_client(raw_line)
        except (BrokenPipeError, ConnectionResetError):
            logger.debug("MCP client stdout closed.")

    async def _pump_server_stderr(self, server_stderr: asyncio.StreamReader) -> None:
        try:
            while True:
                chunk = await server_stderr.read(4096)
                if not chunk:
                    break
                self._client_stderr.write(chunk)
                self._client_stderr.flush()
        except Exception:
            pass

    async def run(self) -> int:
        """Spawn the target MCP server and proxy stdio until EOF or subprocess exit."""
        logger.info("Launching MCP target: %s", " ".join(self.target_command))
        proc = await asyncio.create_subprocess_exec(
            *self.target_command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=STREAM_LIMIT,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None
        assert proc.stderr is not None

        client_reader, feeder_task = await self._open_client_reader()

        t_c2s = asyncio.create_task(
            self._pump_client_to_server(client_reader, proc.stdin),
            name="fusewall-c2s",
        )
        t_s2c = asyncio.create_task(
            self._pump_server_to_client(proc.stdout),
            name="fusewall-s2c",
        )
        t_err = asyncio.create_task(
            self._pump_server_stderr(proc.stderr),
            name="fusewall-stderr",
        )

        try:
            # Wait for either client EOF or server stdout EOF, then drain the peer cleanly.
            done, pending = await asyncio.wait(
                {t_c2s, t_s2c},
                return_when=asyncio.FIRST_COMPLETED,
            )

            if t_c2s in done and t_s2c in pending:
                # Client closed stdin; allow server to finish flushing pending responses.
                try:
                    await asyncio.wait_for(t_s2c, timeout=3.0)
                except asyncio.TimeoutError:
                    t_s2c.cancel()
            elif t_s2c in done and t_c2s in pending:
                t_c2s.cancel()

            try:
                await asyncio.wait_for(t_err, timeout=1.0)
            except asyncio.TimeoutError:
                t_err.cancel()

            try:
                return await asyncio.wait_for(proc.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                proc.terminate()
                try:
                    return await asyncio.wait_for(proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    proc.kill()
                    return await proc.wait()
        finally:
            for task in (t_c2s, t_s2c, t_err, feeder_task):
                if task is not None and not task.done():
                    task.cancel()
            if proc.returncode is None:
                try:
                    proc.terminate()
                except ProcessLookupError:
                    pass
