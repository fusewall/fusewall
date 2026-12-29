"""CLI entry point for FuseWall (`uvx fusewall -- <mcp-server-cmd>`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import Sequence

from fusewall import __version__
from fusewall.breaker import CircuitBreakerConfig, LoopCircuitBreaker
from fusewall.dlp import DLPScanner
from fusewall.policy import ApprovalManager, PolicyConfigBundle, PolicyEngine
from fusewall.proxy import StdioProxy
from fusewall.server import DashboardRunner, create_dashboard_app
from fusewall.telemetry import TelemetryStore, verify_audit_log


def _configure_stderr_logging() -> None:
    """Guarantee all FuseWall internal logs go strictly to stderr."""
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="[fusewall] %(levelname)s: %(message)s",
        force=True,
    )


def _split_argv(argv: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split FuseWall flags from the target MCP server command around `--`."""
    args_list = list(argv)
    if "--" in args_list:
        idx = args_list.index("--")
        return args_list[:idx], args_list[idx + 1 :]
    return args_list, []


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fusewall",
        description=(
            "FuseWall — Local MCP stdio firewall, live JSON-RPC inspector, "
            "DLP secret redactor, and automatic loop circuit breaker."
        ),
        epilog="Example: fusewall --port 4040 -- python my_mcp_server.py",
    )
    parser.add_argument("--version", action="version", version=f"fusewall {__version__}")
    parser.add_argument("--host", default="127.0.0.1", help="Dashboard bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=4040, help="Dashboard port (default: 4040)")
    parser.add_argument(
        "--no-dashboard",
        action="store_true",
        help="Run stdio proxy and circuit breaker without starting the web dashboard",
    )
    parser.add_argument(
        "--max-repeats",
        type=int,
        default=3,
        help="Max identical consecutive tools/call allowed within window (default: 3; blocks 4th)",
    )
    parser.add_argument(
        "--window-seconds",
        type=float,
        default=60.0,
        help="Sliding time window in seconds for loop detection (default: 60)",
    )
    parser.add_argument(
        "--error-mode",
        choices=["jsonrpc", "tool"],
        default="jsonrpc",
        help=(
            "Blocked response format: 'jsonrpc' returns standard JSON-RPC error -32000 (default); "
            "'tool' returns MCP CallToolResult with isError=true for LLM self-correction"
        ),
    )
    parser.add_argument(
        "--no-dlp",
        action="store_true",
        help="Disable automatic in-transit secret redaction (DLP shield)",
    )
    parser.add_argument(
        "--policy",
        default=None,
        help="Path to declarative YAML/JSON security policy file (fusewall.yaml) [env: FUSEWALL_POLICY]",
    )
    parser.add_argument(
        "--verify-audit",
        default=None,
        metavar="AUDIT_JSON",
        help="Verify cryptographic SHA-256 / HMAC-SHA256 integrity of an exported audit JSON file and exit",
    )
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Target MCP server command (recommended after `--`)",
    )
    return parser


async def _async_main(
    target_cmd: list[str],
    host: str,
    port: int,
    no_dashboard: bool,
    no_dlp: bool,
    breaker_config: CircuitBreakerConfig,
    policy_bundle: PolicyConfigBundle | None = None,
) -> int:
    telemetry = TelemetryStore(target_command=target_cmd)
    breaker = LoopCircuitBreaker(config=breaker_config)

    dlp_enabled = not no_dlp
    if dlp_enabled and policy_bundle is not None and policy_bundle.dlp_enabled is False:
        dlp_enabled = False

    if not dlp_enabled:
        dlp: DLPScanner | None = None
    elif policy_bundle is not None and policy_bundle.dlp_custom_rules:
        dlp = DLPScanner.with_custom_rules(policy_bundle.dlp_custom_rules)
    else:
        dlp = DLPScanner()

    approvals = ApprovalManager(interactive_enabled=False)
    policy_engine = policy_bundle.engine if policy_bundle is not None else None
    proxy = StdioProxy(
        target_command=target_cmd,
        telemetry=telemetry,
        breaker=breaker,
        dlp=dlp,
        policy=policy_engine,
        approvals=approvals,
    )

    dashboard: DashboardRunner | None = None
    if not no_dashboard:
        app = create_dashboard_app(
            telemetry=telemetry,
            breaker_config=breaker_config,
            dlp_enabled=dlp_enabled,
            approvals=approvals,
            policy_metadata=policy_engine.to_metadata() if policy_engine is not None else None,
        )
        dashboard = DashboardRunner(app=app, host=host, port=port)
        await dashboard.start()
        approvals.interactive_enabled = dashboard.bound_ok

    try:
        return await proxy.run()
    finally:
        if dashboard is not None:
            await dashboard.stop()


def _run_verify_audit(audit_path: str) -> int:
    logger = logging.getLogger("fusewall.cli")
    path = Path(audit_path)
    if not path.is_file():
        logger.error("Audit file not found: %s", path)
        return 1
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.error("Failed to parse audit JSON '%s': %s", path, exc)
        return 1

    if verify_audit_log(payload):
        integrity = payload.get("integrity") or {}
        logger.info(
            "AUDIT VERIFIED (%s): %s",
            integrity.get("algorithm", "SHA-256"),
            integrity.get("canonical_json_sha256", ""),
        )
        return 0

    logger.error("AUDIT TAMPER DETECTED: integrity seal verification failed for %s", path)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stderr_logging()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    own_argv, target_cmd = _split_argv(raw_argv)

    parser = _build_parser()
    ns = parser.parse_args(own_argv)

    if ns.verify_audit:
        return _run_verify_audit(ns.verify_audit)

    if not target_cmd:
        remainder = list(ns.command)
        if remainder and remainder[0] == "--":
            remainder = remainder[1:]
        target_cmd = remainder

    if not target_cmd:
        parser.error("Missing target MCP server command. Usage: fusewall -- <command> [args...]")

    policy_path = ns.policy or os.environ.get("FUSEWALL_POLICY")
    policy_bundle: PolicyConfigBundle | None = None
    if policy_path:
        try:
            policy_bundle = PolicyEngine.from_yaml_file(policy_path)
        except Exception as exc:
            parser.error(f"Failed to load policy file '{policy_path}': {exc}")

    max_repeats = ns.max_repeats
    window_seconds = ns.window_seconds
    error_mode = ns.error_mode
    if policy_bundle is not None and policy_bundle.breaker_overrides:
        ov = policy_bundle.breaker_overrides
        if "--max-repeats" not in own_argv and "max_identical_calls" in ov:
            max_repeats = int(ov["max_identical_calls"])
        if "--window-seconds" not in own_argv and "window_seconds" in ov:
            window_seconds = float(ov["window_seconds"])
        if "--error-mode" not in own_argv and ov.get("error_mode") in ("jsonrpc", "tool"):
            error_mode = ov["error_mode"]

    breaker_config = CircuitBreakerConfig(
        max_identical_calls=max(1, max_repeats),
        window_seconds=max(1.0, window_seconds),
        error_mode=error_mode,
    )

    try:
        return asyncio.run(
            _async_main(
                target_cmd=target_cmd,
                host=ns.host,
                port=ns.port,
                no_dashboard=ns.no_dashboard,
                no_dlp=ns.no_dlp,
                breaker_config=breaker_config,
                policy_bundle=policy_bundle,
            )
        )
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
