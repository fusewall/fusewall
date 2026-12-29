"""CLI entry point for FuseWall (`uvx fusewall -- <mcp-server-cmd>`)."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from typing import Sequence

from fusewall import __version__
from fusewall.breaker import CircuitBreakerConfig, LoopCircuitBreaker
from fusewall.dlp import DLPScanner
from fusewall.proxy import StdioProxy
from fusewall.server import DashboardRunner, create_dashboard_app
from fusewall.telemetry import TelemetryStore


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
) -> int:
    telemetry = TelemetryStore(target_command=target_cmd)
    breaker = LoopCircuitBreaker(config=breaker_config)
    dlp = None if no_dlp else DLPScanner()
    proxy = StdioProxy(
        target_command=target_cmd,
        telemetry=telemetry,
        breaker=breaker,
        dlp=dlp,
    )

    dashboard: DashboardRunner | None = None
    if not no_dashboard:
        app = create_dashboard_app(
            telemetry=telemetry,
            breaker_config=breaker_config,
            dlp_enabled=not no_dlp,
        )
        dashboard = DashboardRunner(app=app, host=host, port=port)
        await dashboard.start()

    try:
        return await proxy.run()
    finally:
        if dashboard is not None:
            await dashboard.stop()


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stderr_logging()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    own_argv, target_cmd = _split_argv(raw_argv)

    parser = _build_parser()
    ns = parser.parse_args(own_argv)

    if not target_cmd:
        remainder = list(ns.command)
        if remainder and remainder[0] == "--":
            remainder = remainder[1:]
        target_cmd = remainder

    if not target_cmd:
        parser.error("Missing target MCP server command. Usage: fusewall -- <command> [args...]")

    breaker_config = CircuitBreakerConfig(
        max_identical_calls=max(1, ns.max_repeats),
        window_seconds=max(1.0, ns.window_seconds),
        error_mode=ns.error_mode,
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
            )
        )
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
