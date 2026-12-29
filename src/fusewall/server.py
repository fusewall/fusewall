"""Embedded FastAPI + WebSocket dashboard server (strictly logging to stderr)."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse

from fusewall.breaker import CircuitBreakerConfig
from fusewall.telemetry import TelemetryStore

logger = logging.getLogger("fusewall.server")

STATIC_INDEX_PATH = Path(__file__).parent / "static" / "index.html"

# Force every Uvicorn log handler onto stderr so stdout stays 100% pure JSON-RPC.
STDERR_UVICORN_LOG_CONFIG: dict[str, Any] = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "default": {
            "format": "[fusewall.http] %(levelname)s: %(message)s",
        },
    },
    "handlers": {
        "stderr": {
            "class": "logging.StreamHandler",
            "formatter": "default",
            "stream": "ext://sys.stderr",
        },
    },
    "loggers": {
        "uvicorn": {"handlers": ["stderr"], "level": "WARNING", "propagate": False},
        "uvicorn.error": {"handlers": ["stderr"], "level": "WARNING", "propagate": False},
        "uvicorn.access": {"handlers": ["stderr"], "level": "WARNING", "propagate": False},
    },
}


def create_dashboard_app(
    telemetry: TelemetryStore,
    breaker_config: CircuitBreakerConfig,
    dlp_enabled: bool = True,
) -> FastAPI:
    """Build the FastAPI application serving the live FuseWall inspector UI and audit API."""
    app = FastAPI(title="FuseWall Inspector", docs_url=None, redoc_url=None)
    policy_dict = {**breaker_config.to_dict(), "dlp_enabled": dlp_enabled}

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        html = STATIC_INDEX_PATH.read_text(encoding="utf-8")
        return HTMLResponse(content=html)

    @app.get("/api/health")
    async def health() -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "product": "FuseWall",
                "session_id": telemetry.session_id,
            }
        )

    @app.get("/api/events")
    async def get_events() -> JSONResponse:
        return JSONResponse(
            {
                "session_id": telemetry.session_id,
                "started_at": telemetry.started_at,
                "target_command": telemetry.target_command,
                "policy": policy_dict,
                "stats": telemetry.get_stats(),
                "events": [evt.to_dict() for evt in telemetry.events],
            }
        )

    @app.get("/api/export")
    async def export_audit() -> JSONResponse:
        payload = telemetry.export_audit_log(policy=policy_dict)
        filename = f"fusewall-audit-{telemetry.session_id}.json"
        return JSONResponse(
            content=payload,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.websocket("/ws")
    async def websocket_stream(ws: WebSocket) -> None:
        await ws.accept()
        queue = telemetry.subscribe()
        try:
            await ws.send_json(
                {
                    "type": "snapshot",
                    "session_id": telemetry.session_id,
                    "started_at": telemetry.started_at,
                    "target_command": telemetry.target_command,
                    "policy": policy_dict,
                    "stats": telemetry.get_stats(),
                    "events": [evt.to_dict() for evt in telemetry.events],
                }
            )
            while True:
                update = await queue.get()
                await ws.send_json(update)
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            telemetry.unsubscribe(queue)

    return app


class DashboardRunner:
    """Runs Uvicorn in the background event loop without ever crashing the stdio pipe."""

    def __init__(self, app: FastAPI, host: str = "127.0.0.1", port: int = 4040) -> None:
        self.host = host
        self.port = port
        config = uvicorn.Config(
            app=app,
            host=host,
            port=port,
            log_level="warning",
            access_log=False,
            log_config=STDERR_UVICORN_LOG_CONFIG,
        )
        self._server = uvicorn.Server(config)
        # Prevent Uvicorn from overriding the CLI proxy's signal handlers.
        self._server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        async def _serve_safely() -> None:
            try:
                await self._server.serve()
            except (OSError, SystemExit) as exc:
                logger.warning(
                    "Dashboard could not bind http://%s:%d (%s); continuing stdio proxy without web UI.",
                    self.host,
                    self.port,
                    exc,
                )

        self._task = asyncio.create_task(_serve_safely(), name="fusewall-dashboard")
        # Yield once so socket bind / startup begins immediately.
        await asyncio.sleep(0.05)
        if not self._task.done():
            logger.info("Dashboard active at http://%s:%d", self.host, self.port)

    async def stop(self) -> None:
        self._server.should_exit = True
        if self._task is not None and not self._task.done():
            try:
                await asyncio.wait_for(self._task, timeout=2.0)
            except asyncio.TimeoutError:
                self._task.cancel()
