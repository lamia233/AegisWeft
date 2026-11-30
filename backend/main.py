"""AegisWeft FastAPI application."""

from __future__ import annotations

import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from backend.api.v1 import auth, copilot, intel, knowledge, research, sensors, sessions, system
from backend.core.config import get_settings
from backend.core.errors import register_error_handlers
from backend.core.logging import configure_logging

logger = logging.getLogger("aegisweft.http")


def run_migrations() -> None:
    from alembic import command
    from alembic.config import Config

    from backend.core.config import PROJECT_ROOT

    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "backend" / "migrations"))
    command.upgrade(cfg, "head")


def create_app(auto_migrate: bool = True) -> FastAPI:
    settings = get_settings()
    configure_logging()

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        settings.resolved_secret_key()
        if auto_migrate:
            run_migrations()
        yield

    app = FastAPI(title="AegisWeft API", version="0.2.0", lifespan=lifespan,
                  docs_url=None if settings.is_production else "/docs")
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                       allow_methods=["GET", "POST", "PATCH", "DELETE"],
                       allow_headers=["Authorization", "Content-Type", "X-Workspace-Id", "X-Sensor-Key"])

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        rid = request.headers.get("X-Request-Id") or uuid.uuid4().hex[:16]
        start = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Request-Id"] = rid
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if not request.url.path.startswith("/docs") and request.url.path != "/openapi.json":
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        logger.info("%s %s %s %.1fms rid=%s", request.method, request.url.path, response.status_code,
                    (time.perf_counter() - start) * 1000, rid)
        return response

    register_error_handlers(app)
    v1 = APIRouter(prefix="/api/v1")
    for r in (system, auth, sensors, sessions, intel, copilot, knowledge, research):
        v1.include_router(r.router)
    app.include_router(v1)
    return app


app = create_app()
