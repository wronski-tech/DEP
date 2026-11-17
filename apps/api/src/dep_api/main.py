"""FastAPI application: health endpoints plus the MCP Streamable HTTP endpoint at /mcp."""

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator

import httpx
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from mcp.server.transport_security import TransportSecuritySettings
from redis.asyncio import Redis
from sqlalchemy import text

from dep_api.auth import BearerAuthMiddleware, StaticTokenVerifier
from dep_api.config import Settings, get_settings
from dep_api.db import create_engine
from dep_api.github import GitHubApp
from dep_api.internal import build_router
from dep_api.logging import configure_logging
from dep_api.mcp_server import build_mcp
from dep_api.pull_requests import run_loop
from dep_api.tasks import TaskService
from dep_api.verification import VerificationStore

log = logging.getLogger("dep.api")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    engine = create_engine(settings.database_url.get_secret_value())
    redis = Redis.from_url(settings.redis_url.get_secret_value())
    store = VerificationStore(
        engine=engine,
        stale_seconds=settings.verification_stale_seconds,
        max_attempts=settings.verification_max_attempts,
        pending_timeout_minutes=settings.verification_pending_timeout_minutes,
    )
    service = TaskService(engine=engine, redis=redis, queue_key=settings.queue_key, default_mode=settings.default_mode,
                          verifications=store)
    mcp = build_mcp(service)
    mcp_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        # Tools return immediately, so plain JSON responses and stateless sessions are enough
        # and keep the API horizontally scalable.
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=settings.allowed_hosts, allowed_origins=[]
        ),
    )

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        background: asyncio.Task[None] | None = None
        reaper = asyncio.create_task(_reap_loop(store, settings.pr_poll_seconds))
        http = httpx.AsyncClient()
        if settings.github_enabled:
            assert settings.github_app_private_key is not None
            github = GitHubApp(
                app_id=str(settings.github_app_id),
                installation_id=str(settings.github_app_installation_id),
                private_key=settings.github_app_private_key.get_secret_value(),
                client=http,
                api_url=settings.github_api_url,
            )
            fork_github = github.for_installation(
                settings.github_app_fork_installation_id or str(settings.github_app_installation_id)
            )
            background = asyncio.create_task(run_loop(engine, github, settings.pr_poll_seconds, fork_github))
        else:
            log.warning("GitHub App not configured; pull requests stay pending until it is")
        async with mcp.session_manager.run():
            yield
        reaper.cancel()
        if background:
            background.cancel()
        await http.aclose()
        await redis.aclose()
        await engine.dispose()

    app = FastAPI(title="DEP API", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        checks: dict[str, str] = {}
        try:
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1 FROM schema_migrations LIMIT 1"))
            checks["postgres"] = "ok"
        except Exception as exc:
            checks["postgres"] = f"error: {type(exc).__name__}"
        try:
            await redis.ping()
            checks["redis"] = "ok"
        except Exception as exc:
            checks["redis"] = f"error: {type(exc).__name__}"
        ready = all(v == "ok" for v in checks.values())
        return JSONResponse({"status": "ready" if ready else "not_ready", "checks": checks}, status_code=200 if ready else 503)

    app.include_router(build_router(store, {
        "verifier": settings.verifier_token.get_secret_value() if settings.verifier_token else None,
        "publisher": settings.publisher_token.get_secret_value() if settings.publisher_token else None,
    }))
    app.mount("/", mcp_app)
    app.add_middleware(BearerAuthMiddleware, verifier=StaticTokenVerifier(settings.api_token.get_secret_value()))
    return app


async def _reap_loop(store: VerificationStore, poll_seconds: float) -> None:
    while True:
        try:
            await store.reap()
        except Exception:
            log.exception("verification reaper error")
        await asyncio.sleep(poll_seconds)


def app() -> FastAPI:
    """uvicorn factory: `uvicorn dep_api.main:app --factory`."""
    configure_logging()
    return create_app()
