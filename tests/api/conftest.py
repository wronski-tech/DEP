"""Fixtures for API tests: a real PostgreSQL and Redis (docker-compose.dev.yml), a real uvicorn server,
and the official MCP client. Amp and GitHub are never called from these tests."""

import asyncio
import os
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from redis.asyncio import Redis
from sqlalchemy import text

from dep_api.config import Settings
from dep_api.db import create_engine
from dep_api.main import create_app
from dep_api.migrate import migrate, seed

TOKEN = "test-token-" + "x" * 32
DATABASE_URL = os.environ.get("DEP_TEST_DATABASE_URL", "postgresql://dep:dep@127.0.0.1:55432/dep")
REDIS_URL = os.environ.get("DEP_TEST_REDIS_URL", "redis://127.0.0.1:56379/0")


@pytest.fixture(scope="session")
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(scope="session")
def settings() -> Settings:
    return Settings(
        DATABASE_URL=DATABASE_URL,
        REDIS_URL=REDIS_URL,
        api_token=TOKEN,
        cookieonce_repository="acme/cookieonce",
        queue_key="dep:test:queue",
    )  # type: ignore[call-arg]


@pytest.fixture(scope="session", autouse=True)
def database(settings: Settings) -> None:
    async def reset() -> None:
        engine = create_engine(DATABASE_URL)
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
        await migrate(engine, settings)
        await seed(engine, settings)
        await engine.dispose()

    asyncio.run(reset())


@pytest.fixture
async def db(settings: Settings) -> AsyncIterator[Any]:
    engine = create_engine(DATABASE_URL)
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE tasks, agent_threads RESTART IDENTITY CASCADE"))
    redis = Redis.from_url(REDIS_URL)
    await redis.delete(settings.queue_key)
    await redis.aclose()
    yield engine
    await engine.dispose()


@pytest.fixture(scope="session")
def server(settings: Settings) -> Iterator[str]:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    config = uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_level="warning")
    srv = uvicorn.Server(config)
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(f"{base}/healthz").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    yield base
    srv.should_exit = True
    thread.join(timeout=5)


@asynccontextmanager
async def mcp_client(base: str, token: str = TOKEN) -> AsyncIterator[Client]:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
    async with Client(streamable_http_client(f"{base}/mcp", http_client=http)) as client:
        yield client


async def call(client: Client, tool: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    """Call a tool and return its structured result; raise AssertionError with the message on tool errors."""
    result = await client.call_tool(tool, args or {})
    if result.is_error:
        raise ToolFailed(result.content[0].text if result.content else "")
    assert result.structured_content is not None
    return result.structured_content


class ToolFailed(Exception):
    pass
