"""Apply SQL migrations (and optionally seeds) in order, once each.

Usage: python -m dep_api.migrate [--seed]
"""

import asyncio
import logging
import sys

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from dep_api.config import Settings, get_settings
from dep_api.db import create_engine
from dep_api.logging import configure_logging

log = logging.getLogger("dep.migrate")

# Arbitrary constant so concurrent API replicas do not migrate at the same time.
_LOCK_ID = 7_301_993


async def migrate(engine: AsyncEngine, settings: Settings) -> list[str]:
    applied: list[str] = []
    async with engine.begin() as conn:
        await conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": _LOCK_ID})
        await conn.execute(
            text("CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
        )
        done: set[str] = set((await conn.execute(text("SELECT name FROM schema_migrations"))).scalars())
        for path in sorted(settings.migrations_dir.glob("*.sql")):
            if path.name in done:
                continue
            # Run the file as one multi-statement script on the psycopg connection, without
            # parameter parsing (so literal % in SQL is safe), inside this transaction.
            raw = await conn.get_raw_connection()
            await raw.driver_connection.execute(path.read_text())  # type: ignore[union-attr]
            await conn.execute(text("INSERT INTO schema_migrations (name) VALUES (:n)"), {"n": path.name})
            applied.append(path.name)
            log.info("applied migration", extra={"ctx": {"migration": path.name}})
    return applied


async def seed(engine: AsyncEngine, settings: Settings) -> None:
    owner, _, name = settings.photonics_repository.partition("/")
    params: dict[str, str | None] = {
        "repo_owner": owner,
        "repo_name": name,
        "default_branch": settings.photonics_default_branch,
        "runner_id": settings.photonics_runner_id,
        "runner_dir": settings.photonics_runner_dir,
        "fork_owner": None,
        "fork_repo_name": None,
    }
    if settings.photonics_fork_repository:
        params["fork_owner"], _, params["fork_repo_name"] = settings.photonics_fork_repository.partition("/")
    async with engine.begin() as conn:
        for path in sorted(settings.seeds_dir.glob("*.sql")):
            await conn.execute(text(path.read_text()), params)
            log.info("applied seed", extra={"ctx": {"seed": path.name}})


async def _main(with_seed: bool) -> None:
    settings = get_settings()
    engine = create_engine(settings.database_url.get_secret_value())
    try:
        await migrate(engine, settings)
        if with_seed:
            await seed(engine, settings)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    configure_logging()
    asyncio.run(_main("--seed" in sys.argv[1:]))
