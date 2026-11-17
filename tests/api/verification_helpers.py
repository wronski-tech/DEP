"""Shared helpers for verification tests: an in-process API with verifier and publisher tokens, and tasks
in the state the dispatcher leaves them in after Amp reported a local commit."""

import json
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from pydantic import SecretStr
from sqlalchemy import text

from dep_api.config import Settings
from dep_api.internal_client import InternalClient
from dep_api.main import create_app

VERIFIER_TOKEN = "verifier-token-" + "v" * 32
PUBLISHER_TOKEN = "publisher-token-" + "p" * 32
SHA = "c" * 40


def internal_settings(settings: Settings) -> Settings:
    return settings.model_copy(update={"verifier_token": SecretStr(VERIFIER_TOKEN),
                                       "publisher_token": SecretStr(PUBLISHER_TOKEN)})


@asynccontextmanager
async def internal_http(settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(internal_settings(settings))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as http:
        yield http


def verifier_client(http: httpx.AsyncClient, worker: str = "verifier-1") -> InternalClient:
    return InternalClient("http://127.0.0.1", VERIFIER_TOKEN, worker, client=http)


def publisher_client(http: httpx.AsyncClient, worker: str = "publisher-1") -> InternalClient:
    return InternalClient("http://127.0.0.1", PUBLISHER_TOKEN, worker, client=http)


async def configure_photonics(db: Any, *, test_commands: list[str] | None = None,
                              network: list[str] | None = None, protected: list[str] | None = None,
                              fork: tuple[str, str] | None = ("dep-bot", "photonics"), enabled: bool = True,
                              repo: tuple[str, str] = ("wronski-tech", "photonics")) -> None:
    sets = ["fork_owner = :fo", "fork_repo_name = :fr", "enabled = :enabled", "verification_required = true",
            "repo_owner = :ro", "repo_name = :rn"]
    params: dict[str, Any] = {"fo": fork[0] if fork else None, "fr": fork[1] if fork else None, "enabled": enabled,
                              "ro": repo[0], "rn": repo[1]}
    if test_commands is not None:
        sets.append("test_commands = :tc")
        params["tc"] = test_commands
        # network_test_commands must stay a subset of the new commands.
        network = network if network is not None else []
    if network is not None:
        sets.append("network_test_commands = :nc")
        params["nc"] = network
    if protected is not None:
        sets.append("protected_paths = :pp")
        params["pp"] = protected
    async with db.begin() as conn:
        await conn.execute(text(f"UPDATE projects SET {', '.join(sets)} WHERE slug = 'photonics'"), params)


async def reset_photonics(db: Any, settings: Settings) -> None:
    from dep_api.migrate import seed

    await seed(db, settings)


async def verifying_task(db: Any, *, sha: str = SHA, create_pull_request: bool = True) -> tuple[str, str]:
    """A task that Amp finished with a local commit, and its pending verification (as the dispatcher's
    finish() writes them). Returns (task_id, verification_id)."""
    task_id = uuid.uuid4()
    async with db.begin() as conn:
        await conn.execute(text(
            "INSERT INTO tasks (id, project_id, kind, title, prompt, mode, idempotency_key, status, stage, branch, "
            "  commit_sha, create_pull_request, result) "
            "SELECT :id, id, 'start', 'Add a footer', 'p', 'low', :id, 'verifying', 'verification_pending', :branch, "
            "  :sha, :pr, :result FROM projects WHERE slug = 'photonics'"),
            {"id": task_id, "branch": f"dep/task-{task_id}", "sha": sha, "pr": create_pull_request,
             "result": json.dumps({"summary": "Adds a footer.", "tests": {"command": "x", "passed": True}})})
        vid = (await conn.execute(text(
            "INSERT INTO task_verifications (task_id, project_id, repository, branch, commit_sha) "
            "SELECT t.id, t.project_id, p.repo_owner || '/' || p.repo_name, t.branch, t.commit_sha "
            "FROM tasks t JOIN projects p ON p.id = t.project_id WHERE t.id = :id RETURNING id"),
            {"id": task_id})).scalar_one()
    return str(task_id), str(vid)


async def row(db: Any, sql: str, **params: Any) -> Any:
    async with db.connect() as conn:
        return (await conn.execute(text(sql), params)).one()


async def events(db: Any, task_id: str) -> list[Any]:
    async with db.connect() as conn:
        return list(await conn.execute(text("SELECT type, data FROM task_events WHERE task_id = :id ORDER BY seq"),
                                       {"id": task_id}))
