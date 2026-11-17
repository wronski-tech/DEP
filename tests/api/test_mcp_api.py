"""Acceptance tests 1-4, 11, 14 and continuation input handling, through HTTP and the official MCP client."""

import uuid

import httpx
import pytest
from conftest import REDIS_URL, ToolFailed, call, mcp_client
from redis.asyncio import Redis
from sqlalchemy import text

from dep_api.config import Settings
from dep_api.migrate import seed

pytestmark = pytest.mark.anyio

START = {
    "project": "photonics",
    "title": "Add a footer",
    "prompt": "Add a footer with the copyright year to the landing page.",
}


async def test_health_endpoints(server: str) -> None:
    async with httpx.AsyncClient() as http:
        assert (await http.get(f"{server}/healthz")).json() == {"status": "ok"}
        ready = await http.get(f"{server}/readyz")
    assert ready.status_code == 200
    assert ready.json()["checks"] == {"postgres": "ok", "redis": "ok"}


async def test_mcp_requires_bearer_token(server: str) -> None:
    init = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    async with httpx.AsyncClient() as http:
        missing = await http.post(f"{server}/mcp", json=init)
        wrong = await http.post(f"{server}/mcp", json=init, headers={"Authorization": "Bearer " + "y" * 43})
        basic = await http.post(f"{server}/mcp", json=init, headers={"Authorization": "Basic Zm9vOmJhcg=="})
    for resp in (missing, wrong, basic):
        assert resp.status_code == 401
        assert resp.headers["www-authenticate"].startswith("Bearer")
    with pytest.raises(Exception):
        async with mcp_client(server, token="z" * 43) as client:
            await client.list_tools()


async def test_tool_discovery(server: str) -> None:
    async with mcp_client(server) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
    assert set(tools) == {
        "list_projects", "start_amp_task", "get_task_status", "get_task_result",
        "continue_amp_thread", "list_task_events", "cancel_amp_task", "get_task_verification",
    }
    # Verification is read-only over MCP: no tool takes a status, a command, a path or a push target.
    verification = tools["get_task_verification"].input_schema
    assert set(verification["properties"]) == {"task_id"}
    start = tools["start_amp_task"].input_schema
    assert set(start["required"]) == {"project", "title", "prompt"}
    assert "shell" not in " ".join(tools).lower()


async def test_photonics_is_the_only_active_project(server: str, db: object) -> None:
    async with mcp_client(server) as client:
        projects = (await call(client, "list_projects"))["projects"]
        with pytest.raises(ToolFailed, match="unknown or disabled project: cookieonce"):
            await call(client, "start_amp_task", {**START, "project": "cookieonce"})
    assert [p["project"] for p in projects] == ["photonics"]
    (photonics,) = projects
    assert photonics["repository"] == "wronski-tech/photonics"
    assert photonics["default_branch"] == "main"
    assert photonics["fork_repository"] is None  # until an admin creates the fork
    assert photonics["allowed_modes"] == ["low", "medium", "high"]
    assert photonics["protected_paths"] == [
        "docker-compose.prod.yml", "scripts/deploy.sh", "scripts/backup.sh", "scripts/restore.sh",
        ".github/workflows/", "frontend/src/proxy.ts", "backend/app/seed/data/*.json",
    ]
    assert photonics["test_commands"][0] == "cd backend && uv sync --frozen"
    assert photonics["test_commands"][-1] == "cd frontend && pnpm build"


async def test_photonics_runner_and_workspace(db: object) -> None:
    async with db.connect() as conn:  # type: ignore[attr-defined]
        row = (await conn.execute(text(
            "SELECT runner_id, runner_dir, enabled, test_command FROM projects WHERE slug = 'photonics'"))).one()
    assert tuple(row) == ("dep-photonics-cx23", "/srv/amp-workspaces/photonics", True, None)


async def test_photonics_fork_comes_from_settings_and_is_required(db: object, settings: Settings) -> None:
    query = text("SELECT fork_owner, fork_repo_name, fork_required FROM projects WHERE slug = 'photonics'")
    async with db.connect() as conn:  # type: ignore[attr-defined]
        assert tuple((await conn.execute(query)).one()) == (None, None, True)
    try:
        await seed(db, settings.model_copy(update={"photonics_fork_repository": "dep-bot/photonics"}))  # type: ignore[arg-type]
        async with db.connect() as conn:  # type: ignore[attr-defined]
            assert tuple((await conn.execute(query)).one()) == ("dep-bot", "photonics", True)
    finally:
        await seed(db, settings)  # type: ignore[arg-type]


async def test_photonics_checks_need_no_production_secrets(db: object) -> None:
    async with db.connect() as conn:  # type: ignore[attr-defined]
        commands = (await conn.execute(text(
            "SELECT test_commands FROM projects WHERE slug = 'photonics'"))).scalar_one()
    secrets = ["OPENAI_API_KEY", "EODHD_API_TOKEN", "EPO_OPS", "OPENALEX_API_KEY", "POSTGRES_PASSWORD",
               "SEC_USER_AGENT", "AUTH_ALLOWED_LOGINS"]
    joined = " ".join(commands)
    assert not [s for s in secrets if s in joined]
    # No variable expansion and no production entry points: the only environment the checks set is
    # COVERAGE_CORE; the database URLs come from the runner's test environment.
    assert "$" not in joined
    assert not [c for c in commands if "docker compose" in c or "app.cli" in c or "prod" in c]


async def test_start_task_persists_and_enqueues(server: str, db: object, settings: object) -> None:
    async with mcp_client(server) as client:
        created = await call(client, "start_amp_task", {**START, "mode": "low", "create_pull_request": True})
        status = await call(client, "get_task_status", {"task_id": created["task_id"]})
        events = await call(client, "list_task_events", {"task_id": created["task_id"]})
    assert created["status"] == "queued" and created["duplicate"] is False
    assert status["status"] == "queued" and status["amp_thread_id"] is None
    assert [e["type"] for e in events["events"]] == ["task.queued"]
    async with db.connect() as conn:  # type: ignore[attr-defined]
        row = (await conn.execute(text("SELECT mode, create_pull_request, kind FROM tasks WHERE id = :id"),
                                  {"id": created["task_id"]})).one()
    assert tuple(row) == ("low", True, "start")
    redis = Redis.from_url(REDIS_URL)
    assert await redis.lrange(settings.queue_key, 0, -1) == [created["task_id"].encode()]  # type: ignore[attr-defined]
    await redis.aclose()


async def test_start_task_rejects_invalid_input(server: str, db: object) -> None:
    bad = [
        {**START, "project": "unknown"},
        {**START, "project": "../etc"},
        {**START, "mode": "ultra"},  # valid mode, but not allowed for this project
        {**START, "mode": "turbo"},
        {**START, "prompt": "short"},
        {**START, "idempotency_key": "bad key with spaces"},
    ]
    async with mcp_client(server) as client:
        for args in bad:
            with pytest.raises(ToolFailed):
                await call(client, "start_amp_task", args)
    async with db.connect() as conn:  # type: ignore[attr-defined]
        assert (await conn.execute(text("SELECT count(*) FROM tasks"))).scalar() == 0


async def test_duplicate_requests_return_the_same_task(server: str, db: object) -> None:
    async with mcp_client(server) as client:
        first = await call(client, "start_amp_task", START)
        retry = await call(client, "start_amp_task", START)
        keyed = await call(client, "start_amp_task", {**START, "idempotency_key": "chatgpt-req-0001"})
        keyed_again = await call(client, "start_amp_task", {**START, "idempotency_key": "chatgpt-req-0001"})
        with pytest.raises(ToolFailed, match="different request"):
            await call(client, "start_amp_task",
                       {**START, "prompt": "Something else entirely, please.", "idempotency_key": "chatgpt-req-0001"})
    assert retry == {**first, "duplicate": True}
    assert keyed["task_id"] != first["task_id"]
    assert keyed_again["task_id"] == keyed["task_id"] and keyed_again["duplicate"] is True
    async with db.connect() as conn:  # type: ignore[attr-defined]
        assert (await conn.execute(text("SELECT count(*) FROM tasks"))).scalar() == 2


async def test_cancel_queued_and_running_tasks(server: str, db: object) -> None:
    async with mcp_client(server) as client:
        queued = await call(client, "start_amp_task", START)
        running = await call(client, "start_amp_task", {**START, "idempotency_key": "running-task-1"})
        async with db.begin() as conn:  # type: ignore[attr-defined]
            await conn.execute(text("UPDATE tasks SET status = 'running' WHERE id = :id"), {"id": running["task_id"]})
        c1 = await call(client, "cancel_amp_task", {"task_id": queued["task_id"]})
        c2 = await call(client, "cancel_amp_task", {"task_id": running["task_id"]})
        again = await call(client, "cancel_amp_task", {"task_id": queued["task_id"]})
        with pytest.raises(ToolFailed, match="unknown task"):
            await call(client, "cancel_amp_task", {"task_id": str(uuid.uuid4())})
    assert (c1["status"], c1["cancelled"]) == ("cancelled", True)
    assert (c2["status"], c2["cancelled"]) == ("cancelling", False)
    assert again["status"] == "cancelled" and "nothing to cancel" in again["note"]


async def _thread(db: object, verified: bool) -> tuple[str, str]:
    """Insert a finished start task with its Amp thread, as the dispatcher would."""
    thread_id = f"T-{uuid.uuid4()}"
    async with db.begin() as conn:  # type: ignore[attr-defined]
        th = (await conn.execute(text(
            "INSERT INTO agent_threads (project_id, amp_thread_id, runner_id, runner_dir, verified_at) "
            "SELECT id, :tid, runner_id, runner_dir, CASE WHEN :v THEN now() END FROM projects "
            "WHERE slug = 'photonics' RETURNING id"), {"tid": thread_id, "v": verified})).scalar()
        task = (await conn.execute(text(
            "INSERT INTO tasks (project_id, kind, agent_thread_id, title, prompt, mode, idempotency_key, status, "
            "  branch, commit_sha, result) "
            "SELECT project_id, 'start', :th, 'Add a footer', 'p', 'high', :k, 'succeeded', 'dep/task-x', "
            "  :sha, '{\"report\": \"done\", \"outcome\": \"changes_pushed\", \"tests\": {\"passed\": true}}' "
            "FROM agent_threads WHERE id = :th RETURNING id"),
            {"th": th, "k": str(uuid.uuid4()), "sha": "a" * 40})).scalar()
    return thread_id, str(task)


async def test_result_of_finished_task(server: str, db: object) -> None:
    thread_id, task_id = await _thread(db, verified=True)
    async with mcp_client(server) as client:
        result = await call(client, "get_task_result", {"task_id": task_id})
    assert result["final"] is True
    assert result["report"] == "done" and result["tests"] == {"passed": True}
    assert result["commit_sha"] == "a" * 40 and result["branch"] == "dep/task-x"
    assert result["amp_thread_url"] == f"https://ampcode.com/threads/{thread_id}"


async def test_continue_thread(server: str, db: object) -> None:
    verified, root = await _thread(db, verified=True)
    unverified, _ = await _thread(db, verified=False)
    async with mcp_client(server) as client:
        with pytest.raises(ToolFailed, match="unknown Amp thread"):
            await call(client, "continue_amp_thread", {"thread_id": f"T-{uuid.uuid4()}", "message": "Please fix X"})
        with pytest.raises(ToolFailed, match="not been verified"):
            await call(client, "continue_amp_thread", {"thread_id": unverified, "message": "Please fix X"})
        with pytest.raises(ToolFailed):
            await call(client, "continue_amp_thread", {"thread_id": "not-a-thread", "message": "Please fix X"})
        follow = await call(client, "continue_amp_thread", {"thread_id": verified, "message": "Review: rename foo"})
        status = await call(client, "get_task_status", {"task_id": follow["task_id"]})
    assert follow["status"] == "queued"
    assert status["kind"] == "continue" and status["amp_thread_id"] == verified
    async with db.connect() as conn:  # type: ignore[attr-defined]
        row = (await conn.execute(text("SELECT parent_task_id, mode FROM tasks WHERE id = :id"),
                                  {"id": follow["task_id"]})).one()
    assert str(row.parent_task_id) == root
    assert row.mode == "high"  # inherits the thread's previous mode
