"""The API's verification and publication state machine, through the internal endpoints with the
verifier's and publisher's own tokens. No containers or git here; see test_verification_flow.py."""

import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from conftest import TOKEN, call, mcp_client
from sqlalchemy import text
from verification_helpers import (
    PUBLISHER_TOKEN,
    SHA,
    VERIFIER_TOKEN,
    configure_photonics,
    events,
    internal_http,
    publisher_client,
    reset_photonics,
    row,
    verifier_client,
    verifying_task,
)

from dep_api.config import Settings
from dep_api.policy import ProjectPolicy, check_id
from dep_api.verification import StepReport, VerificationReport, VerificationStore

pytestmark = pytest.mark.anyio

COMMANDS = ["cd backend && uv run pytest -q", "cd frontend && pnpm install --frozen-lockfile", "cd frontend && pnpm test"]
NETWORK = ["cd frontend && pnpm install --frozen-lockfile"]


@pytest.fixture(autouse=True)
async def photonics(db: Any, settings: Settings) -> AsyncIterator[None]:
    await configure_photonics(db, test_commands=COMMANDS, network=NETWORK)
    yield
    await reset_photonics(db, settings)


@pytest.fixture
async def http(settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    async with internal_http(settings) as client:
        yield client


def policy() -> ProjectPolicy:
    return ProjectPolicy(tuple(COMMANDS), tuple(NETWORK), tuple(_protected()))


def _protected() -> list[str]:
    return ["docker-compose.prod.yml", "scripts/deploy.sh", "scripts/backup.sh", "scripts/restore.sh",
            ".github/workflows/", "frontend/src/proxy.ts", "backend/app/seed/data/*.json"]


def steps(*, statuses: list[str] | None = None, commands: list[str] | None = None) -> list[StepReport]:
    commands = commands or COMMANDS
    statuses = statuses or ["passed"] * len(commands)
    return [
        StepReport(position=i, test_id=check_id(i, c), command=c, network=c in NETWORK, status=s,  # type: ignore[arg-type]
                   exit_code=0 if s == "passed" else (None if s == "skipped" else 1))
        for i, (c, s) in enumerate(zip(commands, statuses, strict=True))
    ]


def report(job_hash: str, *, status: str = "passed", sha: str = SHA, **overrides: Any) -> VerificationReport:
    data: dict[str, Any] = {"status": status, "commit_sha": sha, "base_sha": "b" * 40, "parent_sha": "b" * 40,
                            "policy_hash": job_hash, "sandbox_image": "dep-sandbox:test", "steps": steps()}
    data.update(overrides)
    return VerificationReport(**data)


async def test_internal_endpoints_need_the_role_token(http: httpx.AsyncClient) -> None:
    body = {"worker_id": "w"}
    for token in (None, TOKEN, PUBLISHER_TOKEN, "x" * 40):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        assert (await http.post("/internal/verifications/claim", json=body, headers=headers)).status_code == 401
    for token in (TOKEN, VERIFIER_TOKEN):
        headers = {"Authorization": f"Bearer {token}"}
        assert (await http.post("/internal/publications/claim", json=body, headers=headers)).status_code == 401
    ok = await http.post("/internal/verifications/claim", json=body,
                         headers={"Authorization": f"Bearer {VERIFIER_TOKEN}"})
    assert ok.status_code == 204  # nothing queued


async def test_mcp_token_cannot_reach_internal_endpoints_and_mcp_cannot_set_status(
    server: str, db: Any, http: httpx.AsyncClient
) -> None:
    task_id, vid = await verifying_task(db)
    resp = await http.post(f"/internal/verifications/{vid}/result", params={"worker_id": "w"},
                           headers={"Authorization": f"Bearer {TOKEN}"}, json={})
    assert resp.status_code == 401
    async with mcp_client(server) as client:
        result = await call(client, "get_task_verification", {"task_id": task_id})
        assert result["verification"]["status"] == "pending"
        # Extra arguments are ignored; there is no MCP path that writes verification state.
        again = await call(client, "get_task_verification", {"task_id": task_id, "status": "passed"})
        assert again["verification"]["status"] == "pending"
    assert (await row(db, "SELECT status FROM task_verifications WHERE id = :id", id=vid)).status == "pending"


async def test_passed_verification_is_published_and_then_requests_the_pull_request(
    db: Any, http: httpx.AsyncClient
) -> None:
    task_id, vid = await verifying_task(db)
    verifier = verifier_client(http)
    job = await verifier.claim_verification()
    assert job is not None and str(job.verification_id) == vid
    assert job.commit_sha == SHA and job.branch == f"dep/task-{task_id}" and job.repository == "wronski-tech/photonics"
    assert job.policy_hash == policy().hash and ProjectPolicy.from_dict(job.policy) == policy()
    assert await verifier.claim_verification() is None  # one at a time
    assert await verifier.verification_heartbeat(job.verification_id) is False

    assert await verifier.submit_verification(job.verification_id, report(job.policy_hash)) == "passed"
    v = await row(db, "SELECT status, base_sha, policy_hash FROM task_verifications WHERE id = :id", id=vid)
    assert (v.status, v.base_sha, v.policy_hash) == ("passed", "b" * 40, policy().hash)
    stored = await row(db, "SELECT count(*) AS n, bool_and(exit_code = 0) AS ok FROM task_verification_steps "
                           "WHERE verification_id = :id", id=vid)
    assert (stored.n, stored.ok) == (3, True)
    task = await row(db, "SELECT status, stage, pr_status FROM tasks WHERE id = :id", id=task_id)
    assert (task.status, task.stage, task.pr_status) == ("verifying", "publishing", "not_requested")

    publisher = publisher_client(http)
    pub = await publisher.claim_publication()
    assert pub is not None and pub.commit_sha == SHA and pub.base_sha == "b" * 40
    assert pub.fork_repository == "dep-bot/photonics" and pub.policy_hash == policy().hash
    assert await publisher.submit_publication(pub.publication_id, _published(pub.commit_sha)) == "published"
    task = await row(db, "SELECT status, stage, pr_status, finished_at FROM tasks WHERE id = :id", id=task_id)
    assert (task.status, task.stage, task.pr_status) == ("succeeded", "awaiting_pull_request", "pending")
    assert task.finished_at is not None
    types = [e.type for e in await events(db, task_id)]
    assert types == ["verification.started", "verification.completed", "publication.started", "publication.completed"]
    for e in await events(db, task_id):
        assert e.data["commit_sha"] == SHA and e.data["verification_id"] == vid
        assert e.data["policy_hash"] == policy().hash


def _published(sha: str) -> Any:
    from dep_api.verification import PublicationReport

    return PublicationReport(status="published", commit_sha=sha)


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        # A "passed" report that leaves out a configured check.
        (lambda h: report(h, steps=steps()[:2]), "must include every configured check"),
        # A check the policy does not contain.
        (lambda h: report(h, steps=steps(commands=[*COMMANDS[:2], "true"])), "not the configured command"),
        # A step marked passed with a non-zero exit code.
        (lambda h: report(h, steps=[*steps()[:2], steps()[2].model_copy(update={"exit_code": 1})]),
         "without a zero exit code"),
        # A step with the wrong network flag.
        (lambda h: report(h, steps=[steps()[0].model_copy(update={"network": True}), *steps()[1:]]),
         "wrong network setting"),
        # Another commit than the one claimed.
        (lambda h: report(h, sha="d" * 40), "does not match the claimed commit"),
        # Another policy hash than the one claimed.
        (lambda h: report("0" * 64), "does not match the claimed commit or policy"),
        # No base commit.
        (lambda h: report(h, base_sha=None), "must include every configured check"),
    ],
)
async def test_inconsistent_passed_reports_fail(db: Any, http: httpx.AsyncClient, make: Any, reason: str) -> None:
    task_id, vid = await verifying_task(db)
    verifier = verifier_client(http)
    job = await verifier.claim_verification()
    assert job is not None
    assert await verifier.submit_verification(job.verification_id, make(job.policy_hash)) == "failed"
    v = await row(db, "SELECT status, reason FROM task_verifications WHERE id = :id", id=vid)
    assert v.status == "failed" and reason in v.reason
    task = await row(db, "SELECT status, stage, pr_status FROM tasks WHERE id = :id", id=task_id)
    assert (task.status, task.stage, task.pr_status) == ("failed", "verification_failed", "skipped")
    assert (await row(db, "SELECT count(*) AS n FROM task_publications WHERE task_id = :id", id=task_id)).n == 0
    assert await publisher_client(http).claim_publication() is None


@pytest.mark.parametrize("status", ["failed", "timed_out", "blocked"])
async def test_failed_timed_out_and_blocked_verifications_fail_the_task(
    db: Any, http: httpx.AsyncClient, status: str
) -> None:
    task_id, vid = await verifying_task(db)
    verifier = verifier_client(http)
    job = await verifier.claim_verification()
    assert job is not None
    partial = steps(statuses=["passed", "timed_out" if status == "timed_out" else "failed", "skipped"])
    rep = report(job.policy_hash, status=status, steps=partial if status != "blocked" else [], reason="x")
    assert await verifier.submit_verification(job.verification_id, rep) == status
    task = await row(db, "SELECT status, stage, error FROM tasks WHERE id = :id", id=task_id)
    assert (task.status, task.stage) == ("failed", f"verification_{status}")
    assert [e.type for e in await events(db, task_id)][-1] == (
        "verification.blocked" if status == "blocked" else "verification.failed")
    assert await publisher_client(http).claim_publication() is None


async def test_policy_change_during_verification_invalidates_it(db: Any, http: httpx.AsyncClient) -> None:
    task_id, vid = await verifying_task(db)
    verifier = verifier_client(http)
    job = await verifier.claim_verification()
    assert job is not None
    await configure_photonics(db, test_commands=[*COMMANDS, "cd backend && uv run mypy app"], network=NETWORK)
    assert await verifier.submit_verification(job.verification_id, report(job.policy_hash)) == "invalidated"
    assert (await row(db, "SELECT status FROM tasks WHERE id = :id", id=task_id)).status == "failed"
    assert [e.type for e in await events(db, task_id)][-1] == "verification.invalidated"


@pytest.mark.parametrize("change", ["policy", "fork", "disabled"])
async def test_changes_after_verification_block_publication(db: Any, http: httpx.AsyncClient, change: str) -> None:
    task_id, vid = await verifying_task(db)
    verifier = verifier_client(http)
    job = await verifier.claim_verification()
    assert job is not None
    await verifier.submit_verification(job.verification_id, report(job.policy_hash))
    if change == "policy":
        await configure_photonics(db, protected=["docs/"])
    elif change == "fork":
        await configure_photonics(db, fork=("someone-else", "photonics"))
    else:
        await configure_photonics(db, enabled=False)
    assert await publisher_client(http).claim_publication() is None
    pub = await row(db, "SELECT status, reason FROM task_publications WHERE task_id = :id", id=task_id)
    assert pub.status == "failed"
    assert (await row(db, "SELECT status FROM tasks WHERE id = :id", id=task_id)).status == "failed"
    if change == "policy":
        assert (await row(db, "SELECT status FROM task_verifications WHERE id = :id", id=vid)).status == "invalidated"


@pytest.mark.parametrize(
    ("setup", "reason"),
    [
        ("cancelled", "the task is cancelled"),
        ("disabled", "is disabled"),
        ("no_fork", "no fork configured"),
        ("commit", "another commit than the task"),
        ("repository", "another repository than the project"),
    ],
)
async def test_claim_refuses_invalid_verifications(db: Any, http: httpx.AsyncClient, setup: str, reason: str) -> None:
    task_id, vid = await verifying_task(db)
    async with db.begin() as conn:
        if setup == "cancelled":
            await conn.execute(text("UPDATE tasks SET status = 'cancelled' WHERE id = :id"), {"id": task_id})
        elif setup == "commit":
            await conn.execute(text("UPDATE tasks SET commit_sha = :s WHERE id = :id"), {"id": task_id, "s": "e" * 40})
        elif setup == "repository":
            await conn.execute(text("UPDATE task_verifications SET repository = 'mallory/photonics' WHERE id = :id"),
                               {"id": vid})
    if setup == "disabled":
        await configure_photonics(db, enabled=False)
    elif setup == "no_fork":
        await configure_photonics(db, fork=None)
    assert await verifier_client(http).claim_verification() is None
    v = await row(db, "SELECT status, reason FROM task_verifications WHERE id = :id", id=vid)
    assert v.status == "invalidated" and reason in v.reason


async def test_only_the_claiming_worker_reports_once(db: Any, http: httpx.AsyncClient) -> None:
    await verifying_task(db)
    job = await verifier_client(http).claim_verification()
    assert job is not None
    with pytest.raises(httpx.HTTPStatusError) as exc:
        await verifier_client(http, "verifier-2").submit_verification(job.verification_id, report(job.policy_hash))
    assert exc.value.response.status_code == 409
    assert await verifier_client(http).submit_verification(job.verification_id, report(job.policy_hash)) == "passed"
    with pytest.raises(httpx.HTTPStatusError) as exc:
        await verifier_client(http).submit_verification(job.verification_id, report(job.policy_hash))
    assert exc.value.response.status_code == 409
    pub = await publisher_client(http).claim_publication()
    assert pub is not None
    with pytest.raises(httpx.HTTPStatusError):
        await publisher_client(http, "publisher-2").submit_publication(pub.publication_id, _published(SHA))


async def test_cancelling_a_verifying_task_invalidates_and_aborts(server: str, db: Any, http: httpx.AsyncClient) -> None:
    task_id, vid = await verifying_task(db)
    verifier = verifier_client(http)
    job = await verifier.claim_verification()
    assert job is not None
    async with mcp_client(server) as client:
        result = await call(client, "cancel_amp_task", {"task_id": task_id})
    assert result["status"] == "cancelled" and result["cancelled"] is True
    assert await verifier.verification_heartbeat(job.verification_id) is True  # the verifier stops
    with pytest.raises(httpx.HTTPStatusError):
        await verifier.submit_verification(job.verification_id, report(job.policy_hash))
    v = await row(db, "SELECT status, reason FROM task_verifications WHERE id = :id", id=vid)
    assert (v.status, v.reason) == ("invalidated", "the task was cancelled")
    task = await row(db, "SELECT status, pr_status FROM tasks WHERE id = :id", id=task_id)
    assert (task.status, task.pr_status) == ("cancelled", "skipped")


async def test_reaper_requeues_stale_runs_then_gives_up(db: Any, http: httpx.AsyncClient) -> None:
    task_id, vid = await verifying_task(db)
    store = VerificationStore(engine=db, stale_seconds=30, max_attempts=2, pending_timeout_minutes=60)
    for attempt in (1, 2):
        job = await verifier_client(http).claim_verification()
        assert job is not None
        async with db.begin() as conn:
            await conn.execute(text("UPDATE task_verifications SET heartbeat_at = now() - interval '1 hour' "
                                    "WHERE id = :id"), {"id": vid})
        await store.reap()
        v = await row(db, "SELECT status, attempts FROM task_verifications WHERE id = :id", id=vid)
        assert (v.status, v.attempts) == (("pending", 1) if attempt == 1 else ("failed", 2))
    assert (await row(db, "SELECT status FROM tasks WHERE id = :id", id=task_id)).status == "failed"


async def test_reaper_fails_verifications_nobody_claims(db: Any) -> None:
    task_id, vid = await verifying_task(db)
    async with db.begin() as conn:
        await conn.execute(text("UPDATE task_verifications SET created_at = now() - interval '3 hours' WHERE id = :id"),
                           {"id": vid})
    await VerificationStore(engine=db).reap()
    v = await row(db, "SELECT status, reason FROM task_verifications WHERE id = :id", id=vid)
    assert v.status == "failed" and "no verifier claimed" in v.reason
    assert (await row(db, "SELECT status FROM tasks WHERE id = :id", id=task_id)).status == "failed"


async def test_a_verifying_task_holds_the_single_active_slot(db: Any) -> None:
    await verifying_task(db)
    with pytest.raises(Exception, match="tasks_single_active_idx"):
        async with db.begin() as conn:
            await conn.execute(text(
                "INSERT INTO tasks (project_id, kind, title, prompt, mode, idempotency_key, status) "
                "SELECT id, 'start', 't', 'p', 'low', :k, 'running' FROM projects WHERE slug = 'photonics'"),
                {"k": str(uuid.uuid4())})
