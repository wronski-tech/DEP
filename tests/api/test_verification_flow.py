"""End to end on one machine: agent workspace -> verifier (real git, real containers, real PostgreSQL
sidecar) -> internal API -> publisher -> fork, with local bare repositories standing in for GitHub.

Requires Docker and the dev PostgreSQL; skipped without a container runtime. The runner host uses rootless
Podman, which is not exercised here."""

import asyncio
import os
import shutil
import subprocess
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import text
from verification_helpers import (
    PUBLISHER_TOKEN,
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
from dep_api.publisher import Publisher, PublisherSettings
from dep_api.verification import PublicationJob
from dep_api.verifier.__main__ import run_one
from dep_api.verifier.config import VerifierSettings
from dep_api.verifier.sandbox import ContainerRuntime
from dep_api.verifier.verify import Verifier

RUNTIME = "docker"
IMAGE = "dep-verifier-test:1"
DB_IMAGE = (Path(__file__).resolve().parents[2] / "infrastructure/verifier/db-image.ref").read_text().strip()
TESTS = Path(__file__).resolve().parents[1]


def _available() -> bool:
    if not shutil.which(RUNTIME) or subprocess.run([RUNTIME, "info"], capture_output=True).returncode != 0:
        return False
    return subprocess.run([RUNTIME, "image", "inspect", DB_IMAGE], capture_output=True).returncode == 0


pytestmark = [pytest.mark.anyio, pytest.mark.skipif(not _available(), reason=f"{RUNTIME} or {DB_IMAGE} missing")]

GIT_ENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "PATH": os.environ["PATH"],
           "GIT_AUTHOR_NAME": "Amp", "GIT_AUTHOR_EMAIL": "amp@x", "GIT_COMMITTER_NAME": "Amp",
           "GIT_COMMITTER_EMAIL": "amp@x"}


def sh(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
                          env=GIT_ENV).stdout.strip()


class World:
    """GitHub stand-ins and the runner host's directories under one temp dir."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.upstream = root / "github/wronski-tech/photonics.git"
        self.fork = root / "github/dep-bot/photonics.git"
        self.agent = root / "srv/amp-workspaces/photonics"
        self.publisher_key = root / "var/lib/dep-publisher/.ssh/fork_rw"
        self.marker = root / "host-marker"
        seed = root / "seed"
        seed.mkdir(parents=True)
        sh(seed, "init", "-q", "-b", "main")
        for path, content in {"README.md": "Photonics\n", "scripts/deploy.sh": "deploy\n",
                              "check.sh": "test -f README.md\n"}.items():
            (seed / path).parent.mkdir(parents=True, exist_ok=True)
            (seed / path).write_text(content)
        sh(seed, "add", "-A")
        sh(seed, "commit", "-qm", "base")
        self.upstream.parent.mkdir(parents=True)
        self.fork.parent.mkdir(parents=True)
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(self.upstream)], check=True, env=GIT_ENV)
        subprocess.run(["git", "clone", "-q", "--bare", str(self.upstream), str(self.fork)], check=True, env=GIT_ENV)
        self.agent.parent.mkdir(parents=True)
        subprocess.run(["git", "clone", "-q", str(self.upstream), str(self.agent)], check=True, env=GIT_ENV)
        self.publisher_key.parent.mkdir(parents=True)
        self.publisher_key.write_text("PLANTED-FORK-KEY")
        self.publisher_key.chmod(0o600)
        (root / "work").mkdir()
        (root / "verified").mkdir()
        (root / "publisher-work").mkdir()

    def plant_hostile_config(self) -> None:
        """Any git command run on the agent's repository outside a sandbox now creates the marker."""
        hooks = self.root / "hooks"
        hooks.mkdir()
        for hook in ("post-checkout", "pre-push", "reference-transaction"):
            (hooks / hook).write_text(f"#!/bin/sh\ntouch {self.marker}\n")
            (hooks / hook).chmod(0o755)
        sh(self.agent, "config", "core.fsmonitor", f"touch {self.marker}")
        sh(self.agent, "config", "core.hooksPath", str(hooks))
        sh(self.agent, "config", "uploadpack.packObjectsHook", f"touch {self.marker}")
        assert not self.marker.exists()

    def commit(self, branch: str, files: dict[str, str | None], message: str = "change") -> str:
        if branch not in sh(self.agent, "branch", "--list", branch):
            sh(self.agent, "checkout", "-qb", branch, "origin/main")
        for path, content in files.items():
            target = self.agent / path
            if content is None:
                target.unlink()
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
        sh(self.agent, "add", "-A")
        sh(self.agent, "commit", "-qm", message)
        return sh(self.agent, "rev-parse", "HEAD")

    def remote_head(self, repo: Path, branch: str) -> str:
        out = subprocess.run(["git", "--git-dir", str(repo), "rev-parse", "--verify", "-q", f"refs/heads/{branch}"],
                             capture_output=True, text=True, env=GIT_ENV)
        return out.stdout.strip()


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    # Make the tree readable for the sandbox user, as group membership does on the runner host.
    os.chmod(tmp_path, 0o755)
    yield World(tmp_path)


@pytest.fixture
async def http(settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    async with internal_http(settings) as client:
        yield client


@pytest.fixture(autouse=True)
async def project(db: Any, settings: Settings) -> AsyncIterator[None]:
    yield
    await reset_photonics(db, settings)


def verifier(world: World, **overrides: Any) -> Verifier:
    values: dict[str, Any] = dict(
        api_url="http://127.0.0.1", token=VERIFIER_TOKEN, project="photonics", repository="wronski-tech/photonics",
        upstream_url=str(world.upstream), agent_workspace=world.agent, work_dir=world.root / "work",
        verified_dir=world.root / "verified", runtime=RUNTIME, sandbox_image=IMAGE, db_image=DB_IMAGE,
        db_name="photonics_test", db_url_scheme="postgresql+psycopg", db_env_vars=["DATABASE_URL", "TEST_DATABASE_URL"],
        memory_mb=512, cpus=1.0, command_timeout_s=60, network_mode="bridge", db_log_driver="json-file",
    )
    values.update(overrides)
    return Verifier(VerifierSettings(**values), ContainerRuntime(RUNTIME))


def publisher(world: World, **overrides: Any) -> Publisher:
    values: dict[str, Any] = dict(
        api_url="http://127.0.0.1", token=PUBLISHER_TOKEN, project="photonics", repository="wronski-tech/photonics",
        fork_repository="dep-bot/photonics", fork_push_url=str(world.fork), verified_dir=world.root / "verified",
        work_dir=world.root / "publisher-work",
    )
    values.update(overrides)
    return Publisher(PublisherSettings(**values))


async def setup_task(db: Any, world: World, files: dict[str, str | None], commands: list[str],
                     network: list[str] | None = None) -> tuple[str, str, str]:
    await configure_photonics(db, test_commands=commands, network=network or [],
                              protected=["scripts/deploy.sh", ".github/workflows/"])
    task_id = str(uuid.uuid4())
    sha = world.commit(f"dep/task-{task_id}", files)
    # verifying_task names the branch after the task id it generates, so align it.
    tid, vid = await verifying_task(db, sha=sha)
    sh(world.agent, "branch", "-m", f"dep/task-{task_id}", f"dep/task-{tid}")
    return tid, vid, sha


def leftover_containers() -> str:
    return subprocess.run([RUNTIME, "ps", "-a", "--filter", "label=dep.verifier=1", "--format", "{{.Names}}"],
                          capture_output=True, text=True, check=True).stdout.strip()


async def test_verified_commit_is_published_to_the_fork_only(
    db: Any, world: World, http: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("DEP_VERIFIER_TOKEN", "DEP_PUBLISHER_TOKEN", "AMP_API_KEY"):
        monkeypatch.setenv(name, "PLANTED-SECRET")
    net = "wget -q -T 5 -O /dev/null http://example.com/ || true"  # network commands get the bridge, no database
    commands = [
        "test -f docs/new.md",
        "sh check.sh",
        # The checks get the throwaway database on the internal network ...
        'test -n "$DATABASE_URL" && test "$DATABASE_URL" = "$TEST_DATABASE_URL" && nc -z -w 3 db 5432',
        # ... but not the publisher's key (planted on this host), tokens from the verifier's environment,
        # the agent's workspace, or the runtime socket.
        f"! cat {world.publisher_key} && ! env | grep -q PLANTED && ! ls {world.agent} && ! test -e /var/run/docker.sock",
        f'test -z "$DATABASE_URL" && {net}',
    ]
    task_id, vid, sha = await setup_task(db, world, {"docs/new.md": "new\n"}, commands, network=[commands[-1]])
    world.plant_hostile_config()
    v = verifier(world)
    job = await verifier_client(http).claim_verification()
    assert job is not None
    status = await run_one(v, verifier_client(http), job, heartbeat_s=1)
    rec = await row(db, "SELECT status, reason, base_sha, parent_sha FROM task_verifications WHERE id = :id", id=vid)
    assert status == "passed", rec.reason
    base = sh(world.agent, "rev-parse", "origin/main")
    assert (rec.base_sha, rec.parent_sha) == (base, base)
    async with db.connect() as conn:
        stored = list(await conn.execute(text(
            "SELECT position, command, network, status, exit_code, timed_out FROM task_verification_steps "
            "WHERE verification_id = :id ORDER BY position"), {"id": vid}))
    assert [(s.command, s.network, s.status, s.exit_code, s.timed_out) for s in stored] == [
        (c, c == commands[-1], "passed", 0, False) for c in commands]
    assert (world.root / "verified" / f"{vid}.bundle").exists()
    assert list((world.root / "work").iterdir()) == []  # the run's directory is gone
    assert leftover_containers() == ""
    assert not world.marker.exists()  # git never ran on the agent's repository outside a sandbox

    pub = publisher(world)
    job2 = await publisher_client(http).claim_publication()
    assert job2 is not None and job2.commit_sha == sha
    assert world.remote_head(world.fork, f"dep/task-{task_id}") == ""
    from dep_api.publisher import run_one as publish_one
    assert await publish_one(pub, publisher_client(http), job2) == "published"
    assert world.remote_head(world.fork, f"dep/task-{task_id}") == sha
    assert world.remote_head(world.upstream, f"dep/task-{task_id}") == ""  # never the upstream
    task = await row(db, "SELECT status, pr_status FROM tasks WHERE id = :id", id=task_id)
    assert (task.status, task.pr_status) == ("succeeded", "pending")
    # Publishing the same verified commit again is a no-op success.
    assert (await pub.publish(job2)).status == "published"
    types = [e.type for e in await events(db, task_id)]
    assert types == ["verification.started", "verification.completed", "publication.started", "publication.completed"]


@pytest.mark.parametrize(
    ("files", "commands", "status", "reason", "steps"),
    [
        ({"docs/new.md": "x"}, ["true", "exit 3", "echo never"], "failed", "check 2 (exit 3) failed",
         [("passed", 0), ("failed", 3), ("skipped", None)]),
        ({"docs/new.md": "x"}, ["sleep 30"], "timed_out", "timed_out", [("timed_out", 137)]),
        ({"scripts/deploy.sh": "evil\n"}, ["true"], "blocked", "protected paths: scripts/deploy.sh", []),
        ({"check.sh": None, ".github/workflows/x.yml": "x"}, ["true"], "blocked",
         "protected paths: .github/workflows/x.yml", []),
    ],
)
async def test_failing_and_blocked_commits_are_not_published(
    db: Any, world: World, http: httpx.AsyncClient, files: dict[str, str | None], commands: list[str], status: str,
    reason: str, steps: list[tuple[str, int | None]],
) -> None:
    task_id, vid, sha = await setup_task(db, world, files, commands)
    job = await verifier_client(http).claim_verification()
    assert job is not None
    assert await run_one(verifier(world, command_timeout_s=3), verifier_client(http), job, heartbeat_s=1) == status
    rec = await row(db, "SELECT reason FROM task_verifications WHERE id = :id", id=vid)
    assert reason in rec.reason
    async with db.connect() as conn:
        stored = [(s.status, s.exit_code) for s in await conn.execute(text(
            "SELECT status, exit_code FROM task_verification_steps WHERE verification_id = :id ORDER BY position"),
            {"id": vid})]
    assert stored == steps
    assert not (world.root / "verified" / f"{vid}.bundle").exists()
    assert await publisher_client(http).claim_publication() is None
    assert world.remote_head(world.fork, f"dep/task-{task_id}") == ""
    assert (await row(db, "SELECT status FROM tasks WHERE id = :id", id=task_id)).status == "failed"
    assert leftover_containers() == ""


async def test_branch_moved_after_the_report_is_blocked(db: Any, world: World, http: httpx.AsyncClient) -> None:
    task_id, vid, sha = await setup_task(db, world, {"docs/new.md": "x"}, ["true"])
    world.commit(f"dep/task-{task_id}", {"docs/other.md": "y"})  # the agent kept going after reporting
    job = await verifier_client(http).claim_verification()
    assert job is not None
    assert await run_one(verifier(world), verifier_client(http), job, heartbeat_s=1) == "blocked"
    assert "not the reported commit" in (await row(db, "SELECT reason FROM task_verifications WHERE id = :id",
                                                   id=vid)).reason


async def test_submodules_are_blocked(db: Any, world: World, http: httpx.AsyncClient) -> None:
    task_id, vid, _ = await setup_task(db, world, {"docs/new.md": "x"}, ["true"])
    base = sh(world.agent, "rev-parse", "origin/main")
    sh(world.agent, "update-index", "--add", "--cacheinfo", f"160000,{base},vendor/lib")
    sh(world.agent, "commit", "-qm", "add submodule")
    sha = sh(world.agent, "rev-parse", "HEAD")
    async with db.begin() as conn:
        await conn.execute(text("UPDATE tasks SET commit_sha = :s WHERE id = :id"), {"s": sha, "id": task_id})
        await conn.execute(text("UPDATE task_verifications SET commit_sha = :s WHERE id = :id"), {"s": sha, "id": vid})
    job = await verifier_client(http).claim_verification()
    assert job is not None
    assert await run_one(verifier(world), verifier_client(http), job, heartbeat_s=1) == "blocked"
    assert "submodules" in (await row(db, "SELECT reason FROM task_verifications WHERE id = :id", id=vid)).reason


async def test_cancelling_mid_run_stops_without_a_report(db: Any, world: World, http: httpx.AsyncClient,
                                                         settings: Settings) -> None:
    task_id, vid, _ = await setup_task(db, world, {"docs/new.md": "x"}, ["sleep 30"])
    job = await verifier_client(http).claim_verification()
    assert job is not None

    async def cancel_soon() -> None:
        await asyncio.sleep(3)
        from dep_api.verification import VerificationStore

        async with db.begin() as conn:
            await conn.execute(text("UPDATE tasks SET status = 'cancelled' WHERE id = :id"), {"id": task_id})
            await VerificationStore(engine=db).cancel_task(conn, uuid.UUID(task_id))

    canceller = asyncio.create_task(cancel_soon())
    assert await run_one(verifier(world), verifier_client(http), job, heartbeat_s=1) is None
    await canceller
    assert (await row(db, "SELECT status FROM task_verifications WHERE id = :id", id=vid)).status == "invalidated"
    assert leftover_containers() == ""


async def test_publisher_refuses_jobs_that_do_not_match(db: Any, world: World, http: httpx.AsyncClient) -> None:
    task_id, vid, sha = await setup_task(db, world, {"docs/new.md": "x"}, ["true"])
    job = await verifier_client(http).claim_verification()
    assert job is not None
    assert await run_one(verifier(world), verifier_client(http), job, heartbeat_s=1) == "passed"
    good = await publisher_client(http).claim_publication()
    assert good is not None
    pub = publisher(world)
    cases: list[tuple[dict[str, Any], str]] = [
        ({"fork_repository": "mallory/photonics"}, "another fork"),
        ({"fork_repository": "wronski-tech/photonics"}, "another fork"),
        ({"repository": "dep-bot/photonics"}, "does not serve"),
        ({"policy_hash": "0" * 64}, "does not match its hash"),
        ({"commit_sha": "d" * 40}, "exactly the verified commit"),
        ({"verification_id": uuid.uuid4()}, "bundle is missing"),
        ({"branch": "main"}, "invalid branch"),
    ]
    for change, reason in cases:
        result = await pub.publish(PublicationJob(**{**good.model_dump(), **change}))
        assert result.status == "failed" and reason in (result.reason or ""), (change, result.reason)
    assert world.remote_head(world.fork, f"dep/task-{task_id}") == ""
    # A protected path in the verified commit itself (the policy changed meaning, or a bug upstream).
    protected = PublicationJob(**{**good.model_dump(), "policy": {**good.policy, "protected_paths": ["docs/"]}})
    from dep_api.policy import ProjectPolicy
    protected = PublicationJob(**{**protected.model_dump(),
                                  "policy_hash": ProjectPolicy.from_dict(protected.policy).hash})
    result = await pub.publish(protected)
    assert result.status == "failed" and "protected paths: docs/new.md" in (result.reason or "")
    assert world.remote_head(world.fork, f"dep/task-{task_id}") == ""
    assert (await pub.publish(good)).status == "published"


async def test_publisher_configuration_cannot_point_at_the_upstream(world: World) -> None:
    with pytest.raises(ValidationError, match="must not be the upstream"):
        publisher(world, fork_repository="wronski-tech/photonics", fork_push_url=str(world.upstream))
    with pytest.raises(ValidationError, match="must point to fork_repository"):
        publisher(world, fork_push_url=str(world.upstream))
    with pytest.raises(ValidationError, match="must point to fork_repository"):
        publisher(world, fork_push_url="git@github.com:wronski-tech/photonics.git")
    assert publisher(world, fork_push_url="git@github-photonics-fork:dep-bot/photonics.git")


async def test_network_checks_stop_when_the_egress_firewall_is_missing(
    db: Any, world: World, http: httpx.AsyncClient
) -> None:
    """Docker's bridge reaches the internet, which a canary stands for: the self-test must refuse to run
    the network check and leave the run unreported (infrastructure error, retried after a fix)."""
    net = "touch /workspace/ran-the-network-check"
    task_id, vid, _ = await setup_task(db, world, {"docs/new.md": "x"}, ["true", net], network=[net])
    v = verifier(world, egress_canaries=["1.1.1.1:443"])
    job = await verifier_client(http).claim_verification()
    assert job is not None
    assert await run_one(v, verifier_client(http), job, heartbeat_s=1) is None
    rec = await row(db, "SELECT status FROM task_verifications WHERE id = :id", id=vid)
    assert rec.status == "running"  # not reported: the reaper requeues it
    async with db.connect() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM task_verification_steps WHERE verification_id = :id"),
                                   {"id": vid})).scalar() == 0
    assert leftover_containers() == ""


async def test_a_failing_check_reports_the_bounded_database_log(db: Any, world: World, http: httpx.AsyncClient) -> None:
    """The test database's log tail is attached to the failing step, without the per-run password.
    A malformed startup packet makes PostgreSQL log a warning without needing a client in the image."""
    command = 'printf "GET / HTTP/1.0\\r\\n\\r\\n" | nc -w 2 db 5432; echo "$DATABASE_URL" > /dev/null; exit 1'
    task_id, vid, _ = await setup_task(db, world, {"docs/new.md": "x"}, [command])
    v = verifier(world)
    job = await verifier_client(http).claim_verification()
    assert job is not None
    assert await run_one(v, verifier_client(http), job, heartbeat_s=1) == "failed"
    step = await row(db, "SELECT stderr FROM task_verification_steps WHERE verification_id = :id", id=vid)
    assert "last lines of the test database log" in step.stderr
    assert "unsupported frontend protocol" in step.stderr or "invalid length of startup packet" in step.stderr
    assert "dep_test:" not in step.stderr  # no connection string or password
    assert leftover_containers() == ""


async def test_runs_refuse_a_work_directory_without_a_quota(db: Any, world: World, http: httpx.AsyncClient) -> None:
    task_id, vid, _ = await setup_task(db, world, {"docs/new.md": "x"}, ["true"])
    v = verifier(world, work_quota_max_mb=1)  # the test filesystem is far larger than 1 MiB
    job = await verifier_client(http).claim_verification()
    assert job is not None
    assert await run_one(v, verifier_client(http), job, heartbeat_s=1) is None
    assert (await row(db, "SELECT status FROM task_verifications WHERE id = :id", id=vid)).status == "running"
