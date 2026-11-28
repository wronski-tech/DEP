"""Verification and publication state machine, owned by the API.

Only the internal endpoints in dep_api.internal call these functions, authenticated with the verifier's
or the publisher's own token; MCP tools only read. Every transition runs in one transaction with the
affected rows locked, and re-checks the task, the project and the policy hash before it accepts
anything, so a stale or forged report can at worst fail a task, never pass one.
"""

import json
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from dep_api.policy import BRANCH_RE, ProjectPolicy

log = logging.getLogger("dep.verification")

MAX_OUTPUT_CHARS = 65536
SHA_PATTERN = r"^[0-9a-f]{40}$"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ClaimRequest(Strict):
    worker_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")


class VerificationJob(Strict):
    verification_id: uuid.UUID
    task_id: uuid.UUID
    project_id: uuid.UUID
    project: str
    repository: str
    default_branch: str
    branch: str
    commit_sha: str
    policy: dict[str, Any]
    policy_hash: str


class StepReport(Strict):
    position: int = Field(ge=0, le=199)
    test_id: str = Field(max_length=64)
    command: str = Field(max_length=2000)
    network: bool
    status: Literal["passed", "failed", "timed_out", "skipped", "error"]
    exit_code: int | None = None
    timed_out: bool = False
    signal: str | None = Field(default=None, max_length=32)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_ms: int | None = Field(default=None, ge=0)
    stdout: str = Field(default="", max_length=MAX_OUTPUT_CHARS)
    stderr: str = Field(default="", max_length=MAX_OUTPUT_CHARS)
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    sandbox_id: str | None = Field(default=None, max_length=128)


class VerificationReport(Strict):
    status: Literal["passed", "failed", "timed_out", "blocked"]
    reason: str | None = Field(default=None, max_length=2000)
    commit_sha: str = Field(pattern=SHA_PATTERN)
    base_sha: str | None = Field(default=None, pattern=SHA_PATTERN)
    parent_sha: str | None = Field(default=None, pattern=SHA_PATTERN)
    policy_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    sandbox_image: str | None = Field(default=None, max_length=300)
    steps: list[StepReport] = Field(default_factory=list, max_length=200)


class PublicationJob(Strict):
    publication_id: uuid.UUID
    verification_id: uuid.UUID
    task_id: uuid.UUID
    project_id: uuid.UUID
    project: str
    repository: str
    fork_repository: str
    branch: str
    commit_sha: str
    base_sha: str
    policy: dict[str, Any]
    policy_hash: str


class PublicationReport(Strict):
    status: Literal["published", "failed"]
    reason: str | None = Field(default=None, max_length=2000)
    commit_sha: str = Field(pattern=SHA_PATTERN)


class HeartbeatResponse(Strict):
    abort: bool


class Conflict(Exception):
    """The caller does not own the row or it is no longer in the expected state."""


def project_policy(project: Any) -> ProjectPolicy:
    return ProjectPolicy(tuple(project.test_commands), tuple(project.network_test_commands),
                         tuple(project.protected_paths))


def current_policy_hash(project: Any) -> str | None:
    try:
        policy = project_policy(project)
        policy.validate()
    except ValueError:
        return None
    return policy.hash


async def _event(conn: AsyncConnection, task_id: Any, type_: str, data: dict[str, Any]) -> None:
    await conn.execute(text("INSERT INTO task_events (task_id, type, data) VALUES (:id, :t, :d)"),
                       {"id": task_id, "t": type_, "d": json.dumps(data, default=str)})


def _event_data(row: Any, **extra: Any) -> dict[str, Any]:
    return {"project_id": str(row.project_id), "commit_sha": row.commit_sha, "verification_id": str(row.vid),
            "policy_hash": row.policy_hash, **extra}


async def _fail_task(conn: AsyncConnection, task_id: Any, stage: str, code: str, message: str) -> None:
    await conn.execute(
        text(
            "UPDATE tasks SET status = 'failed', stage = :stage, error = :error, finished_at = now(), "
            "  pr_status = CASE WHEN create_pull_request THEN 'skipped' ELSE pr_status END, updated_at = now() "
            "WHERE id = :id AND status = 'verifying'"
        ),
        {"id": task_id, "stage": stage, "error": json.dumps({"code": code, "message": message[:2000]})},
    )


_ROW = (
    "SELECT v.id AS vid, v.task_id, v.project_id, v.repository, v.branch, v.commit_sha, v.status, v.worker_id, "
    "  v.policy, v.policy_hash, v.base_sha, v.attempts, "
    "  t.status AS task_status, t.commit_sha AS task_commit_sha, t.project_id AS task_project_id, "
    "  t.parent_task_id, t.create_pull_request, "
    "  p.slug, p.enabled, p.repo_owner, p.repo_name, p.default_branch, p.test_commands, "
    "  p.network_test_commands, p.protected_paths, p.fork_owner, p.fork_repo_name, p.fork_required "
    "FROM task_verifications v JOIN tasks t ON t.id = v.task_id JOIN projects p ON p.id = v.project_id "
)


@dataclass(frozen=True)
class VerificationStore:
    engine: AsyncEngine
    stale_seconds: int = 120
    max_attempts: int = 3
    pending_timeout_minutes: int = 120

    # ---- verifier ----------------------------------------------------------------------------------

    async def claim_verification(self, worker_id: str) -> VerificationJob | None:
        while True:
            async with self.engine.begin() as conn:
                row = (await conn.execute(text(
                    _ROW + "WHERE v.status = 'pending' ORDER BY v.created_at LIMIT 1 FOR UPDATE OF v SKIP LOCKED"
                ))).one_or_none()
                if row is None:
                    return None
                problem = _claim_problem(row)
                if problem is None:
                    policy = project_policy(row)
                    try:
                        policy.validate()
                    except ValueError as exc:
                        problem = str(exc)
                if problem is not None:
                    await self._close_verification(conn, row, "invalidated", problem)
                    continue
                await conn.execute(
                    text(
                        "UPDATE task_verifications SET status = 'running', policy = :policy, policy_hash = :hash, "
                        "  worker_id = :worker, attempts = attempts + 1, heartbeat_at = now(), "
                        "  started_at = now(), updated_at = now() WHERE id = :id"
                    ),
                    {"id": row.vid, "policy": json.dumps(policy.as_dict()), "hash": policy.hash, "worker": worker_id},
                )
                await conn.execute(text("UPDATE tasks SET stage = 'verifying', updated_at = now() WHERE id = :id"),
                                   {"id": row.task_id})
                await _event(conn, row.task_id, "verification.started",
                             {**_event_data(row), "policy_hash": policy.hash, "worker": worker_id})
                return VerificationJob(
                    verification_id=row.vid, task_id=row.task_id, project_id=row.project_id, project=row.slug,
                    repository=row.repository, default_branch=row.default_branch, branch=row.branch,
                    commit_sha=row.commit_sha, policy=policy.as_dict(), policy_hash=policy.hash,
                )

    async def heartbeat(self, verification_id: uuid.UUID, worker_id: str) -> HeartbeatResponse:
        async with self.engine.begin() as conn:
            row = (await conn.execute(
                text(
                    "UPDATE task_verifications v SET heartbeat_at = now() FROM tasks t "
                    "WHERE v.id = :id AND v.status = 'running' AND v.worker_id = :worker AND t.id = v.task_id "
                    "RETURNING t.status"
                ),
                {"id": verification_id, "worker": worker_id},
            )).one_or_none()
        return HeartbeatResponse(abort=row is None or row.status != "verifying")

    async def submit_verification(self, verification_id: uuid.UUID, worker_id: str,
                                  report: VerificationReport) -> str:
        """Record the verifier's report. Returns the final status, which may be stricter than reported."""
        async with self.engine.begin() as conn:
            row = (await conn.execute(text(_ROW + "WHERE v.id = :id FOR UPDATE OF v"),
                                      {"id": verification_id})).one_or_none()
            if row is None or row.status != "running" or row.worker_id != worker_id:
                raise Conflict("verification is not running for this worker")

            policy = ProjectPolicy.from_dict(row.policy)
            invalidated = None
            if current_policy_hash(row) != row.policy_hash:
                invalidated = "the project's test policy changed during verification"
            elif row.task_status != "verifying" or row.task_commit_sha != row.commit_sha:
                invalidated = f"the task is {row.task_status} or its commit changed"
            status, reason = judge_report(report, policy, row.commit_sha, row.policy_hash, invalidated)
            steps_ok, _ = _check_steps(report, policy)

            if steps_ok:
                for step in report.steps:
                    await conn.execute(text(
                        "INSERT INTO task_verification_steps (verification_id, position, test_id, command, network, "
                        "  status, exit_code, timed_out, signal, started_at, finished_at, duration_ms, stdout, stderr, "
                        "  stdout_truncated, stderr_truncated, sandbox_id) VALUES (:vid, :position, :test_id, :command, "
                        "  :network, :status, :exit_code, :timed_out, :signal, :started_at, :finished_at, :duration_ms, "
                        "  :stdout, :stderr, :stdout_truncated, :stderr_truncated, :sandbox_id)"
                    ), {"vid": row.vid, **step.model_dump()})
            await conn.execute(
                text(
                    "UPDATE task_verifications SET status = :status, reason = :reason, base_sha = :base, "
                    "  parent_sha = :parent, sandbox_image = :image, finished_at = now(), updated_at = now() "
                    "WHERE id = :id"
                ),
                {"id": row.vid, "status": status, "reason": reason, "base": report.base_sha,
                 "parent": report.parent_sha, "image": report.sandbox_image},
            )
            data = _event_data(row, status=status, reason=reason)
            if status == "passed":
                await conn.execute(
                    text(
                        "INSERT INTO task_publications (task_id, verification_id, project_id, fork_repository, branch, "
                        "  commit_sha) VALUES (:task, :vid, :project, :fork, :branch, :sha)"
                    ),
                    {"task": row.task_id, "vid": row.vid, "project": row.project_id, "branch": row.branch,
                     "sha": row.commit_sha, "fork": f"{row.fork_owner}/{row.fork_repo_name}"},
                )
                await conn.execute(text("UPDATE tasks SET stage = 'publishing', updated_at = now() WHERE id = :id"),
                                   {"id": row.task_id})
                await _event(conn, row.task_id, "verification.completed", data)
            else:
                await _event(conn, row.task_id, _status_event(status), data)
                await _fail_task(conn, row.task_id, f"verification_{status}", f"verification_{status}",
                                 reason or f"verification {status}")
        log.info("verification finished", extra={"ctx": {"verification_id": str(verification_id), "status": status}})
        return status

    # ---- publisher ---------------------------------------------------------------------------------

    async def claim_publication(self, worker_id: str) -> PublicationJob | None:
        while True:
            async with self.engine.begin() as conn:
                row = (await conn.execute(text(
                    "SELECT pub.id AS pid, pub.fork_repository, pub.commit_sha AS pub_sha, pub.branch AS pub_branch, "
                    "  pub.verification_id AS pub_vid, v.status AS v_status, sub.* FROM task_publications pub "
                    "JOIN task_verifications v ON v.id = pub.verification_id "
                    "JOIN LATERAL (" + _ROW + "WHERE v.id = pub.verification_id) sub ON true "
                    "WHERE pub.status = 'pending' ORDER BY pub.created_at LIMIT 1 FOR UPDATE OF pub, v SKIP LOCKED"
                ))).one_or_none()
                if row is None:
                    return None
                fork = f"{row.fork_owner}/{row.fork_repo_name}" if row.fork_owner else None
                problem = None
                if row.v_status != "passed":
                    problem = f"verification is {row.v_status}, not passed"
                elif current_policy_hash(row) != row.policy_hash:
                    problem = "the project's test policy changed after verification"
                    await self._close_verification(conn, row, "invalidated", problem, fail_task=False)
                elif row.task_status != "verifying" or not (row.task_commit_sha == row.pub_sha == row.commit_sha):
                    problem = f"the task is {row.task_status} or its commit changed"
                elif not row.enabled:
                    problem = f"project {row.slug} is disabled"
                elif fork is None or fork != row.fork_repository:
                    problem = "the project's fork changed after verification"
                if problem is not None:
                    await self._fail_publication(conn, row, problem)
                    continue
                await conn.execute(
                    text(
                        "UPDATE task_publications SET status = 'publishing', worker_id = :worker, "
                        "  attempts = attempts + 1, heartbeat_at = now(), started_at = now(), updated_at = now() "
                        "WHERE id = :id"
                    ),
                    {"id": row.pid, "worker": worker_id},
                )
                await _event(conn, row.task_id, "publication.started",
                             _event_data(row, publication_id=str(row.pid), fork_repository=row.fork_repository))
                return PublicationJob(
                    publication_id=row.pid, verification_id=row.vid, task_id=row.task_id, project_id=row.project_id,
                    project=row.slug, repository=row.repository, fork_repository=row.fork_repository,
                    branch=row.branch, commit_sha=row.commit_sha, base_sha=row.base_sha, policy=row.policy,
                    policy_hash=row.policy_hash,
                )

    async def publication_heartbeat(self, publication_id: uuid.UUID, worker_id: str) -> HeartbeatResponse:
        async with self.engine.begin() as conn:
            row = (await conn.execute(
                text(
                    "UPDATE task_publications SET heartbeat_at = now() "
                    "WHERE id = :id AND status = 'publishing' AND worker_id = :worker RETURNING id"
                ),
                {"id": publication_id, "worker": worker_id},
            )).one_or_none()
        return HeartbeatResponse(abort=row is None)

    async def submit_publication(self, publication_id: uuid.UUID, worker_id: str, report: PublicationReport) -> str:
        async with self.engine.begin() as conn:
            row = (await conn.execute(text(
                "SELECT pub.id AS pid, pub.status AS pub_status, pub.worker_id AS pub_worker, pub.commit_sha AS pub_sha, "
                "  pub.fork_repository, sub.* FROM task_publications pub "
                "JOIN LATERAL (" + _ROW + "WHERE v.id = pub.verification_id) sub ON true "
                "WHERE pub.id = :id FOR UPDATE OF pub"
            ), {"id": publication_id})).one_or_none()
            if row is None or row.pub_status != "publishing" or row.pub_worker != worker_id:
                raise Conflict("publication is not in progress for this worker")
            status: str = report.status
            reason = report.reason
            if report.commit_sha != row.pub_sha:
                status, reason = "failed", "the publisher reported a different commit"
            await conn.execute(
                text("UPDATE task_publications SET status = :s, reason = :r, finished_at = now(), updated_at = now() "
                     "WHERE id = :id"),
                {"id": row.pid, "s": status, "r": reason},
            )
            data = _event_data(row, publication_id=str(row.pid), fork_repository=row.fork_repository, reason=reason)
            if status == "published":
                await conn.execute(
                    text(
                        "UPDATE tasks SET status = 'succeeded', finished_at = now(), updated_at = now(), "
                        "  stage = CASE WHEN create_pull_request THEN 'awaiting_pull_request' ELSE 'done' END, "
                        "  pr_status = CASE WHEN create_pull_request THEN 'pending' ELSE pr_status END "
                        "WHERE id = :id AND status = 'verifying'"
                    ),
                    {"id": row.task_id},
                )
                await _event(conn, row.task_id, "publication.completed", data)
            else:
                await _event(conn, row.task_id, "publication.failed", data)
                await _fail_task(conn, row.task_id, "publication_failed", "publication_failed",
                                 reason or "publication failed")
        return status

    # ---- maintenance -------------------------------------------------------------------------------

    async def reap(self) -> None:
        """Requeue runs whose worker stopped heartbeating; fail runs nobody picks up or that keep dying."""
        async with self.engine.begin() as conn:
            stale = (await conn.execute(text(
                _ROW + "WHERE (v.status = 'running' AND v.heartbeat_at < now() - make_interval(secs => :stale)) "
                "   OR (v.status = 'pending' AND v.created_at < now() - make_interval(mins => :pending)) "
                "FOR UPDATE OF v SKIP LOCKED"
            ), {"stale": self.stale_seconds, "pending": self.pending_timeout_minutes})).all()
            for row in stale:
                if row.status == "running" and row.attempts < self.max_attempts:
                    await conn.execute(text(
                        "UPDATE task_verifications SET status = 'pending', worker_id = NULL, heartbeat_at = NULL, "
                        "  updated_at = now() WHERE id = :id"), {"id": row.vid})
                    await _event(conn, row.task_id, "verification.requested", _event_data(row, retry=row.attempts))
                else:
                    reason = ("the verifier stopped responding too many times" if row.status == "running"
                              else "no verifier claimed the verification in time")
                    await self._close_verification(conn, row, "failed", reason)
            pubs = (await conn.execute(text(
                "SELECT pub.id AS pid, pub.status AS pub_status, pub.attempts AS pub_attempts, pub.fork_repository, "
                "  sub.* FROM task_publications pub JOIN LATERAL (" + _ROW + "WHERE v.id = pub.verification_id) sub "
                "ON true WHERE (pub.status = 'publishing' AND pub.heartbeat_at < now() - make_interval(secs => :stale)) "
                "   OR (pub.status = 'pending' AND pub.created_at < now() - make_interval(mins => :pending)) "
                "FOR UPDATE OF pub SKIP LOCKED"
            ), {"stale": self.stale_seconds, "pending": self.pending_timeout_minutes})).all()
            for row in pubs:
                if row.pub_status == "publishing" and row.pub_attempts < self.max_attempts:
                    # Pushing the same verified SHA again is idempotent.
                    await conn.execute(text(
                        "UPDATE task_publications SET status = 'pending', worker_id = NULL, heartbeat_at = NULL, "
                        "  updated_at = now() WHERE id = :id"), {"id": row.pid})
                else:
                    await self._fail_publication(conn, row, "the publisher did not finish in time")

    async def cancel_task(self, conn: AsyncConnection, task_id: uuid.UUID) -> None:
        """Called inside the cancel transaction for a task that was verifying."""
        rows = (await conn.execute(text(_ROW + "WHERE v.task_id = :id AND v.status IN ('pending', 'running') "
                                       "FOR UPDATE OF v"), {"id": task_id})).all()
        for row in rows:
            await self._close_verification(conn, row, "invalidated", "the task was cancelled", fail_task=False)
        await conn.execute(text(
            "UPDATE task_publications SET status = 'failed', reason = 'the task was cancelled', finished_at = now(), "
            "  updated_at = now() WHERE task_id = :id AND status = 'pending'"), {"id": task_id})

    async def _close_verification(self, conn: AsyncConnection, row: Any, status: str, reason: str,
                                  fail_task: bool = True) -> None:
        await conn.execute(
            text("UPDATE task_verifications SET status = :s, reason = :r, finished_at = now(), updated_at = now() "
                 "WHERE id = :id"),
            {"id": row.vid, "s": status, "r": reason},
        )
        await _event(conn, row.task_id, _status_event(status), _event_data(row, status=status, reason=reason))
        if fail_task:
            await _fail_task(conn, row.task_id, f"verification_{status}", f"verification_{status}", reason)
        log.warning("verification closed", extra={"ctx": {"verification_id": str(row.vid), "status": status,
                                                          "reason": reason}})

    async def _fail_publication(self, conn: AsyncConnection, row: Any, reason: str) -> None:
        await conn.execute(
            text("UPDATE task_publications SET status = 'failed', reason = :r, finished_at = now(), updated_at = now() "
                 "WHERE id = :id"),
            {"id": row.pid, "r": reason},
        )
        await _event(conn, row.task_id, "publication.failed",
                     _event_data(row, publication_id=str(row.pid), reason=reason))
        await _fail_task(conn, row.task_id, "publication_failed", "publication_failed", reason)


def _claim_problem(row: Any) -> str | None:
    root = row.parent_task_id or row.task_id
    if row.task_status != "verifying":
        return f"the task is {row.task_status}, not verifying"
    if not row.enabled:
        return f"project {row.slug} is disabled"
    if row.task_project_id != row.project_id:
        return "the verification names another project than its task"
    if not BRANCH_RE.match(row.branch) or row.branch != f"dep/task-{root}":
        return f"branch {row.branch} is not the task's branch dep/task-{root}"
    if row.repository != f"{row.repo_owner}/{row.repo_name}":
        return "the verification names another repository than the project"
    if row.commit_sha != row.task_commit_sha:
        return "the verification names another commit than the task"
    if row.fork_required and not row.fork_owner:
        return f"project {row.slug} has no fork configured, so a verified commit could not be published"
    return None


def judge_report(report: VerificationReport, policy: ProjectPolicy, commit_sha: str, policy_hash: str,
                 invalidated: str | None = None) -> tuple[str, str | None]:
    """The final status of a verification report for the claimed commit and policy, which may be stricter
    than the reported one. `invalidated` is a reason from outside the report (the task or policy changed)."""
    steps_ok, steps_problem = _check_steps(report, policy)
    if report.commit_sha != commit_sha or report.policy_hash != policy_hash:
        return "failed", "the report does not match the claimed commit or policy"
    if invalidated:
        return "invalidated", invalidated
    if not steps_ok:
        return "failed", f"inconsistent verification report: {steps_problem}"
    if report.status == "passed" and (report.base_sha is None or not _all_passed(report, policy)):
        return "failed", "a passed report must include every configured check, all passed, and the base commit"
    return report.status, report.reason


def _check_steps(report: VerificationReport, policy: ProjectPolicy) -> tuple[bool, str | None]:
    """Each step must be one of the configured checks, at its position, with the right network flag."""
    seen: set[int] = set()
    network = set(policy.network_test_commands)
    for step in report.steps:
        if step.position in seen:
            return False, f"step {step.position} is reported twice"
        seen.add(step.position)
        if step.position >= len(policy.test_commands) or step.command != policy.test_commands[step.position]:
            return False, f"step {step.position} is not the configured command"
        if step.network != (step.command in network):
            return False, f"step {step.position} reports the wrong network setting"
        if step.status == "passed" and (step.exit_code != 0 or step.timed_out):
            return False, f"step {step.position} is marked passed without a zero exit code"
    return True, None


def _all_passed(report: VerificationReport, policy: ProjectPolicy) -> bool:
    positions = sorted(s.position for s in report.steps)
    return positions == list(range(len(policy.test_commands))) and all(
        s.status == "passed" and s.exit_code == 0 and not s.timed_out for s in report.steps
    )


def _status_event(status: str) -> str:
    return {"invalidated": "verification.invalidated", "blocked": "verification.blocked",
            "passed": "verification.completed"}.get(status, "verification.failed")
