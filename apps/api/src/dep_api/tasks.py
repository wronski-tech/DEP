"""Task service: everything the MCP tools do, against PostgreSQL (source of truth) and Redis (wake-up queue)."""

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass
from typing import Any

from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

log = logging.getLogger("dep.tasks")

TERMINAL_STATUSES = ("succeeded", "failed", "cancelled")


class TaskError(Exception):
    """A request the caller can fix; the message is safe to show to the MCP client."""


@dataclass(frozen=True)
class TaskService:
    engine: AsyncEngine
    redis: Redis
    queue_key: str
    default_mode: str

    async def list_projects(self) -> list[dict[str, Any]]:
        async with self.engine.connect() as conn:
            rows = await conn.execute(
                text(
                    "SELECT slug, name, repo_owner, repo_name, default_branch, allowed_modes, test_commands, "
                    "  protected_paths, fork_owner, fork_repo_name FROM projects WHERE enabled ORDER BY slug"
                )
            )
            return [
                {
                    "project": r.slug,
                    "name": r.name,
                    "repository": f"{r.repo_owner}/{r.repo_name}",
                    "default_branch": r.default_branch,
                    "allowed_modes": list(r.allowed_modes),
                    "test_commands": list(r.test_commands),
                    "protected_paths": list(r.protected_paths),
                    "fork_repository": f"{r.fork_owner}/{r.fork_repo_name}" if r.fork_owner else None,
                }
                for r in rows
            ]

    async def start_task(
        self,
        *,
        project: str,
        title: str,
        prompt: str,
        mode: str | None,
        create_pull_request: bool,
        idempotency_key: str | None,
    ) -> dict[str, Any]:
        mode = mode or self.default_mode
        async with self.engine.connect() as conn:
            proj = (
                await conn.execute(
                    text("SELECT id, allowed_modes FROM projects WHERE slug = :slug AND enabled"), {"slug": project}
                )
            ).one_or_none()
        if proj is None:
            raise TaskError(f"unknown or disabled project: {project}")
        if mode not in proj.allowed_modes:
            raise TaskError(f"mode {mode!r} is not allowed for {project}; allowed: {', '.join(proj.allowed_modes)}")
        key = idempotency_key or _payload_key("start", project, title, prompt, mode, create_pull_request)
        return await self._insert_task(
            project_id=proj.id,
            kind="start",
            parent_task_id=None,
            agent_thread_id=None,
            title=title,
            prompt=prompt,
            mode=mode,
            create_pull_request=create_pull_request,
            idempotency_key=key,
        )

    async def continue_thread(
        self,
        *,
        thread_id: str,
        message: str,
        mode: str | None,
        create_pull_request: bool,
        idempotency_key: str | None,
    ) -> dict[str, Any]:
        async with self.engine.connect() as conn:
            thread = (
                await conn.execute(
                    text(
                        "SELECT th.id, th.project_id, th.verified_at, p.allowed_modes, p.enabled, "
                        "  (SELECT t.id FROM tasks t WHERE t.agent_thread_id = th.id AND t.kind = 'start' LIMIT 1) AS root_task_id, "
                        "  (SELECT t.title FROM tasks t WHERE t.agent_thread_id = th.id AND t.kind = 'start' LIMIT 1) AS root_title, "
                        "  (SELECT t.mode FROM tasks t WHERE t.agent_thread_id = th.id ORDER BY t.created_at DESC LIMIT 1) AS last_mode "
                        "FROM agent_threads th JOIN projects p ON p.id = th.project_id WHERE th.amp_thread_id = :tid"
                    ),
                    {"tid": thread_id},
                )
            ).one_or_none()
        if thread is None:
            raise TaskError(f"unknown Amp thread: {thread_id}")
        if thread.verified_at is None:
            raise TaskError("this Amp thread has not been verified yet; wait for its task to finish")
        if not thread.enabled:
            raise TaskError("the thread's project is disabled")
        mode = mode or thread.last_mode or self.default_mode
        if mode not in thread.allowed_modes:
            raise TaskError(f"mode {mode!r} is not allowed; allowed: {', '.join(thread.allowed_modes)}")
        key = idempotency_key or _payload_key("continue", thread_id, message, mode, create_pull_request)
        return await self._insert_task(
            project_id=thread.project_id,
            kind="continue",
            parent_task_id=thread.root_task_id,
            agent_thread_id=thread.id,
            title=f"Follow-up: {thread.root_title or thread_id}"[:200],
            prompt=message,
            mode=mode,
            create_pull_request=create_pull_request,
            idempotency_key=key,
        )

    async def _insert_task(self, *, project_id: uuid.UUID, idempotency_key: str, **fields: Any) -> dict[str, Any]:
        params = {"project_id": project_id, "idempotency_key": idempotency_key, **fields}
        try:
            async with self.engine.begin() as conn:
                row = (
                    await conn.execute(
                        text(
                            "INSERT INTO tasks (project_id, kind, parent_task_id, agent_thread_id, title, prompt, mode, "
                            "  create_pull_request, idempotency_key) "
                            "VALUES (:project_id, :kind, :parent_task_id, :agent_thread_id, :title, :prompt, :mode, "
                            "  :create_pull_request, :idempotency_key) "
                            "RETURNING id, status"
                        ),
                        params,
                    )
                ).one()
                await conn.execute(
                    text("INSERT INTO task_events (task_id, type, data) VALUES (:id, 'task.queued', :data)"),
                    {"id": row.id, "data": json.dumps({"kind": fields["kind"], "mode": fields["mode"]})},
                )
        except IntegrityError as exc:
            if "tasks_idempotency_key_unique" not in str(exc.orig):
                raise
            async with self.engine.connect() as conn:
                existing = (
                    await conn.execute(
                        text(
                            "SELECT id, status, kind, prompt, agent_thread_id FROM tasks "
                            "WHERE project_id = :p AND idempotency_key = :k"
                        ),
                        {"p": project_id, "k": idempotency_key},
                    )
                ).one()
            same = existing.kind == fields["kind"] and existing.prompt == fields["prompt"]
            if not same:
                raise TaskError("idempotency_key was already used for a different request") from None
            log.info("duplicate task request", extra={"ctx": {"task_id": str(existing.id)}})
            return {"task_id": str(existing.id), "status": existing.status, "duplicate": True}

        # Postgres is the source of truth; Redis only wakes the dispatcher. If this push is lost,
        # the dispatcher still finds the task on its next poll.
        try:
            await self.redis.lpush(self.queue_key, str(row.id))
        except Exception:
            log.warning("redis enqueue failed; dispatcher will pick the task up by polling",
                        extra={"ctx": {"task_id": str(row.id)}})
        log.info("task queued", extra={"ctx": {"task_id": str(row.id), "kind": fields["kind"]}})
        return {"task_id": str(row.id), "status": row.status, "duplicate": False}

    async def get_status(self, task_id: uuid.UUID) -> dict[str, Any]:
        row = await self._task(task_id)
        return {
            "task_id": str(row.id),
            "kind": row.kind,
            "title": row.title,
            "status": row.status,
            "stage": row.stage,
            "progress": row.progress,
            "attempts": row.attempts,
            "amp_thread_id": row.amp_thread_id,
            "amp_thread_url": _thread_url(row.amp_thread_id),
            "amp_thread_verified": row.verified_at is not None,
            "pr_status": row.pr_status,
            "created_at": row.created_at.isoformat(),
            "started_at": row.started_at.isoformat() if row.started_at else None,
            "finished_at": row.finished_at.isoformat() if row.finished_at else None,
        }

    async def get_result(self, task_id: uuid.UUID) -> dict[str, Any]:
        row = await self._task(task_id)
        result = row.result or {}
        return {
            "task_id": str(row.id),
            "status": row.status,
            "final": row.status in TERMINAL_STATUSES,
            "report": result.get("report"),
            "outcome": result.get("outcome"),
            "summary": result.get("summary"),
            "tests": result.get("tests"),
            "branch": row.branch,
            "commit_sha": row.commit_sha,
            "pull_request_url": row.pr_url,
            "pull_request_number": row.pr_number,
            "pr_status": row.pr_status,
            "pr_note": result.get("pr_note"),
            "amp_thread_id": row.amp_thread_id,
            "amp_thread_url": _thread_url(row.amp_thread_id),
            "errors": [row.error] if row.error else [],
        }

    async def list_events(self, task_id: uuid.UUID, after_seq: int, limit: int) -> dict[str, Any]:
        await self._task(task_id)
        async with self.engine.connect() as conn:
            rows = await conn.execute(
                text(
                    "SELECT seq, type, data, created_at FROM task_events "
                    "WHERE task_id = :id AND seq > :after ORDER BY seq LIMIT :limit"
                ),
                {"id": task_id, "after": after_seq, "limit": limit},
            )
            events = [
                {"seq": r.seq, "type": r.type, "data": r.data, "at": r.created_at.isoformat()} for r in rows
            ]
        return {"task_id": str(task_id), "events": events, "next_after_seq": events[-1]["seq"] if events else after_seq}

    async def cancel(self, task_id: uuid.UUID) -> dict[str, Any]:
        async with self.engine.begin() as conn:
            row = (
                await conn.execute(
                    text(
                        "UPDATE tasks SET "
                        "  status = CASE status WHEN 'queued' THEN 'cancelled' ELSE 'cancelling' END, "
                        "  stage = CASE status WHEN 'queued' THEN 'cancelled' ELSE 'cancelling' END, "
                        "  finished_at = CASE status WHEN 'queued' THEN now() ELSE finished_at END, "
                        "  updated_at = now() "
                        "WHERE id = :id AND status IN ('queued', 'running') RETURNING status"
                    ),
                    {"id": task_id},
                )
            ).one_or_none()
            if row is not None:
                await conn.execute(
                    text("INSERT INTO task_events (task_id, type, data) VALUES (:id, 'task.cancel_requested', '{}')"),
                    {"id": task_id},
                )
        if row is None:
            current = await self._task(task_id)
            return {"task_id": str(task_id), "status": current.status, "cancelled": current.status == "cancelled",
                    "note": "task was not queued or running; nothing to cancel"}
        note = (
            "cancelled before execution"
            if row.status == "cancelled"
            else "cancellation requested; the task stays 'cancelling' until the runner confirms the Amp turn has stopped"
        )
        return {"task_id": str(task_id), "status": row.status, "cancelled": row.status == "cancelled", "note": note}

    async def _task(self, task_id: uuid.UUID) -> Any:
        async with self.engine.connect() as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT t.*, th.amp_thread_id, th.verified_at FROM tasks t "
                        "LEFT JOIN agent_threads th ON th.id = t.agent_thread_id WHERE t.id = :id"
                    ),
                    {"id": task_id},
                )
            ).one_or_none()
        if row is None:
            raise TaskError(f"unknown task: {task_id}")
        return row


def _payload_key(*parts: object) -> str:
    """Derive an idempotency key from the request, so a retried tool call does not start a second run."""
    digest = hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()
    return f"auto:{digest}"


def _thread_url(amp_thread_id: str | None) -> str | None:
    return f"https://ampcode.com/threads/{amp_thread_id}" if amp_thread_id else None
