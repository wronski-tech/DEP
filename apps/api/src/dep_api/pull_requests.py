"""Opens pull requests for finished tasks after verifying the pushed branch on GitHub.

The dispatcher marks a task `pr_status = 'pending'` only when Amp reported pushed changes on the task's
branch with passing (or absent) tests. Here the API re-checks on GitHub that the branch exists, points at
the reported commit, and differs from the default branch, then opens (or finds) the pull request.
"""

import asyncio
import fnmatch
import json
import logging
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from dep_api.github import GitHubApp, GitHubError

log = logging.getLogger("dep.pull_requests")

MAX_TRANSIENT_ATTEMPTS = 5
# GitHub's compare API returns at most this many files.
COMPARE_FILE_LIMIT = 300


async def process_next(engine: AsyncEngine, github: GitHubApp) -> bool:
    """Handle one pending task. Returns False when there was nothing to do."""
    async with engine.begin() as conn:
        task = (
            await conn.execute(
                text(
                    "UPDATE tasks SET pr_status = 'creating', updated_at = now() WHERE id = ("
                    "  SELECT id FROM tasks WHERE pr_status = 'pending' "
                    "     OR (pr_status = 'creating' AND updated_at < now() - interval '5 minutes') "
                    "  ORDER BY updated_at LIMIT 1 FOR UPDATE SKIP LOCKED) "
                    "RETURNING id, parent_task_id, title, branch, commit_sha, result"
                )
            )
        ).one_or_none()
        if task is None:
            return False
        project = (
            await conn.execute(
                text(
                    "SELECT p.repo_owner, p.repo_name, p.default_branch, p.protected_paths, th.amp_thread_id, "
                    "  COALESCE(root.title, t.title) AS root_title "
                    "FROM tasks t JOIN projects p ON p.id = t.project_id "
                    "LEFT JOIN agent_threads th ON th.id = t.agent_thread_id "
                    "LEFT JOIN tasks root ON root.id = t.parent_task_id WHERE t.id = :id"
                ),
                {"id": task.id},
            )
        ).one()

    result: dict[str, Any] = dict(task.result or {})
    try:
        url = await _open_pull_request(github, task, project, result)
    except GitHubError as exc:
        attempts = int(result.get("pr_attempts", 0)) + 1
        result["pr_attempts"] = attempts
        retry = exc.transient and attempts < MAX_TRANSIENT_ATTEMPTS
        result["pr_note"] = str(exc)
        await _finish(engine, task.id, "pending" if retry else "failed", None, result,
                      "pr.retry" if retry else "pr.failed", {"error": str(exc)})
        log.warning("pull request not created", extra={"ctx": {"task_id": str(task.id), "error": str(exc), "retry": retry}})
        return True
    result["pr_note"] = None
    await _finish(engine, task.id, "created", url, result, "pr.created", {"url": url})
    log.info("pull request ready", extra={"ctx": {"task_id": str(task.id), "url": url}})
    return True


async def _open_pull_request(github: GitHubApp, task: Any, project: Any, result: dict[str, Any]) -> str:
    owner, repo, base = project.repo_owner, project.repo_name, project.default_branch
    expected_branch = f"dep/task-{task.parent_task_id or task.id}"
    if task.branch != expected_branch or not task.commit_sha:
        raise GitHubError(f"task branch must be {expected_branch} with a commit SHA", transient=False)

    head = await github.branch_head(owner, repo, task.branch)
    if head is None:
        raise GitHubError(f"branch {task.branch} was not found on GitHub", transient=False)
    if head != task.commit_sha:
        raise GitHubError(f"branch head {head[:12]} does not match reported commit {task.commit_sha[:12]}",
                          transient=False)
    diff = await github.compare(owner, repo, base, task.branch)
    if diff["ahead_by"] == 0 or diff["files_changed"] == 0:
        raise GitHubError("branch has no changes against the default branch; not opening an empty PR",
                          transient=False)
    if project.protected_paths:
        if diff["files_changed"] >= COMPARE_FILE_LIMIT:
            raise GitHubError(f"GitHub lists at most {COMPARE_FILE_LIMIT} changed files; cannot check protected "
                              "paths, not opening a PR", transient=False)
        hits = protected_matches(diff["paths"], project.protected_paths)
        if hits:
            raise GitHubError(f"branch changes protected paths: {', '.join(hits)}; not opening a PR",
                              transient=False)

    existing = await github.find_open_pull_request(owner, repo, task.branch)
    if existing:
        return existing
    return await github.create_pull_request(
        owner, repo, head=task.branch, base=base, title=f"[DEP] {project.root_title}"[:250],
        body=_body(task, project, result),
    )


def protected_matches(paths: list[str], patterns: list[str]) -> list[str]:
    """Paths that match a protected pattern: "dir/" covers the directory, anything else is a glob
    on the full path (fnmatch, so "*" also crosses "/", which errs on the protective side)."""
    hits = []
    for path in paths:
        for pattern in patterns:
            if path.startswith(pattern) if pattern.endswith("/") else fnmatch.fnmatchcase(path, pattern):
                hits.append(path)
                break
    return sorted(set(hits))


def _body(task: Any, project: Any, result: dict[str, Any]) -> str:
    tests = result.get("tests") or {}
    lines = [
        result.get("summary") or "Changes prepared by Amp through DEP.",
        "",
        "### Tests",
        f"- Command: `{tests.get('command', 'not reported')}`",
        f"- Passed: {tests.get('passed', 'not reported')}",
        f"- Summary: {tests.get('summary', 'not reported')}",
        "",
        f"DEP task: `{task.id}`",
    ]
    if project.amp_thread_id:
        lines.append(f"Amp thread: https://ampcode.com/threads/{project.amp_thread_id}")
    lines.append("\n_Opened by DEP. Review before merging; DEP never merges._")
    return "\n".join(lines)


async def _finish(engine: AsyncEngine, task_id: Any, status: str, url: str | None, result: dict[str, Any],
                  event: str, data: dict[str, Any]) -> None:
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "UPDATE tasks SET pr_status = :s, pr_url = COALESCE(:url, pr_url), result = :r, updated_at = now() "
                "WHERE id = :id"
            ),
            {"s": status, "url": url, "r": json.dumps(result), "id": task_id},
        )
        await conn.execute(
            text("INSERT INTO task_events (task_id, type, data) VALUES (:id, :t, :d)"),
            {"id": task_id, "t": event, "d": json.dumps(data)},
        )


async def run_loop(engine: AsyncEngine, github: GitHubApp, poll_seconds: float) -> None:
    # One task per poll: with one active Amp task at a time this keeps up, and a transient GitHub
    # failure is retried on the next poll instead of immediately.
    while True:
        try:
            await process_next(engine, github)
        except Exception:
            log.exception("pull request loop error")
        await asyncio.sleep(poll_seconds)
