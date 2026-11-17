"""Opens pull requests for finished tasks after verifying the pushed branch on GitHub.

The dispatcher marks a task `pr_status = 'pending'` only when Amp reported pushed changes on the task's
branch with passing (or absent) tests. Here the API re-checks everything on GitHub before it opens (or
reuses) a pull request. Repository identity comes only from the project row, never from a caller:

- the upstream repository (repo_owner/repo_name) exists under that name and its default branch is the
  configured one;
- with a fork (fork_owner/fork_repo_name), the fork is a fork of exactly that upstream, and the task
  branch is read there; projects with fork_required refuse until a fork is configured;
- the branch is the task's own `dep/task-<root task id>` and its head is the reported commit;
- the complete changed-file list (GitHub compare, base...fork_owner:branch) is non-empty, has fewer
  than GitHub's 300-file cap, and touches no protected path (including the old name of a renamed file);
- for projects with verification_required, the DEP publisher pushed exactly this commit after a passed
  verification (task_publications); the agent's own test report is never enough;
- an existing pull request is reused only when its head repository, head branch, base repository and
  base branch all match and it is open; its paginated file list is checked again.
"""

import asyncio
import json
import logging
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from dep_api.github import COMPARE_FILE_LIMIT, GitHubApp, GitHubError, PullRequest
from dep_api.policy import protected_matches

log = logging.getLogger("dep.pull_requests")

MAX_TRANSIENT_ATTEMPTS = 5


async def process_next(engine: AsyncEngine, github: GitHubApp, fork_github: GitHubApp | None = None) -> bool:
    """Handle one pending task. Returns False when there was nothing to do.

    `github` acts through the installation on the upstream repository; `fork_github` through the one on
    the fork's account (defaults to `github`)."""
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
                    "SELECT p.slug, p.enabled, p.repo_owner, p.repo_name, p.default_branch, p.protected_paths, "
                    "  p.fork_owner, p.fork_repo_name, p.fork_required, p.verification_required, th.amp_thread_id, "
                    "  EXISTS (SELECT 1 FROM task_publications pub JOIN task_verifications v ON v.id = pub.verification_id "
                    "    WHERE pub.task_id = t.id AND pub.commit_sha = t.commit_sha AND pub.status = 'published' "
                    "    AND v.status = 'passed') AS published, "
                    "  COALESCE(root.title, t.title) AS root_title "
                    "FROM tasks t JOIN projects p ON p.id = t.project_id "
                    "LEFT JOIN agent_threads th ON th.id = t.agent_thread_id "
                    "LEFT JOIN tasks root ON root.id = t.parent_task_id WHERE t.id = :id"
                ),
                {"id": task.id},
            )
        ).one()
        checks = list(
            await conn.execute(
                text(
                    "SELECT v.id AS verification_id, v.policy_hash, s.command, s.status, s.duration_ms "
                    "FROM task_verifications v JOIN task_verification_steps s ON s.verification_id = v.id "
                    "WHERE v.task_id = :id AND v.commit_sha = :sha AND v.status = 'passed' ORDER BY s.position"
                ),
                {"id": task.id, "sha": task.commit_sha},
            )
        )

    result: dict[str, Any] = dict(task.result or {})
    event_base = {"branch": task.branch, "commit_sha": task.commit_sha}
    try:
        pr, reused = await _open_pull_request(github, fork_github or github, task, project, result, checks)
    except GitHubError as exc:
        attempts = int(result.get("pr_attempts", 0)) + 1
        result["pr_attempts"] = attempts
        retry = exc.transient and attempts < MAX_TRANSIENT_ATTEMPTS
        result["pr_note"] = str(exc)
        await _finish(engine, task.id, "pending" if retry else "failed", None, result,
                      "pr.retry" if retry else "pr.failed", {**event_base, "error": str(exc)})
        log.warning("pull request not created", extra={"ctx": {"task_id": str(task.id), "error": str(exc), "retry": retry}})
        return True
    result["pr_note"] = None
    await _finish(engine, task.id, "created", pr, result, "pr.reused" if reused else "pr.created",
                  {**event_base, "url": pr.url, "number": pr.number})
    log.info("pull request ready", extra={"ctx": {"task_id": str(task.id), "url": pr.url, "reused": reused}})
    return True


def _fail(message: str) -> GitHubError:
    return GitHubError(message, transient=False)


async def _open_pull_request(
    github: GitHubApp, fork_github: GitHubApp, task: Any, project: Any, result: dict[str, Any],
    checks: list[Any],
) -> tuple[PullRequest, bool]:
    owner, repo, base = project.repo_owner, project.repo_name, project.default_branch
    upstream_name = f"{owner}/{repo}"
    if not project.enabled:
        raise _fail(f"project {project.slug} is disabled; not opening a PR")
    if project.fork_owner:
        head_owner, head_repo = project.fork_owner, project.fork_repo_name
    elif project.fork_required:
        raise _fail(f"project {project.slug} pushes to a fork, but no fork is configured "
                    "(DEP_PHOTONICS_FORK_REPOSITORY); not opening a PR")
    else:
        head_owner, head_repo = owner, repo
    head_name = f"{head_owner}/{head_repo}"
    head_github = fork_github if project.fork_owner else github

    expected_branch = f"dep/task-{task.parent_task_id or task.id}"
    if task.branch != expected_branch or not task.commit_sha:
        raise _fail(f"task branch must be {expected_branch} with a commit SHA")
    if project.verification_required and not project.published:
        raise _fail("the commit was not independently verified and published by DEP; not opening a PR")

    upstream = await github.repository(owner, repo)
    if not _same(upstream.full_name, upstream_name):
        raise _fail(f"GitHub resolves {upstream_name} to {upstream.full_name}; check the project configuration")
    if upstream.default_branch != base:
        raise _fail(f"default branch of {upstream_name} is {upstream.default_branch}, not the configured {base}")
    if project.fork_owner:
        fork = await head_github.repository(head_owner, head_repo)
        if not _same(fork.full_name, head_name) or not fork.fork or not _same(fork.parent_full_name, upstream_name):
            raise _fail(f"{head_name} is not a fork of {upstream_name}; not opening a PR")

    head = await head_github.branch_head(head_owner, head_repo, task.branch)
    if head is None:
        raise _fail(f"branch {task.branch} was not found on {head_name}")
    if head != task.commit_sha:
        raise _fail(f"branch head {head[:12]} does not match reported commit {task.commit_sha[:12]}")

    head_spec = f"{head_owner}:{task.branch}" if project.fork_owner else task.branch
    diff = await github.compare(owner, repo, base, head_spec)
    if diff.ahead_by == 0 or diff.files_changed == 0:
        raise _fail("branch has no changes against the default branch; not opening an empty PR")
    if diff.files_changed >= COMPARE_FILE_LIMIT:
        raise _fail(f"GitHub lists at most {COMPARE_FILE_LIMIT} changed files; cannot verify the complete diff "
                    "or protected paths, not opening a PR")
    _check_protected(diff.paths, project.protected_paths)

    candidates = await github.pull_requests(owner, repo, f"{head_owner}:{task.branch}")
    matching = [
        pr for pr in candidates
        if _same(pr.head_repo, head_name) and pr.head_ref == task.branch
        and _same(pr.base_repo, upstream_name) and pr.base_ref == base
    ]
    open_prs = [pr for pr in matching if pr.state == "open"]
    if open_prs:
        pr = min(open_prs, key=lambda p: p.number)
        _check_protected(await github.pull_request_files(owner, repo, pr.number), project.protected_paths)
        return pr, True
    if matching:
        raise _fail(f"pull request #{matching[0].number} for {task.branch} was closed; not opening another")
    pr = await github.create_pull_request(
        owner, repo, head=head_spec, base=base, title=f"[DEP] {project.root_title}"[:250],
        body=_body(task, project, result, checks),
    )
    return pr, False


def _same(a: str | None, b: str) -> bool:
    # GitHub owner and repository names are case-insensitive.
    return a is not None and a.casefold() == b.casefold()


def _check_protected(paths: list[str], patterns: list[str]) -> None:
    hits = protected_matches(paths, patterns)
    if hits:
        raise _fail(f"branch changes protected paths: {', '.join(hits)}; not opening a PR")


def _body(task: Any, project: Any, result: dict[str, Any], checks: list[Any]) -> str:
    lines = [result.get("summary") or "Changes prepared by Amp through DEP.", ""]
    if checks:
        lines.append(f"### Checks run by the DEP verifier on `{task.commit_sha}`")
        lines += [f"- `{c.command}`: {c.status} ({(c.duration_ms or 0) / 1000:.1f} s)" for c in checks]
        lines += ["", f"Verification `{checks[0].verification_id}`, policy `{checks[0].policy_hash[:12]}`."]
    else:
        tests = result.get("tests") or {}
        lines += [
            "### Tests (as reported by Amp; not independently verified by DEP)",
            f"- Command: `{tests.get('command', 'not reported')}`",
            f"- Passed: {tests.get('passed', 'not reported')}",
            f"- Summary: {tests.get('summary', 'not reported')}",
        ]
    lines += ["", f"DEP task: `{task.id}`"]
    if project.amp_thread_id:
        lines.append(f"Amp thread: https://ampcode.com/threads/{project.amp_thread_id}")
    lines.append("\n_Opened by DEP. Review before merging; DEP never merges._")
    return "\n".join(lines)


async def _finish(engine: AsyncEngine, task_id: Any, status: str, pr: PullRequest | None, result: dict[str, Any],
                  event: str, data: dict[str, Any]) -> None:
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "UPDATE tasks SET pr_status = :s, pr_url = COALESCE(:url, pr_url), "
                "  pr_number = COALESCE(:number, pr_number), result = :r, updated_at = now() WHERE id = :id"
            ),
            {"s": status, "url": pr.url if pr else None, "number": pr.number if pr else None,
             "r": json.dumps(result), "id": task_id},
        )
        await conn.execute(
            text("INSERT INTO task_events (task_id, type, data) VALUES (:id, :t, :d)"),
            {"id": task_id, "t": event, "d": json.dumps(data)},
        )


async def run_loop(engine: AsyncEngine, github: GitHubApp, poll_seconds: float,
                   fork_github: GitHubApp | None = None) -> None:
    # One task per poll: with one active Amp task at a time this keeps up, and a transient GitHub
    # failure is retried on the next poll instead of immediately.
    while True:
        try:
            await process_next(engine, github, fork_github)
        except Exception:
            log.exception("pull request loop error")
        await asyncio.sleep(poll_seconds)
