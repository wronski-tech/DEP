"""Acceptance test 13 (pull request creation) against a mocked GitHub API.

The real GitHub App path is exercised only by tests/integration with real credentials."""

import json
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import text

from dep_api.github import GitHubApp
from dep_api.policy import protected_matches
from dep_api.pull_requests import process_next

pytestmark = pytest.mark.anyio

SHA = "b" * 40
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption()).decode()


UP, FORK = "wronski-tech/photonics", "dep-bot/photonics"
TOKENS = {"42": "ghs_upstream", "43": "ghs_fork"}


def pr_json(number: int, branch: str, *, state: str = "open", head_repo: str | None = FORK,
            base_repo: str = UP, base_ref: str = "main") -> dict[str, Any]:
    return {"number": number, "html_url": f"https://github.com/{UP}/pull/{number}", "state": state,
            "head": {"ref": branch, "repo": {"full_name": head_repo} if head_repo else None},
            "base": {"ref": base_ref, "repo": {"full_name": base_repo}}}


class FakeGitHub:
    """Records requests and answers like the GitHub REST API for the upstream wronski-tech/photonics and
    the fork dep-bot/photonics. Upstream calls must use installation 42, fork calls installation 43."""

    def __init__(self, *, head: str | None = SHA, ahead_by: int = 2, prs: list[dict[str, Any]] | None = None,
                 files: list[dict[str, str]] | None = None, pr_files: list[dict[str, str]] | None = None,
                 pr_changed_files: int | None = None, upstream: dict[str, Any] | None = None,
                 fork: dict[str, Any] | None = None, fail: dict[str, httpx.Response] | None = None,
                 timeout: bool = False, compare_json: dict[str, Any] | None = None) -> None:
        self.head, self.ahead_by, self.prs = head, ahead_by, prs or []
        self.files = files if files is not None else [{"filename": "backend/app/services/valuation/engine.py"}]
        self.pr_files = pr_files if pr_files is not None else self.files
        self.pr_changed_files = len(self.pr_files) if pr_changed_files is None else pr_changed_files
        self.upstream = {"full_name": UP, "default_branch": "main", "fork": False, **(upstream or {})}
        self.fork = {"full_name": FORK, "default_branch": "main", "fork": True, "parent": {"full_name": UP},
                     **(fork or {})}
        self.fail, self.timeout, self.compare_json = fail or {}, timeout, compare_json
        self.upstream_head: str | None = None
        self.pr_queries: list[str] = []
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path.startswith("/app/installations/") and path.endswith("/access_tokens"):
            claims = jwt.decode(request.headers["authorization"].removeprefix("Bearer "),
                                KEY.public_key(), algorithms=["RS256"])
            assert claims["iss"] == "1234"
            if "token" in self.fail:
                return self.fail["token"]
            return httpx.Response(201, json={"token": TOKENS[path.split("/")[3]]})
        if self.timeout:
            raise httpx.ReadTimeout("timed out", request=request)
        for prefix, response in self.fail.items():
            if path.startswith(prefix):
                return response
        repo = "/".join(path.split("/")[2:4])
        assert request.headers["authorization"] == f"Bearer {TOKENS['43' if repo == FORK else '42']}", path
        if path == f"/repos/{UP}":
            return httpx.Response(200, json=self.upstream)
        if path == f"/repos/{FORK}":
            return httpx.Response(200, json=self.fork)
        if path.startswith((f"/repos/{FORK}/branches/", f"/repos/{UP}/branches/")):
            head = self.head if repo == FORK else self.upstream_head
            if head is None:
                return httpx.Response(404, json={"message": "Branch not found"})
            return httpx.Response(200, json={"commit": {"sha": head}})
        if path.startswith(f"/repos/{UP}/compare/"):
            if self.compare_json is not None:
                return httpx.Response(200, json=self.compare_json)
            return httpx.Response(200, json={"ahead_by": self.ahead_by, "files": self.files if self.ahead_by else []})
        if path == f"/repos/{UP}/pulls" and request.method == "GET":
            assert request.url.params["state"] == "all"
            self.pr_queries.append(request.url.params["head"])
            return httpx.Response(200, json=self.prs)
        if path == f"/repos/{UP}/pulls" and request.method == "POST":
            return httpx.Response(201, json=pr_json(7, json.loads(request.content)["head"].split(":")[-1]))
        if path.startswith(f"/repos/{UP}/pulls/") and path.endswith("/files"):
            page = int(request.url.params["page"])
            per = int(request.url.params["per_page"])
            chunk = self.pr_files[(page - 1) * per: page * per]
            headers = {}
            if page * per < len(self.pr_files):
                headers["link"] = (f'<https://api.github.test{path}?per_page={per}&page={page + 1}>; rel="next"')
            return httpx.Response(200, json=chunk, headers=headers)
        if path.startswith(f"/repos/{UP}/pulls/"):
            return httpx.Response(200, json={"changed_files": self.pr_changed_files})
        raise AssertionError(f"unexpected request {request.method} {path}")

    def app(self) -> GitHubApp:
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.handler))
        return GitHubApp(app_id="1234", installation_id="42", private_key=PEM, client=client,
                         api_url="https://api.github.test")

    async def run(self, db: Any) -> bool:
        app = self.app()
        return await process_next(db, app, app.for_installation("43"))

    def calls(self, method: str) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == method and "access_tokens" not in r.url.path]


@pytest.fixture(autouse=True)
async def photonics_fork(db: Any) -> AsyncIterator[None]:
    # These tests cover the GitHub side; the verification gate has its own tests at the end.
    await _set_project(db, fork_owner="dep-bot", fork_repo_name="photonics", fork_required=True, enabled=True,
                       verification_required=False)
    yield
    await _set_project(db, fork_owner=None, fork_repo_name=None, fork_required=True, enabled=True,
                       verification_required=True)


async def _set_project(db: Any, verification_required: bool = False, **values: Any) -> None:
    async with db.begin() as conn:
        await conn.execute(text("UPDATE projects SET fork_owner = :fork_owner, fork_repo_name = :fork_repo_name, "
                                "fork_required = :fork_required, enabled = :enabled, "
                                "verification_required = :verification_required WHERE slug = 'photonics'"),
                           {**values, "verification_required": verification_required})


async def _pending_task(db: Any, *, branch_for_self: bool = True) -> str:
    task_id = uuid.uuid4()
    branch = f"dep/task-{task_id}" if branch_for_self else "feature/other"
    async with db.begin() as conn:
        await conn.execute(text(
            "INSERT INTO tasks (id, project_id, kind, title, prompt, mode, idempotency_key, status, branch, "
            "  commit_sha, pr_status, create_pull_request, result) "
            "SELECT :id, id, 'start', 'Add a footer', 'p', 'low', :id, 'succeeded', :branch, :sha, 'pending', true, "
            "  :result FROM projects WHERE slug = 'photonics'"),
            {"id": task_id, "branch": branch, "sha": SHA,
             "result": json.dumps({"summary": "Adds a footer.", "tests": {"command": "npm test", "passed": True,
                                                                          "summary": "12 passed"}})})
    return str(task_id)


async def _task(db: Any, task_id: str) -> Any:
    async with db.connect() as conn:
        return (await conn.execute(text("SELECT pr_status, pr_url, pr_number, result FROM tasks WHERE id = :id"),
                                   {"id": task_id})).one()


async def _events(db: Any, task_id: str) -> list[Any]:
    async with db.connect() as conn:
        return list(await conn.execute(text("SELECT type, data FROM task_events WHERE task_id = :id ORDER BY seq"),
                                       {"id": task_id}))


async def test_creates_fork_pull_request_after_verifying_branch(db: Any) -> None:
    gh = FakeGitHub()
    task_id = await _pending_task(db)
    assert await gh.run(db) is True
    row = await _task(db, task_id)
    assert (row.pr_status, row.pr_url, row.pr_number) == ("created", f"https://github.com/{UP}/pull/7", 7)
    (post,) = gh.calls("POST")
    assert post.url.path == f"/repos/{UP}/pulls"
    body = json.loads(post.content)
    assert body["head"] == f"dep-bot:dep/task-{task_id}" and body["base"] == "main"
    assert body["title"] == "[DEP] Add a footer" and "12 passed" in body["body"]
    assert "not independently verified" in body["body"]
    # The branch is read on the fork (through the fork installation) and compared across forks.
    paths = [r.url.path for r in gh.calls("GET")]
    assert f"/repos/{FORK}/branches/dep/task-{task_id}" in paths
    assert f"/repos/{UP}/compare/main...dep-bot:dep/task-{task_id}" in paths
    assert gh.pr_queries == [f"dep-bot:dep/task-{task_id}"]
    # Never anything but reads and a single PR creation: no merge, no branch deletion.
    assert gh.calls("PUT") + gh.calls("DELETE") + gh.calls("PATCH") == []
    (event,) = [e for e in await _events(db, task_id) if e.type.startswith("pr.")]
    assert event.type == "pr.created" and event.data["commit_sha"] == SHA and event.data["number"] == 7
    assert await gh.run(db) is False


async def test_refuses_until_required_fork_is_configured(db: Any) -> None:
    await _set_project(db, fork_owner=None, fork_repo_name=None, fork_required=True, enabled=True)
    gh = FakeGitHub()
    gh.upstream_head = SHA  # even a matching branch in the upstream is not used
    task_id = await _pending_task(db)
    await gh.run(db)
    row = await _task(db, task_id)
    assert row.pr_status == "failed" and "no fork is configured" in row.result["pr_note"]
    assert gh.requests == []


async def test_project_without_fork_opens_same_repository_pull_request(db: Any) -> None:
    await _set_project(db, fork_owner=None, fork_repo_name=None, fork_required=False, enabled=True)
    gh = FakeGitHub(head=None)
    gh.upstream_head = SHA
    task_id = await _pending_task(db)
    await gh.run(db)
    row = await _task(db, task_id)
    assert row.pr_status == "created"
    (post,) = gh.calls("POST")
    assert json.loads(post.content)["head"] == f"dep/task-{task_id}"
    assert not [r for r in gh.requests if FORK in r.url.path]


async def test_disabled_project_gets_no_pull_request(db: Any) -> None:
    await _set_project(db, fork_owner="dep-bot", fork_repo_name="photonics", fork_required=True, enabled=False)
    gh = FakeGitHub()
    task_id = await _pending_task(db)
    await gh.run(db)
    row = await _task(db, task_id)
    assert row.pr_status == "failed" and "is disabled" in row.result["pr_note"]
    assert gh.requests == []


def _err(status: int, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(status, json={"message": "boom"}, headers=headers)


@pytest.mark.parametrize(
    ("fake", "own_branch", "note"),
    [
        (FakeGitHub(fork={"full_name": "someone-else/photonics"}), True, "is not a fork of"),
        (FakeGitHub(fork={"fork": False, "parent": None}), True, "is not a fork of"),
        (FakeGitHub(fork={"parent": {"full_name": "other/photonics"}}), True, "is not a fork of"),
        (FakeGitHub(upstream={"full_name": "wronski-tech/photonics-archive"}), True, "resolves"),
        (FakeGitHub(upstream={"default_branch": "develop"}), True, "not the configured main"),
        (FakeGitHub(head=None), True, f"was not found on {FORK}"),
        (FakeGitHub(head="c" * 40), True, "does not match"),
        (FakeGitHub(ahead_by=0), True, "no changes"),
        (FakeGitHub(), False, "task branch must be"),
        (FakeGitHub(fail={"/repos/": _err(403)}), True, "403"),
        (FakeGitHub(fail={"/repos/": _err(401)}), True, "authorization failed"),
        (FakeGitHub(fail={"token": _err(401)}), True, "authorization failed"),
        (FakeGitHub(fail={f"/repos/{FORK}": _err(404)}), True, "404"),
        (FakeGitHub(compare_json={"ahead_by": 1}), True, "incomplete compare response"),
        (FakeGitHub(files=[{"filename": "docs/new.md", "status": "renamed"}]), True, "incomplete compare response"),
        (FakeGitHub(prs=[pr_json(5, "BRANCH", state="closed")]), True, "was closed"),
    ],
)
async def test_does_not_open_pull_request_when_verification_fails(
    db: Any, fake: FakeGitHub, own_branch: bool, note: str
) -> None:
    task_id = await _pending_task(db, branch_for_self=own_branch)
    for pr in fake.prs:
        pr["head"]["ref"] = f"dep/task-{task_id}"
    await fake.run(db)
    row = await _task(db, task_id)
    assert row.pr_status == "failed" and row.pr_url is None
    assert note in row.result["pr_note"]
    assert not [r for r in fake.calls("POST") if r.url.path.endswith("/pulls")]
    (event,) = [e for e in await _events(db, task_id) if e.type.startswith("pr.")]
    assert event.type == "pr.failed" and event.data["commit_sha"] == SHA


@pytest.mark.parametrize(
    ("fake", "note"),
    [
        (FakeGitHub(fail={"/repos/": _err(502)}), "502"),
        (FakeGitHub(fail={"/repos/": _err(403, {"x-ratelimit-remaining": "0"})}), "rate limit"),
        (FakeGitHub(fail={"/repos/": _err(403, {"retry-after": "60"})}), "rate limit"),
        (FakeGitHub(fail={"/repos/": _err(429)}), "rate limit"),
        (FakeGitHub(timeout=True), "timed out"),
    ],
)
async def test_transient_github_error_is_retried(db: Any, fake: FakeGitHub, note: str) -> None:
    task_id = await _pending_task(db)
    await fake.run(db)
    row = await _task(db, task_id)
    assert row.pr_status == "pending" and row.result["pr_attempts"] == 1 and note in row.result["pr_note"]
    await FakeGitHub().run(db)
    assert (await _task(db, task_id)).pr_status == "created"


async def test_reuses_matching_open_pull_request_after_checking_all_its_files(db: Any) -> None:
    files = [{"filename": f"docs/page{i}.md"} for i in range(250)]
    gh = FakeGitHub(files=files[:10], pr_files=files, prs=[pr_json(3, "BRANCH")])
    task_id = await _pending_task(db)
    gh.prs[0]["head"]["ref"] = f"dep/task-{task_id}"
    await gh.run(db)
    row = await _task(db, task_id)
    assert (row.pr_status, row.pr_url, row.pr_number) == ("created", f"https://github.com/{UP}/pull/3", 3)
    assert gh.calls("POST") == []
    pages = [r.url.params["page"] for r in gh.calls("GET") if r.url.path.endswith("/pulls/3/files")]
    assert pages == ["1", "2", "3"]
    assert [e.type for e in await _events(db, task_id) if e.type.startswith("pr.")] == ["pr.reused"]


@pytest.mark.parametrize(
    ("pr_files", "changed_files", "note"),
    [
        # A protected file that only shows up on the third page of the pull request's files.
        ([{"filename": f"docs/page{i}.md"} for i in range(240)] + [{"filename": "scripts/restore.sh"}], None,
         "branch changes protected paths: scripts/restore.sh"),
        # GitHub says 260 files but the pages hold 250: the list is incomplete.
        ([{"filename": f"docs/page{i}.md"} for i in range(250)], 260, "listed 250 of 260 files"),
        ([{"filename": "docs/a.md"}], 3000, "cannot verify"),
    ],
)
async def test_existing_pull_request_with_unverifiable_or_protected_files_fails(
    db: Any, pr_files: list[dict[str, str]], changed_files: int | None, note: str
) -> None:
    gh = FakeGitHub(pr_files=pr_files, pr_changed_files=changed_files, prs=[pr_json(3, "BRANCH")])
    task_id = await _pending_task(db)
    gh.prs[0]["head"]["ref"] = f"dep/task-{task_id}"
    await gh.run(db)
    row = await _task(db, task_id)
    assert row.pr_status == "failed" and row.pr_url is None and note in row.result["pr_note"]
    assert gh.calls("POST") == []


async def test_does_not_reuse_unrelated_pull_requests_with_the_same_branch_name(db: Any) -> None:
    gh = FakeGitHub(prs=[
        pr_json(4, "BRANCH", head_repo="mallory/photonics"),  # another fork, same branch name
        pr_json(5, "BRANCH", base_ref="develop"),             # same head, other base branch
        pr_json(6, "BRANCH", base_repo="dep-bot/photonics"),  # PR inside the fork
        pr_json(8, "BRANCH", head_repo=None),                 # head repository deleted
    ])
    task_id = await _pending_task(db)
    for pr in gh.prs:
        pr["head"]["ref"] = f"dep/task-{task_id}"
    await gh.run(db)
    row = await _task(db, task_id)
    assert (row.pr_status, row.pr_number) == ("created", 7)
    assert len(gh.calls("POST")) == 1


@pytest.mark.parametrize(
    ("files", "blocked"),
    [
        ([{"filename": "docker-compose.prod.yml", "status": "modified"}], ["docker-compose.prod.yml"]),
        ([{"filename": ".github/workflows/release.yml", "status": "added"}], [".github/workflows/release.yml"]),
        ([{"filename": "scripts/backup.sh", "status": "removed"}], ["scripts/backup.sh"]),
        ([{"filename": "backend/app/seed/data/watchlist.json"}], ["backend/app/seed/data/watchlist.json"]),
        ([{"filename": "frontend/src/proxy.ts"}, {"filename": "docs/api.md"}], ["frontend/src/proxy.ts"]),
        # Renaming a protected file away is a change to the protected path ...
        ([{"filename": "scripts/old-deploy.sh", "previous_filename": "scripts/deploy.sh", "status": "renamed"}],
         ["scripts/deploy.sh"]),
        # ... and so is renaming another file onto it.
        ([{"filename": "scripts/deploy.sh", "previous_filename": "docs/deploy.md", "status": "renamed"}],
         ["scripts/deploy.sh"]),
        ([{"filename": f"docs/f{i}.md"} for i in range(300)], None),  # too many files to verify
    ],
)
async def test_refuses_pull_request_that_changes_protected_paths(
    db: Any, files: list[dict[str, str]], blocked: list[str] | None
) -> None:
    gh = FakeGitHub(files=files)
    task_id = await _pending_task(db)
    await gh.run(db)
    row = await _task(db, task_id)
    assert row.pr_status == "failed" and row.pr_url is None
    if blocked is None:
        assert "cannot verify the complete diff" in row.result["pr_note"]
    else:
        assert row.result["pr_note"].startswith(f"branch changes protected paths: {', '.join(blocked)}")
    assert gh.calls("POST") == []


async def test_protected_path_patterns() -> None:
    patterns = [".github/workflows/", "backend/app/seed/data/*.json", "scripts/deploy.sh"]
    paths = [
        ".github/workflows/ci.yml", ".github/dependabot.yml", "backend/app/seed/data/watchlist.json",
        "backend/app/seed/data/README.md", "backend/app/seed/loader.py", "scripts/deploy.sh",
        "scripts/deploy.sh.bak", "docs/scripts/deploy.sh",
    ]
    assert protected_matches(paths, patterns) == [
        ".github/workflows/ci.yml", "backend/app/seed/data/watchlist.json", "scripts/deploy.sh",
    ]
