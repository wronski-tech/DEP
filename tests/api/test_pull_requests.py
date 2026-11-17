"""Acceptance test 13 (pull request creation) against a mocked GitHub API.

The real GitHub App path is exercised only by tests/integration with real credentials."""

import json
import uuid
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import text

from dep_api.github import GitHubApp
from dep_api.pull_requests import process_next, protected_matches

pytestmark = pytest.mark.anyio

SHA = "b" * 40
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption()).decode()


class FakeGitHub:
    """Records requests and answers like the GitHub REST API for wronski-tech/photonics."""

    def __init__(self, *, head: str | None = SHA, ahead_by: int = 2, open_pr: str | None = None,
                 fail_with: int | None = None, files: list[dict[str, str]] | None = None) -> None:
        self.head, self.ahead_by, self.open_pr, self.fail_with = head, ahead_by, open_pr, fail_with
        self.files = files if files is not None else [{"filename": "backend/app/services/valuation/engine.py"}]
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/app/installations/42/access_tokens":
            claims = jwt.decode(request.headers["authorization"].removeprefix("Bearer "),
                                KEY.public_key(), algorithms=["RS256"])
            assert claims["iss"] == "1234"
            return httpx.Response(201, json={"token": "ghs_installation", "expires_at": "2099-01-01T00:00:00Z"})
        assert request.headers["authorization"] == "Bearer ghs_installation"
        if self.fail_with:
            return httpx.Response(self.fail_with, json={"message": "boom"})
        if path.startswith("/repos/wronski-tech/photonics/branches/"):
            if self.head is None:
                return httpx.Response(404, json={"message": "Branch not found"})
            return httpx.Response(200, json={"commit": {"sha": self.head}})
        if path.startswith("/repos/wronski-tech/photonics/compare/"):
            files = self.files if self.ahead_by else []
            return httpx.Response(200, json={"ahead_by": self.ahead_by, "files": files})
        if path == "/repos/wronski-tech/photonics/pulls" and request.method == "GET":
            return httpx.Response(200, json=[{"html_url": self.open_pr}] if self.open_pr else [])
        if path == "/repos/wronski-tech/photonics/pulls" and request.method == "POST":
            return httpx.Response(201, json={"html_url": "https://github.com/wronski-tech/photonics/pull/7"})
        raise AssertionError(f"unexpected request {request.method} {path}")

    def app(self) -> GitHubApp:
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.handler))
        return GitHubApp(app_id="1234", installation_id="42", private_key=PEM, client=client,
                         api_url="https://api.github.test")

    def calls(self, method: str) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == method and "access_tokens" not in r.url.path]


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
        return (await conn.execute(text("SELECT pr_status, pr_url, result FROM tasks WHERE id = :id"),
                                   {"id": task_id})).one()


async def test_creates_pull_request_after_verifying_branch(db: Any) -> None:
    gh = FakeGitHub()
    task_id = await _pending_task(db)
    assert await process_next(db, gh.app()) is True
    row = await _task(db, task_id)
    assert (row.pr_status, row.pr_url) == ("created", "https://github.com/wronski-tech/photonics/pull/7")
    (post,) = gh.calls("POST")
    body = json.loads(post.content)
    assert body["head"] == f"dep/task-{task_id}" and body["base"] == "main"
    assert body["title"] == "[DEP] Add a footer" and "12 passed" in body["body"]
    # Never anything but reads and a single PR creation: no merge, no branch deletion.
    assert {r.url.path for r in gh.calls("PUT") + gh.calls("DELETE") + gh.calls("PATCH")} == set()
    assert await process_next(db, gh.app()) is False


async def test_reuses_existing_open_pull_request(db: Any) -> None:
    gh = FakeGitHub(open_pr="https://github.com/wronski-tech/photonics/pull/3")
    task_id = await _pending_task(db)
    await process_next(db, gh.app())
    row = await _task(db, task_id)
    assert row.pr_url == "https://github.com/wronski-tech/photonics/pull/3"
    assert gh.calls("POST") == []


@pytest.mark.parametrize(
    ("fake", "own_branch", "note"),
    [
        (FakeGitHub(head=None), True, "was not found"),
        (FakeGitHub(head="c" * 40), True, "does not match"),
        (FakeGitHub(ahead_by=0), True, "no changes"),
        (FakeGitHub(), False, "task branch must be"),
        (FakeGitHub(fail_with=403), True, "403"),
    ],
)
async def test_does_not_open_pull_request_when_verification_fails(
    db: Any, fake: FakeGitHub, own_branch: bool, note: str
) -> None:
    task_id = await _pending_task(db, branch_for_self=own_branch)
    await process_next(db, fake.app())
    row = await _task(db, task_id)
    assert row.pr_status == "failed" and row.pr_url is None
    assert note in row.result["pr_note"]
    assert not [r for r in fake.calls("POST") if r.url.path.endswith("/pulls")]


async def test_transient_github_error_is_retried(db: Any) -> None:
    task_id = await _pending_task(db)
    await process_next(db, FakeGitHub(fail_with=502).app())
    row = await _task(db, task_id)
    assert row.pr_status == "pending" and row.result["pr_attempts"] == 1
    await process_next(db, FakeGitHub().app())
    assert (await _task(db, task_id)).pr_status == "created"


@pytest.mark.parametrize(
    ("files", "blocked"),
    [
        ([{"filename": "docker-compose.prod.yml"}], ["docker-compose.prod.yml"]),
        ([{"filename": ".github/workflows/ci.yml"}], [".github/workflows/ci.yml"]),
        ([{"filename": "backend/app/seed/data/watchlist.json"}], ["backend/app/seed/data/watchlist.json"]),
        ([{"filename": "frontend/src/proxy.ts"}, {"filename": "docs/api.md"}], ["frontend/src/proxy.ts"]),
        # Renaming a protected file away is a change to the protected path.
        ([{"filename": "scripts/old-deploy.sh", "previous_filename": "scripts/deploy.sh", "status": "renamed"}],
         ["scripts/deploy.sh"]),
        ([{"filename": f"docs/f{i}.md"} for i in range(300)], None),  # too many files to check
    ],
)
async def test_refuses_pull_request_that_changes_protected_paths(
    db: Any, files: list[dict[str, str]], blocked: list[str] | None
) -> None:
    gh = FakeGitHub(files=files)
    task_id = await _pending_task(db)
    await process_next(db, gh.app())
    row = await _task(db, task_id)
    assert row.pr_status == "failed" and row.pr_url is None
    if blocked is None:
        assert "cannot check protected paths" in row.result["pr_note"]
    else:
        assert row.result["pr_note"].startswith(f"branch changes protected paths: {', '.join(blocked)}")
    assert gh.calls("POST") == []


def test_protected_path_patterns() -> None:
    patterns = [".github/workflows/", "backend/app/seed/data/*.json", "scripts/deploy.sh"]
    paths = [
        ".github/workflows/ci.yml", ".github/dependabot.yml", "backend/app/seed/data/watchlist.json",
        "backend/app/seed/data/README.md", "backend/app/seed/loader.py", "scripts/deploy.sh",
        "scripts/deploy.sh.bak", "docs/scripts/deploy.sh",
    ]
    assert protected_matches(paths, patterns) == [
        ".github/workflows/ci.yml", "backend/app/seed/data/watchlist.json", "scripts/deploy.sh",
    ]
