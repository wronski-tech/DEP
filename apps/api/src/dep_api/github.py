"""Minimal GitHub App client: installation tokens, branch verification, pull request creation.

DEP never merges, deletes branches, or changes repository settings, so none of that is implemented.
Every response DEP bases a decision on is checked for the fields it needs; a response that is missing
them raises a non-transient GitHubError, so callers fail closed.
"""

import time
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt

# GitHub's compare API lists at most this many files and does not paginate them.
COMPARE_FILE_LIMIT = 300
# The pull request files API paginates up to this many files.
PULL_FILES_LIMIT = 3000
PAGE_SIZE = 100


class GitHubError(Exception):
    def __init__(self, message: str, *, transient: bool) -> None:
        super().__init__(message)
        self.transient = transient


@dataclass(frozen=True)
class Repository:
    full_name: str
    default_branch: str
    fork: bool
    parent_full_name: str | None


@dataclass(frozen=True)
class Diff:
    ahead_by: int
    files_changed: int
    # Every path the diff touches, including the old name of renamed files.
    paths: list[str]


@dataclass(frozen=True)
class PullRequest:
    number: int
    url: str
    state: str
    head_repo: str | None
    head_ref: str
    base_repo: str
    base_ref: str


@dataclass
class GitHubApp:
    app_id: str
    installation_id: str
    private_key: str
    client: httpx.AsyncClient
    api_url: str = "https://api.github.com"
    _token: str | None = field(default=None, init=False, repr=False)
    _token_expires: float = field(default=0.0, init=False, repr=False)

    def for_installation(self, installation_id: str) -> "GitHubApp":
        """The same App acting through another installation (for example the fork's account)."""
        if installation_id == self.installation_id:
            return self
        return GitHubApp(self.app_id, installation_id, self.private_key, self.client, self.api_url)

    def _app_jwt(self) -> str:
        now = int(time.time())
        return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": self.app_id}, self.private_key, algorithm="RS256")

    async def _installation_token(self) -> str:
        if self._token and time.time() < self._token_expires - 300:
            return self._token
        resp = await self._send(
            "POST",
            f"/app/installations/{self.installation_id}/access_tokens",
            auth=f"Bearer {self._app_jwt()}",
        )
        _raise_for(resp)
        token = _field(resp, "token")
        if not isinstance(token, str):
            raise GitHubError("GitHub returned an installation token response without a token", transient=False)
        self._token = token
        # Tokens live one hour.
        self._token_expires = time.time() + 3600
        return token

    async def _send(self, method: str, path: str, *, auth: str | None = None, **kwargs: Any) -> httpx.Response:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Authorization": auth or f"Bearer {await self._installation_token()}",
        }
        try:
            resp = await self.client.request(method, f"{self.api_url}{path}", headers=headers, timeout=30, **kwargs)
        except httpx.TimeoutException as exc:
            raise GitHubError(f"GitHub {method} {path} timed out", transient=True) from exc
        except httpx.HTTPError as exc:
            raise GitHubError(f"GitHub request failed: {type(exc).__name__}", transient=True) from exc
        if resp.status_code >= 500:
            raise GitHubError(f"GitHub {method} {path} returned {resp.status_code}", transient=True)
        # Primary limits answer 403 or 429 with x-ratelimit-remaining: 0; secondary limits send retry-after.
        if resp.status_code == 429 or (
            resp.status_code == 403
            and (resp.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in resp.headers)
        ):
            raise GitHubError(f"GitHub rate limit reached on {method} {path}", transient=True)
        return resp

    async def repository(self, owner: str, repo: str) -> Repository:
        resp = await self._send("GET", f"/repos/{owner}/{repo}")
        _raise_for(resp)
        data = resp.json()
        try:
            parent = data.get("parent")
            return Repository(
                full_name=_str(data["full_name"]),
                default_branch=_str(data["default_branch"]),
                fork=data["fork"] is True,
                parent_full_name=_str(parent["full_name"]) if parent else None,
            )
        except (KeyError, TypeError, AttributeError) as exc:
            raise GitHubError(f"incomplete repository response for {owner}/{repo}", transient=False) from exc

    async def branch_head(self, owner: str, repo: str, branch: str) -> str | None:
        resp = await self._send("GET", f"/repos/{owner}/{repo}/branches/{branch}")
        if resp.status_code == 404:
            return None
        _raise_for(resp)
        try:
            return _str(resp.json()["commit"]["sha"])
        except (KeyError, TypeError) as exc:
            raise GitHubError(f"incomplete branch response for {branch}", transient=False) from exc

    async def compare(self, owner: str, repo: str, base: str, head: str) -> Diff:
        """Diff between base and head on owner/repo. head may be "fork_owner:branch" for a fork branch.

        GitHub returns the file list only on the first page and caps it at COMPARE_FILE_LIMIT; a diff of
        that size may be truncated, so callers must treat it as unverifiable."""
        resp = await self._send("GET", f"/repos/{owner}/{repo}/compare/{base}...{head}")
        _raise_for(resp)
        data = resp.json()
        try:
            files = data["files"]
            ahead_by = int(data["ahead_by"])
            if not isinstance(files, list):
                raise TypeError("files is not a list")
            paths = _file_paths(files)
        except (KeyError, TypeError, ValueError) as exc:
            raise GitHubError(f"incomplete compare response for {base}...{head}; cannot verify the diff",
                              transient=False) from exc
        return Diff(ahead_by=ahead_by, files_changed=len(files), paths=paths)

    async def pull_requests(self, owner: str, repo: str, head: str) -> list[PullRequest]:
        """Pull requests on owner/repo whose head is "head_owner:branch", in any state."""
        resp = await self._send(
            "GET", f"/repos/{owner}/{repo}/pulls", params={"head": head, "state": "all", "per_page": PAGE_SIZE}
        )
        _raise_for(resp)
        data = resp.json()
        if not isinstance(data, list) or len(data) >= PAGE_SIZE:
            raise GitHubError(f"unexpected pull request list for {head}; cannot check for duplicates",
                              transient=False)
        return [_pull_request(item) for item in data]

    async def pull_request_files(self, owner: str, repo: str, number: int) -> list[str]:
        """Every path changed by pull request `number`, following pagination. Fails when the pages do not
        add up to the pull request's changed_files count."""
        resp = await self._send("GET", f"/repos/{owner}/{repo}/pulls/{number}")
        _raise_for(resp)
        total = _field(resp, "changed_files")
        if not isinstance(total, int) or total < 0:
            raise GitHubError(f"pull request #{number} has no changed_files count", transient=False)
        if total >= PULL_FILES_LIMIT:
            raise GitHubError(f"pull request #{number} changes {total} files; GitHub lists at most "
                              f"{PULL_FILES_LIMIT}, cannot verify", transient=False)
        files: list[Any] = []
        path: str | None = f"/repos/{owner}/{repo}/pulls/{number}/files?per_page={PAGE_SIZE}&page=1"
        while path is not None:
            page = await self._send("GET", path)
            _raise_for(page)
            items = page.json()
            if not isinstance(items, list):
                raise GitHubError(f"unexpected file list for pull request #{number}", transient=False)
            files.extend(items)
            nxt = page.links.get("next", {}).get("url")
            path = nxt.removeprefix(self.api_url) if nxt else None
            if path is not None and not path.startswith(f"/repos/{owner}/{repo}/pulls/{number}/files?"):
                raise GitHubError(f"unexpected pagination link for pull request #{number}", transient=False)
            if len(files) > total:
                break
        if len(files) != total:
            raise GitHubError(f"GitHub listed {len(files)} of {total} files for pull request #{number}; "
                              "cannot verify the diff", transient=False)
        try:
            return _file_paths(files)
        except (KeyError, TypeError) as exc:
            raise GitHubError(f"incomplete file list for pull request #{number}", transient=False) from exc

    async def create_pull_request(
        self, owner: str, repo: str, *, head: str, base: str, title: str, body: str
    ) -> PullRequest:
        resp = await self._send(
            "POST",
            f"/repos/{owner}/{repo}/pulls",
            json={"head": head, "base": base, "title": title, "body": body, "maintainer_can_modify": False},
        )
        _raise_for(resp)
        return _pull_request(resp.json())


def _file_paths(files: list[Any]) -> list[str]:
    paths: list[str] = []
    for f in files:
        paths.append(_str(f["filename"]))
        if f.get("status") == "renamed" or f.get("previous_filename"):
            paths.append(_str(f["previous_filename"]))  # a rename also changes the old path
    return paths


def _pull_request(item: Any) -> PullRequest:
    try:
        head_repo = item["head"]["repo"]  # null when the head repository was deleted
        return PullRequest(
            number=int(item["number"]),
            url=_str(item["html_url"]),
            state=_str(item["state"]),
            head_repo=_str(head_repo["full_name"]) if head_repo else None,
            head_ref=_str(item["head"]["ref"]),
            base_repo=_str(item["base"]["repo"]["full_name"]),
            base_ref=_str(item["base"]["ref"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise GitHubError("incomplete pull request response", transient=False) from exc


def _str(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise TypeError("expected a non-empty string")
    return value


def _field(resp: httpx.Response, name: str) -> object:
    try:
        data = resp.json()
    except ValueError:
        return None
    return data.get(name) if isinstance(data, dict) else None


def _raise_for(resp: httpx.Response) -> None:
    if resp.is_success:
        return
    try:
        data = resp.json()
        message = data.get("message", "") if isinstance(data, dict) else ""
    except ValueError:
        message = ""
    if resp.status_code == 401:
        raise GitHubError(f"GitHub authorization failed (401): {message}"[:300], transient=False)
    raise GitHubError(f"GitHub returned {resp.status_code}: {message}"[:300], transient=False)
