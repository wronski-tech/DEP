"""Minimal GitHub App client: installation tokens, branch verification, pull request creation.

DEP never merges, deletes branches, or changes repository settings, so none of that is implemented.
"""

import time
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt


class GitHubError(Exception):
    def __init__(self, message: str, *, transient: bool) -> None:
        super().__init__(message)
        self.transient = transient


@dataclass
class GitHubApp:
    app_id: str
    installation_id: str
    private_key: str
    client: httpx.AsyncClient
    api_url: str = "https://api.github.com"
    _token: str | None = field(default=None, init=False, repr=False)
    _token_expires: float = field(default=0.0, init=False, repr=False)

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
        data = resp.json()
        self._token = data["token"]
        # expires_at is ISO 8601; tokens live one hour.
        self._token_expires = time.time() + 3600
        return self._token

    async def _send(self, method: str, path: str, *, auth: str | None = None, **kwargs: Any) -> httpx.Response:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Authorization": auth or f"Bearer {await self._installation_token()}",
        }
        try:
            resp = await self.client.request(method, f"{self.api_url}{path}", headers=headers, timeout=30, **kwargs)
        except httpx.HTTPError as exc:
            raise GitHubError(f"GitHub request failed: {type(exc).__name__}", transient=True) from exc
        if resp.status_code >= 500 or resp.status_code == 429:
            raise GitHubError(f"GitHub {method} {path} returned {resp.status_code}", transient=True)
        return resp

    async def branch_head(self, owner: str, repo: str, branch: str) -> str | None:
        resp = await self._send("GET", f"/repos/{owner}/{repo}/branches/{branch}")
        if resp.status_code == 404:
            return None
        _raise_for(resp)
        return str(resp.json()["commit"]["sha"])

    async def compare(self, owner: str, repo: str, base: str, head: str) -> dict[str, Any]:
        resp = await self._send("GET", f"/repos/{owner}/{repo}/compare/{base}...{head}")
        _raise_for(resp)
        data = resp.json()
        paths: list[str] = []
        for f in data.get("files", []):
            paths.append(f["filename"])
            if f.get("previous_filename"):  # a rename also changes the old path
                paths.append(f["previous_filename"])
        return {"ahead_by": data["ahead_by"], "files_changed": len(data.get("files", [])), "paths": paths}

    async def find_open_pull_request(self, owner: str, repo: str, branch: str) -> str | None:
        resp = await self._send(
            "GET", f"/repos/{owner}/{repo}/pulls", params={"head": f"{owner}:{branch}", "state": "open"}
        )
        _raise_for(resp)
        pulls = resp.json()
        return str(pulls[0]["html_url"]) if pulls else None

    async def create_pull_request(self, owner: str, repo: str, *, head: str, base: str, title: str, body: str) -> str:
        resp = await self._send(
            "POST",
            f"/repos/{owner}/{repo}/pulls",
            json={"head": head, "base": base, "title": title, "body": body, "maintainer_can_modify": False},
        )
        _raise_for(resp)
        return str(resp.json()["html_url"])


def _raise_for(resp: httpx.Response) -> None:
    if resp.is_success:
        return
    try:
        message = resp.json().get("message", "")
    except ValueError:
        message = ""
    raise GitHubError(f"GitHub returned {resp.status_code}: {message}"[:300], transient=False)
