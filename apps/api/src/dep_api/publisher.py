"""DEP publisher: pushes a verified commit to the configured fork, and nothing else.

Runs as its own system user (dep-publisher), the only holder of the fork write key. It runs no
repository code and no test commands: it reads the verifier's bundle of the verified commit into a fresh
repository, re-checks the commit, its base and the protected paths with git plumbing only, and pushes that
exact SHA to refs/heads/<task branch> on the fork URL from its own local configuration (never from the API).
Entry point: `python -m dep_api.publisher`.
"""

import asyncio
import logging
import re
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from dep_api.internal_client import InternalClient
from dep_api.logging import configure_logging
from dep_api.policy import BRANCH_RE, REPOSITORY_RE, SHA_RE, ProjectPolicy, protected_matches
from dep_api.trusted_git import (
    GitError,
    all_paths,
    changed_paths,
    fetch_ref,
    git,
    git_env,
    gitlinks,
    init_repo,
    is_ancestor,
    ssh_command,
    verify_bundle,
)
from dep_api.verification import PublicationJob, PublicationReport

log = logging.getLogger("dep.publisher")


class PublisherSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DEP_PUBLISHER_", extra="ignore")

    api_url: str
    token: SecretStr = Field(min_length=32)
    worker_id: str = Field(default="dep-publisher", pattern=r"^[A-Za-z0-9._-]{1,64}$")
    project: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")
    repository: str
    fork_repository: str
    # Push URL of the fork, for example git@github-photonics-fork:FORK_OWNER/photonics.git.
    fork_push_url: str
    ssh_key: Path | None = None
    known_hosts: Path | None = None
    verified_dir: Path
    work_dir: Path
    poll_seconds: float = 10.0

    @model_validator(mode="after")
    def _fork_only(self) -> "PublisherSettings":
        for value in (self.repository, self.fork_repository):
            if not REPOSITORY_RE.match(value):
                raise ValueError("repositories must look like OWNER/REPO")
        if self.fork_repository.casefold() == self.repository.casefold():
            raise ValueError("the fork must not be the upstream repository")
        if url_repository(self.fork_push_url) != self.fork_repository.casefold():
            raise ValueError("fork_push_url must point to fork_repository")
        if not (self.api_url.startswith("https://") or self.api_url.startswith(("http://127.0.0.1",
                                                                                 "http://localhost"))):
            raise ValueError("api_url must use https (plain http only for localhost)")
        return self


def url_repository(url: str) -> str:
    """OWNER/REPO named by a git URL (scp-like, ssh:// or file://), lower-cased, without .git."""
    path = re.sub(r"^[a-z+]+://[^/]*", "", url) if "://" in url else url.split(":", 1)[-1]
    parts = [p for p in path.removesuffix(".git").split("/") if p]
    return "/".join(parts[-2:]).casefold() if len(parts) >= 2 else ""


class PublishError(Exception):
    pass


@dataclass
class Publisher:
    settings: PublisherSettings

    async def publish(self, job: PublicationJob) -> PublicationReport:
        try:
            await self._publish(job)
        except (PublishError, GitError) as exc:
            log.warning("publication refused", extra={"ctx": {"publication_id": str(job.publication_id),
                                                              "error": str(exc)[:500]}})
            return PublicationReport(status="failed", reason=str(exc)[:2000], commit_sha=job.commit_sha)
        return PublicationReport(status="published", commit_sha=job.commit_sha)

    async def _publish(self, job: PublicationJob) -> None:
        s = self.settings
        if job.project != s.project or job.repository != s.repository:
            raise PublishError("the job names a project or repository this publisher does not serve")
        if job.fork_repository.casefold() != s.fork_repository.casefold():
            raise PublishError("the job names another fork than this publisher's configuration")
        if job.fork_repository.casefold() == job.repository.casefold():
            raise PublishError("refusing to push to the upstream repository")
        if not BRANCH_RE.match(job.branch) or not SHA_RE.match(job.commit_sha) or not SHA_RE.match(job.base_sha):
            raise PublishError("invalid branch or commit")
        policy = ProjectPolicy.from_dict(job.policy)
        if policy.hash != job.policy_hash:
            raise PublishError("the policy does not match its hash")

        vid = uuid.UUID(str(job.verification_id))
        bundle = s.verified_dir / f"{vid}.bundle"
        if bundle.is_symlink() or not bundle.is_file():
            raise PublishError("the verified bundle is missing")

        repo = s.work_dir / str(job.publication_id)
        shutil.rmtree(repo, ignore_errors=True)
        env = git_env(s.work_dir, ssh_command(s.ssh_key, s.known_hosts) if s.ssh_key and s.known_hosts else None)
        try:
            await init_repo(repo, env, bare=True)
            await verify_bundle(repo, bundle, env)
            sha = await fetch_ref(repo, str(bundle), f"refs/dep/verified/{vid}", "refs/dep/verified", env)
            base = await fetch_ref(repo, str(bundle), f"refs/dep/base/{vid}", "refs/dep/base", env)
            if sha != job.commit_sha or base != job.base_sha:
                raise PublishError("the bundle does not contain exactly the verified commit and base")
            if not await is_ancestor(repo, base, sha, env):
                raise PublishError("the verified base is not an ancestor of the commit")
            changes = await changed_paths(repo, base, sha, env)
            hits = protected_matches(all_paths(changes), policy.protected_paths)
            if hits:
                raise PublishError(f"the commit changes protected paths: {', '.join(hits)}")
            if await gitlinks(repo, sha, env):
                raise PublishError("the commit contains submodules")
            # No force: a non-fast-forward update of the task branch is rejected by git.
            await git(repo, "push", "--quiet", "--no-verify", "--end-of-options", s.fork_push_url,
                      f"{sha}:refs/heads/{job.branch}", env=env, timeout=900)
            remote = (await git(repo, "ls-remote", "--end-of-options", s.fork_push_url, f"refs/heads/{job.branch}",
                                env=env)).decode().split()
            if not remote or remote[0] != sha:
                raise PublishError("the fork branch does not point to the verified commit after the push")
        finally:
            shutil.rmtree(repo, ignore_errors=True)


async def run_one(publisher: Publisher, client: InternalClient, job: PublicationJob) -> str:
    report = await publisher.publish(job)
    status = await client.submit_publication(job.publication_id, report)
    log.info("publication reported", extra={"ctx": {"publication_id": str(job.publication_id), "status": status}})
    return status


async def main() -> None:
    settings = PublisherSettings()  # type: ignore[call-arg]
    settings.work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    publisher = Publisher(settings)
    client = InternalClient(settings.api_url, settings.token.get_secret_value(), settings.worker_id)
    log.info("publisher started", extra={"ctx": {"project": settings.project, "fork": settings.fork_repository}})
    while True:
        try:
            job = await client.claim_publication()
            if job is not None:
                await run_one(publisher, client, job)
                continue
        except Exception:
            log.exception("publisher loop error")
        await asyncio.sleep(settings.poll_seconds)


if __name__ == "__main__":
    configure_logging()
    asyncio.run(main())
