"""One verification run: from a claimed job to a report, in this order (docs/architecture.md):

1. Check the job against local configuration and recompute the policy hash.
2. Export the task branch from the agent's workspace as a git bundle, inside a sandbox container that
   mounts the workspace read-only (git never runs on agent-controlled repository files outside one).
3. In a fresh repository owned by the verifier: fetch the upstream default branch with the verifier's own
   read-only key, fetch the bundle, and require the task branch tip to be exactly the reported commit.
4. Compute the merge base with the upstream branch and the complete changed-path list (old and new
   names), and block on protected paths or submodules before anything from the commit runs.
5. Clone the commit into a fresh sandbox workspace and run every configured check in its own container,
   sequentially: network only for the policy's network commands, otherwise an internal network that
   reaches nothing but a throwaway PostgreSQL.
6. Re-check the trusted repository, the commit and the policy hash; on success, write a bundle of the
   verified commit for the publisher.
"""

import asyncio
import logging
import os
import secrets
import shutil
import time
import uuid
from collections.abc import Coroutine
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from dep_api.logging import redact
from dep_api.policy import BRANCH_RE, SHA_RE, ProjectPolicy, check_id, protected_matches
from dep_api.trusted_git import (
    GitError,
    all_paths,
    changed_paths,
    checkout_detached,
    create_bundle,
    fetch_ref,
    first_parent,
    git,
    git_env,
    gitlinks,
    init_repo,
    is_clean,
    merge_base,
    resolve_commit,
    ssh_command,
    verify_bundle,
)
from dep_api.verification import StepReport, VerificationJob, VerificationReport
from dep_api.verifier.config import VerifierSettings
from dep_api.verifier.sandbox import ContainerRuntime, Mount, RunResult, RunSpec, SandboxError

log = logging.getLogger("dep.verifier")

WORKSPACE = "/workspace"
REPO = f"{WORKSPACE}/repo"
SANDBOX_ENV = {
    "HOME": f"{WORKSPACE}/.home",
    "TMPDIR": "/tmp",
    "XDG_CACHE_HOME": f"{WORKSPACE}/.cache",
    "UV_CACHE_DIR": f"{WORKSPACE}/.cache/uv",
    "UV_PYTHON_DOWNLOADS": "never",
    "UV_LINK_MODE": "copy",
    "COREPACK_HOME": f"{WORKSPACE}/.cache/corepack",
    "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0",
    "npm_config_store_dir": f"{WORKSPACE}/.cache/pnpm-store",
    "NEXT_TELEMETRY_DISABLED": "1",
    "CI": "1",
}


class Blocked(Exception):
    """The commit must not be tested or published (identity, history or path policy)."""


class InfraError(Exception):
    """The verifier could not do its job (runtime, network, upstream). The run is not reported, so the
    API requeues it after the heartbeat goes stale."""


# Probes TCP destinations from inside a network container; prints "open host:port" for every one that
# connects. Python when the image has it (the Photonics image), busybox nc otherwise (the test image).
_PROBE = (
    'for t in "$@"; do h="${t%:*}"; p="${t##*:}"; '
    'if command -v python3 >/dev/null; then '
    'python3 -c "import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)" "$h" "$p" '
    '2>/dev/null && echo "open $t"; '
    'else nc -z -w 3 "$h" "$p" 2>/dev/null && echo "open $t"; fi; done; true'
)


def check_disk(settings: VerifierSettings) -> None:
    """Fail closed when the work directory is not capped by a quota or the filesystem is nearly full.
    An XFS project quota with the inherit flag makes statvfs report the quota as the filesystem size."""
    st = os.statvfs(settings.work_dir)
    size_mb = st.f_blocks * st.f_frsize // 2**20
    free_mb = st.f_bavail * st.f_frsize // 2**20
    if settings.work_quota_max_mb and size_mb > settings.work_quota_max_mb:
        raise InfraError(f"{settings.work_dir} reports {size_mb} MiB, more than the quota of "
                         f"{settings.work_quota_max_mb} MiB: no disk quota is in effect")
    if free_mb < settings.min_free_mb:
        raise InfraError(f"only {free_mb} MiB free in {settings.work_dir}, need {settings.min_free_mb} MiB")


@dataclass
class Verifier:
    settings: VerifierSettings
    runtime: ContainerRuntime

    async def run(self, job: VerificationJob, abort: asyncio.Event) -> VerificationReport | None:
        """Returns the report, or None when the run was aborted (the task was cancelled)."""
        s = self.settings
        policy = ProjectPolicy.from_dict(job.policy)
        root = s.work_dir / str(job.verification_id)
        if root.exists():
            await self._cleanup(root)
        check_disk(s)
        # Rootless Podman: the container user (UID 10001) maps to a subordinate UID of dep-sandbox that is in
        # no host group, so it reaches the bind-mounted input/, workspace/ and export/ only through their
        # "other" permission bits. The run directory is 0711 (traverse, not list); work_dir above it is
        # 2750 dep-verifier:dep-sandbox, so no other host user gets that far. The trusted repository stays
        # 0700 and is never mounted.
        root.mkdir(mode=0o711, parents=True)
        root.chmod(0o711)
        base: dict[str, str | None] = {"base_sha": None, "parent_sha": None}
        steps: list[StepReport] = []
        network: str | None = None
        db: str | None = None
        try:
            self._check_job(job, policy)
            env = git_env(root, ssh_command(s.ssh_key, s.known_hosts) if s.ssh_key and s.known_hosts else None)
            trusted = root / "trusted"
            await init_repo(trusted, env)  # creates it 0700

            bundle = await self._export(job, root, abort)
            if bundle is None:
                return None
            upstream = await self._git(fetch_ref(trusted, s.upstream_url, f"refs/heads/{s.default_branch}",
                                                 "refs/dep/upstream", env), infra=True)
            await self._git(verify_bundle(trusted, bundle, env))
            tip = await self._git(fetch_ref(trusted, str(bundle), f"refs/heads/{job.branch}", "refs/dep/task", env))
            if tip != job.commit_sha:
                raise Blocked(f"the task branch points to {tip[:12]}, not the reported commit {job.commit_sha[:12]}")
            merge = await merge_base(trusted, upstream, job.commit_sha, env)
            if merge is None:
                raise Blocked(f"the commit shares no history with {s.repository}:{s.default_branch}")
            base = {"base_sha": merge, "parent_sha": await first_parent(trusted, job.commit_sha, env)}
            await self._check_paths(trusted, merge, job.commit_sha, policy, env)
            await self._git(checkout_detached(trusted, job.commit_sha, env))
            if not await is_clean(trusted, env):
                raise Blocked("the trusted checkout is not clean after checkout")
            task_bundle = root / "input" / "task.bundle"
            task_bundle.parent.mkdir()
            task_bundle.parent.chmod(0o755)
            await self._git(create_bundle(trusted, task_bundle, ["refs/dep/task"], env))
            task_bundle.chmod(0o644)

            workspace = root / "workspace"
            workspace.mkdir()
            workspace.chmod(0o777)  # written by the sandbox user; work_dir (2750) keeps other users out
            db_env: dict[str, str] = {}
            if s.db_image:
                network = f"dep-v-{job.verification_id.hex[:12]}"
                await self.runtime.create_network(network)
                # The database lives for the whole run: every test command's timeout plus the preparation.
                db, db_env = await self._start_db(network, job.verification_id,
                                                  s.command_timeout_s * (len(policy.test_commands) + 1)
                                                  + s.export_timeout_s + 600)
            prep = await self.runtime.run(RunSpec(
                image=s.sandbox_image, name_prefix=f"dep-v-{job.verification_id.hex[:8]}-prep",
                command=(f"git init --quiet --initial-branch=dep {REPO} && "
                         f"git -C {REPO} fetch --quiet --no-tags /input/task.bundle refs/dep/task:refs/dep/task && "
                         f"git -C {REPO} -c advice.detachedHead=false checkout --quiet --detach {job.commit_sha} && "
                         f"test \"$(git -C {REPO} rev-parse HEAD)\" = {job.commit_sha} && "
                         f"mkdir -p {SANDBOX_ENV['HOME']} {SANDBOX_ENV['XDG_CACHE_HOME']}"),
                mounts=[Mount(task_bundle.parent, "/input"), Mount(workspace, WORKSPACE, read_only=False)],
                user=s.sandbox_user, limits=s.limits(300), labels={"dep.verification": str(job.verification_id)},
            ), abort)
            if prep.aborted:
                return None
            if not prep.ok:
                raise InfraError(f"preparing the sandbox workspace failed: {prep.stderr[-300:]}")

            started = time.monotonic()
            failed = False
            egress_checked = False
            for position, command in enumerate(policy.test_commands):
                is_net = command in policy.network_test_commands
                if is_net and not failed and not egress_checked:
                    await self._check_egress(job, abort)
                    egress_checked = True
                if failed:
                    steps.append(StepReport(position=position, test_id=check_id(position, command), command=command,
                                            network=is_net, status="skipped"))
                    continue
                remaining = s.command_timeout_s * len(policy.test_commands) - (time.monotonic() - started)
                result = await self.runtime.run(RunSpec(
                    image=s.sandbox_image, name_prefix=f"dep-v-{job.verification_id.hex[:8]}-{position + 1:02d}",
                    command=command, workdir=REPO,
                    mounts=[Mount(workspace, WORKSPACE, read_only=False)],
                    network=(s.network_mode if is_net else (network or "none")),
                    env={**SANDBOX_ENV, **(self._proxy_env() if is_net else db_env)},
                    user=s.sandbox_user, limits=s.limits(max(1.0, min(s.command_timeout_s, remaining))),
                    labels={"dep.verification": str(job.verification_id)},
                ), abort)
                if result.aborted:
                    return None
                steps.append(_step(position, command, is_net, result, secrets_to_hide=list(db_env.values())))
                failed = steps[-1].status != "passed"
                if failed and db and not is_net:
                    steps[-1] = await self._with_db_log(steps[-1], db, list(db_env.values()))

            # Integrity after the run: the trusted repository was never mounted, check it anyway.
            if await resolve_commit(trusted, "HEAD", env) != job.commit_sha or not await is_clean(trusted, env):
                return self._report(job, "failed", "the trusted checkout changed during the run", steps, base)
            if ProjectPolicy.from_dict(job.policy).hash != job.policy_hash:
                return self._report(job, "failed", "the policy changed during the run", steps, base)
            if failed:
                timed_out = any(st.timed_out for st in steps)
                last = next(st for st in steps if st.status not in ("passed", "skipped"))
                return self._report(job, "timed_out" if timed_out else "failed",
                                    f"check {last.position + 1} ({last.command}) {last.status}", steps, base)
            await self._keep_verified(trusted, job, base["base_sha"] or "", env)
            return self._report(job, "passed", None, steps, base)
        except Blocked as exc:
            return self._report(job, "blocked", str(exc), steps, base)
        finally:
            if db:
                await self.runtime.remove(db)
            if network:
                await self.runtime.remove_network(network)
            await self._cleanup(root)

    def _check_job(self, job: VerificationJob, policy: ProjectPolicy) -> None:
        s = self.settings
        if job.project != s.project or job.repository != s.repository or job.default_branch != s.default_branch:
            raise Blocked("the job names a project, repository or branch this verifier does not serve")
        if not BRANCH_RE.match(job.branch) or not SHA_RE.match(job.commit_sha):
            raise Blocked("invalid branch or commit SHA")
        if policy.hash != job.policy_hash:
            raise Blocked("the policy does not match its hash")

    async def _export(self, job: VerificationJob, root: Path, abort: asyncio.Event) -> Path | None:
        out = root / "export"
        out.mkdir()
        out.chmod(0o777)
        result = await self.runtime.run(RunSpec(
            image=self.settings.sandbox_image, name_prefix=f"dep-v-{job.verification_id.hex[:8]}-export",
            command=f"git -c safe.directory='*' -C /src bundle create --quiet /out/agent.bundle refs/heads/{job.branch}",
            mounts=[Mount(self.settings.agent_workspace, "/src"), Mount(out, "/out", read_only=False)],
            user=self.settings.sandbox_user, group_add=self.settings.export_group,
            limits=self.settings.limits(self.settings.export_timeout_s),
            labels={"dep.verification": str(job.verification_id)},
        ), abort)
        bundle = out / "agent.bundle"
        if result.aborted:
            return None
        if not result.ok:
            raise Blocked(f"exporting {job.branch} from the agent workspace failed: {redact(result.stderr)[-300:]}")
        info = bundle.lstat() if bundle.exists() else None
        if info is None or not bundle.is_file() or bundle.is_symlink():
            raise Blocked("the export produced no bundle")
        if info.st_size > self.settings.max_bundle_mb * 1024 * 1024:
            raise Blocked("the exported bundle is larger than allowed")
        return bundle

    def _proxy_env(self) -> dict[str, str]:
        proxy = self.settings.egress_proxy
        if not proxy:
            return {}
        return {"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "http_proxy": proxy, "https_proxy": proxy,
                "NODE_USE_ENV_PROXY": "1"}

    async def _check_egress(self, job: VerificationJob, abort: asyncio.Event) -> None:
        """Before repository code gets network access, prove from a container on the same network that
        the canary destinations (host services, metadata, private ranges, direct internet) are closed and
        the egress proxy is open. A missing or broken host firewall stops the run instead of exposing
        those destinations."""
        s = self.settings
        if not s.egress_canaries:
            return
        targets = list(s.egress_canaries)
        proxy = s.egress_proxy.removeprefix("http://") if s.egress_proxy else None
        result = await self.runtime.run(RunSpec(
            image=s.sandbox_image, name_prefix=f"dep-v-{job.verification_id.hex[:8]}-egress",
            command=f"sh -c '{_PROBE}' probe " + " ".join(targets + ([proxy] if proxy else [])),
            network=s.network_mode, user=s.sandbox_user, limits=s.limits(60),
            labels={"dep.verification": str(job.verification_id)},
        ), abort)
        if result.aborted:
            return
        opened = {line.removeprefix("open ").strip() for line in result.stdout.splitlines() if line.startswith("open ")}
        reachable = sorted(opened & set(targets))
        if reachable:
            raise InfraError(f"egress firewall not effective, reachable from the sandbox: {', '.join(reachable)}")
        if proxy and proxy not in opened:
            raise InfraError(f"the egress proxy {proxy} is not reachable from the sandbox")

    async def _with_db_log(self, step: StepReport, db: str, secrets_to_hide: list[str]) -> StepReport:
        tail = await self.runtime.logs_tail(db)
        if not tail:
            return step
        for value in secrets_to_hide:
            tail = tail.replace(value, "[REDACTED]")
        text = f"{step.stderr}\n[dep-verifier] last lines of the test database log:\n{redact(tail)[-8000:]}"
        return step.model_copy(update={"stderr": text[-65536:]})

    async def _check_paths(self, repo: Path, base: str, commit: str, policy: ProjectPolicy,
                           env: dict[str, str]) -> None:
        changes = await self._git(changed_paths(repo, base, commit, env))
        if not changes:
            raise Blocked("the commit changes nothing against the upstream branch")
        hits = protected_matches(all_paths(changes), policy.protected_paths)
        if hits:
            raise Blocked(f"the commit changes protected paths: {', '.join(hits)}")
        links = await self._git(gitlinks(repo, commit, env))
        if links:
            raise Blocked(f"submodules are not supported: {', '.join(links)}")

    async def _start_db(self, network: str, vid: uuid.UUID, max_seconds: float) -> tuple[str, dict[str, str]]:
        s = self.settings
        assert s.db_image
        password = secrets.token_hex(24)
        name = f"dep-v-{vid.hex[:8]}-db"
        uid, gid = s.db_user.split(":")
        await self.runtime.start_service(
            name, s.db_image, network=network, alias="db", user=s.db_user, memory_mb=s.db_memory_mb, pids=256,
            cpus=s.db_cpus, log_driver=s.db_log_driver, log_max_size=f"{s.db_log_max_mb}m", max_seconds=max_seconds,
            env={"POSTGRES_USER": "dep_test", "POSTGRES_PASSWORD": password, "POSTGRES_DB": s.db_name,
                 "PGDATA": "/var/lib/postgresql/data/pgdata"},
            # Data lives in tmpfs, which counts against the container's memory limit; durability is
            # irrelevant for a database that is deleted after the run.
            tmpfs=[self.runtime.tmpfs_owned("/var/lib/postgresql/data", uid, gid,
                                            f"rw,size={s.db_memory_mb // 2}m,mode=0700"),
                   self.runtime.tmpfs_owned("/var/run/postgresql", uid, gid, "rw,size=8m,mode=0775"),
                   "/tmp:rw,size=64m"],
            command=["postgres", "-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off",
                     "-c", "shared_buffers=64MB", "-c", "max_connections=50",
                     # Diagnostics without statements or parameters (which could contain test data).
                     "-c", "log_min_messages=warning", "-c", "log_connections=off", "-c", "log_statement=none",
                     "-c", "log_min_error_statement=panic"],
        )
        deadline = time.monotonic() + 120
        while True:
            code, _, _ = await self.runtime.exec(name, "pg_isready", "-h", "127.0.0.1", "-U", "dep_test",
                                                 "-d", s.db_name)
            if code == 0:
                break
            if time.monotonic() > deadline:
                raise InfraError("the test database did not become ready")
            await asyncio.sleep(1)
        for database in ("template1", s.db_name):
            code, _, err = await self.runtime.exec(name, "psql", "-h", "127.0.0.1", "-U", "dep_test", "-d", database,
                                                   "-v", "ON_ERROR_STOP=1", "-c", "CREATE EXTENSION IF NOT EXISTS vector")
            if code != 0:
                raise InfraError(f"preparing the test database failed: {err[-200:]}")
        url = f"{s.db_url_scheme}://dep_test:{password}@db:5432/{s.db_name}"
        return name, {var: url for var in s.db_env_vars}

    async def _keep_verified(self, trusted: Path, job: VerificationJob, base: str, env: dict[str, str]) -> None:
        vid = job.verification_id
        await git(trusted, "update-ref", f"refs/dep/verified/{vid}", job.commit_sha, env=env)
        await git(trusted, "update-ref", f"refs/dep/base/{vid}", base, env=env)
        tmp = self.settings.verified_dir / f".{vid}.bundle.tmp"
        await create_bundle(trusted, tmp, [f"refs/dep/verified/{vid}", f"refs/dep/base/{vid}"], env)
        tmp.chmod(0o640)
        tmp.rename(self.settings.verified_dir / f"{vid}.bundle")

    async def _git[T](self, coro: Coroutine[Any, Any, T], infra: bool = False) -> T:
        try:
            return await coro
        except GitError as exc:
            if infra:
                raise InfraError(str(exc)) from exc
            raise Blocked(str(exc)) from exc

    async def _cleanup(self, root: Path) -> None:
        """Files written by the sandbox user are removed by a container running as that user."""
        if not root.exists():
            return
        for sub in ("workspace", "export"):
            path = root / sub
            if path.exists():
                try:
                    await self.runtime.run(RunSpec(
                        image=self.settings.sandbox_image, name_prefix="dep-v-cleanup",
                        command="find /target -mindepth 1 -delete",
                        mounts=[Mount(path, "/target", read_only=False)], user=self.settings.sandbox_user,
                        limits=self.settings.limits(300),
                    ))
                except SandboxError as exc:
                    log.warning("sandbox cleanup failed", extra={"ctx": {"path": str(path), "error": str(exc)}})
        shutil.rmtree(root, ignore_errors=True)
        if root.exists():
            log.warning("could not remove verification directory", extra={"ctx": {"path": str(root)}})

    def _report(self, job: VerificationJob, status: str, reason: str | None, steps: list[StepReport],
                base: dict[str, str | None]) -> VerificationReport:
        return VerificationReport(
            status=status,  # type: ignore[arg-type]
            reason=reason[:2000] if reason else None, commit_sha=job.commit_sha, base_sha=base["base_sha"],
            parent_sha=base["parent_sha"], policy_hash=job.policy_hash, sandbox_image=self.settings.sandbox_image,
            steps=steps,
        )


def _step(position: int, command: str, network: bool, r: RunResult, secrets_to_hide: list[str]) -> StepReport:
    def clean(text: str) -> str:
        for value in secrets_to_hide:
            text = text.replace(value, "[REDACTED]")
        return redact(text)

    status: Literal["passed", "failed", "timed_out", "error"]
    if r.timed_out:
        status = "timed_out"
    elif r.exit_code is None:
        status = "error"
    elif r.exit_code == 0:
        status = "passed"
    else:
        status = "failed"
    stderr = clean(r.stderr)
    if r.error:
        stderr = f"{stderr}\n[dep-verifier] {r.error}".strip()
    if r.oom_killed:
        stderr = f"{stderr}\n[dep-verifier] killed: out of memory".strip()
    return StepReport(
        position=position, test_id=check_id(position, command), command=command, network=network, status=status,
        exit_code=r.exit_code, timed_out=r.timed_out, signal=r.signal, started_at=r.started_at,
        finished_at=r.finished_at, duration_ms=int((r.finished_at - r.started_at).total_seconds() * 1000),
        stdout=clean(r.stdout)[-65536:], stderr=stderr[-65536:], stdout_truncated=r.stdout_truncated,
        stderr_truncated=r.stderr_truncated, sandbox_id=r.sandbox_id,
    )

