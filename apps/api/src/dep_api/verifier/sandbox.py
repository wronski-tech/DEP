"""Throwaway containers for untrusted code: the agent-workspace export and every test command.

Each container is created with a fixed, hardened set of options; callers choose only the image, the
command, which prepared host directories are mounted, the network (none, an internal per-run network,
or the default bridge for the policy's network commands) and environment variables built by the
verifier itself. The container runtime CLI is started with a minimal environment, so nothing from the
verifier's own environment (its DEP token, for example) can reach a container by accident.

Works with Docker and Podman. On the runner host the supported setup is rootless Podman owned by the
dep-sandbox user, which holds no credentials; the verifier reaches it only through its API socket
(CONTAINER_HOST). A container escape then lands in dep-sandbox, not root and not the verifier, and
dep-sandbox's network is restricted by the host firewall (docs/execution-plane.md).
"""

import asyncio
import json
import math
import os
import re
import secrets
import signal
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

LABEL = "dep.verifier=1"
# Podman's own deadline (conmon kills the container) lies this far behind the verifier's: the verifier's
# kill path, which reports a timeout, stays the normal one; conmon's only matters once the verifier is gone
# (Phase 2.6.9, B-F1: containers no longer outlive a dead verifier for long).
RUNTIME_GRACE_S = 60
# Oldest Podman the sandbox was validated with: 4.9.3 is what Ubuntu 24.04 ships.
MIN_PODMAN = (4, 9)


class SandboxError(Exception):
    """The runtime itself failed (not the command inside the container)."""


@dataclass(frozen=True)
class Limits:
    memory_mb: int = 2048
    cpus: float = 1.5
    pids: int = 512
    tmpfs_mb: int = 256
    timeout_s: float = 1800
    output_bytes: int = 65536


@dataclass(frozen=True)
class Mount:
    source: Path
    target: str
    read_only: bool = True


@dataclass(frozen=True)
class RunSpec:
    image: str
    command: str
    name_prefix: str
    mounts: Sequence[Mount] = ()
    network: str = "none"
    env: dict[str, str] = field(default_factory=dict)
    workdir: str = "/"
    user: str = "10001:10001"
    # A numeric GID (Docker), or "keep-groups": keep the runtime user's supplementary groups (crun
    # annotation; works with local and remote Podman).
    group_add: str | None = None
    limits: Limits = Limits()
    labels: dict[str, str] = field(default_factory=dict)


@dataclass
class Output:
    limit: int
    head: bytearray = field(default_factory=bytearray)
    tail: bytearray = field(default_factory=bytearray)
    total: int = 0

    def add(self, chunk: bytes) -> None:
        self.total += len(chunk)
        head_room = self.limit // 4 - len(self.head)
        if head_room > 0:
            self.head += chunk[:head_room]
            chunk = chunk[head_room:]
        self.tail += chunk
        keep = self.limit - len(self.head)
        if len(self.tail) > keep:
            del self.tail[: len(self.tail) - keep]

    @property
    def truncated(self) -> bool:
        return self.total > len(self.head) + len(self.tail)

    def text(self) -> str:
        middle = f"\n[... {self.total - len(self.head) - len(self.tail)} bytes omitted ...]\n" if self.truncated else ""
        return self.head.decode(errors="replace") + middle + self.tail.decode(errors="replace")


@dataclass(frozen=True)
class RunResult:
    sandbox_id: str
    exit_code: int | None
    timed_out: bool
    oom_killed: bool
    aborted: bool
    signal: str | None
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    started_at: datetime
    finished_at: datetime
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.aborted and self.error is None


class ContainerRuntime:
    def __init__(self, binary: str = "docker", *, container_host: str | None = None,
                 seccomp_profile: str | None = None) -> None:
        self.binary = binary
        self.container_host = container_host
        # An explicit profile makes the runtime fail instead of silently running without one.
        self.seccomp_profile = seccomp_profile

    def _env(self) -> dict[str, str]:
        keep = ("PATH", "HOME", "XDG_RUNTIME_DIR", "DOCKER_HOST", "CONTAINER_HOST", "DBUS_SESSION_BUS_ADDRESS")
        env = {k: v for k, v in os.environ.items() if k in keep}
        if self.container_host:
            env["CONTAINER_HOST"] = self.container_host
        return env

    def _security(self) -> list[str]:
        args = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
        if self.seccomp_profile:
            args += ["--security-opt", f"seccomp={self.seccomp_profile}"]
        return args

    async def _cli(self, *args: str, timeout: float = 120, check: bool = True) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            self.binary, *args, env=self._env(), stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            raise SandboxError(f"{self.binary} {args[0]} timed out") from None
        code = proc.returncode if proc.returncode is not None else -1
        if check and code != 0:
            raise SandboxError(f"{self.binary} {args[0]} failed ({code}): {err.decode(errors='replace')[-400:]}")
        return code, out.decode(errors="replace"), err.decode(errors="replace")

    async def check_compat(self) -> str:
        """Podman only: refuse to start on a container engine the sandbox's security properties were not
        verified with (docs/execution-plane.md, "Compatibility"). Returns a one-line summary."""
        _, out, _ = await self._cli("info", "--format", "json")
        try:
            info = json.loads(out)
            host, version = info["host"], str(info["version"]["Version"])
        except (ValueError, KeyError, TypeError):
            raise SandboxError("podman info returned no usable data") from None
        problems = []
        numbers = tuple(int(p) for p in re.findall(r"\d+", version)[:2])
        if len(numbers) < 2 or numbers < MIN_PODMAN:
            problems.append(f"Podman {version} is older than {'.'.join(map(str, MIN_PODMAN))}")
        checks = {
            "rootless": (host.get("security", {}).get("rootless"), True),
            "seccomp": (host.get("security", {}).get("seccompEnabled"), True),
            "OCI runtime": ((host.get("ociRuntime") or {}).get("name"), "crun"),
            "network backend": (host.get("networkBackend"), "netavark"),
            "cgroup version": (host.get("cgroupVersion"), "v2"),
        }
        for what, (got, want) in checks.items():
            if got != want:
                problems.append(f"{what} is {got!r}, need {want!r}")
        if problems:
            raise SandboxError("unsupported container engine: " + "; ".join(problems))
        return f"podman {version}, crun, netavark, cgroup v2, rootless"

    def create_args(self, spec: RunSpec, name: str) -> list[str]:
        lim = spec.limits
        args = [
            "create", "--name", name, "--label", LABEL, "--init",
            "--user", spec.user, "--workdir", spec.workdir,
            "--network", spec.network,
            *self._security(),
            "--read-only", "--tmpfs", f"/tmp:rw,nosuid,nodev,size={lim.tmpfs_mb}m",
            "--memory", f"{lim.memory_mb}m", "--memory-swap", f"{lim.memory_mb}m",
            "--cpus", str(lim.cpus), "--pids-limit", str(lim.pids),
            "--ulimit", "core=0", "--ipc", "private", "--hostname", "sandbox",
            "--log-driver", "none", "--pull", "never",
        ]
        if self._podman():
            args += ["--timeout", str(math.ceil(lim.timeout_s) + RUNTIME_GRACE_S)]
        if spec.group_add == "keep-groups":
            args += ["--annotation", "run.oci.keep_original_groups=1"]
        elif spec.group_add:
            args += ["--group-add", spec.group_add]
        for key, value in spec.labels.items():
            args += ["--label", f"{key}={value}"]
        for m in spec.mounts:
            if not m.source.is_absolute() or "," in str(m.source) or "," in m.target:
                raise SandboxError(f"unsupported mount {m.source}")
            args += ["--mount", f"type=bind,source={m.source},target={m.target}" + (",readonly" if m.read_only else "")]
        for key, value in spec.env.items():
            args += ["--env", f"{key}={value}"]
        return [*args, "--entrypoint", "/bin/sh", spec.image, "-c", spec.command]

    async def run(self, spec: RunSpec, abort: asyncio.Event | None = None) -> RunResult:
        name = f"{spec.name_prefix}-{secrets.token_hex(4)}"
        started = datetime.now(UTC)
        await self._cli(*self.create_args(spec, name))
        out, err = Output(spec.limits.output_bytes), Output(spec.limits.output_bytes)
        timed_out = aborted = False
        try:
            proc = await asyncio.create_subprocess_exec(
                self.binary, "start", "--attach", name, env=self._env(), stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            assert proc.stdout is not None and proc.stderr is not None
            readers = asyncio.gather(_pump(proc.stdout, out), _pump(proc.stderr, err))
            waiter = asyncio.ensure_future(proc.wait())
            aborter = asyncio.ensure_future(abort.wait()) if abort else None
            done, _ = await asyncio.wait({waiter, *([aborter] if aborter else [])}, timeout=spec.limits.timeout_s,
                                         return_when=asyncio.FIRST_COMPLETED)
            if waiter not in done:
                timed_out = aborter is None or aborter not in done
                aborted = not timed_out
                await self._cli("kill", name, check=False)
                await waiter
            if aborter:
                aborter.cancel()
            await readers
            state = await self._state(name)
        finally:
            await self.remove(name)
        finished = datetime.now(UTC)
        exit_code = state.get("ExitCode") if state.get("Status") == "exited" else None
        oom = bool(state.get("OOMKilled"))
        sig = None
        if timed_out or aborted or oom:
            sig = "SIGKILL"
        elif isinstance(exit_code, int) and exit_code > 128:
            try:
                sig = signal.Signals(exit_code - 128).name
            except ValueError:
                sig = None
        return RunResult(
            sandbox_id=name, exit_code=exit_code if isinstance(exit_code, int) else None, timed_out=timed_out,
            oom_killed=oom, aborted=aborted, signal=sig, stdout=out.text(), stderr=err.text(),
            stdout_truncated=out.truncated, stderr_truncated=err.truncated, started_at=started, finished_at=finished,
            error=None if isinstance(exit_code, int) else "the container runtime reported no exit status",
        )

    async def _state(self, name: str) -> dict[str, object]:
        code, out, _ = await self._cli("inspect", "--format", "{{json .State}}", name, check=False)
        if code != 0:
            return {}
        try:
            data = json.loads(out)
        except ValueError:
            return {}
        if not isinstance(data, dict):
            return {}
        # Podman reports Status "exited"; Docker too. Anything else means no reliable exit code.
        return {k: data.get(k) for k in ("Status", "ExitCode", "OOMKilled")}

    async def inspect_config(self, name: str) -> dict[str, object]:
        _, out, _ = await self._cli("inspect", name)
        data = json.loads(out)
        return data[0] if isinstance(data, list) else data  # type: ignore[no-any-return]

    async def remove(self, name: str) -> None:
        await self._cli("rm", "--force", "--volumes", name, check=False)

    async def create_network(self, name: str) -> None:
        """An internal network: containers on it reach each other, nothing else (no default route)."""
        await self._cli("network", "create", "--internal", "--label", LABEL, name)

    async def remove_network(self, name: str) -> None:
        await self._cli("network", "rm", "--force", name, check=False)

    async def start_service(self, name: str, image: str, *, network: str, alias: str, env: dict[str, str],
                            user: str, tmpfs: list[str], memory_mb: int, pids: int, cpus: float,
                            log_driver: str = "none", log_max_size: str = "8m",
                            command: Sequence[str] = (), max_seconds: float | None = None) -> None:
        args = [
            "run", "--detach", "--name", name, "--label", LABEL, "--network", network, "--network-alias", alias,
            "--user", user, *self._security(), "--read-only",
            "--memory", f"{memory_mb}m", "--memory-swap", f"{memory_mb}m", "--pids-limit", str(pids),
            "--cpus", str(cpus), "--log-driver", log_driver, "--pull", "never",
        ]
        if max_seconds is not None and self._podman():
            args += ["--timeout", str(math.ceil(max_seconds) + RUNTIME_GRACE_S)]
        if log_driver != "none":
            # Bounded and removed with the container: k8s-file (Podman) truncates at max-size; json-file
            # (Docker) keeps at most two files of max-size.
            args += ["--log-opt", f"max-size={log_max_size}"]
            if log_driver == "json-file":
                args += ["--log-opt", "max-file=2"]
        for t in tmpfs:
            args += ["--tmpfs", t]
        for key, value in env.items():
            args += ["--env", f"{key}={value}"]
        await self._cli(*args, image, *command)

    async def exec(self, name: str, *argv: str, timeout: float = 60) -> tuple[int, str, str]:
        return await self._cli("exec", name, *argv, timeout=timeout, check=False)

    def _podman(self) -> bool:
        return Path(self.binary).name == "podman"

    def tmpfs_owned(self, path: str, uid: str, gid: str, options: str) -> str:
        """A tmpfs mount owned by uid:gid inside the container: Docker takes uid=/gid=, Podman the U flag
        (chown to the container user; it rejects uid=/gid=)."""
        owner = "U" if self._podman() else f"uid={uid},gid={gid}"
        return f"{path}:{options},{owner}"

    async def logs_tail(self, name: str, lines: int = 200) -> str:
        code, out, err = await self._cli("logs", "--tail", str(lines), name, check=False)
        return (out + err) if code == 0 else ""

    async def remove_leftovers(self) -> None:
        """Remove containers and networks of an earlier verifier process that died mid-run."""
        _, out, _ = await self._cli("ps", "--all", "--quiet", "--filter", f"label={LABEL}", check=False)
        for cid in out.split():
            await self.remove(cid)
        _, out, _ = await self._cli("network", "ls", "--quiet", "--filter", f"label={LABEL}", check=False)
        for nid in out.split():
            await self.remove_network(nid)


async def _pump(stream: asyncio.StreamReader, sink: Output) -> None:
    while chunk := await stream.read(65536):
        sink.add(chunk)
