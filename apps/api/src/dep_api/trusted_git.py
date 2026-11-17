"""Git operations for the trusted DEP verifier and publisher.

Rules this module follows, because the repositories involved contain agent-written content:

- git only ever runs in repositories this process created itself (`init_repo`). The agent's workspace is
  read only inside a sandbox container (dep_api.verifier); commits reach trusted repositories as bundles,
  whose objects git hashes and fscks while indexing them.
- System and global git configuration are ignored, hooks and fsmonitor are disabled, replace refs are
  ignored, only the file and ssh transports are allowed, and every fetched object is fsck-checked.
- Arguments are passed as argv lists, never through a shell, and `--end-of-options` separates options
  from revisions. Diff output is read with -z and parsed strictly; anything unexpected raises.
"""

import asyncio
import os
import re
from dataclasses import dataclass
from pathlib import Path

from dep_api.logging import redact
from dep_api.policy import SHA_RE

GIT_ARGS = [
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.untrackedCache=false",
    "-c", "protocol.allow=never",
    "-c", "protocol.file.allow=always",
    "-c", "protocol.ssh.allow=always",
    "-c", "transfer.fsckObjects=true",
    "-c", "fetch.fsckObjects=true",
    "-c", "receive.fsckObjects=true",
    "-c", "submodule.recurse=false",
    "-c", "advice.detachedHead=false",
]

_STATUS_RE = re.compile(r"^(?:[AMDT]|[RC][0-9]{1,3})$")


class GitError(Exception):
    pass


@dataclass(frozen=True)
class Change:
    status: str
    # One path, or (old, new) for renames and copies.
    paths: tuple[str, ...]


def git_env(home: Path, ssh_command: str | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
    }
    if ssh_command:
        env["GIT_SSH_COMMAND"] = ssh_command
    return env


def ssh_command(key: Path, known_hosts: Path) -> str:
    """ssh invocation for one deploy key. Paths come from local configuration and are quoted for git's
    shell-word splitting of GIT_SSH_COMMAND; the key itself never appears in arguments or logs."""
    for p in (key, known_hosts):
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", str(p)):
            raise GitError(f"unsupported characters in path {p}")
    return (f"ssh -i {key} -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes "
            f"-o StrictHostKeyChecking=yes -o UserKnownHostsFile={known_hosts} -F /dev/null")


async def git(repo: Path | None, *args: str, env: dict[str, str], timeout: float = 600) -> bytes:
    argv = ["git", *GIT_ARGS, *(["-C", str(repo)] if repo else []), *args]
    proc = await asyncio.create_subprocess_exec(
        *argv, env=env, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise GitError(f"git {args[0]} timed out") from None
    if proc.returncode != 0:
        message = redact(err.decode(errors="replace").strip())[-500:]
        raise GitError(f"git {args[0]} failed ({proc.returncode}): {message}")
    return out


async def init_repo(path: Path, env: dict[str, str], *, bare: bool = False) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=False)
    # --template= creates the repository without sample hooks or other template files.
    await git(None, "init", "--quiet", "--template=", *(["--bare"] if bare else []), str(path), env=env)


async def resolve_commit(repo: Path, ref: str, env: dict[str, str]) -> str:
    out = (await git(repo, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}",
                     env=env)).decode().strip()
    if not SHA_RE.match(out):
        raise GitError(f"{ref} does not resolve to a full commit SHA")
    return out


async def fetch_ref(repo: Path, source: str, src_ref: str, dst_ref: str, env: dict[str, str],
                    timeout: float = 900) -> str:
    """Fetch one ref from a URL or bundle path into dst_ref and return the commit it points to."""
    if not (src_ref.startswith("refs/") and dst_ref.startswith("refs/")):
        raise GitError("refs must be fully qualified")
    await git(repo, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
              "--end-of-options", source, f"+{src_ref}:{dst_ref}", env=env, timeout=timeout)
    return await resolve_commit(repo, dst_ref, env)


async def verify_bundle(repo: Path, bundle: Path, env: dict[str, str]) -> None:
    await git(repo, "bundle", "verify", "--quiet", str(bundle), env=env)


async def create_bundle(repo: Path, bundle: Path, refs: list[str], env: dict[str, str]) -> None:
    await git(repo, "bundle", "create", "--quiet", str(bundle), *refs, env=env)


async def merge_base(repo: Path, a: str, b: str, env: dict[str, str]) -> str | None:
    try:
        out = (await git(repo, "merge-base", "--end-of-options", a, b, env=env)).decode().strip()
    except GitError:
        return None
    return out if SHA_RE.match(out) else None


async def is_ancestor(repo: Path, ancestor: str, commit: str, env: dict[str, str]) -> bool:
    try:
        await git(repo, "merge-base", "--is-ancestor", "--end-of-options", ancestor, commit, env=env)
    except GitError:
        return False
    return True


async def first_parent(repo: Path, commit: str, env: dict[str, str]) -> str | None:
    try:
        return await resolve_commit(repo, f"{commit}^1", env)
    except GitError:
        return None  # root commit


async def changed_paths(repo: Path, base: str, commit: str, env: dict[str, str]) -> list[Change]:
    out = await git(repo, "diff", "--no-ext-diff", "--no-textconv", "--no-relative", "--name-status", "-z",
                    "-M", "-C", "--end-of-options", base, commit, env=env)
    return parse_name_status_z(out)


def parse_name_status_z(data: bytes) -> list[Change]:
    """Parse `git diff --name-status -z` output. Raises GitError on anything that is not exactly that
    format, so a caller never checks an incomplete path list."""
    if not data:
        return []
    if not data.endswith(b"\0"):
        raise GitError("diff output is not NUL-terminated")
    tokens = data[:-1].split(b"\0")
    changes: list[Change] = []
    i = 0
    while i < len(tokens):
        status = tokens[i].decode("ascii", errors="replace")
        if not _STATUS_RE.match(status):
            raise GitError(f"unexpected diff status {status!r}")
        count = 2 if status[0] in "RC" else 1
        raw = tokens[i + 1:i + 1 + count]
        if len(raw) != count or any(not p for p in raw):
            raise GitError("diff output ends in the middle of an entry")
        # Git paths are bytes; surrogateescape keeps non-UTF-8 names intact for matching and reporting.
        changes.append(Change(status[0], tuple(p.decode("utf-8", errors="surrogateescape") for p in raw)))
        i += 1 + count
    return changes


def all_paths(changes: list[Change]) -> list[str]:
    return [p for c in changes for p in c.paths]


async def gitlinks(repo: Path, commit: str, env: dict[str, str]) -> list[str]:
    """Paths of submodule entries (mode 160000) anywhere in the commit's tree."""
    out = await git(repo, "ls-tree", "-r", "-z", "--full-tree", "--end-of-options", commit, env=env)
    found = []
    for entry in out.split(b"\0"):
        if not entry:
            continue
        meta, sep, path = entry.partition(b"\t")
        if not sep or len(meta.split(b" ")) != 3:
            raise GitError("unexpected ls-tree output")
        if meta.startswith(b"160000 "):
            found.append(path.decode("utf-8", errors="surrogateescape"))
    return found


async def checkout_detached(repo: Path, commit: str, env: dict[str, str]) -> None:
    await git(repo, "checkout", "--quiet", "--detach", "--end-of-options", commit, env=env)


async def is_clean(repo: Path, env: dict[str, str]) -> bool:
    out = await git(repo, "status", "--porcelain=v1", "-z", "--ignored", "--untracked-files=all", env=env)
    return out == b""
