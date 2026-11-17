"""Exact-commit handling and protected-path detection with real git repositories in a temp directory."""

import asyncio
import subprocess
from pathlib import Path

import pytest

from dep_api.policy import protected_matches
from dep_api.trusted_git import (
    GitError,
    all_paths,
    changed_paths,
    checkout_detached,
    create_bundle,
    fetch_ref,
    git_env,
    gitlinks,
    init_repo,
    is_clean,
    merge_base,
    parse_name_status_z,
    resolve_commit,
)

PROTECTED = ["docker-compose.prod.yml", "scripts/deploy.sh", "scripts/backup.sh", "scripts/restore.sh",
             ".github/workflows/", "frontend/src/proxy.ts", "backend/app/seed/data/*.json"]


def sh(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
                          env={"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "PATH": "/usr/bin:/bin",
                               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t",
                               "GIT_COMMITTER_EMAIL": "t@x"}).stdout.strip()


def write(repo: Path, path: str, content: str = "x\n") -> None:
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)


@pytest.fixture
def upstream(tmp_path: Path) -> Path:
    repo = tmp_path / "up"
    repo.mkdir()
    sh(repo, "init", "-q", "-b", "main")
    for p in ["README.md", "scripts/deploy.sh", "scripts/backup.sh", "docs/guide.md", ".github/workflows/ci.yml",
              "backend/app/seed/data/watchlist.json"]:
        write(repo, p, f"{p}\n")
    sh(repo, "add", "-A")
    sh(repo, "commit", "-qm", "base")
    return repo


def change(repo: Path, edit: str) -> tuple[str, str]:
    base = sh(repo, "rev-parse", "HEAD")
    sh(repo, "checkout", "-qb", "dep/task-1")
    exec(edit, {"repo": repo, "write": write, "sh": sh})
    sh(repo, "add", "-A")
    sh(repo, "commit", "-qm", "change")
    return base, sh(repo, "rev-parse", "HEAD")


def paths_of(repo: Path, base: str, head: str) -> list[str]:
    return all_paths(asyncio.run(changed_paths(repo, base, head, git_env(repo))))


@pytest.mark.parametrize(
    ("edit", "blocked"),
    [
        ("write(repo, 'scripts/deploy.sh', 'changed\\n')", ["scripts/deploy.sh"]),                         # modified
        ("write(repo, '.github/workflows/release.yml')", [".github/workflows/release.yml"]),              # added
        ("(repo / 'scripts/backup.sh').unlink()", ["scripts/backup.sh"]),                                  # deleted
        ("(repo / 'frontend/src').mkdir(parents=True); sh(repo, 'mv', 'docs/guide.md', 'frontend/src/proxy.ts')",
         ["frontend/src/proxy.ts"]),                                                                       # rename into
        ("sh(repo, 'mv', 'scripts/deploy.sh', 'docs/deploy.sh')", ["scripts/deploy.sh"]),                 # rename out
        ("write(repo, 'backend/app/seed/data/new data.json')", ["backend/app/seed/data/new data.json"]),  # glob, space
        ("write(repo, 'docs/a\\nscripts/deploy.sh')", []),            # a newline in a name is not a second path
        ("write(repo, 'docs/zażółć gęślą.md')", []),                                                       # unicode
        ("write(repo, 'docs/scripts/deploy.sh')", []),                                                     # not anchored
    ],
)
def test_protected_paths_are_found_in_every_kind_of_change(upstream: Path, edit: str, blocked: list[str]) -> None:
    base, head = change(upstream, edit)
    paths = paths_of(upstream, base, head)
    assert protected_matches(paths, PROTECTED) == blocked
    assert paths  # every change is listed


def test_rename_reports_both_names_and_odd_names_round_trip(upstream: Path) -> None:
    base, head = change(upstream, "sh(repo, 'mv', 'docs/guide.md', 'docs/new\\nname ł.md')")
    changes = asyncio.run(changed_paths(upstream, base, head, git_env(upstream)))
    assert [(c.status, c.paths) for c in changes] == [("R", ("docs/guide.md", "docs/new\nname ł.md"))]


@pytest.mark.parametrize(
    "data",
    [
        b"M\0README.md",                 # not NUL-terminated
        b"Q\0README.md\0",               # unknown status
        b"U\0README.md\0",               # unmerged entries are not supported
        b"R100\0old.txt\0",              # rename without its new name
        b"M\0\0",                        # empty path
        b"README.md\0M\0",               # path where a status belongs
    ],
)
def test_malformed_diff_output_is_rejected(data: bytes) -> None:
    with pytest.raises(GitError):
        parse_name_status_z(data)


def test_parser_accepts_every_status() -> None:
    data = b"A\0a\0M\0b c\0D\0d\0T\0e\0R087\0f\0g\0C100\0h\0i\0"
    assert [(c.status, c.paths) for c in parse_name_status_z(data)] == [
        ("A", ("a",)), ("M", ("b c",)), ("D", ("d",)), ("T", ("e",)), ("R", ("f", "g")), ("C", ("h", "i"))]
    assert parse_name_status_z(b"") == []


def test_submodules_are_detected(upstream: Path) -> None:
    head = sh(upstream, "rev-parse", "HEAD")
    sh(upstream, "update-index", "--add", "--cacheinfo", f"160000,{head},vendor/lib")
    sh(upstream, "commit", "-qm", "submodule")
    assert asyncio.run(gitlinks(upstream, sh(upstream, "rev-parse", "HEAD"), git_env(upstream))) == ["vendor/lib"]
    assert asyncio.run(gitlinks(upstream, head, git_env(upstream))) == []


def test_exact_commit_through_a_bundle_into_a_fresh_repository(upstream: Path, tmp_path: Path) -> None:
    base, head = change(upstream, "write(repo, 'docs/new.md')")
    bundle = tmp_path / "agent.bundle"
    sh(upstream, "bundle", "create", "-q", str(bundle), "refs/heads/dep/task-1")

    async def flow() -> None:
        trusted = tmp_path / "trusted"
        env = git_env(tmp_path)
        await init_repo(trusted, env)
        assert not (trusted / ".git" / "hooks").exists()  # no template hooks
        upstream_sha = await fetch_ref(trusted, str(upstream), "refs/heads/main", "refs/dep/upstream", env)
        tip = await fetch_ref(trusted, str(bundle), "refs/heads/dep/task-1", "refs/dep/task", env)
        assert (upstream_sha, tip) == (base, head)
        assert await merge_base(trusted, upstream_sha, tip, env) == base
        await checkout_detached(trusted, tip, env)
        assert await resolve_commit(trusted, "HEAD", env) == head
        assert await is_clean(trusted, env)
        (trusted / "stray.txt").write_text("x")
        assert not await is_clean(trusted, env)
        (trusted / "stray.txt").unlink()
        (trusted / ".gitignore").write_text("ignored\n")
        (trusted / "ignored").write_text("x")
        assert not await is_clean(trusted, env)  # ignored files count too
        with pytest.raises(GitError):
            await resolve_commit(trusted, "d" * 40, env)  # missing commit
        with pytest.raises(GitError):
            await fetch_ref(trusted, str(bundle), "refs/heads/dep/task-2", "refs/dep/other", env)  # wrong branch
        out = tmp_path / "out.bundle"
        await create_bundle(trusted, out, ["refs/dep/task"], env)
        assert out.stat().st_size > 0

    asyncio.run(flow())


def test_corrupt_bundle_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.bundle"
    bad.write_bytes(b"# v2 git bundle\n" + b"a" * 40 + b" refs/heads/x\n\nPACKgarbage")

    async def flow() -> None:
        env = git_env(tmp_path)
        await init_repo(tmp_path / "r", env)
        with pytest.raises(GitError):
            await fetch_ref(tmp_path / "r", str(bad), "refs/heads/x", "refs/dep/x", env)

    asyncio.run(flow())


def test_repository_config_and_global_config_are_not_used(tmp_path: Path, upstream: Path) -> None:
    """Only repositories the verifier creates are opened, but even a hostile global config is ignored."""
    marker = tmp_path / "pwned"
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text(f"[core]\n\tfsmonitor = touch {marker}\n\thooksPath = /tmp\n")
    env = {**git_env(home), "HOME": str(home)}

    async def flow() -> None:
        await init_repo(tmp_path / "r", env)
        await fetch_ref(tmp_path / "r", str(upstream), "refs/heads/main", "refs/dep/upstream", env)
        await checkout_detached(tmp_path / "r", "refs/dep/upstream", env)
        await is_clean(tmp_path / "r", env)

    asyncio.run(flow())
    assert not marker.exists()
