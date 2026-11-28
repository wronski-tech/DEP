"""Sandbox isolation, checked against a real container runtime (Docker in CI and in the orb; the runner
host uses rootless Podman, which these tests do not exercise). Skipped when no runtime is available.

The image is tests/verifier/sandbox-test.Dockerfile (Alpine with git), built on first use."""

import asyncio
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from dep_api.verifier.sandbox import ContainerRuntime, Limits, Mount, RunResult, RunSpec, SandboxError
from dep_api.verifier.verify import _step

RUNTIME = os.environ.get("DEP_TEST_CONTAINER_RUNTIME", "docker")
IMAGE = "dep-verifier-test:1"
HERE = Path(__file__).parent


def _runtime_available() -> bool:
    if not shutil.which(RUNTIME):
        return False
    return subprocess.run([RUNTIME, "info"], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not _runtime_available(), reason=f"{RUNTIME} is not available")


@pytest.fixture(scope="module", autouse=True)
def image() -> None:
    if subprocess.run([RUNTIME, "image", "inspect", IMAGE], capture_output=True).returncode != 0:
        subprocess.run([RUNTIME, "build", "-q", "-t", IMAGE, "-f", str(HERE / "sandbox-test.Dockerfile"), str(HERE)],
                       check=True, capture_output=True)


def run(command: str, **kw: object) -> RunResult:
    spec = RunSpec(image=IMAGE, command=command, name_prefix="dep-test", **kw)  # type: ignore[arg-type]
    return asyncio.run(ContainerRuntime(RUNTIME).run(spec))


def leftovers(prefix: str = "dep-test") -> str:
    return subprocess.run([RUNTIME, "ps", "-a", "--filter", f"name={prefix}", "--format", "{{.Names}}"],
                          capture_output=True, text=True, check=True).stdout.strip()


def test_planted_secrets_outside_the_mounts_are_unreachable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret_value = "PLANTED-fork-key-7f3a9c"
    keys = tmp_path / "var/lib/dep-publisher/.ssh"
    keys.mkdir(parents=True)
    (keys / "fork_rw").write_text(secret_value)
    (tmp_path / "workspace").mkdir()
    (tmp_path / "workspace" / "README.md").write_text("ok")
    # Secrets in the verifier's own environment must not reach the container either.
    for name in ("DEP_VERIFIER_TOKEN", "DEP_PUBLISHER_TOKEN", "AMP_API_KEY", "DATABASE_URL", "GITHUB_TOKEN"):
        monkeypatch.setenv(name, secret_value)
    pattern = secret_value[:7] + "[-]" + secret_value[8:]  # the literal value must not appear in our own argv
    r = run(
        f"cat {keys}/fork_rw; ls {tmp_path} 2>&1; env; "
        f"grep -rlsE '{pattern}' / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev; "
        "cat /workspace/README.md; echo; echo done",
        mounts=[Mount(tmp_path / "workspace", "/workspace")], limits=Limits(timeout_s=60),
    )
    assert r.exit_code == 0, r.stderr
    assert secret_value not in r.stdout + r.stderr
    assert "No such file or directory" in r.stderr  # the host path does not exist in the container
    assert "ok\ndone" in r.stdout
    for name in ("DEP_VERIFIER_TOKEN", "DEP_PUBLISHER_TOKEN", "AMP_API_KEY", "DATABASE_URL", "GITHUB_TOKEN",
                 "SSH_AUTH_SOCK"):
        assert f"{name}=" not in r.stdout


def test_no_runtime_socket_no_root_no_capabilities_read_only_root() -> None:
    r = run(
        "id -u; id -G; ls /var/run/docker.sock /run/docker.sock /run/podman/podman.sock 2>&1; "
        "grep CapEff /proc/self/status; grep NoNewPrivs /proc/self/status; "
        "touch /etc/x 2>&1; touch /tmp/x && echo tmp-writable",
        limits=Limits(timeout_s=30),
    )
    lines = r.stdout.splitlines()
    assert lines[0] == "10001" and "0" not in lines[1].split()
    assert r.stdout.count("No such file or directory") == 3
    assert "CapEff:\t0000000000000000" in r.stdout
    assert "NoNewPrivs:\t1" in r.stdout
    assert "Read-only file system" in r.stdout and "tmp-writable" in r.stdout


def test_read_only_mount_cannot_be_written(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "f").write_text("original")
    r = run("echo changed > /src/f; cat /src/f", mounts=[Mount(tmp_path / "src", "/src")], limits=Limits(timeout_s=30))
    assert "Read-only file system" in r.stderr and r.stdout.strip() == "original"
    assert (tmp_path / "src" / "f").read_text() == "original"


def test_no_network_by_default() -> None:
    r = run("wget -T 3 -q -O- http://1.1.1.1/ 2>&1; nslookup example.com 2>&1 | tail -1; ip route 2>&1",
            limits=Limits(timeout_s=30))
    assert "Network unreachable" in r.stdout or "bad address" in r.stdout
    assert "default" not in r.stdout


def test_internal_network_reaches_the_peer_but_not_the_internet() -> None:
    """The setup used for the throwaway test database: an --internal network with one peer."""
    rt = ContainerRuntime(RUNTIME)
    net, peer = "dep-test-net", "dep-test-peer"

    async def flow() -> RunResult:
        await rt.create_network(net)
        try:
            await rt._cli("run", "--detach", "--name", peer, "--label", "dep.verifier=1", "--network", net,
                          "--network-alias", "db", "--user", "10001:10001", "--cap-drop", "ALL", "--read-only",
                          "--tmpfs", "/tmp:rw,size=8m", "--entrypoint", "/bin/sh", IMAGE, "-c",
                          "while true; do echo peer-ok | nc -l -p 8080; done")
            await asyncio.sleep(1)
            return await rt.run(RunSpec(image=IMAGE, name_prefix="dep-test", network=net, limits=Limits(timeout_s=30),
                                        command="nc -w 3 db 8080 </dev/null; wget -T 3 -q -O- http://1.1.1.1/ 2>&1"))
        finally:
            await rt.remove(peer)
            await rt.remove_network(net)

    r = asyncio.run(flow())
    assert "peer-ok" in r.stdout
    assert "unreachable" in r.stdout or "timed out" in r.stdout


def test_resource_limits_and_hardening_are_applied() -> None:
    rt = ContainerRuntime(RUNTIME)
    spec = RunSpec(image=IMAGE, command="true", name_prefix="dep-test",
                   limits=Limits(memory_mb=256, cpus=0.5, pids=64, tmpfs_mb=32))

    async def flow() -> dict[str, object]:
        name = "dep-test-inspect"
        await rt._cli(*rt.create_args(spec, name))
        try:
            return await rt.inspect_config(name)
        finally:
            await rt.remove(name)

    info = asyncio.run(flow())
    host = info["HostConfig"]
    assert isinstance(host, dict)
    assert host["Memory"] == 256 * 1024 * 1024 and host["MemorySwap"] == 256 * 1024 * 1024
    assert host["NanoCpus"] == 500_000_000 and host["PidsLimit"] == 64
    assert host["ReadonlyRootfs"] is True and host["Privileged"] is False
    assert host["CapDrop"] == ["ALL"] and not host.get("CapAdd")
    assert "no-new-privileges" in host["SecurityOpt"]
    assert host["NetworkMode"] == "none" and host["IpcMode"] == "private"
    assert host["Tmpfs"] == {"/tmp": "rw,nosuid,nodev,size=32m"}
    assert not host.get("Binds") and not host.get("Devices") and not host.get("VolumesFrom")
    assert info["Config"]["User"] == "10001:10001"  # type: ignore[index]


def test_pid_and_memory_limits_bite() -> None:
    forks = run("for i in $(seq 200); do sleep 5 & done 2>&1 | tail -1; echo end",
                limits=Limits(pids=32, timeout_s=30))
    assert "can't fork" in forks.stdout + forks.stderr or "Resource temporarily unavailable" in forks.stdout + forks.stderr
    oom = run("head -c 400m /dev/zero | tail > /dev/null", limits=Limits(memory_mb=64, timeout_s=60))
    assert oom.oom_killed and oom.exit_code == 137 and not oom.ok
    assert "out of memory" in _step(0, "x", False, oom, []).stderr


def test_timeout_kills_and_removes_the_container() -> None:
    r = run("echo started; sleep 60", limits=Limits(timeout_s=2))
    assert r.timed_out and r.signal == "SIGKILL" and not r.ok and "started" in r.stdout
    assert _step(0, "sleep 60", False, r, []).status == "timed_out"
    assert leftovers() == ""


def test_abort_stops_the_container() -> None:
    rt = ContainerRuntime(RUNTIME)
    abort = asyncio.Event()

    async def flow() -> RunResult:
        async def trigger() -> None:
            await asyncio.sleep(1)
            abort.set()

        asyncio.create_task(trigger())
        return await rt.run(RunSpec(image=IMAGE, command="sleep 60", name_prefix="dep-test", limits=Limits(timeout_s=30)),
                            abort)

    r = asyncio.run(flow())
    assert r.aborted and not r.timed_out and not r.ok
    assert leftovers() == ""


def test_output_is_capped_and_marked_truncated() -> None:
    r = run("head -c 200000 /dev/zero | tr '\\0' a; echo; echo TAIL-MARKER", limits=Limits(output_bytes=4096, timeout_s=30))
    assert r.exit_code == 0 and r.stdout_truncated
    assert len(r.stdout) < 4096 + 100 and "bytes omitted" in r.stdout and r.stdout.rstrip().endswith("TAIL-MARKER")
    small = run("echo hi", limits=Limits(output_bytes=4096, timeout_s=30))
    assert small.stdout == "hi\n" and not small.stdout_truncated


def test_nonzero_exit_and_missing_exit_status_are_failures() -> None:
    failed = run("echo boom >&2; exit 3", limits=Limits(timeout_s=30))
    assert failed.exit_code == 3 and not failed.ok
    assert _step(0, "x", False, failed, []).status == "failed"

    class NoState(ContainerRuntime):
        async def _state(self, name: str) -> dict[str, object]:
            return {}

    r = asyncio.run(NoState(RUNTIME).run(RunSpec(image=IMAGE, command="true", name_prefix="dep-test",
                                                 limits=Limits(timeout_s=30))))
    assert r.exit_code is None and r.error and not r.ok
    step = _step(0, "true", False, r, [])
    assert step.status == "error" and "no exit status" in step.stderr
    assert leftovers() == ""


def test_secret_values_are_scrubbed_from_recorded_output() -> None:
    r = run("echo password=s3cr3t-db-pass token=ghp_abcdef123456", limits=Limits(timeout_s=30))
    step = _step(0, "x", False, r, ["s3cr3t-db-pass"])
    assert "s3cr3t-db-pass" not in step.stdout and "ghp_abcdef123456" not in step.stdout


def test_runtime_options_for_rootless_podman_are_rendered() -> None:
    """The arguments the verifier passes on the runner host (rootless Podman through dep-sandbox's
    socket). Their effect is checked on a real host by infrastructure/security/check-sandbox.sh."""
    rt = ContainerRuntime("podman", container_host="unix:///run/dep-sandbox/podman.sock",
                          seccomp_profile="/etc/dep-verifier/seccomp.json")
    args = rt.create_args(RunSpec(image=IMAGE, command="true", name_prefix="x", group_add="keep-groups"), "x")
    pairs = list(zip(args, args[1:]))
    assert ("--security-opt", "seccomp=/etc/dep-verifier/seccomp.json") in pairs
    assert ("--security-opt", "no-new-privileges") in pairs and ("--cap-drop", "ALL") in pairs
    assert "--annotation" in args and "run.oci.keep_original_groups=1" in args and "--group-add" not in args
    # B-F1 (2.6.9): conmon kills the container itself when nobody is left to (default limit 1800 s + grace).
    assert ("--timeout", "1860") in pairs
    assert "--timeout" not in ContainerRuntime("docker").create_args(
        RunSpec(image=IMAGE, command="true", name_prefix="x"), "x")       # Docker has no such option
    assert rt._env()["CONTAINER_HOST"] == "unix:///run/dep-sandbox/podman.sock"
    assert rt.tmpfs_owned("/d", "999", "999", "rw,mode=0700") == "/d:rw,mode=0700,U"
    assert ContainerRuntime("docker").tmpfs_owned("/d", "999", "999", "rw") == "/d:rw,uid=999,gid=999"


def test_an_unloadable_seccomp_profile_fails_instead_of_running_unconfined(tmp_path: Path) -> None:
    bad = tmp_path / "seccomp.json"
    bad.write_text("{not json")
    rt = ContainerRuntime(RUNTIME, seccomp_profile=str(bad))
    with pytest.raises(SandboxError):
        asyncio.run(rt.run(RunSpec(image=IMAGE, command="true", name_prefix="dep-test", limits=Limits(timeout_s=30))))
    assert leftovers() == ""
