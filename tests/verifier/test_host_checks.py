"""The execution host's read-only checks decide on the evidence they are given, not on assumptions:
check-apparmor.sh against fake /sys and /proc trees (every AppArmor state, including the ones this CI
cannot produce), check-podman-compat.sh and the verifier's own engine check against stub binaries (an
unsupported container stack must fail closed). The scripts only read; none needs root."""

import asyncio
import json
import subprocess
from pathlib import Path

import pytest

from dep_api.verifier.sandbox import ContainerRuntime, SandboxError

SECURITY = Path(__file__).resolve().parents[2] / "infrastructure" / "security"


def apparmor(root: Path, *args: str, os_id: str = "ubuntu") -> dict[str, tuple[str, str]]:
    out = subprocess.run([str(SECURITY / "check-apparmor.sh"), "--root", str(root), "--os-id", os_id, *args],
                         capture_output=True, text=True, check=True).stdout
    rows = [line.split("|", 2) for line in out.splitlines()]
    return {row_id: (status, message) for status, row_id, message in rows}


def fake_sys(root: Path, enabled: str | None, profiles: str = "", restrict: str | None = None) -> Path:
    if enabled is not None:
        (root / "sys/module/apparmor/parameters").mkdir(parents=True)
        (root / "sys/module/apparmor/parameters/enabled").write_text(enabled + "\n")
        (root / "sys/kernel/security/apparmor").mkdir(parents=True)
        (root / "sys/kernel/security/lsm").write_text("lockdown,capability,landlock,yama,apparmor\n")
        (root / "sys/kernel/security/apparmor/profiles").write_text(profiles)
    if restrict is not None:
        (root / "proc/sys/kernel").mkdir(parents=True)
        (root / "proc/sys/kernel/apparmor_restrict_unprivileged_userns").write_text(restrict + "\n")
    return root


NOBLE_PROFILES = "podman (unconfined)\ncrun (unconfined)\npasst (enforce)\nunprivileged_userns (enforce)\n"


def test_enabled_host_reports_profile_modes_and_unconfined_containers_fail_by_default(tmp_path: Path) -> None:
    rows = apparmor(fake_sys(tmp_path, "Y", NOBLE_PROFILES, restrict="1"))
    assert rows["apparmor"][0] == "PASS"
    assert rows["apparmor-profile-passt"] == ("INFO", "enforce")
    assert rows["apparmor-profile-podman"] == ("INFO", "unconfined")
    assert rows["apparmor-profile-pasta"] == ("INFO", "not loaded")
    assert rows["userns-apparmor"][0] == "PASS"
    assert rows["apparmor-containers"][0] == "FAIL" and "podman#15874" in rows["apparmor-containers"][1]


def test_accepting_unconfined_containers_is_a_warning_never_a_pass(tmp_path: Path) -> None:
    rows = apparmor(fake_sys(tmp_path, "Y", NOBLE_PROFILES, restrict="1"), "--policy", "accept-unconfined")
    assert rows["apparmor-containers"][0] == "WARN" and "ACCEPTED RISK" in rows["apparmor-containers"][1]
    rows = apparmor(tmp_path, "--policy", "accept-unconfined", "--container-label", "crun (unconfined)")
    assert rows["apparmor-containers"][0] == "WARN"


@pytest.mark.parametrize(("label", "policy", "status"), [
    ("dep-sandbox (enforce)", "required", "PASS"),
    ("dep-sandbox (complain)", "required", "FAIL"),           # loaded but not enforcing
    ("dep-sandbox (complain)", "accept-unconfined", "FAIL"),  # accepting "unconfined" does not cover complain
    ("unconfined", "required", "FAIL"),
    ("crun (unconfined)", "required", "FAIL"),                # what rootless crun containers show on noble
    ("n/a", "required", "NOT TESTED"),
])
def test_container_label_classification(tmp_path: Path, label: str, policy: str, status: str) -> None:
    rows = apparmor(fake_sys(tmp_path, "Y", NOBLE_PROFILES, restrict="1"), "--policy", policy,
                    "--container-label", label)
    assert rows["apparmor-containers"][0] == status


def test_restricted_userns_without_a_podman_profile_fails(tmp_path: Path) -> None:
    rows = apparmor(fake_sys(tmp_path, "Y", "passt (enforce)\n", restrict="1"))
    assert rows["userns-apparmor"][0] == "FAIL"


def test_disabled_on_ubuntu_fails(tmp_path: Path) -> None:
    rows = apparmor(fake_sys(tmp_path, "N"))
    assert rows["apparmor"][0] == "FAIL" and rows["apparmor-containers"][0] == "FAIL"


def test_missing_apparmor_on_ubuntu_is_disabled_not_unsupported(tmp_path: Path) -> None:
    rows = apparmor(fake_sys(tmp_path, None), os_id="ubuntu")
    assert rows["apparmor"][0] == "FAIL"


def test_unsupported_environment_is_not_tested_never_pass(tmp_path: Path) -> None:
    rows = apparmor(fake_sys(tmp_path, None), "--policy", "accept-unconfined", "--container-label", "unconfined",
                    os_id="debian")
    assert rows["apparmor"][0] == "NOT TESTED" and rows["apparmor-containers"][0] == "NOT TESTED"


def stub(bin_dir: Path, name: str, script: str) -> None:
    path = bin_dir / name
    path.write_text("#!/bin/sh\n" + script + "\n")
    path.chmod(0o755)


def compat(tmp_path: Path, podman_version: str, helpers: tuple[str, ...]) -> tuple[int, str]:
    bin_dir, helper_dir = tmp_path / "bin", tmp_path / "libexec"
    bin_dir.mkdir()
    helper_dir.mkdir()
    stub(bin_dir, "podman", f'''case "$1" in --version) echo "podman version {podman_version}" ;;
run) echo "--annotation --security-opt --pids-limit --memory-swap --tmpfs --read-only --init" ;; esac''')
    stub(bin_dir, "crun", 'echo "crun version 1.14.1"; echo "+SYSTEMD +SECCOMP +CAP"')
    stub(bin_dir, "pasta", 'echo "  --no-map-gw  Don\'t map gateway address to host"')
    stub(bin_dir, "slirp4netns", 'echo "slirp4netns version 1.2.1"')
    stub(bin_dir, "nft", 'echo "nftables v1.0.9 (Old Doc Yak #3)"')
    stub(bin_dir, "dpkg-query", "exit 1")
    for name in helpers:
        stub(helper_dir, name, 'echo "netavark 1.4.0"')
    proc = subprocess.run([str(SECURITY / "check-podman-compat.sh")], capture_output=True, text=True, check=False,
                          env={"PATH": f"{bin_dir}:/usr/bin:/bin", "DEP_PODMAN_HELPER_DIRS": str(helper_dir)})
    return proc.returncode, proc.stdout


ALL_HELPERS = ("netavark", "aardvark-dns", "catatonit")


def test_ubuntu_noble_stack_is_supported(tmp_path: Path) -> None:
    code, out = compat(tmp_path, "4.9.3", ALL_HELPERS)
    assert code == 0, out
    assert "PASS       podman-version         4.9.3" in out


@pytest.mark.parametrize(("version", "helpers", "failing"), [
    ("4.8.2", ALL_HELPERS, "podman-version"),             # older than the oldest validated Podman
    ("4.9.3", ("aardvark-dns", "catatonit"), "netavark"),  # would silently fall back to CNI
    ("4.9.3", ("netavark", "catatonit"), "aardvark-dns"),
])
def test_unsupported_stack_fails_closed(tmp_path: Path, version: str, helpers: tuple[str, ...], failing: str) -> None:
    code, out = compat(tmp_path, version, helpers)
    assert code == 1
    assert any(line.startswith("FAIL") and line.split()[1] == failing for line in out.splitlines()), out


GOOD_INFO = {"version": {"Version": "4.9.3"}, "host": {
    "security": {"rootless": True, "seccompEnabled": True}, "ociRuntime": {"name": "crun"},
    "networkBackend": "netavark", "cgroupVersion": "v2"}}


@pytest.mark.parametrize(("change", "problem"), [
    ({}, None),
    ({"version": {"Version": "5.4.2"}}, None),
    ({"version": {"Version": "4.8.2"}}, "older than 4.9"),
    ({"networkBackend": "cni"}, "network backend"),
    ({"ociRuntime": {"name": "runc"}}, "OCI runtime"),
    ({"security": {"rootless": False, "seccompEnabled": True}}, "rootless"),
    ({"cgroupVersion": "v1"}, "cgroup version"),
])
def test_verifier_refuses_an_unvalidated_container_engine(tmp_path: Path, change: dict[str, object],
                                                          problem: str | None) -> None:
    """The verifier's start-up check (ContainerRuntime.check_compat) against the JSON `podman info` returns."""
    info = json.loads(json.dumps(GOOD_INFO))
    if "version" in change:
        info["version"] = change["version"]
    info["host"].update({k: v for k, v in change.items() if k != "version"})
    (tmp_path / "info.json").write_text(json.dumps(info))
    stub(tmp_path, "podman", f'cat "{tmp_path}/info.json"')
    runtime = ContainerRuntime(str(tmp_path / "podman"))
    if problem is None:
        assert asyncio.run(runtime.check_compat()).startswith("podman ")
    else:
        with pytest.raises(SandboxError, match=problem):
            asyncio.run(runtime.check_compat())
