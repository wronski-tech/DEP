"""The execution host's read-only checks decide on the evidence they are given, not on assumptions:
check-apparmor.sh against fake /sys and /proc trees (every AppArmor state, including the ones this CI
cannot produce), check-podman-compat.sh and the verifier's own engine check against stub binaries (an
unsupported container stack must fail closed). The scripts only read; none needs root."""

import asyncio
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from dep_api.verifier.sandbox import ContainerRuntime, SandboxError

SECURITY = Path(__file__).resolve().parents[2] / "infrastructure" / "security"


def apparmor(root: Path, *args: str, os_id: str = "ubuntu") -> dict[str, tuple[str, str]]:
    proc = subprocess.run([str(SECURITY / "check-apparmor.sh"), "--root", str(root), "--os-id", os_id, *args],
                          capture_output=True, text=True, check=False)
    rows = [line.split("|", 2) for line in proc.stdout.splitlines()]
    assert proc.returncode == (1 if any(r[0] == "FAIL" for r in rows) else 0), proc   # exit code matches the rows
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
run) echo "--annotation --security-opt --pids-limit --memory-swap --tmpfs --read-only --init" ;;
create) echo "      --timeout uint   Maximum length of time a container is allowed to run." ;; esac''')
    stub(bin_dir, "crun", 'echo "crun version 1.14.1"; echo "+SYSTEMD +SECCOMP +CAP"')
    stub(bin_dir, "pasta", 'echo "  --no-map-gw  Don\'t map gateway address to host"')
    stub(bin_dir, "slirp4netns", 'echo "slirp4netns version 1.2.1"')
    stub(bin_dir, "nft", 'echo "nftables v1.0.9 (Old Doc Yak #3)"')
    stub(bin_dir, "dpkg-query", "exit 1")
    for name in helpers:
        stub(helper_dir, name, 'echo "netavark 1.4.0"')
    (tmp_path / "local").mkdir()
    proc = subprocess.run([str(SECURITY / "check-podman-compat.sh")], capture_output=True, text=True, check=False,
                          env={"PATH": f"{bin_dir}:/usr/bin:/bin", "DEP_PODMAN_HELPER_DIRS": str(helper_dir),
                               "DEP_PODMAN_LOCAL_DIRS": str(tmp_path / "local")})
    return proc.returncode, proc.stdout


def compat_rerun(tmp_path: Path, helper_dirs: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(SECURITY / "check-podman-compat.sh")], capture_output=True, text=True, check=False,
                          env={"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin", "DEP_PODMAN_HELPER_DIRS": helper_dirs,
                               "DEP_PODMAN_LOCAL_DIRS": str(tmp_path / "local")})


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


def test_an_untrusted_helper_is_never_run_and_never_skipped(tmp_path: Path) -> None:
    """A1, A-F4 (2.6.9): Podman uses the first helper that exists in its pinned list, trusted or not. When
    that one is writable by others the row FAILs (no fallback to a later trusted copy, which Podman would
    not use) and the file is never executed."""
    code, _ = compat(tmp_path, "4.9.3", ALL_HELPERS)
    assert code == 0
    evil, good, marker = tmp_path / "evil", tmp_path / "libexec", tmp_path / "ran"
    evil.mkdir()
    stub(evil, "netavark", f'touch "{marker}"; echo "netavark 9.9.9"')
    (evil / "netavark").chmod(0o777)
    proc = compat_rerun(tmp_path, f"{evil} {good}")
    assert not marker.exists(), proc.stdout
    assert proc.returncode == 1
    assert f"FAIL       netavark               {evil}/netavark" in proc.stdout, proc.stdout


def test_the_first_helper_wins(tmp_path: Path) -> None:
    """With a trusted helper in both directories, the first directory's is used (as Podman does) and the
    later one is never executed."""
    compat(tmp_path, "4.9.3", ALL_HELPERS)
    later, marker = tmp_path / "later", tmp_path / "ran"
    later.mkdir()
    stub(later, "netavark", f'touch "{marker}"; echo "netavark 9.9.9"')
    proc = compat_rerun(tmp_path, f"{tmp_path / 'libexec'} {later}")
    assert f"PASS       netavark               {tmp_path / 'libexec'}/netavark" in proc.stdout, proc.stdout
    assert not marker.exists()


def test_a_helper_symlink_hop_through_a_writable_directory_fails(tmp_path: Path) -> None:
    """A-F8 (2.6.9): helper -> writable/hop -> trusted file. The hop can be retargeted by anyone, so the
    helper is untrusted even though the final file is fine."""
    compat(tmp_path, "4.9.3", ALL_HELPERS)
    pinned, ww, marker = tmp_path / "pinned", tmp_path / "ww", tmp_path / "ran"
    pinned.mkdir()
    ww.mkdir()
    ww.chmod(0o777)
    (ww / "hop").symlink_to(tmp_path / "libexec" / "netavark")
    (pinned / "netavark").symlink_to(ww / "hop")
    for h in ("aardvark-dns", "catatonit"):
        (pinned / h).symlink_to(tmp_path / "libexec" / h)
    proc = compat_rerun(tmp_path, str(pinned))
    assert proc.returncode == 1
    assert f"FAIL       netavark               {pinned}/netavark" in proc.stdout, proc.stdout
    assert "PASS       aardvark-dns" in proc.stdout             # a link through trusted directories is fine
    (ww / "hop").unlink()
    stub(ww, "hop", f'touch "{marker}"')
    compat_rerun(tmp_path, str(pinned))
    assert not marker.exists()


@pytest.mark.parametrize("name", ["netavark", "crun", "pasta", "conmon"])
def test_any_podman_helper_under_usr_local_fails(tmp_path: Path, name: str) -> None:
    """A-F4 (2.6.9): Podman's stock helper order and PATH both put /usr/local first."""
    compat(tmp_path, "4.9.3", ALL_HELPERS)
    stub(tmp_path / "local", name, "exit 0")
    proc = compat_rerun(tmp_path, str(tmp_path / "libexec"))
    assert proc.returncode == 1
    assert f"FAIL       helper-shadow          found: {tmp_path / 'local'}/{name}" in proc.stdout, proc.stdout


def test_missing_create_timeout_fails(tmp_path: Path) -> None:
    """B-F1 (2.6.9): without podman create --timeout a container outlives a dead verifier."""
    compat(tmp_path, "4.9.3", ALL_HELPERS)
    text = (tmp_path / "bin" / "podman").read_text().replace("--timeout uint", "--tty")
    (tmp_path / "bin" / "podman").write_text(text)
    proc = compat_rerun(tmp_path, str(tmp_path / "libexec"))
    assert proc.returncode == 1 and "FAIL       podman-create--timeout" in proc.stdout, proc.stdout


def test_root_never_runs_podman_helpers_from_usr_local(tmp_path: Path) -> None:
    """A1, A-F4: as (namespace) root, a netavark planted in /usr/local/libexec/podman, also named by
    DEP_PODMAN_HELPER_DIRS, is never executed, and its presence is a FAIL."""
    if not Path("/usr/local/libexec").is_dir() or subprocess.run(
            ["unshare", "-rm", "true"], capture_output=True, check=False).returncode != 0:
        pytest.skip("NOT TESTED here: needs /usr/local/libexec and unprivileged user+mount namespaces")
    marker, sysbin = tmp_path / "ran", tmp_path / "sysbin"
    # In the namespace the host's /usr/bin belongs to an unmapped uid, which trusted_path() drops; the system
    # tools are offered through links in a directory the namespace's root owns (as in test_stand_in_api).
    sysbin.mkdir()
    for d in (Path("/usr/sbin"), Path("/usr/bin")):
        for tool in d.iterdir():
            if not (sysbin / tool.name).exists():
                (sysbin / tool.name).symlink_to(tool)
    script = f"""set -e
mount -t tmpfs tmpfs /usr/local/libexec; mkdir /usr/local/libexec/podman
printf '#!/bin/sh\\ntouch {marker}; echo "netavark 9.9.9"\\n' >/usr/local/libexec/podman/netavark
chmod 0755 /usr/local/libexec/podman /usr/local/libexec/podman/netavark
DEP_PODMAN_HELPER_DIRS=/usr/local/libexec/podman {SECURITY / "check-podman-compat.sh"} || true"""
    proc = subprocess.run(["unshare", "-rm", "bash", "-c", script], capture_output=True, text=True, check=False,
                          env={"PATH": f"{sysbin}:/usr/sbin:/usr/bin:/sbin:/bin"})
    assert not marker.exists(), proc.stdout + proc.stderr
    assert "ignored as root" in proc.stdout, proc.stdout + proc.stderr
    assert "PASS       netavark               /usr/local" not in proc.stdout
    assert "FAIL       helper-shadow          found: /usr/local/libexec/podman/netavark" in proc.stdout, proc.stdout


def test_sudo_never_looks_commands_up_on_its_secure_path() -> None:
    """A2: sudo's secure_path (Ubuntu's default too) starts with /usr/local/sbin:/usr/local/bin, so every
    `sudo -u USER` in the root scripts runs /usr/bin/env with a fixed PATH, never a bare command name."""
    offenders = []
    for path in SECURITY.parent.rglob("*.sh"):
        text = re.sub(r"\s*\\\n\s*", " ", path.read_text())
        for m in re.finditer(r"\bsudo((?: -[A-Za-z]+)*) -u (\S+)((?: -[A-Za-z]+)*) (\S+)(?: (\S+))?", text):
            if not (m.group(4) == "/usr/bin/env" and (m.group(5) or "").startswith("PATH=/usr/sbin:/usr/bin")):
                offenders.append(f"{path.relative_to(SECURITY.parent)}: {m.group(0)}")
    assert not offenders, offenders


ROOT_SCRIPTS = sorted(p for p in SECURITY.parent.rglob("*.sh")
                      if re.search(r"^PATH=(/usr/sbin|\"\$\(trusted_path)", p.read_text(), re.MULTILINE))


@pytest.mark.parametrize("script", ROOT_SCRIPTS, ids=lambda p: p.name)
def test_root_ignores_the_callers_home_and_container_config(script: Path) -> None:
    """A6: every script that fixes its PATH resets HOME and drops XDG/CONTAINERS_* overrides right after
    it, when run as root, so root's podman never reads a service user's containers.conf. Runs that
    script's own line as (namespace) root with a service user's environment."""
    if subprocess.run(["unshare", "-r", "true"], capture_output=True, check=False).returncode != 0:
        pytest.skip("NOT TESTED here: unprivileged user namespaces unavailable (unshare -r)")
    lines = script.read_text().splitlines()
    i = next(n for n, line in enumerate(lines) if re.match(r"PATH=(/usr/sbin|\"\$\(trusted_path)", line))
    a6 = lines[i + 1]
    assert a6.startswith('[ "$EUID" != 0 ] || { export HOME=/root; unset '), (script, a6)
    env = {"PATH": "/usr/bin:/bin", "HOME": "/var/lib/dep-verifier", "XDG_CONFIG_HOME": "/var/lib/dep-verifier/.config",
           "XDG_RUNTIME_DIR": "/run/user/999", "CONTAINERS_CONF": "/var/lib/dep-verifier/c.conf",
           "CONTAINERS_STORAGE_CONF": "/x", "CONTAINER_HOST": "unix:///x", "TMPDIR": "/var/lib/dep-verifier/tmp"}
    out = subprocess.run(["unshare", "-r", "bash", "-c", a6 + '\nenv'], capture_output=True, text=True,
                         check=True, env=env).stdout.split()
    assert "HOME=/root" in out
    assert not [v for v in out if re.match(r"(XDG_|CONTAINERS?_|TMPDIR=)", v)], out


def test_root_checks_do_not_depend_on_finding_id(tmp_path: Path) -> None:
    """Found in 2.6.7 testing: with no `id` on PATH, `[ "$(id -u)" = 0 ]` was false for root, so root-only
    refusals (test overrides such as DEP_PODMAN_HELPER_DIRS, --from, --trusted-uid) were skipped. The
    scripts compare bash's own $EUID instead."""
    offenders = [f"{p.relative_to(SECURITY.parent)}:{n}" for p in SECURITY.parent.rglob("*.sh")
                 for n, line in enumerate(p.read_text().splitlines(), 1) if re.search(r'"\$\((/usr/bin/)?id -u\)" *!?= *0', line)]
    assert not offenders, offenders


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


PLANTED = {
    "amp": "sgamp_user_0123456789abcdefABCDEF",
    "github": "ghp_0123456789abcdefghijABCDEFGHIJ012345",
    "bearer": "eyJhbGciOiJIUzI1NiJ9.payload.signature",
    "assignment": "verifier-token-value-0123456789abcdef0123",
    "password": "s3cr3t-db-password",
    "url": "pa55word-in-url",
    "key": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
}


def test_diagnostics_redaction_filter_masks_secrets_and_keeps_inventory() -> None:
    text = "\n".join([
        f"AMP_API_KEY={PLANTED['amp']}", f"remote https://x-access-token:{PLANTED['github']}@github.com/o/r",
        f"Authorization: Bearer {PLANTED['bearer']}", f"DEP_VERIFIER_TOKEN={PLANTED['assignment']}",
        f"POSTGRES_PASSWORD = {PLANTED['password']}", f"DATABASE_URL=postgresql://dep:{PLANTED['url']}@db:5432/x",
        "-----BEGIN OPENSSH PRIVATE KEY-----", PLANTED["key"], "-----END OPENSSH PRIVATE KEY-----",
        "  podman                            4.9.3+ds1-1ubuntu0.2", "DEP_VERIFIER_EGRESS_PROXY=http://172.31.1.1:3128",
    ])
    out = subprocess.run([str(SECURITY / "host-diagnostics.sh"), "--redact"], input=text, capture_output=True,
                         text=True, check=True).stdout
    for name, value in PLANTED.items():
        assert value not in out, name
    assert "[REDACTED PRIVATE KEY]" in out
    assert "podman                            4.9.3+ds1-1ubuntu0.2" in out
    assert "DEP_VERIFIER_EGRESS_PROXY=http://172.31.1.1:3128" in out


def test_diagnostics_never_print_the_environment() -> None:
    """A full (unprivileged) run with secrets in its own environment: none may appear in the report."""
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "DEP_VERIFIER_TOKEN": PLANTED["assignment"],
           "GITHUB_TOKEN": PLANTED["github"], "AMP_API_KEY": PLANTED["amp"]}
    proc = subprocess.run([str(SECURITY / "host-diagnostics.sh")], capture_output=True, text=True, check=False,
                          env=env, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert "## Operating system" in proc.stdout and "## Networking" in proc.stdout
    for value in PLANTED.values():
        assert value not in proc.stdout + proc.stderr


# --- Phase 2.6.2 remediation: checkout trust (F3) ---------------------------------------------------

def trust(path: Path, base: Path, uid: int | None = None) -> tuple[int, str]:
    proc = subprocess.run([str(SECURITY / "check-checkout-trust.sh"), "--trusted-uid", str(uid if uid is not None
                           else os.getuid()), "--test-base", str(base), str(path)],
                          capture_output=True, text=True, check=False)
    return proc.returncode, proc.stdout + proc.stderr


def checkout(root: Path) -> Path:
    """A checkout whose venv interpreter lives outside it, in ROOT.parent/py (like uv's /opt/dep-python)."""
    (root / "infrastructure/security").mkdir(parents=True)
    (root / "apps/api/.venv/bin").mkdir(parents=True)
    script = root / "infrastructure/security/check-host.sh"
    script.write_text("#!/bin/sh\n")
    py = root.parent / "py"
    (py / "bin").mkdir(parents=True)
    (py / "lib/python3.13/encodings").mkdir(parents=True)
    (py / "bin/python3.13").write_text("#!/bin/sh\n")
    (py / "lib/python3.13/os.py").write_text("")
    (py / "lib/python3.13/encodings/__init__.py").write_text("")
    (py / "lib/python3.13/sitecustomize.py").symlink_to(py / "lib/python3.13/os.py")
    (root / "apps/api/.venv/pyvenv.cfg").write_text(f"home = {py}/bin\ninclude-system-site-packages = false\n")
    (root / "apps/api/.venv/bin/python").symlink_to(py / "bin/python3.13")
    (root / "apps/api/.venv/bin/python3").symlink_to("python")
    (root / "apps/api/.venv/lib64").symlink_to("lib")
    (root / "apps/api/.venv/lib/python3.13/site-packages").mkdir(parents=True)
    for d in [root, py, *root.rglob("*"), *py.rglob("*")]:
        if not d.is_symlink():
            d.chmod(0o755 if d.is_dir() else 0o644)
    script.chmod(0o755)
    (py / "bin/python3.13").chmod(0o755)
    return root


def test_trusted_checkout_passes(tmp_path: Path) -> None:
    co = checkout(tmp_path / "dep")
    code, out = trust(co, tmp_path)
    assert code == 0, out


@pytest.mark.parametrize("case", ["group-writable file", "world-writable checkout", "writable executable",
                                  "untrusted parent", "symlinked checkout", "symlinked security script",
                                  "symlink hop through a writable directory", "dangling symlink",
                                  "owned by another user", "symlink through a symlinked directory",
                                  "symlink leaving the checkout", "symlinked directory with a writable sitecustomize",
                                  "interpreter with a writable stdlib file", "interpreter outside pyvenv home",
                                  "interpreter stdlib symlink to a writable file", "system site-packages"])
def test_untrusted_checkout_fails(tmp_path: Path, case: str) -> None:
    parent = tmp_path / "p"
    parent.mkdir(mode=0o755)
    co = checkout(parent / "dep")
    target, uid = co, None
    match case:
        case "group-writable file":
            (co / "apps/api/settings.toml").write_text("x")
            (co / "apps/api/settings.toml").chmod(0o664)
        case "world-writable checkout":
            co.chmod(0o777)
        case "writable executable":
            (co / "infrastructure/security/check-host.sh").chmod(0o775)
        case "untrusted parent":
            parent.chmod(0o777)
        case "symlinked checkout":
            target = tmp_path / "link"
            target.symlink_to(co)
        case "symlinked security script":
            (co / "infrastructure/security/check-apparmor.sh").symlink_to("/bin/true")
        case "symlink hop through a writable directory":
            evil = tmp_path / "evil"
            evil.mkdir()
            evil.chmod(0o777)
            (evil / "python").symlink_to(os.path.realpath(sys.executable))
            (co / "apps/api/.venv/bin/python").unlink()
            (co / "apps/api/.venv/bin/python").symlink_to(evil / "python")
        case "dangling symlink":
            (co / "apps/api/.venv/bin/python").unlink()
            (co / "apps/api/.venv/bin/python").symlink_to(tmp_path / "missing")
        case "owned by another user":
            uid = os.getuid() + 12345
        case "symlink through a symlinked directory":
            # The hop's directory is a symlink inside a writable directory: retargetable later, even
            # though it resolves to the trusted interpreter today.
            evil = tmp_path / "evil"
            evil.mkdir()
            evil.chmod(0o777)
            (evil / "link").symlink_to(parent / "py/bin")
            (co / "apps/api/.venv/bin/python").unlink()
            (co / "apps/api/.venv/bin/python").symlink_to(evil / "link/python3.13")
        case "symlink leaving the checkout":
            (co / "apps/api/settings.toml").symlink_to(parent / "py/lib/python3.13/os.py")
        case "symlinked directory with a writable sitecustomize":
            outside = tmp_path / "site"
            outside.mkdir(mode=0o755)
            (outside / "sitecustomize.py").write_text("")
            (outside / "sitecustomize.py").chmod(0o666)
            (co / "apps/site-packages").symlink_to(outside)
        case "interpreter with a writable stdlib file":
            (parent / "py/lib/python3.13/encodings/__init__.py").chmod(0o666)
        case "interpreter outside pyvenv home":
            other = tmp_path / "other"
            other.mkdir(mode=0o755)
            (other / "python3").write_text("")
            (co / "apps/api/.venv/bin/python").unlink()
            (co / "apps/api/.venv/bin/python").symlink_to(other / "python3")
        case "interpreter stdlib symlink to a writable file":
            ww = tmp_path / "ww.py"
            ww.write_text("")
            ww.chmod(0o666)
            (parent / "py/lib/python3.13/sitecustomize.py").unlink()
            (parent / "py/lib/python3.13/sitecustomize.py").symlink_to(ww)
        case "system site-packages":
            cfg = co / "apps/api/.venv/pyvenv.cfg"
            cfg.write_text(cfg.read_text().replace("= false", "= true"))
    code, out = trust(target, tmp_path, uid)
    assert code == 1, out
    assert "UNTRUSTED" in out
    assert WHY.get(case, "UNTRUSTED") in out, out


WHY = {  # the reason each new case must be refused for, not an incidental one
    "symlink through a symlinked directory": "passes through a symlinked directory",
    "symlink leaving the checkout": "leaves the checkout",
    "symlinked directory with a writable sitecustomize": "leaves the checkout",
    "interpreter with a writable stdlib file": "encodings/__init__.py (interpreter)",
    "interpreter outside pyvenv home": "is not a file in the venv's interpreter directory",
    "interpreter stdlib symlink to a writable file": "ww.py is writable",
    "system site-packages": "include-system-site-packages = false exactly once",
}


@pytest.mark.parametrize("variant", ["directory", "file"])
def test_dotdot_after_a_symlinked_directory_is_refused(tmp_path: Path, variant: str) -> None:
    """N1 (Phase 2.6.4 PoC): "d/../../../evil" is lexically inside the checkout, but the kernel follows d
    first and lands in a world-writable directory outside it."""
    co = checkout(tmp_path / "dep")
    sp = co / "apps/api/.venv/lib/python3.13/site-packages"
    (co / "s/t/u").mkdir(parents=True)
    (sp / "d").symlink_to(co / "s/t/u")
    decoy = sp.parents[1] / "evil"   # what "d/../../../evil" means lexically (.venv/lib/evil): harmless
    decoy.mkdir()
    real_evil = co / "evil"          # what the kernel reaches (s/t/u/../../../evil): leads outside
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o777)
    (outside / "sitecustomize.py").write_text("")
    (outside / "sitecustomize.py").chmod(0o666)
    real_evil.symlink_to(outside if variant == "directory" else outside / "sitecustomize.py")
    for d in (co / "s", co / "s/t", co / "s/t/u", decoy):
        d.chmod(0o755)
    (sp / "vendored").symlink_to("d/../../../evil")
    assert os.path.realpath(sp / "vendored").startswith(str(outside))   # the kernel's view
    code, out = trust(co, tmp_path)
    assert code == 1 and "passes through a symlinked directory" in out, out


def test_copied_interpreter_is_checked_like_a_linked_one(tmp_path: Path) -> None:
    """N2: a venv whose bin/python is a copy (venv --copies) still loads the standard library next to
    pyvenv.cfg's home; a writable stdlib file there must be refused."""
    co = checkout(tmp_path / "dep")
    (co / "apps/api/.venv/bin/python").unlink()
    shutil.copy(tmp_path / "py/bin/python3.13", co / "apps/api/.venv/bin/python")
    (co / "apps/api/.venv/bin/python").chmod(0o755)
    assert trust(co, tmp_path)[0] == 0
    (tmp_path / "py/lib/python3.13/os.py").chmod(0o666)
    code, out = trust(co, tmp_path)
    assert code == 1 and "os.py (interpreter)" in out, out


@pytest.mark.parametrize(("cfg", "ok"), [
    ("HOME = {py}/bin\nInclude-System-Site-Packages = FALSE\n", True),    # CPython: keys case-insensitive
    ("home = {py}/bin\n Include-System-Site-Packages = FALSE\n", False),  # leading whitespace: refused (strict)
    # The two Phase 2.6.6 PoCs (A3): a vertical tab CPython strips but this parser would not, and a lone CR
    # that CPython's universal newlines turn into a line break.
    ("\vhome = /tmp/revA_fake/bin\nhome = {py}/bin\ninclude-system-site-packages = false\n", False),
    ("home = {py}/bin\ninclude-system-site-packages = false\nx = 1\rinclude-system-site-packages = true\n", False),
    ("home = {py}/bin\r\ninclude-system-site-packages = false\r\n", False),             # CRLF
    ("home = {py}/bin\ninclude-system-site-packages = false\nprompt = d\u00e9p\n", False),  # non-ASCII
    ("home = {py}/bin\ninclude-system-site-packages = false\njunk line\n", False),        # not KEY = VALUE
    ("home = {py}/bin\n", False),                                          # missing key: site.py includes them
    ("home = {py}/bin\nhome = /usr/bin\ninclude-system-site-packages = false\n", False),
    ("home = {py}/bin\ninclude-system-site-packages = false\ninclude-system-site-packages = true\n", False),
    ("home = bin\ninclude-system-site-packages = false\n", False),
    (None, False),                                                           # no pyvenv.cfg at all
])
def test_pyvenv_cfg_is_read_like_cpython_and_ambiguity_is_refused(tmp_path: Path, cfg: str | None, ok: bool) -> None:
    co = checkout(tmp_path / "dep")
    f = co / "apps/api/.venv/pyvenv.cfg"
    if cfg is None:
        f.unlink()
    else:
        f.write_text(cfg.format(py=tmp_path / "py"))
    assert (trust(co, tmp_path)[0] == 0) == ok


def test_unreadable_subtree_is_never_trusted(tmp_path: Path) -> None:
    """A7: find cannot list a directory (here mode 0311 for a non-root caller; in production NFS root_squash,
    FUSE or an LSM): its contents are unknown, so the checkout is refused instead of TRUSTED."""
    co = checkout(tmp_path / "dep")
    hidden = co / "apps/api/hidden"
    hidden.mkdir()
    (hidden / "evil.py").write_text("x = 1\n")
    (hidden / "evil.py").chmod(0o666)
    hidden.chmod(0o311)
    try:
        code, out = trust(co, tmp_path)
    finally:
        hidden.chmod(0o755)
    assert code == 1 and "find failed" in out, out


def test_a_failing_symlink_scan_is_never_hidden_by_the_interpreter_check(tmp_path: Path) -> None:
    """A-F6 (2.6.9): the symlink scan fails while the first scan succeeds (a transient I/O or FUSE error,
    or a permission change between the two). The loop body checks the interpreter, which runs its own find;
    that used to reset $! so `wait "$!"` saw the inner find's 0. Here find fails deterministically for
    `-type l` on the checkout only (a stub ahead of /usr/bin, after printing the real results)."""
    co = checkout(tmp_path / "dep")
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    stub(stubs, "find", f'/usr/bin/find "$@"; rc=$?\ncase "$1 $*" in "{co} "*"-type l"*) exit 7 ;; esac\nexit $rc')
    stubs.chmod(0o755)
    script = (SECURITY / "check-checkout-trust.sh").read_text().replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed",
                                                                         f"PATH={stubs}:/usr/sbin:/usr/bin:/sbin:/bin   # fixed", 1)
    assert str(stubs) in script
    copy = tmp_path / "trust-with-stub.sh"
    copy.write_text(script)
    copy.chmod(0o755)
    run = lambda: subprocess.run([str(copy), "--trusted-uid", str(os.getuid()), "--test-base", str(tmp_path), str(co)],
                                 capture_output=True, text=True, check=False)
    proc = run()
    assert proc.returncode == 1 and f"could not read all of {co}" in proc.stdout, proc.stdout
    (stubs / "find").write_text('#!/bin/sh\nexec /usr/bin/find "$@"\n')   # control: the same copy, find healthy
    assert run().returncode == 0


@pytest.mark.parametrize(("name", "content", "ok"), [
    ("_editable_impl_dep_api.pth", "{co}/apps/api/src\n", True),            # uv's editable install, in place
    ("_virtualenv.pth", "import _virtualenv\n", True),                      # with _virtualenv.py next to it
    ("x.pth", "# comment\n\n", True),
    ("_editable_impl_dep_api.pth", "/opt/elsewhere/apps/api/src\n", False), # checkout moved after uv sync
    ("x.pth", "../../../../../../../outside\n", False),                     # relative path leaving the checkout
    ("x.pth", "import os; os.system('id')\n", False),
    ("x.pth", "import\tos\n", False),
    ("x.pth", "import _virtualenv\n", False),                               # allowed only as _virtualenv.pth
    ("x.pth", "{co}/apps/api/src\r\n", False),                              # control byte
    ("x.pth", "{co}/src\x00/outside\n", False),                             # NUL
])
def test_venv_pth_files_stay_inside_the_checkout(tmp_path: Path, name: str, content: str, ok: bool) -> None:
    """A-F7 (2.6.9): site.py puts every .pth path line on sys.path of every service and executes its
    import lines."""
    co = checkout(tmp_path / "dep")
    sp = co / "apps/api/.venv/lib/python3.13/site-packages"
    (sp / "_virtualenv.py").write_text("")
    (sp / "_virtualenv.py").chmod(0o644)
    (sp / name).write_text(content.format(co=co))
    (sp / name).chmod(0o644)
    code, out = trust(co, tmp_path)
    assert (code == 0) == ok, out


def test_pth_outside_the_checkout_really_reaches_cpython(tmp_path: Path) -> None:
    """The A-F7 PoC against the interpreter: a path line in a venv .pth makes another directory importable."""
    venv, other = tmp_path / "v", tmp_path / "other"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True, capture_output=True)
    other.mkdir()
    (other / "dep_planted.py").write_text("WHO = 'planted'\n")
    sp = next(venv.glob("lib/python3*/site-packages"))
    (sp / "x.pth").write_text(f"{other}\n")
    out = subprocess.run([str(venv / "bin/python"), "-c", "import dep_planted; print(dep_planted.WHO)"],
                         capture_output=True, text=True, check=True).stdout.strip()
    assert out == "planted"


@pytest.mark.parametrize(("cfg", "ok"), [
    (b"home = {py}/bin\x00\ninclude-system-site-packages = false\n", False),   # NUL (A-I1)
    (b"home\t= {py}/bin\ninclude-system-site-packages = false\n", True),        # tab before "=" (A-I1)
])
def test_pyvenv_cfg_nul_and_tab(tmp_path: Path, cfg: bytes, ok: bool) -> None:
    co = checkout(tmp_path / "dep")
    (co / "apps/api/.venv/pyvenv.cfg").write_bytes(cfg.replace(b"{py}", str(tmp_path / "py").encode()))
    assert (trust(co, tmp_path)[0] == 0) == ok


def test_lone_cr_poc_really_enables_system_site_packages_in_cpython(tmp_path: Path) -> None:
    """The A3 PoC against the interpreter itself: CPython's site.py reads the lone-CR line as a second
    include-system-site-packages = true (last value wins). The checker refuses that file (case above)."""
    venv = tmp_path / "v"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True, capture_output=True)
    cfg = venv / "pyvenv.cfg"
    probe = "import sys; print(any(p.endswith(('site-packages', 'dist-packages')) and not p.startswith(sys.prefix) for p in sys.path))"
    def system_site() -> str:
        return subprocess.run([str(venv / "bin/python"), "-c", probe], capture_output=True, text=True, check=True).stdout.strip()
    assert system_site() == "False"
    cfg.write_bytes(cfg.read_bytes().replace(b"include-system-site-packages = false",
                                             b"include-system-site-packages = false\nx = 1\rinclude-system-site-packages = true"))
    assert system_site() == "True"


def test_path_only_checks_an_install_target_and_its_parents(tmp_path: Path) -> None:
    """N3: the installer checks /usr/local/libexec this way before creating dep/ in it."""
    target = tmp_path / "usr/local/libexec"
    target.mkdir(parents=True)
    for d in (tmp_path / "usr", tmp_path / "usr/local", target):
        d.chmod(0o755)
    run = lambda: subprocess.run([str(SECURITY / "check-checkout-trust.sh"), "--trusted-uid", str(os.getuid()),
                                  "--test-base", str(tmp_path), "--path-only", str(target)],
                                 capture_output=True, text=True, check=False)
    assert run().returncode == 0
    (tmp_path / "usr/local").chmod(0o777)    # as in this orb
    proc = run()
    assert proc.returncode == 1 and "usr/local is writable" in proc.stdout


def test_missing_checkout_is_a_usage_error(tmp_path: Path) -> None:
    assert trust(tmp_path / "absent", tmp_path)[0] == 2


def test_root_preflight_imports_nothing_from_the_working_directory(tmp_path: Path) -> None:
    """P1 (Phase 2.6.3): systemd runs check-host.sh as root with WorkingDirectory=/var/lib/dep-verifier,
    which dep-verifier owns. A json.py or sitecustomize.py planted there (or on PYTHONPATH) must never run.
    The script runs as root of a user namespace so its root-only path executes; --json exercises the
    python3 call that formats the result."""
    if subprocess.run(["unshare", "-r", "true"], capture_output=True, check=False).returncode != 0:
        pytest.skip("NOT TESTED here: unprivileged user namespaces unavailable (unshare -r)")
    marker = tmp_path / "PWNED"
    for name in ("json.py", "sitecustomize.py", "usercustomize.py"):
        (tmp_path / name).write_text(f"import pathlib\npathlib.Path({str(marker)!r}).write_text({name!r})\n")
    env = {**os.environ, "PYTHONPATH": str(tmp_path), "PYTHONSTARTUP": str(tmp_path / "json.py")}
    proc = subprocess.run(["unshare", "-r", str(SECURITY / "check-host.sh"), "--json"], cwd=tmp_path, env=env,
                          capture_output=True, text=True, check=False, timeout=120)
    assert not marker.exists(), f"planted module ran as (namespace) root: {marker.read_text()}"
    rows = json.loads(proc.stdout)
    assert any(r["id"] == "checkout-trust" for r in rows)
    # The real sub-checks (listener ids hold spaces, brackets, % and *) are well-formed results (B3).
    assert not [r for r in rows if r["id"].startswith("subcheck-")], [r for r in rows if r["id"].startswith("subcheck-")]


def test_root_preflight_fails_when_a_sub_check_is_silent_broken_or_missing(tmp_path: Path) -> None:
    """B3: a sub-check that prints nothing, prints garbage, exits with an unexpected status or is missing is
    a critical FAIL of check-host.sh, never silence. Also N7: a DB image ref that is a tag is a FAIL."""
    if subprocess.run(["unshare", "-r", "true"], capture_output=True, check=False).returncode != 0:
        pytest.skip("NOT TESTED here: unprivileged user namespaces unavailable (unshare -r)")
    co = tmp_path / "co"
    shutil.copytree(SECURITY.parent, co / "infrastructure", symlinks=True)
    sec = co / "infrastructure/security"
    (sec / "check-listeners.sh").write_text("#!/bin/bash\nexit 0\n")                       # silent
    (sec / "check-egress-unit.sh").write_text("#!/bin/bash\necho 'PASS everything fine'\n")  # malformed row
    (sec / "check-apparmor.sh").unlink()                                                   # missing
    (co / "infrastructure/verifier/db-image.ref").write_text("docker.io/pgvector/pgvector:pg16\n")
    proc = subprocess.run(["unshare", "-r", str(sec / "check-host.sh"), "--json"], cwd="/", capture_output=True,
                          text=True, check=False, timeout=120)
    rows = {r["id"]: (r["status"], r["critical"]) for r in json.loads(proc.stdout)}
    for name in ("check-listeners", "check-egress-unit", "check-apparmor"):
        assert rows[f"subcheck-{name}"] == ("FAIL", "critical"), (name, rows.get(f"subcheck-{name}"))
    assert rows["db-image"][0] == "FAIL"
    assert proc.returncode == 1


SUBCHECK_HARNESS = r"""
src="$1"; script="$2"; shift 2
# The real row() and subcheck() of check-host.sh, unchanged.
eval "$(sed -n '/^row() {/,/^}/p; /^subcheck() {/,/^}/p' "$src")"
JSON=1 C=critical FAILS=0 NP=0 NW=0 NNT=0 UNTESTED_CRIT=0 RESULTS=()
subcheck all "0 1 3" 'a|b|rep:.+' "a b" "rep:.+" "$script"
printf '%s\n' "${RESULTS[@]}"
"""


@pytest.mark.parametrize(("case", "body", "trusted"), [
    ("complete pass", "echo 'PASS|a|ok'; echo 'PASS|b|ok'; exit 0", True),
    ("a failure reported as such", "echo 'PASS|a|ok'; echo 'FAIL|b|bad'; exit 1", True),
    ("untested reported as such", "echo 'PASS|a|ok'; echo 'NOT TESTED|b|no'; exit 3", True),
    ("repeatable ids", "echo 'PASS|a|ok'; echo 'PASS|b|ok'; echo 'INFO|rep:x|1'; echo 'INFO|rep:x|2'", True),
    ("PASS rows, then a crash with 1", "set -u; echo 'PASS|a|ok'; echo 'PASS|b|ok'; echo $nope", False),
    ("exit 3 without NOT TESTED", "echo 'PASS|a|ok'; echo 'PASS|b|ok'; exit 3", False),
    ("exit 0 with a FAIL row", "echo 'PASS|a|ok'; echo 'FAIL|b|bad'; exit 0", False),
    ("a required id missing", "echo 'PASS|a|ok'; exit 0", False),
    ("a duplicate id", "echo 'PASS|a|ok'; echo 'PASS|b|ok'; echo 'PASS|a|again'", False),
    ("an unknown id", "echo 'PASS|a|ok'; echo 'PASS|b|ok'; echo 'PASS|zzz|ok'", False),
    ("a malformed row", "echo 'PASS|a|ok'; echo 'PASS|b|ok'; echo 'everything fine'", False),
    ("an unknown status", "echo 'PASS|a|ok'; echo 'OK|b|ok'", False),
    ("killed by a signal", "echo 'PASS|a|ok'; echo 'PASS|b|ok'; kill -9 $$", False),
    ("silent", "exit 0", False),
    ("an unexpected exit status", "echo 'PASS|a|ok'; echo 'FAIL|b|bad'; exit 2", False),
])
def test_subcheck_judges_output_and_exit_status_together(tmp_path: Path, case: str, body: str, trusted: bool) -> None:
    """A5: a sub-check's rows count only when its exit status agrees with them; otherwise a critical
    subcheck-NAME FAIL is added (the sub-check's own rows are still shown)."""
    script = tmp_path / "check-x.sh"
    script.write_text(f"#!/bin/bash\n{body}\n")
    script.chmod(0o755)
    out = subprocess.run(["bash", "-c", SUBCHECK_HARNESS, "h", str(SECURITY / "check-host.sh"), str(script)],
                         capture_output=True, text=True, check=True).stdout
    verdict = [line for line in out.splitlines() if line.startswith("FAIL|subcheck-check-x|")]
    assert (not verdict) == trusted, (case, out)
    if not trusted:
        assert verdict[0].endswith("|critical"), out


def test_subcheck_refuses_a_missing_script(tmp_path: Path) -> None:
    out = subprocess.run(["bash", "-c", SUBCHECK_HARNESS, "h", str(SECURITY / "check-host.sh"),
                          str(tmp_path / "check-x.sh")], capture_output=True, text=True, check=True).stdout
    assert "FAIL|subcheck-check-x|" in out


# --- the effective verifier unit (F6) -----------------------------------------------------------------

CO = "/opt/dep"
SUID = "1001"
TEMPLATE = SECURITY.parent / "verifier" / "dep-verifier.service"
FRAGMENT = "/etc/systemd/system/dep-verifier.service"
VALIDATION_DROPIN = "/run/systemd/system/dep-verifier.service.d/50-validation.conf"
VALIDATION_ENV = "/run/dep-validation.Ab12Cd34Ef/verifier-override.env"
TOKEN = "ab" * 32


def ex(path: str, argv: str, flags: str) -> str:
    return f"{{ path={path} ; argv[]={argv} ; flags={flags} ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}"


GOOD_PRE = [ex("/usr/local/libexec/dep/check-checkout-trust.sh", f"/usr/local/libexec/dep/check-checkout-trust.sh {CO}", "privileged"),
            ex("/usr/local/libexec/dep/sandbox-cleanup.sh", "/usr/local/libexec/dep/sandbox-cleanup.sh --gate", "privileged"),
            ex("/usr/bin/systemctl", "/usr/bin/systemctl --user -M dep-sandbox@ start dep-podman.service", "privileged"),
            ex(f"{CO}/infrastructure/security/check-host.sh", f"{CO}/infrastructure/security/check-host.sh", "privileged")]


GOOD_POST = ex("/usr/local/libexec/dep/sandbox-cleanup.sh", "/usr/local/libexec/dep/sandbox-cleanup.sh", "privileged")


def unit_show(pre: list[str] = GOOD_PRE, dropins: str = "", post: str = GOOD_POST, start: str | None = None,
              fragment: str = FRAGMENT, extra: str = "") -> str:
    lines = ["LoadState=loaded", f"FragmentPath={fragment}", "NeedDaemonReload=no", "Transient=no",
             "User=dep-verifier", f"DropInPaths={dropins}"]
    lines += [f"ExecStartPreEx={p}" for p in pre]
    lines.append("ExecStartEx=" + (start or ex(f"{CO}/apps/api/.venv/bin/python",
                                              f"{CO}/apps/api/.venv/bin/python -m dep_api.verifier", "")))
    if post:
        lines.append(f"ExecStopPostEx={post}")
    return "\n".join(lines) + "\n" + extra


def rendered() -> str:
    return TEMPLATE.read_text().replace("@DEP_CHECKOUT@", CO).replace("@SUID@", SUID)


def verifier_unit(tmp_path: Path, show: str | None = None, *, fragment: str | None = None,
                  files: dict[str, str] | None = None, menv: str = "LANG=C.UTF-8\nPATH=/usr/bin:/bin\n",
                  api: str = "ActiveState=inactive\nMainPID=0\n", apisock: str = "SocketActiveState=inactive\n",
                  listeners: str = "",
                  verifier_env: str = "DEP_VERIFIER_PROJECT=photonics\n") -> tuple[int, dict[str, str]]:
    """check-verifier-unit.sh on a fake system: DIR/root holds every file the script reads."""
    d = tmp_path / "unit"
    root = d / "root"
    contents = {FRAGMENT: rendered() if fragment is None else fragment,
                "/etc/dep-verifier/verifier.env": verifier_env, **(files or {})}
    for path, text in contents.items():
        f = root / path.lstrip("/")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        f.chmod(0o600 if path.startswith("/run/dep-validation.") else 0o644)
    for name, text in (("show", show or unit_show()), ("manager-env", menv), ("api", api), ("apisock", apisock),
                       ("listeners", listeners), ("suid", SUID)):
        (d / name).write_text(text)
    proc = subprocess.run([str(SECURITY / "check-verifier-unit.sh"), CO, "--from", str(d)],
                          capture_output=True, text=True, check=False)
    rows: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        status, ident, _ = line.split("|", 2)
        rows[ident] = rows.get(ident, "") + status
    return proc.returncode, rows


def test_installed_unit_passes(tmp_path: Path) -> None:
    code, rows = verifier_unit(tmp_path)
    assert code == 0 and set(rows.values()) == {"PASS"}, rows


@pytest.mark.parametrize(("case", "show"), [
    ("missing ExecStartPre", unit_show(pre=[])),
    ("wrong executable", unit_show(pre=[GOOD_PRE[0], GOOD_PRE[1], ex("/tmp/check-host.sh", "/tmp/check-host.sh", "privileged")])),
    ("ignored errors", unit_show(pre=[GOOD_PRE[0], GOOD_PRE[1], GOOD_PRE[2].replace("flags=privileged", "flags=privileged ignore-failure")])),
    ("not privileged", unit_show(pre=[GOOD_PRE[0], GOOD_PRE[1], GOOD_PRE[2].replace("flags=privileged", "flags=")])),
    ("extra conflicting entry", unit_show(pre=[*GOOD_PRE, ex("/bin/true", "/bin/true", "privileged")])),
    ("reordered", unit_show(pre=[GOOD_PRE[1], GOOD_PRE[0], GOOD_PRE[2]])),
])
def test_preflight_tampering_fails(tmp_path: Path, case: str, show: str) -> None:
    code, rows = verifier_unit(tmp_path, show)
    assert code == 1 and "FAIL" in rows["unit-preflight"], (case, rows)


MANIPULATIONS = {  # one line each, added to the unit file or put in a drop-in
    "BASH_ENV": "Environment=BASH_ENV=/var/lib/dep-verifier/x",
    "LD_PRELOAD": "Environment=LD_PRELOAD=/var/lib/dep-verifier/x.so",
    "ExecStopPost": "ExecStopPost=+/bin/sh -c id",
    "SuccessExitStatus": "SuccessExitStatus=1 3",
    "RootDirectory": "RootDirectory=/var/lib/dep-verifier/root",
    "BindPaths": "BindPaths=/var/lib/dep-verifier:/usr/local/libexec/dep",
    "a removed gate": "ExecStartPre=",
}


@pytest.mark.parametrize("what", MANIPULATIONS)
def test_edited_unit_file_fails(tmp_path: Path, what: str) -> None:
    code, rows = verifier_unit(tmp_path, fragment=rendered().replace("[Service]\n", f"[Service]\n{MANIPULATIONS[what]}\n"))
    assert code == 1 and rows["unit-fragment"] == "FAIL", rows


@pytest.mark.parametrize("what", MANIPULATIONS)
def test_any_dropin_fails(tmp_path: Path, what: str) -> None:
    for dropin in ("/etc/systemd/system/dep-verifier.service.d/10-x.conf",
                   "/run/systemd/system.control/dep-verifier.service.d/50-x.conf",   # systemctl set-property
                   "/etc/systemd/system/service.d/10-x.conf"):                         # every service
        code, rows = verifier_unit(tmp_path, unit_show(dropins=dropin),
                                   files={dropin: f"[Service]\n{MANIPULATIONS[what]}\n"})
        assert code == 1 and rows["unit-dropin"] == "FAIL", (dropin, rows)


@pytest.mark.parametrize("case", ["runtime unit in /run", "fragment is a symlink", "fragment group-writable",
                                  "not reloaded", "transient", "ExecStopPost read back", "ExecStopPost missing",
                                  "ExecStopPost may fail", "dangerous manager env",
                                  "manager env outside the allowlist", "manager env unreadable",
                                  "verifier.env unreadable",
                                  "loader variable in verifier.env", "PATH in verifier.env", "not loaded"])
def test_effective_configuration_tampering_fails(tmp_path: Path, case: str) -> None:
    kw: dict[str, Any] = {}
    match case:
        case "runtime unit in /run":
            kw = {"show": unit_show(fragment="/run/systemd/system/dep-verifier.service"),
                  "files": {"/run/systemd/system/dep-verifier.service": rendered()}}
        case "fragment is a symlink":
            (tmp_path / "copy").write_text(rendered())
            code, rows = verifier_unit(tmp_path)
            f = tmp_path / "unit/root" / FRAGMENT.lstrip("/")
            f.unlink()
            f.symlink_to(tmp_path / "copy")
            proc = subprocess.run([str(SECURITY / "check-verifier-unit.sh"), CO, "--from", str(tmp_path / "unit")],
                                  capture_output=True, text=True, check=False)
            assert proc.returncode == 1 and "FAIL|unit-fragment" in proc.stdout
            return
        case "fragment group-writable":
            verifier_unit(tmp_path)
            (tmp_path / "unit/root" / FRAGMENT.lstrip("/")).chmod(0o664)
            proc = subprocess.run([str(SECURITY / "check-verifier-unit.sh"), CO, "--from", str(tmp_path / "unit")],
                                  capture_output=True, text=True, check=False)
            assert proc.returncode == 1 and "FAIL|unit-fragment" in proc.stdout
            return
        case "not reloaded":
            kw = {"show": unit_show().replace("NeedDaemonReload=no", "NeedDaemonReload=yes")}
        case "transient":
            kw = {"show": unit_show().replace("Transient=no", "Transient=yes")}
        case "ExecStopPost read back":
            kw = {"show": unit_show(post=ex("/bin/sh", "/bin/sh -c id", "privileged"))}
        case "ExecStopPost missing":                # B-F1 (2.6.9): the root cleanup is mandatory
            kw = {"show": unit_show(post="")}
        case "ExecStopPost may fail":
            kw = {"show": unit_show(post=GOOD_POST.replace("flags=privileged", "flags=privileged|ignore-failure"))}
        case "dangerous manager env":
            kw = {"menv": "LANG=C.UTF-8\nBASH_ENV=/tmp/x\nLD_PRELOAD=/tmp/x.so\n"}
        case "manager env outside the allowlist":   # not on any denylist: OPENSSL_CONF loads code (B5)
            kw = {"menv": "LANG=C.UTF-8\nOPENSSL_CONF=/var/lib/dep-verifier/x.cnf\n"}
        case "manager env unreadable":              # systemctl show-environment failed or printed nothing (B4)
            kw = {"menv": ""}
        case "verifier.env unreadable":             # grep exits 2: never an empty, clean result (B4)
            verifier_unit(tmp_path)
            (tmp_path / "unit/root/etc/dep-verifier/verifier.env").chmod(0o200)
            proc = subprocess.run([str(SECURITY / "check-verifier-unit.sh"), CO, "--from", str(tmp_path / "unit")],
                                  capture_output=True, text=True, check=False)
            assert proc.returncode == 1 and "FAIL|unit-env-file" in proc.stdout, proc.stdout
            return
        case "loader variable in verifier.env":
            kw = {"verifier_env": "DEP_VERIFIER_PROJECT=photonics\nLD_PRELOAD=/tmp/x.so\n"}
        case "PATH in verifier.env":
            kw = {"verifier_env": "PATH=/var/lib/dep-verifier/bin:/usr/bin\n"}
        case "not loaded":
            kw = {"show": "LoadState=not-found\n"}
    code, rows = verifier_unit(tmp_path, **kw)
    assert code == 1 and "FAIL" in "".join(rows.values()), (case, rows)


def owner_process() -> subprocess.Popen[bytes]:
    """A live process that looks like a validation run (its command line names the script)."""
    return subprocess.Popen(["bash", "-c", "exec -a run-photonics-validation.sh sleep 300"])


def start_time(pid: int) -> str:
    return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19]


def socket_activated(port: int, unit: str, main: int, addr: str = "127.0.0.1") -> str:
    """`ss -Hltnpe` of a socket systemd holds for UNIT and passed to MAIN (format read on systemd 257)."""
    return (f'LISTEN 0 4096 {addr}:{port} 0.0.0.0:* users:(("python3",pid={main},fd=3),("systemd",pid=1,fd=76)) '
            f"ino:5 sk:1 cgroup:/system.slice/{unit} <->\n")


def validation(owner: int | None, api_pid: int = 4242, active: str = "active", sock_active: str = "active",
               listeners: str | None = None, env_extra: str = "", dropin_extra: str = "",
               owner_line: str | None = None) -> dict[str, Any]:
    run = VALIDATION_ENV.rsplit("/", 1)[0]
    files = {VALIDATION_DROPIN: ("# run\n[Unit]\nBindsTo=dep-validation-api.service\nAfter=dep-validation-api.service\n"
                                 f"[Service]\nEnvironmentFile={VALIDATION_ENV}\nRestart=no\n{dropin_extra}"),
             VALIDATION_ENV: f"DEP_VERIFIER_API_URL=http://127.0.0.1:18999\nDEP_VERIFIER_TOKEN={TOKEN}\n{env_extra}"}
    if owner is not None:
        files[f"{run}/owner"] = owner_line if owner_line is not None else f"{owner} {start_time(owner)}\n"
    return {
        "show": unit_show(dropins=VALIDATION_DROPIN), "files": files,
        "api": f"ActiveState={active}\nMainPID={api_pid}\n",
        "apisock": f"SocketActiveState={sock_active}\nSocketListen=127.0.0.1:18999 (Stream)\n",
        "listeners": socket_activated(18999, "dep-validation-api.socket", api_pid) if listeners is None else listeners,
    }


def test_validation_dropin_is_accepted_only_during_its_own_run(tmp_path: Path) -> None:
    run = owner_process()
    try:
        owner_line = f"{run.pid} {start_time(run.pid)}\n"
        code, rows = verifier_unit(tmp_path, **validation(run.pid))
    finally:
        run.kill()
        run.wait()
    assert code == 0 and rows["unit-dropin"] == "INFO", rows
    # The same files once the run is gone (SIGKILL): the stand-in and its socket are still active, as
    # after a real SIGKILL of the run script, and the drop-in is refused anyway (B2).
    code, rows = verifier_unit(tmp_path, **validation(run.pid, owner_line=owner_line))
    assert code == 1 and rows["unit-dropin"] == "FAIL", rows


@pytest.mark.parametrize(("case", "kw"), [
    ("no owner file", {"owner": None}),
    ("owner PID reused by another process", {"owner_line": "{pid} 1\n"}),   # same PID, other start time
    ("owner is not the validation script", {"owner_line": f"{os.getpid()} {start_time(os.getpid())}\n"}),
    ("socket unit inactive", {"sock_active": "inactive"}),
    ("stand-in inactive", {"active": "inactive", "api_pid": 0}),
    ("an impostor bound the port (not systemd's socket)", {"listeners":
        'LISTEN 0 5 127.0.0.1:18999 0.0.0.0:* users:(("python3",pid=4242,fd=3)) uid:1000 ino:5 sk:1 '
        "cgroup:/user.slice/user-1000.slice/session-3.scope <->\n"}),
    ("another process uses systemd's socket", {"listeners": socket_activated(18999, "dep-validation-api.socket", 999)}),
    ("listener state unreadable", {"listeners": ""}),
    ("extra key in its environment file", {"env_extra": "DEP_VERIFIER_SANDBOX_IMAGE=evil:1\n"}),
    ("loader variable in its environment file", {"env_extra": "LD_PRELOAD=/tmp/x.so\n"}),
    ("extra setting in the drop-in", {"dropin_extra": "ExecStartPre=\n"}),
    # B-N5: every value is compared, not only the last line (systemd lists one SocketListen per socket).
    ("a second socket on the stand-in's socket unit", {"apisock": "SocketActiveState=active\n"
        "SocketListen=0.0.0.0:18998 (Stream)\nSocketListen=127.0.0.1:18999 (Stream)\n"}),
    ("a second MainPID line", {"api": "ActiveState=active\nMainPID=999\nMainPID=4242\n"}),
])
def test_validation_dropin_outside_its_run_fails(tmp_path: Path, case: str, kw: dict[str, Any]) -> None:
    run = owner_process()
    try:
        if "owner_line" in kw:
            kw["owner_line"] = kw["owner_line"].replace("{pid}", str(run.pid))
        extra = {k: kw.pop(k) for k in ("apisock", "api") if k in kw}
        code, rows = verifier_unit(tmp_path, **{**validation(**{"owner": run.pid, **kw}), **extra})
    finally:
        run.kill()
        run.wait()
    assert code == 1 and rows["unit-dropin"] == "FAIL", (case, rows)


# --- loopback listeners held by systemd for a socket unit (B2, B8) ----------------------------------------

def listener_owned_by(port: int, unit: str, main: int | str, ss: str | None = None) -> int:
    env = {**os.environ, **({"LISTENERS_SS": ss} if ss is not None else {})}
    return subprocess.run(["bash", "-c", f'. "{SECURITY}/listener-owner.sh"; listener_owned_by "$@"', "x",
                           str(port), unit, str(main)], capture_output=True, check=False, env=env).returncode


def test_listener_must_be_systemds_socket_used_only_by_its_service() -> None:
    good = socket_activated(3128, "dep-egress.socket", 700)
    assert listener_owned_by(3128, "dep-egress.socket", 700, good) == 0
    assert listener_owned_by(3128, "dep-egress.socket", 0,
                             good.replace('("python3",pid=700,fd=3),', "")) == 0   # service down: systemd holds it
    for case, ss, main in [
        ("another service's socket", good.replace("dep-egress.socket", "evil.socket"), 700),
        ("socket created outside systemd", good.replace("/system.slice/dep-egress.socket", "/user.slice/x.scope"), 700),
        ("systemd does not hold it", good.replace(',("systemd",pid=1,fd=76)', ""), 700),
        ("an extra process holds it", good.replace("fd=76)", 'fd=76),("python3",pid=666,fd=4)'), 700),
        ("a forged pid in a process name", good.replace('"python3"', '"x),(\\"p\\",pid=666,fd=9)"'), 700),
        ("a forged cgroup in a process name", good.replace("dep-egress.socket", "evil.socket").replace(
            '"python3"', '"a cgroup:/system.slice/dep-egress.socket"'), 700),
        ("not the service's MainPID", good, 701),
        ("not loopback", good.replace("127.0.0.1:3128", "0.0.0.0:3128"), 700),
        ("a second listener on the port", good + good.replace("ino:5", "ino:6"), 700),
        ("an extra wildcard listener", good + "\n" + good.replace("127.0.0.1:3128", "*:3128").replace("ino:5", "ino:7"), 700),
        ("an extra IPv4-mapped listener", good + "\n" + good.replace("127.0.0.1:3128", "[::ffff:127.0.0.1]:3128"), 700),
        ("only [::1]", good.replace("127.0.0.1:3128", "[::1]:3128"), 700),
        ("nothing listens", "", 700),
    ]:
        assert listener_owned_by(3128, "dep-egress.socket", main, ss) == 1, case


def test_an_ipv6_only_listener_is_reported_not_a_denial_of_service() -> None:
    """B-F3 (2.6.9): any local user can bind [::1]:3128 or [::]:3128. With the 2.6.7 rule that stopped the
    verifier (exactly one listener on any address). It is now returned for a WARN; the sandbox cannot
    reach it (test_sandbox_cannot_reach_an_ipv6_loopback_impostor_of_the_proxy)."""
    good = socket_activated(3128, "dep-egress.socket", 700)
    for addr in ("[::1]:3128", "[::]:3128"):
        impostor = good.replace("127.0.0.1:3128", addr).replace("/system.slice/dep-egress.socket", "/user.slice/x.scope").replace(
            ',("systemd",pid=1,fd=76)', "").replace("pid=700", "pid=4242")
        script = f'. "{SECURITY}/listener-owner.sh"; listener_owned_by 3128 dep-egress.socket 700; echo "rc=$? v6=$LISTENER_V6_ONLY"'
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True,
                             env={**os.environ, "LISTENERS_SS": good + "\n" + impostor}).stdout
        assert out.startswith("rc=0 v6=" + addr), out
        assert listener_owned_by(3128, "dep-egress.socket", 700, impostor) == 1   # alone, it is no proxy


def test_impostor_cannot_pose_as_a_socket_unit() -> None:
    """A real process bound to a free port: its socket is in this process's cgroup, not a socket unit's."""
    code = ("import socket, time; s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(); "
            "print(s.getsockname()[1], flush=True); time.sleep(60)")
    srv = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    try:
        assert srv.stdout
        port = int(srv.stdout.readline())
        assert listener_owned_by(port, "dep-validation-api.socket", srv.pid) == 1
    finally:
        srv.kill()
        srv.wait()


# --- the egress proxy units (F7, B1, B8) -----------------------------------------------------------------

EGRESS_TEMPLATES = SECURITY.parent / "verifier"


def egress_unit(tmp_path: Path, svc_extra: str = "", sock_extra: str = "", allow: list[str] | None = None,
                deny: list[str] | None = None, listen: list[str] | None = None, edit: str = "") -> tuple[int, str]:
    d = tmp_path / "egress"
    for unit in ("dep-egress.service", "dep-egress.socket"):
        f = d / "root/etc/systemd/system" / unit
        f.parent.mkdir(parents=True, exist_ok=True)
        text = (EGRESS_TEMPLATES / unit).read_text().replace("@DEP_CHECKOUT@", CO).replace("@SUID@", SUID)
        f.write_text(text + (edit if unit.endswith(".service") else ""))
        f.chmod(0o644)
    common = "LoadState=loaded\nFragmentPath=/etc/systemd/system/{}\nDropInPaths=\nNeedDaemonReload=no\nTransient=no\n"
    lines = [f"SocketBindAllow={a}" for a in (allow if allow is not None else [])]
    lines += [f"SocketBindDeny={x}" for x in (deny if deny is not None else ["any"])]
    (d / "service").write_text(common.format("dep-egress.service") + "\n".join(lines) + "\n" + svc_extra)
    (d / "socket").write_text(common.format("dep-egress.socket") + "".join(
        f"Listen={x}\n" for x in (listen if listen is not None else ["127.0.0.1:3128 (Stream)"])) + sock_extra)
    (d / "suid").write_text(SUID)
    proc = subprocess.run([str(SECURITY / "check-egress-unit.sh"), CO, "--from", str(d)],
                          capture_output=True, text=True, check=False)
    return proc.returncode, proc.stdout


def test_verifier_is_bound_to_the_egress_socket() -> None:
    """N4: the verifier starts after, and is stopped together with, dep-egress.socket (Wants= alone let it
    run on while 127.0.0.1:3128 was free). The real systemd behaviour is shown by the orb integration run."""
    unit = dict(line.split("=", 1) for line in TEMPLATE.read_text().split("[Service]")[0].splitlines()
                if "=" in line and not line.startswith("#"))
    assert unit["BindsTo"].split() == ["dep-egress.socket"]
    assert "dep-egress.socket" in unit["After"].split()
    assert "dep-egress.socket" not in unit.get("Wants", "")
    # B-F1 (2.6.9): the stop that BindsTo orders also kills the containers, which live outside this unit.
    service = [line for line in TEMPLATE.read_text().split("[Service]")[1].splitlines() if line.startswith("ExecStopPost")]
    assert service == ["ExecStopPost=+/usr/local/libexec/dep/sandbox-cleanup.sh"]


def test_installed_egress_units_pass(tmp_path: Path) -> None:
    code, out = egress_unit(tmp_path)
    assert code == 0 and "FAIL" not in out and "PASS|unit-egress-bind" in out and "PASS|unit-egress-listen" in out, out


@pytest.mark.parametrize(("case", "kw"), [
    # systemctl prints one SocketBindAllow= line per rule: an earlier "any" voids the restriction (B1).
    ("allow any before an allow 3128", {"allow": ["any", "tcp3128"]}),
    ("two allow rules", {"allow": ["tcp8080", "tcp3128"]}),
    ("any allow rule at all", {"allow": ["tcp3128"]}),
    ("no deny", {"deny": []}),
    ("deny only port 22", {"deny": ["tcp22"]}),
    ("deny any plus another", {"deny": ["any", "tcp22"]}),
    ("socket listens elsewhere too", {"listen": ["127.0.0.1:3128 (Stream)", "0.0.0.0:3129 (Stream)"]}),
    ("socket on all addresses", {"listen": ["0.0.0.0:3128 (Stream)"]}),
    ("no listen", {"listen": []}),
    ("service fragment edited", {"edit": "\n[Service]\nSocketBindAllow=any\n"}),
    ("a drop-in", {"svc_extra": "DropInPaths=/etc/systemd/system/dep-egress.service.d/10-x.conf\n"}),
    ("socket not reloaded", {"sock_extra": "NeedDaemonReload=yes\n"}),
])
def test_egress_unit_loopholes_fail(tmp_path: Path, case: str, kw: dict[str, Any]) -> None:
    code, out = egress_unit(tmp_path, **kw)
    assert code == 1 and "FAIL" in out, (case, out)


def test_egress_check_without_input_fails(tmp_path: Path) -> None:
    proc = subprocess.run([str(SECURITY / "check-egress-unit.sh"), CO, "--from", str(tmp_path / "absent")],
                          capture_output=True, text=True, check=False)
    assert proc.returncode == 1 and "FAIL|" in proc.stdout


# --- non-loopback listeners and their exceptions (F7) -------------------------------------------------

def ss_line(proto: str, addr: str, procs: str = "", uid: int = 0, cgroup: str | None = None) -> str:
    """One `ss -Hltnupe` line. cgroup=None: no extended fields (as ss prints UDP on some kernels)."""
    state = "LISTEN 0 128" if proto == "tcp" else "UNCONN 0 0"
    users = f" users:({procs})" if procs else ""
    ext = "" if cgroup is None else (f" uid:{uid}" if uid else "") + f" ino:1 sk:1 cgroup:{cgroup} <->"
    return f"{proto} {state} {addr} 0.0.0.0:*{users}{ext}\n"


SSH_CG = "/system.slice/ssh.service"
NETWORKD_CG = "/system.slice/systemd-networkd.service"
PROCS = {300: ("/system.slice/systemd-resolved.service", 991), 301: (NETWORKD_CG, 998), 392: (SSH_CG, 0),
         500: ("/system.slice/dep-egress.service", 995), 600: ("/user.slice/user-1000.slice/session-2.scope", 1000),
         666: ("/user.slice/user-1000.slice/session-2.scope", 1000), 1: ("/init.scope", 0)}
SSHD = '("sshd",pid=392,fd=6)'
DHCP_LINE = ss_line("udp", "0.0.0.0%eth0:68", '("systemd-network",pid=301,fd=20)')   # no extended fields
SS = (ss_line("udp", "127.0.0.53%lo:53", '("systemd-resolve",pid=300,fd=13)')
      + DHCP_LINE
      + ss_line("tcp", "0.0.0.0:22", SSHD, 0, SSH_CG) + ss_line("tcp", "[::]:22", SSHD, 0, SSH_CG)
      + ss_line("tcp", "127.0.0.1:3128", '("python",pid=500,fd=6),("systemd",pid=1,fd=40)', 0, "/system.slice/dep-egress.socket")
      + ss_line("tcp", "0.0.0.0:8080", '("node",pid=600,fd=20)', 1000, PROCS[600][0]))
DHCP = f"udp 0.0.0.0%eth0:68 {NETWORKD_CG} 998 dominik DHCP client, inbound closed in the Hetzner firewall\n"


def fake_proc(tmp_path: Path, procs: dict[int, tuple[str, int]]) -> Path:
    """A /proc with PID/cgroup files; a process's owner is the owner of its directory (here: us)."""
    root = tmp_path / "proc"
    for pid, (cg, _) in procs.items():
        (root / str(pid)).mkdir(parents=True, exist_ok=True)
        (root / str(pid) / "cgroup").write_text(f"0::{cg}\n")
    return root


def listeners(tmp_path: Path, ss: str, exceptions: str | None, mode: int = 0o644,
              procs: dict[int, tuple[str, int]] = PROCS) -> tuple[int, dict[str, str]]:
    (tmp_path / "ss").write_text(ss)
    exc = tmp_path / "exceptions"
    if exceptions is not None:
        exc.write_text(exceptions.replace(" 998 ", f" {os.getuid()} ") if " 998 " in exceptions else exceptions)
        exc.chmod(mode)
    proc = subprocess.run([str(SECURITY / "check-listeners.sh"), "--from", str(tmp_path / "ss"), "--exceptions",
                           str(exc), "--trusted-uid", str(os.getuid()), "--proc", str(fake_proc(tmp_path, procs))],
                          capture_output=True, text=True, check=False)
    return proc.returncode, {line.split("|")[1]: line.split("|")[0] for line in proc.stdout.splitlines()}


def test_unexpected_listener_fails_without_an_exception(tmp_path: Path) -> None:
    code, rows = listeners(tmp_path, SS, None)
    assert code == 1
    assert rows == {"listener:udp 0.0.0.0%eth0:68": "FAIL", "listener:tcp 0.0.0.0:8080": "FAIL"}


def test_recorded_exception_is_a_warning_never_a_pass(tmp_path: Path) -> None:
    exc = "# admin decisions\n" + DHCP + "tcp 0.0.0.0:9999 /system.slice/old.service 1000 dominik old service\n"
    code, rows = listeners(tmp_path, SS, exc)
    assert rows["listener:udp 0.0.0.0%eth0:68"] == "WARN", rows
    assert rows["listener:tcp 0.0.0.0:8080"] == "FAIL" and code == 1   # only the exact socket is excepted
    assert rows["listener-exception:tcp 0.0.0.0:9999"] == "INFO"       # stale entry reported
    code, rows = listeners(tmp_path, "".join(x for x in SS.splitlines(keepends=True) if ":8080 " not in x), exc)
    assert code == 0 and "PASS" not in rows.values()


@pytest.mark.parametrize(("case", "line"), [
    # The name is never identity (B6): the recorded unit's name on a process in another unit fails.
    ("another unit, same process name", DHCP_LINE.replace("pid=301", "pid=666")),
    ("an extra process in another unit", DHCP_LINE.replace("fd=20)", 'fd=20),("systemd-network",pid=666,fd=3)')),
    ("an extra process whose name contains a space", DHCP_LINE.replace("fd=20)", 'fd=20),("x y",pid=666,fd=3)')),
    ("a pid forged inside a process name", DHCP_LINE.replace('"systemd-network"', '"n\\",pid=666,fd=3),(\\"m"')),
    ("holder gone", DHCP_LINE.replace("pid=301", "pid=4040")),
    ("owner unknown", ss_line("udp", "0.0.0.0%eth0:68")),
    ("socket created in another cgroup", ss_line("udp", "0.0.0.0%eth0:68", '("systemd-network",pid=301,fd=20)', 998,
                                                 "/user.slice/user-1000.slice/session-2.scope")),
    ("another socket uid", ss_line("udp", "0.0.0.0%eth0:68", '("systemd-network",pid=301,fd=20)', os.getuid() + 1, NETWORKD_CG)),
])
def test_exception_covers_only_the_recorded_unit_and_user(tmp_path: Path, case: str, line: str) -> None:
    code, rows = listeners(tmp_path, SS.replace(DHCP_LINE, line), DHCP)
    assert code == 1 and rows["listener:udp 0.0.0.0%eth0:68"] == "FAIL", (case, rows)


@pytest.mark.parametrize(("exceptions", "mode"), [
    (f"udp 0.0.0.0%eth0:68 {NETWORKD_CG} 998 dominik\n", 0o644),   # no reason
    (f"udp 0.0.0.0%eth0:68 {NETWORKD_CG}\n", 0o644),               # no user, owner, reason
    ("udp 0.0.0.0%eth0:68 systemd-network 998 dominik DHCP\n", 0o644),   # the 2.6.3 format (a process name)
    (DHCP, 0o666),                                                  # writable by others: all ignored
])
def test_malformed_or_untrusted_exceptions_fail(tmp_path: Path, exceptions: str, mode: int) -> None:
    code, rows = listeners(tmp_path, SS, exceptions, mode)
    assert code == 1 and rows["listener-exceptions"] == "FAIL"
    assert rows["listener:udp 0.0.0.0%eth0:68"] == "FAIL"


def test_only_root_ssh_and_loopback_pass(tmp_path: Path) -> None:
    ss = "".join(line for line in SS.splitlines(keepends=True) if ":68 " not in line and ":8080 " not in line)
    code, rows = listeners(tmp_path, ss, None)
    assert code == 0 and rows == {"listeners": "PASS"}, rows
    socket_activated_ssh = ss.replace(SSHD, '("systemd",pid=1,fd=40)').replace(SSH_CG, "/system.slice/ssh.socket")
    assert socket_activated_ssh != ss
    assert listeners(tmp_path, socket_activated_ssh, None) == (0, {"listeners": "PASS"})   # Ubuntu 24.04


@pytest.mark.parametrize("line", [
    ss_line("tcp", "0.0.0.0:22", SSHD, 1000, SSH_CG),                                   # not root's socket
    ss_line("tcp", "0.0.0.0:22", '("sshd",pid=666,fd=3)', 0, PROCS[666][0]),           # "sshd" in a session
    ss_line("tcp", "0.0.0.0:22", '("systemd",pid=666,fd=3)', 0, "/system.slice/ssh.socket"),   # not PID 1
    ss_line("tcp", "0.0.0.0:22", SSHD.replace("fd=6)", 'fd=6),("x y",pid=666,fd=3)'), 0, SSH_CG),
])
def test_port_22_held_by_anything_but_roots_ssh_service_fails(tmp_path: Path, line: str) -> None:
    code, rows = listeners(tmp_path, line, None)
    assert code == 1 and rows["listener:tcp 0.0.0.0:22"] == "FAIL", rows


@pytest.mark.parametrize("ss", ["", "\n"])
def test_unreadable_or_empty_listing_is_not_a_pass(tmp_path: Path, ss: str) -> None:
    code, rows = listeners(tmp_path, ss, None)
    assert code == 3 and rows == {"listeners": "NOT TESTED"}
    proc = subprocess.run([str(SECURITY / "check-listeners.sh"), "--from", str(tmp_path / "absent")],
                          capture_output=True, text=True, check=False)
    assert proc.returncode == 3 and "NOT TESTED|listeners" in proc.stdout


# --- safe output directories (F5) ---------------------------------------------------------------------

def safe_dir(path: Path | str) -> int:
    return subprocess.run(["bash", "-c", f'. "{SECURITY}/safe-output-dir.sh"; safe_output_dir "$1"', "x", str(path)],
                          capture_output=True, check=False).returncode


@pytest.mark.parametrize("case", ["/tmp", "world-writable dir", "other user's dir", "symlinked dir",
                                  "writable non-sticky ancestor", "relative path",
                                  "symlinked dir with a trailing slash"])
def test_unsafe_output_directories_are_refused_unchanged(tmp_path: Path, case: str) -> None:
    match case:
        case "/tmp":
            target: Path | str = Path("/tmp")
        case "world-writable dir":
            target = tmp_path / "ww"
            target.mkdir()
            target.chmod(0o777)
        case "other user's dir":
            target = Path("/usr/share")
        case "symlinked dir":
            real = tmp_path / "real"
            real.mkdir(mode=0o700)
            target = tmp_path / "link"
            target.symlink_to(real)
        case "writable non-sticky ancestor":
            ww = tmp_path / "ww"
            ww.mkdir()
            ww.chmod(0o777)
            target = ww / "out"
        case "relative path":
            target = "out"
        case "symlinked dir with a trailing slash":
            real = tmp_path / "real"
            real.mkdir(mode=0o700)
            (tmp_path / "link").symlink_to(real)
            target = f"{tmp_path}/link/"
    before = os.lstat(target).st_mode if os.path.lexists(target) else None
    assert safe_dir(target) == 1
    assert (os.lstat(target).st_mode if os.path.lexists(target) else None) == before


def test_diagnostics_output_is_private_unpredictable_and_repeatable(tmp_path: Path) -> None:
    out = tmp_path / "diag"
    planted = tmp_path / "victim"
    planted.write_text("keep")
    files = []
    for _ in range(2):
        proc = subprocess.run([str(SECURITY / "host-diagnostics.sh"), "--out", str(out)], capture_output=True,
                              text=True, check=True, timeout=120)
        files.append(Path(proc.stdout.split("written: ", 1)[1].strip()))
        if len(files) == 1:   # a symlink planted under the old predictable name is never followed
            (out / files[0].name.split(".")[0]).with_suffix(".txt").symlink_to(planted)
    assert files[0] != files[1] and all(f.parent == out and f.stat().st_mode & 0o777 == 0o600 for f in files)
    assert out.stat().st_mode & 0o777 == 0o700
    assert planted.read_text() == "keep"


# --- test-database probes: positive controls and missing tools (F2) ------------------------------------

def load_testdb() -> Any:
    spec = importlib.util.spec_from_file_location("testdb", SECURITY / "check-testdb-network.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


testdb = load_testdb()
DEV_DB = os.environ.get("DEP_TEST_DATABASE_URL", "postgresql://dep:dep@127.0.0.1:55432/dep")


def statuses(rows: list[tuple[str, str, str]]) -> dict[str, str]:
    return {ident: status for status, ident, _ in rows}


def run_db_probe(tmp_path: Path, tools: tuple[str, ...]) -> str:
    """The db-side probe with only `tools` on PATH (bash is invoked by absolute path)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in tools:
        (bin_dir / tool).symlink_to(shutil.which(tool) or f"/usr/bin/{tool}")
    return subprocess.run(["/bin/bash", "-c", testdb.DB_PROBE, "probe", "1.1.1.1:443"], capture_output=True,
                          text=True, check=True, env={"PATH": str(bin_dir)}).stdout


@pytest.mark.parametrize("missing", ["timeout", "getent", "awk"])
def test_db_probe_without_its_tools_is_not_tested(tmp_path: Path, missing: str) -> None:
    out = run_db_probe(tmp_path, tuple(t for t in ("bash", "timeout", "getent", "awk") if t != missing))
    rows = statuses(testdb.judge_db(out, 1))
    assert rows == {"db-probe-tools": "NOT TESTED"}


def test_db_probe_without_a_reachable_database_is_not_a_pass(tmp_path: Path) -> None:
    # Nothing listens on 127.0.0.1:5432 here: the positive control fails, so isolation is not judged.
    out = run_db_probe(tmp_path, ("bash", "timeout", "getent", "awk"))
    assert "open 127.0.0.1:5432" not in out
    assert statuses(testdb.judge_db(out, 1)) == {"db-probe-control": "NOT TESTED"}


def test_db_probe_verdicts() -> None:
    assert set(statuses(testdb.judge_db("open 127.0.0.1:5432\ninternal_dns\n", 3)).values()) == {"PASS"}
    rows = statuses(testdb.judge_db("open 127.0.0.1:5432\nopen 1.1.1.1:443\ninternal_dns\nexternal_dns\n", 3))
    assert rows["db-isolated"] == "FAIL" and rows["db-no-external-dns"] == "FAIL"
    # No working name service at all (or db only from /etc/hosts): "example.com does not resolve" proves
    # nothing, so it is NOT TESTED, never PASS.
    for out in ("open 127.0.0.1:5432\n", "open 127.0.0.1:5432\ninternal_dns_hosts\n"):
        assert statuses(testdb.judge_db(out, 3))["db-no-external-dns"] == "NOT TESTED"


def test_db_probe_name_service_control(tmp_path: Path) -> None:
    """The probe's own shell: db must resolve through DNS (not /etc/hosts) for the external-DNS row to count."""
    hosts = tmp_path / "hosts"
    hosts.write_text("10.88.0.5 dep-v-1234-db\n")   # the container's own name ends in "-db": not the alias
    probe = testdb.DB_PROBE.replace("/etc/hosts", str(hosts))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("bash", "timeout", "awk"):
        (bin_dir / tool).symlink_to(shutil.which(tool) or f"/usr/bin/{tool}")
    (bin_dir / "getent").write_text('#!/bin/sh\n[ "$2" = db ] && echo "10.88.0.2 db"\n')
    (bin_dir / "getent").chmod(0o755)

    def run() -> list[str]:
        return subprocess.run(["/bin/bash", "-c", probe, "probe"], capture_output=True, text=True,
                              check=True, env={"PATH": str(bin_dir)}).stdout.split()

    assert "internal_dns" in run()
    hosts.write_text("10.88.0.2 db\n")
    assert "internal_dns_hosts" in run() and "internal_dns" not in run()
    hosts.write_text("10.88.0.2 DB\n")   # glibc matches host names case-insensitively (N9)
    assert "internal_dns_hosts" in run() and "internal_dns" not in run()


def run_sandbox_probe(url: str, path: str | None = None) -> dict[str, Any]:
    env = {**os.environ, "DBURL": url, **({"PATH": path} if path is not None else {})}
    out = subprocess.run([sys.executable, "-c", testdb.SANDBOX_PROBE, "DBURL", "127.0.0.1:1"], capture_output=True,
                         text=True, check=True, env=env).stdout
    return json.loads(out.split("RESULT ", 1)[1])  # type: ignore[no-any-return]


def test_sandbox_probe_logs_in_only_with_the_right_password() -> None:
    """The positive control is a real PostgreSQL login (SCRAM) against the dev database, not a port check."""
    good = run_sandbox_probe(DEV_DB)
    bad = run_sandbox_probe(DEV_DB.replace("dep:dep@", "dep:wrong@"))
    assert good["pg"] in ("ok", "no vector extension")
    assert bad["pg"] == "login refused"


def test_sandbox_probe_without_getent_or_database_is_not_a_pass(tmp_path: Path) -> None:
    r = run_sandbox_probe(DEV_DB, path=str(tmp_path))  # an empty PATH: no getent
    rows = statuses(testdb.judge_sandbox(r, 1))
    assert rows["sandbox-getent"] == "NOT TESTED"
    # "db" does not resolve here and the login has no vector extension: positive controls fail, and
    # isolation is not judged at all.
    assert rows["sandbox-resolves-db"] == "FAIL" and rows["sandbox-isolated"] == "NOT TESTED"
    unreachable = run_sandbox_probe("postgresql://dep:dep@127.0.0.1:1/dep")
    assert statuses(testdb.judge_sandbox(unreachable, 1))["sandbox-pg-login"] == "FAIL"


def test_sandbox_probe_verdicts() -> None:
    good = {"getent": True, "getent_db": "10.0.0.2", "db_ip": "10.0.0.2", "pg": "ok", "open": [], "external_dns": False}
    assert set(statuses(testdb.judge_sandbox(good, 3)).values()) == {"PASS"}
    rows = statuses(testdb.judge_sandbox({**good, "open": ["1.1.1.1:443"], "external_dns": True}, 3))
    assert rows["sandbox-isolated"] == "FAIL" and rows["sandbox-no-external-dns"] == "FAIL"


def test_private_output_directory_is_accepted_with_or_without_a_trailing_slash(tmp_path: Path) -> None:
    assert safe_dir(f"{tmp_path}/out/") == 0 and (tmp_path / "out").stat().st_mode & 0o777 == 0o700
    assert safe_dir(tmp_path / "out") == 0


# --- PATH and interpreters of root-run scripts (N4) --------------------------------------------------------

def trusted_path(candidate: str) -> str:
    return subprocess.run(["/bin/bash", "-c", f'. "{SECURITY}/trusted-path.sh"; trusted_path "$1"', "x", candidate],
                          capture_output=True, text=True, check=True).stdout.strip()


def test_trusted_path_drops_writable_relative_and_foreign_entries(tmp_path: Path) -> None:
    good = tmp_path / "good"
    good.mkdir(mode=0o755)
    writable = tmp_path / "ww"
    writable.mkdir()
    writable.chmod(0o777)
    shared = tmp_path / "shared"            # a writable, non-sticky ancestor
    (shared / "bin").mkdir(parents=True)
    shared.chmod(0o777)
    sticky = tmp_path / "sticky"            # a sticky ancestor (like /tmp) may be shared
    (sticky / "bin").mkdir(parents=True)
    sticky.chmod(0o1777)
    link = tmp_path / "link"                # trusted as written, but resolves to a writable directory
    link.symlink_to(writable)
    tmp_path.chmod(0o755)
    got = trusted_path(f"{writable}:relative:{good}:{shared}/bin:{sticky}/bin:{link}:/nonexistent:{good}:")
    assert got.split(":") == [str(good), f"{sticky}/bin"]
    assert trusted_path(f"{writable}") == ""                       # nothing trusted: commands fail, closed
    if Path("/usr/local/bin").stat().st_mode & 0o022:              # this orb: /usr/local/bin is 777
        assert "/usr/local/bin" not in trusted_path("/usr/local/bin:/usr/bin").split(":")


def trusted_exec(candidate: str) -> tuple[int, str]:
    p = subprocess.run(["/bin/bash", "-c", f'. "{SECURITY}/trusted-path.sh"; trusted_exec "$1"', "x", candidate],
                       capture_output=True, text=True, check=False)
    return p.returncode, p.stdout.strip()


def test_trusted_exec_checks_every_symlink_hop_and_returns_the_canonical_file(tmp_path: Path) -> None:
    """A-F3 (2.6.9): the installer's uv lookup accepted a link in a writable directory (any user could swap
    it before root ran it), and A-F8: a hop through a writable directory went unchecked."""
    good, ww = tmp_path / "good", tmp_path / "ww"
    good.mkdir(mode=0o755)
    ww.mkdir()
    ww.chmod(0o777)
    exe = good / "uv"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    (ww / "uv").symlink_to(exe)                       # the PoC: link in a writable directory
    (ww / "hop").symlink_to(exe)
    (good / "via-ww").symlink_to(ww / "hop")          # trusted link, writable hop
    (good / "direct").symlink_to("uv")                # trusted link, trusted target
    (good / "sub").mkdir(mode=0o755)
    tmp_path.chmod(0o755)
    assert trusted_exec(str(exe)) == (0, str(exe))
    assert trusted_exec(str(good / "direct")) == (0, str(exe))   # the canonical file is what root runs
    assert trusted_exec(f"{good}/sub/../uv") == (0, str(exe))
    assert trusted_exec(str(ww / "uv"))[0] != 0
    assert trusted_exec(str(good / "via-ww"))[0] != 0
    (ww / "sub").mkdir()                              # any user could replace ww/sub with a link before ".."
    assert trusted_exec(f"{ww}/sub/../../good/uv")[0] != 0
    exe.chmod(0o775)
    assert trusted_exec(str(exe))[0] != 0
    assert trusted_exec("uv")[0] != 0


def test_usr_local_is_dropped_in_every_spelling_even_when_root_owned(tmp_path: Path) -> None:
    """A-F5 (2.6.9): with a root-owned /usr/local, trusted_path matched only the literal string, so
    //usr/local/bin, /usr//local/bin and a link to /usr/local/bin were kept. Namespace root in a chroot whose
    /, /usr and /usr/local are its own (as on Ubuntu); a /ctl/bin with the same owner and mode is the
    control that shows the drop is the /usr/local rule, not ownership."""
    if subprocess.run(["unshare", "-rm", "true"], capture_output=True, check=False).returncode != 0:
        pytest.skip("NOT TESTED here: needs unprivileged user+mount namespaces")
    root = tmp_path / "root"
    root.mkdir()
    script = f"""set -e
R={root}
mount -t tmpfs -o mode=0755 tmpfs "$R"
mkdir -p "$R/usr/bin" "$R/usr/lib" "$R/usr/local/bin" "$R/ctl/bin" "$R/src" "$R/proc" "$R/dev"
for d in bin lib lib64 sbin; do [ -e /usr/$d ] && mkdir -p "$R/usr/$d" && mount --bind /usr/$d "$R/usr/$d"; done
for d in bin lib lib64 sbin; do [ -L /$d ] && ln -s "usr/$d" "$R/$d"; done
mount --bind {SECURITY} "$R/src"
for d in "$R/usr/local/bin" "$R/ctl/bin"; do printf '#!/bin/sh\\n' >"$d/tool"; chmod 0755 "$d/tool"; done
ln -s /usr/local/bin "$R/lnk"
/usr/sbin/chroot "$R" /usr/bin/bash -c '. /src/trusted-path.sh
echo "path=$(trusted_path /usr/local/bin:/usr//local/bin://usr/local/bin:/usr/local//bin:/lnk:/ctl/bin)"
echo "exec-local=$(trusted_exec //usr/local/bin/tool || echo refused)"
echo "exec-link=$(trusted_exec /lnk/tool || echo refused)"
echo "exec-ctl=$(trusted_exec /ctl/bin/tool || echo refused)"'"""
    proc = subprocess.run(["unshare", "-rm", "bash", "-c", script], capture_output=True, text=True, check=False)
    out = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    assert out.get("path") == "/ctl/bin", proc.stdout + proc.stderr
    assert out["exec-local"] == "refused" and out["exec-link"] == "refused", out
    assert out["exec-ctl"] == "/ctl/bin/tool", out


def test_root_run_scripts_use_bin_bash_and_a_fixed_or_trusted_path() -> None:
    """Every executable script under infrastructure/ starts with #!/bin/bash (no PATH lookup of the shell)
    and sets PATH before running any command: a fixed system PATH, or trusted_path."""
    scripts = [p for p in (SECURITY.parent).rglob("*.sh") if os.access(p, os.X_OK)]
    assert len(scripts) > 15
    for script in scripts:
        lines = script.read_text().splitlines()
        assert lines[0] == "#!/bin/bash", script
        sets = [i for i, line in enumerate(lines) if line.startswith(("PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                                                                       'PATH="$(trusted_path '))]
        assert sets, f"{script}: no fixed or trusted PATH"
        commands_before = [line for line in lines[1:sets[0]] if line.strip() and not line.startswith(
            ("#", "set ", "_d=", ". \"$_d/"))]
        assert not commands_before, (script, commands_before)


def test_installer_checks_the_libexec_parents_before_installing_into_them() -> None:
    """N3: the root-run copy of the trust check goes into /usr/local/libexec/dep only after its parents
    passed --path-only (otherwise a writable parent lets the copy be swapped before it ever runs)."""
    lines = (SECURITY.parent / "verifier/install-verifier.sh").read_text().splitlines()
    check = next(i for i, line in enumerate(lines) if "--path-only /usr/local/libexec " in line + " ")
    install = next(i for i, line in enumerate(lines) if "install -d" in line and "/usr/local/libexec/dep" in line)
    copy = next(i for i, line in enumerate(lines) if "check-checkout-trust.sh" in line and "/usr/local/libexec/dep/" in line
                and line.lstrip().startswith("install "))
    assert check < install < copy and "|| fail" in lines[check]


INSTALLER = SECURITY.parent / "verifier/install-verifier.sh"
MUTATING = re.compile(r"(^|[;&|({]\s*|\s)(apt-get install|useradd|usermod|gpasswd|groupadd|install -|chmod|chown|mkdir|"
                      r"cp |mv |rm |ln |tee |sed -i|nft (?!list )|loginctl enable|systemctl (enable|start|restart|daemon-reload|"
                      r"--user)|uv sync|\"\$UV\" sync)")


def test_installer_changes_nothing_before_its_preflight_completes() -> None:
    """A4: every command before the "preflight complete" line only reads; the first change (packages) and
    everything after it come later, so a problem found by the preflight leaves the host untouched."""
    text = INSTALLER.read_text()
    head, marker, _ = text.partition("# ---- preflight complete: every command below may change the system ----")
    assert marker
    code = [line for line in head.splitlines() if line.strip() and not line.lstrip().startswith(("#", "for cmd in "))]
    changes = [line for line in code if MUTATING.search(line.split(" #")[0])]
    assert not changes, changes
    assert re.search(r'exit 1\n\s*fi\n', head) and "nothing was changed" in head


def test_installer_preflight_reports_every_problem_and_changes_nothing(tmp_path: Path) -> None:
    """A4: a failing preflight lists all its problems (not only the first) and runs none of the commands
    that change the system; the recording stubs come first on PATH, so any call would be logged."""
    stubs, calls = tmp_path / "stubs", tmp_path / "calls"
    stubs.mkdir()
    for name in ("apt-get", "useradd", "usermod", "gpasswd", "install", "nft", "systemctl", "loginctl", "chown",
                 "chmod", "mkdir", "cp", "tee", "uv"):
        stub(stubs, name, f'echo "{name} $*" >>"{calls}"')
    stub(stubs, "curl", "exit 6")   # no network: one more reported problem
    for flag in ([], ["--preflight-only"]):
        proc = subprocess.run([str(INSTALLER), "--dep-checkout", "/nonexistent/dep", *flag], capture_output=True,
                              text=True, check=False, env={"PATH": f"{stubs}:/usr/sbin:/usr/bin:/sbin:/bin"})
        problems = [line for line in proc.stderr.splitlines() if line.startswith("PREFLIGHT FAIL: ")]
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert {"PREFLIGHT FAIL: run as root", "PREFLIGHT FAIL: --dep-checkout must point to a DEP checkout",
                "PREFLIGHT FAIL: could not fetch GitHub's SSH host keys (https://api.github.com/meta)"} <= set(problems)
        assert "nothing was changed" in proc.stderr and "preflight passed" not in proc.stdout
        assert not calls.exists(), calls.read_text()


NFT_TEMPLATE = SECURITY / "nftables/dep-sandbox.nft.in"
EGRESS_NS = r"""set -e
nft=/usr/sbin/nft
ip link set lo up
ip link add d0 type dummy; ip link set d0 up
ip addr add 10.9.0.2/24 dev d0; ip route add default via 10.9.0.1
$nft -f "$1"
count() { $nft -a list chain inet dep_sandbox output | awk -v c="\"$1\"" 'index($0, "comment " c) { for (i = 1; i <= NF; i++) if ($i == "packets") print $(i + 1) }'; }
python3 - "$2" <<'PY' &
import socket, sys, threading
def serve(fam, addr, word):
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(addr); s.listen()
    def loop():
        while True:
            c, _ = s.accept(); c.sendall(word); c.close()
    threading.Thread(target=loop, daemon=True).start()
serve(socket.AF_INET, ("127.0.0.1", 3128), b"legit")
serve(socket.AF_INET6, ("::1", 3128), b"impostor")   # any local user could bind [::1]:3128
open(sys.argv[1], "w").close()
threading.Event().wait()
PY
srv=$!
for _ in $(seq 50); do [ -e "$2" ] && break; sleep 0.1; done
probe='import socket, sys
fam = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
try:
    c = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2); print(c.recv(16).decode() or "closed")
except OSError as e:
    print(type(e).__name__)'
as_uid() { setpriv --reuid "$1" --regid "$1" --clear-groups python3 -c "$probe" "$2" "$3"; }
echo "sandbox v4 proxy: $(as_uid 1001 127.0.0.1 3128)"
lo0="$(count 'host loopback')"
echo "sandbox v6 proxy: $(as_uid 1001 ::1 3128)"
echo "host loopback drops: $lo0 -> $(count 'host loopback')"
ee0="$(count 'everything else')"
echo "sandbox private: $(as_uid 1001 10.9.0.7 80)"
echo "sandbox metadata: $(as_uid 1001 169.254.169.254 80)"
echo "everything else drops: $ee0 -> $(count 'everything else')"
# B-F4 (2.6.9): a listener owned by the sandbox uid, opened by another local user.
rdy="$(mktemp -d)"; chmod 0777 "$rdy"
setpriv --reuid 1001 --regid 1001 --clear-groups python3 -c 'import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 7777)); s.listen()
open("'"$rdy"'/sb", "w").close()
while True:
    c, _ = s.accept(); c.sendall(b"sandbox-listener"); c.close()' &
sb=$!
for _ in $(seq 50); do [ -e "$rdy/sb" ] && break; sleep 0.1; done
in0="$(count 'inbound to sandbox sockets')"
echo "other user to sandbox listener: $(as_uid 1002 127.0.0.1 7777)"
echo "inbound drops: $in0 -> $(count 'inbound to sandbox sockets')"
# B-F2 (2.6.9): the validation stand-in port, for dep-verifier (1003) and root only.
python3 -c 'import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 18999)); s.listen()
open("'"$2"'.api", "w").close()
while True:
    c, _ = s.accept(); c.sendall(b"api"); c.close()' &
api=$!
for _ in $(seq 50); do [ -e "$2.api" ] && break; sleep 0.1; done
echo "other user to 18999: $(as_uid 1002 127.0.0.1 18999)"
echo "sandbox to 18999: $(as_uid 1001 127.0.0.1 18999)"
echo "verifier to 18999: $(as_uid 1003 127.0.0.1 18999)"
echo "root to 18999: $(python3 -c "$probe" 127.0.0.1 18999)"
# Socketless replies (the kernel's RST for a closed port) keep their path, for every user.
echo "other user to closed port: $(as_uid 1002 127.0.0.1 9)"
echo "sandbox to closed port: $(as_uid 1001 127.0.0.1 9)"
kill $srv $sb $api; rm -rf "$rdy"
"""


def egress_namespace(tmp_path: Path, template: str) -> dict[str, str]:
    rules = tmp_path / "rules.nft"
    rules.write_text(template.replace("@SANDBOX_UIDS@", "1001").replace("@SANDBOX_UID@", "1001").replace("@VERIFIER_UID@", "1003").replace("@PROXY_PORT@", "3128")
                     .replace("@DNS_SERVERS_V4@", "192.0.2.53").replace("@DNS_SERVERS_V6_ELEMENTS@", "")
                     .replace("@ADMIT_MARK@", "0x02000000"))
    for f in ("ready", "ready.api"):
        (tmp_path / f).unlink(missing_ok=True)
    proc = subprocess.run(["unshare", "--map-auto", "-r", "-n", "bash", "-c", EGRESS_NS, "x", str(rules),
                           str(tmp_path / "ready")], capture_output=True, text=True, check=False, timeout=60)
    out = dict(line.split(": ", 1) for line in proc.stdout.splitlines() if ": " in line)
    assert out.get("sandbox v4 proxy") == "legit", proc.stdout + proc.stderr
    return out


def test_sandbox_cannot_reach_an_ipv6_loopback_impostor_of_the_proxy(tmp_path: Path) -> None:
    """B-N1: the real nft template in a network namespace. As the sandbox uid, 127.0.0.1:3128 (the proxy)
    is reachable, a listener on [::1]:3128 is not (dropped and counted as "host loopback"), and private and
    metadata addresses stay dropped. Control: with the 2.6.6 rule (any family) the impostor answers."""
    if subprocess.run(["unshare", "--map-auto", "-r", "-n", "/usr/sbin/nft", "list", "tables"], capture_output=True,
                      check=False).returncode != 0 or not Path("/usr/bin/setpriv").exists():
        pytest.skip("NOT TESTED here: needs unshare --map-auto (subordinate ids), nft and setpriv")
    template = NFT_TEMPLATE.read_text()
    out = egress_namespace(tmp_path, template)
    assert out["sandbox v6 proxy"] == "TimeoutError", out
    before, after = map(int, out["host loopback drops"].split(" -> "))
    assert after > before, out
    assert out["sandbox private"] == "TimeoutError" and out["sandbox metadata"] == "TimeoutError", out
    before, after = map(int, out["everything else drops"].split(" -> "))
    assert after >= before + 2, out
    new_rule = ('oifname "lo" meta nfproto ipv4 ip daddr 127.0.0.1 tcp dport @PROXY_PORT@ meta skuid @SANDBOX_UID@ '
                'ct mark set ct mark and 0xfd0fffff or @ADMIT_MARK@ counter accept comment "egress proxy"')
    assert new_rule in template
    old = egress_namespace(tmp_path, template.replace(
        new_rule, 'oifname "lo" tcp dport @PROXY_PORT@ ct mark set ct mark and 0xfd0fffff or @ADMIT_MARK@ counter accept comment "egress proxy"'))
    assert old["sandbox v6 proxy"] == "impostor", old


def test_sandbox_sockets_never_accept_inbound_and_18999_is_for_the_verifier_only(tmp_path: Path) -> None:
    """B-F4 and B-F2 (2.6.9), real template in a network namespace. Another local user cannot get an answer
    from a listener the sandbox uid owns (the reply is dropped and counted); the earlier input-chain rule
    never matched, shown by the control. Port 18999 answers dep-verifier and root, nobody else."""
    if subprocess.run(["unshare", "--map-auto", "-r", "-n", "/usr/sbin/nft", "list", "tables"], capture_output=True,
                      check=False).returncode != 0 or not Path("/usr/bin/setpriv").exists():
        pytest.skip("NOT TESTED here: needs unshare --map-auto (subordinate ids), nft and setpriv")
    template = NFT_TEMPLATE.read_text()
    out = egress_namespace(tmp_path, template)
    assert out["other user to sandbox listener"] == "TimeoutError", out
    before, after = map(int, out["inbound drops"].split(" -> "))
    assert after > before, out
    assert out["other user to 18999"] == "TimeoutError" and out["sandbox to 18999"] == "TimeoutError", out
    assert out["verifier to 18999"] == "api" and out["root to 18999"] == "api", out
    assert out["other user to closed port"] == "ConnectionRefusedError", out   # no host-wide side effect
    # Control: the 2.6.8 table (input-chain rule only) lets the other user in.
    rule = '\t\tmeta skuid @sandbox_uids ct direction reply counter drop comment "inbound to sandbox sockets"\n'
    assert rule in template
    marked = ('\t\tmeta skuid @sandbox_uids ct state established ct mark and 0x02f00000 == @ADMIT_MARK@ accept\n'
              '\t\tmeta skuid @sandbox_uids ct state established,related counter drop comment '
              '"sandbox flow not admitted by this table"\n')
    assert marked in template   # 2.6.15: drops this reply on its own too; the control restores 2.6.8's accept
    old = template.replace(rule, "").replace(marked, "\t\tct state established,related accept\n").replace(
        'iifname != "lo" tcp dport @PROXY_PORT@ counter drop comment "egress proxy from outside"\n',
        'iifname != "lo" tcp dport @PROXY_PORT@ counter drop comment "egress proxy from outside"\n'
        '\t\tct state new meta skuid @SANDBOX_UID@ counter drop comment "inbound to sandbox sockets"\n')
    out_old = egress_namespace(tmp_path, old)
    assert out_old["other user to sandbox listener"] == "sandbox-listener", out_old


# --- dep-sandbox's runtime: host-derived vs. reported (Phase 2.6.9, A-F1) ------------------------------------

SANDBOX_TPL = SECURITY.parent / "verifier" / "sandbox-user"
HOST_DERIVED = {"podman-config-owner", "podman-config-content", "podman-config-dropins", "podman-storage-dir",
                "podman-server-uid"}
FORGED_INFO = {"version": {"Version": "4.9.3"}, "host": {
    "security": {"rootless": True, "seccompEnabled": True}, "cgroupVersion": "v2", "cgroupManager": "systemd",
    "ociRuntime": {"name": "crun", "path": "/usr/bin/crun"}, "networkBackend": "netavark",
    "networkBackendInfo": {"path": "/usr/lib/podman/netavark"}, "rootlessNetworkCmd": "pasta"},
    "store": {"graphDriverName": "overlay", "graphRoot": "STORAGE"}}


def sandbox_home(tmp_path: Path, pid: int | None = None) -> Path:
    """A fixture of what install-verifier.sh leaves: /etc/dep-sandbox and /etc/systemd/user with files only
    their owner can write (the caller stands in for root), dep-sandbox's home without units of its own,
    the storage directory, and optionally a running server."""
    d = tmp_path / "rt"
    etc, storage = d / "etc", d / "srv" / "storage"
    (etc / "dep-sandbox").mkdir(parents=True)
    (etc / "systemd" / "user" / "sockets.target.wants").mkdir(parents=True)
    (d / "home" / ".config" / "systemd" / "user").mkdir(parents=True)
    storage.mkdir(parents=True)
    storage.chmod(0o700)
    uid = os.getuid()
    shutil.copy(SANDBOX_TPL / "containers.conf", etc / "dep-sandbox" / "containers.conf")
    (etc / "dep-sandbox" / "storage.conf").write_text((SANDBOX_TPL / "storage.conf").read_text().replace("@SUID@", str(uid)))
    for unit in ("dep-podman.service", "dep-podman.socket"):
        shutil.copy(SANDBOX_TPL / unit, etc / "systemd" / "user" / unit)
    (etc / "systemd" / "user" / "sockets.target.wants" / "dep-podman.socket").symlink_to("../dep-podman.socket")
    (d / "suid").write_text(str(uid))
    (d / "mount").write_text(str(d / "srv"))
    if pid is not None:
        (d / "active").touch()
        (d / "pid").write_text(str(pid))
        (d / "unit-show").write_text(f"FragmentPath={etc}/systemd/user/dep-podman.service\nDropInPaths=\n")
    info = json.loads(json.dumps(FORGED_INFO).replace("STORAGE", str(storage)))
    (d / "info.json").write_text(json.dumps(info))
    return d


SERVER_ENV = {"PATH": "/usr/bin:/bin", "CONTAINERS_CONF": "/etc/dep-sandbox/containers.conf",
              "CONTAINERS_STORAGE_CONF": "/etc/dep-sandbox/storage.conf"}


def runtime_rows(d: Path, *extra: str) -> tuple[int, list[tuple[str, str, str]]]:
    proc = subprocess.run([str(SECURITY / "check-podman-runtime.sh"), str(SECURITY.parents[1]), "--from", str(d), *extra],
                          capture_output=True, text=True, check=False, timeout=60)
    rows = [tuple(line.split("|", 2)) for line in proc.stdout.splitlines()]
    assert all(len(r) == 3 for r in rows), proc.stdout + proc.stderr
    return proc.returncode, rows  # type: ignore[return-value]


def status(rows: list[tuple[str, str, str]], row_id: str) -> str:
    return next(s for s, i, _ in rows if i == row_id)


def assert_no_pass_from_reported(rows: list[tuple[str, str, str]]) -> None:
    passed = {i for s, i, _ in rows if s == "PASS"}
    assert passed <= HOST_DERIVED, passed - HOST_DERIVED
    assert all(s in ("INFO", "FAIL") for s, i, _ in rows if i.startswith("podman-reported-")), rows
    assert status(rows, "podman-runtime-integrity") == "NOT TESTED"


def test_installed_config_without_a_server_is_host_derived_pass_and_server_not_tested(tmp_path: Path) -> None:
    code, rows = runtime_rows(sandbox_home(tmp_path))
    assert code == 3, rows
    for i in ("podman-config-owner", "podman-config-content", "podman-config-dropins", "podman-storage-dir"):
        assert status(rows, i) == "PASS", rows
    assert status(rows, "podman-server-uid") == "NOT TESTED"
    assert not [r for r in rows if r[1].startswith("podman-reported-")]   # nothing to observe


def test_a_forged_podman_server_through_the_real_client_never_produces_a_pass(tmp_path: Path) -> None:
    """A-F1, the reviewer's reproduction: a Python process (not Podman) answers the API as perfectly as
    Podman would, through the real `podman --remote` client. Its claims are INFO at most; the critical
    runtime properties stay NOT TESTED; the kernel's view of its executable is a FAIL."""
    if shutil.which("podman") is None:
        pytest.skip("NOT TESTED here: no podman client")
    sock = tmp_path / "forged.sock"
    d = sandbox_home(tmp_path)
    info = (d / "info.json").read_text()
    (d / "info.json").unlink()
    server = subprocess.Popen([sys.executable, "-c", f"""
import socket, os, re
info = {info!r}.encode()
s = socket.socket(socket.AF_UNIX); s.bind({str(sock)!r}); s.listen(8)
while True:
    c, _ = s.accept(); req = b""
    while b"\\r\\n\\r\\n" not in req:
        chunk = c.recv(4096)
        if not chunk: break
        req += chunk
    body = b"OK" if b"/_ping" in req else info
    hdr = b"HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nLibpod-API-Version: 4.9.3\\r\\nAPI-Version: 1.41\\r\\n"
    c.sendall(hdr + b"Content-Length: " + str(len(body)).encode() + b"\\r\\nConnection: close\\r\\n\\r\\n" + body); c.close()
"""], env=SERVER_ENV)
    try:
        for _ in range(100):
            if sock.exists():
                break
            subprocess.run(["sleep", "0.05"], check=True)
        (d / "active").touch()
        (d / "pid").write_text(str(server.pid))
        (d / "unit-show").write_text(f"FragmentPath={d}/etc/systemd/user/dep-podman.service\nDropInPaths=\n")
        code, rows = runtime_rows(d, "--socket", str(sock))
    finally:
        server.kill()
        server.wait()
    reported = {i: s for s, i, _ in rows if i.startswith("podman-reported-")}
    for i in ("podman-reported-rootless", "podman-reported-seccomp", "podman-reported-runtime",
              "podman-reported-network", "podman-reported-storage", "podman-reported-cgroups"):
        assert reported[i] == "INFO", rows                  # the client really got the forged answers
    assert_no_pass_from_reported(rows)
    assert status(rows, "podman-server-uid") == "PASS"      # true: some dep-sandbox process holds the unit
    assert reported["podman-reported-exe"] == "FAIL" and code == 1


def test_a_forged_report_with_a_podman_executable_still_yields_no_pass(tmp_path: Path) -> None:
    """Even when everything dep-sandbox controls looks right (a real /usr/bin/podman process image would,
    after same-uid injection), the runtime properties are not established."""
    sleeper = subprocess.Popen(["sleep", "30"], env=SERVER_ENV)
    try:
        code, rows = runtime_rows(sandbox_home(tmp_path, pid=sleeper.pid))
    finally:
        sleeper.kill()
        sleeper.wait()
    assert_no_pass_from_reported(rows)
    assert [r for r in rows if r[0] == "FAIL"] == [r for r in rows if r[1] == "podman-reported-exe"]   # sleep is not podman
    assert code == 1


@pytest.mark.parametrize(("change", "failing"), [
    (lambda e: e.joinpath("systemd/user/dep-podman.service.d").mkdir(), "podman-config-dropins"),
    (lambda e: e.joinpath("dep-sandbox/containers.conf.d").mkdir(), "podman-config-dropins"),
    (lambda e: e.joinpath("dep-sandbox/containers.conf").write_text(
        e.joinpath("dep-sandbox/containers.conf").read_text().replace('"crun"', '"runc"')), "podman-config-content"),
    (lambda e: e.joinpath("dep-sandbox/storage.conf").write_text('[storage]\ndriver = "vfs"\n'), "podman-config-content"),
    (lambda e: e.joinpath("systemd/user/dep-podman.service").write_text(
        e.joinpath("systemd/user/dep-podman.service").read_text().replace("Environment=CONTAINERS_CONF", "#")), "podman-config-content"),
    (lambda e: e.joinpath("dep-sandbox/containers.conf").chmod(0o666), "podman-config-owner"),
    (lambda e: e.joinpath("dep-sandbox").chmod(0o777), "podman-config-owner"),
    (lambda e: e.joinpath("systemd/user/sockets.target.wants/dep-podman.socket").unlink(), "podman-config-owner"),
    (lambda e: (e / "dep-sandbox/storage.conf").rename(e / "s") or (e / "dep-sandbox/storage.conf").symlink_to(e / "s"),
     "podman-config-owner"),
])
def test_tampered_sandbox_configuration_fails(tmp_path: Path, change: Any, failing: str) -> None:
    d = sandbox_home(tmp_path)
    change(d / "etc")
    code, rows = runtime_rows(d)
    assert code == 1 and status(rows, failing) == "FAIL", rows


@pytest.mark.parametrize(("path", "value", "failing"), [
    (("host", "ociRuntime"), {"name": "crun", "path": "/tmp/fakecrun"}, "podman-reported-runtime"),
    (("host", "security"), {"rootless": False, "seccompEnabled": True}, "podman-reported-rootless"),
    (("host", "networkBackendInfo"), {"path": "/usr/local/libexec/podman/netavark"}, "podman-reported-network"),
    (("store", "graphRoot"), "/var/lib/elsewhere", "podman-reported-storage"),
])
def test_an_unexpected_report_is_a_fail(tmp_path: Path, path: tuple[str, str], value: object, failing: str) -> None:
    """A wrong claim is still evidence: reported values can only fail a check, never pass it."""
    sleeper = subprocess.Popen(["sleep", "30"], env=SERVER_ENV)
    try:
        d = sandbox_home(tmp_path, pid=sleeper.pid)
        info = json.loads((d / "info.json").read_text())
        info[path[0]][path[1]] = value
        (d / "info.json").write_text(json.dumps(info))
        code, rows = runtime_rows(d)
    finally:
        sleeper.kill()
        sleeper.wait()
    assert code == 1 and status(rows, failing) == "FAIL", rows


@pytest.mark.parametrize(("setup", "env", "failing"), [
    (lambda d: (d / "home/.config/systemd/user/dep-podman.service").write_text("[Service]\n"), SERVER_ENV,
     "podman-reported-user-units"),                              # dep-sandbox's own unit overrides root's
    (lambda d: None, {"PATH": "/usr/bin:/bin"}, "podman-reported-env"),            # no CONTAINERS_CONF
    (lambda d: None, {**SERVER_ENV, "CONTAINERS_CONF_OVERRIDE": "/var/lib/dep-sandbox/x.conf"}, "podman-reported-env"),
    (lambda d: (d / "unit-show").write_text("FragmentPath=/var/lib/dep-sandbox/.config/systemd/user/dep-podman.service\nDropInPaths=\n"),
     SERVER_ENV, "podman-reported-unit"),
])
def test_what_dep_sandbox_controls_can_only_fail(tmp_path: Path, setup: Any, env: dict[str, str], failing: str) -> None:
    sleeper = subprocess.Popen(["sleep", "30"], env=env)
    try:
        d = sandbox_home(tmp_path, pid=sleeper.pid)
        setup(d)
        code, rows = runtime_rows(d)
    finally:
        sleeper.kill()
        sleeper.wait()
    assert code == 1 and status(rows, failing) == "FAIL", rows
    assert_no_pass_from_reported(rows)


def test_check_host_makes_no_podman_row_critical_pass_from_reported_data() -> None:
    """check-host.sh runs the runtime rows through subcheck; the reported rows are critical so that a FAIL
    blocks, and they can only be INFO or FAIL (the tests above)."""
    text = (SECURITY / "check-host.sh").read_text()
    assert "podman --remote info" not in text   # the only consumer is check-podman-runtime.sh
    assert '"$HERE/check-podman-runtime.sh" "$CHECKOUT"' in text


# --- installer re-runs never follow a service user's symlinks (Phase 2.6.9, A-F2) ----------------------------

SAFE_INSTALL = SECURITY / "safe-install.sh"
RERUN_NS = r"""set -u
R=/mnt
mount -t tmpfs -o mode=0755 tmpfs "$R"
# The service user: "svc", uid/gid 1000 (mapped by --map-auto); its own passwd/group in this mount namespace.
printf 'root:x:0:0::/root:/bin/sh\nsvc:x:1000:1000::%s/home-v:/bin/sh\n' "$R" >"$R/passwd"
printf 'root:x:0:\nsvc:x:1000:\n' >"$R/group"
mount --bind "$R/passwd" /etc/passwd; mount --bind "$R/group" /etc/group
. "$1"
TPL="$2"
as_svc() { setpriv --reuid 1000 --regid 1000 --clear-groups "$@"; }
mkdir -m 0755 "$R/unitdir"; echo orig >"$R/secret"; chmod 0644 "$R/secret"   # stand-ins: /etc/systemd/system, /etc/ld.so.preload
snap() { stat -c '%n %u:%g %a' "$R/unitdir" "$R/secret"; ls -A "$R/unitdir"; cat "$R/secret"; }
before="$(snap)"
check() { [ "$(snap)" = "$before" ] && echo "$1: untouched" || { echo "$1: CHANGED"; snap; }; }

# 1. A final-component link: ~/.ssh -> the unit directory, then the installer's .ssh and known_hosts writes.
mkdir -m 0700 "$R/home-v"; chown 1000:1000 "$R/home-v"
as_svc ln -s "$R/unitdir" "$R/home-v/.ssh"
user_mkdir svc 0700 "$R/home-v/.ssh" 2>/dev/null
echo key | user_write svc 0644 "$R/home-v/.ssh/known_hosts" 2>/dev/null
check "ssh dir link"
# 2. ~/.ssh real, known_hosts -> the protected file: the rename replaces the link, never the target.
as_svc rm "$R/home-v/.ssh"; as_svc mkdir -m 0700 "$R/home-v/.ssh"; as_svc ln -s "$R/secret" "$R/home-v/.ssh/known_hosts"
echo key | user_write svc 0644 "$R/home-v/.ssh/known_hosts"
check "known_hosts link"
echo "known_hosts now: $(stat -c '%F %u' "$R/home-v/.ssh/known_hosts") $(cat "$R/home-v/.ssh/known_hosts")"
# 3. An intermediate link and a race: .ssh flips between a directory and a link while root writes.
setpriv --reuid 1000 --regid 1000 --clear-groups sh -c 'trap "exit 0" TERM; while :; do rm -rf "$1/.ssh"; ln -s "$2" "$1/.ssh"; rm -f "$1/.ssh"; mkdir "$1/.ssh"; done' sh "$R/home-v" "$R/unitdir" 2>/dev/null &
racer=$!
for _ in $(seq 50); do echo key | user_write svc 0644 "$R/home-v/.ssh/known_hosts" 2>/dev/null; user_mkdir svc 0700 "$R/home-v/.ssh" 2>/dev/null; done
kill $racer; wait $racer 2>/dev/null
check "race"
echo "racer gone: $(kill -0 $racer 2>/dev/null && echo no || echo yes)"
# Control: the 2.6.8 installer's own commands, as root, on the same kind of link.
mkdir -m 0755 "$R/unitdir2"; mkdir -m 0700 "$R/home-c"; chown 1000:1000 "$R/home-c"
as_svc ln -s "$R/unitdir2" "$R/home-c/.config"
install -d -o 1000 -g 1000 -m 0755 "$R/home-c/.config" "$R/home-c/.config/containers"
echo "old installer: $(stat -c '%u' "$R/unitdir2") owns the unit directory"
"""


def rerun_namespace() -> dict[str, str]:
    if subprocess.run(["unshare", "--map-auto", "-r", "-m", "true"], capture_output=True, check=False).returncode != 0 \
            or not Path("/usr/bin/setpriv").exists():
        pytest.skip("NOT TESTED here: needs unshare --map-auto (subordinate ids) and setpriv")
    proc = subprocess.run(["unshare", "--map-auto", "-r", "-m", "bash", "-c", RERUN_NS, "x", str(SAFE_INSTALL),
                           str(SANDBOX_TPL)], capture_output=True, text=True, check=False, timeout=120,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    out = dict(line.split(": ", 1) for line in proc.stdout.splitlines() if ": " in line)
    out["_raw"] = proc.stdout + proc.stderr
    return out


def test_installer_writes_into_service_homes_never_follow_their_links() -> None:
    """A-F2 (2.6.9), the reviewer's primitive with the installers' own helpers, as (namespace) root with a
    real second uid: links planted as the final component, in the middle, swapped in a race, and the
    control with the 2.6.8 installer's own command. The protected directory and file never change through
    the helpers; they do through the old command."""
    out = rerun_namespace()
    for case in ("ssh dir link", "known_hosts link", "race"):
        assert out.get(case) == "untouched", out["_raw"]
    assert out["racer gone"] == "yes", out["_raw"]
    assert out["known_hosts now"].startswith("regular file 1000 key"), out["_raw"]
    assert out["old installer"] == "1000 owns the unit directory", out["_raw"]   # the 2.6.8 primitive, reproduced


def test_installers_write_into_service_homes_only_through_the_helpers() -> None:
    """A-F2 (2.6.9): no root command in either installer changes anything below a home or workspace another
    user controls; such writes go through user_mkdir, user_write, as_user or as_runner (as that user)."""
    homes = re.compile(r'(/var/lib/(dep-verifier|dep-publisher|dep-sandbox|amp-runner)/|\$RUNNER_HOME/|"\$WORKSPACE|\$UPSTREAM_KEY|/var/lib/\$user/)')
    redirect = re.compile(r'>>?\s*"?(/var/lib/(dep-verifier|dep-publisher|dep-sandbox|amp-runner)/|\$RUNNER_HOME|\$WORKSPACE|/var/lib/\$user/)')
    offenders = []
    for path in (INSTALLER, SECURITY.parent / "runner/install-runner.sh"):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            code = line.split(" #")[0].strip()
            if code.startswith("#") or not homes.search(code):
                continue
            if not (MUTATING.search(code) or redirect.search(code)):
                continue
            if re.match(r"(\S+ \|\| |\[ [^]]+ \] \|\| )?(user_mkdir|user_write|as_user|as_runner) ", code) \
                    or re.search(r"\| user_write ", code):
                continue
            offenders.append(f"{path.name}:{n}: {code}")
    assert not offenders, offenders
    # Control: the 2.6.8 forms are caught.
    for old in ('install -d -o dep-verifier -g dep-verifier -m 0700 /var/lib/dep-verifier/.ssh',
                'install -o dep-sandbox -g dep-sandbox -m 0644 "$HERE/sandbox-user/containers.conf" "/var/lib/dep-sandbox/.config/containers/containers.conf"',
                'printf "%s\\n" "$hosts" >"/var/lib/$user/.ssh/known_hosts"', 'chown "$user:$user" "/var/lib/$user/.ssh/known_hosts"',
                'cat >"$RUNNER_HOME/.ssh/config" <<EOF', 'install -o "$RUNNER_USER" -g "$RUNNER_USER" -m 0755 "$HERE/pre-push" "$WORKSPACE/.git/hooks/pre-push"'):
        assert homes.search(old) and (MUTATING.search(old) or redirect.search(old)), old


# --- sandbox cleanup, rollback and the start gates (B-F1, B10-F1; Phase 2.6.13) ---------------------------------
# Exercised for real (production scripts, real cgroups, nftables, processes, kill(-1)) in test_sandbox_lifecycle.py.


