"""The stand-in API of the Photonics host validation (infrastructure/verifier/validation/stand-in-api.py)
must hand the verifier the same policy the real API sends for the seeded project, judge reports with the
real API's rules, and bind every stored report to its own run, so a validation can neither pass on a
report the API would reject nor reuse an earlier run's report (Phase 2.6.1 findings F1 and F4)."""

import asyncio
import importlib.util
import json
import socket
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from dep_api.internal_client import InternalClient
from dep_api.policy import check_id
from dep_api.verification import StepReport, VerificationReport, project_policy

pytestmark = pytest.mark.anyio

STAND_IN = Path(__file__).resolve().parents[2] / "infrastructure/verifier/validation/stand-in-api.py"
SHA = "72a82a26782304ed942487de99af9766ab7cc87e"
OTHER_SHA = "1" * 40
BASE = "2" * 40


def load_stand_in() -> Any:
    spec = importlib.util.spec_from_file_location("stand_in_api", STAND_IN)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


stand_in = load_stand_in()
POLICY = stand_in.seed_policy(stand_in.SEED.read_text())


def full_report(commit: str = SHA, policy_hash: str = POLICY.hash, *, status: str = "passed",
                step_status: str = "passed", exit_code: int = 0, drop: int | None = None) -> VerificationReport:
    now = datetime.now(UTC)
    steps = [StepReport(position=i, test_id=check_id(i, c), command=c, network=c in POLICY.network_test_commands,
                        status=step_status, exit_code=exit_code, started_at=now, finished_at=now, duration_ms=1)
             for i, c in enumerate(POLICY.test_commands) if i != drop]
    return VerificationReport(status=status, commit_sha=commit, base_sha=BASE, policy_hash=policy_hash,  # type: ignore[arg-type]
                              steps=steps)


def stored(path: Path, report: VerificationReport, vid: str, commit: str = SHA, policy_hash: str = POLICY.hash) -> Path:
    path.write_text(json.dumps({"binding": {"verification_id": vid, "commit_sha": commit, "policy_hash": policy_hash},
                                "report": report.model_dump(mode="json")}))
    return path


async def test_policy_matches_the_seeded_project(db: Any) -> None:
    async with db.connect() as conn:
        project = (await conn.execute(text("SELECT * FROM projects WHERE slug = 'photonics'"))).one()
    assert POLICY.as_dict() == project_policy(project).as_dict()
    assert POLICY.hash == project_policy(project).hash


VID = str(uuid.uuid4())


@pytest.mark.parametrize(("case", "code"), [
    ("valid complete report", 0),
    ("missing required step", 1),
    ("failed step reported as passed run", 1),
    ("step marked passed with a non-zero exit", 1),
    ("report for another commit", 1),
    ("report for another policy", 1),
    ("failed run", 1),
    ("stale report of another run", 3),
    ("binding for another commit", 3),
    ("binding for another policy", 3),
    ("missing report", 3),
    ("malformed report", 3),
    ("report without binding", 3),
])
def test_check_report_accepts_only_this_runs_passed_report(tmp_path: Path, case: str, code: int) -> None:
    f = tmp_path / "report.json"
    match case:
        case "valid complete report":
            stored(f, full_report(), VID)
        case "missing required step":
            stored(f, full_report(drop=6), VID)
        case "failed step reported as passed run":
            stored(f, full_report(step_status="failed", exit_code=1), VID)
        case "step marked passed with a non-zero exit":
            stored(f, full_report(exit_code=2), VID)
        case "report for another commit":
            stored(f, full_report(commit=OTHER_SHA), VID)
        case "report for another policy":
            stored(f, full_report(policy_hash="0" * 64), VID)
        case "failed run":
            stored(f, full_report(status="failed", step_status="failed", exit_code=1), VID)
        case "stale report of another run":
            stored(f, full_report(), str(uuid.uuid4()))
        case "binding for another commit":
            stored(f, full_report(commit=OTHER_SHA), VID, commit=OTHER_SHA)
        case "binding for another policy":
            stored(f, full_report(), VID, policy_hash="0" * 64)
        case "malformed report":
            f.write_text('{"binding": {"verification_id": "' + VID + '"}, "report": {"status": "passed"')
        case "report without binding":
            f.write_text(json.dumps({"report": full_report().model_dump(mode="json")}))
    proc = subprocess.run([sys.executable, str(STAND_IN), "check-report", str(f), "--verification-id", VID,
                           "--commit", SHA], capture_output=True, text=True, check=False)
    assert proc.returncode == code, proc.stdout + proc.stderr


async def run_stand_in(tmp_path: Path, vid: str, commit: str) -> tuple[subprocess.Popen[str], str, Path]:
    token = "t" * 40
    (tmp_path / "token").write_text(token)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    report_path = tmp_path / f"report-{vid}.json"
    proc = await asyncio.to_thread(subprocess.Popen, [
        sys.executable, str(STAND_IN), "serve", "--token-file", str(tmp_path / "token"), "--verification-id", vid,
        "--branch", "dep/task-x", "--commit", commit, "--report", str(report_path), "--port", str(port)],
        stdout=subprocess.PIPE, stderr=(tmp_path / "stand-in.log").open("w"), text=True)
    assert proc.stdout and "stand-in API" in proc.stdout.readline()
    return proc, f"http://127.0.0.1:{port}", report_path


async def test_two_runs_each_judge_and_bind_their_own_report(tmp_path: Path) -> None:
    """First run passes; a second run (new verification ID, other commit) cannot pass on the first
    run's report, and its own report is judged with the API's rules."""
    token = "t" * 40
    vid1, vid2 = str(uuid.uuid4()), str(uuid.uuid4())
    (tmp_path / "1").mkdir()
    (tmp_path / "2").mkdir()
    proc, url, report1 = await run_stand_in(tmp_path / "1", vid1, SHA)
    try:
        with pytest.raises(Exception, match="401"):
            await InternalClient(url, "wrong-" + token, "w").claim_verification()
        client = InternalClient(url, token, "dep-verifier")
        job = await client.claim_verification()
        assert job is not None and str(job.verification_id) == vid1 and job.commit_sha == SHA
        assert job.policy_hash == POLICY.hash
        assert await client.claim_verification() is None  # exactly one job
        assert await client.verification_heartbeat(job.verification_id) is False
        with pytest.raises(Exception, match="404"):
            await client.verification_heartbeat(uuid.uuid4())
        assert await client.submit_verification(job.verification_id, full_report()) == "passed"
        with pytest.raises(Exception, match="409"):
            await client.submit_verification(job.verification_id, full_report())
        assert report1.stat().st_mode & 0o777 == 0o600
    finally:
        proc.kill()

    def check(path: Path, vid: str, commit: str) -> int:
        return subprocess.run([sys.executable, str(STAND_IN), "check-report", str(path), "--verification-id", vid,
                               "--commit", commit], capture_output=True, check=False).returncode

    assert check(report1, vid1, SHA) == 0
    assert check(report1, vid2, OTHER_SHA) == 3          # the first run's report is useless to the second
    assert check(tmp_path / "2" / f"report-{vid2}.json", vid2, OTHER_SHA) == 3   # nothing submitted yet

    proc, url, report2 = await run_stand_in(tmp_path / "2", vid2, OTHER_SHA)
    try:
        client = InternalClient(url, token, "dep-verifier")
        job = await client.claim_verification()
        assert job is not None and job.commit_sha == OTHER_SHA
        # A "passed" report that misses a check is judged failed, as the real API would.
        bad = full_report(commit=OTHER_SHA, drop=0)
        assert await client.submit_verification(job.verification_id, bad) == "failed"
    finally:
        proc.kill()
    assert check(report2, vid2, OTHER_SHA) == 1


# --- run-photonics-validation.sh itself (Phase 2.6.3, socket activation since 2.6.5) ------------------------
# The real script runs as root against systemd. Here it runs unchanged as root of a user namespace, with its
# own network namespace (only loopback) and in a chroot whose / and /run are private tmpfs mounts, with
# systemctl, systemd-run, ss and sudo replaced by stubs. The systemd-run stub plays PID 1's part for the
# transient socket unit: a holder process binds 127.0.0.1:18999 (a real socket; it fails when another
# process holds the port) and, on "systemctl start dep-validation-api.service", passes it to the real
# stand-in as fd 3 with LISTEN_FDS/LISTEN_PID (the sd_listen_fds protocol). The ss stub reports what the
# kernel would on the host: the holder as pid 1 and the socket's cgroup /system.slice/dep-validation-api.socket,
# any other socket on the port in a user session's cgroup. "Starting dep-verifier" runs a fake verifier
# that claims the job over HTTP and submits the report the test chose.

RUN_SCRIPT = STAND_IN.parent / "run-photonics-validation.sh"
REPO = STAND_IN.parents[3]

STUB_SYSTEMCTL = r"""#!/bin/bash
S="$STUB_STATE"
unit() { case "$1" in dep-verifier*) echo verifier ;; dep-validation-api.socket) echo socket ;; dep-validation-api*) echo api ;;
	dep-validation-guard*) echo guard ;; dep-validation-sampler*) echo sampler ;; *) echo other ;; esac; }
alive() { [ -f "$S/$1.pid" ] && kill -0 "$(cat "$S/$1.pid")" 2>/dev/null; }
case "$1" in
is-active) [ "$2" = --quiet ] && shift
	case "$2" in dep-egress*) exit 0 ;; dep-publisher*) exit 1 ;; esac
	alive "$(unit "$2")"; exit ;;
show) if alive api; then cat "$S/api.pid"; else echo 0; fi ;;
start) case "$(unit "$2")" in
	api) alive socket || exit 1; touch "$S/start-api"; for _ in $(seq 50); do alive api && exit 0; sleep 0.1; done; exit 1 ;;
	verifier) echo start >>"$S/verifier-started"
		"$STUB_PY" "$STUB_DIR/fake-verifier.py" >>"$S/verifier.log" 2>&1 & echo $! >"$S/verifier.pid" ;;
	esac ;;
stop) shift; for u in "$@"; do n="$(unit "$u")"
	for m in "$n" $([ "$n" = api ] && echo sampler); do   # BindsTo=: the sampler stops with the stand-in
		[ -f "$S/$m.pid" ] && kill "$(cat "$S/$m.pid")" 2>/dev/null; rm -f "$S/$m.pid"; done
	echo "$n" >>"$S/stopped"
	[ "$n" = api ] && rm -rf /run/dep-validation-api; done ;;
esac
exit 0
"""

STUB_SYSTEMD_RUN = r"""#!/bin/bash
S="$STUB_STATE"
listen="" name=""
while [ $# -gt 0 ]; do
	case "$1" in
	--unit=*) name="${1#--unit=}"; shift ;;
	-p) case "$2" in LoadCredential=token:*) mkdir -p "$S/creds"; cp "${2#LoadCredential=token:}" "$S/creds/token" ;;
		RuntimeDirectory=*) mkdir -p -m 0700 "/run/${2#RuntimeDirectory=}" ;; esac; shift 2 ;;
	--socket-property=ListenStream=*) listen="${1#--socket-property=ListenStream=}"; shift ;;
	--*) shift ;;
	*) break ;;
	esac
done
case "$name" in dep-validation-guard|dep-validation-sampler)   # plain transient services: run in the background
	n="${name#dep-validation-}"; "$@" >>"$S/$n.log" 2>&1 & echo $! >"$S/$n.pid"; exit 0 ;; esac
[ "$listen" = 127.0.0.1:18999 ] || { echo "stub: expected a socket unit on 127.0.0.1:18999" >&2; exit 1; }
if [ "$(cat "$S/mode")" = impostor ]; then   # another local user binds the port first
	"$STUB_PY" "$STUB_DIR/impostor.py" "$S/impostor.log" >/dev/null 2>&1 & echo $! >"$S/impostor.pid"; sleep 0.5
fi
CREDENTIALS_DIRECTORY="$S/creds" "$STUB_PY" "$STUB_DIR/holder.py" "$S" "$@" >>"$S/api.log" 2>&1 &
echo $! >"$S/socket.pid"
sleep 0.3
"""

HOLDER = r"""import os, socket, sys, time
S, cmd = sys.argv[1], sys.argv[2:]
s = socket.socket()
try:
    s.bind(("127.0.0.1", 18999))   # no SO_REUSEADDR, as systemd with ReusePort=no: an impostor's port stays its
except OSError as e:
    sys.exit(f"socket unit failed: {e}")
s.listen()
while not os.path.exists(S + "/start-api"):
    time.sleep(0.05)
pid = os.fork()
if pid == 0:
    if s.fileno() != 3:
        os.dup2(s.fileno(), 3)
    os.set_inheritable(3, True)
    os.environ.update(LISTEN_FDS="1", LISTEN_PID=str(os.getpid()))
    os.execv(cmd[0], cmd)
open(S + "/api.pid", "w").write(str(pid))
os.waitpid(pid, 0)
os.remove(S + "/api.pid")
time.sleep(600)   # the socket unit stays active (and holds the port) after its service died
"""

STUB_SS = r"""#!/bin/bash
S="$STUB_STATE"
holder="$(cat "$S/socket.pid" 2>/dev/null || echo none)"
[ "$(cat "$S/mode")" = not-systemd ] && holder=none   # the socket was not created by systemd for the unit
/usr/bin/ss "$@" | sed -E 's/ cgroup:[^ ]+//' | while IFS= read -r line; do
	case "$line" in
	*"pid=$holder,"*) line="${line//pid=$holder,/pid=1,} cgroup:/system.slice/dep-validation-api.socket" ;;
	*127.0.0.1:18999*) line="$line cgroup:/user.slice/user-1000.slice/session-1.scope" ;;
	esac
	printf '%s\n' "$line"
done
"""

STUB_SUDO = r"""#!/bin/bash
case "$*" in
*"get-url --push origin"*) echo DISABLED-the-dep-publisher-pushes ;;
*"rev-parse --verify"*) echo "$STUB_COMMIT" ;;
*" test -r "*) exit 1 ;;
esac
exit 0
"""

FAKE_VERIFIER = r"""import json, os, re, signal, time, urllib.request
S = os.environ["STUB_STATE"]
conf = open("/run/systemd/system/dep-verifier.service.d/50-validation.conf").read()
env = dict(l.split("=", 1) for l in open(re.search(r"EnvironmentFile=(.*)", conf).group(1)).read().split())
def post(path, body=b""):
    req = urllib.request.Request(env["DEP_VERIFIER_API_URL"] + path, data=body, method="POST",
                                 headers={"Authorization": "Bearer " + env["DEP_VERIFIER_TOKEN"],
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return r.read()
job = json.loads(post("/internal/verifications/claim"))
mode = open(S + "/mode").read()
if mode == "sigkill":   # the run script is killed (SIGKILL, OOM) mid-run: only the guard unit can clean up
    run = re.search(r"EnvironmentFile=(.*)/verifier-override.env", conf).group(1)
    os.kill(int(open(run + "/owner").read().split()[0]), signal.SIGKILL)
if mode in ("passed", "failed"):
    post(f"/internal/verifications/{job['verification_id']}/result", open(S + "/body.json", "rb").read())
if mode == "kill-api":   # the stand-in dies mid-run (OOM, crash): nobody may keep talking to the port
    os.kill(int(open(S + "/api.pid").read()), signal.SIGKILL)
time.sleep(600)
"""

IMPOSTOR = r"""import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 18999)); s.listen()
while True:
    c, _ = s.accept()
    open(sys.argv[1], "ab").write(c.recv(65536)); c.close()
"""

RUNNER = r"""set -e
/usr/sbin/ip link set lo up
R="$(mktemp -d)"; mount -t tmpfs tmpfs "$R"; chmod 0755 "$R"
for d in usr etc dev proc sys; do mkdir "$R/$d"; mount --rbind "/$d" "$R/$d"; done
for d in bin lib lib64 sbin; do
	if [ -L "/$d" ]; then ln -s "$(readlink "/$d")" "$R/$d"; elif [ -d "/$d" ]; then mkdir "$R/$d"; mount --rbind "/$d" "$R/$d"; fi
done
mkdir -p "$R/run" "$R/tmp" "$R/var/tmp" "$R$REPO" "$R$WORK"; chmod 1777 "$R/tmp"
mount --bind "$REPO" "$R$REPO"; mount --bind "$WORK" "$R$WORK"
# The lifecycle helper uses a fixed PATH: the systemctl and sudo it finds there are the stubs too.
for t in systemctl sudo; do mount --bind "$STUB_DIR/$t" "$R/usr/bin/$t"; done
# The installed trust check (outside the checkout), as the test's mode wants it.
mount -t tmpfs tmpfs "$R/usr/local"; mkdir -p "$R/usr/local/libexec/dep"
if [ "$(cat "$STUB_STATE/mode")" = untrusted ]; then printf '#!/bin/sh\necho "UNTRUSTED: $1 is group-writable"; exit 1\n'
else printf '#!/bin/sh\nexit 0\n'; fi >"$R/usr/local/libexec/dep/check-checkout-trust.sh"
chmod 0755 "$R/usr/local/libexec/dep/check-checkout-trust.sh"
exec /usr/sbin/chroot "$R" /bin/bash -c '
	set +e
	if [ -f "$STUB_STATE/plant" ]; then mkdir -p -m 0700 /run/dep-validation-api
		cp "$STUB_STATE/plant" /run/dep-validation-api/report.json
		cp "$STUB_STATE/plant" "/run/dep-validation-api/report-$(cat /proc/sys/kernel/random/uuid).json"; fi
	[ "$(cat "$STUB_STATE/mode")" = locked ] && { exec 8>>/run/dep-validation.lock; flock 8; }   # a run in progress
	"$0" --branch dep/task-x --commit "$STUB_COMMIT" --out "$WORK/out" --timeout-min "$TIMEOUT_MIN" --yes
	rc=$?
	[ "$(cat "$STUB_STATE/mode")" = sigkill ] && for _ in $(seq 30); do [ -f "$STUB_STATE/guard.pid" ] && kill -0 "$(cat "$STUB_STATE/guard.pid")" 2>/dev/null || break; sleep 0.5; done
	echo "dropins=$(ls -A /run/systemd/system/dep-verifier.service.d 2>/dev/null | wc -l)"
	echo "exit=$rc"
	ls -A /run' "$SCRIPT"
"""


def userns_chroot_available() -> bool:
    try:
        return subprocess.run(["unshare", "-rmn", "--fork", "/usr/sbin/chroot", "/", "true"],
                              capture_output=True, timeout=20, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def run_validation(tmp_path: Path, mode: str, body: VerificationReport | None = None,
                   plant: dict[str, Any] | None = None, timeout_min: int = 0) -> tuple[int, str, Path]:
    if not userns_chroot_available():
        pytest.skip("NOT TESTED here: needs unprivileged user, mount and network namespaces (unshare -rmn)")
    stubs, state = tmp_path / "stubs", tmp_path / "state"
    stubs.mkdir()
    state.mkdir()
    for name, src in (("systemctl", STUB_SYSTEMCTL), ("systemd-run", STUB_SYSTEMD_RUN), ("sudo", STUB_SUDO),
                      ("ss", STUB_SS),
                      ("pgrep", "#!/bin/sh\nexit 1\n"), ("journalctl", "#!/bin/sh\nexit 0\n"),
                      ("xfs_quota", "#!/bin/sh\nexit 1\n")):
        (stubs / name).write_text(src)
        (stubs / name).chmod(0o755)
    # The script keeps only PATH directories owned by root that nobody else can write (trusted-path.sh). In
    # the user namespace the host's /usr/bin belongs to an unmapped uid, so the system tools are offered
    # through a directory of links owned by the namespace's root instead.
    sysbin = tmp_path / "sysbin"
    sysbin.mkdir()
    for d in (Path("/usr/sbin"), Path("/usr/bin")):
        for tool in d.iterdir():
            if not (stubs / tool.name).exists() and not (sysbin / tool.name).exists():
                (sysbin / tool.name).symlink_to(tool)
    (stubs / "fake-verifier.py").write_text(FAKE_VERIFIER)
    (stubs / "impostor.py").write_text(IMPOSTOR)
    (stubs / "holder.py").write_text(HOLDER)
    (state / "mode").write_text(mode)
    if body is not None:
        (state / "body.json").write_text(body.model_dump_json())
    if plant is not None:
        (state / "plant").write_text(json.dumps(plant))
    env = {"PATH": f"{stubs}:{sysbin}:/usr/local/bin:/usr/bin:/bin", "STUB_STATE": str(state), "STUB_DIR": str(stubs),
           "STUB_PY": sys.executable, "STUB_COMMIT": SHA, "REPO": str(REPO), "WORK": str(tmp_path),
           "SCRIPT": str(RUN_SCRIPT), "TIMEOUT_MIN": str(timeout_min)}
    try:
        proc = subprocess.run(["unshare", "-rmn", "--fork", "bash", "-c", RUNNER], capture_output=True, text=True,
                              env=env, timeout=120, check=False)
    finally:
        for pid in state.glob("*.pid"):
            subprocess.run(["kill", pid.read_text().strip()], capture_output=True, check=False)
    assert "exit=" in proc.stdout, proc.stdout + proc.stderr
    return int(proc.stdout.rsplit("exit=", 1)[1].split()[0]), proc.stdout, state


def test_validation_run_passes_only_on_this_runs_report(tmp_path: Path) -> None:
    code, out, _ = run_validation(tmp_path, "passed", full_report())
    assert code == 0, out
    report = next((tmp_path / "out").glob("photonics-report-*.json"))
    binding = json.loads(report.read_text())["binding"]
    assert binding["commit_sha"] == SHA and f"report-{binding['verification_id']}.json" not in out
    # Nothing of the run is left in /run: no drop-in, token directory or stand-in runtime directory.
    assert out.rstrip().rsplit("exit=0", 1)[1].split() == ["dep-validation.lock", "systemd"], out
    assert "dropins=0" in out, out


def test_validation_run_with_a_failed_verification_exits_1(tmp_path: Path) -> None:
    code, out, _ = run_validation(tmp_path, "failed", full_report(status="failed", step_status="failed", exit_code=1))
    assert code == 1, out


def test_validation_run_never_passes_on_a_stale_report(tmp_path: Path) -> None:
    """A passed report of an earlier run, planted under the old fixed name and under another run's name,
    while this run's verifier never reports: no report for this run, exit 3."""
    planted = {"binding": {"verification_id": str(uuid.uuid4()), "commit_sha": SHA, "policy_hash": POLICY.hash},
               "api": {"status": "passed", "reason": ""}, "report": full_report().model_dump(mode="json")}
    code, out, _ = run_validation(tmp_path, "none", plant=planted)
    assert code == 3, out
    assert "timed out without a report" in out


def test_validation_run_refuses_a_listener_it_did_not_start(tmp_path: Path) -> None:
    """Another process holds 127.0.0.1:18999 when the stand-in starts: the verifier is never started, so
    it never sends its token to that listener."""
    code, out, state = run_validation(tmp_path, "impostor")
    assert code == 3, out
    assert "held by another process" in out
    assert not (state / "verifier-started").exists()
    assert not (state / "impostor.log").exists() or b"Bearer" not in (state / "impostor.log").read_bytes()


def test_validation_run_stops_when_the_stand_in_dies(tmp_path: Path) -> None:
    """The stand-in is killed after the job was claimed (OOM, crash) while systemd's socket keeps the port:
    the run ends with exit 3 and stops the verifier (on the host, BindsTo= stops it at once)."""
    code, out, state = run_validation(tmp_path, "kill-api", timeout_min=2)
    assert code == 3, out
    assert "the stand-in API stopped without a report" in out
    assert not (state / "verifier.pid").exists()          # restore stopped it


# --- the stand-in's HTTP handling (B2): an unauthenticated local client can neither grow it nor stall it ----

def rss_kib(pid: int) -> int:
    return int(next(line for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                    if line.startswith("VmRSS:")).split()[1])


def raw_request(url: str, head: str, body: bytes = b"", stream: int = 0) -> str:
    """Send HEAD (request line and headers), BODY, then up to STREAM bytes more; return the status line."""
    host, port = url.removeprefix("http://").split(":")
    with socket.create_connection((host, int(port)), timeout=15) as c:
        c.sendall(head.encode() + b"\r\n" + body)
        try:
            chunk = b"\0" * 1048576
            for _ in range(stream // len(chunk)):
                c.sendall(chunk)
        except OSError:
            pass   # the server answered and closed: what it should do
        return c.makefile("rb").readline().decode()


async def test_unauthenticated_body_is_never_read(tmp_path: Path) -> None:
    proc, url, _ = await run_stand_in(tmp_path, VID, SHA)
    try:
        before = rss_kib(proc.pid)
        status = await asyncio.to_thread(raw_request, url, "POST /internal/verifications/claim HTTP/1.1\r\n"
                                         "Content-Length: 419430400\r\n", stream=64 * 1048576)
        assert " 401 " in status
        assert rss_kib(proc.pid) - before < 8 * 1024    # 2.6.4: 400 MiB announced grew it by ~390 MiB
    finally:
        proc.kill()


@pytest.mark.parametrize(("case", "headers", "path", "code"), [
    ("chunked", "Transfer-Encoding: chunked\r\n", "claim", 400),
    ("two Content-Length", "Content-Length: 2\r\nContent-Length: 2\r\n", "claim", 411),
    ("no Content-Length", "", "claim", 411),
    ("signed Content-Length", "Content-Length: +2\r\n", "claim", 411),
    ("too large for a claim", f"Content-Length: {64 * 1024 + 1}\r\n", "claim", 413),
    ("too large for a result", f"Content-Length: {16 * 1024 * 1024 + 1}\r\n", "result", 413),
    ("a second Authorization", "Authorization: Bearer x\r\nContent-Length: 0\r\n", "claim", 401),
])
async def test_malformed_or_oversized_requests_are_refused(tmp_path: Path, case: str, headers: str, path: str,
                                                          code: int) -> None:
    proc, url, _ = await run_stand_in(tmp_path, VID, SHA)
    target = "/internal/verifications/claim" if path == "claim" else f"/internal/verifications/{VID}/result"
    try:
        status = await asyncio.to_thread(raw_request, url, f"POST {target} HTTP/1.1\r\n"
                                         f"Authorization: Bearer {'t' * 40}\r\n{headers}")
        assert f" {code} " in status, (case, status)
    finally:
        proc.kill()


async def test_a_silent_client_is_cut_off_and_others_are_served(tmp_path: Path) -> None:
    proc, url, _ = await run_stand_in(tmp_path, VID, SHA)
    host, port = url.removeprefix("http://").split(":")
    try:
        idle = socket.create_connection((host, int(port)))   # sends nothing (slowloris)
        t0 = asyncio.get_running_loop().time()
        job = await InternalClient(url, "t" * 40, "w").claim_verification()
        assert job is not None and asyncio.get_running_loop().time() - t0 < 5   # served beside it, not after it
        idle.settimeout(5)
        assert idle.recv(1) == b""                            # the server closed the silent connection
        idle.close()
    finally:
        proc.kill()


async def test_a_client_that_times_out_before_its_request_line_is_logged_cleanly(tmp_path: Path) -> None:
    """B-N7: a connection that times out before its request line used to raise AttributeError in
    log_message (no command yet; a traceback in the journal); it is now logged like any other."""
    proc, url, _ = await run_stand_in(tmp_path, VID, SHA)
    host, port = url.removeprefix("http://").split(":")
    try:
        with socket.create_connection((host, int(port))) as c:
            c.settimeout(30)
            assert await asyncio.to_thread(c.recv, 1) == b""   # the server timed it out (IO_TIMEOUT_S) and closed it
        assert await InternalClient(url, "t" * 40, "w").claim_verification() is not None
    finally:
        proc.kill()
        proc.wait()
    err = (tmp_path / "stand-in.log").read_text()
    assert "Traceback" not in err and "AttributeError" not in err, err


async def test_idle_connections_do_not_delay_a_valid_claim(tmp_path: Path) -> None:
    """N2: four local connections that send nothing used to queue a valid claim for 40 s (one connection
    at a time); now each has its own thread and the claim is served at once."""
    proc, url, _ = await run_stand_in(tmp_path, VID, SHA)
    host, port = url.removeprefix("http://").split(":")
    idle = [socket.create_connection((host, int(port))) for _ in range(4)]
    try:
        t0 = asyncio.get_running_loop().time()
        job = await InternalClient(url, "t" * 40, "w").claim_verification()
        assert job is not None and asyncio.get_running_loop().time() - t0 < 3
    finally:
        for c in idle:
            c.close()
        proc.kill()


async def test_connections_beyond_the_limit_get_503(tmp_path: Path) -> None:
    """N2: at most MAX_CONNECTIONS (12) handler threads; the next connection is answered 503 (the verifier
    retries it), and capacity returns as soon as the idle ones are gone."""
    proc, url, _ = await run_stand_in(tmp_path, VID, SHA)
    host, port = url.removeprefix("http://").split(":")
    idle = [socket.create_connection((host, int(port))) for _ in range(12)]
    try:
        await asyncio.sleep(0.5)
        status = await asyncio.to_thread(raw_request, url, "POST /internal/verifications/claim HTTP/1.1\r\n"
                                         f"Authorization: Bearer {'t' * 40}\r\nContent-Length: 0\r\n")
        assert " 503 " in status
        threads = int(next(line for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines()
                           if line.startswith("Threads:")).split()[1])
        assert threads <= 12 + 4 + 2   # handlers, rejectors, main and watchdog: within the unit's TasksMax=32
        for c in idle:
            c.close()
        idle = []
        await asyncio.sleep(0.5)
        assert await InternalClient(url, "t" * 40, "w").claim_verification() is not None
    finally:
        for c in idle:
            c.close()
        proc.kill()


async def test_a_real_claim_beyond_the_limit_gets_503_not_a_reset(tmp_path: Path) -> None:
    """B-F2 (2.6.9), real TCP and the real InternalClient: with all 12 handler slots held by silent
    connections, a claim (a request with a body) used to meet a reset, because the stand-in closed the
    socket with the request unread, and httpx raised ReadError, which a claim never retries. The 503 now
    arrives (the refused request is read first), the claim is retried and served once the idle
    connections are cut (IO timeout 5 s)."""
    proc, url, _ = await run_stand_in(tmp_path, VID, SHA)
    host, port = url.removeprefix("http://").split(":")
    idle = [socket.create_connection((host, int(port))) for _ in range(12)]
    try:
        await asyncio.sleep(0.5)
        job = await InternalClient(url, "t" * 40, "w").claim_verification()
        assert job is not None
    finally:
        for c in idle:
            c.close()
        proc.kill()


async def test_a_heartbeat_survives_a_reset_and_a_claim_is_still_never_resent(tmp_path: Path) -> None:
    """B-F2 (2.6.9): beyond the handler and rejector threads a connection is closed at once (a reset or an
    empty reply). The heartbeat, idempotent, is retried until it is served; a claim in the same state
    fails rather than risk taking a second job."""
    proc, url, _ = await run_stand_in(tmp_path, VID, SHA)
    host, port = url.removeprefix("http://").split(":")
    client = InternalClient(url, "t" * 40, "w")
    assert await client.claim_verification() is not None
    idle: list[socket.socket] = []
    try:
        idle = [socket.create_connection((host, int(port))) for _ in range(12 + 4)]   # handlers and rejectors
        await asyncio.sleep(0.5)
        with pytest.raises((httpx.ReadError, httpx.RemoteProtocolError)):
            await InternalClient(url, "t" * 40, "w2").claim_verification()
        assert await client.verification_heartbeat(uuid.UUID(VID)) is False
    finally:
        for c in idle:
            c.close()
        proc.kill()


# --- InternalClient retries (N2): bounded, and never a second claim or a guessed result status ----------

def scripted_client(monkeypatch: pytest.MonkeyPatch, answers: list[Any]) -> tuple[InternalClient, list[str]]:
    """A client whose requests get ANSWERS in order: an int is an HTTP status, an exception class is raised."""
    import dep_api.internal_client as ic
    monkeypatch.setattr(ic, "RETRY_DELAYS_S", (0.0, 0.0, 0.0, 0.0))
    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        answer = answers.pop(0)
        if isinstance(answer, type):
            raise answer("scripted", request=request)
        body = {"abort": False} if "heartbeat" in request.url.path else {"status": "passed"}
        return httpx.Response(answer, json=body)

    return InternalClient("http://api", "t", "w", client=httpx.AsyncClient(transport=httpx.MockTransport(handle))), seen


async def test_requests_that_were_not_processed_are_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    client, seen = scripted_client(monkeypatch, [503, httpx.ConnectError, 503, 200])
    assert await client.verification_heartbeat(uuid.UUID(VID)) is False
    assert len(seen) == 4


async def test_retries_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    client, seen = scripted_client(monkeypatch, [503] * 6)
    with pytest.raises(httpx.HTTPStatusError):
        await client.verification_heartbeat(uuid.UUID(VID))
    assert len(seen) == 5


@pytest.mark.parametrize("error", [httpx.ReadError, httpx.RemoteProtocolError, httpx.ReadTimeout])
async def test_a_heartbeat_with_an_unknown_outcome_is_retried(monkeypatch: pytest.MonkeyPatch, error: Any) -> None:
    """B-F2 (2.6.9): a heartbeat only says "still alive"; resending it changes nothing."""
    client, seen = scripted_client(monkeypatch, [error, error, 200])
    assert await client.verification_heartbeat(uuid.UUID(VID)) is False
    assert len(seen) == 3


async def test_a_claim_is_never_sent_twice(monkeypatch: pytest.MonkeyPatch) -> None:
    """The claim reached the server but the reply was lost: a retry could take a second job."""
    client, seen = scripted_client(monkeypatch, [httpx.ReadTimeout, 200])
    with pytest.raises(httpx.ReadTimeout):
        await client.claim_verification()
    assert len(seen) == 1


@pytest.mark.parametrize(("answers", "outcome"), [
    ([httpx.ReadTimeout, 200], "passed"),                 # the lost reply is retried and answered
    ([httpx.RemoteProtocolError, 409], "ambiguous"),      # the first attempt may have been recorded: no guess
    ([409], "conflict"),                                   # a plain 409 stays an error, never "ambiguous"
])
async def test_a_result_with_an_unknown_outcome_is_retried_without_guessing(
        monkeypatch: pytest.MonkeyPatch, answers: list[Any], outcome: str) -> None:
    from dep_api.internal_client import SubmissionAmbiguous
    client, _ = scripted_client(monkeypatch, answers)
    if outcome == "passed":
        assert await client.submit_verification(uuid.UUID(VID), full_report()) == "passed"
    else:
        with pytest.raises(SubmissionAmbiguous if outcome == "ambiguous" else httpx.HTTPStatusError) as exc:
            await client.submit_verification(uuid.UUID(VID), full_report())
        assert outcome == "ambiguous" or not isinstance(exc.value, SubmissionAmbiguous)


# --- socket activation (B2, B8): served on the socket systemd passes, never bound by the stand-in ----------

def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def activated_stand_in(tmp_path: Path, listen_port: int, serve_port: int) -> subprocess.Popen[str]:
    """The stand-in under systemd-socket-activate: the real sd_listen_fds hand-over (LISTEN_FDS, LISTEN_PID,
    fd 3) of a socket that tool binds, as PID 1 does for a socket unit."""
    (tmp_path / "token").write_text("t" * 40)
    return subprocess.Popen(["systemd-socket-activate", "-l", f"127.0.0.1:{listen_port}", sys.executable,
                             str(STAND_IN), "serve", "--token-file", str(tmp_path / "token"), "--verification-id", VID,
                             "--branch", "dep/task-x", "--commit", SHA, "--report", str(tmp_path / "r.json"),
                             "--port", str(serve_port)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


async def test_socket_activated_stand_in_serves_the_passed_socket(tmp_path: Path) -> None:
    port = free_port()
    proc = activated_stand_in(tmp_path, port, port)
    try:
        await asyncio.sleep(0.5)
        job = await InternalClient(f"http://127.0.0.1:{port}", "t" * 40, "w").claim_verification()
        assert job is not None and str(job.verification_id) == VID
    finally:
        proc.kill()


async def test_a_socket_for_another_address_is_refused(tmp_path: Path) -> None:
    port, other = free_port(), free_port()
    proc = activated_stand_in(tmp_path, port, other)   # the passed socket is not 127.0.0.1:<--port>
    try:
        await asyncio.sleep(0.5)
        with pytest.raises(httpx.TransportError):   # the connection is dropped: the stand-in exited
            await InternalClient(f"http://127.0.0.1:{port}", "t" * 40, "w").claim_verification()
        out, _ = await asyncio.to_thread(proc.communicate, timeout=10)
        assert proc.returncode != 0 and "expected the loopback address" in out
        with socket.socket() as s:   # it did not bind its own port either
            assert s.connect_ex(("127.0.0.1", other)) != 0
    finally:
        proc.kill()


@pytest.mark.parametrize(("env", "why"), [
    ({"LISTEN_FDS": "1", "LISTEN_PID": "1"}, "LISTEN_PID"),    # meant for another process
    ({"LISTEN_FDS": "2", "LISTEN_PID": "self"}, "LISTEN_FDS"),
])
def test_inherited_socket_accepts_only_its_own_single_socket(env: dict[str, str], why: str) -> None:
    code = ("import os, sys; from dep_api.sd_listen import inherited_socket\n"
            f"env = {env!r}\n"
            "os.environ.update({k: (str(os.getpid()) if v == 'self' else v) for k, v in env.items()})\n"
            "inherited_socket('127.0.0.1', 1)")
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode != 0 and why in proc.stderr, proc.stderr


def test_validation_run_refuses_a_socket_systemd_does_not_hold(tmp_path: Path) -> None:
    """The units report active, but the listener on 127.0.0.1:18999 is not systemd's socket for
    dep-validation-api.socket (kernel cgroup and holders differ): the verifier is never started."""
    code, out, state = run_validation(tmp_path, "not-systemd")
    assert code == 3, out
    assert "held by another process" in out
    assert not (state / "verifier-started").exists()


def test_validation_run_killed_with_sigkill_is_cleaned_up_by_its_guard(tmp_path: Path) -> None:
    """B2/N3: the run script dies by SIGKILL after the job was claimed, so its EXIT trap never runs. The guard
    unit notices (PID and start time gone) and stops the verifier, stand-in, socket and sampler and removes
    the drop-in and this run's directory."""
    code, out, state = run_validation(tmp_path, "sigkill", timeout_min=2)
    assert code == 137, out
    assert "is gone without cleaning up" in (state / "guard.log").read_text()
    stopped = (state / "stopped").read_text().split()
    assert {"verifier", "sampler", "api", "socket"} <= set(stopped), stopped
    for unit in ("verifier", "api", "socket", "sampler"):
        assert not (state / f"{unit}.pid").exists(), unit
    assert out.rstrip().rsplit("exit=137", 1)[1].split() == ["dep-validation.lock", "systemd"], out
    assert "dropins=0" in out, out


def test_validation_run_refuses_an_untrusted_checkout(tmp_path: Path) -> None:
    """A9: the script runs the checkout's venv Python as root, so the installed trust check must pass first."""
    code, out, state = run_validation(tmp_path, "untrusted")
    assert code == 1, out
    assert "FAIL   checkout-trust" in out and "nothing was changed" in out
    assert not (state / "socket.pid").exists() and not (state / "guard.pid").exists()


def test_a_second_concurrent_run_changes_nothing(tmp_path: Path) -> None:
    """B-N6: while another run holds the lock, a second run stops at its preconditions, before any unit,
    drop-in or cleanup trap of its own (so it can never tear down the first run's units)."""
    code, out, state = run_validation(tmp_path, "locked")
    assert code == 1, out
    assert "FAIL   single-run" in out
    assert not (state / "socket.pid").exists() and not (state / "guard.pid").exists()
    assert not (state / "stopped").exists()
