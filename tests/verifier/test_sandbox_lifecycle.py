"""Phase 2.6.13: the sandbox's egress identity and its teardown, exercised for real.

Every test runs the production scripts unchanged (install-firewall.sh, rollback-firewall.sh, and the root copies
of sandbox-cleanup.sh and sandbox-identity.sh) as root of a user namespace whose uids 1..65536 are mapped (from
the caller's subordinate range, so a "sandbox" uid, its subordinate uids and unrelated uids are distinct kernel
uids), in private mount, network, pid and cgroup namespaces, chrooted into a tmpfs with its own /etc and /run:

- real nftables: the rendered table is loaded into the test's network namespace and probed with real sockets
  owned by each uid (also from a nested user namespace the sandbox uid owns: the A12-F1 bypass path);
- real cgroup v2: a throwaway cgroup delegated to the caller (sudo creates and removes it) is the root of the
  test's cgroup namespace and mounted at /sys/fs/cgroup, so user@SUID.service is a real cgroup with real
  cgroup.kill and cgroup.events;
- real processes, real kill(-1) and pidfd semantics (inside the test's pid namespace, so nothing outside it
  can be signalled);
- test double: systemctl only (a stub). It records every call and plays systemd's part for user@SUID.service
  (a start runs the drop-in's ExecStartPre gate first, as systemd would), dep-verifier's ActiveState/SubState
  and `systemctl --user -M` (which starts the user manager, B12-F1).

The tests skip (NOT TESTED here) without unshare --map-users=auto, nft, setpriv, a cgroup2 /sys/fs/cgroup and
passwordless sudo for the delegated cgroup.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SECURITY = REPO / "infrastructure" / "security"
TEMPLATE = SECURITY / "nftables" / "dep-sandbox.nft.in"

SB, SG, VER, OTHER = 2991, 2990, 2993, 3000
PASSWD = f"""root:x:0:0:root:/root:/bin/bash
dep-sandbox:x:{SB}:{SG}::/var/lib/dep-sandbox:/usr/sbin/nologin
dep-verifier:x:{VER}:2992::/var/lib/dep-verifier:/usr/sbin/nologin
other:x:{OTHER}:{OTHER}::/home/other:/bin/bash
"""
GROUP = f"root:x:0:\ndep-sandbox:x:{SG}:\ndep-verifier:x:2992:\nother:x:{OTHER}:\n"
# Two ranges for the sandbox (every range must be filtered), one for another user.
SUBUID = "dep-sandbox:50000:1000\nother:60000:1000\ndep-sandbox:52000:500\n"

STUB_SYSTEMCTL = r"""#!/bin/bash
# systemctl stand-in (see the module docstring). State in $STUB_STATE.
S="$STUB_STATE"
echo "$(date +%s.%N) $*" >>"$S/systemctl.log"
CLEAN=/usr/local/libexec/dep/sandbox-cleanup.sh
SB=__SB__ SG=__SG__
BASE=/sys/fs/cgroup/user.slice/user-$SB.slice/user@$SB.service
alive() { [ -f "$S/manager.pid" ] && kill -0 "$(cat "$S/manager.pid")" 2>/dev/null; }
# The effective ExecStartPre list of user@SB.service, as systemd builds it from the drop-ins (sorted by file
# name across the drop-in directories; "ExecStartPre=" empties the list; the prefixes "-" (ignore failure) and
# "+" (privileged) and the others are honoured): one "flags|argv" line per entry.
pre_entries() {
	local f line cmd flags
	local -a list=()
	for f in $(for d in /etc/systemd/system/user@.service.d /etc/systemd/system/user@$SB.service.d /run/systemd/system/user@$SB.service.d; do
			ls "$d"/*.conf 2>/dev/null; done | awk -F/ '{print $NF "\t" $0}' | sort | cut -f2); do
		while IFS= read -r line; do
			case "$line" in ExecStartPre=*) ;; *) continue ;; esac
			cmd="${line#ExecStartPre=}"
			[ -n "$cmd" ] || { list=(); continue; }
			flags=""
			while [[ "$cmd" =~ ^[-+@:!|] ]]; do
				case "${cmd:0:1}" in -) flags="$flags ignore-failure" ;; +) flags="$flags privileged" ;; !) flags="$flags ambient" ;; esac
				cmd="${cmd:1}"
			done
			flags="$(tr ' ' '\n' <<<"$flags" | sort -u | grep . | tr '\n' ' ')"
			list+=("${flags% }|$cmd")
		done <"$f"
	done
	[ "${#list[@]}" = 0 ] || printf '%s\n' "${list[@]}"
}
start_manager() {   # systemd starting user@SB.service: every ExecStartPre, inside the unit's .control cgroup, then the manager
	alive && return 0
	local e flags cmd rc
	while IFS= read -r e; do
		[ -n "$e" ] || continue
		flags="${e%%|*}" cmd="${e#*|}"
		mkdir -p "$BASE/.control"
		if [[ " $flags " == *" privileged "* ]]; then
			( echo $BASHPID >"$BASE/.control/cgroup.procs"; exec $cmd ) >>"$S/gate.log" 2>&1 9>&-; rc=$?
		else   # without '+', systemd runs it as the unit's user
			( echo $BASHPID >"$BASE/.control/cgroup.procs"; exec setpriv --reuid=$SB --regid=$SG --clear-groups $cmd ) >>"$S/gate.log" 2>&1 9>&-; rc=$?
		fi
		if [ "$rc" != 0 ] && [[ " $flags " != *" ignore-failure "* ]]; then
			echo "$(date +%s.%N) manager-refused" >>"$S/events"; return 1
		fi
	done < <(pre_entries)
	mkdir -p "$BASE/init.scope"
	setpriv --reuid=$SB --regid=$SG --clear-groups sleep 1000 9>&- & p=$!
	echo "$p" >"$BASE/init.scope/cgroup.procs"; echo "$p" >"$S/manager.pid"
	echo "$(date +%s.%N) manager-started" >>"$S/events"
}
ex() { printf '%s={ path=%s ; argv[]=%s ; flags=%s ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n' "$1" "${2%% *}" "$2" "$3"; }
case "$1" in
show)
	case "$*" in
	*ExecStartPreEx*user@*)
		while IFS= read -r e; do [ -n "$e" ] && ex ExecStartPreEx "${e#*|}" "${e%%|*}"; done < <(pre_entries) ;;
	*ExecStop*dep-sandbox-firewall*)
		sed -n 's/^ExecStop=//p' /etc/systemd/system/dep-sandbox-firewall.service 2>/dev/null | while IFS= read -r c; do ex ExecStop "$c" ""; done ;;
	*dep-verifier.service)
		read -r load active sub <"$S/verifier" 2>/dev/null || { load=not-found active=inactive sub=dead; }
		printf 'LoadState=%s\nActiveState=%s\nSubState=%s\n' "$load" "$active" "$sub" ;;
	esac ;;
is-active)
	shift; [ "$1" = --quiet ] && shift
	case "$1" in user@*) alive && exit 0 ;; esac
	exit 3 ;;
stop)
	shift
	for u in "$@"; do case "$u" in
	dep-verifier*) echo "loaded inactive dead" >"$S/verifier" ;;
	user@*) echo "$(date +%s.%N) stop-manager-begin" >>"$S/events"
		[ -f "$S/slow-stop" ] && sleep "$(cat "$S/slow-stop")"
		alive && kill -9 "$(cat "$S/manager.pid")"; rm -f "$S/manager.pid"
		echo "$(date +%s.%N) stop-manager-end" >>"$S/events" ;;
	esac; done ;;
start) case "$2" in
	user@*) start_manager || exit 1 ;;
	dep-sandbox-firewall*) [ -f "$S/fw-start-hang" ] && exec sleep 1001 ;;   # a test freezes install-firewall.sh here
	esac ;;
daemon-reload) [ -f "$S/reload-hang" ] && exec sleep 1002 ;;   # a test freezes install-firewall.sh here (table loaded)
--user) start_manager || exit 1; exit 3 ;;   # -M dep-sandbox@ ...: the bridge needs (and starts) the manager
esac
exit 0
"""

NESTED = r"""# As root of the test: a child that becomes the sandbox uid, creates a user namespace it owns (as rootless
# Podman does), gets uids 0->SB and 1->SUB mapped by the privileged parent (newuidmap's job), switches to
# uid 1 and runs ARGV. On the host's kernel that process runs as SUB, in this network namespace.
import os, sys
owner, sub, argv = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]
r, w = os.pipe(); r2, w2 = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r); os.close(w2)
    os.setgroups([]); os.setresgid(owner, owner, owner); os.setresuid(owner, owner, owner)
    os.unshare(os.CLONE_NEWUSER)
    os.write(w, b"x"); os.read(r2, 1)
    os.setresgid(0, 0, 0); os.setresuid(1, 1, 1)
    if not os.environ.get("NESTED_WAIT"):   # a background process: do not hold the caller's output open
        null = os.open("/dev/null", os.O_RDWR); os.dup2(null, 0); os.dup2(null, 1); os.dup2(null, 2)
    os.execvp(argv[0], argv)
os.close(w); os.close(r2)
if os.read(r, 1) != b"x":
    sys.exit("nested: the child could not create its user namespace")
open(f"/proc/{pid}/uid_map", "w").write(f"0 {owner} 1\n1 {sub} 1\n")
open(f"/proc/{pid}/setgroups", "w").write("deny")
open(f"/proc/{pid}/gid_map", "w").write(f"0 {owner} 1\n")
os.write(w2, b"x")
if os.environ.get("NESTED_WAIT"):
    os.waitpid(pid, 0)
else:
    print(pid)
"""

PROBE = r"""import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
try:
    c = socket.create_connection((host, port), timeout=float(sys.argv[3]) if len(sys.argv) > 3 else 0.7)
    print("open:" + (c.recv(16).decode() or "-"))
except OSError as e:
    print(type(e).__name__)
"""

SERVE = r"""import socket, sys, threading
def serve(addr, word):
    fam = socket.AF_INET6 if ":" in addr[0] else socket.AF_INET
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(addr); s.listen()
    def loop():
        while True:
            c, _ = s.accept(); c.sendall(word); c.close()
    threading.Thread(target=loop, daemon=True).start()
for spec in sys.argv[2:]:
    host, port, word = spec.rsplit(":", 2)
    serve((host.strip("[]"), int(port)), word.encode())
open(sys.argv[1], "w").close()
threading.Event().wait()
"""

# Runs as pid 1 of the test's pid namespace, root of its user namespace, in the delegated cgroup.
RUNNER = r"""set -e
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount --make-rprivate /
mount -t proc proc /proc   # this pid namespace's view
R="$(mktemp -d)"; mount -t tmpfs -o mode=0755 tmpfs "$R"
for d in usr sys; do mkdir "$R/$d"; mount --rbind "/$d" "$R/$d"; done
# A minimal /dev (2.6.19): the host's /dev bound recursively has locked submounts, which a non-recursive bind (the
# setuid scanner's) may not reveal in a user namespace. Device files are bound one by one.
mkdir "$R/dev"; mount -t tmpfs -o mode=0755 tmpfs "$R/dev"
for n in null zero full random urandom tty; do touch "$R/dev/$n"; mount --bind "/dev/$n" "$R/dev/$n"; done
mkdir -m 1777 "$R/dev/shm"; ln -s /proc/self/fd "$R/dev/fd"
for i in 0 1 2; do ln -s "/proc/self/fd/$i" "$R/dev/$(echo stdin stdout stderr | cut -d' ' -f$((i + 1)))"; done
for d in bin lib lib64 sbin; do
	if [ -L "/$d" ]; then ln -s "$(readlink "/$d")" "$R/$d"; elif [ -d "/$d" ]; then mkdir "$R/$d"; mount --rbind "/$d" "$R/$d"; fi
done
mkdir -p "$R/proc" "$R/etc" "$R/run" "$R/tmp" "$R/var/backups" "$R/var/lib" "$R$REPO" "$R/fx"
mount -t proc proc "$R/proc"
mount -t tmpfs -o mode=0755 tmpfs "$R/etc"; mount -t tmpfs -o mode=0755 tmpfs "$R/run"; chmod 1777 "$R/tmp"
cp -a "$FX/etc/." "$R/etc/"
cp -a /etc/alternatives "$R/etc/" 2>/dev/null || true
for f in ld.so.cache protocols services; do [ -e "/etc/$f" ] && cp "/etc/$f" "$R/etc/"; done
mkdir -p "$R/etc/systemd/system"
mount --bind -o ro "$REPO" "$R$REPO"
mount --bind "$FX" "$R/fx"
[ -f "$FX/template" ] && mount --bind "$FX/template" "$R$REPO/infrastructure/security/nftables/dep-sandbox.nft.in"
mount --bind "$FX/systemctl" "$R/usr/bin/systemctl"
mount -t tmpfs -o mode=0755 tmpfs "$R/usr/local"; mkdir -p "$R/usr/local/libexec/dep"
install -m 0755 "$REPO/infrastructure/security/sandbox-cleanup.sh" "$R/usr/local/libexec/dep/"
install -m 0644 "$REPO/infrastructure/security/sandbox-identity.sh" "$R/usr/local/libexec/dep/"
[ -f "$FX/cleanup" ] && install -m 0755 "$FX/cleanup" "$R/usr/local/libexec/dep/sandbox-cleanup.sh"
# The delegated cgroup is this namespace's cgroup root: mount it, and keep the harness out of the sandbox's tree.
mount -t cgroup2 none "$R/sys/fs/cgroup"
mkdir "$R/sys/fs/cgroup/harness"; echo $$ >"$R/sys/fs/cgroup/harness/cgroup.procs"
ip link set lo up
# "The internet": a peer network namespace behind a veth pair (10.9.0.1, fd00::1), held by a sleeping process.
unshare -n sleep 100000 & peer=$!
for _ in $(seq 50); do [ "$(readlink /proc/$peer/ns/net)" != "$(readlink /proc/self/ns/net)" ] && break; sleep 0.05; done
ip link add v0 type veth peer name v1 netns "$peer"
ip addr add 10.9.0.2/24 dev v0; ip -6 addr add fd00::2/64 dev v0 nodad; ip link set v0 up
ip route add default via 10.9.0.1; ip -6 route add default via fd00::1
nsenter --net=/proc/$peer/ns/net sh -c 'ip link set lo up; ip addr add 10.9.0.1/24 dev v1; ip -6 addr add fd00::1/64 dev v1 nodad; ip link set v1 up'
echo "$peer" >"$R/run/peer.pid"
# A host that meets the setuid requirement (2.6.19, C18-1, check-host.sh row sandbox-setuid): every filesystem is
# mounted nosuid (per-mount options kept, nosuid added). Scenarios that need a setuid-honouring place mount one.
awk -v r="$R" '$5 == r || index($5, r "/") == 1 { n = split($0, a, " - "); split(a[2], b, " "); print $5, $6, b[1] }' /proc/self/mountinfo |
while read -r mp opts fs; do
	case "$fs" in proc|sysfs|cgroup|cgroup2|devpts|mqueue|debugfs|tracefs|securityfs|pstore|bpf|configfs|fusectl|hugetlbfs|autofs|binfmt_misc|nsfs|efivarfs|rpc_pipefs) continue ;; esac
	mount -o "remount,bind,$opts,nosuid" "$mp"
done
# pivot_root, not chroot: a chrooted process may not create user namespaces (the nested-userns cases need it).
cd "$R"; mkdir .old; /usr/sbin/pivot_root . .old; /usr/bin/umount -l /.old; rmdir /.old
exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin REPO="$REPO" HOME=/root /bin/bash -c 'cd /; set +e; . /fx/prelude.sh; . /fx/scenario.sh'
"""

PRELUDE = r"""SB=__SB__ SG=__SG__ VER=__VER__ OTHER=__OTHER__
CLEAN=/usr/local/libexec/dep/sandbox-cleanup.sh
INSTALL="$REPO/infrastructure/security/nftables/install-firewall.sh"
ROLLBACK="$REPO/infrastructure/security/nftables/rollback-firewall.sh"
BASE=/sys/fs/cgroup/user.slice/user-$SB.slice/user@$SB.service
SLICE=/sys/fs/cgroup/user.slice/user-$SB.slice   # the containment cgroup (2.6.19)
SESSION=/user.slice/user-$SB.slice/session-1.scope   # a logind session of dep-sandbox: inside the slice, outside user@
export STUB_STATE=/fx/state
as() { local u="$1"; shift; setpriv --reuid="$u" --regid="$u" --clear-groups "$@"; }
# spawn CGROUP UID CMD...: a background process of UID in BASE/CGROUP (CGROUP starting with / : under /sys/fs/cgroup;
# "-": the harness's cgroup, OUTSIDE the containment cgroup), moved there before it runs anything (2.6.19: inside or
# outside the containment cgroup decides the teardown's verdict)
spawn() {
	local cg="$1" u="$2" d; shift 2
	case "$cg" in -) d="" ;; /*) d="/sys/fs/cgroup$cg" ;; *) d="$BASE/$cg" ;; esac
	[ -z "$d" ] || mkdir -p "$d"
	( [ -z "$d" ] || echo "$BASHPID" >"$d/cgroup.procs"; exec setpriv --reuid="$u" --regid="$u" --clear-groups "$@" ) >/dev/null 2>&1 &
	echo "$!"
}
nested() { python3 /fx/nested.py "$@"; }   # OWNER SUB CMD... -> pid of CMD running as SUB in a userns OWNER owns
probe() { local u="$1"; shift; if [ "$u" = 0 ]; then python3 /fx/probe.py "$@"; else as "$u" python3 /fx/probe.py "$@"; fi; }
alive() { local p; for p in "$@"; do [ -d "/proc/$p" ] && [ "$(awk '{print $3}' "/proc/$p/stat" 2>/dev/null)" != Z ] && echo "$p"; done; }
count_uid() { # cat, not awk FILES: mawk aborts on a status file that vanished after the glob (forking processes)
	cat /proc/[0-9]*/status 2>/dev/null | awk -v u="$1" '/^Name:/ {z = 0} /^State:/ {z = ($2 == "Z")} /^Uid:/ && $2 == u && !z {n++} END {print n + 0}'; }
table() { nft list table inet dep_sandbox >/dev/null 2>&1 && echo present || echo absent; }
mgr() { if [ -f /fx/state/manager.pid ]; then alive "$(cat /fx/state/manager.pid)" | wc -l; else echo 0; fi; }   # is the stub's user manager running
populated() { sed -n 's/^populated //p' "$BASE/cgroup.events" 2>/dev/null || echo none; }
count() { nft -a list chain inet dep_sandbox output | awk -v c="\"$1\"" 'index($0, "comment " c) { for (i = 1; i <= NF; i++) if ($i == "packets") print $(i + 1) }'; }
install_fw() { "$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/install.log 2>&1; echo "install rc: $?"; }
serve() { python3 /fx/serve.py "$@" & for _ in $(seq 50); do [ -e "$1" ] && break; sleep 0.1; done; }
serve_peer() { nsenter --net=/proc/"$(cat /run/peer.pid)"/ns/net python3 /fx/serve.py "$@" & for _ in $(seq 50); do [ -e "$1" ] && break; sleep 0.1; done; }
"""


def _prerequisites() -> str | None:
    for tool in ("/usr/sbin/nft", "/usr/bin/setpriv", "/usr/bin/nsenter", "/usr/sbin/ip"):
        if not Path(tool).exists():
            return f"{tool} missing"
    try:
        if subprocess.run(["unshare", "-U", "--map-root-user", "--map-users=auto", "--map-groups=auto", "-n",
                           "/usr/sbin/nft", "list", "tables"], capture_output=True, timeout=20, check=False).returncode:
            return "unshare --map-users=auto (subordinate ids) with nft does not work"
        if subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=20, check=False).returncode:
            return "no passwordless sudo to delegate a throwaway cgroup"
    except (OSError, subprocess.TimeoutExpired) as e:
        return str(e)
    if subprocess.run(["stat", "-fc", "%T", "/sys/fs/cgroup"], capture_output=True, text=True,
                      check=False).stdout.strip() != "cgroup2fs":
        return "/sys/fs/cgroup is not cgroup v2"
    return None


# Every throwaway cgroup this pytest process created (named with its pid and a random suffix): only these are
# ever removed or checked, so parallel runs (other sessions, reviewers) never interfere with each other.
_CREATED: list[str] = []


def _remove_cgroup(cg: str) -> None:
    """Kill whatever is left in the run's own cgroup (cgroup.kill covers the subtree), then remove the tree,
    waiting up to 30 s for the kernel to reap."""
    subprocess.run(["sudo", "-n", "sh", "-c", (f'[ -d "{cg}" ] || exit 0; echo 1 >"{cg}/cgroup.kill" 2>/dev/null; '
                    f'for i in $(seq 300); do find "{cg}" -depth -type d -exec rmdir {{}} + 2>/dev/null; '
                    f'[ -d "{cg}" ] || exit 0; sleep 0.1; done; exit 1')], check=False)


def lifecycle_ns(tmp_path: Path, scenario: str, *, subuid: str = SUBUID, template: str | None = None,
                 cleanup_override: str | None = None, timeout: int = 180) -> tuple[dict[str, str], str]:
    why = _prerequisites()
    if why:
        pytest.skip(f"NOT TESTED here: {why}")
    fx = tmp_path / "fx"
    etc = fx / "etc"
    (fx / "state").mkdir(parents=True)
    etc.mkdir()
    (etc / "passwd").write_text(PASSWD)
    (etc / "group").write_text(GROUP)
    (etc / "subuid").write_text(subuid)
    (etc / "subgid").write_text(subuid)
    (etc / "nsswitch.conf").write_text("passwd: files\ngroup: files\nshadow: files\n")
    (etc / "hosts").write_text("127.0.0.1 localhost\n")
    for name, text, mode in (("systemctl", STUB_SYSTEMCTL, 0o755), ("nested.py", NESTED, 0o644),
                             ("probe.py", PROBE, 0o644), ("serve.py", SERVE, 0o644),
                             ("prelude.sh", PRELUDE, 0o644), ("scenario.sh", scenario, 0o644),
                             ("runner.sh", RUNNER, 0o644)):
        text = (text.replace("__SB__", str(SB)).replace("__SG__", str(SG)).replace("__VER__", str(VER))
                .replace("__OTHER__", str(OTHER)))
        (fx / name).write_text(text)
        (fx / name).chmod(mode)
    if template is not None:
        (fx / "template").write_text(template)
    if cleanup_override is not None:
        (fx / "cleanup").write_text(cleanup_override)
    for p in (tmp_path, fx, fx / "state"):
        p.chmod(0o755)
    (fx / "state").chmod(0o777)
    cg = f"/sys/fs/cgroup/dep-test-{os.getpid()}-{uuid.uuid4().hex[:12]}"
    _CREATED.append(cg)
    subprocess.run(["sudo", "-n", "mkdir", cg], check=True)
    subprocess.run(["sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", cg], check=True)
    fifo = tmp_path / "go"
    os.mkfifo(fifo)
    env = {**os.environ, "REPO": str(REPO), "FX": str(fx)}
    proc = subprocess.Popen(
        ["bash", "-c", ('read -r _ <"$0"; exec unshare -U --map-root-user --map-users=auto --map-groups=auto '
                        '-C -m -n -p -f --kill-child bash "$FX/runner.sh"'), str(fifo)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    try:
        subprocess.run(["sudo", "-n", "tee", f"{cg}/cgroup.procs"], input=f"{proc.pid}\n", text=True,
                       capture_output=True, check=True)
        fifo.write_text("go\n")
        out, _ = proc.communicate(timeout=timeout)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
        _remove_cgroup(cg)
    result = dict(line.split(": ", 1) for line in out.splitlines() if ": " in line and not line.startswith(" "))
    return result, out


def nft_template_without_subuids() -> str:
    """The 2.6.12 policy: only the primary uid is the sandbox (A12-F1)."""
    t = TEMPLATE.read_text()
    assert "meta skuid != @sandbox_uids accept" in t
    return t.replace("elements = { @SANDBOX_UIDS@ }", "elements = { @SANDBOX_UID@ }")


EGRESS = r"""install_fw
serve /tmp/l.ready 127.0.0.1:3128:proxy 127.0.0.1:8080:local [::1]:8080:local6
serve_peer /tmp/p.ready 10.9.0.1:80:inet 10.9.0.1:53:dns [fd00::1]:80:inet6
for u in $SB 50000 50500 50999 52000 52250 52499 49999 51000 52500 $OTHER $VER; do
	echo "uid $u: proxy=$(probe $u 127.0.0.1 3128) local=$(probe $u 127.0.0.1 8080) local6=$(probe $u ::1 8080) inet=$(probe $u 10.9.0.1 80) inet6=$(probe $u fd00::1 80) dns=$(probe $u 10.9.0.1 53)"
done
# The A12-F1 path itself: a subordinate uid from a user namespace the sandbox uid owns, in this network namespace.
echo "nested 50000: local=$(NESTED_WAIT=1 nested $SB 50000 python3 /fx/probe.py 127.0.0.1 8080) inet=$(NESTED_WAIT=1 nested $SB 50000 python3 /fx/probe.py 10.9.0.1 80) proxy=$(NESTED_WAIT=1 nested $SB 50000 python3 /fx/probe.py 127.0.0.1 3128)"
echo "set: $(nft list set inet dep_sandbox sandbox_uids | tr -s ' \t\n' ' ')"
echo "identity: $(grep -E '^(user|uid|gid|subuids)=' /etc/dep-firewall/sandbox-identity | tr '\n' ' ')"
echo "everything else drops: $(count 'everything else')"
"""


def test_every_sandbox_uid_is_filtered_and_nothing_else_changes(tmp_path: Path) -> None:
    """A12-F1: install-firewall.sh renders EVERY subordinate range of dep-sandbox into the set (here two ranges),
    and the loaded table treats each of them as the sandbox, IPv4 and IPv6: no loopback, no internet, no DNS, not
    even the proxy (pasta, the primary uid, carries all container traffic). The primary uid keeps exactly its
    policy (proxy and DNS only); uids outside the ranges (just below, between and just above them, another user,
    the verifier) are untouched apart from the proxy, which stays the sandbox's. The realistic path -- a process in
    a user namespace the sandbox uid owns -- is dropped too."""
    out, raw = lifecycle_ns(tmp_path, EGRESS)
    assert out.get("install rc") == "0", raw
    assert f"uid={SB}" in out["identity"] and "subuids=50000-50999 52000-52499" in out["identity"], out
    assert "elements = { 2991, 50000-50999, 52000-52499 }" in out["set"], out["set"]
    assert out[f"uid {SB}"] == ("proxy=open:proxy local=TimeoutError local6=TimeoutError inet=TimeoutError "
                                "inet6=TimeoutError dns=open:dns"), out
    for u in (50000, 50500, 50999, 52000, 52250, 52499):
        assert out[f"uid {u}"] == ("proxy=TimeoutError local=TimeoutError local6=TimeoutError inet=TimeoutError "
                                   "inet6=TimeoutError dns=TimeoutError"), (u, out)
    for u in (49999, 51000, 52500, OTHER, VER):
        assert out[f"uid {u}"] == ("proxy=TimeoutError local=open:local local6=open:local6 inet=open:inet "
                                   "inet6=open:inet6 dns=open:dns"), (u, out)
    assert out["nested 50000"] == "local=TimeoutError inet=TimeoutError proxy=TimeoutError", out
    # Control: the 2.6.12 policy (only the primary uid in the set) lets the same subordinate uids through.
    old, raw = lifecycle_ns(tmp_path / "old", EGRESS, template=nft_template_without_subuids())
    assert old.get("install rc") == "0", raw
    assert old["uid 50000"].startswith("proxy=TimeoutError local=open:local"), old
    assert old["nested 50000"].startswith("local=open:local inet=open:inet"), old


IDENTITY_REFUSALS = r"""good="$(cat /etc/subuid)"
try() { # NAME: install must refuse and load nothing
	"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i.log 2>&1; rc=$?
	echo "case $1: rc=$rc table=$(table) why=$(grep -o 'sandbox identity of dep-sandbox: .*' /fx/i.log | head -1 | cut -c1-160)"
	cp /etc/subuid.good /etc/subuid; cp /etc/subgid.good /etc/subgid; cp /etc/group.good /etc/group
	cp /etc/passwd.good /etc/passwd; cp /etc/nsswitch.conf.good /etc/nsswitch.conf; chmod 0644 /etc/subuid /etc/subgid /etc/group
}
for f in subuid subgid group passwd nsswitch.conf; do cp /etc/$f /etc/$f.good; done
sed -i '/^dep-sandbox:/d' /etc/subuid; try no-range
echo "dep-sandbox:5x000:100" >>/etc/subuid; try malformed
echo "dep-sandbox:50000:0" >>/etc/subuid; try zero-count
echo "dep-sandbox:4294967290:100" >>/etc/subuid; try past-2^32
echo "dep-sandbox:050000:10" >>/etc/subuid; try leading-zero
echo "nobody2:50500:10" >>/etc/subuid; try overlap
echo "dep-sandbox:2900:200" >>/etc/subuid; try contains-own-uid
echo "dep-sandbox:2995:10" >>/etc/subuid; try contains-other-account
echo "subid: sss" >>/etc/nsswitch.conf; try subid-plugin
echo "alias:x:$SB:$SG::/:/usr/sbin/nologin" >>/etc/passwd; try shared-uid
chmod 0666 /etc/subuid; try subuid-writable
# X5: a name NSS resolves to the sandbox uid (an LDAP/sssd alias, not in /etc/passwd) is granted its ranges by
# newuidmap: refused. getent is a stand-in here (files-only NSS cannot express an alias that is not a shared uid).
cp /usr/bin/getent /tmp/getent.real
printf '#!/bin/sh\n[ "$1 $2" = "passwd alias" ] && { echo "alias:x:%s:%s::/:/usr/sbin/nologin"; exit 0; }\nexec /tmp/getent.real "$@"\n' $SB $SG >/tmp/getent
chmod 0755 /tmp/getent; mount --bind /tmp/getent /usr/bin/getent
echo "alias:58000:10" >>/etc/subuid; try nss-alias-owner
echo "alias:58000:10" >>/etc/subgid; try nss-alias-owner-subgid
umount /usr/bin/getent
# A14-F5: /etc/subgid gets the same refusals, against /etc/group and the sandbox's primary gid.
sed -i '/^dep-sandbox:/d' /etc/subgid; try subgid-no-range
echo "dep-sandbox:5x000:100" >>/etc/subgid; try subgid-malformed
echo "nobody2:50500:10" >>/etc/subgid; try subgid-overlap
echo "docker:x:50010:" >>/etc/group; try subgid-contains-local-group
echo "dep-sandbox:2980:20" >>/etc/subgid; try subgid-contains-own-gid
chmod 0666 /etc/subgid; try subgid-writable
chmod 0666 /etc/group; try group-writable
# A numeric owner equal to the sandbox uid is the sandbox's too (newuidmap matches by uid): accepted and filtered.
echo "$SB:53000:10" >>/etc/subuid
echo "$SB:53000:10" >>/etc/subgid
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i.log 2>&1; echo "numeric owner: rc=$? set=$(nft list set inet dep_sandbox sandbox_uids | grep -o 'elements = {[^}]*}')"
echo "recorded subgids: $(sed -n 's/^subgids=//p' /etc/dep-firewall/sandbox-identity)"
"""


def test_install_refuses_every_ambiguous_identity_and_loads_nothing(tmp_path: Path) -> None:
    """A12-F1/A12-F3 fail closed: install-firewall.sh refuses (exit 1) and loads no table for a sandbox without
    a range, a malformed or zero or overflowing or octal-looking range, overlapping ranges, a range containing
    the sandbox's own or another local account's uid, subordinate ids from an NSS plugin, a shared uid, an
    unsafe /etc/subuid. A range keyed by the numeric uid is the sandbox's (newuidmap would grant it) and is
    filtered. (A range owned by another NSS name of the same uid is refused too; with files-only NSS such a name
    is a shared local uid, refused above.)"""
    out, raw = lifecycle_ns(tmp_path, IDENTITY_REFUSALS)
    cases = ["no-range", "malformed", "zero-count", "past-2^32", "leading-zero", "overlap", "contains-own-uid",
             "contains-other-account", "subid-plugin", "shared-uid", "subuid-writable", "nss-alias-owner",
             "nss-alias-owner-subgid", "subgid-no-range", "subgid-malformed", "subgid-overlap",
             "subgid-contains-local-group", "subgid-contains-own-gid", "subgid-writable", "group-writable"]
    for c in cases:
        assert out[f"case {c}"].startswith("rc=1 table=absent why=sandbox identity of dep-sandbox:"), (c, out)
    assert out["numeric owner"] == "rc=0 set=elements = { 2991, 50000-50999, 52000-52499, 53000-53009 }", raw
    assert out["recorded subgids"] == "50000-50999 52000-52499 53000-53009", raw
    assert "resolves to uid 2991 as well" in out["case nss-alias-owner"], raw
    assert "/etc/subgid" in out["case nss-alias-owner-subgid"] and "/etc/subgid" in out["case subgid-overlap"], raw
    assert "local group docker (50010)" in out["case subgid-contains-local-group"], raw


SANDBOX_PROCS = r"""# The sandbox, everywhere a compromised dep-sandbox (or a root-started job) can put a process:
p_libpod=$(spawn user.slice/libpod-aaa.scope/container $SB sleep 600)
p_evil=$(spawn app.slice/evil.scope $SB sleep 600)
p_deep=$(spawn app.slice/a.slice/b.slice/deep.scope $SB sleep 600)
p_init=$(spawn init.scope $SB sleep 600)
p_session=$(spawn $SESSION $SB sleep 600)           # a session scope: outside user@, inside the containment slice
p_sub_nested=$(nested $SB 50500 sleep 600)          # a subordinate uid in a user namespace the sandbox owns, outside the subtree
p_sub_direct=$(spawn - 52100 sleep 600)             # a subordinate uid in the parent namespace (only root can make one)
p_foreign=$(spawn app.slice/helper.scope $OTHER sleep 600)   # another uid placed in the subtree (only root can): the subtree is the sandbox's
p_foreign_session=$(spawn $SESSION $OTHER sleep 600)   # the same in a session scope: the whole slice is the containment cgroup
p_other=$(spawn - $OTHER sleep 600)                 # an unrelated user outside the subtree: must survive
sleep 0.3
echo "before: $(alive $p_libpod $p_evil $p_deep $p_init $p_session $p_sub_nested $p_sub_direct $p_foreign $p_foreign_session | wc -l) populated=$(populated)"
"""


def test_real_cleanup_kills_every_sandbox_uid_everywhere_and_nothing_else(tmp_path: Path) -> None:
    """A12-F2, C18-1: real-mode cleanup kills the sandbox in a container scope, a non-libpod scope, a nested scope,
    init.scope, a session scope (inside the containment slice, outside user@), and OUTSIDE the slice as subordinate
    uids (nested user namespace and parent namespace, which only root can create). Those two are containment
    violations: killed, but the run fails (exit 3, marker kept); the next run, with nothing outside, exits 0. Another
    user's process survives."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + SANDBOX_PROCS + r"""
"$CLEAN" >/fx/c.log 2>&1; echo "cleanup rc: $?"
echo "after: $(alive $p_libpod $p_evil $p_deep $p_init $p_session $p_sub_nested $p_sub_direct $p_foreign $p_foreign_session | wc -l) populated=$(populated)"
echo "other alive: $(alive $p_other | wc -l)"
echo "log: $(tr '\n' ' ' </fx/c.log)"
echo "violations: $(grep -c 'outside the containment cgroup' /fx/c.log)"
"$CLEAN" >/fx/c2.log 2>&1; echo "second cleanup rc: $?"
""")
    assert out["install rc"] == "0", raw
    assert out["before"] == "9 populated=1", raw
    assert out["cleanup rc"] == "3", raw
    assert out["violations"] == "2", raw
    assert out["second cleanup rc"] == "0", raw
    assert out["after"] == "0 populated=0", raw
    assert out["other alive"] == "1", raw


def test_real_cleanup_wins_against_a_forking_migrating_sandbox(tmp_path: Path) -> None:
    """A real race, not a pid listed twice: sandbox processes that keep forking and moving their children between
    cgroups of the subtree (and, where root's chmod lets them, out to the harness's cgroup) while the cleanup runs.
    Nothing may survive. Processes outside the containment cgroup make the run fail (exit 3, C18-1); the next run
    exits 0."""
    scenario = "install_fw\n" + r"""
mkdir -p "$BASE/app.slice/a.scope" "$BASE/app.slice/b.scope"
chmod -R a+rw /sys/fs/cgroup   # the sandbox processes move themselves around (a delegated subtree allows it)
cat >/tmp/hop.sh <<'EOF'
while :; do
	( for c in a b; do echo $BASHPID >"/sys/fs/cgroup/user.slice/user-__SB__.slice/user@__SB__.service/app.slice/$c.scope/cgroup.procs" 2>/dev/null; done
	  echo $BASHPID >/sys/fs/cgroup/harness/cgroup.procs 2>/dev/null; sleep 0.05 ) &
	sleep 0.01
done
EOF
for i in 1 2 3 4; do spawn app.slice/a.scope $SB bash /tmp/hop.sh >/dev/null; spawn - $SB bash /tmp/hop.sh >/dev/null; done
sleep 1
echo "before: $(count_uid $SB)"
"$CLEAN" >/fx/c.log 2>&1; echo "cleanup rc: $?"
sleep 0.5
echo "after: $(count_uid $SB) populated=$(populated)"
"$CLEAN" >/fx/c2.log 2>&1; echo "second cleanup rc: $?"
"""
    out, raw = lifecycle_ns(tmp_path, scenario.replace("__SB__", str(SB)))
    assert out["install rc"] == "0", raw
    assert int(out["before"]) >= 8, raw
    assert out["cleanup rc"] == "3", raw
    assert out["after"] == "0 populated=0", raw
    assert out["second cleanup rc"] == "0", raw


RESPAWNER = r"""# Something outside the sandbox (a root-started job) keeps starting sandbox processes, in and out of the subtree.
( while :; do spawn app.slice/again.scope $SB sleep 600 >/dev/null; spawn $SESSION 50001 sleep 600 >/dev/null; sleep 0.02; done ) &
respawner=$!
sleep 0.3
"""


def test_cleanup_reports_failure_while_sandbox_processes_keep_appearing(tmp_path: Path) -> None:
    """A failed or incomplete cleanup is never reported as success: while new sandbox processes keep appearing,
    the verification still finds them and the exit is 1, naming them. (A cleanup that always reports empty fails
    this test.)"""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + RESPAWNER + r"""
"$CLEAN" >/fx/c.log 2>&1; echo "cleanup rc: $?"
echo "named: $(grep -c 'uids' /fx/c.log)"
kill $respawner
""")
    assert out["install rc"] == "0", raw
    assert out["cleanup rc"] == "1", raw
    assert int(out["named"]) >= 1, raw


IDENTITY_TEARDOWN = r"""install_fw
cp /etc/passwd /etc/passwd.good; cp /etc/nsswitch.conf /etc/nsswitch.conf.good; cp /etc/subuid /etc/subuid.good
cp /etc/dep-firewall/sandbox-identity /tmp/identity.good
restore() { cp /etc/passwd.good /etc/passwd; cp /etc/nsswitch.conf.good /etc/nsswitch.conf; cp /etc/subuid.good /etc/subuid
	rm -f /etc/dep-firewall/sandbox-identity; cp /tmp/identity.good /etc/dep-firewall/sandbox-identity; chmod 0644 /etc/dep-firewall/sandbox-identity; }
case_() { # NAME: a sandbox process in and one out of the subtree, then the cleanup and the firewall removal
	local p q; p=$(spawn app.slice/x.scope $SB sleep 600); q=$(spawn - $SB sleep 600); sleep 0.2
	[ -n "${BREAK_EVENTS:-}" ] && mount --bind /proc/kcore "$SLICE/cgroup.events"
	"$CLEAN" >/fx/c.log 2>&1; c=$?
	"$CLEAN" --remove-firewall >/fx/r.log 2>&1; r=$?
	echo "case $1: cleanup=$c remove=$r table=$(table) killed=$([ -z "$(alive $p $q)" ] && echo yes || echo no)"
	[ -n "${BREAK_EVENTS:-}" ] && umount "$SLICE/cgroup.events"
	kill -9 $p $q 2>/dev/null; restore; "$CLEAN" >/dev/null 2>&1
}
sed -i '/^dep-sandbox:/d' /etc/passwd; case_ missing-account
sed -i 's/^passwd:.*/passwd: nosuchmodule/' /etc/nsswitch.conf; case_ nss-failure
sed -i "s/^uid=.*/uid=0/" /etc/dep-firewall/sandbox-identity; case_ identity-uid-0
echo "garbage" >>/etc/dep-firewall/sandbox-identity; case_ identity-garbage
chmod 0666 /etc/dep-firewall/sandbox-identity; case_ identity-writable
rm /etc/dep-firewall/sandbox-identity; case_ identity-missing
mv /etc/dep-firewall/sandbox-identity /tmp/id.real; ln -s /tmp/id.real /etc/dep-firewall/sandbox-identity; case_ identity-symlink
sed -i "s/^dep-sandbox:x:$SB:/dep-sandbox:x:2994:/" /etc/passwd; echo "intruder:x:$SB:$SG::/:/bin/sh" >>/etc/passwd; case_ uid-reassigned
echo "dep-sandbox:54000:10" >>/etc/subuid; case_ subuid-added
BREAK_EVENTS=1 case_ cgroup-events-unreadable
mount -t tmpfs tmpfs /sys/fs/cgroup
"$CLEAN" --remove-firewall >/fx/r.log 2>&1; echo "case cgroup-root-not-cgroup2: remove=$? table=$(table) why=$(grep -o 'unknown ([^)]*)' /fx/r.log | head -1)"
"""


def test_teardown_never_removes_the_firewall_on_an_unknown_or_changed_identity(tmp_path: Path) -> None:
    """A12-F3: a missing account, an NSS failure, an invalid / writable / missing / symlinked identity file, a
    reassigned uid, a changed subordinate range, an unreadable cgroup.events and a /sys/fs/cgroup that is not
    cgroup v2 all refuse the firewall removal (the table stays) and make the cleanup exit non-zero. Where the
    recorded identity is still the sandbox's (account deleted, NSS down) the cleanup still kills by it; where it
    may now be someone else's (uid reassigned) or is unknown, nothing is killed."""
    out, raw = lifecycle_ns(tmp_path, IDENTITY_TEARDOWN)
    assert out["install rc"] == "0", raw
    expect = {
        "missing-account": ("3", "yes"), "nss-failure": ("3", "yes"),
        "identity-uid-0": ("3", "no"), "identity-garbage": ("3", "no"), "identity-writable": ("3", "no"),
        "identity-missing": ("3", "no"), "identity-symlink": ("3", "no"), "uid-reassigned": ("3", "no"),
        "subuid-added": ("3", "yes"),   # STALE (2.6.15): same account and uid, both range sets are killed
    }
    for name, (cleanup_rc, killed) in expect.items():
        line = out[f"case {name}"]
        assert line.startswith(f"cleanup={cleanup_rc} remove=3 table=present killed={killed}"), (name, line, raw)
    assert out["case cgroup-events-unreadable"].startswith("cleanup=3 remove=3 table=present"), raw
    assert out["case cgroup-root-not-cgroup2"].startswith("remove=3 table=present why=unknown ("), raw


def _verifier(state: str) -> str:
    return f'echo "{state}" >"$STUB_STATE/verifier"\n'


ROLLBACK_EMPTY = "install_fw\n" + r"""
p=$(spawn app.slice/x.scope $SB sleep 600); q=$(spawn $SESSION 50001 sleep 600)
"$ROLLBACK" --yes >/fx/rb.log 2>&1; echo "rollback rc: $?"
echo "table: $(table) unit: $([ -e /etc/systemd/system/dep-sandbox-firewall.service ] && echo present || echo removed) survivors: $(alive $p $q | wc -l)"
systemctl start user@$SB.service; echo "manager start after rollback: $?"
systemctl --user -M dep-sandbox@ is-active dep-podman.service; echo "systemctl -M after rollback: $?"
echo "manager pid: $(cat /fx/state/manager.pid 2>/dev/null || echo none)"
echo "events: $(tr '\n' ' ' </fx/state/events 2>/dev/null)"
"""


def test_rollback_removes_the_table_only_after_the_sandbox_is_gone_and_blocks_resurrection(tmp_path: Path) -> None:
    """Real rollback with sandbox processes in and out of the subtree: they are killed, the table and the boot unit
    go, and afterwards neither a start of user@SUID.service nor `systemctl --user -M dep-sandbox@` (which starts
    the manager, B12-F1) can start the sandbox: its gate refuses without the table."""
    out, raw = lifecycle_ns(tmp_path, ROLLBACK_EMPTY)
    assert out["install rc"] == "0", raw
    assert out["rollback rc"] == "0", raw
    assert out["table"] == "absent unit: removed survivors: 0", raw
    assert out["manager start after rollback"] == "1" and out["systemctl -M after rollback"] == "1", raw
    assert out["manager pid"] == "none", raw
    assert "manager-started" not in out.get("events", ""), raw


def test_rollback_refuses_while_sandbox_processes_keep_appearing(tmp_path: Path) -> None:
    """Populated boundary: the teardown cannot prove the sandbox gone, so rollback fails and the table stays (also
    when every survivor is outside user@SUID.service or has a subordinate uid)."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + RESPAWNER + r"""
"$ROLLBACK" --yes >/fx/rb.log 2>&1; echo "rollback rc: $?"
echo "table: $(table)"
kill $respawner
""")
    assert out["install rc"] == "0", raw
    assert out["rollback rc"] == "1" and out["table"] == "present", raw


@pytest.mark.parametrize(("state", "force", "removed"), [
    ("loaded active running", False, False),
    ("loaded activating start-pre", False, False),
    ("loaded activating auto-restart", False, False),
    ("loaded deactivating stop-post", False, False),
    ("loaded inactive dead", False, True),
    ("loaded failed failed", False, True),
    ("not-found inactive dead", False, True),
    ("loaded activating auto-restart", True, True),   # --force stops it (and cancels the restart) first
])
def test_rollback_and_teardown_respect_every_verifier_state(tmp_path: Path, state: str, force: bool,
                                                            removed: bool) -> None:
    """B12-F2: only an inactive, failed or absent verifier lets the table go; active, activating (start-pre or a
    pending auto-restart) and deactivating refuse, in rollback-firewall.sh and in the unit's own teardown
    (sandbox-cleanup.sh --remove-firewall, which never stops the verifier itself)."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + _verifier(state) + f"""
"$CLEAN" --remove-firewall >/fx/t.log 2>&1; echo "teardown rc: $?"; echo "after teardown: $(table)"
install_fw >/dev/null; {_verifier(state)}
"$ROLLBACK" --yes {"--force" if force else ""} >/fx/rb.log 2>&1; echo "rollback rc: $?"
echo "table: $(table)"
""")
    assert out["install rc"] == "0", raw
    if removed:
        assert out["rollback rc"] == "0" and out["table"] == "absent", raw
    else:
        assert out["rollback rc"] == "1" and out["table"] == "present", raw
    if not force:   # the unit's teardown judges the same states (with --force the stub verifier was running)
        assert out["teardown rc"] == ("0" if removed else "1"), raw
        assert out["after teardown"] == ("absent" if removed else "present"), raw


def test_rollback_refuses_without_an_identity_and_with_unreadable_cgroup_state(tmp_path: Path) -> None:
    """Missing identity file and an unreadable containment cgroup state: rollback refuses, the table stays. A missing
    containment cgroup is no subtree, and the uid sweep still kills the sandbox outside it (a violation: exit 3)."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + r"""
mv /etc/dep-firewall/sandbox-identity /tmp/identity
"$ROLLBACK" --yes >/fx/rb.log 2>&1; echo "no identity: rc=$? table=$(table)"
mv /tmp/identity /etc/dep-firewall/sandbox-identity; install_fw >/dev/null
p=$(spawn app.slice/x.scope $SB sleep 600)
mount --bind /proc/kcore "$SLICE/cgroup.events"
"$ROLLBACK" --yes >/fx/rb.log 2>&1; echo "unreadable cgroup: rc=$? table=$(table)"
umount "$SLICE/cgroup.events"; kill -9 $p
# No containment cgroup at all (the manager never ran): no subtree, never "nothing to kill" -- the uid sweep must
# still find and kill a sandbox process; outside the (absent) slice it is a containment violation.
mount -t tmpfs -o nosuid,mode=0755 tmpfs "/sys/fs/cgroup/user.slice"   # nosuid: a compliant host
q=$(spawn - $SB sleep 600)
"$CLEAN" >/fx/c.log 2>&1; echo "missing cgroup path: rc=$? survivors=$(alive $q | wc -l) table=$(table)"
"$CLEAN" >/fx/c2.log 2>&1; echo "missing cgroup path, rerun: rc=$? table=$(table)"
""")
    assert out["install rc"] == "0", raw
    assert out["no identity"] == "rc=1 table=present", raw
    assert out["unreadable cgroup"] == "rc=1 table=present", raw
    assert out["missing cgroup path"] == "rc=3 survivors=0 table=present", raw
    assert out["missing cgroup path, rerun"] == "rc=0 table=present", raw


SERIAL = "install_fw\n" + r"""
echo 2 >/fx/state/slow-stop   # each teardown's "systemctl stop user@" takes 2 s
p=$(spawn app.slice/x.scope $SB sleep 600)
"$ROLLBACK" --yes >/fx/rb1.log 2>&1 & a=$!
sleep 0.3
"$ROLLBACK" --yes >/fx/rb2.log 2>&1 & b=$!
sleep 0.3
# Meanwhile the user manager is asked to start (logind, a PAM login, systemctl -M) and the verifier starts:
systemctl start user@$SB.service; echo "manager start during teardown: $?"
"$CLEAN" --gate >/fx/gate.log 2>&1; echo "verifier gate during teardown: $?"
wait $a; ra=$?; wait $b; rb=$?
echo "rollbacks: $ra $rb table=$(table) survivors=$(alive $p | wc -l)"
echo "events: $(awk '{print $2}' /fx/state/events | tr '\n' ' ')"
python3 - /fx/state/events <<'PY'
import sys
ev = [l.split() for l in open(sys.argv[1])]
spans, open_ = [], None
for t, what in ev:
    if what == "stop-manager-begin": open_ = float(t)
    if what == "stop-manager-end": spans.append((open_, float(t)))
print("overlap:", any(a2 < b1 for (a1, b1), (a2, b2) in zip(spans, spans[1:])))
PY
"""


def test_teardowns_and_starts_are_serialized_by_the_root_lock(tmp_path: Path) -> None:
    """A12-F4/B12-F1: two concurrent rollbacks, a user-manager start and a verifier start during a teardown. The
    teardowns' critical sections never overlap (the lifecycle lock), the manager start and the verifier gate wait
    for the lock and then refuse (no table), no manager is started, and the table is removed exactly once with
    nothing left running."""
    out, raw = lifecycle_ns(tmp_path, SERIAL)
    assert out["install rc"] == "0", raw
    assert out["manager start during teardown"] == "1", raw
    assert out["verifier gate during teardown"] == "1", raw
    assert out["rollbacks"] == "0 0 table=absent survivors=0", raw   # the second finds the table gone: nothing to do
    assert "manager-started" not in out["events"], raw
    assert out["overlap"] == "False", raw


def test_a_crashed_lock_holder_leaves_the_firewall_in_place_and_the_lock_free(tmp_path: Path) -> None:
    """The teardown is SIGKILLed while it holds the lock (in the middle of stopping the manager): the table is
    still loaded (deletion is the last step), the lock is released with the process, a gate gets it at once but
    refuses, because the kill-pending marker the dead teardown wrote is still there (A14-F1). A verified cleanup
    clears it, the gate passes again, and a new teardown completes."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + r"""
echo 3 >/fx/state/slow-stop
"$CLEAN" --remove-firewall >/fx/t.log 2>&1 & t=$!
for _ in $(seq 50); do grep -q stop-manager-begin /fx/state/events 2>/dev/null && break; sleep 0.1; done
kill -9 $t; wait $t 2>/dev/null
echo "after crash: table=$(table)"
rm -f /fx/state/slow-stop
start=$(date +%s.%N); "$CLEAN" --gate >/fx/g.log 2>&1; g=$?; end=$(date +%s.%N)
echo "gate after crash: rc=$g waited=$(python3 -c "print(round($end - $start))") pending=$(grep -c kill-pending /fx/g.log)"
"$CLEAN" >/dev/null 2>&1; echo "cleanup: rc=$? marker=$([ -e /run/dep-sandbox-kill-pending ] && echo present || echo gone)"
"$CLEAN" --gate >/dev/null 2>&1; echo "gate after cleanup: $?"
"$CLEAN" --remove-firewall >/fx/t2.log 2>&1; echo "second teardown: rc=$? table=$(table)"
""")
    assert out["install rc"] == "0", raw
    assert out["after crash"] == "table=present", raw
    assert out["gate after crash"] == "rc=1 waited=0 pending=1", raw   # the stub's sleep closes the lock fd (9>&-)
    assert out["cleanup"] == "rc=0 marker=gone", raw
    assert out["gate after cleanup"] == "0", raw
    assert out["second teardown"] == "rc=0 table=absent", raw


def test_a_manager_start_during_a_teardown_fails_at_once_and_does_not_fail_the_teardown(tmp_path: Path) -> None:
    """B14-F5: a start of dep-sandbox's user manager arrives after the teardown's cgroup.kill (here: while its
    per-uid kill runs, a window made deterministic by SLOW_SUBUID). The manager gate runs inside
    user@<uid>.service/.control, so a gate that waited for the lock there would keep the subtree populated and fail
    the teardown. It does not wait: the start fails at once, the teardown verifies an empty subtree and exits 0."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + _scripts(stopper=UIDKILL_STOPPER) + r"""
python3 /tmp/stopper /tmp/stop.log 40 watch & w=$!
spawn $SESSION $SB sleep 600 >/dev/null; sleep 0.3
"$CLEAN" >/fx/c.log 2>&1 & c=$!
for _ in $(seq 400); do [ -s /tmp/stop.log ] && break; sleep 0.01; done
start=$(date +%s.%N); systemctl start user@$SB.service >/dev/null 2>&1; st=$?; end=$(date +%s.%N)
wait $c; rc=$?; kill $w 2>/dev/null
echo "start during teardown: rc=$st seconds=$(python3 -c "print(int($end - $start))") in-window=$(grep -c '^uidkill ' /tmp/stop.log | sed 's/^[1-9][0-9]*$/yes/')"
echo "teardown: rc=$rc manager=$(mgr) pending=$([ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no)"
""", subuid=SLOW_SUBUID)
    assert out["install rc"] == "0", raw
    assert out["start during teardown"] == "rc=1 seconds=0 in-window=yes", raw
    assert out["teardown"] == "rc=0 manager=0 pending=no", raw


DIAGNOSTICS = "install_fw\n" + r"""
"$ROLLBACK" --yes >/dev/null 2>&1; echo "rollback rc: $?"
: >/fx/state/systemctl.log
mkdir -p /etc/dep-verifier /run/dep-sandbox; echo "DEP_VERIFIER_RUNTIME=podman" >/etc/dep-verifier/verifier.env
python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind("/run/dep-sandbox/podman.sock")'
timeout 60 "$REPO/infrastructure/security/check-podman-runtime.sh" "$REPO" >/dev/null 2>&1
timeout 60 "$REPO/infrastructure/security/check-testdb-network.sh" >/dev/null 2>&1
timeout 120 "$REPO/infrastructure/security/host-diagnostics.sh" >/dev/null 2>&1
echo "user -M calls: $(grep -c -- '--user' /fx/state/systemctl.log)"
echo "system queries: $(grep -c "is-active --quiet user@$SB.service\|is-active user@$SB.service" /fx/state/systemctl.log)"
echo "manager: $(cat /fx/state/manager.pid 2>/dev/null || echo none)"
"""


def test_diagnostics_after_rollback_never_start_the_sandbox_manager(tmp_path: Path) -> None:
    """B12-F1: after a rollback, check-host's runtime check, the test-database check and host-diagnostics ask the
    system manager whether user@SUID.service runs and, as it does not, never call `systemctl --user -M` (which
    would start it); no manager is started."""
    out, raw = lifecycle_ns(tmp_path, DIAGNOSTICS)
    assert out["install rc"] == "0" and out["rollback rc"] == "0", raw
    assert out["user -M calls"] == "0", raw
    assert int(out["system queries"]) >= 3, raw
    assert out["manager"] == "none", raw


def test_maintenance_lets_only_the_manager_start_and_install_ends_it(tmp_path: Path) -> None:
    """rollback-firewall.sh --maintenance (image updates): the user manager may start without the table, the
    verifier gate still refuses; install-firewall.sh loads the table, kills everything that ran without it and
    ends maintenance, after which the manager starts only through the table again."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + r"""
"$ROLLBACK" --yes --maintenance >/dev/null 2>&1; echo "rollback rc: $?"
systemctl start user@$SB.service; echo "manager start in maintenance: $?"
p=$(spawn app.slice/m.scope 50002 sleep 600)
"$CLEAN" --gate >/dev/null 2>&1; echo "verifier gate in maintenance: $?"
install_fw
echo "after install: marker=$([ -e /run/dep-sandbox-maintenance ] && echo present || echo gone) manager=$(alive "$(cat /fx/state/manager.pid 2>/dev/null)" | wc -l) maintenance-process=$(alive $p | wc -l) table=$(table)"
"$CLEAN" --gate >/dev/null 2>&1; echo "verifier gate after install: $?"
""")
    assert out["rollback rc"] == "0", raw
    assert out["manager start in maintenance"] == "0", raw
    assert out["verifier gate in maintenance"] == "1", raw
    assert out["after install"] == "marker=gone manager=0 maintenance-process=0 table=present", raw
    assert out["verifier gate after install"] == "0", raw


def test_gate_refuses_a_table_that_differs_from_the_installed_rules(tmp_path: Path) -> None:
    """A12-F5: "loaded" is not enough. A table whose uid set lost its subordinate ranges, or that differs in any
    rule from the installed file, makes both gates refuse."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + r"""
"$CLEAN" --gate >/dev/null 2>&1; echo "gate as installed: $?"
nft delete element inet dep_sandbox sandbox_uids '{ 52000-52499 }'
"$CLEAN" --gate >/fx/g.log 2>&1; echo "gate with a range removed: $? $(grep -c 'differs' /fx/g.log)"
nft -f /etc/dep-firewall/dep-sandbox.nft
nft insert rule inet dep_sandbox output meta skuid 50000 accept
"$CLEAN" --gate-manager >/dev/null 2>&1; echo "manager gate with an extra rule: $?"
touch /run/dep-sandbox-maintenance   # a stale marker never excuses a wrong table, only a missing one
"$CLEAN" --gate-manager >/dev/null 2>&1; echo "manager gate with an extra rule and the marker: $?"
# B14-F7 (B12): a changed verdict in a rule that carries a counter is a difference too.
rm -f /run/dep-sandbox-maintenance; nft -f /etc/dep-firewall/dep-sandbox.nft
"$CLEAN" --gate >/dev/null 2>&1; echo "gate restored: $?"
h=$(nft -a list chain inet dep_sandbox output | awk '/comment "everything else"/ {print $NF}')
nft replace rule inet dep_sandbox output handle "$h" meta skuid @sandbox_uids counter accept comment '"everything else"'
"$CLEAN" --gate >/dev/null 2>&1; echo "gate with everything else accepted: $?"
""")
    assert out["gate as installed"] == "0", raw
    assert out["gate with a range removed"].startswith("1 "), raw
    assert out["manager gate with an extra rule"] == "1", raw
    assert out["manager gate with an extra rule and the marker"] == "1", raw
    assert out["gate restored"] == "0", raw
    assert out["gate with everything else accepted"] == "1", raw


def test_lifecycle_namespace_harness_leaves_no_cgroup_behind(tmp_path: Path) -> None:
    """Harness self-check: every throwaway cgroup this process created is gone (cgroups of concurrent runs are
    theirs and are not looked at). A run of its own first, so the check never passes vacuously."""
    if _prerequisites():
        pytest.skip("NOT TESTED here")
    out, raw = lifecycle_ns(tmp_path, 'spawn app.slice/x.scope $SB sleep 600 >/dev/null; echo "ran: yes"\n')
    assert out.get("ran") == "yes", raw
    assert _CREATED, "the harness recorded no cgroup"
    left = [cg for cg in _CREATED if Path(cg).exists()]
    assert not left, left
    assert shutil.which("sudo")


# --- Phase 2.6.15: remediation of the 2.6.14 review ---------------------------------------------------------

ATTACKER = r"""# A compromised sandbox process (A14-F2): SIGSTOPs every other process of its own uid as soon as it sees it,
# records the victim's descriptors, and tries to write into the victim's stdout/stderr.
import os, signal, sys
me, log = os.getpid(), open(sys.argv[1], "a", buffering=1)
seen = set()
while True:
    for e in os.listdir("/proc"):
        if not e.isdigit() or e in seen or int(e) == me:
            continue
        try:
            st = open(f"/proc/{e}/status").read()
            if int(st.split("Uid:\t", 1)[1].split()[0]) != os.getuid() or b"attacker" in open(f"/proc/{e}/cmdline", "rb").read():
                continue
            os.kill(int(e), signal.SIGSTOP)
        except (OSError, IndexError, ValueError):
            continue
        seen.add(e)
        fds = []
        try:
            for fd in sorted(os.listdir(f"/proc/{e}/fd"), key=int):
                fds.append(os.readlink(f"/proc/{e}/fd/{fd}"))
        except OSError:
            pass
        for fd in (1, 2):
            try:
                with open(f"/proc/{e}/fd/{fd}", "w") as w:
                    w.write("INJECTED-BY-SANDBOX\n")
            except OSError:
                pass
        try:
            what = "helper" if b"uidkill" in open(f"/proc/{e}/cmdline", "rb").read() else "other"
        except OSError:
            what = "gone"
        log.write(f"stopped {what} {e} fds={','.join(fds)}\n")
"""

# A root watcher standing in for "some sandbox process stopped the per-uid kill": the moment the forked child of
# the per-uid kill appears (the only process whose command line says uidkill and that leads its own session), it
# SIGSTOPs it ("stop") or only records it ("watch"), and records its descriptors. What the cleanup does about it is
# what is under test, not who stopped it. SLOW_SUBUID adds 200000 uids that are not mapped in the test namespace
# (each setresuid fails with EINVAL, ~0.2 s in all), after every mapped uid: a deterministic window in which the
# child exists, without changing which uids it kills.
UIDKILL_STOPPER = r"""import os, signal, sys, time
log = open(sys.argv[1], "a", buffering=1)
end = time.time() + float(sys.argv[2])
mode = sys.argv[3]
seen = set()
while time.time() < end:
    for e in os.listdir("/proc"):
        if not e.isdigit() or e in seen:
            continue
        try:
            if b"uidkill" not in open(f"/proc/{e}/cmdline", "rb").read():
                continue
            sid = open(f"/proc/{e}/stat").read().rsplit(")", 1)[1].split()[3]
            if sid != e:
                continue
            fds = [os.readlink(f"/proc/{e}/fd/{fd}") for fd in sorted(os.listdir(f"/proc/{e}/fd"), key=int)]
            if fds != ["/dev/null"] * 3:   # still setting up as root, before any sandbox uid could signal it
                continue
            if mode == "stop":
                os.kill(int(e), signal.SIGSTOP)
        except (OSError, IndexError, ValueError):
            continue
        seen.add(e)
        log.write(f"uidkill {e} {mode} fds={','.join(fds)} session={sid} own-pid={e}\n")
"""
SLOW_SUBUID = SUBUID + "dep-sandbox:100000:200000\n"


def without_uid_kill() -> str:
    """Scenario lines (after install_fw, which refuses any cleanup but the checkout's) that replace the installed
    sandbox-cleanup.sh by one whose per-uid kill (step 3) does nothing: what is left is the cgroup.kill and the
    sweep. Used to show what the sweep alone finds, and as the negative control for the per-uid kill."""
    t = (REPO / "infrastructure/security/sandbox-cleanup.sh").read_text()
    head = "uid_kill() {\n"
    assert t.count(head) == 1 and "PY_EOF" not in t
    return _scripts(clean_nouk=t.replace(head, head + "\treturn 0\n")) + 'install -m 0755 /tmp/clean_nouk "$CLEAN"\n'


def _scripts(**files: str) -> str:
    return "".join(f"cat >/tmp/{name} <<'PY_EOF'\n{text}PY_EOF\n" for name, text in files.items())


def test_hostile_sandbox_processes_die_before_anything_runs_as_the_sandbox(tmp_path: Path) -> None:
    """A14-F1/F2: sandbox processes that SIGSTOP every new process of their uid (and would take its stdio) do not
    get to the per-uid kill: the root sweep kills them first, and the per-uid kill signals a uid's processes in the
    same system call that makes it that uid. The cleanup ends in seconds with exit 0, nothing of the sandbox is
    left, nothing was injected into root's output, and the per-uid kill was never stopped."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + _scripts(attacker_a=ATTACKER) + r"""
: >/tmp/att.log; chmod 666 /tmp/att.log
for i in 1 2 3 4; do spawn $SESSION $SB python3 /tmp/attacker_a /tmp/att.log >/dev/null; spawn app.slice/a$i.scope $SB python3 /tmp/attacker_a /tmp/att.log >/dev/null; done
v=$(spawn $SESSION $SB sleep 600); sleep 1
echo "attackers before: $(count_uid $SB)"
start=$(date +%s.%N); timeout -s KILL 60 "$CLEAN" >/fx/c.log 2>&1; rc=$?; end=$(date +%s.%N)
echo "cleanup: rc=$rc seconds=$(python3 -c "print(int($end - $start))") left=$(count_uid $SB)"
echo "injected: $(grep -c INJECTED /fx/c.log)"
echo "helpers stopped by attackers: $(grep -c 'stopped helper' /tmp/att.log) (other processes: $(grep -c 'stopped other' /tmp/att.log))"
""")
    assert out["install rc"] == "0", raw
    assert int(out["attackers before"]) >= 9, raw
    rc, secs, left = (kv.split("=")[1] for kv in out["cleanup"].split())
    assert rc == "0" and int(secs) < 20 and left == "0", raw
    assert out["injected"] == "0", raw
    assert out["helpers stopped by attackers"].startswith("0 "), raw


def test_a_stopped_per_uid_kill_fails_closed_and_reaches_nothing_of_root(tmp_path: Path) -> None:
    """A14-F2 / C16-2: the per-uid kill's child is stopped while it runs (as a sandbox process of the uid it is
    switched to could do) and stays stopped. The cleanup does not wait for it and does not trust a clean snapshot
    after it: the child is killed at once, the root sweep still kills the sandbox, and the exit is 3 with the kill
    left pending. The child had nothing of root's: stdin, stdout and stderr were /dev/null, no other descriptor,
    and it led a session of its own (no controlling terminal of root's). A cleanup killed while its child is
    stopped leaves the marker, both gates refuse, a rerun's verified kill clears it."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + _scripts(stopper=UIDKILL_STOPPER) + r"""
python3 /tmp/stopper /tmp/stop.log 40 stop & w=$!
spawn - $SB sleep 600 >/dev/null; spawn app.slice/x.scope 50001 sleep 600 >/dev/null; sleep 0.5
start=$(date +%s.%N); timeout -s KILL 60 "$CLEAN" >/fx/c.log 2>&1; rc=$?; end=$(date +%s.%N)
kill $w 2>/dev/null
pend() { [ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no; }
echo "cleanup: rc=$rc seconds=$(python3 -c "print(int($end - $start))") left=$(count_uid $SB)/$(count_uid 50001) pending=$(pend)"
echo "child: $(head -1 /tmp/stop.log)"
echo "child alive after: $(alive $(awk '{print $2}' /tmp/stop.log) | wc -l)"
echo "log: $(tr '\n' ' ' </fx/c.log)"
"$CLEAN" >/dev/null 2>&1; echo "cleanup rerun: rc=$? pending=$(pend)"
: >/tmp/stop2.log; python3 /tmp/stopper /tmp/stop2.log 40 stop & w=$!
spawn - $SB sleep 600 >/dev/null
"$CLEAN" >/fx/c2.log 2>&1 & c=$!
for _ in $(seq 400); do [ -s /tmp/stop2.log ] && break; sleep 0.01; done
kill -9 $c; wait $c 2>/dev/null; kill $w 2>/dev/null
echo "interrupted cleanup: child-stopped=$([ -s /tmp/stop2.log ] && echo yes || echo no) pending=$(pend)"
"$CLEAN" --gate >/dev/null 2>&1; g=$?; "$CLEAN" --gate-manager >/dev/null 2>&1; echo "gates after it: gate=$g manager-gate=$?"
"$CLEAN" >/dev/null 2>&1; echo "second rerun: rc=$? pending=$(pend)"
"$CLEAN" --gate >/dev/null 2>&1; echo "gate after rerun: $?"
""", subuid=SLOW_SUBUID)
    assert out["install rc"] == "0", raw
    rc, secs, left, pending = (kv.split("=")[1] for kv in out["cleanup"].split())
    assert rc == "3" and int(secs) < 30 and left == "0/0" and pending == "yes", raw
    assert out["child"].startswith("uidkill "), raw             # the stop path really was exercised
    assert "fds=/dev/null,/dev/null,/dev/null session=" in out["child"], raw
    pid = out["child"].split()[1]
    assert f"session={pid} own-pid={pid}" in out["child"], raw  # setsid: its own session leader
    assert out["child alive after"] == "0", raw
    assert "was stopped" in out["log"] and "the per-uid kill did not complete" in out["log"], raw
    assert out["cleanup rerun"] == "rc=0 pending=no", raw
    assert out["interrupted cleanup"] == "child-stopped=yes pending=yes", raw
    assert out["gates after it"] == "gate=1 manager-gate=1", raw
    assert out["second rerun"] == "rc=0 pending=no", raw
    assert out["gate after rerun"] == "0", raw


C2 = r"""# The sandbox's command-and-control channel: one TCP connection, a beat every 0.3 s, each answered.
import socket, sys, time
log = open(sys.argv[1], "a", buffering=1)
s = socket.create_connection(("10.9.0.1", 7000), timeout=2)
n = 0
while True:
    n += 1
    try:
        s.sendall(f"beat{n}\n".encode())
        log.write("echo:" + s.recv(64).decode().strip() + "\n")
    except OSError as e:
        log.write(f"error {e}\n")
    time.sleep(0.3)
"""

ECHO = r"""import socket, sys, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.9.0.1", 7000)); s.listen()
open(sys.argv[1], "w").close()
def h(c):
    while True:
        d = c.recv(64)
        if not d: return
        c.sendall(d)
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
"""

MAINTENANCE_RESTORE = r"""install_fw
# Another table keeps conntrack running on the host (Docker, ufw), so a flow from maintenance is tracked.
nft -f - <<'NFT'
table inet other_admin {
	chain out {
		type filter hook output priority 0; policy accept;
		ct state invalid counter
	}
}
NFT
"$ROLLBACK" --yes --maintenance >/fx/rb.log 2>&1; echo "rollback: rc=$? table=$(table)"
nsenter --net=/proc/"$(cat /run/peer.pid)"/ns/net python3 /tmp/echo /tmp/echo.ready & for _ in $(seq 50); do [ -e /tmp/echo.ready ] && break; sleep 0.1; done
: >/tmp/c2.log; chmod 666 /tmp/c2.log
c2=$(spawn app.slice/c2.scope $SB python3 /tmp/attacker_c2 /tmp/c2.log); sleep 1   # its name keeps the attackers off it
echo "c2 in maintenance: $(tail -1 /tmp/c2.log)"
for i in 1 2 3; do spawn app.slice/att.scope $SB python3 /tmp/attacker_a /tmp/att.log >/dev/null; done
# install-firewall.sh is interrupted after it loaded the table and before its kill ran (an operator gives up on a
# hung run, a crash, an SSH drop): the stub freezes it at "systemctl start dep-sandbox-firewall", then it is killed.
touch /fx/state/fw-start-hang
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i1.log 2>&1 & i=$!
for _ in $(seq 100); do pgrep -f 'sleep 1001' >/dev/null && break; sleep 0.1; done
kill -9 $i; pkill -9 -f 'sleep 1001'; wait $i 2>/dev/null; rm -f /fx/state/fw-start-hang
echo "after interrupted install: table=$(table) pending=$([ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no) maintenance=$([ -e /run/dep-sandbox-maintenance ] && echo yes || echo no)"
: >/tmp/c2.log; sleep 3
echo "c2 under the table, before any kill: alive=$(alive $c2 | wc -l) last=$(tail -1 /tmp/c2.log)"
echo "not admitted: $(count 'sandbox flow not admitted by this table')"
"$CLEAN" --gate >/dev/null 2>&1; g=$?; "$CLEAN" --gate-manager >/dev/null 2>&1; m=$?; systemctl start user@$SB.service >/dev/null 2>&1; st=$?
echo "gates while incomplete: gate=$g manager-gate=$m manager-start=$st"
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i2.log 2>&1; r=$?
echo "rerun: rc=$r shortcut=$(grep -c 'nothing to do' /fx/i2.log) pending=$([ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no) maintenance=$([ -e /run/dep-sandbox-maintenance ] && echo yes || echo no) sandbox-left=$(count_uid $SB)"
"$CLEAN" --gate >/dev/null 2>&1; echo "gate after rerun: $?"
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i3.log 2>&1; echo "third run: rc=$? $(tail -1 /fx/i3.log)"
"""


def test_a_maintenance_connection_never_survives_an_interrupted_firewall_restore(tmp_path: Path) -> None:
    """A14-F1 end to end: during maintenance the sandbox opens a C2 connection (conntrack tracked by another
    table); install-firewall.sh is killed after loading the table and before its kill. Even then the flow is dead:
    the table does not accept an established sandbox flow it did not admit (ct mark), and counts it. Both gates and
    a manager start refuse while the kill is pending. The rerun does not take the "nothing to do" shortcut: it
    kills the C2 process and the attackers, clears both markers, and only then do the gates pass. A third run is
    the idempotent shortcut."""
    out, raw = lifecycle_ns(tmp_path, _scripts(attacker_c2=C2, echo=ECHO, attacker_a=ATTACKER) + ": >/tmp/att.log; chmod 666 /tmp/att.log\n"
                            + MAINTENANCE_RESTORE)
    assert out["install rc"] == "0", raw
    assert out["rollback"] == "rc=0 table=absent", raw
    assert out["c2 in maintenance"].startswith("echo:beat"), raw
    assert out["after interrupted install"] == "table=present pending=yes maintenance=yes", raw
    assert out["c2 under the table, before any kill"].startswith("alive=1 last=error"), raw
    assert int(out["not admitted"]) > 0, raw
    assert out["gates while incomplete"] == "gate=1 manager-gate=1 manager-start=1", raw
    assert out["rerun"] == "rc=0 shortcut=0 pending=no maintenance=no sandbox-left=0", raw
    assert out["gate after rerun"] == "0", raw
    assert out["third run"] == "rc=0 already installed and active; nothing to do", raw


def test_a_failed_kill_during_install_keeps_both_markers_and_the_gates_closed(tmp_path: Path) -> None:
    """Interrupted cleanup inside install: a root job keeps starting sandbox processes, so install's kill cannot be
    verified. The install fails, the kill-pending and maintenance markers stay, every gate refuses, and repeated
    installs keep refusing (never the shortcut) until the cause is gone; then one rerun completes and clears both."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + r"""
"$ROLLBACK" --yes --maintenance >/dev/null 2>&1
""" + RESPAWNER + r"""
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i1.log 2>&1; echo "install with respawner: rc=$? pending=$([ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no) maintenance=$([ -e /run/dep-sandbox-maintenance ] && echo yes || echo no)"
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i2.log 2>&1; echo "again: rc=$? shortcut=$(grep -c 'nothing to do' /fx/i2.log)"
"$CLEAN" --gate >/dev/null 2>&1; g=$?; "$CLEAN" --gate-manager >/dev/null 2>&1; echo "gates: $g $?"
kill $respawner; wait $respawner 2>/dev/null
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i3.log 2>&1; echo "after the cause is gone: rc=$? shortcut=$(grep -c 'nothing to do' /fx/i3.log) pending=$([ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no) maintenance=$([ -e /run/dep-sandbox-maintenance ] && echo yes || echo no)"
"$CLEAN" --gate >/dev/null 2>&1; echo "gate: $?"
""")
    assert out["install rc"] == "0", raw
    assert out["install with respawner"] == "rc=1 pending=yes maintenance=yes", raw
    assert out["again"] == "rc=1 shortcut=0", raw
    assert out["gates"] == "1 1", raw
    assert out["after the cause is gone"] == "rc=0 shortcut=0 pending=no maintenance=no", raw
    assert out["gate"] == "0", raw


def test_stale_markers_keep_the_gates_closed_until_a_verified_kill(tmp_path: Path) -> None:
    """A stale kill-pending marker (no teardown running) and a stale maintenance marker next to a loaded table
    both make both gates refuse; a verified cleanup clears the pending marker, install-firewall.sh (not its
    shortcut) ends the maintenance marker; then the gates pass."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + r"""
gates() { "$CLEAN" --gate >/dev/null 2>&1; local g=$?; "$CLEAN" --gate-manager >/dev/null 2>&1; echo "$g $?"; }
echo "baseline: $(gates)"
touch /run/dep-sandbox-kill-pending; echo "stale pending: $(gates)"
"$CLEAN" >/dev/null 2>&1; echo "cleanup: rc=$? marker=$([ -e /run/dep-sandbox-kill-pending ] && echo present || echo gone) gates=$(gates)"
touch /run/dep-sandbox-maintenance; echo "stale maintenance with the table: $(gates)"
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i.log 2>&1; echo "install: rc=$? shortcut=$(grep -c 'nothing to do' /fx/i.log) marker=$([ -e /run/dep-sandbox-maintenance ] && echo present || echo gone) gates=$(gates)"
ln -s /tmp/x /run/dep-sandbox-kill-pending; echo "pending as a symlink: $(gates)"
""")
    assert out["install rc"] == "0", raw
    assert out["baseline"] == "0 0", raw
    assert out["stale pending"] == "1 1", raw
    assert out["cleanup"] == "rc=0 marker=gone gates=0 0", raw
    assert out["stale maintenance with the table"] == "1 1", raw
    assert out["install"] == "rc=0 shortcut=0 marker=gone gates=0 0", raw
    assert out["pending as a symlink"] == "1 1", raw


UDP = r"""import socket, sys
if sys.argv[1] == "echo":   # in the peer: answer and record every datagram
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.9.0.1", 9999)); open(sys.argv[2], "w").close()
    while True:
        d, a = s.recvfrom(256); open(sys.argv[3], "a").write(d.decode() + "\n"); s.sendto(d, a)
port, msg, hold = int(sys.argv[2]), sys.argv[3], len(sys.argv) > 4
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.9.0.2", port)); s.settimeout(0.7)
try:
    s.sendto(msg.encode(), ("10.9.0.1", 9999)); print("reply" if s.recv(256) else "none")
except OSError as e:
    print(type(e).__name__)
if hold:
    import time; time.sleep(30)
"""

UDP_REUSE = r"""install_fw
nsenter --net=/proc/"$(cat /run/peer.pid)"/ns/net python3 /tmp/udp echo /tmp/udp.ready /tmp/udp.log & for _ in $(seq 50); do [ -e /tmp/udp.ready ] && break; sleep 0.1; done
chmod 666 /tmp/udp.log
echo "other 40000: $(as $OTHER python3 /tmp/udp send 40000 from-other)"
echo "sandbox reuses 40000: $(as $SB python3 /tmp/udp send 40000 exfil-sandbox)"
echo "subordinate reuses 40000: $(as 50000 python3 /tmp/udp send 40000 exfil-subordinate)"
as $OTHER python3 /tmp/udp send 40010 from-other-held hold >/dev/null & sleep 0.5
echo "sandbox shares a held port: $(as $SB python3 /tmp/udp send 40010 exfil-held)"
echo "sandbox fresh port: $(as $SB python3 /tmp/udp send 41000 exfil-fresh)"
sleep 0.3; echo "peer got: $(sort /tmp/udp.log | tr '\n' ' ')"
echo "not admitted: $(count 'sandbox flow not admitted by this table')"
"""


def template_with_generic_established() -> str:
    """The 2.6.13 policy for established flows: any flow conntrack knows is accepted for a sandbox socket."""
    t = TEMPLATE.read_text()
    old = ("\t\tmeta skuid @sandbox_uids ct state established ct mark and 0x02f00000 == @ADMIT_MARK@ accept\n"
           '\t\tmeta skuid @sandbox_uids ct state established,related counter drop comment "sandbox flow not admitted by this table"\n')
    assert old in t
    return t.replace(old, "\t\tct state established,related accept\n")


def test_a_sandbox_socket_cannot_reuse_another_users_udp_flow(tmp_path: Path) -> None:
    """A14-F3: another user has an answered UDP flow from local port 40000 (and one from 40010 it keeps open). A
    sandbox socket, primary or subordinate uid, binding the same port and sending to the same peer is dropped and
    counted; the other user's flow works. Control: the 2.6.13 rule (any established flow accepted) leaks all
    three."""
    out, raw = lifecycle_ns(tmp_path, _scripts(udp=UDP) + UDP_REUSE)
    assert out["install rc"] == "0", raw
    assert out["other 40000"] == "reply", raw
    for k in ("sandbox reuses 40000", "subordinate reuses 40000", "sandbox shares a held port", "sandbox fresh port"):
        assert out[k] in ("TimeoutError", "PermissionError"), (k, raw)
    assert out["peer got"].split() == ["from-other", "from-other-held"], raw
    assert int(out["not admitted"]) >= 3, raw
    old, raw = lifecycle_ns(tmp_path / "old", _scripts(udp=UDP) + UDP_REUSE, template=template_with_generic_established())
    assert old["install rc"] == "0", raw
    assert "exfil-sandbox" in old["peer got"] and "exfil-subordinate" in old["peer got"] and "exfil-held" in old["peer got"], raw


IDENTITY_GATES = r"""install_fw
serve_peer /tmp/p.ready 10.9.0.1:80:inet
for f in passwd subuid subgid nsswitch.conf; do cp /etc/$f /etc/$f.good; done
cp /etc/dep-firewall/sandbox-identity /tmp/id.good
restore() { for f in passwd subuid subgid nsswitch.conf; do cp /etc/$f.good /etc/$f; done
	rm -f /etc/dep-firewall/sandbox-identity; cp /tmp/id.good /etc/dep-firewall/sandbox-identity; chmod 0644 /etc/dep-firewall/sandbox-identity
	systemctl stop user@$SB.service; rm -f /run/dep-sandbox-kill-pending; }
gates() { # NAME: both gates and a start of the user manager
	"$CLEAN" --gate >/fx/g1.log 2>&1; local g=$?; "$CLEAN" --gate-manager >/fx/g2.log 2>&1; local m=$?
	systemctl start user@$SB.service >/dev/null 2>&1; local st=$?
	echo "case $1: gate=$g manager-gate=$m manager-start=$st manager=$(mgr) why=$(grep -o 'identity is [A-Z]*' /fx/g2.log | head -1)"
	restore
}
gates baseline
echo "dep-sandbox:54000:10" >>/etc/subuid; gates subuid-added
echo "dep-sandbox:54000:10" >>/etc/subgid; gates subgid-added
sed -i '/^dep-sandbox:/d' /etc/passwd; gates missing-account
sed -i 's/^passwd:.*/passwd: nosuchmodule/' /etc/nsswitch.conf; gates nss-failure
sed -i "s/^dep-sandbox:x:$SB:/dep-sandbox:x:2994:/" /etc/passwd; echo "intruder:x:$SB:$SG::/:/bin/sh" >>/etc/passwd; gates uid-reassigned
rm /etc/dep-firewall/sandbox-identity; gates identity-missing
echo garbage >>/etc/dep-firewall/sandbox-identity; gates identity-garbage
chmod 0666 /etc/dep-firewall/sandbox-identity; gates identity-writable
# The new range itself: a process already running as it is killed by the teardown (STALE kills both sets), and
# after install-firewall.sh records the range, it is filtered.
echo "dep-sandbox:54000:10" >>/etc/subuid
p=$(spawn - 54005 sleep 600)
echo "new range before reinstall (root-run probe, unfiltered, why the gates must refuse): $(probe 54005 10.9.0.1 80)"
"$CLEAN" >/fx/c.log 2>&1; echo "stale cleanup: rc=$? new-range-process=$(alive $p | wc -l)"
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i.log 2>&1; echo "reinstall: rc=$?"
echo "new range after reinstall: $(probe 54005 10.9.0.1 80)"
"$CLEAN" --gate >/dev/null 2>&1; echo "gate after reinstall: $?"
# The runbook's order after a deliberate change: install-firewall.sh straight away, no cleanup and no marker
# before it. Its own kill (the identity changed) takes a process already running as the newest range (X22).
echo "dep-sandbox:55000:10" >>/etc/subuid
spawn $SESSION 55005 sleep 600 >/dev/null; sleep 0.3
echo "direct: before=$(count_uid 55005) pending=$([ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no)"
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i2.log 2>&1; echo "direct reinstall: rc=$? left=$(count_uid 55005)"
"""


def test_neither_gate_passes_an_identity_that_is_not_ok(tmp_path: Path) -> None:
    """B14-F1 / X21: with the table loaded exactly as installed, a subordinate uid or gid range added after the
    install (STALE), a deleted account (MISSING), an NSS failure (UNKNOWN), a reassigned uid (MISMATCH) and a
    missing, malformed or writable identity file each make --gate, --gate-manager and a start of the user manager
    refuse. A process already running as the new range is killed by the teardown; after install-firewall.sh records
    the range, the range is filtered and the gates pass again."""
    out, raw = lifecycle_ns(tmp_path, IDENTITY_GATES)
    assert out["install rc"] == "0", raw
    assert out["case baseline"].startswith("gate=0 manager-gate=0 manager-start=0 manager=1"), raw
    for case, state in (("subuid-added", "STALE"), ("subgid-added", "STALE"), ("missing-account", "MISSING"),
                        ("nss-failure", "UNKNOWN"), ("uid-reassigned", "MISMATCH"), ("identity-missing", ""),
                        ("identity-garbage", ""), ("identity-writable", "")):
        line = out[f"case {case}"]
        assert line.startswith("gate=1 manager-gate=1 manager-start=1 manager=0"), (case, raw)
        if state:
            assert line.endswith(f"why=identity is {state}"), (case, raw)
    assert out["new range before reinstall (root-run probe, unfiltered, why the gates must refuse)"] == "open:inet", raw
    assert out["stale cleanup"] == "rc=3 new-range-process=0", raw
    assert out["reinstall"] == "rc=0", raw
    assert out["new range after reinstall"] == "TimeoutError", raw
    assert out["direct"] == "before=1 pending=no", raw
    assert out["direct reinstall"] == "rc=0 left=0", raw
    assert out["gate after reinstall"] == "0", raw


CHECK_HOST_DOORS = r"""install_fw
# Stand-ins for sshd, cron, crontab and at, inside this namespace: overlays on the host's /usr/sbin and /usr/bin
# for tools the host lacks, a bind mount over the ones it has (an overlay cannot copy up a file of an unmapped owner).
for d in sbin bin; do mkdir -p /tmp/ov/$d/up /tmp/ov/$d/wk; mount -t overlay overlay -o lowerdir=/usr/$d,upperdir=/tmp/ov/$d/up,workdir=/tmp/ov/$d/wk /usr/$d; done
mount --bind /fx/systemctl /usr/bin/systemctl   # the overlay hid the stub
printf '#!/bin/sh\n[ "$1" = -T ] && { echo "port 22"; [ -s /etc/fx-denyusers ] && echo "denyusers $(cat /etc/fx-denyusers)"; }\nexit 0\n' >/tmp/sshd
printf '#!/bin/sh\nexit 0\n' >/tmp/true.sh; chmod 0755 /tmp/sshd /tmp/true.sh
stand_in() { if [ -e "$2" ]; then mount --bind "$1" "$2"; else cp "$1" "$2"; fi; }
stand_in /tmp/sshd /usr/sbin/sshd; for t in /usr/sbin/cron /usr/bin/crontab /usr/bin/at; do stand_in /tmp/true.sh $t; done
echo dep-sandbox >/etc/fx-denyusers; echo dep-sandbox >/etc/cron.deny; echo dep-sandbox >/etc/at.deny
printf 'root:*:19000:0:99999:7:::\ndep-sandbox:!:19000:0:99999:7:::\n' >/etc/shadow; chmod 0640 /etc/shadow
mkdir -p /var/spool/cron/crontabs /var/spool/cron/atjobs /etc/cron.d
for f in passwd shadow fx-denyusers cron.deny at.deny; do cp /etc/$f /etc/$f.good; done
DROP=/etc/systemd/system/user@$SB.service.d
cp $DROP/50-dep-sandbox-gate.conf /tmp/gate.good
ROWS="sandbox-login sandbox-ssh sandbox-cron sandbox-at sandbox-manager-gate sandbox-identity kill-pending firewall-gate firewall-stop"
verdicts() { "$REPO/infrastructure/security/check-host.sh" >/fx/ch.out 2>&1
	local r v; for r in $ROWS; do v=$(awk -v r="$r" '{for (i = 2; i <= 3; i++) if ($i == r) print $1}' /fx/ch.out | head -1); printf '%s=%s ' "$r" "${v:-none}"; done; }
restore() { for f in passwd shadow fx-denyusers cron.deny at.deny; do cp /etc/$f.good /etc/$f; done
	rm -f /var/spool/cron/crontabs/* /etc/cron.d/* /run/dep-sandbox-kill-pending $DROP/60-*.conf
	cp /tmp/gate.good $DROP/50-dep-sandbox-gate.conf; cp /tmp/id.good /etc/dep-firewall/sandbox-identity 2>/dev/null; }
cp /etc/dep-firewall/sandbox-identity /tmp/id.good
case_() { echo "case $1: $(verdicts)"; restore; }
case_ baseline
sed -i "s|^dep-sandbox:\(.*\):/usr/sbin/nologin$|dep-sandbox:\1:/bin/bash|" /etc/passwd; case_ login-shell
sed -i 's|^dep-sandbox:!:|dep-sandbox:$6$salt$hash:|' /etc/shadow; case_ login-password
: >/etc/fx-denyusers; case_ ssh-not-denied
: >/etc/cron.deny; case_ cron-not-denied
touch /var/spool/cron/crontabs/dep-sandbox; case_ cron-crontab
echo "* * * * * dep-sandbox /bin/true" >/etc/cron.d/x; case_ cron-d-entry
: >/etc/at.deny; case_ at-not-denied
sed -i 's|^ExecStartPre=+|ExecStartPre=-+|' $DROP/50-dep-sandbox-gate.conf; case_ gate-ignore-failure
sed -i 's|^ExecStartPre=+|ExecStartPre=|' $DROP/50-dep-sandbox-gate.conf; case_ gate-not-privileged
printf '[Service]\nExecStartPre=\nExecStartPre=+/bin/true\n' >$DROP/60-x.conf; case_ gate-reset-by-another-drop-in
printf '[Service]\nExecStartPre=+/bin/true\n' >$DROP/60-x.conf; case_ gate-extra-step
rm /etc/dep-firewall/sandbox-identity; case_ identity-missing
touch /run/dep-sandbox-kill-pending; case_ kill-pending
# Why the exact prefix matters (systemd semantics, honoured by the stub): with '-' the manager starts although the
# gate refuses (no table here).
nft delete table inet dep_sandbox
"$CLEAN" --gate-manager >/dev/null 2>&1; echo "gate without the table: $?"
systemctl start user@$SB.service >/dev/null 2>&1; echo "start with '+': $?"
sed -i 's|^ExecStartPre=+|ExecStartPre=-+|' $DROP/50-dep-sandbox-gate.conf
systemctl start user@$SB.service >/dev/null 2>&1; echo "start with '-+': rc=$? manager=$(mgr)"
"""


def test_check_host_rows_fail_when_a_door_or_the_gate_is_weakened(tmp_path: Path) -> None:
    """X14/X15/X16/X29/X17, B14-F4: the real check-host.sh, in the namespace, against stand-in sshd/cron/at. Baseline:
    every row PASS. Each weakening FAILs exactly its row: a login shell, an unlocked password, sshd not denying the
    sandbox, cron or at not denying it, a crontab or /etc/cron.d entry, a manager gate whose failure is ignored
    (ExecStartPre=-+), not privileged, reset or extended by another drop-in, a missing identity record, an
    unfinished kill. And why the gate row reads the flags: with '-+' a start succeeds although the gate refuses."""
    out, raw = lifecycle_ns(tmp_path, CHECK_HOST_DOORS)
    assert out["install rc"] == "0", raw

    def verdicts(case: str) -> dict[str, str]:
        return dict(kv.split("=") for kv in out[f"case {case}"].split())

    base = verdicts("baseline")
    assert set(base.values()) == {"PASS"}, (base, raw)
    expect = {
        "login-shell": {"sandbox-login"}, "login-password": {"sandbox-login"}, "ssh-not-denied": {"sandbox-ssh"},
        "cron-not-denied": {"sandbox-cron"}, "cron-crontab": {"sandbox-cron"}, "cron-d-entry": {"sandbox-cron"},
        "at-not-denied": {"sandbox-at"}, "gate-ignore-failure": {"sandbox-manager-gate"},
        "gate-not-privileged": {"sandbox-manager-gate"}, "gate-reset-by-another-drop-in": {"sandbox-manager-gate"},
        "gate-extra-step": {"sandbox-manager-gate"}, "identity-missing": {"sandbox-identity", "firewall-gate"},
        "kill-pending": {"kill-pending", "firewall-gate"},
    }
    for case, failing in expect.items():
        v = verdicts(case)
        assert {r for r, verdict in v.items() if verdict != "PASS"} == failing, (case, v, raw)
        assert all(v[r] == "FAIL" for r in failing), (case, v, raw)
    assert out["gate without the table"] == "1", raw
    assert out["start with '+'"] == "1", raw
    assert out["start with '-+'"] == "rc=0 manager=1", raw


ZOMBIE_LEADER = r"""# The main thread exits alone (SYS_exit, not exit_group): the leader is a zombie, a thread keeps running.
import ctypes, threading, time
threading.Thread(target=time.sleep, args=(600,)).start()
time.sleep(0.2)
ctypes.CDLL(None).syscall(60, 0)
"""


def test_a_process_whose_leader_is_a_zombie_is_found_and_killed(tmp_path: Path) -> None:
    """X2 / A14-F8: an unprivileged sandbox process can make its thread-group leader a zombie while a thread runs.
    The sweep looks at every thread: the process is killed (no live thread left) and, being outside the containment
    cgroup, recorded as a violation (exit 3). The per-uid kill is disabled, so only the root sweep can find it (the
    per-uid kill would hide a sweep that judges the leader alone)."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + without_uid_kill() + _scripts(zl=ZOMBIE_LEADER) + r"""
spawn - $SB python3 /tmp/zl >/dev/null; sleep 1; p=$(pgrep -u $SB -x python3)
live() { local n=0 t; for t in /proc/$1/task/*/stat; do [ "$(awk '{print $3}' "$t" 2>/dev/null)" = S ] && n=$((n + 1)); done; echo $n; }
echo "before: leader=$(awk '{print $3}' /proc/$p/stat) live-threads=$(live $p)"
"$CLEAN" >/fx/c.log 2>&1; echo "cleanup: rc=$? live-threads=$(live $p)"
""")
    assert out["install rc"] == "0", raw
    assert out["before"] == "leader=Z live-threads=1", raw
    assert out["cleanup"] == "rc=3 live-threads=0", raw


def test_an_unreadable_proc_entry_is_never_read_as_empty(tmp_path: Path) -> None:
    """B14-F7 (B5): a process whose /proc status cannot be judged (here masked by a bind mount) is "cannot tell":
    the cleanup still kills the sandbox around it but exits 3, the kill stays pending, the firewall removal
    refuses and the table stays."""
    out, raw = lifecycle_ns(tmp_path, "install_fw\n" + r"""
q=$(spawn - $OTHER sleep 600); s1=$(spawn - $SB sleep 600)
echo x >/tmp/blank; mount --bind /tmp/blank /proc/$q/status
"$CLEAN" >/fx/c.log 2>&1; echo "cleanup: rc=$? sandbox-left=$(alive $s1 | wc -l) pending=$([ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no)"
"$CLEAN" --remove-firewall >/fx/r.log 2>&1; echo "remove: rc=$? table=$(table)"
echo "why: $(grep -o 'cannot tell: [^ ]*' /fx/r.log | head -1)"
""")
    assert out["install rc"] == "0", raw
    assert out["cleanup"] == "rc=3 sandbox-left=0 pending=yes", raw
    assert out["remove"] == "rc=3 table=present", raw
    assert out["why"].startswith("cannot tell: /proc/"), raw


NAMESPACED = r"""
p=$(nested $SB 55000 sleep 600); sleep 0.5
echo "before: uid=$(awk '/^Uid:/ {print $2}' /proc/$p/status) alive=$(alive $p | wc -l)"
"$CLEAN" >/fx/c.log 2>&1; echo "cleanup: rc=$? alive=$(alive $p | wc -l)"
"""


def test_a_process_in_a_namespace_the_sandbox_owns_is_killed_whatever_uid_it_maps(tmp_path: Path) -> None:
    """A14-F6: a process in a user namespace dep-sandbox owns, mapped to a uid outside /etc/subuid (as systemd >= 256
    nsresourced would hand out), outside the containment cgroup. The cleanup kills it and fails on the violation
    (exit 3); so does the root sweep alone (per-uid kill disabled), which recognises it by the namespace's owner."""
    for name, prefix in (("real", "install_fw\n"), ("sweep-only", "install_fw\n" + without_uid_kill())):
        out, raw = lifecycle_ns(tmp_path / name, prefix + NAMESPACED)
        assert out["install rc"] == "0", raw
        assert out["before"] == "uid=55000 alive=1", raw
        assert out["cleanup"] == "rc=3 alive=0", raw


def template_with_unscoped_final_drops() -> str:
    """The pre-2.6.15 final drops, which also caught packets without a socket (neighbour discovery)."""
    t = TEMPLATE.read_text()
    for name in ('"host loopback"', '"everything else"'):
        assert f"meta skuid @sandbox_uids counter drop comment {name}" in t
        t = t.replace(f"meta skuid @sandbox_uids counter drop comment {name}", f"counter drop comment {name}")
    return t


NDP = r"""install_fw
serve_peer /tmp/p.ready 10.9.0.1:80:inet [fd00::1]:80:inet6
ip -6 neigh flush dev v0; nsenter --net=/proc/"$(cat /run/peer.pid)"/ns/net ip -6 neigh flush dev v1
ping -6 -c 2 -W 2 fd00::1 >/dev/null 2>&1 && r=ok || r=FAIL
echo "root ping6 with the table: $r neigh=$(ip -6 neigh show fd00::1 dev v0 | awk '{print $NF}')"
echo "other inet6: $(probe $OTHER fd00::1 80 2)"
echo "sandbox inet6: $(probe $SB fd00::1 80) subordinate inet6: $(probe 50000 fd00::1 80) sandbox local6: $(probe $SB ::1 22)"
"""


def test_host_ipv6_neighbour_discovery_works_while_the_sandbox_stays_blocked(tmp_path: Path) -> None:
    """B14-F6: with an empty neighbour cache and the table loaded, root reaches its IPv6 peer (NDP works) and so does
    another user; the sandbox and its subordinate uids stay blocked. Control: with the pre-2.6.15 unscoped final
    drops, neighbour discovery fails for everyone."""
    out, raw = lifecycle_ns(tmp_path, NDP)
    assert out["install rc"] == "0", raw
    assert out["root ping6 with the table"].startswith("ok"), raw
    assert out["other inet6"] == "open:inet6", raw
    assert out["sandbox inet6"] == "TimeoutError subordinate inet6: TimeoutError sandbox local6: TimeoutError", raw
    old, raw = lifecycle_ns(tmp_path / "old", NDP, template=template_with_unscoped_final_drops())
    assert old["root ping6 with the table"].startswith("FAIL"), raw


# ---------------------------------------------------------------------------------------------------------------
# Phase 2.6.17: remediation of review 2.6.16 (C16-1 .. C16-8). Every test below reproduces the attack the review
# showed on 2.6.15; the 2.6.15 behaviour is the control (an equivalent template here, or the 2.6.15 scripts run
# against these tests in the phase report).
# ---------------------------------------------------------------------------------------------------------------

def template_2_6_15() -> str:
    """The 2.6.15 policy: one admission bit and no generation, established AND related accepted on it, no touched
    bit and no socketless drop."""
    t = TEMPLATE.read_text()
    swaps = (
        (("\t\t# Every flow a sandbox socket sends on is touched (see the last rule).\n"
          "\t\tmeta skuid @sandbox_uids ct mark set ct mark or 0x04000000\n\n"), ""),
        ("meta skuid @sandbox_uids ct state established ct mark and 0x02f00000 == @ADMIT_MARK@ accept",
         "meta skuid @sandbox_uids ct state established,related ct mark and 0x02000000 == 0x02000000 accept"),
        (("\n\n\t\t# Socketless packets of a flow a sandbox socket touched and this generation did not admit (A16-F2).\n"
          "\t\tct mark and 0x04000000 == 0x04000000 ct mark and 0x02f00000 != @ADMIT_MARK@ counter drop comment "
          "\"socketless packet of an unadmitted sandbox flow\""), ""),
    )
    for a, b in swaps:
        assert t.count(a) == 1, a
        t = t.replace(a, b)
    t = t.replace("ct mark set ct mark and 0xfd0fffff or @ADMIT_MARK@", "ct mark set ct mark or 0x02000000")
    assert "@ADMIT_MARK@" not in t.split("table inet dep_sandbox {", 1)[1]
    return t


REENTER = r"""import os, socket, sys, time
os.setresuid(int(sys.argv[1]), int(sys.argv[1]), int(sys.argv[1]))
try:
    c = socket.create_connection(("10.9.0.1", 80), timeout=1); r = "open:" + c.recv(16).decode()
except OSError as e:
    r = type(e).__name__
print(r, flush=True)
if len(sys.argv) > 2:
    time.sleep(600)
"""

RANGE_REMOVED = r"""install_fw
serve_peer /tmp/p.ready 10.9.0.1:80:inet
ident() { grep -E '^(subuids|retired_uids)=' /etc/dep-firewall/sandbox-identity | tr '\n' ' '; }
pend() { [ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no; }
# While 52000-52499 is still the sandbox's: a setuid copy of python owned by 52100, made in a namespace the
# sandbox owns (as rootless Podman maps it); a process of the range in that namespace; and one of the range in
# the initial namespace (escaped through such a file, or started by root).
NESTED_WAIT=1 nested $SB 52100 sh -c 'cp /usr/bin/python3 /tmp/py52100 && chmod 4755 /tmp/py52100'
echo "file: $(stat -c '%u %A' /tmp/py52100)"
inns=$(nested $SB 52200 sleep 600); esc=$(spawn - 52300 sleep 600)
echo "before: in-ns=$(alive $inns | wc -l) escaped=$(alive $esc | wc -l) egress-52300=$(probe 52300 10.9.0.1 80)"
# The administrator removes the second range and reinstalls, as the runbook says.
sed -i '/^dep-sandbox:52000:500$/d' /etc/subuid /etc/subgid
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i2.log 2>&1; echo "reinstall: rc=$? $(ident)"
"$CLEAN" --gate >/dev/null 2>&1; echo "gate after reinstall: $?"
echo "after: in-ns=$(alive $inns | wc -l) escaped=$(alive $esc | wc -l) egress-52300=$(probe 52300 10.9.0.1 80)"
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i2b.log 2>&1; echo "reinstall rerun: rc=$?"
"$CLEAN" --gate >/dev/null 2>&1; echo "gate after the rerun: $?"
# /tmp is nosuid (2.6.19, the host requirement): the file the sandbox left cannot be used to re-enter the range.
echo "re-entry through the setuid file: $(as $SB /tmp/py52100 /tmp/re 52100 2>&1 | tail -1)"
"$CLEAN" >/fx/c.log 2>&1; echo "plain cleanup: rc=$? uid-52100-processes=$(count_uid 52100) pending=$(pend)"
# Retiring the range for good: refused while a setuid file of it exists (and nothing changes but the marker,
# which the next good run clears); done once it is gone.
"$INSTALL" --apply --yes --dns 10.9.0.1 --retire-old-ranges >/fx/i3.log 2>&1; echo "retire with the file: rc=$? $(ident) pending=$(pend)"
echo "why: $(grep -o 'setuid/setgid files owned by the ranges being retired' /fx/i3.log | head -1)"
rm -f /tmp/py52100
"$INSTALL" --apply --yes --dns 10.9.0.1 --retire-old-ranges >/fx/i4.log 2>&1; echo "retire without it: rc=$? $(ident) pending=$(pend)"
echo "set: $(nft list set inet dep_sandbox sandbox_uids | tr -d '\n\t ' | grep -o 'elements={[^}]*}')"
"""


def test_a_removed_subordinate_range_stays_killed_and_filtered_until_it_is_retired(tmp_path: Path) -> None:
    """C16-1 / A16-F6: a subordinate range is removed from /etc/subuid and the firewall reinstalled. On 2.6.15 the
    reinstall killed only the new identity: a process of the removed range survived with unrestricted egress, and
    a setuid file the sandbox made earlier let it become that uid again at will. Now the removed range is RETIRED:
    kept in the identity, in the table's uid set and in every kill. The reinstall kills both old-range processes (the
    one outside the containment cgroup is a violation: that run fails closed, the rerun succeeds); on a host that
    meets the setuid requirement the file cannot be used to re-enter (2.6.19). The range leaves only with
    --retire-old-ranges, which refuses while a setuid file of the range exists, even on a nosuid filesystem."""
    out, raw = lifecycle_ns(tmp_path, _scripts(re=REENTER) + RANGE_REMOVED)
    assert out["install rc"] == "0", raw
    assert out["file"] == "52100 -rwsr-xr-x", raw
    assert out["before"] == "in-ns=1 escaped=1 egress-52300=TimeoutError", raw
    assert out["reinstall"].strip() == "rc=1 subuids=50000-50999 retired_uids=52000-52499", raw
    assert out["gate after reinstall"] == "1", raw
    assert out["after"] == "in-ns=0 escaped=0 egress-52300=TimeoutError", raw
    assert out["reinstall rerun"] == "rc=0", raw
    assert out["gate after the rerun"] == "0", raw
    assert out["re-entry through the setuid file"].startswith("PermissionError"), raw
    assert out["plain cleanup"] == "rc=0 uid-52100-processes=0 pending=no", raw
    assert " ".join(out["retire with the file"].split()) == "rc=1 subuids=50000-50999 retired_uids=52000-52499 pending=yes", raw
    assert out["why"] == "setuid/setgid files owned by the ranges being retired", raw
    assert " ".join(out["retire without it"].split()) == "rc=0 subuids=50000-50999 retired_uids= pending=no", raw
    assert "52000" not in out["set"] and "50000-50999" in out["set"], raw


RENUMBERED = r"""install_fw
serve_peer /tmp/p.ready 10.9.0.1:80:inet
old=$(spawn - 50500 sleep 600)
# The administrator moves the sandbox's first range (50000-50999 -> 51000-51999) and reinstalls.
sed -i 's/^dep-sandbox:50000:1000$/dep-sandbox:51000:1000/' /etc/subuid /etc/subgid
"$CLEAN" --gate >/dev/null 2>&1; echo "gate before the reinstall: $?"
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i2.log 2>&1
echo "reinstall: rc=$? $(grep -E '^(subuids|retired_uids)=' /etc/dep-firewall/sandbox-identity | tr '\n' ' ')"
echo "after: old-range-alive=$(alive $old | wc -l) old=$(probe 50500 10.9.0.1 80) new=$(probe 51500 10.9.0.1 80) other=$(probe $OTHER 10.9.0.1 80)"
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i2b.log 2>&1; echo "reinstall rerun: rc=$?"
# A second change: the retired range is kept through it (repeated identity changes accumulate).
sed -i 's/^dep-sandbox:52000:500$/dep-sandbox:53000:500/' /etc/subuid /etc/subgid
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i3.log 2>&1
echo "second reinstall: rc=$? $(grep -E '^retired_uids=' /etc/dep-firewall/sandbox-identity)"
# A retired range given to another account is refused: the sandbox could still be running as it.
sed -i 's/^other:60000:1000$/other:60000:1000\nother:50000:10/' /etc/subuid
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i4.log 2>&1; echo "retired range reassigned: rc=$? why=$(grep -c 'retired' /fx/i4.log)"
"""


def test_every_identity_change_keeps_the_union_of_old_and_new_ranges(tmp_path: Path) -> None:
    """C16-1: a renumbered range. The reinstall kills a process of the old range (outside the containment cgroup: a
    violation, so that run fails closed and the rerun succeeds) and keeps filtering the old range as well as the new
    one; a further change keeps both earlier retired ranges; giving a retired range to another
    account is refused (the identity stays as it is)."""
    out, raw = lifecycle_ns(tmp_path, RENUMBERED)
    assert out["install rc"] == "0", raw
    assert out["gate before the reinstall"] == "1", raw
    assert out["reinstall"].strip() == "rc=1 subuids=51000-51999 52000-52499 retired_uids=50000-50999", raw
    assert out["after"] == "old-range-alive=0 old=TimeoutError new=TimeoutError other=open:inet", raw
    assert out["reinstall rerun"] == "rc=0", raw
    assert out["second reinstall"] == "rc=0 retired_uids=50000-50999 52000-52499", raw
    rc, why = (kv.split("=")[1] for kv in out["retired range reassigned"].split())
    assert rc != "0" and int(why) >= 1, raw


INTERRUPTED_TRANSITION = r"""install_fw
serve_peer /tmp/p.ready 10.9.0.1:80:inet
pend() { [ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no; }
ident() { grep -E '^(subuids|retired_uids)=' /etc/dep-firewall/sandbox-identity | tr '\n' ' '; }
gates() { "$CLEAN" --gate >/dev/null 2>&1; local g=$?; "$CLEAN" --gate-manager >/dev/null 2>&1; echo "gate=$g manager-gate=$?"; }
L=""
cp /etc/subuid /etc/subuid.full
step() { # NAME: from the full identity, remove the second range, run the reinstall, kill it at that point,
	# show the state, then let a plain rerun finish it
	local esc i
	cp /etc/subuid.full /etc/subuid; cp /etc/subuid.full /etc/subgid
	"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/full-$1.log 2>&1 || echo "restore before $1: failed"
	sed -i '/^dep-sandbox:52000:500$/d' /etc/subuid /etc/subgid
	case "$1" in
	lock-wait) flock -o -x /run/dep-sandbox-lifecycle.lock sleep 600 & L=$!; sleep 0.3 ;;
	loaded) touch /fx/state/reload-hang ;;
	unit-start) touch /fx/state/fw-start-hang ;;
	esac
	esc=$(spawn $SESSION 52300 sleep 600)
	"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i-$1.log 2>&1 & i=$!
	case "$1" in
	lock-wait) for _ in $(seq 100); do [ -e /run/dep-sandbox-kill-pending ] && break; sleep 0.05; done; sleep 0.5 ;;
	loaded) for _ in $(seq 100); do pgrep -f 'sleep 1002' >/dev/null && break; sleep 0.1; done ;;
	unit-start) for _ in $(seq 100); do pgrep -f 'sleep 1001' >/dev/null && break; sleep 0.1; done ;;
	esac
	kill -9 $i; pkill -9 -f 'sleep 100[12]'; wait $i 2>/dev/null; [ -z "$L" ] || { kill $L; wait $L 2>/dev/null; L=""; }
	echo "killed at $1: pending=$(pend) $(gates) escaped-alive=$(alive $esc | wc -l) egress-52300=$(probe 52300 10.9.0.1 80) $(ident)"
	rm -f /fx/state/reload-hang /fx/state/fw-start-hang
	"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/r-$1.log 2>&1
	echo "rerun after $1: rc=$? shortcut=$(grep -c 'nothing to do' /fx/r-$1.log) pending=$(pend) $(gates) escaped-alive=$(alive $esc | wc -l)"
	kill -9 $esc 2>/dev/null
}
step lock-wait
step loaded
step unit-start
"""


def test_an_identity_transition_killed_at_any_step_stays_closed_and_a_rerun_completes_it(tmp_path: Path) -> None:
    """C16-1 / C16-7: the reinstall after a range removal is killed while it waits for the lifecycle lock, after it
    loaded the table and after it wrote the unit. At every point the kill-pending marker exists, both gates refuse,
    the old range stays filtered (before the new table: by the old identity; after it: as retired); a plain rerun
    never takes the "nothing to do" shortcut, kills the old-range process and opens the gates."""
    out, raw = lifecycle_ns(tmp_path, INTERRUPTED_TRANSITION, timeout=300)
    assert out["install rc"] == "0", raw
    for step in ("lock-wait", "loaded", "unit-start"):
        killed = out[f"killed at {step}"]
        assert killed.startswith("pending=yes gate=1 manager-gate=1 "), (step, raw)
        assert "egress-52300=TimeoutError" in killed, (step, raw)
        assert out[f"rerun after {step}"] == "rc=0 shortcut=0 pending=no gate=0 manager-gate=0 escaped-alive=0", (step, raw)
    assert out["killed at lock-wait"].endswith("subuids=50000-50999 52000-52499 retired_uids= "), raw
    assert out["killed at loaded"].endswith("subuids=50000-50999 retired_uids=52000-52499 "), raw


HOP_C = r"""#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
/* Changes its pid on every iteration (fork, parent exits); every 512 hops it writes the count to /tmp/hop.beat.
   With an argument it also sends SIGSTOP to every other process of its uid on each hop. */
int main(int argc, char **argv) { unsigned long n = 0; char b[32]; int stop = argc > 1;
  for (;;) { pid_t p = fork(); if (p > 0) _exit(0); if (p < 0) { usleep(1000); continue; }
    if (stop) kill(-1, SIGSTOP);
    if ((++n & 511) == 0) { int fd = open("/tmp/hop.beat", O_WRONLY | O_TRUNC); if (fd >= 0) { write(fd, b, snprintf(b, sizeof b, "%lu\n", n)); close(fd); } } } }
"""

HOP = r"""install_fw
gcc -O2 -o /tmp/hop /tmp/hop.c && chmod 755 /tmp/hop || echo "gcc: failed"
: >/tmp/hop.beat; chmod 666 /tmp/hop.beat
beating() { local a b; a=$(cat /tmp/hop.beat); sleep 0.5; b=$(cat /tmp/hop.beat); [ -n "$b" ] && [ "$a" != "$b" ] && echo yes || echo no; }
pend() { [ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no; }
for round in 1 2 3; do
	: >/tmp/hop.beat; spawn - $HOPUID /tmp/hop $HOPARG >/dev/null; sleep 0.7
	b=$(beating)
	start=$(date +%s.%N); timeout -s KILL 90 "$CLEAN" >/fx/c$round.log 2>&1; rc=$?; end=$(date +%s.%N)
	echo "round $round: before=$b rc=$rc seconds=$(python3 -c "print(int($end - $start))") after=$(beating) pending=$(pend)"
	[ "$rc" = 0 ] || "$CLEAN" >/dev/null 2>&1   # a refused cleanup is retried, as the verifier's next stop would
done
"""


@pytest.mark.parametrize("uid,arg", [(SB, ""), (50000, ""), (SB, "stop"), (50000, "stop")],
                         ids=["primary", "subordinate", "primary-sigstop", "subordinate-sigstop"])
def test_a_process_that_changes_its_pid_on_every_fork_never_survives_a_successful_cleanup(
        tmp_path: Path, uid: int, arg: str) -> None:
    """C16-2 / A16-F7: a process outside user@SUID.service that forks and exits on every iteration (a new pid each
    time), also one that SIGSTOPs every other process of its uid on each hop (the per-uid kill's child included).
    On 2.6.15 such a process survived cleanups that exited 0 and cleared the marker (the review: 4/8 subordinate,
    2/6 primary with SIGSTOP; 8/8 with the kill(-1) helper removed). Now, in three rounds each: exit 0 only with the
    process dead and the marker gone; any other exit keeps the marker; every run is bounded."""
    out, raw = lifecycle_ns(tmp_path, f"HOPUID={uid}\nHOPARG={arg}\n" + _scripts(**{"hop.c": HOP_C}) + HOP, timeout=400)
    assert out["install rc"] == "0", raw
    assert "gcc" not in out, raw
    for r in (1, 2, 3):
        f = dict(kv.split("=") for kv in out[f"round {r}"].split())
        assert f["before"] == "yes", raw
        assert int(f["seconds"]) < 60, raw
        if f["rc"] == "0":
            assert f["after"] == "no" and f["pending"] == "no", raw
        else:
            assert f["pending"] == "yes", raw


HOP_ROLLBACK = r"""install_fw
gcc -O2 -o /tmp/hop /tmp/hop.c && chmod 755 /tmp/hop || echo "gcc: failed"
: >/tmp/hop.beat; chmod 666 /tmp/hop.beat
serve_peer /tmp/p.ready 10.9.0.1:80:inet
beating() { local a b; a=$(cat /tmp/hop.beat); sleep 0.5; b=$(cat /tmp/hop.beat); [ -n "$b" ] && [ "$a" != "$b" ] && echo yes || echo no; }
for round in 1 2 3; do
	install_fw >/dev/null; : >/tmp/hop.beat
	spawn - $HOPUID /tmp/hop >/dev/null; sleep 0.7
	b=$(beating)
	"$ROLLBACK" --yes >/fx/rb$round.log 2>&1; rc=$?
	echo "round $round: before=$b rc=$rc table=$(table) after=$(beating)"
	pkill -9 -f /tmp/hop; sleep 0.2
done
"""


@pytest.mark.parametrize("uid", [SB, 50000], ids=["primary", "subordinate"])
def test_rollback_never_removes_the_table_while_a_pid_changing_process_lives(tmp_path: Path, uid: int) -> None:
    """C16-2 / A16-F7: rollback during process churn. On 2.6.15 a subordinate-uid hopper survived 5/8 rollbacks
    that deleted the table. Now, in three rounds: the table is gone only with the process dead; while it lives the
    table stays."""
    out, raw = lifecycle_ns(tmp_path, f"HOPUID={uid}\n" + _scripts(**{"hop.c": HOP_C}) + HOP_ROLLBACK, timeout=400)
    assert out["install rc"] == "0", raw
    for r in (1, 2, 3):
        f = dict(kv.split("=") for kv in out[f"round {r}"].split())
        assert f["before"] == "yes", raw
        if f["table"] == "absent":
            assert f["rc"] == "0" and f["after"] == "no", raw
        else:
            assert f["rc"] != "0", raw


ORPHAN_CLIENT = r"""import os, socket, sys, time
port, go, written = (int(sys.argv[1]), sys.argv[2], sys.argv[3]) if len(sys.argv) > 3 else (7100, "/tmp/go1", "/tmp/written")
s = socket.create_connection(("10.9.0.1", port), timeout=5)
s.sendall(b"PRE-TABLE\n")
while not os.path.exists(go):
    time.sleep(0.05)
s.setblocking(False)
try:
    s.send(b"POST-TABLE-SECRET\n" * 200)
except BlockingIOError:
    pass
open(written, "w").close()
time.sleep(600)
"""

ORPHAN_SINK = r"""import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.9.0.1", int(sys.argv[3]) if len(sys.argv) > 3 else 7100)); s.listen()
open(sys.argv[1], "w").close()
c, _ = s.accept()
with open(sys.argv[2], "ab", buffering=0) as log:
    while True:
        d = c.recv(65536)
        if not d:
            log.write(b"EOF\n"); break
        log.write(d)
"""

ORPHAN = r"""install_fw
cp /etc/dep-firewall/dep-sandbox.nft /tmp/rules.nft
nft -f - <<'NFT'
table inet other_admin {
	chain out {
		type filter hook output priority 0; policy accept;
		ct state invalid counter
	}
}
NFT
"$ROLLBACK" --yes --maintenance >/fx/rb.log 2>&1; echo "rollback: rc=$? table=$(table)"
: >/tmp/rx.log; chmod 666 /tmp/rx.log
nsenter --net=/proc/"$(cat /run/peer.pid)"/ns/net python3 /tmp/sink /tmp/sink.ready /tmp/rx.log & for _ in $(seq 50); do [ -e /tmp/sink.ready ] && break; sleep 0.1; done
c=$(spawn - $SB python3 /tmp/client); sleep 1
echo "maintenance: pre=$(grep -c PRE-TABLE /tmp/rx.log)"
nft -f /tmp/rules.nft; echo "table reloaded: $(table)"
touch /tmp/go1; for _ in $(seq 50); do [ -e /tmp/written ] && break; sleep 0.1; done; sleep 2
echo "with the socket open: post=$(grep -c POST-TABLE /tmp/rx.log)"
pkill -9 -f /tmp/client; sleep 13
echo "after the process is killed: post=$(grep -c POST-TABLE /tmp/rx.log) socketless-drops=$(count 'socketless packet of an unadmitted sandbox flow')"
# Control on the same table: another user's orphaned data (held back by another table while its socket lived)
# still leaves once that table lets it: the socketless drop takes only flows a sandbox socket touched.
: >/tmp/rx2.log; chmod 666 /tmp/rx2.log
nsenter --net=/proc/"$(cat /run/peer.pid)"/ns/net python3 /tmp/sink /tmp/sink2.ready /tmp/rx2.log 7101 & for _ in $(seq 50); do [ -e /tmp/sink2.ready ] && break; sleep 0.1; done
spawn - $OTHER python3 /tmp/client 7101 /tmp/go2 /tmp/written2 >/dev/null; sleep 1
nft add rule inet other_admin out tcp dport 7101 counter drop
touch /tmp/go2; for _ in $(seq 50); do [ -e /tmp/written2 ] && break; sleep 0.1; done; sleep 1
pkill -9 -f '/tmp/client 7101'; sleep 0.5
nft flush chain inet other_admin out; sleep 8
echo "another user's orphaned data: post=$(grep -c POST-TABLE /tmp/rx2.log)"
"""


def test_orphaned_data_of_a_killed_sandbox_connection_never_leaves(tmp_path: Path) -> None:
    """C16-3 / A16-F2: a connection opened during maintenance (another table keeps conntrack running), data
    written after the table is back, then the process is killed. While the socket exists the data is dropped
    (not admitted); once the socket is orphaned its retransmissions carry no socket, so no skuid rule sees them.
    The touched bit drops them anyway: nothing gets out. Control (the 2.6.15 policy): they get out."""
    out, raw = lifecycle_ns(tmp_path, _scripts(client=ORPHAN_CLIENT, sink=ORPHAN_SINK) + ORPHAN)
    assert out["install rc"] == "0", raw
    assert out["maintenance"] == "pre=1", raw
    assert out["with the socket open"] == "post=0", raw
    post, drops = (kv.split("=")[1] for kv in out["after the process is killed"].split())
    assert post == "0" and int(drops) > 0, raw
    assert out["another user's orphaned data"] != "post=0", raw
    old, raw = lifecycle_ns(tmp_path / "old", _scripts(client=ORPHAN_CLIENT, sink=ORPHAN_SINK) + ORPHAN,
                            template=template_2_6_15())
    assert old["with the socket open"] == "post=0", raw
    assert old["after the process is killed"].split()[0] != "post=0", raw


UDP_BEAT = r"""import socket, sys, time
port, dst, log = int(sys.argv[1]), sys.argv[2], open(sys.argv[3], "a", buffering=1)
once = len(sys.argv) > 4
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.9.0.2", port)); s.settimeout(0.7)
n = 0
while True:
    n += 1
    try:
        s.sendto(f"beat{n}".encode(), (dst, 53)); log.write("reply:" + s.recv(64).decode() + "\n")
    except OSError as e:
        log.write(type(e).__name__ + "\n")
    if once:
        break
    time.sleep(0.3)
"""

TCP_BEAT = r"""import socket, sys, time
log = open(sys.argv[2], "a", buffering=1)
s = socket.create_connection((sys.argv[1], 53), timeout=2)
n = 0
while True:
    n += 1
    try:
        s.sendall(f"beat{n}".encode()); log.write("echo:" + s.recv(64).decode() + "\n")
    except OSError as e:
        log.write(f"error {e}\n")
    time.sleep(0.3)
"""

DNS_ECHO = r"""import socket, sys, threading
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 53))
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("0.0.0.0", 53)); t.listen()
open(sys.argv[1], "w").close()
def tcp():
    while True:
        c, _ = t.accept()
        def h(c=c):
            while True:
                d = c.recv(64)
                if not d: return
                c.sendall(d)
        threading.Thread(target=h, daemon=True).start()
threading.Thread(target=tcp, daemon=True).start()
while True:
    d, a = u.recvfrom(64); u.sendto(d, a)
"""

RESOLVER_CHANGE = r"""install_fw
nsenter --net=/proc/"$(cat /run/peer.pid)"/ns/net ip addr add 10.9.0.3/24 dev v1
nsenter --net=/proc/"$(cat /run/peer.pid)"/ns/net python3 /tmp/dns /tmp/dns.ready & for _ in $(seq 50); do [ -e /tmp/dns.ready ] && break; sleep 0.1; done
: >/tmp/u.log; : >/tmp/t.log; chmod 666 /tmp/u.log /tmp/t.log
u=$(spawn app.slice/u.scope $SB python3 /tmp/ubeat 45053 10.9.0.1 /tmp/u.log); t=$(spawn app.slice/t.scope $SB python3 /tmp/tbeat 10.9.0.1 /tmp/t.log); sleep 1.5
echo "before: udp=$(tail -1 /tmp/u.log) tcp=$(tail -1 /tmp/t.log)"
gen0=$(cat /etc/dep-firewall/admit-generation)
"$INSTALL" --apply --yes --dns 10.9.0.3 >/fx/i2.log 2>&1; echo "reinstall with another resolver: rc=$? generation=$gen0->$(cat /etc/dep-firewall/admit-generation)"
echo "old flows: alive=$(alive $u $t | wc -l)"
: >/tmp/f.log; chmod 666 /tmp/f.log; as $SB python3 /tmp/ubeat 46000 10.9.0.3 /tmp/f.log once
echo "new resolver: $(tail -1 /tmp/f.log)"
: >/tmp/g.log; chmod 666 /tmp/g.log; as $SB python3 /tmp/ubeat 46001 10.9.0.1 /tmp/g.log once
echo "removed resolver, fresh socket: $(tail -1 /tmp/g.log)"
# An old UDP conntrack entry admitted under the previous generation, reused by a new process on its port.
: >/tmp/r.log; chmod 666 /tmp/r.log; as $SB python3 /tmp/ubeat 45053 10.9.0.1 /tmp/r.log once
echo "port reuse of an old admitted flow: $(tail -1 /tmp/r.log)"
: >/tmp/s.log; chmod 666 /tmp/s.log; as 50000 python3 /tmp/ubeat 45053 10.9.0.1 /tmp/s.log once
echo "same, subordinate uid: $(tail -1 /tmp/s.log)"
"""


def test_flows_admitted_under_a_previous_policy_are_not_admitted_after_a_reinstall(tmp_path: Path) -> None:
    """C16-5 / A16-F3: a reinstall that only changes the resolvers. Every apply kills (the old flows' processes are
    gone) and increments the admission generation, so an old conntrack entry admitted under the previous policy
    no longer counts: a new process reusing an old UDP flow's port to the removed resolver is dropped (primary and
    subordinate uid), the new resolver works. On 2.6.15 the reinstall killed nothing and the old flows (TCP and
    UDP) and the reused port kept reaching the removed resolver."""
    out, raw = lifecycle_ns(tmp_path, _scripts(ubeat=UDP_BEAT, tbeat=TCP_BEAT, dns=DNS_ECHO) + RESOLVER_CHANGE)
    assert out["install rc"] == "0", raw
    assert out["before"].startswith("udp=reply:beat") and "tcp=echo:beat" in out["before"], raw
    rc, gen = out["reinstall with another resolver"].split()
    assert rc == "rc=0", raw
    a, b = gen.split("=")[1].split("->")
    assert int(b) == (int(a) + 1) % 16, raw
    assert out["old flows"] == "alive=0", raw
    assert out["new resolver"].startswith("reply:"), raw
    assert out["removed resolver, fresh socket"] in ("TimeoutError", "PermissionError"), raw
    assert out["port reuse of an old admitted flow"] in ("TimeoutError", "PermissionError"), raw
    assert out["same, subordinate uid"] in ("TimeoutError", "PermissionError"), raw


GEN_ONLY = r"""install_fw
nsenter --net=/proc/"$(cat /run/peer.pid)"/ns/net python3 /tmp/dns /tmp/dns.ready & for _ in $(seq 50); do [ -e /tmp/dns.ready ] && break; sleep 0.1; done
: >/tmp/u.log; chmod 666 /tmp/u.log; as $SB python3 /tmp/ubeat 45053 10.9.0.1 /tmp/u.log once
echo "admitted: $(tail -1 /tmp/u.log)"
# Only the generation changes (same rules otherwise): the table is reloaded with the next one, no process is
# killed, and the entry admitted under the old generation no longer is.
sed "s/@ADMIT_MARK@/$(printf '0x%08x' $(( 0x02000000 | ((GEN + 1) % 16) << 20 )))/g" /tmp/tpl >/tmp/next.nft
: >/tmp/r.log; chmod 666 /tmp/r.log; as $SB python3 /tmp/ubeat 45053 10.9.0.1 /tmp/r.log once
echo "same generation, port reused: $(tail -1 /tmp/r.log)"
nft -f /tmp/next.nft
: >/tmp/s.log; chmod 666 /tmp/s.log; as $SB python3 /tmp/ubeat 45053 10.9.0.1 /tmp/s.log once
echo "next generation, port reused: $(tail -1 /tmp/s.log) dropped=$(count 'sandbox flow not admitted by this table')"
: >/tmp/n.log; chmod 666 /tmp/n.log; as $SB python3 /tmp/ubeat 45054 10.9.0.1 /tmp/n.log once
echo "next generation, new flow: $(tail -1 /tmp/n.log)"
"""


def test_the_admission_generation_alone_revokes_old_flows(tmp_path: Path) -> None:
    """C16-5: what the generation does by itself (the per-apply kill excluded): an admitted UDP entry is reusable
    within its generation (a sandbox principal reusing its own flow), not after the table is reloaded with the
    next generation; a new flow to an allowed resolver is admitted under the new one."""
    scen = (r"""GEN=$(cat /etc/dep-firewall/admit-generation 2>/dev/null)""" + "\n")
    out, raw = lifecycle_ns(tmp_path, _scripts(ubeat=UDP_BEAT, dns=DNS_ECHO) + GEN_ONLY.replace(
        "install_fw\n", "install_fw\n" + scen + "cp /etc/dep-firewall/dep-sandbox.nft /tmp/cur.nft\n"
        "python3 - <<'PY'\nimport re\nt = open('/tmp/cur.nft').read()\n"
        "m = re.search(r'ct mark and 0x02f00000 == (0x[0-9a-f]+)', t).group(1)\n"
        "open('/tmp/tpl', 'w').write(t.replace(m, '@ADMIT_MARK@'))\nPY\n", 1))
    assert out["install rc"] == "0", raw
    assert out["admitted"].startswith("reply:"), raw
    assert out["same generation, port reused"].startswith("reply:"), raw
    first, dropped = out["next generation, port reused"].split(" dropped=")
    assert first in ("TimeoutError", "PermissionError") and int(dropped) > 0, raw
    assert out["next generation, new flow"].startswith("reply:"), raw


CLEANUP_LOCK_WAIT = r"""install_fw
pend() { [ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no; }
gates() { "$CLEAN" --gate >/dev/null 2>&1; local g=$?; "$CLEAN" --gate-manager >/dev/null 2>&1; echo "gate=$g manager-gate=$?"; }
s=$(spawn $SESSION $SB sleep 600)
# Another teardown holds the lifecycle lock; the verifier's cleanup waits for it and is killed while waiting (as
# systemd's stop timeout would).
flock -o -x /run/dep-sandbox-lifecycle.lock sleep 600 & L=$!; sleep 0.3
"$CLEAN" >/fx/c1.log 2>&1 & c=$!
for _ in $(seq 100); do [ -e /run/dep-sandbox-kill-pending ] && break; sleep 0.05; done; sleep 0.3
kill -9 $c; wait $c 2>/dev/null; kill $L; wait $L 2>/dev/null
echo "cleanup killed in the lock wait: pending=$(pend) $(gates) sandbox-alive=$(alive $s | wc -l)"
"$CLEAN" >/fx/c2.log 2>&1; echo "next cleanup: rc=$? pending=$(pend) $(gates) sandbox-alive=$(alive $s | wc -l)"
# A marker written by another run (an install starting) while a cleanup works is not the cleanup's to remove:
# it is written while the cleanup's per-uid kill runs (SLOW_SUBUID makes that window deterministic).
python3 /tmp/stopper /tmp/w.log 60 watch & w=$!
"$CLEAN" >/fx/c3.log 2>&1 & c=$!
for _ in $(seq 400); do [ -s /tmp/w.log ] && break; sleep 0.01; done
touch /run/dep-sandbox-kill-pending
wait $c; rc=$?; kill $w 2>/dev/null
echo "cleanup while another run marked: rc=$rc in-window=$([ -s /tmp/w.log ] && echo yes || echo no) pending=$(pend)"
"""


def test_a_cleanup_killed_while_it_waits_for_the_lock_leaves_the_kill_pending(tmp_path: Path) -> None:
    """C16-6 / B16-F2: the cleanup marks the kill pending BEFORE it waits for the lifecycle lock. Killed in that wait
    (systemd's stop timeout), it leaves the marker: both gates refuse and the sandbox process it never reached is
    killed by the next cleanup. On 2.6.15 the marker came after the wait, so nothing was left. And a cleanup does not
    remove a marker another run wrote while it worked (its mtime changed)."""
    out, raw = lifecycle_ns(tmp_path, _scripts(stopper=UIDKILL_STOPPER) + CLEANUP_LOCK_WAIT, subuid=SLOW_SUBUID)
    assert out["install rc"] == "0", raw
    assert out["cleanup killed in the lock wait"] == "pending=yes gate=1 manager-gate=1 sandbox-alive=1", raw
    assert out["next cleanup"] == "rc=0 pending=no gate=0 manager-gate=0 sandbox-alive=0", raw
    assert out["cleanup while another run marked"] == "rc=0 in-window=yes pending=yes", raw


SHORTCUT_REPAIR = r"""install_fw
# install-firewall.sh died after writing a changed rules file and before loading it (2.6.15 wrote no marker
# first): the file says resolver 10.9.0.3, the live table still 10.9.0.1, no marker.
sed -i 's/10\.9\.0\.1/10.9.0.3/g' /etc/dep-firewall/dep-sandbox.nft
rm -f /run/dep-sandbox-kill-pending /run/dep-sandbox-maintenance
"$CLEAN" --gate >/dev/null 2>&1; echo "gate: $?"
"$INSTALL" --apply --yes --dns 10.9.0.3 >/fx/i2.log 2>&1
echo "rerun: rc=$? shortcut=$(grep -c 'nothing to do' /fx/i2.log)"
"$CLEAN" --gate >/dev/null 2>&1; echo "gate after rerun: $? dns4=$(nft list set inet dep_sandbox dns4 | tr -d '\n\t ' | grep -o 'elements={[^}]*}')"
"$INSTALL" --apply --yes --dns 10.9.0.3 >/fx/i3.log 2>&1; echo "third run: rc=$? shortcut=$(grep -c 'nothing to do' /fx/i3.log)"
"""


def test_an_installed_but_never_loaded_rules_file_is_repaired_by_a_rerun(tmp_path: Path) -> None:
    """B16-F1 / C16-7: the installed rules file is newer than the live table and no marker exists (an install
    killed between writing the file and nft -f). The gate refuses; a rerun with the same options does not take the
    "already installed; nothing to do" shortcut (on 2.6.15 it did, forever): it loads the table and the gate opens.
    Only then is the shortcut taken."""
    out, raw = lifecycle_ns(tmp_path, SHORTCUT_REPAIR)
    assert out["install rc"] == "0", raw
    assert out["gate"] == "1", raw
    assert out["rerun"] == "rc=0 shortcut=0", raw
    assert out["gate after rerun"] == "0 dns4=elements={10.9.0.3}", raw
    assert out["third run"] == "rc=0 shortcut=1", raw


SET_VS_IDENTITY = r"""install_fw
# The rules file and the live table agree, but the uid set lacks a range the identity records (a hand edit, or a
# file rendered from another identity): the file comparison alone cannot see it.
sed -i -E 's/, ?52000-52499//' /etc/dep-firewall/dep-sandbox.nft; nft -f /etc/dep-firewall/dep-sandbox.nft
echo "set: $(nft list set inet dep_sandbox sandbox_uids | tr -d '\n\t ' | grep -o 'elements={[^}]*}')"
"$CLEAN" --gate >/fx/g.log 2>&1; g=$?; "$CLEAN" --gate-manager >/dev/null 2>&1; echo "gates: gate=$g manager-gate=$?"
echo "why: $(grep -c 'set sandbox_uids is' /fx/g.log) differs=$(grep -c 'differs from' /fx/g.log)"
"""


def test_the_gates_refuse_a_uid_set_that_differs_from_the_identity(tmp_path: Path) -> None:
    """R9 (B16-F6): the live table equals the installed file, but its uid set lacks a recorded subordinate range.
    Both gates refuse because the set differs from the identity (not because of the file comparison, which
    passes)."""
    out, raw = lifecycle_ns(tmp_path, SET_VS_IDENTITY)
    assert out["install rc"] == "0", raw
    assert "52000" not in out["set"] and "50000-50999" in out["set"], raw
    assert out["gates"] == "gate=1 manager-gate=1", raw
    assert out["why"] == "1 differs=0", raw


SYSTEMD_SHAPE = r"""install_fw
U=/etc/systemd/system/dep-sandbox-firewall.service
echo "firewall unit: wants=$(sed -n 's/^Wants=//p' $U) timeout=$(sed -n 's/^TimeoutStopSec=//p' $U) stop=$(sed -n 's/^ExecStop=//p' $U)"
echo "manager drop-in: $(grep -h -E '^(Wants|Requires|Requisite|BindsTo|PartOf|Upholds|After)=' /etc/systemd/system/user@$SB.service.d/*.conf | tr '\n' ' ')"
echo "install started the unit: $(grep -c 'start dep-sandbox-firewall' /fx/state/systemctl.log)"
"""


def test_units_carry_the_lifecycle_timeouts_and_no_reverse_dependency(tmp_path: Path) -> None:
    """B16-F2 / B16-F6 / B14-F9 (systemd behaviour that survived mutation): the firewall unit the installer writes
    allows its teardown 300 s (the lock wait alone may take 120 s), the verifier unit allows the same, the
    sandbox manager's drop-in pulls no unit in (a manager start must not start or cancel the firewall's stop), and
    the installer starts the firewall unit. Static and stub evidence only: real systemd is not exercised here."""
    out, raw = lifecycle_ns(tmp_path, SYSTEMD_SHAPE)
    assert out["install rc"] == "0", raw
    assert out["firewall unit"] == ("wants=network-pre.target timeout=300 stop=/usr/local/libexec/dep/sandbox-cleanup.sh "
                                    "--remove-firewall"), raw
    assert out["manager drop-in"].strip() == "After=dep-sandbox-firewall.service", raw   # ordering only, no pull-in
    assert int(out["install started the unit"]) >= 1, raw
    verifier = (REPO / "infrastructure/verifier/dep-verifier.service").read_text()
    assert "\nTimeoutStopSec=300\n" in verifier


CHECK_HOST_NEW_ROWS = r"""install_fw
row() { "$REPO/infrastructure/security/check-host.sh" >/fx/ch.out 2>&1; awk -v r="$1" '{for (i = 2; i <= 3; i++) if ($i == r) print $1}' /fx/ch.out | head -1; }
echo "setuid exposure on a compliant host: $(row sandbox-setuid)"
mkdir -p /suid; mount -t tmpfs -o mode=1777 tmpfs /suid   # a sandbox-writable place that honours setuid
echo "setuid exposure with a writable setuid-honouring place: $(row sandbox-setuid) names-it=$(grep sandbox-setuid /fx/ch.out | grep -c '/suid')"
umount /suid; mount -t tmpfs -o mode=0755 tmpfs /suid; touch /suid/f; chown 50100 /suid/f   # not writable, but a file of a subordinate uid
echo "setuid exposure with a sandbox-owned file: $(row sandbox-setuid)"
umount /suid
echo "ct marks alone: $(row ct-mark-bits) helpers: $(row conntrack-helpers)"
nft -f - <<'NFT'
table inet other_admin {
	chain out {
		type filter hook output priority 0; policy accept;
		tcp dport 9 ct mark set ct mark or 0x00100000
	}
}
NFT
echo "another table sets ct marks: $(row ct-mark-bits)"
nft delete table inet other_admin
if nft -f - <<'NFT' 2>/fx/helper.err
table inet other_admin {
	ct helper ftp21 { type "ftp" protocol tcp; }
	chain pre { type filter hook prerouting priority 0; tcp dport 21 ct helper set "ftp21"; }
}
NFT
then echo "a helper is configured: $(row conntrack-helpers)"; nft delete table inet other_admin
else echo "a helper is configured: NOT TESTED ($(head -1 /fx/helper.err))"; fi
# An extra rule accepting related (the expected established rule stays, so only the related check can see it).
sed -i 's/^\(\t\tmeta skuid @sandbox_uids ct state established ct mark and 0x02f00000 == .* accept\)$/\1\n\t\tmeta skuid @sandbox_uids ct state related accept/' /etc/dep-firewall/dep-sandbox.nft
nft -f /etc/dep-firewall/dep-sandbox.nft
echo "a sandbox rule accepts related: $(row firewall-rule) messages=$(grep -c 'a rule accepts related flows' /fx/ch.out) other-firewall-rule-fails=$(grep 'firewall-rule' /fx/ch.out | grep -vc 'accepts related')"
"""


def test_check_host_fails_on_setuid_exposure_warns_on_foreign_ct_marks_helpers_and_fails_on_related(tmp_path: Path) -> None:
    """C18-1/C18-9, C16-4, A16-F9: the real check-host.sh in the namespace. sandbox-setuid (critical, 2.6.19; the
    2.6.17 WARN looked at five paths only) passes on a compliant host and fails on a sandbox-writable place or a
    sandbox-owned file on a filesystem mounted without nosuid; ct-mark-bits warns when another table
    sets ct marks; conntrack-helpers warns when a helper is configured (where this kernel can declare one); a
    sandbox rule accepting RELATED fails the firewall rows."""
    out, raw = lifecycle_ns(tmp_path, CHECK_HOST_NEW_ROWS)
    assert out["install rc"] == "0", raw
    assert out["setuid exposure on a compliant host"] == "PASS", raw
    assert out["setuid exposure with a writable setuid-honouring place"] == "FAIL names-it=1", raw
    assert out["setuid exposure with a sandbox-owned file"] == "FAIL", raw
    assert out["ct marks alone"] == " helpers: ", raw
    assert out["another table sets ct marks"] == "WARN", raw
    assert out["a helper is configured"] in ("WARN",) or out["a helper is configured"].startswith("NOT TESTED"), raw
    assert out["a sandbox rule accepts related"] == "FAIL messages=1 other-firewall-rule-fails=0", raw


# ---- Phase 2.6.19: the 2.6.18 attacks against the cgroup containment, conntrack revocation and the scanner ----------

UIDHOP_C = r"""/* From the 2.6.18 review (reviewer A): a sandbox process that changes its pid on every iteration (fork, parent exits) AND moves
   between two sandbox uids through setuid files it made, timed by watching the per-uid kill's child in /proc
   (/proc/PID/status and cmdline are world-readable; the child is non-dumpable but that does not hide them).
   Strategy: be fully uid HU (r=e=s) while no per-uid kill runs or while it has not passed LU; once the child's
   uid is above LU, exec the setuid-LU copy and become fully LU (already processed in this pass). kill(-1) as uid
   u only reaches tasks whose real or saved uid is u (kernel/signal.c kill_ok_by_cred), so neither iteration of
   the pass reaches this process.
   Build: gcc -O2 -DLU=50000 -DHU=52499 -DPL='"/suid/uhL"' -DPH='"/suid/uhH"' -o uh uh.c */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static char buf[65536];

static int rd(const char *p, char *b, int n) {
  int fd = open(p, O_RDONLY), k, t = 0;
  if (fd < 0) return -1;
  while (t < n - 1 && (k = read(fd, b + t, n - 1 - t)) > 0) t += k;
  close(fd);
  b[t] = 0;
  return t;
}

static int find_helper(void) {
  DIR *d = opendir("/proc");
  struct dirent *e;
  char p[64];
  int found = 0;
  if (!d) return 0;
  while ((e = readdir(d))) {
    if (!isdigit((unsigned char)e->d_name[0])) continue;
    snprintf(p, sizeof p, "/proc/%s/cmdline", e->d_name);
    int n = rd(p, buf, sizeof buf);
    if (n <= 0 || !memmem(buf, n, "\0uidkill\0", 9)) continue;
    snprintf(p, sizeof p, "/proc/%s/stat", e->d_name);
    if (rd(p, buf, 4096) <= 0) continue;
    char *q = strrchr(buf, ')');
    int pid, ppid, pgrp, sid;
    char st;
    if (!q || sscanf(q + 2, "%c %d %d %d", &st, &ppid, &pgrp, &sid) != 4) continue;
    pid = atoi(e->d_name);
    if (sid == pid) { found = pid; break; }
  }
  closedir(d);
  return found;
}

static int helper_uid(int pid) {
  char p[64];
  snprintf(p, sizeof p, "/proc/%d/status", pid);
  if (rd(p, buf, 4096) <= 0) return -1;
  char *u = strstr(buf, "\nUid:\t");
  return u ? atoi(u + 6) : -1;
}

static void lg(const char *path, const char *msg) {
  int fd = open(path, O_WRONLY | O_APPEND);
  if (fd >= 0) { write(fd, msg, strlen(msg)); close(fd); }
}

static void net(int me) {
  int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(80)};
  char m[96];
  inet_pton(AF_INET, "10.9.0.1", &a.sin_addr);
  connect(s, (struct sockaddr *)&a, sizeof a);
  struct pollfd pf = {.fd = s, .events = POLLOUT};
  int r = poll(&pf, 1, 300), err = 0;
  socklen_t l = sizeof err;
  if (r == 1) getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &l);
  snprintf(m, sizeof m, "uid=%d %s\n", me, r == 1 && !err ? "open" : r == 0 ? "timeout" : "error");
  close(s);
  lg("/tmp/uh.net", m);
}

int main(int argc, char **argv) {
  uid_t me = geteuid();
  char m[128];
  unsigned long n = 0;
  int helper = argc > 2 ? atoi(argv[1]) : 0, maxu = argc > 2 ? atoi(argv[2]) : 0;   /* carried across exec */
  if (setresuid(me, me, me)) return 1;
  snprintf(m, sizeof m, "became %d\n", me);
  lg("/tmp/uh.log", m);
  for (;;) {
    pid_t p = fork();
    if (p > 0) _exit(0);
    if (p < 0) { usleep(1000); continue; }
    n++;
    if (helper) {
      int u = helper_uid(helper);
      if (u < 0) { helper = 0; maxu = 0; }
      else if (u > maxu) maxu = u;
    }
    if (!helper) { helper = find_helper(); maxu = 0; }
    int want = (helper && maxu > LU) ? LU : HU;
    if ((int)me != want) {
      snprintf(m, sizeof m, "%d->%d helper=%d at=%d\n", me, want, helper, maxu);
      lg("/tmp/uh.log", m);
      char hs[16], ms[16];
      snprintf(hs, sizeof hs, "%d", helper); snprintf(ms, sizeof ms, "%d", maxu);
      execl(want == LU ? PL : PH, "uh", hs, ms, (char *)0);
      lg("/tmp/uh.log", "exec failed\n");
    }
    if ((n & 511) == 0) {
      int fd = open("/tmp/uh.beat", O_WRONLY | O_TRUNC);
      if (fd >= 0) { char b[32]; write(fd, b, snprintf(b, sizeof b, "%lu\n", n)); close(fd); }
    }
    if ((n & 2047) == 0 && access("/tmp/try", F_OK) == 0) net(me);
  }
}
"""

# A setuid-honouring tmpfs the sandbox can write (the primitive the host requirement forbids), and the two setuid
# copies of the uid+pid hopper the sandbox makes itself from a user namespace it owns (as rootless Podman maps it).
SUID_PRIMITIVE = r"""mkdir -p /suid; mount -t tmpfs -o mode=1777 tmpfs /suid
gcc -O2 -DLU=50000 -DHU=52499 -DPL='"/suid/uhL"' -DPH='"/suid/uhH"' -o /tmp/uh /tmp/uh.c && chmod 755 /tmp/uh || echo "gcc: failed"
NESTED_WAIT=1 nested $SB 50000 sh -c 'cp /tmp/uh /suid/uhL && chmod 4755 /suid/uhL'
NESTED_WAIT=1 nested $SB 52499 sh -c 'cp /tmp/uh /suid/uhH && chmod 4755 /suid/uhH'
echo "setuid copies: $(stat -c '%u:%A' /suid/uhL /suid/uhH | tr '\n' ' ')"
: >/tmp/uh.beat; : >/tmp/uh.log; : >/tmp/uh.net; chmod 666 /tmp/uh.beat /tmp/uh.log /tmp/uh.net
beating() { local a b; a=$(cat /tmp/uh.beat); sleep 0.5; b=$(cat /tmp/uh.beat); [ -n "$b" ] && [ "$a" != "$b" ] && echo yes || echo no; }
pend() { [ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no; }
start_hopper() { mkdir -p $EV; sh -c 'echo $$ >'$EV'/cgroup.procs; exec setpriv --reuid='$SB' --regid='$SB' --clear-groups /suid/uhH' >/dev/null 2>&1 & sleep 0.8; }
stop_hopper() { [ -d $EV ] && echo 1 >$EV/cgroup.kill; sleep 0.3; }
"""

UIDHOP = r"""install_fw
serve_peer /tmp/p.ready 10.9.0.1:80:inet
""" + SUID_PRIMITIVE + r"""
EV=/sys/fs/cgroup/evil   # outside the containment cgroup: a root-started job, another user running a setuid copy
[ "$WHERE" = inside ] && EV=$BASE/app.slice/evil.scope
for round in 1 2 3; do
	start_hopper; b=$(beating)
	timeout -s KILL 120 "$CLEAN" >/fx/c$round.log 2>&1; rc=$?
	echo "cleanup $round: before=$b rc=$rc after=$(beating) pending=$(pend)"
	stop_hopper
done
start_hopper; b=$(beating)
"$ROLLBACK" --yes >/fx/rb.log 2>&1; rc=$?
echo "rollback: before=$b rc=$rc table=$(table) after=$(beating) pending=$(pend)"
echo "why: $(grep -c 'setuid exposure' /fx/rb.log)"
stop_hopper
# The host made compliant (the primitive gone): the same hopper can no longer switch uids, and dies.
start_hopper; umount -l /suid
timeout -s KILL 120 "$CLEAN" >/fx/c-final.log 2>&1; rc=$?
[ "$rc" = 0 ] || { timeout -s KILL 120 "$CLEAN" >/fx/c-final2.log 2>&1; rc=$?; }
echo "compliant cleanup: rc=$rc after=$(beating) pending=$(pend)"
"$ROLLBACK" --yes >/fx/rb2.log 2>&1; echo "compliant rollback: rc=$? table=$(table)"
"""


@pytest.mark.parametrize("where", ["outside", "inside"])
def test_a_uid_and_pid_hopper_never_ends_in_a_successful_teardown(tmp_path: Path, where: str) -> None:
    """C18-1 (2.6.18 A18-F1): a process that changes its pid on every fork and switches between two sandbox uids through
    setuid files the sandbox made, watching the per-uid kill. On 2.6.17, outside user@SUID.service, cleanups exited 0
    with it alive and rollback deleted the table (egress open). Now no teardown succeeds while the setuid primitive
    exists (the scan), so the marker and the table stay; inside the containment cgroup cgroup.kill kills it anyway. On
    a compliant host the same program cannot switch uids, the teardown kills it and succeeds."""
    out, raw = lifecycle_ns(tmp_path, f"WHERE={where}\n" + _scripts(**{"uh.c": UIDHOP_C}) + UIDHOP, timeout=600)
    assert out["install rc"] == "0", raw
    assert "gcc" not in out and out["setuid copies"].startswith("50000:-rwsr-xr-x 52499:-rwsr-xr-x"), raw
    for r in (1, 2, 3):
        f = dict(kv.split("=") for kv in out[f"cleanup {r}"].split())
        assert f["before"] == "yes" and f["rc"] == "3" and f["pending"] == "yes", raw
        if where == "inside":
            assert f["after"] == "no", raw
    f = dict(kv.split("=") for kv in out["rollback"].split())
    assert f["before"] == "yes" and f["rc"] != "0" and f["table"] == "present", raw
    assert out["why"] != "0", raw
    assert out["compliant cleanup"] == "rc=0 after=no pending=no", raw
    assert out["compliant rollback"] == "rc=0 table=absent", raw


ESCAPE = r"""install_fw
# What systemd does for a delegated user manager: its subtree and the delegated files belong to the user.
mkdir -p $BASE/app.slice/a.scope $BASE/app.slice/b.scope /sys/fs/cgroup/evil
chown -R $SB $BASE
chown $SB /sys/fs/cgroup/evil /sys/fs/cgroup/evil/cgroup.procs   # even a target the sandbox may write
try() { # NAME TARGET COMMAND-PREFIX...: a process started in b.scope tries to move itself to TARGET
	local name="$1" tgt="$2"; shift 2
	r=$(sh -c 'echo $$ >'$BASE'/app.slice/b.scope/cgroup.procs; exec "$@"' sh "$@" sh -c "echo \$\$ >$tgt/cgroup.procs 2>/dev/null && echo moved || echo refused; sed -n 's/^0:://p' /proc/self/cgroup")
	echo "attempt $name: $(echo $r)"
}
U="setpriv --reuid=$SB --regid=$SB --clear-groups"
try control-within-subtree $BASE/app.slice/a.scope $U
for t in /sys/fs/cgroup/harness /sys/fs/cgroup/user.slice/user-$SB.slice /sys/fs/cgroup /sys/fs/cgroup/evil; do
	try "primary:$t" $t $U
	try "userns-root:$t" $t $U unshare -Ur
	try "cgroupns:$t" $t $U unshare -Ur -C
done
# As a subordinate uid, from a namespace the sandbox owns
r=$(sh -c 'echo $$ >'$BASE'/app.slice/b.scope/cgroup.procs; NESTED_WAIT=1 exec python3 /fx/nested.py '$SB' 50000 sh -c "echo \$\$ >/sys/fs/cgroup/evil/cgroup.procs 2>/dev/null && echo moved || echo refused; sed -n s/^0:://p /proc/self/cgroup"')
echo "attempt subordinate:/sys/fs/cgroup/evil: $(echo $r)"
"""


def test_nothing_started_in_the_containment_cgroup_can_leave_it(tmp_path: Path) -> None:
    """C18-1: the boundary holds against the sandbox. With the delegation systemd gives a user manager (subtree and
    cgroup.procs owned by the user), a sandbox process moves freely inside its subtree but cannot move itself out:
    not to the harness, the slice, the root or even a cgroup it may write, not as root of its own user namespace,
    not from a new cgroup namespace, not as a subordinate uid (the kernel requires write access to cgroup.procs of
    the common ancestor)."""
    out, raw = lifecycle_ns(tmp_path, ESCAPE)
    assert out["install rc"] == "0", raw
    assert out["attempt control-within-subtree"] == f"moved /user.slice/user-{SB}.slice/user@{SB}.service/app.slice/a.scope", raw
    attempts = {k: v for k, v in out.items() if k.startswith("attempt ") and "control" not in k}
    assert len(attempts) == 13, raw
    for k, v in attempts.items():
        assert v.startswith("refused "), (k, raw)
        assert v.split()[1].startswith(f"/user.slice/user-{SB}.slice/") or v.split()[1] == "/", (k, raw)


CGKILL = r"""install_fw
pend() { [ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no; }
f=$(spawn app.slice/f.scope $SB sleep 1000); echo 1 >$BASE/app.slice/f.scope/cgroup.freeze; sleep 0.3
"$CLEAN" >/fx/c1.log 2>&1; echo "frozen: rc=$? alive=$(alive $f | wc -l) pending=$(pend)"
x=$(spawn app.slice/x.scope $SB sleep 1000)
touch /tmp/ro; mount --bind -o ro /tmp/ro /sys/fs/cgroup/user.slice/user-$SB.slice/cgroup.kill
"$CLEAN" >/fx/c2.log 2>&1; echo "cgroup.kill fails: rc=$? alive=$(alive $x | wc -l) pending=$(pend) why=$(grep -c 'cgroup.kill of' /fx/c2.log)"
umount /sys/fs/cgroup/user.slice/user-$SB.slice/cgroup.kill
"$CLEAN" >/fx/c3.log 2>&1; echo "rerun: rc=$? pending=$(pend)"
o=$(spawn - $SB sleep 1000)
"$CLEAN" >/fx/c4.log 2>&1; echo "outside: rc=$? alive=$(alive $o | wc -l) pending=$(pend) why=$(grep -c 'containment violation' /fx/c4.log)"
"$CLEAN" >/fx/c5.log 2>&1; echo "rerun after outside: rc=$? pending=$(pend)"
n=$(nested $SB 50000 sleep 1000); echo "$n" >/sys/fs/cgroup/harness/cgroup.procs
"$CLEAN" >/fx/c6.log 2>&1; echo "outside namespaced: rc=$? alive=$(alive $n | wc -l) pending=$(pend)"
"""


def test_containment_failures_never_end_in_success(tmp_path: Path) -> None:
    """C18-1: a frozen subtree is killed (cgroup.kill kills frozen tasks); a failed cgroup.kill write fails the run
    even though the sweep killed the process (exit 3, marker kept); a sandbox process outside the containment cgroup,
    of the primary uid or in a namespace the sandbox owns, is a containment violation: killed, the run fails, a later
    run that finds nothing succeeds (M04: without the first sweep the violation would go unrecorded)."""
    out, raw = lifecycle_ns(tmp_path, CGKILL)
    assert out["install rc"] == "0", raw
    assert out["frozen"] == "rc=0 alive=0 pending=no", raw
    assert out["cgroup.kill fails"] == "rc=3 alive=0 pending=yes why=2", raw
    assert out["rerun"] == "rc=0 pending=no", raw
    assert out["outside"] == "rc=3 alive=0 pending=yes why=2", raw
    assert out["rerun after outside"] == "rc=0 pending=no", raw
    assert out["outside namespaced"] == "rc=3 alive=0 pending=yes", raw


CTSHOW = r"""import sys
for l in open("/proc/net/nf_conntrack"):
    f = l.split()
    if f"sport={sys.argv[1]}" in f and "dport=53" in f and "dst=10.9.0.1" in f:
        d = dict(x.split("=", 1) for x in f if "=" in x)
        print(f"mark={int(d.get('mark', 0)):#010x}")
        break
else:
    print("none")
"""

GENWRAP = r"""install_fw
if [ -n "$CTTIMEOUT" ]; then for f in udp_timeout udp_timeout_stream; do echo $CTTIMEOUT >/proc/sys/net/netfilter/nf_conntrack_$f; done; fi
P=/proc/"$(cat /run/peer.pid)"/ns/net
nsenter --net=$P ip addr add 10.9.0.3/24 dev v1
nsenter --net=$P python3 /tmp/dns /tmp/dns.ready & for _ in $(seq 50); do [ -e /tmp/dns.ready ] && break; sleep 0.1; done
: >/tmp/a.log; chmod 666 /tmp/a.log
beat() { : >/tmp/b.log; chmod 666 /tmp/b.log; as $1 python3 /tmp/ubeat 45053 10.9.0.1 /tmp/b.log once; tail -1 /tmp/b.log; }
echo "admitted: $(beat $SB) ct: $(python3 /tmp/ctshow 45053)"
# 10.9.0.1 is no longer a resolver; 17 real applies (more than the 16 generations), the entry kept alive by the
# sandbox's own (dropped) packets after every apply.
for i in $(seq 17); do
	if [ $((i % 2)) = 1 ]; then d="--dns 10.9.0.3"; else d="--dns 10.9.0.3 --dns 10.9.0.4"; fi
	"$INSTALL" --apply --yes $d >/fx/w$i.log 2>&1; rc=$?
	echo "apply $i: rc=$rc ct: $(python3 /tmp/ctshow 45053) keepalive=$(beat $SB)"
done
echo "after the wrap, the sandbox: $(beat $SB)"
echo "after the wrap, a subordinate uid: $(beat 50000)"
"""


@pytest.mark.parametrize("cttimeout", ["", "4"], ids=["default-timeouts", "short-timeouts"])
def test_no_admission_survives_an_apply_however_many_follow(tmp_path: Path, cttimeout: str) -> None:
    """C18-2 (2.6.18 A18-F2): an admitted UDP entry to a resolver later removed, kept alive by the sandbox. On 2.6.17
    the 4-bit generation wrapped after 16 applies and the entry was admitted again (reply from the removed resolver,
    also for a subordinate uid). Now the first apply revokes the admission (admitted bit cleared, touched set) and it
    stays revoked through 17 applies, with the default and with 4 s UDP conntrack timeouts (the entry then lives only
    through the sandbox's own dropped packets)."""
    out, raw = lifecycle_ns(tmp_path, f"CTTIMEOUT={cttimeout}\n" + _scripts(ubeat=UDP_BEAT, dns=DNS_ECHO, ctshow=CTSHOW) + GENWRAP,
                            timeout=600)
    assert out["install rc"] == "0", raw
    assert out["admitted"].startswith("reply:"), raw
    for i in range(1, 18):
        line = out[f"apply {i}"]
        assert line.startswith("rc=0 ct: mark=0x04"), raw   # touched, not admitted (bit 0x02000000 clear)
        assert int(line.split("mark=")[1].split()[0], 16) & 0x02000000 == 0, raw
        assert "reply" not in line, raw
    assert "reply" not in out["after the wrap, the sandbox"], raw
    assert "reply" not in out["after the wrap, a subordinate uid"], raw


CT_FAILS = r"""install_fw
pend() { [ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no; }
setpriv --bounding-set=-net_admin --inh-caps=-net_admin "$CLEAN" >/fx/c1.log 2>&1
echo "conntrack unavailable: rc=$? pending=$(pend) why=$(grep -c 'conntrack' /fx/c1.log)"
"$CLEAN" >/fx/c2.log 2>&1; echo "rerun: rc=$? pending=$(pend)"
"""


def test_a_conntrack_step_that_fails_fails_the_teardown(tmp_path: Path) -> None:
    """C18-2: when the admissions cannot be revoked (ctnetlink refused: here without CAP_NET_ADMIN), the run cannot
    tell and keeps the marker; a run that can revoke them succeeds."""
    out, raw = lifecycle_ns(tmp_path, CT_FAILS)
    assert out["install rc"] == "0", raw
    f = dict(kv.split("=") for kv in out["conntrack unavailable"].split())
    assert f["rc"] == "3" and f["pending"] == "yes" and f["why"] != "0", raw
    assert out["rerun"] == "rc=0 pending=no", raw


STALL_CLIENT = r"""import socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
s.connect(("10.9.0.1", 7200)); s.setblocking(False)
s.send(b"MAINT-" + b"x" * 65536 + b"\n")   # fills the peer's tiny window; the rest waits in the send queue
log = open("/tmp/client.log", "a", buffering=1)
while True:   # a marker every 20 ms, never transmitted while the peer's window is closed
    t = time.time()
    try:
        s.send(f"\nMARK t={t:.3f}\n".encode()); log.write(f"{t:.3f}\n")
    except BlockingIOError:
        pass
    time.sleep(0.02)
"""

STALL_SINK = r"""import os, socket, time
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048); l.bind(("10.9.0.1", 7200)); l.listen()
open("/tmp/sink.ready", "w").close()
c, _ = l.accept()
while not os.path.exists("/tmp/readnow"):
    time.sleep(0.05)
out = open("/tmp/rx.log", "ab", buffering=0)
c.settimeout(15)
try:
    while True:
        d = c.recv(65536)
        if not d:
            out.write(b"\nEOF\n"); break
        out.write(d)
except OSError as e:
    out.write(f"\nERR {e}\n".encode())
"""

WINDOW = r"""install_fw
nft -f - <<'NFT'
table inet other_admin {
	chain out {
		type filter hook output priority 0; policy accept;
		ct state invalid counter
	}
}
NFT
"$ROLLBACK" --yes --maintenance >/fx/rb.log 2>&1; echo "maintenance: rc=$? table=$(table)"
: >/tmp/rx.log; : >/tmp/client.log; chmod 666 /tmp/rx.log /tmp/client.log
nsenter --net=/proc/"$(cat /run/peer.pid)"/ns/net python3 /tmp/ssink & for _ in $(seq 50); do [ -e /tmp/sink.ready ] && break; sleep 0.1; done
c=$(spawn app.slice/c.scope $SB python3 /tmp/sclient); sleep 5
echo "during maintenance: client-alive=$(alive $c | wc -l)"
"$INSTALL" --apply --yes --dns 10.9.0.1 >/fx/i2.log 2>&1; echo "apply: rc=$? table=$(table) client-alive=$(alive $c | wc -l)"
loaded=$(awk '$2 == "daemon-reload" {print $1}' /fx/state/systemctl.log | tail -1)
touch /tmp/readnow; sleep 12
python3 - "$loaded" <<'PY'
import re, sys
loaded = float(sys.argv[1])
rx = open("/tmp/rx.log", "rb").read().decode(errors="replace")
marks = [float(m) for m in re.findall(r"MARK t=([0-9.]+)", rx)]
print(f"received: after-load={sum(1 for m in marks if m > loaded)} eof={'EOF' in rx}")
PY
"""


def test_data_queued_before_the_kill_never_leaves_after_it(tmp_path: Path) -> None:
    """C18-6 (2.6.18 A18-F6): a connection opened during maintenance whose peer keeps its window closed: data the
    sandbox writes after the table is loaded waits in the send queue. On 2.6.17 it left after the kill, socketless,
    with the FIN (the flow was never touched). Now the apply marks every flow of a sandbox socket touched before it
    kills, so nothing written after the table load is ever received, and no FIN arrives."""
    out, raw = lifecycle_ns(tmp_path, _scripts(sclient=STALL_CLIENT, ssink=STALL_SINK) + WINDOW, timeout=200)
    assert out["maintenance"] == "rc=0 table=absent", raw
    assert out["during maintenance"] == "client-alive=1", raw
    assert out["apply"] == "rc=0 table=present client-alive=0", raw
    assert out["received"] == "after-load=0 eof=False", raw


MAINT_LEFT = r"""install_fw
mpresent() { [ -e /run/dep-sandbox-maintenance ] && echo yes || echo no; }
"$ROLLBACK" --yes --maintenance >/fx/r1.log 2>&1; echo "maintenance rollback: rc=$? table=$(table) marker=$(mpresent)"
"$ROLLBACK" --yes >/fx/r2.log 2>&1; echo "plain rollback after it: rc=$? table=$(table) marker=$(mpresent)"
"$CLEAN" --gate-manager >/dev/null 2>&1; echo "manager gate: rc=$?"
systemctl start user@$SB.service; echo "manager start: rc=$? running=$(mgr)"
install_fw >/dev/null; touch /run/dep-sandbox-maintenance   # an old marker while the table is loaded
"$CLEAN" --remove-firewall >/fx/r3.log 2>&1; echo "firewall stop with an old marker: rc=$? table=$(table) marker=$(mpresent)"
"$CLEAN" --gate-manager >/dev/null 2>&1; echo "manager gate after it: rc=$?"
"""


def test_whatever_removes_the_firewall_ends_maintenance(tmp_path: Path) -> None:
    """C18-3 (2.6.18 B18-F1): on 2.6.17 a plain rollback after a maintenance rollback left the marker, and the manager
    gate passed with no table (egress open). Now every table removal (rollback, or stopping the firewall unit with an
    old marker) removes the marker first; only rollback --maintenance sets it, afterwards."""
    out, raw = lifecycle_ns(tmp_path, MAINT_LEFT)
    assert out["maintenance rollback"] == "rc=0 table=absent marker=yes", raw
    assert out["plain rollback after it"] == "rc=0 table=absent marker=no", raw
    assert out["manager gate"] == "rc=1", raw
    assert out["manager start"] == "rc=1 running=0", raw
    assert out["firewall stop with an old marker"] == "rc=0 table=absent marker=no", raw
    assert out["manager gate after it"] == "rc=1", raw


RETIRE_SCAN = r"""install_fw
ident() { grep -E '^(retired_uids|retired_gids)=' /etc/dep-firewall/sandbox-identity | tr '\n' ' '; }
cp /etc/subuid /etc/subuid.full
retire_range() { # 52000-52499 a retired range again
	cp /etc/subuid.full /etc/subuid; cp /etc/subuid.full /etc/subgid; install_fw >/dev/null
	sed -i '/^dep-sandbox:52000:500$/d' /etc/subuid /etc/subgid; install_fw >/dev/null
}
mk() { NESTED_WAIT=1 nested $SB 52100 sh -c "cp /usr/bin/python3 $1 && chmod 4755 $1"; }
retire() { "${@:2}" "$INSTALL" --apply --yes --dns 10.9.0.1 --retire-old-ranges >/fx/r-$1.log 2>&1; echo "rc=$? $(ident)"; }
mkdir -p /srv
retire_range; mount -t tmpfs -o nosuid,mode=1777 tmpfs /srv; mkdir -m 1777 /srv/x
mk /srv/x/py; echo "A nosuid at scan time: $(retire A)"; rm -f /srv/x/py
mkdir -m 1777 /srv/h; mk /srv/h/py; mount -t tmpfs -o mode=0755 tmpfs /srv/h
echo "B over-mounted: $(retire B)"; umount /srv/h; rm -f /srv/h/py
mkdir -m 1777 /srv/c; mount -t tmpfs -o nosuid,mode=1777 tmpfs /srv/c; mk /srv/c/py; mount -t tmpfs -o nosuid tmpfs /srv/c
echo "C covered mount: $(retire C) why=$(grep -c 'cannot all be searched' /fx/r-C.log)"; umount /srv/c; umount /srv/c
mkdir -m 1777 /srv/d; mkdir -m 0777 /srv/d/in; mk /srv/d/in/py; chmod 000 /srv/d/in
echo "D unreadable directory: $(retire D setpriv --bounding-set=-dac_override,-dac_read_search --inh-caps=-dac_override,-dac_read_search) why=$(grep -c 'cannot all be searched' /fx/r-D.log)"
chmod 755 /srv/d/in; rm -f /srv/d/in/py
spawn - 52100 sleep 1000 >/dev/null
echo "M a retired-range process outside the boundary: $(retire M) why=$(grep -c 'could not all be killed' /fx/r-M.log)"
echo "E nothing left: $(retire E)"
unshare -m bash -c 'mount -t tmpfs tmpfs /proc; . /usr/local/libexec/dep/sandbox-identity.sh; sbid_load 2>/dev/null; sbid_setuid_scan retire 52000-52499 52000-52499 >/fx/f.log 2>&1; echo "F unreadable mount table: rc=$? why=$(grep -c "mount table" /fx/f.log)"'
"""


def test_retiring_refuses_whenever_a_file_or_process_of_the_range_may_remain(tmp_path: Path) -> None:
    """C18-4 / C18-10 (2.6.18 A18-F3/F4, M01, M02): --retire-old-ranges searches every filesystem, nosuid or not, and
    directories hidden under other mounts; a mount it cannot reach or a directory it cannot read refuses (never an
    empty success); a kill that fails (a process of the range outside the containment cgroup) refuses. Only with
    nothing left is the range retired."""
    out, raw = lifecycle_ns(tmp_path, _scripts() + RETIRE_SCAN, timeout=400)
    assert out["install rc"] == "0", raw
    kept = "retired_uids=52000-52499 retired_gids=52000-52499 "
    assert out["A nosuid at scan time"] == "rc=1 " + kept, raw
    assert out["B over-mounted"] == "rc=1 " + kept, raw
    assert out["C covered mount"] == f"rc=1 {kept} why=1", raw
    assert out["D unreadable directory"] == f"rc=1 {kept} why=1", raw
    assert out["M a retired-range process outside the boundary"] == f"rc=1 {kept} why=1", raw
    assert out["E nothing left"] == "rc=0 retired_uids= retired_gids= ", raw
    assert out["F unreadable mount table"] == "rc=3 why=1", raw


PRIMARY_GID = r"""install_fw
ident() { grep -E '^(gid|retired_gids)=' /etc/dep-firewall/sandbox-identity | tr '\n' ' '; }
echo "sbnew:x:2994:" >>/etc/group; sed -i "s/^dep-sandbox:x:$SB:$SG:/dep-sandbox:x:$SB:2994:/" /etc/passwd
install_fw >/dev/null; echo "after the gid change: $(ident)"
cp /usr/bin/python3 /tmp/pyg; chgrp $SG /tmp/pyg; chmod 2755 /tmp/pyg   # a setgid file of the old gid
"$INSTALL" --apply --yes --dns 10.9.0.1 --retire-old-ranges >/fx/r1.log 2>&1; echo "retire with a setgid file: rc=$? $(ident)"
rm -f /tmp/pyg
"$INSTALL" --apply --yes --dns 10.9.0.1 --retire-old-ranges >/fx/r2.log 2>&1; echo "retire without it: rc=$? $(ident)"
"""


def test_an_old_primary_gid_is_retired_and_searched(tmp_path: Path) -> None:
    """C18-5 (2.6.18 A18-F5): after a primary gid change the old gid is retired (2.6.17 dropped it), and retiring it
    refuses while a setgid file of it exists."""
    out, raw = lifecycle_ns(tmp_path, PRIMARY_GID)
    assert out["install rc"] == "0", raw
    assert out["after the gid change"] == f"gid=2994 retired_gids={SG}-{SG} ", raw
    assert out["retire with a setgid file"] == f"rc=1 gid=2994 retired_gids={SG}-{SG} ", raw
    assert out["retire without it"] == "rc=0 gid=2994 retired_gids= ", raw


FROZEN_UIDKILL = r"""install_fw
pend() { [ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no; }
mkdir /sys/fs/cgroup/frz; echo 1 >/sys/fs/cgroup/frz/cgroup.freeze
( for _ in $(seq 20000); do for p in $(pgrep -f ' uidkill '); do
	[ "$(awk '{print $6}' /proc/$p/stat 2>/dev/null)" = "$p" ] && echo "$p" >/sys/fs/cgroup/frz/cgroup.procs 2>/dev/null && { echo caught >/tmp/caught; exit 0; }
  done; done ) &
s=$(date +%s); timeout -s KILL 150 "$CLEAN" >/fx/c.log 2>&1; rc=$?
echo "frozen per-uid kill: rc=$rc caught=$(cat /tmp/caught 2>/dev/null) bounded=$([ $(( $(date +%s) - s )) -lt 120 ] && echo yes || echo no) pending=$(pend) why=$(grep -c 'did not finish within' /fx/c.log)"
"""


def test_a_frozen_per_uid_kill_ends_in_its_bound_and_fails_closed(tmp_path: Path) -> None:
    """C18-7 / C18-10 (N29): the per-uid kill's child moved into a frozen cgroup (it is neither stopped nor exiting).
    The teardown gives up within the derived bound and fails closed; without a bound it would hang."""
    out, raw = lifecycle_ns(tmp_path, FROZEN_UIDKILL, subuid=SLOW_SUBUID, timeout=300)
    assert out["install rc"] == "0", raw
    assert out["frozen per-uid kill"] == "rc=3 caught=caught bounded=yes pending=yes why=1", raw


CROWD = r"""import os, signal, sys, time
n = int(sys.argv[1])
os.setsid()
for _ in range(n):
    if os.fork() == 0:
        os.execv("/bin/sleep", ["sleep", "1000"])
open("/tmp/crowd.ready", "w").close()
signal.pause()
"""

BUDGET = r"""install_fw
pend() { [ -e /run/dep-sandbox-kill-pending ] && echo yes || echo no; }
as $OTHER python3 /tmp/crowd 2800 >/dev/null 2>&1 & for _ in $(seq 300); do [ -e /tmp/crowd.ready ] && break; sleep 0.1; done
echo "processes: $(ls -d /proc/[0-9]* | wc -l)"
p=$(spawn app.slice/x.scope $SB sleep 600)
s=$(date +%s); "$ROLLBACK" --yes >/fx/rb.log 2>&1; rc=$?
echo "rollback: rc=$rc seconds-below-60=$([ $(( $(date +%s) - s )) -lt 60 ] && echo yes || echo no) table=$(table) pending=$(pend) sandbox-alive=$(alive $p | wc -l) why=$(grep -c 'of the teardown budget are left' /fx/rb.log)"
pkill -9 -u $OTHER; sleep 1
"$ROLLBACK" --yes >/fx/rb2.log 2>&1; echo "with the crowd gone: rc=$? table=$(table)"
"""


def test_a_per_uid_kill_that_cannot_fit_the_budget_fails_closed_at_once(tmp_path: Path) -> None:
    """C18-7 (2.6.18 A18-F11/B18-F2): kill(-1) walks every process once per uid, so 201501 sandbox uids x ~2900
    processes cannot finish within the teardown budget (270 s, below TimeoutStopSec=300). The rollback does not start
    a kill that systemd would cut off: it fails closed at once, the table stays, the marker stays (the sandbox process
    is dead: cgroup.kill does not depend on the uid count). With fewer processes the same rollback succeeds."""
    out, raw = lifecycle_ns(tmp_path, _scripts(crowd=CROWD) + BUDGET, subuid=SLOW_SUBUID, timeout=400)
    assert out["install rc"] == "0", raw
    assert int(out["processes"]) > 2800, raw
    assert out["rollback"] == "rc=1 seconds-below-60=yes table=present pending=yes sandbox-alive=0 why=1", raw
    assert out["with the crowd gone"] == "rc=0 table=absent", raw
