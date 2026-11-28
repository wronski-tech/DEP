#!/bin/bash
# Root-side lifecycle of dep-sandbox: kills everything it runs, decides whether its user manager may start,
# and removes the sandbox firewall only when nothing it controls can outlive the table (Phase 2.6.9 B-F1,
# 2.6.11 B10-F1, rewritten in 2.6.13 for A12-F1..F6 and B12-F1..F7; 2.6.15: A14-F1/F2, B14-F1, B14-F5; 2.6.17: C16-1, C16-2,
# C16-6; 2.6.19: C18-1 cgroup containment, C18-2/C18-6 conntrack, C18-3 maintenance marker, C18-7 budget). Installed with sandbox-identity.sh to
# /usr/local/libexec/dep/ by install-verifier.sh and run from there (never from the checkout: it also runs
# after a verifier start that failed the checkout trust check).
#
#   sandbox-cleanup.sh                  kill and verify (dep-verifier.service ExecStopPost=+, operators)
#   sandbox-cleanup.sh --gate           may the verifier start? (dep-verifier.service ExecStartPre=+)
#   sandbox-cleanup.sh --gate-manager   may dep-sandbox's user manager start? (user@SUID.service drop-in,
#                                       ExecStartPre=+, written by install-firewall.sh)
#   sandbox-cleanup.sh --remove-firewall  stop, kill, verify, then delete the table (dep-sandbox-firewall.service
#                                       ExecStop, rollback-firewall.sh)
#   sandbox-cleanup.sh --kill           kill and verify without touching the kill-pending marker; exit 0 also for
#                                       a STALE identity (install-firewall.sh --retire-old-ranges, under its lock)
#
# Who the sandbox is (A12-F1, A12-F3): the identity file /etc/dep-firewall/sandbox-identity (sandbox-identity.sh),
# written by root at install time: dep-sandbox's uid, every subordinate uid range, and every RETIRED uid range (uids
# and ranges an earlier identity had: 2.6.17, C16-1; the sandbox may still be able to become them through a setuid
# file it left). Never NSS at teardown.
# Anything else than a consistent identity (sbid_account_state OK) is never read as "nothing to kill":
#   - no or invalid identity file, or MISMATCH (the recorded uid may now be another account's): nothing is
#     killed, exit 3;
#   - MISSING (account deleted) or UNKNOWN (NSS failure, unreadable file): everything with the recorded uids
#     is killed and verified, but the exit is still 3, so no firewall is removed on that basis;
#   - STALE (2.6.15: same account and uid, other valid subordinate ranges now in /etc/subuid): the recorded AND
#     the current ranges are killed and verified, exit 3 (the table does not filter the new ranges yet).
# The gates are stricter than the teardown (B14-F1): they pass ONLY with identity OK. MISSING, MISMATCH (for
# example a subordinate range added to /etc/subuid after install, which the table does not filter yet),
# UNKNOWN or no valid file all refuse every start until install-firewall.sh records the new identity.
#
# The boundary is a cgroup, not the uid set (Phase 2.6.19, C18-1). 2.6.17 counted on uid-based steps, and a process
# outside user@SUID.service that changes pid on every fork and switches between sandbox uids through its own setuid
# files outran every per-uid pass (commit_creds does not take the task list lock; no sequence of per-uid passes can be
# atomic across uids). Now:
#   - containment: the cgroup v2 subtree user-SUID.slice (see boundary() below). Everything the sandbox starts is in it
#     and cannot leave it; its cgroup.kill is fork-race-free and uid-independent, its populated flag is the kernel's;
#   - a sandbox process found OUTSIDE it (any of its uids in the set, or a user namespace owned by one) is a
#     containment violation: it is killed, and the run fails (exit 3; the marker and the table stay). Such a process
#     can only come from outside the sandbox (root, or another user running a sandbox-owned setuid file);
#   - uid hopping is excluded, not chased: no teardown succeeds (and so no marker is cleared and no table removed)
#     unless sbid_setuid_scan exposure finds no setuid path (no filesystem the sandbox can write or own files on is
#     mounted without nosuid), and check-host.sh fails while one exists. Without that primitive a process outside the boundary keeps a fixed uid, which the single
#     per-uid kill(-1) pass reaches in one pass that fork cannot race.
# Kill order: see kill_all. Verify: the containment subtree reports `populated 0` (or does not exist), the /proc
# snapshot finds no live sandbox process anywhere, and the kill recorded no doubt: cgroup.kill write failed, a sweep
# entry that could not be judged, a containment violation, an incomplete per-uid kill, a conntrack step that failed.
# Unknown is never empty: /sys/fs/cgroup not cgroup2, an unreadable cgroup.events or /proc entry fail the check.
#
# Serialization (A12-F4, B12-F1, B12-F2): every mode holds the lifecycle lock /run/dep-sandbox-lifecycle.lock
# (root's, 0600, flock; only root can open it): the gates shared, everything else exclusive, all with a
# bounded wait that fails closed. A caller that already holds it passes the descriptor as DEP_LOCK_FD
# (rollback-firewall.sh). A crashed holder releases it; every mode leaves a safe state at every step (the
# table is deleted last, the gates refuse while it is missing).
# The gates are what stop resurrection: dep-sandbox's user manager runs only after --gate-manager passed,
# whoever asks for it (linger, logind, `systemctl --user -M dep-sandbox@`, a PAM session, the verifier), and
# that needs identity OK, no pending kill, and the table present and identical to the installed rules -- or
# the explicit maintenance marker rollback-firewall.sh --maintenance leaves, which only the manager gate
# honours. The manager gate does not wait for the lock (B14-F5): systemd runs it inside user@SUID.service, so
# a waiting gate would keep the subtree populated and fail the very teardown it waits for; a start during a
# teardown fails at once. The verifier gate waits up to 60 s, then finds the table gone and fails.
#
# Kill pending (2.6.15, A14-F1): every teardown mode (and install-firewall.sh, before it loads the table)
# creates /run/dep-sandbox-kill-pending before it does anything that could block -- the plain cleanup before it
# even waits for the lock (2.6.17, C16-6); only a kill that was then verified complete, with identity OK,
# removes it, and only if nobody set it again while that kill ran. Failed, interrupted, timed-out or killed runs leave it, and
# both gates refuse while it exists, so no start can follow a teardown that did not finish. The verifier's own
# ExecStopPost cleanup is the usual way it clears (a refused start runs it). /run is empty after a reboot,
# when no sandbox process can have survived either.
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config
HERE="$(cd "$(dirname "$0")" && pwd -P)" || exit 3
cd / || exit 3
umask 077
log() { echo "sandbox-cleanup: $*" >&2; }
# shellcheck source=sandbox-identity.sh
. "$HERE/sandbox-identity.sh" || { log "$HERE/sandbox-identity.sh missing"; exit 3; }

LOCK=/run/dep-sandbox-lifecycle.lock
MAINT=/run/dep-sandbox-maintenance
PENDING=/run/dep-sandbox-kill-pending
RULES=/etc/dep-firewall/dep-sandbox.nft
CG=/sys/fs/cgroup
MODE=cleanup
case "${1:-}" in
"") ;;
--gate) MODE=gate ;;
--gate-manager) MODE=gate-manager ;;
--remove-firewall) MODE=remove-firewall ;;
--kill) MODE="kill" ;;
*) echo "unknown argument: $1" >&2; exit 2 ;;
esac
[ "$EUID" = 0 ] || { echo "run as root" >&2; exit 2; }

take_lock() { # shared|exclusive SECONDS (0: do not wait)
	local how=-s st wait
	[ "$1" = exclusive ] && how=-x
	if [ -n "${DEP_LOCK_FD:-}" ]; then   # the caller holds it on this open file: flock on it succeeds at once
		[[ "$DEP_LOCK_FD" =~ ^[0-9]+$ ]] && [ "$(readlink "/proc/self/fd/$DEP_LOCK_FD")" = "$LOCK" ] \
			&& flock "$how" -n "$DEP_LOCK_FD" && return 0
		log "DEP_LOCK_FD=$DEP_LOCK_FD is not a held lifecycle lock"; return 1
	fi
	[ ! -L "$LOCK" ] || { log "$LOCK is a symbolic link"; return 1; }
	exec 9>>"$LOCK" || { log "cannot open $LOCK"; return 1; }
	st="$(stat -L -c '%u %a' /proc/self/fd/9)"
	[ -f /proc/self/fd/9 ] && [ "$st" = "0 600" ] || { log "$LOCK is not root's 0600 regular file ($st)"; return 1; }
	if [ "$2" = 0 ]; then wait=(-n); else wait=(-w "$2"); fi
	flock "$how" "${wait[@]}" 9 || { log "the lifecycle lock is busy (a teardown or start is running; waited $2 s): refusing"; return 1; }
}

# Root's /proc sweep (steps 2 and 4, and the verification). `kill UID RANGES...`, `list UID RANGES...` (exit 1
# and one line per survivor), `uidkill UID RANGES...` (step 3: exit 0 only when every uid was signalled). A process is the sandbox's when any of its uids is in the set OR its user namespace
# (or one above it) is owned by a uid in the set. An entry that cannot be judged never counts as "not ours": the
# kill mode kills everything else first and exits 3, the list mode lists and exits 3 (2.6.15, B14-F7 B5).
SWEEP='import errno, fcntl, os, signal, struct, sys, time
mode, uid = sys.argv[1], int(sys.argv[2])
ranges = [(uid, uid)] + [tuple(map(int, r.split("-"))) for r in sys.argv[3:]]
BOUNDARY = os.environ["SB_BOUNDARY"]   # the containment cgroup, as /proc/PID/cgroup shows it
NS_GET_PARENT, NS_GET_OWNER_UID = 0xb702, 0xb704
class Unknown(Exception): pass
def ours(u): return any(a <= u <= b for a, b in ranges)
def status(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            return dict(l.rstrip("\n").split(":\t", 1) for l in f if ":\t" in l)
    except (FileNotFoundError, ProcessLookupError):
        return None
    except OSError as e:
        raise Unknown(f"/proc/{pid}/status: {e}")
def uids(d, pid):
    u = d.get("Uid", "").split()
    if len(u) != 4:
        raise Unknown(f"/proc/{pid}/status: no Uid line")
    return [int(x) for x in u]
def nsowned(pid):
    # A process in a user namespace that a sandbox uid owns (directly or further up) is the sandbox, whatever
    # uids that namespace maps (2.6.15: systemd >= 256 nsresourced hands out ranges outside /etc/subuid).
    try:
        fd = os.open(f"/proc/{pid}/ns/user", os.O_RDONLY)
    except (FileNotFoundError, ProcessLookupError):
        return False
    except OSError as e:
        raise Unknown(f"/proc/{pid}/ns/user: {e}")
    try:
        for _ in range(40):   # user namespaces nest at most 32 deep
            try:
                if ours(struct.unpack("I", fcntl.ioctl(fd, NS_GET_OWNER_UID, bytes(4)))[0]):
                    return True
            except OSError as e:
                raise Unknown(f"/proc/{pid}/ns/user: owner: {e}")
            try:
                parent = fcntl.ioctl(fd, NS_GET_PARENT)
            except OSError as e:
                if e.errno == errno.EPERM:   # the namespace of this sweep (or the initial one) reached
                    return False
                raise Unknown(f"/proc/{pid}/ns/user: parent: {e}")
            os.close(fd)
            fd = parent
        raise Unknown(f"/proc/{pid}/ns/user: nesting too deep")
    finally:
        os.close(fd)
def sandbox(d, pid):
    return any(ours(x) for x in uids(d, pid)) or nsowned(pid)
def alive(pid):
    try:
        tids = os.listdir(f"/proc/{pid}/task")
    except (FileNotFoundError, ProcessLookupError):
        return False
    except OSError as e:
        raise Unknown(f"/proc/{pid}/task: {e}")
    for t in tids:
        try:
            with open(f"/proc/{pid}/task/{t}/stat") as f:
                s = f.read()
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError as e:
            raise Unknown(f"/proc/{pid}/task/{t}/stat: {e}")
        if s[s.rindex(")") + 2] not in "ZX":
            return True
    return False
def cgroup(pid):
    # The cgroup v2 path of the process; None when it is gone. Inside the boundary or not decides containment (2.6.19).
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            for l in f:
                if l.startswith("0::"):
                    return l[3:].rstrip("\n")
    except (FileNotFoundError, ProcessLookupError):
        return None
    except OSError as e:
        raise Unknown(f"/proc/{pid}/cgroup: {e}")
    raise Unknown(f"/proc/{pid}/cgroup: no cgroup v2 line")
def inside(cg): return cg is None or cg == BOUNDARY or cg.startswith(BOUNDARY + "/")
def scan():
    # Every live sandbox process; an entry that cannot be judged is collected, never skipped as "not ours".
    found, unknown = [], []
    for e in os.listdir("/proc"):
        if not e.isdigit():
            continue
        try:
            d = status(e)
            if d is None:
                continue
            if sandbox(d, e) and alive(e):
                found.append((int(e), d.get("Name", "?"), uids(d, e), cgroup(e)))
        except Unknown as x:
            unknown.append(str(x))
    return found, unknown
def show(p): return f"pid {p[0]} ({p[1]}) uids {p[2][0]},{p[2][1]},{p[2][2]},{p[2][3]} cgroup {p[3]}"
def kill(pid):
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        d = status(pid)   # read after the pidfd exists: a reused pid shows its new owner, and the pidfd still names the old process
        if d is not None and sandbox(d, pid):
            signal.pidfd_send_signal(fd, signal.SIGKILL)
    except (ProcessLookupError, Unknown):
        pass
    finally:
        os.close(fd)
def uidkill():
    # Step 3: one kill(-1, SIGKILL) per uid of the set, as that uid. The kernel signals every process whose real
    # or saved uid is that uid, and every process in a user namespace that uid owns, in one pass under the task
    # list lock: a fork cannot race it, and a process that changes its pid on every fork dies like any other
    # (Phase 2.6.17, C16-2: a /proc snapshot never sees such a process reliably). A forked child does it, in its
    # own session, on /dev/null, with no other descriptor: setresuid(u, u, 0) keeps 0 as the saved uid (to switch
    # back) and empties the effective capabilities (no CAP_KILL: only the processes of that uid are signalled), and
    # leaves the child non-dumpable (no ptrace, no /proc/PID/fd for anyone but root). While it is uid u, processes
    # of u can signal it: a child that was stopped or killed, or did not finish in time, means not every uid was
    # signalled, and the result is "cannot tell" (exit 3), never success.
    # Its bound (2.6.19, C18-7): every kill(-1) walks every process, so the cost is uids x processes (measured on
    # 6.1: about 0.12 us per pair; 4x that here, plus 10 s). It must fit in what is left of the teardown budget
    # (SB_BUDGET_LEFT, below the TimeoutStopSec of systemd): a kill that cannot finish in it does not start.
    n = sum(b - a + 1 for a, b in ranges)
    procs = sum(1 for e in os.listdir("/proc") if e.isdigit())
    limit = 10 + n / 5000 + n * (procs + 64) * 0.5e-6
    left = float(os.environ["SB_BUDGET_LEFT"])
    if limit > left:
        return f"needs up to {limit:.0f} s ({n} uids x {procs} processes), but only {left:.0f} s of the teardown budget are left"
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.setsid()
            null = os.open("/dev/null", os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(null, fd)
            os.closerange(3, 65536)
            for a, b in ranges:
                for u in range(a, b + 1):
                    try:
                        os.setresuid(u, u, 0)
                    except OSError as e:
                        if e.errno == errno.EINVAL:   # uid not mapped in this user namespace (only in test namespaces)
                            continue
                        raise
                    try:
                        os.kill(-1, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    os.setresuid(0, 0, 0)
            code = 0
        finally:
            os._exit(code)
    end = time.monotonic() + limit
    while True:
        r, st = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
        if r:
            if os.WIFSTOPPED(st):
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                return "was stopped"
            return None if os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0 else f"ended with wait status {st:#x}"
        if time.monotonic() > end:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            return f"did not finish within {limit:.0f} s"
        time.sleep(0.005)
if mode == "uidkill":
    why = uidkill()
    if why:
        print(f"  per-uid kill over {sum(b - a + 1 for a, b in ranges)} uids {why}")
    sys.exit(3 if why else 0)
outside = {}
if mode == "kill":
    for _ in range(20):
        procs, unknown = scan()
        if not procs:
            break
        for p in procs:
            if not inside(p[3]):
                outside[p[0]] = p
            kill(p[0])
        time.sleep(0.05)
    for p in outside.values():
        print(f"  outside the containment cgroup {BOUNDARY}: {show(p)}")
    for u in unknown:
        print(f"  cannot tell: {u}")
    sys.exit(3 if unknown else 4 if outside else 0)
procs, unknown = scan()
for p in procs:
    print(f"  {show(p)}" + ("" if inside(p[3]) else " (outside the containment cgroup)"))
for u in unknown:
    print(f"  cannot tell: {u}")
sys.exit(3 if unknown else 1 if procs else 0)'

# Conntrack hygiene (Phase 2.6.19, C18-2 and C18-6), part of every kill: `flows pre|post UID RANGES...`.
FLOWS='import errno, os, socket, struct, sys
# flows UID RANGES...: conntrack hygiene for the sandbox (Phase 2.6.19, C18-2/C18-6). ctnetlink + sock_diag, no tools.
#  1. every conntrack entry with the admitted bit loses it (and its generation) and gets the touched bit;
#  2. every TCP/UDP socket of a sandbox uid in this network namespace (orphans included): its entries get touched;
#  3. with "post": a sandbox socket without a conntrack entry is destroyed (SOCK_DESTROY); any admitted entry left fails.
# Output: one line per problem; exit 0 clean, 3 cannot tell.
ADMITTED, TOUCHED, GENMASK = 0x02000000, 0x04000000, 0x00f00000
phase, uid = sys.argv[1], int(sys.argv[2])
ranges = [(uid, uid)] + [tuple(map(int, r.split("-"))) for r in sys.argv[3:]]
def ours(u): return any(a <= u <= b for a, b in ranges)
NLMSG_ERROR, NLMSG_DONE = 2, 3
F_REQ, F_ACK, F_DUMP = 1, 4, 0x300
seq = [0]
def nl(proto):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, proto)
    s.bind((0, 0))
    return s
def attr(t, data): 
    a = struct.pack("HH", 4 + len(data), t) + data
    return a + b"\0" * (-len(a) % 4)
def attrs(buf):
    out, i = {}, 0
    while i + 4 <= len(buf):
        ln, t = struct.unpack_from("HH", buf, i)
        if ln < 4: break
        out[t & 0x3fff] = buf[i + 4:i + ln]
        i += (ln + 3) & ~3
    return out
def request(s, mtype, flags, payload):
    seq[0] += 1
    s.send(struct.pack("IHHII", 16 + len(payload), mtype, flags, seq[0], 0) + payload)
    msgs = []
    while True:
        data = s.recv(1 << 20)
        i = 0
        while i < len(data):
            ln, t, fl, sq, _ = struct.unpack_from("IHHII", data, i)
            body = data[i + 16:i + ln]
            i += (ln + 3) & ~3
            if sq != seq[0]: continue
            if t == NLMSG_DONE: return msgs
            if t == NLMSG_ERROR:
                err = struct.unpack_from("i", body)[0]
                if err: raise OSError(-err, os.strerror(-err))
                return msgs
            msgs.append((t, body))
            if not flags & F_DUMP: return msgs
def tuple_key(raw):
    a = attrs(raw); ip = attrs(a.get(1, b"")); pr = attrs(a.get(2, b""))
    src = ip.get(1) or ip.get(3); dst = ip.get(2) or ip.get(4)
    num = pr.get(1, b"\0")[0]
    sp = struct.unpack(">H", pr[2])[0] if 2 in pr else 0
    dp = struct.unpack(">H", pr[3])[0] if 3 in pr else 0
    return num, src, sp, dst, dp
def ct_dump(s):
    out = []
    for t, body in request(s, (1 << 8) | 1, F_REQ | F_DUMP, struct.pack("BBH", socket.AF_UNSPEC, 0, 0)):
        fam = body[0]; a = attrs(body[4:])
        if 1 not in a: continue
        mark = struct.unpack(">I", a[8])[0] if 8 in a else 0
        out.append((fam, a, mark))
    return out
def ct_set_mark(s, fam, a, mark):
    p = struct.pack("BBH", fam, 0, 0) + attr(1 | 0x8000, a[1]) + (attr(7, a[7]) if 7 in a else b"") + attr(8, struct.pack(">I", mark))
    try:
        request(s, (1 << 8) | 0, F_REQ | F_ACK, p)
    except OSError as e:
        if e.errno != errno.ENOENT: raise   # the entry ended meanwhile
def socks(s):
    out = []
    for fam in (socket.AF_INET, socket.AF_INET6):
        for proto in (socket.IPPROTO_TCP, socket.IPPROTO_UDP):
            req = struct.pack("BBBBI", fam, proto, 0, 0, 0xffffffff) + bytes(48)
            for t, body in request(s, 20, F_REQ | F_DUMP, req):
                if len(body) < 72: continue
                sid = body[4:52]
                sp, dp = struct.unpack(">HH", sid[:4])
                n = 4 if fam == socket.AF_INET else 16
                src, dst = sid[4:4 + n], sid[20:20 + n]
                u = struct.unpack_from("I", body, 64)[0]
                if ours(u):
                    out.append((fam, proto, body[1], src, sp, dst, dp, sid))
    return out
def matches(sk, key):
    fam, proto, state, src, sp, dst, dp, _ = sk
    num, ksrc, ksp, kdst, kdp = key
    if num != proto or ksp != sp: return False
    if any(src) and ksrc != src: return False
    if dp and (kdp != dp or kdst != dst): return False
    return True
def destroy(s, sk):
    fam, proto, state, src, sp, dst, dp, sid = sk
    req = struct.pack("BBBBI", fam, proto, 0, 0, 1 << state) + sid
    request(s, 21, F_REQ | F_ACK, req)
problems = []
try:
    ct, sd = nl(12), nl(4)   # NETLINK_NETFILTER, NETLINK_SOCK_DIAG
    entries = ct_dump(ct)
    sk = socks(sd)
    for fam, a, mark in entries:
        new = mark
        if mark & ADMITTED: new = (mark & ~(ADMITTED | GENMASK)) | TOUCHED
        if not new & TOUCHED and any(matches(x, tuple_key(a[1])) or matches(x, tuple_key(a.get(2, b""))) for x in sk):
            new |= TOUCHED
        if new != mark: ct_set_mark(ct, fam, a, new)
    if phase == "post":
        entries = ct_dump(ct)
        for fam, a, mark in entries:
            if mark & ADMITTED: problems.append(f"conntrack entry {tuple_key(a[1])} is still admitted")
        for x in socks(sd):
            hit = [m for f, a, m in entries if matches(x, tuple_key(a[1])) or matches(x, tuple_key(a.get(2, b"")))]
            if hit and all(m & TOUCHED for m in hit): continue
            if x[2] == 10 and not x[6]: continue   # an idle listener sends nothing
            try:
                destroy(sd, x)
            except OSError as e:
                problems.append(f"sandbox socket {x[1]}:{x[4]}->{x[6]} has no touched conntrack entry and cannot be destroyed: {e}")
except OSError as e:
    problems.append(f"conntrack/sock_diag: {e}")
for p in problems: print(f"  cannot tell: {p}")
sys.exit(3 if problems else 0)'

# The containment boundary (Phase 2.6.19, C18-1): the cgroup v2 subtree user-SUID.slice. It holds user@SUID.service with
# its delegated subtree and every logind session of the account, and root-started sandbox commands are put there too
# (install-verifier.sh, check-network.sh). Membership is inherited on fork, exec, setuid and unshare, and leaving needs
# write access to cgroup.procs of the common ancestor (root's), so nothing started inside can get out; cgroup.kill
# kills the whole subtree, new forks included, whatever their uids; populated is the kernel's own count.
boundary() { echo "/user.slice/user-$SBID_UID.slice"; }
base() { echo "$CG$(boundary)"; }

# empty | absent | populated | unknown (...): the containment subtree, from the kernel.
cg_state() {
	local b ev
	[ "$(stat -fc %T "$CG" 2>/dev/null)" = cgroup2fs ] || { echo "unknown ($CG is not a cgroup2 mount)"; return; }
	b="$(base)"
	[ -e "$b" ] || { echo absent; return; }
	ev="$(cat "$b/cgroup.events" 2>/dev/null)" || { echo "unknown ($b/cgroup.events unreadable)"; return; }
	case $'\n'"$ev"$'\n' in
	*$'\n''populated 0'$'\n'*) echo empty ;;
	*$'\n''populated 1'$'\n'*) echo populated ;;
	*) echo "unknown ($b/cgroup.events has no populated line)" ;;
	esac
}

# The uid ranges to kill (besides SBID_UID): subordinate, retired and, for STALE, the new ones. Set by set_ranges.
RANGES=""
set_ranges() {
	# shellcheck disable=SC2046,SC2086
	RANGES="$(_sbid_ranges $(sbid_kill_ranges) $([ "$SBID_STATE" != STALE ] || echo $SBID_STALE_SUBUIDS) --)"
}
# Teardown budget (2.6.19, C18-7): every teardown finishes, successfully or failing closed, within BUDGET seconds of its
# start, below systemd's TimeoutStopSec=300 for dep-verifier and dep-sandbox-firewall (a stop that systemd kills leaves
# the markers, but reports a timeout instead of the reason).
BUDGET=270
budget_left() { echo $((BUDGET - SECONDS)); }
py() { SB_BOUNDARY="$(boundary)" SB_BUDGET_LEFT="$(budget_left)" python3 -I -S -c "$@"; }
# Doubts collected by the kill; any of them makes the run "cannot tell" (exit 3), whatever the final snapshot says.
DOUBT=""
doubt() { DOUBT="$DOUBT; $*"; log "$*"; }
sweep_kill() {
	local out rc
	# shellcheck disable=SC2086
	out="$(py "$SWEEP" kill "$SBID_UID" $RANGES)"; rc=$?
	[ -z "$out" ] || printf '%s\n' "$out" >&2
	case "$rc" in
	0) ;;
	4) doubt "containment violation: sandbox processes ran outside $(boundary) (killed; this run cannot prove that nothing else is out there)" ;;
	*) doubt "the uid sweep could not judge every process" ;;
	esac
}
uid_kill() {
	local out
	# shellcheck disable=SC2086
	out="$(py "$SWEEP" uidkill "$SBID_UID" $RANGES 9>&-)" || { [ -z "$out" ] || printf '%s\n' "$out" >&2; doubt "the per-uid kill did not complete"; }
}
flows() { # pre|post
	local out
	# shellcheck disable=SC2086
	out="$(py "$FLOWS" "$1" "$SBID_UID" $RANGES)" || { [ -z "$out" ] || printf '%s\n' "$out" >&2; doubt "conntrack: old admissions or sandbox flows could not all be revoked"; }
}
# Kill, in this order (nothing the sandbox controls runs before the root steps):
#   0. conntrack: every admitted flow loses its admission, every flow of a sandbox socket is marked touched (C18-2/C18-6);
#   1. cgroup.kill of the containment boundary -- THE kill: fork-race-free and independent of uids and pids;
#   2. root /proc sweep: kills, and records every sandbox process OUTSIDE the boundary (a containment violation);
#   3. the per-uid kill(-1) pass: for a fixed-uid process outside the boundary that the sweep could not see;
#   4. the sweep again; 5. conntrack again, then verified: no admitted entry left, no sandbox socket untracked.
kill_all() {
	local b
	b="$(base)"
	flows pre
	if [ -e "$b" ]; then echo 1 >"$b/cgroup.kill" 2>/dev/null || doubt "cgroup.kill of $b failed"; fi
	sweep_kill
	uid_kill
	sweep_kill
	flows post
}

# 0 when the containment subtree is empty or gone (the kernel's populated count), nothing with a sandbox uid lives
# anywhere, and the kill recorded no doubt (polls up to ~10 s for the kernel to finish reaping); otherwise 1
# (survivors, listed) or 3 (cannot tell: a doubt, an unreadable state, or a containment violation).
verify_empty() {
	local out rc cg i
	for i in $(seq 100); do
		# shellcheck disable=SC2086
		out="$(py "$SWEEP" list "$SBID_UID" $RANGES)"; rc=$?
		cg="$(cg_state)"
		if [ "$rc" = 0 ] && { [ "$cg" = empty ] || [ "$cg" = absent ]; }; then
			# Containment holds only while no sandbox process can switch uids or be started from a sandbox-owned
			# setuid file outside the boundary (C18-1): no setuid path, checked now. The result cannot change through
			# anything the sandbox does: it can only write where the scan already finds a writable place.
			if ! out="$(sbid_setuid_scan exposure 2>&1)"; then
				printf '%s\n' "$out" >&2
				doubt "setuid exposure: the sandbox can create or use setuid/setgid files on a filesystem mounted without nosuid, or that cannot be checked (docs/runbook.md, Setuid exposure)"
			fi
			[ -z "$DOUBT" ] && return 0
			log "nothing is left, but this run cannot prove it:${DOUBT#;}"
			return 3
		fi
		[ "$rc" = 0 ] || [ "$rc" = 1 ] || break
		case "$cg" in unknown*) break ;; esac
		[ "$i" -lt 100 ] && sleep 0.1
	done
	log "processes with a sandbox uid (${SBID_UID} ${RANGES}): $([ "$rc" = 0 ] && echo none || echo)"
	[ -z "$out" ] || printf '%s\n' "$out" >&2
	log "containment cgroup $(base): $cg"
	case "$rc:$cg" in 3:* | *:unknown*) return 3 ;; esac
	[ "$rc" != 0 ] && [ "$rc" != 1 ] && return 3
	return 1
}

# Is the live table exactly the installed rules, with the identity's uid set? 0 yes; 1 no (reason on stderr).
table_ok() {
	local live want elems
	live="$(nft list table inet dep_sandbox 2>/dev/null)" || { log "the table inet dep_sandbox is not loaded"; return 1; }
	_sbid_root_file "$RULES" || { log "$RULES missing or not root's"; return 1; }
	# The installed file, loaded into a throwaway network namespace and listed by the same nft: the live
	# table must be identical but for its counters.
	want="$(unshare -n sh -c 'nft -f "$1" && nft list table inet dep_sandbox' sh "$RULES" 2>&1)" || { log "$RULES does not load: $want"; return 1; }
	strip() { sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/'; }
	[ "$(strip <<<"$live")" = "$(strip <<<"$want")" ] || { log "the live table inet dep_sandbox differs from $RULES"; return 1; }
	elems="$(nft -j list set inet dep_sandbox sandbox_uids 2>/dev/null | python3 -I -S -c 'import json, sys
for o in json.load(sys.stdin)["nftables"]:
    for e in o.get("set", {}).get("elem", []):
        print(f"{e}-{e}" if isinstance(e, int) else "{}-{}".format(*e["range"]))' 2>/dev/null | sort -n -t- -k1,1 | tr '\n' ' ')"
	want="$(for r in "$SBID_UID-$SBID_UID" $SBID_SUBUIDS $SBID_RETIRED; do echo "$r"; done | sort -n -t- -k1,1 | tr '\n' ' ')"
	[ -n "$elems" ] && [ "$elems" = "$want" ] || { log "set sandbox_uids is '${elems% }', the identity says '${want% }'"; return 1; }
}

identity() { # load and judge; sets SBID_*, SBID_STATE; 0 only for identity OK
	if ! sbid_load; then log "identity unknown: $SBID_WHY"; SBID_STATE=NOFILE; return 1; fi
	sbid_account_state || { log "identity $SBID_STATE: $SBID_WHY"; return 1; }
}
# From here a teardown is not complete until a verified kill says so (A14-F1). Refuses to go on if the marker
# cannot be written: then no gate would know. Prints the marker's modification time.
mark_pending() {
	[ ! -L "$PENDING" ] && touch -- "$PENDING" && [ -f "$PENDING" ] || { log "cannot create $PENDING; refusing"; exit 3; }
	stat -c %.9Y -- "$PENDING"
}
# After a verified kill that started at marker time $1: remove the marker, unless someone set it again since (a
# later request: its processes may postdate this kill, so it stays for its own run).
clear_pending() {
	if [ "$(stat -c %.9Y -- "$PENDING" 2>/dev/null)" = "$1" ]; then rm -f -- "$PENDING"; else log "$PENDING was set again during this run; it stays"; fi
}

case "$MODE" in
gate | gate-manager)
	if [ "$MODE" = gate-manager ]; then take_lock shared 0 || exit 1; else take_lock shared 60 || exit 1; fi
	identity || { log "gate: refusing to start: the sandbox identity is $SBID_STATE, not OK (rerun install-firewall.sh after a deliberate change)"; exit 1; }
	if [ -e "$PENDING" ] || [ -L "$PENDING" ]; then
		log "gate: refusing to start: $PENDING exists (a sandbox teardown or firewall install did not finish its verified kill; run $0, then retry)"
		exit 1
	fi
	if [ -e "$MAINT" ] && nft list table inet dep_sandbox >/dev/null 2>&1; then
		log "gate: refusing to start: maintenance ($MAINT) was not ended by install-firewall.sh --apply, which kills what ran without the table"
		exit 1
	fi
	if table_ok; then echo "sandbox-cleanup: gate PASS: table inet dep_sandbox loaded as installed, sandbox uids $(sbid_nft_elements)"; exit 0; fi
	if [ "$MODE" = gate-manager ] && [ -f "$MAINT" ] && [ ! -L "$MAINT" ] && [ "$(stat -c %u "$MAINT")" = 0 ] \
		&& ! nft list table inet dep_sandbox >/dev/null 2>&1; then
		echo "sandbox-cleanup: gate PASS (MAINTENANCE): no sandbox firewall, $MAINT present (rollback-firewall.sh --maintenance); the verifier cannot start"
		exit 0
	fi
	log "gate: refusing to start: the sandbox firewall is not in place"
	exit 1 ;;
cleanup | kill)
	# The marker before the lock wait (2.6.17, C16-6): a cleanup killed or timed out while it waits leaves it.
	# --kill (install-firewall.sh --retire-old-ranges, under its lock) neither sets nor clears it.
	[ "$MODE" = kill ] || mark_pending >/dev/null
	take_lock exclusive 120 || exit 1
	t0=""; [ "$MODE" = kill ] || t0="$(mark_pending)"
	identity
	case "$SBID_STATE" in NOFILE | MISMATCH) log "nothing killed: the sandbox identity is not known"; exit 3 ;; esac
	set_ranges   # STALE: the recorded and the current ranges are both the sandbox's
	kill_all
	verify_empty; rc=$?
	systemctl reset-failed "user@$SBID_UID.service" >/dev/null 2>&1   # neither starts nor stops anything
	if [ "$rc" = 0 ]; then
		echo "sandbox-cleanup: no process with a sandbox uid (${SBID_UID} ${RANGES}) is left, containment cgroup $(boundary) $(cg_state)"
		if [ "$MODE" = kill ]; then case "$SBID_STATE" in OK | STALE) exit 0 ;; esac
		elif [ "$SBID_STATE" = OK ]; then clear_pending "$t0"; exit 0; fi
		log "but the identity is $SBID_STATE: exit 3 (no firewall may be removed on this basis)"; exit 3
	fi
	log "FAILED: not every sandbox process is proven gone; the firewall must stay"
	exit "$rc" ;;
remove-firewall)
	take_lock exclusive 120 || exit 1
	identity
	case "$SBID_STATE" in
	OK) ;;
	MISSING | UNKNOWN | STALE)
		set_ranges
		mark_pending >/dev/null; kill_all; verify_empty; log "refusing: identity $SBID_STATE (killed by the recorded uids); the table stays"; exit 3 ;;
	*) log "refusing: identity $SBID_STATE; the table stays"; exit 3 ;;
	esac
	# The verifier must be down and not about to come back: only inactive or failed are accepted (B12-F2:
	# activating -- start-pre or a pending auto-restart -- and deactivating are refused). A verifier start that
	# begins now waits on the lock in its gate and then finds the table gone; a manager start fails at once.
	vs="$(systemctl show -p LoadState -p ActiveState -p SubState dep-verifier.service 2>/dev/null | sort | tr '\n' ' ')"
	case "$vs" in
	*"LoadState=not-found"*) ;;
	*"ActiveState=inactive "* | *"ActiveState=failed "*) ;;
	*) log "refusing: dep-verifier.service is not stopped (${vs:-systemctl show failed}); the table stays"; exit 1 ;;
	esac
	set_ranges
	t0="$(mark_pending)"
	timeout 60 systemctl stop "user@$SBID_UID.service" >/dev/null 2>&1 9>&- || log "stopping user@$SBID_UID.service failed or timed out; killing"
	kill_all
	verify_empty; rc=$?
	if [ "$rc" != 0 ]; then log "refusing: sandbox processes may survive; the table stays"; exit "$rc"; fi
	# Whatever ends the firewall also ends maintenance (2.6.19, C18-3): a marker left by an earlier
	# rollback-firewall.sh --maintenance would let the user manager start without the table. Only
	# rollback-firewall.sh --maintenance sets it again, after this, under the same lock.
	rm -f -- "$MAINT" && [ ! -e "$MAINT" ] && [ ! -L "$MAINT" ] || { log "cannot remove $MAINT; the table stays"; exit 3; }
	if nft list table inet dep_sandbox >/dev/null 2>&1; then
		nft delete table inet dep_sandbox || { log "nft delete failed; the table stays"; exit 1; }
	fi
	nft list table inet dep_sandbox >/dev/null 2>&1 && { log "the table is still present"; exit 1; }
	systemctl reset-failed "user@$SBID_UID.service" >/dev/null 2>&1
	clear_pending "$t0"
	echo "sandbox-cleanup: no sandbox process left; table inet dep_sandbox removed; dep-sandbox's user manager cannot start until it is back"
	exit 0 ;;
esac
