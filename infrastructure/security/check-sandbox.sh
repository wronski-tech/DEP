#!/bin/bash
# Sandbox smoke test for the DEP execution host (docs/execution-plane.md, "Acceptance").
#
# Starts containers through the dep-sandbox Podman socket with the verifier's own flags (see
# apps/api/src/dep_api/verifier/sandbox.py) and asserts each control from inside and outside the
# container. Uses only synthetic canaries; no real secret is read or needed. Run as root after
# install-verifier.sh, setup-sandbox-fs.sh and install-firewall.sh.
#
#   sudo ./check-sandbox.sh [--image IMAGE] [--proxy GATEWAY:3128] [--apparmor-policy required|accept-unconfined]
#
# --proxy defaults to DEP_VERIFIER_EGRESS_PROXY from /etc/dep-verifier/verifier.env, else the default
# gateway (pasta maps it to the host's 127.0.0.1, where the proxy listens). The AppArmor policy is the
# one check-host.sh uses (default required; /etc/dep-verifier/host-policy.env).
#
# Exit code 1 when any check fails. Removes everything it creates, also on failure.
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

IMAGE="localhost/dep-sandbox-photonics:1"
PROXY=""
POLICY=""
SOCKET="unix:///run/dep-sandbox/podman.sock"
SECCOMP=/etc/dep-verifier/seccomp.json
WORK=/srv/dep-sandbox/work
while [ $# -gt 0 ]; do
	case "$1" in
	--image) IMAGE="$2"; shift 2 ;;
	--proxy) PROXY="$2"; shift 2 ;;
	--work) WORK="$2"; shift 2 ;;
	--apparmor-policy) POLICY="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ "$EUID" = 0 ] || { echo "run as root" >&2; exit 2; }
if [ -z "$PROXY" ]; then
	PROXY="$(sed -n 's|^DEP_VERIFIER_EGRESS_PROXY=http://||p' /etc/dep-verifier/verifier.env 2>/dev/null | tail -1)"
	[ -n "$PROXY" ] || PROXY="$(ip -4 route show default | awk '{print $3; exit}'):3128"
fi
[[ "$PROXY" =~ ^[0-9.]+:[0-9]{1,5}$ ]] || { echo "invalid --proxy" >&2; exit 2; }
if [ -z "$POLICY" ] && [ -r /etc/dep-verifier/host-policy.env ]; then
	POLICY="$(sed -n 's/^DEP_APPARMOR_POLICY=\([a-z-]*\).*/\1/p' /etc/dep-verifier/host-policy.env | tail -1)"
fi
POLICY="${POLICY:-required}"
case "$POLICY" in required|accept-unconfined) ;; *) echo "invalid --apparmor-policy" >&2; exit 2 ;; esac

SUID="$(id -u dep-sandbox)"
TAG="dep-smoke-$$"
RUN="$WORK/$TAG"
FAILED=0
pr() { sudo -u dep-verifier -H /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin CONTAINER_HOST="$SOCKET" podman --remote "$@"; }
row() { printf '%-5s %-55s %s\n' "$1" "$2" "$3"; [ "$1" != FAIL ] || FAILED=1; }
check() { # description condition-result detail
	if [ "$2" = 0 ]; then row PASS "$1" "$3"; else row FAIL "$1" "$3"; fi
}
cleanup() {
	for c in $(pr ps -a --filter "label=dep.smoke=$TAG" --format '{{.Names}}' 2>/dev/null); do pr rm -f -t 0 "$c" >/dev/null 2>&1 || true; done
	rm -rf "${CANARY_DIR:-/nonexistent-dep}" 2>/dev/null || true
	if [ -d "$RUN" ]; then
		pr run --rm --user 10001:10001 --network none --mount "type=bind,source=$RUN,target=/t" --entrypoint /bin/sh "$IMAGE" -c 'find /t -mindepth 1 -delete' >/dev/null 2>&1 || true
		rm -rf "$RUN"
	fi
}
trap cleanup EXIT

# Exactly the verifier's hardening (ContainerRuntime.create_args), plus the limits under test.
HARDEN=(--user 10001:10001 --cap-drop ALL --security-opt no-new-privileges --security-opt "seccomp=$SECCOMP"
	--read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m --ipc private --ulimit core=0 --pull never --init
	--label "dep.verifier=1" --label "dep.smoke=$TAG")
sbx() { pr run --rm "${HARDEN[@]}" "$@"; }

# Synthetic canaries in places the sandbox must never see.
CANARY="DEP-CANARY-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
CANARY_DIR="$(mktemp -d /var/lib/dep-verifier/smoke-XXXXXX)"
echo "$CANARY" >"$CANARY_DIR/fake_fork_key"
chown -R dep-verifier:dep-verifier "$CANARY_DIR"; chmod 0700 "$CANARY_DIR"
install -d -o dep-verifier -g dep-sandbox -m 0750 "$RUN"
install -d -o dep-verifier -g dep-verifier -m 0777 "$RUN/ws"

echo "== identity and privileges =="
out="$(sbx --network none --memory 256m --memory-swap 256m --cpus 0.5 --pids-limit 64 --entrypoint /bin/sh "$IMAGE" -c '
id -u; id -g; id -G
grep -E "^(CapEff|CapBnd|NoNewPrivs|Seccomp):" /proc/self/status
echo "apparmor=$(cat /proc/self/attr/apparmor/current 2>/dev/null || cat /proc/self/attr/current 2>/dev/null || echo n/a)"
cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max /sys/fs/cgroup/cpu.max /sys/fs/cgroup/pids.max
ls /var/run/docker.sock /run/docker.sock /run/podman/podman.sock /run/dep-sandbox/podman.sock /run/user 2>&1 | grep -c "No such file"
touch /etc/x 2>&1 | grep -c "Read-only"
su -c true root </dev/null 2>&1 | head -1
env')"
line() { sed -n "${1}p" <<<"$out"; }
check "runs as UID 10001" "$([ "$(line 1)" = 10001 ]; echo $?)" "uid=$(line 1)"
check "runs as GID 10001, no supplementary root group" "$([ "$(line 2)" = 10001 ] && ! grep -qw 0 <<<"$(line 3)"; echo $?)" "gid=$(line 2) groups=$(line 3)"
check "no effective capabilities" "$(grep -q 'CapEff:	0000000000000000' <<<"$out"; echo $?)" "$(grep CapEff <<<"$out" | tr -s '\t ' ' ')"
check "no capability bounding set" "$(grep -q 'CapBnd:	0000000000000000' <<<"$out"; echo $?)" "$(grep CapBnd <<<"$out" | tr -s '\t ' ' ')"
check "NoNewPrivs" "$(grep -q 'NoNewPrivs:	1' <<<"$out"; echo $?)" "$(grep NoNewPrivs <<<"$out" | tr -s '\t ' ' ')"
check "seccomp filter mode" "$(grep -q 'Seccomp:	2' <<<"$out"; echo $?)" "$(grep 'Seccomp:' <<<"$out" | tr -s '\t ' ' ')"
aa="$(sed -n 's/^apparmor=//p' <<<"$out" | head -1)"
aa_row="$("$(dirname "$0")/check-apparmor.sh" --policy "$POLICY" --container-label "${aa:-n/a}" | grep '|apparmor-containers|')"
IFS='|' read -r aa_st _ aa_msg <<<"$aa_row"
case "$aa_st" in PASS|FAIL|WARN) row "$aa_st" "AppArmor confinement of the container" "$aa_msg" ;; *) row NOTE "AppArmor confinement of the container (NOT TESTED)" "$aa_msg" ;; esac
check "memory limit 256 MiB in the container" "$([ "$(sed -n '/^[0-9]\{9\}$/p' <<<"$out" | head -1)" = 268435456 ]; echo $?)" "memory.max=$(grep -m1 -E '^[0-9]{9}$' <<<"$out")"
check "no swap" "$(grep -qx 0 <<<"$out"; echo $?)" "memory.swap.max=0"
check "CPU quota 0.5" "$(grep -qx '50000 100000' <<<"$out"; echo $?)" "cpu.max=$(grep -E '^[0-9]+ 100000$' <<<"$out")"
check "PID limit 64" "$(grep -qx 64 <<<"$out"; echo $?)" "pids.max=64"
check "no Docker/Podman socket, no /run/user" "$(grep -qx 5 <<<"$out"; echo $?)" "5 of 5 paths absent"
check "read-only root filesystem" "$(grep -qx 1 <<<"$out"; echo $?)" "/etc not writable"
# GPG_KEY is the python base image's public release-signing key ID (Dockerfile ENV), not a secret.
leaked="$(grep -E '^[A-Za-z_]*(TOKEN|KEY|PASSWORD|SECRET|DATABASE_URL|SSH_AUTH)[A-Za-z_]*=' <<<"$out" | grep -v '^GPG_KEY=' | cut -d= -f1 | tr '\n' ' ')"
check "no secrets in the environment" "$([ -z "$leaked" ]; echo $?)" "${leaked:-no credential-like variables}"

echo "== limits enforced (from the host side and by behaviour) =="
pr run -d --name "$TAG-lim" "${HARDEN[@]}" --network none --memory 128m --memory-swap 128m --cpus 0.5 --pids-limit 32 --entrypoint /bin/sh "$IMAGE" -c 'sleep 30' >/dev/null
sleep 1
cid="$(pr inspect --format '{{.Id}}' "$TAG-lim")"
cg="/sys/fs/cgroup/user.slice/user-$SUID.slice/user@$SUID.service/user.slice/libpod-$cid.scope"
[ -d "$cg/container" ] && cg="$cg/container"
host_mem="$(cat "$cg/memory.max" 2>/dev/null)"; host_cpu="$(cat "$cg/cpu.max" 2>/dev/null)"; host_pids="$(cat "$cg/pids.max" 2>/dev/null)"
check "host cgroup: memory.max" "$([ "$host_mem" = 134217728 ]; echo $?)" "$host_mem"
check "host cgroup: cpu.max" "$([ "$host_cpu" = "50000 100000" ]; echo $?)" "$host_cpu"
check "host cgroup: pids.max" "$([ "$host_pids" = 32 ]; echo $?)" "$host_pids"
owner="$(ps -o user= -p "$(cat "$cg/cgroup.procs" | head -1)" 2>/dev/null)"
check "container processes owned by dep-sandbox's subordinate IDs" "$([ -n "$owner" ] && [ "$owner" != root ] && [ "$owner" != dep-verifier ]; echo $?)" "host user: $owner"
pr rm -f -t 0 "$TAG-lim" >/dev/null
# One process (the container's main process under --init) allocates 400 MiB against a 64 MiB limit.
oom="$(sbx --network none --memory 64m --memory-swap 64m --entrypoint python3 "$IMAGE" -c 'b = bytearray(400 * 2**20); print("survived")' 2>&1; echo "exit=$?")"
check "memory limit kills an allocation of 400 MiB (OOM)" "$(! grep -q survived <<<"$oom" && grep -q 'exit=137' <<<"$oom"; echo $?)" "$(tail -1 <<<"$oom")"
fork="$(sbx --network none --pids-limit 32 --entrypoint /bin/sh "$IMAGE" -c 'for i in $(seq 200); do sleep 5 & done 2>&1 | grep -c "fork\|Resource" ; true' 2>&1)"
check "fork bomb stopped by the PID limit" "$([ "${fork:-0}" -gt 0 ] 2>/dev/null; echo $?)" "$fork fork failures"
pr run -d --name "$TAG-cpu" "${HARDEN[@]}" --network none --cpus 0.5 --entrypoint /bin/sh "$IMAGE" -c 'while :; do :; done' >/dev/null
cpu_cg="/sys/fs/cgroup/user.slice/user-$SUID.slice/user@$SUID.service/user.slice/libpod-$(pr inspect --format '{{.Id}}' "$TAG-cpu").scope"
u0="$(awk '/usage_usec/ {print $2}' "$cpu_cg/cpu.stat")"; sleep 5; u1="$(awk '/usage_usec/ {print $2}' "$cpu_cg/cpu.stat")"
thr="$(awk '/nr_throttled/ {print $2}' "$cpu_cg/cpu.stat")"
pr rm -f -t 0 "$TAG-cpu" >/dev/null
used_ms=$(( (u1 - u0) / 1000 ))
check "busy loop for 5 s gets at most ~0.5 CPU (host cpu.stat)" "$([ "$used_ms" -le 3000 ] && [ "${thr:-0}" -gt 0 ]; echo $?)" "${used_ms} ms CPU in 5000 ms, throttled ${thr} times"

echo "== filesystem =="
fs="$(sbx --network none --mount "type=bind,source=$RUN/ws,target=/workspace" --entrypoint /bin/sh "$IMAGE" -c "
echo canary=\$(cat $CANARY_DIR/fake_fork_key 2>/dev/null || echo unreadable)
echo absent=\$(ls -d /var/lib/dep-publisher /var/lib/dep-verifier /var/lib/dep-sandbox /etc/dep-publisher /etc/dep-verifier /srv/amp-workspaces /srv/dep-verified 2>&1 | grep -c 'No such file')
echo found=\$(grep -rls '$CANARY' / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev 2>/dev/null | head -1)
echo shadow=\$(head -c 200 /etc/shadow >/dev/null 2>&1 && echo readable || echo denied)
echo ws=\$(touch /workspace/ok 2>/dev/null && echo writable || echo denied)
echo usr=\$(touch /usr/x 2>/dev/null && echo writable || echo denied)")"
val() { sed -n "s/^$1=//p" <<<"$fs"; }
check "planted canary key outside the mounts is unreachable" "$([ "$(val canary)" = unreadable ] && [ -z "$(val found)" ]; echo $?)" "read: $(val canary), found on disk: ${CANARY_FOUND:-$(val found)}"
check "verifier/publisher/sandbox/agent host paths do not exist" "$([ "$(val absent)" = 7 ]; echo $?)" "$(val absent) of 7 absent"
check "/etc/shadow not readable" "$([ "$(val shadow)" = denied ]; echo $?)" "$(val shadow) (the image's own file in any case)"
check "only the workspace is writable" "$([ "$(val ws)" = writable ] && [ "$(val usr)" = denied ]; echo $?)" "workspace $(val ws), /usr $(val usr)"

echo "== disk quota =="
q="$(sbx --network none --mount "type=bind,source=$RUN/ws,target=/workspace" --entrypoint /bin/sh "$IMAGE" -c '
echo size_mb=$(df -Pm /workspace | awk "NR==2 {print \$2}")
echo enospc=$(dd if=/dev/zero of=/workspace/fill bs=1M count=999999 2>&1 | grep -c "No space left")
echo x > /workspace/after 2>/dev/null; echo after=$?
echo written=$(stat -c %s /workspace/fill)
rm -f /workspace/fill /workspace/after' 2>&1)"
qv() { sed -n "s/^$1=//p" <<<"$q"; }
quota_mb="$(qv size_mb)"; written_mb=$(( $(qv written) / 1048576 ))
root_after="$(df --output=avail -m / | tail -1)"
check "writes stop at the project quota (ENOSPC)" "$([ "$(qv enospc)" = 1 ] && [ "$(qv after)" != 0 ] && [ "$written_mb" -le "$quota_mb" ]; echo $?)" "quota ${quota_mb} MiB, stopped at ${written_mb} MiB"
check "root filesystem unaffected" "$([ "$root_after" -gt 1024 ]; echo $?)" "$root_after MiB free on /"
tmp="$(sbx --network none --entrypoint /bin/sh "$IMAGE" -c 'dd if=/dev/zero of=/tmp/f bs=1M count=200 2>&1 | grep -c "No space left"; stat -c %s /tmp/f' 2>&1)"
check "/tmp is a 64 MiB tmpfs" "$([ "$(head -1 <<<"$tmp")" = 1 ] && [ "$(tail -1 <<<"$tmp")" -le 67108864 ]; echo $?)" "stopped at $(( $(tail -1 <<<"$tmp") / 1048576 )) MiB"

echo "== seccomp (hardened profile) =="
sc="$(sbx --network none --entrypoint python3 "$IMAGE" -c '
import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
def sc(name, nr, *a):
    r = libc.syscall(nr, *a); e = ctypes.get_errno()
    print(name, "ok" if r >= 0 else errno.errorcode.get(e, str(e)))
sc("unshare_user", 272, 0x10000000); sc("unshare_mnt", 272, 0x20000); sc("mount", 165, b"x", b"/tmp", b"tmpfs", 0, 0)
sc("setns", 308, 0, 0); sc("keyctl", 250, 0, -3, 0); sc("ptrace", 101, 0, 0, 0, 0); sc("bpf", 321, 0, 0, 0)
sc("clone_newuser", 56, 0x10000000 | 17, 0, 0, 0, 0)
import subprocess; print("subprocess", subprocess.run(["true"]).returncode)' 2>&1)"
for s in unshare_user unshare_mnt mount setns keyctl ptrace bpf clone_newuser; do
	v="$(awk -v s="$s" '$1==s {print $2}' <<<"$sc")"
	check "seccomp denies $s" "$([ "$v" = EPERM ] || [ "$v" = ENOSYS ]; echo $?)" "$v"
done
check "ordinary fork/exec still works" "$(grep -q 'subprocess 0' <<<"$sc"; echo $?)" "$(grep subprocess <<<"$sc")"

echo "== network =="
net() { sbx --network "$1" --entrypoint python3 "$IMAGE" -c "import socket,sys
try: socket.create_connection(('$2', $3), 4); print('open')
except OSError as e: print('closed')" 2>/dev/null || echo error; }
check "--network none: no internet" "$([ "$(net none 1.1.1.1 443)" = closed ]; echo $?)" "1.1.1.1:443"
for t in "${PROXY%:*}:22" 169.254.169.254:80 169.254.1.2:22 10.0.0.1:22 192.168.0.1:22 1.1.1.1:443; do
	check "network check: $t blocked" "$([ "$(net pasta "${t%:*}" "${t##*:}")" = closed ]; echo $?)" "pasta"
done
check "network check: egress proxy reachable" "$([ "$(net pasta "${PROXY%:*}" "${PROXY##*:}")" = open ]; echo $?)" "$PROXY"

echo "== cleanup =="
pr run -d --name "$TAG-stuck" "${HARDEN[@]}" --network none --entrypoint /bin/sh "$IMAGE" -c 'trap "" TERM; sleep 600' >/dev/null
t0=$(date +%s); pr rm -f -t 0 "$TAG-stuck" >/dev/null; t1=$(date +%s)
check "a container ignoring SIGTERM is killed and removed" "$(! pr container exists "$TAG-stuck"; echo $?)" "$((t1 - t0)) s"
left="$(pr ps -a --filter "label=dep.smoke=$TAG" --format '{{.Names}}')"
check "no smoke containers left" "$([ -z "$left" ]; echo $?)" "${left:-none}"
# Container processes run under dep-sandbox's subordinate UIDs; none may survive the containers.
# (Run this script alone: containers of check-network.sh or a verification would show up here.)
sub_start="$(awk -F: '$1=="dep-sandbox" {print $2}' /etc/subuid)"; sub_len="$(awk -F: '$1=="dep-sandbox" {print $3}' /etc/subuid)"
procs="$(ps -eo uid=,comm= | awk -v a="$sub_start" -v n="$sub_len" '$1>=a && $1<a+n {print $2}' | tr '\n' ' ')"
check "no container processes left (subordinate UIDs)" "$([ -z "$procs" ]; echo $?)" "${procs:-none}"

[ "$FAILED" = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
exit "$FAILED"
