#!/bin/bash
# Non-loopback listeners on the execution host (Phase 2.6.2 F7, tightened in 2.6.3 and 2.6.5). SSH (TCP 22,
# owned by root and accounted to the ssh/sshd service or ssh.socket) is expected; every other socket
# listening on a non-loopback address is a FAIL unless the Admin recorded an explicit exception for exactly
# that socket AND the systemd unit (cgroup) and user owning it. An exception is reported as WARN
# "ACCEPTED EXCEPTION", never PASS.
#
# Identity is what the kernel records, never the process name (any process can choose its name, B6):
#   - the socket's cgroup: ss -e's last "cgroup:" field (the cgroup the socket was created in); when ss
#     prints no extended fields (UDP on some kernels), the common cgroup of the processes holding it;
#   - the socket's uid: the last "uid:" field (absent means 0) or, without extended fields, the common
#     owner of the holding processes;
#   - every process holding it (every "pid=N,fd=N)" on the line, wherever it appears) must be PID 1 or run
#     in that cgroup (for a socket unit X.socket, also X.service, the service it is passed to), read from
#     /proc/PID/cgroup. A process name imitating "pid=..." only adds a PID that must pass the same test.
#
# Exceptions: /etc/dep-verifier/listener-exceptions (root-owned, not group/other-writable, not a symlink;
# otherwise every exception is ignored and the file itself is a FAIL). One per line:
#   PROTO LOCAL-ADDRESS:PORT CGROUP USER OWNER REASON...
#   udp 0.0.0.0%eth0:68 /system.slice/systemd-networkd.service systemd-network dominik DHCP client; closed in the Hetzner firewall
# PROTO and LOCAL-ADDRESS:PORT exactly as `ss -Hltnu` prints them; CGROUP as this script reports it
# ("cgroup /..."); USER the account owning the socket (name or uid); OWNER is who accepted it; REASON is
# required. Exceptions that match no listener are reported (INFO). Any other cgroup or user is a FAIL.
#
#   check-listeners.sh [--exceptions FILE]
#   check-listeners.sh --from SS_OUTPUT [--exceptions FILE] [--trusted-uid UID] [--proc DIR]   # tests (non-root only)
# SS_OUTPUT is `ss -Hltnupe` output; DIR replaces /proc. Prints "STATUS|id|message" rows.
# Exit 0: no FAIL; 1: a FAIL; 3: no FAIL, but the listening sockets could not be read (NOT TESTED).
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

EXC=/etc/dep-verifier/listener-exceptions FROM="" TRUSTED_UID=0 PROC=/proc
while [ $# -gt 0 ]; do
	case "$1" in
	--exceptions) EXC="$2"; shift 2 ;;
	--from) FROM="$2"; shift 2 ;;
	--trusted-uid) [ "$EUID" != 0 ] || { echo "--trusted-uid is for unprivileged tests only" >&2; exit 2; }; TRUSTED_UID="$2"; shift 2 ;;
	--proc) [ "$EUID" != 0 ] || { echo "--proc is for unprivileged tests only" >&2; exit 2; }; PROC="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
FAILED=0
# One line per row, also when a value in the message spans lines.
row() { printf '%s|%s|%s\n' "$1" "$2" "${3//$'\n'/ }"; [ "$1" = FAIL ] && FAILED=1; return 0; }

if [ -n "$FROM" ]; then listing="$(cat "$FROM")"; rc=$?; else listing="$(ss -Hltnupe)"; rc=$?; fi
if [ "$rc" != 0 ] || ! grep -q . <<<"$listing"; then
	row "NOT TESTED" listeners "ss failed (exit $rc) or listed no socket at all (sshd listens on every host): listeners unknown"
	exit 3
fi
LOOPBACK='^(127\.[0-9.]+|\[::1\]|\[::ffff:127\.[0-9.]+\]|127\.0\.0\.53%lo|127\.0\.0\.54)(%[A-Za-z0-9_.-]+)?:[0-9*]+$'
pid_cgroup() { sed -n 's/^0:://p' "$PROC/$1/cgroup" 2>/dev/null | head -1; }
pid_uid() { stat -c %u "$PROC/$1" 2>/dev/null; }
# identify LINE: sets proto addr cg uid pids, and why (empty when the holders are consistent with cg).
identify() {
	local line=" $1" p c u hc hcs="" hus=""
	read -r proto _ _ _ addr _ <<<"$1"
	pids="$(grep -oE ',pid=[0-9]+,fd=[0-9]+\)' <<<"$line" | sed -E 's/,pid=([0-9]+),.*/\1/' | sort -un | paste -sd, -)"
	cg="$(grep -oE ' cgroup:[^ ]+' <<<"$line" | tail -1)"; cg="${cg# cgroup:}"
	if grep -qE ' ino:[0-9]+' <<<"$line"; then
		u="$(grep -oE ' uid:[0-9]+' <<<"$line" | tail -1)"; uid="${u# uid:}"; uid="${uid:-0}"
	else uid=""; fi
	why=""
	[ -n "$pids" ] || { why="no process shown for it"; return; }
	for p in ${pids//,/ }; do
		[ "$p" = 1 ] && continue
		hc="$(pid_cgroup "$p")"; [ -n "$hc" ] || { why="pid $p is gone or unreadable"; return; }
		hcs="$hcs$hc"$'\n'; hus="$hus$(pid_uid "$p")"$'\n'
	done
	if [ -z "$cg" ]; then   # no extended fields: the holders' common cgroup (only PID 1: /init.scope)
		c="$(grep . <<<"$hcs" | sort -u)"
		[ -z "$c" ] && c=/init.scope
		[ "$(grep -c . <<<"$c")" = 1 ] || { why="its processes run in different cgroups"; return; }
		cg="$c"
	fi
	if [ -z "$uid" ]; then
		u="$(grep . <<<"$hus" | sort -u)"; [ -z "$u" ] && u=0
		[ "$(grep -c . <<<"$u")" = 1 ] || { why="its processes have different owners"; return; }
		uid="$u"
	fi
	while read -r hc; do
		[ -z "$hc" ] || [ "$hc" = "$cg" ] || { [[ "$cg" == *.socket ]] && [ "$hc" = "${cg%.socket}.service" ]; } \
			|| { why="a holding process runs in $hc, not in $cg"; return; }
	done <<<"$hcs"
}

declare -A accepted=() exc_cg=() exc_uid=()
if [ -e "$EXC" ] || [ -L "$EXC" ]; then
	st="$(stat -c '%u %a' -- "$EXC" 2>/dev/null)"
	if [ -L "$EXC" ] || [ -z "$st" ] || { [ "${st% *}" != 0 ] && [ "${st% *}" != "$TRUSTED_UID" ]; } || (( 8#${st#* } & 8#022 )); then
		row FAIL listener-exceptions "$EXC is a symlink, not root-owned or writable by group/others ($st): all exceptions ignored"
	else
		n=0
		while read -r proto addr ecg user owner reason; do
			n=$((n + 1))
			case "$proto" in ''|'#'*) continue ;; esac
			uid="$(id -u -- "$user" 2>/dev/null)"; [[ "$user" =~ ^[0-9]+$ ]] && uid="$user"
			if [[ ! "$proto" =~ ^(tcp|udp)$ ]] || [ -z "$addr" ] || [[ ! "$ecg" =~ ^/[A-Za-z0-9@:._/\\-]*$ ]] || [ -z "$uid" ] || [ -z "$owner" ] || [ -z "$reason" ]; then
				row FAIL listener-exceptions "$EXC line $n is malformed or names an unknown user (PROTO ADDRESS:PORT CGROUP USER OWNER REASON required)"
				continue
			fi
			accepted["$proto $addr"]="$owner: $reason" exc_cg["$proto $addr"]="$ecg" exc_uid["$proto $addr"]="$uid"
		done <"$EXC"
	fi
fi

checked=0
declare -A seen_sock=()
while IFS= read -r line; do
	[ -n "$line" ] || continue
	identify "$line"
	[[ "$addr" =~ $LOOPBACK ]] && continue
	s="$proto $addr"
	[ -z "${seen_sock[$s]+x}" ] || continue   # one socket per proto and address (ss lists each once)
	seen_sock[$s]=1
	held="cgroup $cg, uid ${uid:-?}, pids $pids"
	if [ -n "$why" ]; then
		row FAIL "listener:$s" "its owner cannot be established: $why ($held)"; unset "accepted[$s]"; continue
	fi
	if [[ "$s" =~ ^tcp\ .*:22$ ]] && [ "$uid" = 0 ] && [[ "$cg" =~ ^/system\.slice/(ssh|sshd)\.(service|socket)$ ]]; then
		unset "accepted[$s]"; continue
	fi
	checked=$((checked + 1))
	if [ -n "${accepted[$s]+x}" ]; then
		if [ "$cg" = "${exc_cg[$s]}" ] && [ "$uid" = "${exc_uid[$s]}" ]; then
			row WARN "listener:$s" "ACCEPTED EXCEPTION (${accepted[$s]}; $held); must be closed in the Hetzner Cloud Firewall"
		else
			row FAIL "listener:$s" "$held, but the exception is for cgroup ${exc_cg[$s]} as uid ${exc_uid[$s]}"
		fi
		unset "accepted[$s]"
	elif [[ "$s" =~ ^tcp\ .*:22$ ]]; then
		row FAIL "listener:$s" "port 22 is not root's ssh service ($held)"
	else
		row FAIL "listener:$s" "listens on a non-loopback address ($held); stop it or record an exception in $EXC"
	fi
done <<<"$listing"
[ "$checked" = 0 ] && [ "$FAILED" = 0 ] && row PASS listeners "only root's ssh service listens on non-loopback addresses"
for s in "${!accepted[@]}"; do row INFO "listener-exception:$s" "matches no current listener (stale?)"; done
exit "$FAILED"
