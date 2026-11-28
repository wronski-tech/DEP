# shellcheck shell=bash
# Sourced helper (Phase 2.6.3, socket activation since 2.6.5): is 127.0.0.1:PORT held by systemd for the
# expected socket unit, and used by nobody but that unit's service?
#
#   listener_owned_by PORT SOCKET_UNIT [MAIN_PID]
#
# Returns 0 only when exactly one socket that can receive IPv4 traffic listens on the port (127.0.0.1,
# 0.0.0.0, another IPv4 address, a dual-stack "*" socket, or an IPv4-mapped [::ffff:...] one) and it is
# 127.0.0.1:PORT, the kernel accounts it to the cgroup
# /system.slice/SOCKET_UNIT (it was created by systemd for that unit: a cgroup no other user can create
# sockets in), PID 1 holds it, and every other process holding it is MAIN_PID (the service it was passed
# to). While systemd holds the socket no other process can bind 127.0.0.1:PORT, also not while the service
# restarts or after it died. Reads `ss -Hltnpe "sport = :PORT"`, or $LISTENERS_SS when set (tests).
# Process names are never trusted (any process can choose its name).
#
# IPv6-only listeners ([::1]:PORT, [::]:PORT) do not make it fail (Phase 2.6.9, B-F3): any local user can
# bind them, and refusing them turned that into a way to stop the verifier. They cannot stand in for the
# proxy: the dep_sandbox table accepts the sandbox's traffic to the port only for IPv4 127.0.0.1 (every IPv6
# destination on lo is dropped as "host loopback", which check-host.sh requires), and the input chain drops
# the port from outside, IPv4 and IPv6. They are returned in LISTENER_V6_ONLY (addresses and pids) so the
# caller reports them as WARN; they are never silently ignored.

listener_owned_by() {
	local port="$1" unit="$2" main="${3-}" out lines line cg pid pids
	[[ "$port" =~ ^[0-9]+$ ]] && [[ "$unit" =~ ^[A-Za-z0-9@._-]+\.socket$ ]] || return 1
	[ -z "$main" ] || [ "$main" = 0 ] || [[ "$main" =~ ^[1-9][0-9]*$ ]] || return 1
	if [ -n "${LISTENERS_SS+x}" ]; then out="$LISTENERS_SS"; else out="$(ss -Hltnpe "sport = :$port" 2>/dev/null)" || return 1; fi
	# Every listener on the port. IPv6-only ones ("[...]" except IPv4-mapped [::ffff:...]) are set aside and
	# reported; of all the others exactly one may exist, and it must be 127.0.0.1:PORT.
	LISTENER_V6_ONLY=""
	lines="$(awk -v p=":$port" 'substr($4, length($4) - length(p) + 1) == p' <<<"$out")"
	# shellcheck disable=SC2034   # read by the callers
	LISTENER_V6_ONLY="$(awk '$4 ~ /^\[/ && tolower($4) !~ /^\[::ffff:/ { print $4, $6 }' <<<"$lines" | tr '\n' ' ')"
	lines="$(awk '!($4 ~ /^\[/ && tolower($4) !~ /^\[::ffff:/)' <<<"$lines")"
	[ "$(grep -c . <<<"$lines")" = 1 ] || return 1
	line="$lines"
	[ "$(awk '{print $4}' <<<"$line")" = "127.0.0.1:$port" ] || return 1
	# The kernel-provided fields come after the process list; a process name could imitate them, so the
	# last occurrence counts (ss prints the real cgroup field last).
	cg="$(grep -oE ' cgroup:[^ ]+' <<<" $line" | tail -1)"
	[ "$cg" = " cgroup:/system.slice/$unit" ] || return 1
	pids="$(grep -oE 'pid=[0-9]+,fd=[0-9]+\)' <<<"$line" | sed -E 's/pid=([0-9]+),.*/\1/' | sort -u)"
	grep -qx 1 <<<"$pids" || return 1
	while read -r pid; do
		[ "$pid" = 1 ] || { [ -n "$main" ] && [ "$pid" = "$main" ]; } || return 1
	done <<<"$pids"
	return 0
}
