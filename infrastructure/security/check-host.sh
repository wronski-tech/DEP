#!/bin/bash
# Read-only preflight for the DEP execution host (docs/execution-plane.md, "Preflight").
#
#   sudo ./infrastructure/security/check-host.sh [--json] [--apparmor-policy required|accept-unconfined]
#
# One line per control: PASS, WARN, FAIL or NOT TESTED, with what was measured, plus INFO lines
# (inventory, no verdict). Controls marked critical decide the exit code:
#   0  no FAIL and every critical control was tested
#   1  at least one FAIL
#   3  no FAIL, but a critical control is NOT TESTED (inconclusive: not ready)
#
# Read-only by construction: it reads /proc, /sys and /etc, runs read-only commands (nft list,
# xfs_quota report, systemctl show/is-active, ss, findmnt, stat) and check-podman-compat.sh (binaries'
# --version/--help). It never runs Podman as dep-sandbox (that could create its storage or runtime
# directories); Podman's own view is read through the dep-sandbox API socket only when that service
# is already running, and only ever as an untrusted observation (check-podman-runtime.sh: INFO or FAIL,
# never PASS). It starts no containers (check-sandbox.sh and check-network.sh do).
#
# AppArmor policy (docs/execution-plane.md, "AppArmor"): rootless Podman cannot apply an AppArmor
# profile to its containers (it rejects named profiles; podman#15874), so sandbox containers run
# without one. "required" (default) makes that a FAIL; "accept-unconfined" is an explicit, recorded
# risk acceptance and reports it as WARN, never as PASS. Set with --apparmor-policy or
# DEP_APPARMOR_POLICY in /etc/dep-verifier/host-policy.env.
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config
HERE="$(cd "$(dirname "$0")" && pwd)"
CHECKOUT="$(cd "$HERE/../.." && pwd)"
# shellcheck source=listener-owner.sh
. "$HERE/listener-owner.sh"
# Root runs this before every verifier start with the unit's WorkingDirectory (dep-verifier's home):
# never resolve anything relative to it, and every python3 runs isolated (-I: no current directory,
# script directory, user site or PYTHON* variables on its import path).
cd / || exit 2

JSON=0
POLICY=""
while [ $# -gt 0 ]; do
	case "$1" in
	--json) JSON=1; shift ;;
	--apparmor-policy) POLICY="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ "$EUID" = 0 ] || { echo "run as root (reads other users' files and nft rules; changes nothing)" >&2; exit 2; }
if [ -z "$POLICY" ] && [ -r /etc/dep-verifier/host-policy.env ]; then
	POLICY="$(sed -n 's/^DEP_APPARMOR_POLICY=\([a-z-]*\).*/\1/p' /etc/dep-verifier/host-policy.env | tail -1)"
fi
POLICY="${POLICY:-required}"
case "$POLICY" in required|accept-unconfined) ;; *) echo "invalid AppArmor policy: $POLICY" >&2; exit 2 ;; esac

SANDBOX_USER=dep-sandbox
MOUNT=/srv/dep-sandbox
SOCKET=/run/dep-sandbox/podman.sock
PROXY_PORT=3128
MIN_CPUS=4
MIN_MEM_MB=7500
MIN_ROOT_FREE_GB=20
MIN_SANDBOX_FREE_GB=10
FAILS=0 UNTESTED_CRIT=0 NP=0 NW=0 NNT=0
RESULTS=()
# row status id message [critical]
row() {
	local crit="${4:-}" msg="${3//$'\n'/ }"   # one line per row, also when a value in the message spans lines
	set -- "$1" "$2" "$msg"
	RESULTS+=("$1|$2|$3|${crit:+critical}")
	case "$1" in
	FAIL) FAILS=$((FAILS + 1)) ;;
	PASS) NP=$((NP + 1)) ;;
	WARN) NW=$((NW + 1)) ;;
	"NOT TESTED") NNT=$((NNT + 1)); [ -n "$crit" ] && UNTESTED_CRIT=$((UNTESTED_CRIT + 1)) ;;
	esac
	[ "$JSON" = 1 ] || printf '%-10s %-1s %-26s %s\n' "$1" "${crit:+*}" "$2" "$3"
	return 0
}
C=critical
have() { command -v "$1" >/dev/null 2>&1; }
# subcheck CRIT ALLOWED-RCS ID-REGEX REQUIRED-IDS REPEATABLE-REGEX SCRIPT ARGS...: run a sub-check and record
# its rows (B3, A5). Output and exit status are judged together; anything else is a critical
# `subcheck-NAME` FAIL, never silence:
#   - the exit status must be in ALLOWED-RCS (a missing script, crash signal or timeout is not);
#   - every row must be STATUS|id|message with a known status and an id matching ID-REGEX; at least one row;
#   - an id appears once unless it matches REPEATABLE-REGEX;
#   - exit 0 means a complete result: no FAIL row and every id in REQUIRED-IDS present;
#   - exit 1 must come with at least one FAIL row (a script that prints PASS rows and then crashes with 1,
#     e.g. `set -u` on an unbound variable, is refused); exit 3 with at least one NOT TESTED row.
# CRIT: "all", or a regex of the ids that are critical.
subcheck() {
	local crit="$1" allowed="$2" ids="$3" required="$4" repeat="$5" name out rc n=0 bad=0 nfail=0 nnt=0 st id msg why=""
	shift 5
	name="$(basename "$1" .sh)"
	local -A seen=()
	local -a rows=()
	out="$(timeout 120 "$@" 2>/dev/null)"; rc=$?
	while IFS='|' read -r st id msg; do
		[ -n "$st$id$msg" ] || continue
		case "$st" in PASS|INFO|WARN|FAIL|"NOT TESTED") ;; *) bad=$((bad + 1)); continue ;; esac
		[[ "$id" =~ ^[[:graph:]][[:print:]]*$ ]] && [[ "$id" =~ ^($ids)$ ]] || { bad=$((bad + 1)); continue; }
		if [ -n "${seen[$id]+x}" ] && { [ -z "$repeat" ] || [[ ! "$id" =~ ^($repeat)$ ]]; }; then why="$why duplicate id $id;"; fi
		seen[$id]=1
		n=$((n + 1))
		[ "$st" = FAIL ] && nfail=$((nfail + 1))
		[ "$st" = "NOT TESTED" ] && nnt=$((nnt + 1))
		rows+=("$st|$id|$msg")
	done <<<"$out"
	[[ " $allowed " == *" $rc "* ]] || why="$why exit $rc not in ($allowed);"
	[ "$n" != 0 ] || why="$why no result rows;"
	[ "$bad" = 0 ] || why="$why $bad malformed or unknown rows;"
	case "$rc" in
	0) [ "$nfail" = 0 ] || why="$why exit 0 with $nfail FAIL rows;"
	   for id in $required; do [ -n "${seen[$id]+x}" ] || why="$why missing $id;"; done ;;
	1) [ "$nfail" -gt 0 ] || why="$why exit 1 without a FAIL row (crashed?);" ;;
	3) [ "$nnt" -gt 0 ] || why="$why exit 3 without a NOT TESTED row;" ;;
	esac
	for r in "${rows[@]}"; do
		IFS='|' read -r st id msg <<<"$r"
		if [ "$crit" = all ] || [[ "$id" =~ ^($crit)$ ]]; then row "$st" "$id" "$msg" $C; else row "$st" "$id" "$msg"; fi
	done
	[ -z "$why" ] || row FAIL "subcheck-$name" "$name: its result cannot be trusted:$why" $C
}
SUID="$(id -u "$SANDBOX_USER" 2>/dev/null || true)"

# --- OS, kernel, hardware --------------------------------------------------------------------------
. /etc/os-release 2>/dev/null || true
if [ "${ID:-}" = ubuntu ] && [ "${VERSION_ID:-}" = 24.04 ]; then row PASS os "Ubuntu $VERSION_ID (${PRETTY_NAME:-})"
else row WARN os "${PRETTY_NAME:-unknown}; the target is Ubuntu 24.04 LTS (validated otherwise: Debian 13 orb only)"; fi
kver="$(uname -r)"; kmaj="${kver%%.*}"; kmin="${kver#*.}"; kmin="${kmin%%.*}"
if [ "$kmaj" -gt 5 ] || { [ "$kmaj" -eq 5 ] && [ "$kmin" -ge 15 ]; }; then row PASS kernel "$kver" $C
else row FAIL kernel "$kver; need >= 5.15 (cgroup v2 delegation, overlay in user namespaces)" $C; fi
cpus="$(nproc)"
if [ "$cpus" -ge "$MIN_CPUS" ]; then row PASS cpu "$cpus vCPU"; else row FAIL cpu "$cpus vCPU; need $MIN_CPUS (docs/execution-plane.md, Capacity)"; fi
mem_mb=$(( $(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1024 ))
avail_mb=$(( $(awk '/MemAvailable/ {print $2}' /proc/meminfo) / 1024 ))
if [ "$mem_mb" -ge "$MIN_MEM_MB" ]; then row PASS ram "$mem_mb MiB total, $avail_mb MiB available"; else row FAIL ram "$mem_mb MiB; need about 8 GiB"; fi
swap_mb=$(( $(awk '/SwapTotal/ {print $2}' /proc/meminfo) / 1024 ))
if [ "$swap_mb" -eq 0 ]; then row WARN swap "no swap: a host-wide memory spike OOM-kills instead of slowing down (container limits still apply; containers never get swap)"
else row PASS swap "$swap_mb MiB for host processes (containers cannot use it: --memory-swap equals --memory)"; fi
root_free_gb=$(( $(df --output=avail -k / | tail -1) / 1024 / 1024 ))
if [ "$root_free_gb" -ge "$MIN_ROOT_FREE_GB" ]; then row PASS disk-root "$root_free_gb GiB free on /"
else row FAIL disk-root "$root_free_gb GiB free on /; need $MIN_ROOT_FREE_GB"; fi

# --- kernel security features ------------------------------------------------------------------------
if grep -q '^Seccomp:' /proc/self/status && [ -r /proc/sys/kernel/seccomp/actions_avail ]; then
	row PASS seccomp-kernel "available (actions: $(tr '\n' ' ' </proc/sys/kernel/seccomp/actions_avail))" $C
else row FAIL seccomp-kernel "kernel without seccomp filter support" $C; fi
maxns="$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo 0)"
if [ "$maxns" -gt 0 ]; then row PASS userns "max_user_namespaces=$maxns" $C; else row FAIL userns "user namespaces disabled" $C; fi

# --- cgroups v2 and delegation ----------------------------------------------------------------------
if [ "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs ]; then row PASS cgroup-v2 "unified hierarchy" $C
else row FAIL cgroup-v2 "/sys/fs/cgroup is $(stat -fc %T /sys/fs/cgroup); need cgroup v2 only" $C; fi
rootctl="$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null)"
for c in cpu memory pids; do
	case " $rootctl " in *" $c "*) ;; *) row FAIL "cgroup-root-$c" "controller $c unavailable (have: $rootctl)" $C ;; esac
done
row INFO cgroup-root "controllers: $rootctl"
sdver="$(systemctl --version 2>/dev/null | awk 'NR==1 {print $2}')"
if [ "${sdver:-0}" -ge 249 ]; then row PASS systemd "version $sdver"; else row FAIL systemd "version ${sdver:-?}; need >= 249 (SocketBindAllow in dep-egress.service)"; fi
if [ -n "$SUID" ]; then
	ctl="/sys/fs/cgroup/user.slice/user-$SUID.slice/user@$SUID.service/cgroup.controllers"
	if [ -r "$ctl" ]; then
		have_ctl="$(cat "$ctl")"
		for c in cpu memory pids; do
			case " $have_ctl " in *" $c "*) row PASS "cgroup-$c" "delegated to user@$SUID.service" $C ;;
			*) row FAIL "cgroup-$c" "not delegated to user@$SUID.service (have: $have_ctl); container limits would not apply" $C ;; esac
		done
	else
		row FAIL cgroup-delegation "user@$SUID.service not running (loginctl enable-linger $SANDBOX_USER)" $C
	fi
	[ -f "/var/lib/systemd/linger/$SANDBOX_USER" ] && row PASS linger "$SANDBOX_USER lingers" || row FAIL linger "$SANDBOX_USER has no lingering user manager"
fi

# --- subordinate IDs, helpers, tun ---------------------------------------------------------------------
for f in /etc/subuid /etc/subgid; do
	line="$(grep "^$SANDBOX_USER:" "$f" 2>/dev/null | head -1)"
	count="${line##*:}"
	if [ -n "$line" ] && [ "${count:-0}" -ge 65536 ]; then row PASS "$(basename "$f")" "$line" $C
	else row FAIL "$(basename "$f")" "no range of >= 65536 IDs for $SANDBOX_USER" $C; fi
done
overlap="$(awk -F: '{print $2, $2+$3-1, $1}' /etc/subuid 2>/dev/null | sort -n | awk 'NR>1 && $1<=prev {print $3" overlaps "pu} {prev=$2; pu=$3}')"
[ -z "$overlap" ] && row PASS subuid-overlap "no overlapping ranges" $C || row FAIL subuid-overlap "$overlap" $C
for b in newuidmap newgidmap; do
	p="$(command -v "$b" 2>/dev/null)"
	if [ -n "$p" ] && { [ -u "$p" ] || getcap "$p" 2>/dev/null | grep -q cap_set; }; then row PASS "$b" "$p (setuid or file capability)"
	else row FAIL "$b" "missing or not privileged (apt-get install uidmap)"; fi
done
if [ -c /dev/net/tun ] && [ "$(stat -c %a /dev/net/tun)" = 666 ]; then row PASS dev-net-tun "0666 (pasta needs it)"
else row FAIL dev-net-tun "$(stat -c %a /dev/net/tun 2>/dev/null || echo missing); pasta cannot create the container network"; fi

# --- container stack: binaries (read-only capability check) -----------------------------------------------
compat="$("$HERE/check-podman-compat.sh" 2>&1)"; compat_rc=$?
while read -r st id rest; do
	case "$st" in PASS|FAIL) row "$st" "$id" "$rest" $C ;; INFO) row INFO "$id" "$rest" ;; esac
done <<<"$(grep -E '^(PASS|FAIL|INFO) ' <<<"$compat")"
[ "$compat_rc" = 0 ] || row FAIL container-stack "check-podman-compat.sh failed (see the rows above)" $C

# --- container stack: dep-sandbox's runtime (check-podman-runtime.sh; Phase 2.6.9, A-F1) ---------------------
# Host-derived rows (dep-sandbox's root-owned configuration, exactly as installed and without drop-ins; the
# storage directory; the API server's uid) are critical PASS/FAIL. What dep-sandbox's own Podman reports is
# untrusted: INFO when as expected, a critical FAIL when not, never a PASS. That the runtime really enforces
# rootless operation, crun, seccomp and netavark is NOT TESTED (not critical): no host evidence exists for
# it once dep-sandbox is compromised (docs/security.md, "Trust boundaries").
subcheck 'podman-config-[a-z]+|podman-storage-dir|podman-server-uid|podman-reported-[a-z-]+' "0 1 3" 'podman-[a-z-]+' \
	"podman-config-owner podman-config-content podman-config-dropins podman-storage-dir podman-server-uid podman-runtime-integrity" \
	"" "$HERE/check-podman-runtime.sh" "$CHECKOUT"
if [ -S "$SOCKET" ]; then
	[ "$(stat -c '%U:%G %a' "$SOCKET")" = "$SANDBOX_USER:dep-verifier 660" ] && row PASS podman-socket "$SOCKET $SANDBOX_USER:dep-verifier 660" $C \
		|| row FAIL podman-socket "$(stat -c '%U:%G %a' "$SOCKET")" $C
	[ "$(stat -c '%U:%G %a' /run/dep-sandbox)" = "$SANDBOX_USER:dep-verifier 2750" ] && row PASS socket-dir "/run/dep-sandbox $SANDBOX_USER:dep-verifier 2750" || row FAIL socket-dir "$(stat -c '%U:%G %a' /run/dep-sandbox)"
else
	row FAIL podman-socket "$SOCKET missing (dep-podman.socket of $SANDBOX_USER)" $C
fi
seccomp="/etc/dep-verifier/seccomp.json"
if [ -r "$seccomp" ] && python3 -I -S -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(d.get('defaultAction')!='SCMP_ACT_ERRNO')" "$seccomp" 2>/dev/null; then
	row PASS seccomp-profile "$seccomp (default action ERRNO: syscalls unknown to libseccomp stay denied)" $C
else row FAIL seccomp-profile "$seccomp missing, invalid, or not an allowlist profile" $C; fi

# --- AppArmor (check-apparmor.sh) ---------------------------------------------------------------------
subcheck 'userns-apparmor|apparmor-containers' "0 1" 'apparmor|apparmor-profile-[a-z]+|userns-apparmor|apparmor-containers' \
	"apparmor apparmor-containers" "" "$HERE/check-apparmor.sh" --policy "$POLICY"

# --- firewall and egress ---------------------------------------------------------------------------
SYS_CLEAN=/usr/local/libexec/dep/sandbox-cleanup.sh
SYS_ID=/usr/local/libexec/dep/sandbox-identity.sh
for f in "$SYS_CLEAN" "$SYS_ID"; do
	if [ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -c '%u' "$f")" = 0 ] && ! (( 8#$(stat -c '%a' "$f") & 8#022 )) \
		&& cmp -s "$f" "$HERE/$(basename "$f")"; then
		row PASS "$(basename "$f" .sh)-copy" "$f root-owned and identical to the checkout's" $C
	else row FAIL "$(basename "$f" .sh)-copy" "$f missing, not root-owned, writable or different from the checkout's (rerun install-verifier.sh)" $C; fi
done
# The sandbox identity (Phase 2.6.13): the root-owned record of dep-sandbox's uid and every subordinate range,
# still matching /etc/passwd, NSS and /etc/subuid (sandbox-identity.sh; the teardown trusts only this file).
# shellcheck source=sandbox-identity.sh
. "$HERE/sandbox-identity.sh"
id_ok=0
if ! sbid_load; then row FAIL sandbox-identity "$SBID_WHY" $C
elif ! sbid_account_state; then row FAIL sandbox-identity "$SBID_STATE: $SBID_WHY (rerun install-firewall.sh after a deliberate change)" $C
elif [ "$SBID_USER" != "$SANDBOX_USER" ]; then row FAIL sandbox-identity "the identity file is for $SBID_USER, not $SANDBOX_USER" $C
else id_ok=1; row PASS sandbox-identity "$SBID_USER: uid $SBID_UID, subordinate uids $SBID_SUBUIDS, subordinate gids $SBID_SUBGIDS, retired uids ${SBID_RETIRED:-none} ($SBID_FILE, consistent with /etc/passwd, /etc/group, NSS, /etc/subuid and /etc/subgid)" $C; fi
if have nft && nft list table inet dep_sandbox >/dev/null 2>&1; then
	rules="$(nft list table inet dep_sandbox)"
	ok=1
	for want in "meta skuid != @sandbox_uids accept" \
		"meta skuid @sandbox_uids counter packets [0-9]* bytes [0-9]* drop comment \"everything else\"" \
		"oifname \"lo\" meta skuid @sandbox_uids counter packets [0-9]* bytes [0-9]* drop comment \"host loopback\"" \
		"meta skuid @sandbox_uids ct mark set ct mark | 0x04000000" \
		"meta skuid @sandbox_uids ct state established ct mark & 0x02f00000 == 0x02[0-9a-f]00000 accept" \
		"meta skuid @sandbox_uids ct state established,related counter packets [0-9]* bytes [0-9]* drop comment \"sandbox flow not admitted by this table\"" \
		"ct mark & 0x04000000 == 0x04000000 ct mark & 0x02f00000 != 0x02[0-9a-f]00000 counter packets [0-9]* bytes [0-9]* drop comment \"socketless packet of an unadmitted sandbox flow\"" \
		"iifname != \"lo\" tcp dport $PROXY_PORT counter packets [0-9]* bytes [0-9]* drop comment \"egress proxy from outside\"" \
		"tcp dport $PROXY_PORT ct state new meta skuid != $SUID counter packets [0-9]* bytes [0-9]* drop comment \"egress proxy: other local users\"" \
		"oifname \"lo\" ip daddr 127.0.0.1 tcp dport $PROXY_PORT meta skuid $SUID ct mark set ct mark & 0x[0-9a-f]* | 0x02[0-9a-f]00000 counter packets [0-9]* bytes [0-9]* accept comment \"egress proxy\"" \
		"meta skuid @sandbox_uids ct direction reply counter packets [0-9]* bytes [0-9]* drop comment \"inbound to sandbox sockets\"" \
		"tcp dport 18999 ct state new meta skuid != { 0, $(id -u dep-verifier 2>/dev/null || echo X) } counter packets [0-9]* bytes [0-9]* drop comment \"validation api: other local users\""; do
		grep -q -- "$want" <<<"$rules" || { ok=0; row FAIL firewall-rule "missing: $want" $C; }
	done
	# The proxy port is accepted for IPv4 127.0.0.1 only (Phase 2.6.7): any other accept rule for it (the
	# 2.6.5 rule matched IPv6 ::1 too) would let dep-sandbox reach an impostor on [::1].
	if [ "$(grep -cE "tcp dport $PROXY_PORT .*accept" <<<"$rules")" != 1 ]; then
		ok=0; row FAIL firewall-rule "the proxy port is accepted by more than the IPv4 127.0.0.1 rule: $(grep -E "tcp dport $PROXY_PORT .*accept" <<<"$rules" | tr -s '\t ' ' ' | tr '\n' ';')" $C
	fi
	# RELATED is never accepted for a sandbox socket (2.6.17, A16-F1: a related flow inherits its master's mark).
	if grep -E 'skuid @sandbox_uids .*ct state [a-z,]*related.* accept' <<<"$rules" | grep -q .; then
		ok=0; row FAIL firewall-rule "a rule accepts related flows for sandbox sockets: $(grep -E 'ct state [a-z,]*related.* accept' <<<"$rules" | tr -s '\t ' ' ' | tr '\n' ';')" $C
	fi
	[ "$ok" = 1 ] && row PASS firewall "table inet dep_sandbox active for the sandbox uids: egress policy, proxy (IPv4 127.0.0.1 only) closed from outside and to other users" $C
	# A12-F1/A12-F5: the live table is exactly the installed rules and its set sandbox_uids is exactly the
	# identity (the root gate the verifier and dep-sandbox's user manager run before they start).
	if [ -x "$SYS_CLEAN" ] && out="$("$SYS_CLEAN" --gate 2>&1)"; then row PASS firewall-gate "$(tail -1 <<<"$out")" $C
	else row FAIL firewall-gate "$(tr '\n' ' ' <<<"${out:-$SYS_CLEAN missing}")" $C; fi
	systemctl is-enabled --quiet dep-sandbox-firewall 2>/dev/null && row PASS firewall-boot "dep-sandbox-firewall.service enabled" $C || row FAIL firewall-boot "rules are not loaded at boot" $C
	# Stopping the firewall unit is the guarded teardown, in one step (Phase 2.6.13).
	fstop="$(systemctl show -p ExecStop --value dep-sandbox-firewall 2>/dev/null | grep -o 'argv\[\]=[^;]*' | sed 's/ *$//' | tr '\n' '|')"
	[ "$fstop" = "argv[]=$SYS_CLEAN --remove-firewall|" ] && row PASS firewall-stop "ExecStop: the guarded teardown ($SYS_CLEAN --remove-firewall) only" $C \
		|| row FAIL firewall-stop "dep-sandbox-firewall.service ExecStop is '${fstop:-none}', expected only $SYS_CLEAN --remove-firewall (rerun install-firewall.sh)" $C
	[ ! -e /run/dep-sandbox-maintenance ] || row WARN maintenance "/run/dep-sandbox-maintenance exists although the table is loaded (rerun install-firewall.sh --apply to end maintenance)"
	# Other tables: the sandbox rules own ct mark bits 0x06f00000 (admitted, generation, touched), and conntrack
	# helpers are harmless to them only because RELATED is never accepted (2.6.17, A16-F1, A16-F9). Warn on both.
	others="$(nft list ruleset 2>/dev/null | awk '/^table / {t = $2 " " $3} t != "inet dep_sandbox"' )"
	if grep -qE 'ct mark set|meta mark set ct mark|ct mark (and|or|xor|&|\||\^)' <<<"$others"; then
		row WARN ct-mark-bits "another table sets ct marks: it must leave bits 0x06f00000 to dep_sandbox ($(grep -oE '^table [^{]*' <<<"$(nft list ruleset 2>/dev/null)" | tr '\n' ' '))"
	fi
	if grep -qE 'ct helper|ct expectation' <<<"$others" || [ "$(cat /proc/sys/net/netfilter/nf_conntrack_helper 2>/dev/null)" = 1 ]; then
		row WARN conntrack-helpers "conntrack helpers or expectations are configured (sandbox sockets never accept related flows; review that no helper is attached to the proxy or DNS flows)"
	fi
	{ [ ! -e /run/dep-sandbox-kill-pending ] && [ ! -L /run/dep-sandbox-kill-pending ]; } \
		&& row PASS kill-pending "no unfinished sandbox kill" $C \
		|| row FAIL kill-pending "/run/dep-sandbox-kill-pending: a teardown or firewall install did not finish its verified kill; the gates refuse (run $SYS_CLEAN)" $C
	row INFO nft-tables "$(nft list tables 2>/dev/null | awk '{print $2"/"$3}' | tr '\n' ' ')"
else
	row FAIL firewall "table inet dep_sandbox not loaded (install-firewall.sh)" $C
fi
# dep-sandbox's user manager starts only through the root gate (A12-F4/B12-F1): the drop-in is root's and the
# EFFECTIVE start sequence of user@SUID.service is exactly that one step, run privileged ('+') and with its
# failure not ignored (no '-'; 2.6.15, B14-F4: ExecStartPre=-+ ... starts the manager although the gate fails,
# and the argv alone does not show it). Read from ExecStartPreEx (path|argv|flags), like check-verifier-unit.sh.
if [ -n "$SUID" ]; then
	gate_dropin="/etc/systemd/system/user@$SUID.service.d/50-dep-sandbox-gate.conf"
	pre="$(systemctl show -p ExecStartPreEx "user@$SUID.service" 2>/dev/null \
		| sed -n 's/^ExecStartPreEx={ path=\([^ ]*\) ; argv\[\]=\(.*\) ; flags=\([^;]*\) ; start_time=.*/\1|\2|\3/p' | sed 's/ *$//')"
	gst="$(stat -c '%u %a' "$gate_dropin" 2>/dev/null)"
	if [ -f "$gate_dropin" ] && [ ! -L "$gate_dropin" ] && [ "${gst% *}" = 0 ] && ! (( 8#${gst#* } & 8#022 )) \
		&& [ "$pre" = "$SYS_CLEAN|$SYS_CLEAN --gate-manager|privileged" ]; then
		row PASS sandbox-manager-gate "user@$SUID.service starts only after $SYS_CLEAN --gate-manager, privileged, failure not ignored ($gate_dropin)" $C
	else row FAIL sandbox-manager-gate "user@$SUID.service is not gated by exactly '+$SYS_CLEAN --gate-manager' (drop-in $gate_dropin ${gst:-missing}; effective ExecStartPre '$(tr '\n' ';' <<<"${pre:-none}")'): rerun install-firewall.sh" $C; fi
fi
# A12-F2: dep-sandbox must have no way to start a process outside its gated user manager (it could run without
# the firewall, or survive a teardown in a cgroup the old cleanup never looked at). The teardown also kills by
# uid everywhere; these rows close the doors: no login, no SSH, no cron, no at.
sbshell="$(awk -F: -v u="$SANDBOX_USER" '$1 == u {print $7}' /etc/passwd)"
sbpw="$(awk -F: -v u="$SANDBOX_USER" '$1 == u {print substr($2, 1, 1)}' /etc/shadow 2>/dev/null)"
case "$sbshell:$sbpw" in
/usr/sbin/nologin:[*!] | /sbin/nologin:[*!] | /bin/false:[*!] | /usr/bin/false:[*!]) row PASS sandbox-login "$SANDBOX_USER: shell $sbshell, password locked" $C ;;
*) row FAIL sandbox-login "$SANDBOX_USER: shell '${sbshell:-?}', password field starts with '${sbpw:-?}' (need nologin and a locked '!' or '*' password)" $C ;;
esac
if [ -x /usr/sbin/sshd ]; then
	deny="$(sshd -T -C "user=$SANDBOX_USER,host=localhost,addr=127.0.0.1" 2>/dev/null | awk '$1 == "denyusers" {for (i = 2; i <= NF; i++) print $i}')"
	grep -qx -- "$SANDBOX_USER" <<<"$deny" && row PASS sandbox-ssh "sshd: DenyUsers $SANDBOX_USER" $C \
		|| row FAIL sandbox-ssh "sshd does not deny $SANDBOX_USER (it can write its own ~/.ssh/authorized_keys; add 'DenyUsers $SANDBOX_USER', docs/runbook.md)" $C
else row PASS sandbox-ssh "no sshd installed" $C; fi
denied() { # tool allow-file deny-file: the cron/at rule (allow file first; then deny file; neither: everyone allowed on Debian/Ubuntu)
	if [ -f "$2" ]; then ! grep -qx -- "$SANDBOX_USER" "$2"; else [ -f "$3" ] && grep -qx -- "$SANDBOX_USER" "$3"; fi
}
if [ -e /usr/sbin/cron ] || [ -e /usr/bin/crontab ]; then
	if denied cron /etc/cron.allow /etc/cron.deny && [ ! -e "/var/spool/cron/crontabs/$SANDBOX_USER" ] \
		&& ! grep -qsE "^[^#]*[[:space:]]${SANDBOX_USER}[[:space:]]" /etc/crontab /etc/cron.d/*; then
		row PASS sandbox-cron "cron denies $SANDBOX_USER, no crontab or system cron entry for it" $C
	else row FAIL sandbox-cron "cron would run jobs for $SANDBOX_USER (add it to /etc/cron.deny; remove its crontab and any /etc/cron.d entry)" $C; fi
else row PASS sandbox-cron "cron not installed" $C; fi
if [ -e /usr/bin/at ]; then
	if denied at /etc/at.allow /etc/at.deny && [ -z "$(find /var/spool/cron/atjobs -maxdepth 1 -type f -uid "${SUID:-0}" 2>/dev/null)" ]; then
		row PASS sandbox-at "at denies $SANDBOX_USER, no queued job" $C
	else row FAIL sandbox-at "at would run jobs for $SANDBOX_USER (add it to /etc/at.deny; remove its queued jobs)" $C; fi
else row PASS sandbox-at "at not installed" $C; fi
# Setuid exposure (2.6.19, C18-1/C18-4; replaces the 2.6.17 WARN over five paths): a setuid file owned by a sandbox uid
# lets a process switch between sandbox uids (outrunning a per-uid kill) and lets another user's process become the
# sandbox outside its containment cgroup. Every filesystem some mount exposes without nosuid must hold no inode of a
# sandbox uid, no setgid file or group-writable directory of a sandbox gid, and no directory the sandbox can reach and
# write (sbid_setuid_scan exposure, the same check --remove-firewall needs). Typical fixes: /tmp, /var/tmp and
# /var/crash as nosuid tmpfs, dep-sandbox's home on a nosuid filesystem (docs/runbook.md, Setuid exposure).
if [ "$id_ok" != 1 ]; then row FAIL sandbox-setuid "cannot be checked without a valid sandbox identity" $C
elif out="$(sbid_setuid_scan exposure 2>&1)"; then row PASS sandbox-setuid "no filesystem mounted without nosuid holds files of a sandbox uid or a directory the sandbox can write" $C
else row FAIL sandbox-setuid "the sandbox can create or use setuid files on a filesystem mounted without nosuid (or it cannot be checked): $(head -8 <<<"$out" | sed 's/^ *//' | tr '\n' ';')" $C; fi
# The proxy is socket-activated: systemd holds 127.0.0.1:3128 for dep-egress.socket, so no other local
# user can take the port, also not while the proxy restarts (B8). The listener must be exactly that.
if systemctl is-active --quiet dep-egress.socket 2>/dev/null && systemctl is-active --quiet dep-egress.service 2>/dev/null; then
	row PASS egress-proxy "dep-egress.socket and dep-egress.service active" $C
else row FAIL egress-proxy "dep-egress.socket or dep-egress.service not active" $C; fi
egress_main="$(systemctl show -p MainPID --value dep-egress.service 2>/dev/null)"
if listener_owned_by "$PROXY_PORT" dep-egress.socket "$egress_main"; then
	row PASS proxy-bind "127.0.0.1:$PROXY_PORT held by systemd for dep-egress.socket, used only by dep-egress (pid $egress_main)" $C
	# B-F3 (Phase 2.6.9): an IPv6-only listener on the port is reported, not a FAIL: the sandbox cannot reach
	# it (the firewall rows above require the IPv4-only accept and the host-loopback drop).
	[ -z "$LISTENER_V6_ONLY" ] || row WARN proxy-bind-ipv6 "IPv6-only listener(s) on port $PROXY_PORT, unreachable from the sandbox (IPv6 on lo is dropped for it), but someone took the port: $LISTENER_V6_ONLY"
else
	row FAIL proxy-bind "127.0.0.1:$PROXY_PORT is not exactly systemd's dep-egress.socket listener: $(ss -Hltnpe "sport = :$PROXY_PORT" | awk '{print $4, $6, $NF}' | tr '\n' ' ')" $C
fi
if [ -r /etc/dep-egress/egress.env ]; then
	lh="$(sed -n 's/^DEP_EGRESS_LISTEN_HOST=\([^ #]*\).*/\1/p' /etc/dep-egress/egress.env | tail -1)"
	case "${lh:-127.0.0.1}" in 127.0.0.1) row PASS proxy-config "DEP_EGRESS_LISTEN_HOST=${lh:-127.0.0.1 (default)}" ;; *) row FAIL proxy-config "DEP_EGRESS_LISTEN_HOST=$lh (the proxy is IPv4-only on 127.0.0.1, the address of dep-egress.socket)" ;; esac
fi
[ -r /etc/dep-egress/allowlist ] && row PASS egress-allowlist "$(grep -cv '^\s*\(#\|$\)' /etc/dep-egress/allowlist) entries" || row FAIL egress-allowlist "/etc/dep-egress/allowlist missing"
gw="$(ip -4 route show default | awk '{print $3; exit}')"
vproxy="$(sed -n 's|^DEP_VERIFIER_EGRESS_PROXY=http://||p' /etc/dep-verifier/verifier.env 2>/dev/null | tail -1)"
if [ -n "$vproxy" ]; then
	[ "$vproxy" = "$gw:$PROXY_PORT" ] && row PASS proxy-address "verifier uses $vproxy (default gateway, mapped to 127.0.0.1 by pasta)" $C \
		|| row FAIL proxy-address "verifier uses $vproxy but the gateway is ${gw:-none}: network checks would fail closed" $C
else
	row "NOT TESTED" proxy-address "/etc/dep-verifier/verifier.env has no DEP_VERIFIER_EGRESS_PROXY" $C
fi
# Test database image: exactly the reviewed digest pin of this checkout (N7; a tag or another digest is a FAIL).
dbimg="$(sed -n 's/^DEP_VERIFIER_DB_IMAGE=//p' /etc/dep-verifier/verifier.env 2>/dev/null | tail -1)"
pin="$(cat "$CHECKOUT/infrastructure/verifier/db-image.ref" 2>/dev/null)"
if [[ "$pin" =~ @sha256:[0-9a-f]{64}$ ]] && [ "$dbimg" = "$pin" ]; then row PASS db-image "$dbimg (the pin in infrastructure/verifier/db-image.ref)" $C
else row FAIL db-image "verifier.env has '${dbimg:-nothing}', expected the reviewed pin '${pin:-?}' (infrastructure/verifier/db-image.ref)" $C; fi
# Non-loopback listeners: FAIL unless the Admin recorded an exception for that exact socket (WARN).
subcheck all "0 1 3" 'listeners|listener-exceptions|listener:.+|listener-exception:.+' "" "listener-exceptions" "$HERE/check-listeners.sh"
if ss -Hltn 'sport = :22' | grep -q .; then row INFO ssh "sshd listening (sandbox access to it is tested by check-network.sh)"; fi
row INFO cloud-firewall "NOT TESTABLE from the host: confirm the Hetzner Cloud Firewall allows inbound TCP 22 from admin addresses only (docs/execution-plane.md, Network)"

# --- disk quota -------------------------------------------------------------------------------------
if fs="$(findmnt -rno FSTYPE,OPTIONS,SOURCE "$MOUNT" 2>/dev/null)" && grep -qE '^xfs .*(prjquota|pquota)' <<<"$fs"; then
	row PASS sandbox-fs "$MOUNT is XFS with project quotas ($(awk '{print $3}' <<<"$fs"))" $C
	opts="$(awk '{print $2}' <<<"$fs")"
	for o in nodev nosuid; do [[ ",$opts," == *,$o,* ]] && row PASS "sandbox-fs-$o" "$o" || row FAIL "sandbox-fs-$o" "$MOUNT mounted without $o (setup-sandbox-fs.sh sets it)" $C; done
	free_gb=$(( $(df --output=avail -k "$MOUNT" | tail -1) / 1024 / 1024 ))
	[ "$free_gb" -ge "$MIN_SANDBOX_FREE_GB" ] && row PASS disk-sandbox "$free_gb GiB free on $MOUNT" || row WARN disk-sandbox "$free_gb GiB free on $MOUNT"
	report="$(xfs_quota -x -c "report -p -n -N" "$MOUNT" 2>/dev/null)"
	for entry in work:2001 storage:2002; do
		name="${entry%%:*}" id="${entry##*:}"
		used="$(awk -v id="#$id" '$1==id {print $2}' <<<"$report")"; hard="$(awk -v id="#$id" '$1==id {print $4}' <<<"$report")"
		if [ -n "$hard" ] && [ "$hard" -gt 0 ]; then row PASS "quota-$name" "project $id: $(( ${used:-0} / 1024 )) of $((hard / 1024)) MiB used" $C
		else row FAIL "quota-$name" "project $id has no hard limit" $C; fi
		[ "$(xfs_io -c lsproj "$MOUNT/$name" 2>/dev/null | awk '{print $3}')" = "$id" ] && row PASS "projid-$name" "$MOUNT/$name in project $id" $C || row FAIL "projid-$name" "$MOUNT/$name is not in project $id" $C
	done
else
	row FAIL sandbox-fs "$MOUNT is not an XFS filesystem mounted with prjquota (setup-sandbox-fs.sh)" $C
fi

# --- users, groups, permissions, credential separation ---------------------------------------------------
for u in amp-runner dep-verifier dep-publisher dep-sandbox dep-egress; do
	if id "$u" >/dev/null 2>&1; then
		bad="$(id -nG "$u" | tr ' ' '\n' | grep -xE 'sudo|admin|wheel|docker|lxd|adm' | tr '\n' ' ')"
		[ -z "$bad" ] && row PASS "user-$u" "uid $(id -u "$u"), groups: $(id -nG "$u")" $C || row FAIL "user-$u" "in privileged groups: $bad" $C
	else row FAIL "user-$u" "missing" $C; fi
done
in_group() { id -nG "$1" 2>/dev/null | tr ' ' '\n' | grep -qx "$2"; }
for pair in "dep-sandbox:dep-verifier" "dep-sandbox:dep-publisher" "dep-verifier:dep-publisher" "amp-runner:dep-verifier" \
	"amp-runner:dep-publisher" "amp-runner:dep-sandbox" "dep-publisher:amp-runner" "dep-egress:dep-sandbox" \
	"dep-verifier:amp-runner" "dep-publisher:dep-sandbox" "dep-sandbox:amp-runner" "dep-verifier:amp-workspace" \
	"dep-publisher:amp-workspace" "dep-egress:amp-workspace"; do
	in_group "${pair%%:*}" "${pair##*:}" && row FAIL "group-${pair/:/-in-}" "${pair%%:*} must not be in group ${pair##*:}" $C
done
in_group dep-sandbox amp-workspace && row PASS group-export "dep-sandbox in amp-workspace (read-only export of the agent workspace)" || row FAIL group-export "dep-sandbox not in amp-workspace: the export container cannot read the workspace"
perm() { # path expected-owner:group expected-mode
	local got; got="$(stat -c '%U:%G %a' "$1" 2>/dev/null || echo missing)"
	[ "$got" = "$2 $3" ] && row PASS "perm:$1" "$got" $C || row FAIL "perm:$1" "$got, expected $2 $3" $C
}
perm /var/lib/dep-publisher/.ssh/fork_rw dep-publisher:dep-publisher 600
perm /etc/dep-publisher/publisher.env root:dep-publisher 640
perm /etc/dep-verifier/verifier.env root:dep-verifier 640
perm /srv/dep-verified dep-verifier:dep-publisher 2750
perm "$MOUNT/work" dep-verifier:dep-sandbox 2750
perm /srv/amp-workspaces amp-runner:amp-workspace 2750
for f in /var/lib/dep-publisher/.ssh/fork_rw /var/lib/dep-verifier/.ssh/upstream_ro /etc/dep-publisher/publisher.env /etc/dep-verifier/verifier.env /etc/amp-runner/runner.env; do
	[ -e "$f" ] || continue
	for u in dep-sandbox dep-egress; do
		sudo -u "$u" /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin test -r "$f" 2>/dev/null && row FAIL "isolation:$f" "readable by $u" $C || row PASS "isolation:$f" "not readable by $u" $C
	done
done

# --- systemd units ----------------------------------------------------------------------------------
for unit in amp-runner dep-verifier dep-publisher dep-egress; do
	if systemctl cat "$unit.service" >/dev/null 2>&1; then
		user="$(systemctl show -p User --value "$unit")"
		nnp="$(systemctl show -p NoNewPrivileges --value "$unit")"
		ps="$(systemctl show -p ProtectSystem --value "$unit")"
		row PASS "unit-$unit" "User=$user NoNewPrivileges=$nnp ProtectSystem=$ps active=$(systemctl is-active "$unit" 2>/dev/null)"
		[ "$ps" = strict ] || row FAIL "unit-$unit-protect" "ProtectSystem=$ps, expected strict" $C
		[ "$nnp" = yes ] || row FAIL "unit-$unit-nnp" "NoNewPrivileges=$nnp, expected yes" $C
	else
		row FAIL "unit-$unit" "not installed" $C
	fi
done
if systemctl cat dep-verifier.service >/dev/null 2>&1; then
	systemctl show -p Requires --value dep-verifier | grep -qw dep-sandbox-firewall.service && row PASS unit-verifier-firewall "Requires=dep-sandbox-firewall.service" $C || row FAIL unit-verifier-firewall "dep-verifier can start without the firewall" $C
	# The effective unit (all drop-ins), exact start sequence, no ignored failures.
	subcheck all "0 1" 'unit-[a-z.-]+' \
		"unit-fragment unit-loaded-state unit-dropin unit-manager-env unit-env-file unit-preflight unit-execstart unit-user unit-execstartpostex unit-execconditionex unit-execstopex unit-execstoppostex unit-execreloadex" \
		"unit-dropin" "$HERE/check-verifier-unit.sh" "$CHECKOUT"
fi
# The proxy binds nothing itself (SocketBindDeny=any, no allow rule): systemd hands it 127.0.0.1:3128 through
# dep-egress.socket. Both units exactly as installed, no drop-ins.
subcheck all "0 1" 'unit-egress|unit-dep-egress\.(service|socket)|unit-egress-(bind|listen)' \
	"unit-dep-egress.service unit-dep-egress.socket unit-egress-bind unit-egress-listen" "" "$HERE/check-egress-unit.sh" "$CHECKOUT"

# --- the DEP checkout, which root executes before every verifier start ------------------------------
if out="$("$HERE/check-checkout-trust.sh" "$CHECKOUT" 2>&1)"; then row PASS checkout-trust "$CHECKOUT root-owned, nothing writable by group/others" $C
else row FAIL checkout-trust "$(grep -m3 UNTRUSTED <<<"$out" | tr '\n' ' ')" $C; fi
SYS_TRUST=/usr/local/libexec/dep/check-checkout-trust.sh
if [ -f "$SYS_TRUST" ] && [ ! -L "$SYS_TRUST" ] && [ "$(stat -c '%u' "$SYS_TRUST")" = 0 ] && ! (( 8#$(stat -c '%a' "$SYS_TRUST") & 8#022 )) \
	&& cmp -s "$SYS_TRUST" "$HERE/check-checkout-trust.sh"; then
	row PASS checkout-trust-copy "$SYS_TRUST root-owned and identical to the checkout's" $C
else
	row FAIL checkout-trust-copy "$SYS_TRUST missing, not root-owned, writable or different from the checkout's (rerun install-verifier.sh)" $C
fi
# Its directory and every parent too (otherwise the copy could be swapped through a writable parent).
if out="$("$HERE/check-checkout-trust.sh" "$(dirname "$SYS_TRUST")" 2>&1)"; then row PASS checkout-trust-copy-dir "$(dirname "$SYS_TRUST") and its parents root-owned, not writable by group/others" $C
else row FAIL checkout-trust-copy-dir "$(grep -m3 UNTRUSTED <<<"$out" | tr '\n' ' ')" $C; fi

if [ "$JSON" = 1 ]; then
	printf '%s\n' "${RESULTS[@]}" | python3 -I -S -c 'import json,sys; print(json.dumps([dict(zip(("status","id","message","critical"), l.rstrip("\n").split("|",3))) for l in sys.stdin], indent=1))'
else
	echo "---- PASS $NP, WARN $NW, FAIL $FAILS, NOT TESTED $NNT ($UNTESTED_CRIT critical); AppArmor policy: $POLICY"
fi
[ "$FAILS" = 0 ] || exit 1
[ "$UNTESTED_CRIT" = 0 ] || exit 3
exit 0
