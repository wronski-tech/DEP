#!/usr/bin/env bash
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
# is already running, otherwise those rows are NOT TESTED. It starts no containers (check-sandbox.sh
# and check-network.sh do).
#
# AppArmor policy (docs/execution-plane.md, "AppArmor"): rootless Podman cannot apply an AppArmor
# profile to its containers (it rejects named profiles; podman#15874), so sandbox containers run
# without one. "required" (default) makes that a FAIL; "accept-unconfined" is an explicit, recorded
# risk acceptance and reports it as WARN, never as PASS. Set with --apparmor-policy or
# DEP_APPARMOR_POLICY in /etc/dep-verifier/host-policy.env.
set -uo pipefail
PATH="$PATH:/usr/sbin:/sbin"

JSON=0
POLICY=""
while [ $# -gt 0 ]; do
	case "$1" in
	--json) JSON=1; shift ;;
	--apparmor-policy) POLICY="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ "$(id -u)" = 0 ] || { echo "run as root (reads other users' files and nft rules; changes nothing)" >&2; exit 2; }
if [ -z "$POLICY" ] && [ -r /etc/dep-verifier/host-policy.env ]; then
	POLICY="$(sed -n 's/^DEP_APPARMOR_POLICY=\([a-z-]*\).*/\1/p' /etc/dep-verifier/host-policy.env | tail -1)"
fi
POLICY="${POLICY:-required}"
case "$POLICY" in required|accept-unconfined) ;; *) echo "invalid AppArmor policy: $POLICY" >&2; exit 2 ;; esac

HERE="$(cd "$(dirname "$0")" && pwd)"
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
	local crit="${4:-}"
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

# --- container stack: dep-sandbox's configuration (files only) --------------------------------------------
cconf="/var/lib/$SANDBOX_USER/.config/containers/containers.conf"
if [ -r "$cconf" ]; then
	grep -qE '^\s*pasta_options\s*=.*"--map-gw"' "$cconf" && row PASS pasta-map-gw "containers.conf maps the gateway to host loopback (proxy path)" $C \
		|| row FAIL pasta-map-gw "containers.conf has no \"--map-gw\": containers cannot reach the loopback-only proxy" $C
	grep -qE '^\s*network_backend\s*=\s*"netavark"' "$cconf" && row PASS network-backend-conf "netavark pinned" $C || row FAIL network-backend-conf "network_backend is not pinned to netavark" $C
	grep -qE '^\s*runtime\s*=\s*"crun"' "$cconf" && row PASS runtime-conf "crun pinned" || row FAIL runtime-conf "runtime is not pinned to crun"
else
	row FAIL containers-conf "$cconf missing (install-verifier.sh)" $C
fi

# --- container stack: Podman's own view, only through an already running API service ------------------------
podman_active=0
if [ -n "$SUID" ] && [ -S "$SOCKET" ] && systemctl --user -M "$SANDBOX_USER@" is-active --quiet dep-podman.service 2>/dev/null; then
	podman_active=1
fi
if [ "$podman_active" = 1 ] && id dep-verifier >/dev/null 2>&1 \
	&& info="$(sudo -u dep-verifier -H env CONTAINER_HOST="unix://$SOCKET" podman --remote info --format json 2>/dev/null)"; then
	get() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" <<<"$info" 2>/dev/null; }
	row INFO podman-server "$(get "d['version']['Version']") (API through $SOCKET)"
	[ "$(get "d['host']['security']['rootless']")" = True ] && row PASS rootless "Podman runs rootless as $SANDBOX_USER" $C || row FAIL rootless "not rootless" $C
	[ "$(get "d['host']['cgroupVersion']")" = v2 ] && [ "$(get "d['host']['cgroupManager']")" = systemd ] && row PASS podman-cgroups "v2, systemd manager" $C || row FAIL podman-cgroups "$(get "d['host']['cgroupVersion'], d['host']['cgroupManager']")" $C
	[ "$(get "d['host']['security']['seccompEnabled']")" = True ] && row PASS seccomp-podman "enabled" $C || row FAIL seccomp-podman "disabled" $C
	drv="$(get "d['store']['graphDriverName']")"; root="$(get "d['store']['graphRoot']")"
	[ "$drv" = overlay ] && row PASS storage-driver "overlay" || row FAIL storage-driver "$drv (vfs copies every layer; need overlay)"
	case "$root" in "$MOUNT"/storage*) row PASS storage-path "$root (quota project)" $C ;; *) row FAIL storage-path "$root is not under $MOUNT/storage" $C ;; esac
	[ "$(get "d['host']['ociRuntime']['name']")" = crun ] && row PASS oci-runtime crun $C || row FAIL oci-runtime "$(get "d['host']['ociRuntime']['name']")" $C
	[ "$(get "d['host'].get('networkBackend','')")" = netavark ] && row PASS network-backend netavark $C || row FAIL network-backend "$(get "d['host'].get('networkBackend','')") (CNI cannot resolve the database alias)" $C
	[ "$(get "d['host'].get('rootlessNetworkCmd','pasta')")" = pasta ] && row PASS rootless-net pasta || row FAIL rootless-net "$(get "d['host'].get('rootlessNetworkCmd','')") (Ubuntu's default is slirp4netns)"
else
	for id in rootless podman-cgroups seccomp-podman storage-path oci-runtime network-backend; do
		row "NOT TESTED" "$id" "dep-podman.service of $SANDBOX_USER is not running; not started by a read-only check" $C
	done
fi
if [ -S "$SOCKET" ]; then
	[ "$(stat -c '%U:%G %a' "$SOCKET")" = "$SANDBOX_USER:dep-verifier 660" ] && row PASS podman-socket "$SOCKET $SANDBOX_USER:dep-verifier 660" $C \
		|| row FAIL podman-socket "$(stat -c '%U:%G %a' "$SOCKET")" $C
	[ "$(stat -c '%U:%G %a' /run/dep-sandbox)" = "$SANDBOX_USER:dep-verifier 2750" ] && row PASS socket-dir "/run/dep-sandbox $SANDBOX_USER:dep-verifier 2750" || row FAIL socket-dir "$(stat -c '%U:%G %a' /run/dep-sandbox)"
else
	row FAIL podman-socket "$SOCKET missing (dep-podman.socket of $SANDBOX_USER)" $C
fi
seccomp="/etc/dep-verifier/seccomp.json"
if [ -r "$seccomp" ] && python3 -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(d.get('defaultAction')!='SCMP_ACT_ERRNO')" "$seccomp" 2>/dev/null; then
	row PASS seccomp-profile "$seccomp (default action ERRNO: syscalls unknown to libseccomp stay denied)" $C
else row FAIL seccomp-profile "$seccomp missing, invalid, or not an allowlist profile" $C; fi

# --- AppArmor (check-apparmor.sh) ---------------------------------------------------------------------
while IFS='|' read -r st id msg; do
	case "$id" in userns-apparmor|apparmor-containers) row "$st" "$id" "$msg" $C ;; *) row "$st" "$id" "$msg" ;; esac
done < <("$HERE/check-apparmor.sh" --policy "$POLICY")

# --- firewall and egress ---------------------------------------------------------------------------
if have nft && nft list table inet dep_sandbox >/dev/null 2>&1; then
	rules="$(nft list table inet dep_sandbox)"
	ok=1
	for want in "meta skuid != $SUID accept" 'drop comment "everything else"' 'drop comment "host loopback"' \
		"iifname != \"lo\" tcp dport $PROXY_PORT counter packets [0-9]* bytes [0-9]* drop comment \"egress proxy from outside\"" \
		"tcp dport $PROXY_PORT ct state new meta skuid != $SUID counter packets [0-9]* bytes [0-9]* drop comment \"egress proxy: other local users\""; do
		grep -q -- "$want" <<<"$rules" || { ok=0; row FAIL firewall-rule "missing: $want" $C; }
	done
	[ "$ok" = 1 ] && row PASS firewall "table inet dep_sandbox active for uid $SUID: egress policy, proxy closed from outside and to other users" $C
	systemctl is-enabled --quiet dep-sandbox-firewall 2>/dev/null && row PASS firewall-boot "dep-sandbox-firewall.service enabled" $C || row FAIL firewall-boot "rules are not loaded at boot" $C
	row INFO nft-tables "$(nft list tables 2>/dev/null | awk '{print $2"/"$3}' | tr '\n' ' ')"
else
	row FAIL firewall "table inet dep_sandbox not loaded (install-firewall.sh)" $C
fi
systemctl is-active --quiet dep-egress 2>/dev/null && row PASS egress-proxy "dep-egress active" $C || row FAIL egress-proxy "dep-egress not active" $C
listen="$(ss -Hltn "sport = :$PROXY_PORT" | awk '{print $4}' | sort -u | tr '\n' ' ')"
if [ -z "$listen" ]; then row FAIL proxy-bind "nothing listens on port $PROXY_PORT" $C
elif tr ' ' '\n' <<<"$listen" | sed '/^$/d' | grep -qvE '^(127\.[0-9.]+|\[::1\]):'; then
	who="$(ss -Hltnp "sport = :$PROXY_PORT" | awk '$4 !~ /^(127\.|\[::1\])/ {print $4, $6}' | tr '\n' ' ')"
	row FAIL proxy-bind "port $PROXY_PORT listens on a non-loopback address: $who(the firewall drops it from outside; nothing but dep-egress on 127.0.0.1 may listen here)" $C
else row PASS proxy-bind "$listen (loopback only)" $C; fi
if [ -r /etc/dep-egress/egress.env ]; then
	lh="$(sed -n 's/^DEP_EGRESS_LISTEN_HOST=\([^ #]*\).*/\1/p' /etc/dep-egress/egress.env | tail -1)"
	case "${lh:-127.0.0.1}" in 127.*|::1) row PASS proxy-config "DEP_EGRESS_LISTEN_HOST=${lh:-127.0.0.1 (default)}" ;; *) row FAIL proxy-config "DEP_EGRESS_LISTEN_HOST=$lh (the proxy refuses to start)" ;; esac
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
pub="$(ss -Hltnu | awk '{print $1" "$5}' | grep -vE ' (127\.[0-9.]+|\[::1\]|\[::ffff:127\.[0-9.]+\]|127\.0\.0\.53%lo|127\.0\.0\.54):' | grep -vE '^tcp .*:22$' | sed 's/^/ /' | tr '\n' ',')"
[ -z "$pub" ] && row PASS listeners "only SSH listens on non-loopback addresses" || row WARN listeners "also listening on non-loopback addresses:$pub (each must be closed in the Hetzner Cloud Firewall)"
if ss -Hltn 'sport = :22' | grep -q .; then row INFO ssh "sshd listening (sandbox access to it is tested by check-network.sh)"; fi
row INFO cloud-firewall "NOT TESTABLE from the host: confirm the Hetzner Cloud Firewall allows inbound TCP 22 from admin addresses only (docs/execution-plane.md, Network)"

# --- disk quota -------------------------------------------------------------------------------------
if fs="$(findmnt -rno FSTYPE,OPTIONS,SOURCE "$MOUNT" 2>/dev/null)" && grep -qE '^xfs .*(prjquota|pquota)' <<<"$fs"; then
	row PASS sandbox-fs "$MOUNT is XFS with project quotas ($(awk '{print $3}' <<<"$fs"))" $C
	opts="$(awk '{print $2}' <<<"$fs")"
	for o in nodev nosuid; do [[ ",$opts," == *,$o,* ]] && row PASS "sandbox-fs-$o" "$o" || row WARN "sandbox-fs-$o" "$MOUNT mounted without $o"; done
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
		sudo -u "$u" test -r "$f" 2>/dev/null && row FAIL "isolation:$f" "readable by $u" $C || row PASS "isolation:$f" "not readable by $u" $C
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
fi
systemctl show -p SocketBindAllow --value dep-egress 2>/dev/null | grep -q 3128 && row PASS unit-egress-bind "SocketBindAllow tcp:3128" || row WARN unit-egress-bind "dep-egress may bind any port"

if [ "$JSON" = 1 ]; then
	printf '%s\n' "${RESULTS[@]}" | python3 -c 'import json,sys; print(json.dumps([dict(zip(("status","id","message","critical"), l.rstrip("\n").split("|",3))) for l in sys.stdin], indent=1))'
else
	echo "---- PASS $NP, WARN $NW, FAIL $FAILS, NOT TESTED $NNT ($UNTESTED_CRIT critical); AppArmor policy: $POLICY"
fi
[ "$FAILS" = 0 ] || exit 1
[ "$UNTESTED_CRIT" = 0 ] || exit 3
exit 0
