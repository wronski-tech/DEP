#!/usr/bin/env bash
# Read-only preflight for the DEP execution host (docs/execution-plane.md, "Preflight").
#
#   sudo ./infrastructure/security/check-host.sh [--json]
#
# Prints one line per control: PASS, WARN, FAIL or NOT TESTED, with what was measured. Exit code 1 when
# any mandatory control fails, 0 otherwise. It never changes the host: it only reads files under /proc,
# /sys and /etc, runs read-only commands (podman info, nft list, xfs_quota report, systemctl show), and
# starts no containers (check-sandbox.sh does that).
set -uo pipefail

JSON=0
[ "${1:-}" = "--json" ] && JSON=1
[ "$(id -u)" = 0 ] || { echo "run as root (reads other users' files and nft rules; changes nothing)" >&2; exit 2; }

SANDBOX_USER=dep-sandbox
MOUNT=/srv/dep-sandbox
MIN_CPUS=4
MIN_MEM_MB=7500
MIN_ROOT_FREE_GB=20
FAILS=0
RESULTS=()
row() { # status id message
	RESULTS+=("$1|$2|$3")
	[ "$1" = FAIL ] && FAILS=$((FAILS + 1))
	[ "$JSON" = 1 ] || printf '%-10s %-28s %s\n' "$1" "$2" "$3"
}
have() { command -v "$1" >/dev/null 2>&1; }
as_sandbox() { local u; u="$(id -u "$SANDBOX_USER")"; sudo -u "$SANDBOX_USER" -H env XDG_RUNTIME_DIR="/run/user/$u" "$@"; }

# --- OS, kernel, hardware --------------------------------------------------------------------------
. /etc/os-release 2>/dev/null || true
if [ "${ID:-}" = ubuntu ] && [ "${VERSION_ID:-}" = 24.04 ]; then row PASS os "Ubuntu $VERSION_ID"
else row WARN os "${PRETTY_NAME:-unknown}; the target is Ubuntu 24.04 LTS (other distributions untested)"; fi
kver="$(uname -r)"; kmaj="${kver%%.*}"; kmin="${kver#*.}"; kmin="${kmin%%.*}"
if [ "$kmaj" -gt 5 ] || { [ "$kmaj" -eq 5 ] && [ "$kmin" -ge 15 ]; }; then row PASS kernel "$kver"
else row FAIL kernel "$kver; need >= 5.15 (cgroup v2 delegation, overlay in user namespaces)"; fi
cpus="$(nproc)"
if [ "$cpus" -ge "$MIN_CPUS" ]; then row PASS cpu "$cpus vCPU"; else row FAIL cpu "$cpus vCPU; need $MIN_CPUS (docs/execution-plane.md, Capacity)"; fi
mem_mb=$(( $(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1024 ))
if [ "$mem_mb" -ge "$MIN_MEM_MB" ]; then row PASS ram "$mem_mb MiB"; else row FAIL ram "$mem_mb MiB; need about 8 GiB"; fi
swap_mb=$(( $(awk '/SwapTotal/ {print $2}' /proc/meminfo) / 1024 ))
if [ "$swap_mb" -eq 0 ]; then row WARN swap "no swap; a host-wide memory spike OOM-kills instead of slowing down (container limits still apply)"
else row PASS swap "$swap_mb MiB (containers cannot use it: --memory-swap equals --memory)"; fi
root_free_gb=$(( $(df --output=avail -k / | tail -1) / 1024 / 1024 ))
if [ "$root_free_gb" -ge "$MIN_ROOT_FREE_GB" ]; then row PASS disk-root "$root_free_gb GiB free on /"
else row FAIL disk-root "$root_free_gb GiB free on /; need $MIN_ROOT_FREE_GB"; fi

# --- cgroups v2 and delegation ----------------------------------------------------------------------
if [ "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs ]; then row PASS cgroup-v2 "unified hierarchy"
else row FAIL cgroup-v2 "/sys/fs/cgroup is $(stat -fc %T /sys/fs/cgroup); need cgroup v2 only"; fi
sdver="$(systemctl --version 2>/dev/null | awk 'NR==1 {print $2}')"
if [ "${sdver:-0}" -ge 244 ]; then row PASS systemd "version $sdver"; else row FAIL systemd "version ${sdver:-?}; need >= 244"; fi
if id "$SANDBOX_USER" >/dev/null 2>&1; then
	suid="$(id -u "$SANDBOX_USER")"
	ctl="/sys/fs/cgroup/user.slice/user-$suid.slice/user@$suid.service/cgroup.controllers"
	if [ -r "$ctl" ]; then
		have_ctl="$(cat "$ctl")"
		for c in cpu memory pids; do
			case " $have_ctl " in *" $c "*) row PASS "cgroup-$c" "delegated to user@$suid.service" ;;
			*) row FAIL "cgroup-$c" "not delegated to user@$suid.service (have: $have_ctl); container limits would not apply" ;; esac
		done
	else
		row FAIL cgroup-delegation "user@$suid.service not running (loginctl enable-linger $SANDBOX_USER)"
	fi
	[ -f "/var/lib/systemd/linger/$SANDBOX_USER" ] && row PASS linger "$SANDBOX_USER lingers" || row FAIL linger "$SANDBOX_USER has no lingering user manager"
else
	row FAIL users "$SANDBOX_USER missing (install-verifier.sh)"
fi
memctl="$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null)"
case " $memctl " in *" memory "*) row PASS cgroup-root "controllers: $memctl" ;; *) row FAIL cgroup-root "memory controller unavailable: $memctl" ;; esac

# --- user namespaces and subordinate IDs ------------------------------------------------------------
maxns="$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo 0)"
if [ "$maxns" -gt 0 ]; then row PASS userns "max_user_namespaces=$maxns"; else row FAIL userns "user namespaces disabled"; fi
restrict="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"
if [ "$restrict" = 1 ]; then
	if [ -f /etc/apparmor.d/podman ] || [ -f /etc/apparmor.d/crun ]; then row PASS userns-apparmor "restricted; podman/crun profiles grant userns"
	else row FAIL userns-apparmor "restricted and no podman/crun AppArmor profile: rootless Podman cannot start"; fi
else row PASS userns-apparmor "apparmor_restrict_unprivileged_userns=$restrict"; fi
for f in /etc/subuid /etc/subgid; do
	line="$(grep "^$SANDBOX_USER:" "$f" 2>/dev/null | head -1)"
	count="${line##*:}"
	if [ -n "$line" ] && [ "${count:-0}" -ge 65536 ]; then row PASS "$(basename "$f")" "$line"
	else row FAIL "$(basename "$f")" "no range of >= 65536 IDs for $SANDBOX_USER"; fi
done
overlap="$(awk -F: '{print $2, $2+$3-1, $1}' /etc/subuid 2>/dev/null | sort -n | awk 'NR>1 && $1<=prev {print $3" overlaps "pu} {prev=$2; pu=$3}')"
[ -z "$overlap" ] && row PASS subuid-overlap "no overlapping ranges" || row FAIL subuid-overlap "$overlap"
for b in newuidmap newgidmap; do
	p="$(command -v "$b" 2>/dev/null)"
	if [ -n "$p" ] && { [ -u "$p" ] || getcap "$p" 2>/dev/null | grep -q cap_set; }; then row PASS "$b" "$p (setuid or file capability)"
	else row FAIL "$b" "missing or not privileged (apt-get install uidmap)"; fi
done
if [ -r /dev/net/tun ] && [ "$(stat -c %a /dev/net/tun)" = 666 ]; then row PASS dev-net-tun "0666 (pasta needs it)"
else row FAIL dev-net-tun "$(stat -c %a /dev/net/tun 2>/dev/null || echo missing); pasta cannot create the container network"; fi

# --- Podman --------------------------------------------------------------------------------------
if have podman; then
	row PASS podman "$(podman --version)"
	have crun && row PASS crun "$(crun --version | head -1)" || row FAIL crun "missing (keep_original_groups and the tested runtime)"
	have pasta && row PASS pasta "$(command -v pasta) ($(dpkg-query -W -f '${Version}' passt 2>/dev/null || echo 'version unknown'))" || row FAIL pasta "missing (apt-get install passt)"
	if id "$SANDBOX_USER" >/dev/null 2>&1 && info="$(as_sandbox podman info --format json 2>/dev/null)"; then
		get() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" <<<"$info"; }
		[ "$(get "d['host']['security']['rootless']")" = True ] && row PASS rootless "podman runs rootless as $SANDBOX_USER" || row FAIL rootless "not rootless"
		[ "$(get "d['host']['cgroupVersion']")" = v2 ] && [ "$(get "d['host']['cgroupManager']")" = systemd ] && row PASS podman-cgroups "v2, systemd manager" || row FAIL podman-cgroups "$(get "d['host']['cgroupVersion'], d['host']['cgroupManager']")"
		[ "$(get "d['host']['security']['seccompEnabled']")" = True ] && row PASS seccomp "enabled; default $(get "d['host']['security']['seccompProfilePath']")" || row FAIL seccomp "disabled"
		drv="$(get "d['store']['graphDriverName']")"; root="$(get "d['store']['graphRoot']")"
		[ "$drv" = overlay ] && row PASS storage-driver "overlay" || row FAIL storage-driver "$drv (vfs copies every layer; need overlay)"
		case "$root" in "$MOUNT"/storage*) row PASS storage-path "$root (quota project)" ;; *) row FAIL storage-path "$root is not under $MOUNT/storage" ;; esac
		[ "$(get "d['host']['ociRuntime']['name']")" = crun ] && row PASS oci-runtime crun || row FAIL oci-runtime "$(get "d['host']['ociRuntime']['name']")"
		[ "$(get "d['host'].get('rootlessNetworkCmd','')")" = pasta ] && row PASS rootless-net pasta || row WARN rootless-net "$(get "d['host'].get('rootlessNetworkCmd','')")"
	else
		row FAIL podman-info "podman info failed for $SANDBOX_USER"
	fi
	[ -S /run/dep-sandbox/podman.sock ] && [ "$(stat -c '%U:%G %a' /run/dep-sandbox/podman.sock)" = "$SANDBOX_USER:dep-verifier 660" ] \
		&& row PASS podman-socket "/run/dep-sandbox/podman.sock $SANDBOX_USER:dep-verifier 660" \
		|| row FAIL podman-socket "$(stat -c '%U:%G %a' /run/dep-sandbox/podman.sock 2>/dev/null || echo missing)"
else
	row FAIL podman "not installed"
fi
seccomp="/etc/dep-verifier/seccomp.json"
[ -r "$seccomp" ] && python3 -c "import json; json.load(open('$seccomp'))" 2>/dev/null && row PASS seccomp-profile "$seccomp" || row FAIL seccomp-profile "$seccomp missing or invalid"

# --- AppArmor -------------------------------------------------------------------------------------
if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then
	row PASS apparmor "enabled in the kernel ($(cat /sys/kernel/security/lsm 2>/dev/null))"
	row WARN apparmor-rootless "rootless Podman does not apply containers-default to containers (podman#15874); seccomp, no-new-privileges and the user namespace are the container boundary"
else
	row WARN apparmor "not enabled (LSMs: $(cat /sys/kernel/security/lsm 2>/dev/null)); the Ubuntu 24.04 default is enabled"
fi

# --- firewall and egress ---------------------------------------------------------------------------
if have nft && nft list table inet dep_sandbox >/dev/null 2>&1; then
	rules="$(nft list table inet dep_sandbox)"
	if id "$SANDBOX_USER" >/dev/null 2>&1 && grep -q "meta skuid != $(id -u "$SANDBOX_USER") accept" <<<"$rules" && grep -q 'drop comment "everything else"' <<<"$rules"; then
		row PASS firewall "table inet dep_sandbox active for uid $(id -u "$SANDBOX_USER")"
	else row FAIL firewall "table inet dep_sandbox present but not the expected rules"; fi
	systemctl is-enabled --quiet dep-sandbox-firewall 2>/dev/null && row PASS firewall-boot "dep-sandbox-firewall.service enabled" || row FAIL firewall-boot "rules are not loaded at boot"
else
	row FAIL firewall "table inet dep_sandbox not loaded (install-firewall.sh)"
fi
systemctl is-active --quiet dep-egress 2>/dev/null && row PASS egress-proxy "dep-egress active" || row FAIL egress-proxy "dep-egress not active"
[ -r /etc/dep-egress/allowlist ] && row PASS egress-allowlist "$(grep -cv '^\s*\(#\|$\)' /etc/dep-egress/allowlist) entries" || row FAIL egress-allowlist "/etc/dep-egress/allowlist missing"
if ss -Hltn 'sport = :22' | grep -q .; then row PASS ssh "sshd listening (sandbox access to it is tested by check-network.sh)"; else row WARN ssh "nothing on port 22"; fi
pub_ports="$(ss -Hltn | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|\[::ffff:127)' | grep -vE ':(22)$' | tr '\n' ' ')"
[ -z "$pub_ports" ] && row PASS listeners "only SSH listens on non-loopback addresses" || row WARN listeners "also listening: $pub_ports(check the Hetzner firewall)"

# --- disk quota -------------------------------------------------------------------------------------
if findmnt -rno FSTYPE,OPTIONS "$MOUNT" 2>/dev/null | grep -qE '^xfs .*(prjquota|pquota)'; then
	row PASS sandbox-fs "$MOUNT is XFS with project quotas"
	for entry in work:2001 storage:2002; do
		name="${entry%%:*}" id="${entry##*:}"
		hard="$(xfs_quota -x -c "report -p -n -N" "$MOUNT" 2>/dev/null | awk -v id="#$id" '$1==id {print $4}')"
		if [ -n "$hard" ] && [ "$hard" -gt 0 ]; then row PASS "quota-$name" "project $id hard limit $((hard / 1024)) MiB"
		else row FAIL "quota-$name" "project $id has no hard limit"; fi
		[ "$(xfs_io -c lsproj "$MOUNT/$name" 2>/dev/null | awk '{print $3}')" = "$id" ] && row PASS "projid-$name" "$MOUNT/$name in project $id" || row FAIL "projid-$name" "$MOUNT/$name is not in project $id"
	done
else
	row FAIL sandbox-fs "$MOUNT is not an XFS filesystem mounted with prjquota (setup-sandbox-fs.sh)"
fi

# --- users, groups, permissions ----------------------------------------------------------------------
for u in amp-runner dep-verifier dep-publisher dep-sandbox dep-egress; do
	if id "$u" >/dev/null 2>&1; then
		bad="$(id -nG "$u" | tr ' ' '\n' | grep -xE 'sudo|admin|wheel|docker|lxd|adm' | tr '\n' ' ')"
		[ -z "$bad" ] && row PASS "user-$u" "uid $(id -u "$u"), groups: $(id -nG "$u")" || row FAIL "user-$u" "in privileged groups: $bad"
	else row FAIL "user-$u" "missing"; fi
done
in_group() { id -nG "$1" 2>/dev/null | tr ' ' '\n' | grep -qx "$2"; }
for pair in "dep-sandbox:dep-verifier" "dep-sandbox:dep-publisher" "dep-verifier:dep-publisher" "amp-runner:dep-verifier" \
	"amp-runner:dep-publisher" "amp-runner:dep-sandbox" "dep-publisher:amp-runner" "dep-egress:dep-sandbox" \
	"dep-verifier:amp-runner" "dep-publisher:dep-sandbox" "dep-sandbox:amp-runner" "dep-verifier:amp-workspace" \
	"dep-publisher:amp-workspace" "dep-egress:amp-workspace"; do
	in_group "${pair%%:*}" "${pair##*:}" && row FAIL "group-${pair/:/-in-}" "${pair%%:*} must not be in group ${pair##*:}"
done
in_group dep-sandbox amp-workspace && row PASS group-export "dep-sandbox in amp-workspace (read-only export of the agent workspace)" || row FAIL group-export "dep-sandbox not in amp-workspace: the export container cannot read the workspace"
perm() { # path expected-owner:group expected-mode
	local got; got="$(stat -c '%U:%G %a' "$1" 2>/dev/null || echo missing)"
	[ "$got" = "$2 $3" ] && row PASS "perm:$1" "$got" || row FAIL "perm:$1" "$got, expected $2 $3"
}
perm /var/lib/dep-publisher/.ssh/fork_rw dep-publisher:dep-publisher 600
perm /etc/dep-publisher/publisher.env root:dep-publisher 640
perm /etc/dep-verifier/verifier.env root:dep-verifier 640
perm /srv/dep-verified dep-verifier:dep-publisher 2750
perm "$MOUNT/work" dep-verifier:dep-sandbox 2750
perm /srv/amp-workspaces amp-runner:amp-workspace 2750
for f in /var/lib/dep-publisher/.ssh/fork_rw /etc/dep-publisher/publisher.env /etc/dep-verifier/verifier.env /etc/amp-runner/runner.env; do
	[ -e "$f" ] || continue
	sudo -u dep-sandbox test -r "$f" 2>/dev/null && row FAIL "isolation:$f" "readable by dep-sandbox" || row PASS "isolation:$f" "not readable by dep-sandbox"
done

# --- systemd units ----------------------------------------------------------------------------------
for unit in amp-runner dep-verifier dep-publisher dep-egress; do
	if systemctl cat "$unit.service" >/dev/null 2>&1; then
		user="$(systemctl show -p User --value "$unit")"
		nnp="$(systemctl show -p NoNewPrivileges --value "$unit")"
		ps="$(systemctl show -p ProtectSystem --value "$unit")"
		row PASS "unit-$unit" "User=$user NoNewPrivileges=$nnp ProtectSystem=$ps"
		[ "$ps" = strict ] || row FAIL "unit-$unit-protect" "ProtectSystem=$ps, expected strict"
		[ "$nnp" = yes ] || row FAIL "unit-$unit-nnp" "NoNewPrivileges=$nnp, expected yes"
	else
		row FAIL "unit-$unit" "not installed"
	fi
done

if [ "$JSON" = 1 ]; then
	printf '%s\n' "${RESULTS[@]}" | python3 -c 'import json,sys; print(json.dumps([dict(zip(("status","id","message"), l.rstrip("\n").split("|",2))) for l in sys.stdin], indent=1))'
fi
[ "$JSON" = 1 ] || echo "---- $FAILS mandatory control(s) failed"
[ "$FAILS" = 0 ]
