#!/bin/bash
# Read-only inventory of a DEP execution host (docs/phase-2.6-host-validation.md, Stage 2). Collects
# versions and state, not verdicts (check-host.sh gives verdicts). Works before and after installation.
#
#   sudo ./host-diagnostics.sh [--out DIR]     # report on stdout, or DIR/dep-host-diagnostics-<time>.<random>.txt (0600);
#                                              # DIR: new, or an existing private (0700) directory of the caller
#   ./host-diagnostics.sh --redact <file       # only the redaction filter (tests)
#
# Read-only: reads /etc/os-release, /proc, /sys, package metadata and configuration files, runs listing
# commands (dpkg-query, systemctl show/is-active, ip, ss, nft list, findmnt, df, xfs_quota report,
# check-podman-compat.sh, check-apparmor.sh). It never starts or restarts a service, never runs Podman as
# dep-sandbox (that could create its storage), never installs anything. Podman's own view is read only
# through dep-sandbox's API socket when that service is already running.
#
# Secrets: environment files are never printed; only an explicit allowlist of non-secret keys is shown.
# No private key, token or environment of a process is read. Everything passes through a redaction
# filter as a second line of defence (tokens, bearer headers, private-key blocks, *TOKEN*/*KEY*/
# *PASSWORD*/*SECRET* assignments, connection strings with passwords).
# Without root it still runs and marks what it could not read.
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

redact() {
	sed -E \
		-e 's/(sgamp_|gh[pousr]_|github_pat_)[A-Za-z0-9_]+/\1[REDACTED]/g' \
		-e 's/([Bb]earer )[A-Za-z0-9._~+\/=-]+/\1[REDACTED]/g' \
		-e '/-----BEGIN [A-Z ]*PRIVATE KEY-----/,/-----END [A-Z ]*PRIVATE KEY-----/c\[REDACTED PRIVATE KEY]' \
		-e 's/^([A-Za-z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY)[A-Za-z0-9_]*[[:space:]]*[=:][[:space:]]*).+/\1[REDACTED]/I' \
		-e 's#(://[^:/@[:space:]]+:)[^@[:space:]]+@#\1[REDACTED]@#g'
}

OUT=""
case "${1:-}" in
--redact) redact; exit 0 ;;
--out) OUT="${2:?--out needs a directory}" ;;
"") ;;
*) echo "unknown argument: $1" >&2; exit 2 ;;
esac

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT=0; [ "$EUID" = 0 ] && ROOT=1
MOUNT=/srv/dep-sandbox
SOCKET=/run/dep-sandbox/podman.sock

section() { printf '\n## %s\n' "$1"; }
kv() { printf '%-34s %s\n' "$1" "$2"; }
run() { # label command...: prints the command's output, or why it could not run
	printf -- '--- %s\n' "$1"; shift
	if ! command -v "$1" >/dev/null 2>&1; then echo "(not installed: $1)"; return; fi
	"$@" 2>&1 | head -200 || true
}
q() { local o; o="$("$@" 2>/dev/null)"; echo "${o:-?}"; } # state query: its output, or ? (no double output on non-zero exit)
readable() { [ -r "$1" ] && cat "$1" 2>/dev/null || echo "(not readable: $1)"; }

report() {
	echo "# DEP execution host diagnostics"
	kv "collected (UTC)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	kv "hostname" "$(hostname 2>/dev/null)"
	kv "as root" "$([ "$ROOT" = 1 ] && echo yes || echo 'no (some rows not readable)')"

	section "Operating system"
	. /etc/os-release 2>/dev/null
	kv "release" "${PRETTY_NAME:-unknown} (ID=${ID:-?} VERSION_ID=${VERSION_ID:-?})"
	kv "kernel" "$(uname -r)"
	kv "architecture" "$(uname -m)"
	kv "virtualization" "$(systemd-detect-virt 2>/dev/null || echo unknown)"
	kv "CPUs" "$(nproc)"
	kv "memory" "$(awk '/MemTotal|MemAvailable|SwapTotal/ {printf "%s %d MiB  ", $1, $2/1024}' /proc/meminfo)"
	printf -- '--- packages\n'
	if command -v dpkg-query >/dev/null; then
		for p in podman crun passt slirp4netns catatonit conmon netavark aardvark-dns containernetworking-plugins \
			golang-github-containers-common containers-common fuse-overlayfs uidmap nftables iptables xfsprogs \
			apparmor apparmor-utils systemd linux-image-generic openssh-server ufw docker.io docker-ce; do
			v="$(dpkg-query -W -f '${db:Status-Abbrev} ${Version}' "$p" 2>/dev/null)"
			case "$v" in ii*) kv "  $p" "${v#ii }" ;; *) kv "  $p" "not installed" ;; esac
		done
	else echo "(no dpkg)"; fi
	kv "uv" "$(command -v uv >/dev/null && uv --version 2>/dev/null || echo 'not installed')"

	section "systemd and services"
	kv "systemd" "$(systemctl --version 2>/dev/null | head -1)"
	for u in dep-sandbox-firewall dep-egress dep-verifier dep-publisher amp-runner nftables apparmor ssh ufw docker; do
		kv "  $u.service" "enabled=$(q systemctl is-enabled "$u") active=$(q systemctl is-active "$u")"
	done
	if id dep-sandbox >/dev/null 2>&1; then
		kv "dep-sandbox linger" "$([ -f /var/lib/systemd/linger/dep-sandbox ] && echo yes || echo no)"
		sm="user@$(id -u dep-sandbox).service"
		kv "  $sm" "$(q systemctl is-active "$sm")"
		# `systemctl --user -M` would START a stopped user manager (B12-F1): asked only while it runs.
		if systemctl is-active --quiet "$sm" 2>/dev/null; then
			for u in dep-podman.socket dep-podman.service; do
				kv "  dep-sandbox $u" "$(q systemctl --user -M dep-sandbox@ is-active "$u")"
			done
		else kv "  dep-sandbox user units" "not queried: the user manager is not running (diagnostics never start it)"; fi
		kv "sandbox identity" "$({ grep -E '^(user|uid|gid|subuids)=' /etc/dep-firewall/sandbox-identity 2>/dev/null || echo missing; } | tr '\n' ' ')"
	else kv "dep-sandbox" "user does not exist (not installed)"; fi

	section "cgroups"
	kv "filesystem" "$(stat -fc %T /sys/fs/cgroup)"
	kv "root controllers" "$(readable /sys/fs/cgroup/cgroup.controllers)"
	kv "root subtree_control" "$(readable /sys/fs/cgroup/cgroup.subtree_control)"
	kv "user@.service Delegate" "$(systemctl cat user@.service 2>/dev/null | grep -E '^Delegate=' | tr '\n' ' ')"
	if id dep-sandbox >/dev/null 2>&1; then
		u="$(id -u dep-sandbox)"
		kv "user@$u.service controllers" "$(readable "/sys/fs/cgroup/user.slice/user-$u.slice/user@$u.service/cgroup.controllers")"
	fi
	kv "max_user_namespaces" "$(readable /proc/sys/user/max_user_namespaces)"
	kv "unprivileged_userns_clone" "$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo 'n/a (not a Debian/Ubuntu knob here)')"

	section "AppArmor"
	pol="$(sed -n 's/^DEP_APPARMOR_POLICY=\([a-z-]*\).*/\1/p' /etc/dep-verifier/host-policy.env 2>/dev/null | tail -1)"
	kv "DEP policy" "${pol:-required (default; /etc/dep-verifier/host-policy.env not set)}"
	"$HERE/check-apparmor.sh" --policy "${pol:-required}" | while IFS='|' read -r st id msg; do kv "  $id" "$st $msg"; done
	kv "restrict_unprivileged_userns" "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"
	if [ "$ROOT" = 1 ] && command -v aa-status >/dev/null; then
		aa-status 2>/dev/null | grep -E 'profiles are (loaded|in enforce|in complain|in kill|unconfined)|processes (are|have)' | sed 's/^/  /'
	else kv "aa-status" "not run (needs root and apparmor-utils)"; fi

	section "Filesystem"
	kv "$MOUNT" "$(findmnt -rno SOURCE,FSTYPE,OPTIONS "$MOUNT" 2>/dev/null || echo 'not a mount point')"
	run "df" df -hT / "$MOUNT"
	if command -v xfs_quota >/dev/null && findmnt -rno FSTYPE "$MOUNT" 2>/dev/null | grep -qx xfs; then
		[ "$ROOT" = 1 ] && run "xfs_quota report (projects)" xfs_quota -x -c 'report -p -h' "$MOUNT" || kv "xfs_quota" "needs root"
		for d in work storage; do kv "  project of $MOUNT/$d" "$(xfs_io -c lsproj "$MOUNT/$d" 2>/dev/null || echo -)"; done
	fi
	for p in /srv/dep-sandbox /srv/dep-sandbox/work /srv/dep-sandbox/storage /srv/dep-verified /srv/amp-workspaces \
		/run/dep-sandbox /run/dep-sandbox/podman.sock /etc/dep-verifier /etc/dep-verifier/verifier.env \
		/etc/dep-publisher/publisher.env /etc/dep-egress/egress.env /etc/amp-runner/runner.env \
		/var/lib/dep-publisher/.ssh/fork_rw /var/lib/dep-verifier/.ssh/upstream_ro; do
		kv "  $p" "$(stat -c '%U:%G %a %F' "$p" 2>/dev/null || echo missing)"
	done

	section "Networking"
	run "addresses" ip -br addr
	run "IPv4 default route" ip -4 route show default
	run "IPv6 default route" ip -6 route show default
	kv "disable_ipv6 (all/default)" "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 /proc/sys/net/ipv6/conf/default/disable_ipv6 2>/dev/null | tr '\n' ' ')"
	kv "route_localnet (all)" "$(readable /proc/sys/net/ipv4/conf/all/route_localnet)"
	run "listening sockets" ss -Hltnu
	kv "port 3128 listeners" "$(ss -Hltn 'sport = :3128' | awk '{print $4}' | tr '\n' ' ')"
	kv "egress.env listen host" "$(sed -n 's/^DEP_EGRESS_LISTEN_HOST=\([^ #]*\).*/\1/p' /etc/dep-egress/egress.env 2>/dev/null || echo -)"
	kv "nft" "$(nft --version 2>/dev/null || echo 'not installed')"
	if [ "$ROOT" = 1 ] && command -v nft >/dev/null; then
		run "nft tables" nft list tables
		if nft list table inet dep_sandbox >/dev/null 2>&1; then run "table inet dep_sandbox" nft list table inet dep_sandbox
		else kv "table inet dep_sandbox" "not loaded"; fi
	else kv "nft rules" "needs root"; fi

	section "Podman and container stack"
	run "check-podman-compat.sh" "$HERE/check-podman-compat.sh"
	if id dep-sandbox >/dev/null 2>&1; then
		kv "subuid" "$(grep '^dep-sandbox:' /etc/subuid 2>/dev/null || echo none)"
		kv "subgid" "$(grep '^dep-sandbox:' /etc/subgid 2>/dev/null || echo none)"
		c=/var/lib/dep-sandbox/.config/containers/containers.conf
		if [ -r "$c" ]; then
			printf -- '--- %s (settings)\n' "$c"
			grep -E '^\s*(runtime|cgroup_manager|network_backend|default_rootless_network_cmd|pasta_options|host_containers_internal_ip|base_hosts_file|log_driver|log_size_max|pids_limit)\s*=' "$c"
		else kv "containers.conf" "not readable or missing"; fi
		if [ -S "$SOCKET" ] && systemctl is-active --quiet "user@$(id -u dep-sandbox).service" 2>/dev/null \
			&& systemctl --user -M dep-sandbox@ is-active --quiet dep-podman.service 2>/dev/null && id dep-verifier >/dev/null 2>&1; then
			sudo -u dep-verifier -H /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin CONTAINER_HOST="unix://$SOCKET" podman --remote info --format \
				'server {{.Version.Version}}  rootless={{.Host.Security.Rootless}}  runtime={{.Host.OCIRuntime.Name}} {{.Host.OCIRuntime.Version}}  backend={{.Host.NetworkBackend}}  rootlessnet={{.Host.RootlessNetworkCmd}}  cgroup={{.Host.CgroupsVersion}}/{{.Host.CgroupManager}}  seccomp={{.Host.Security.SECCOMPEnabled}}  storage={{.Store.GraphDriverName}} {{.Store.GraphRoot}}' 2>&1 | head -3
		else
			kv "podman info" "NOT TESTED: dep-podman.service not running (not started by diagnostics)"
		fi
	fi

	section "DEP configuration (non-secret keys only)"
	for f in /etc/dep-verifier/verifier.env /etc/dep-egress/egress.env /etc/dep-verifier/host-policy.env; do
		[ -r "$f" ] || { kv "$f" "missing or not readable"; continue; }
		printf -- '--- %s\n' "$f"
		grep -E '^(DEP_VERIFIER_(API_URL|PROJECT|REPOSITORY|UPSTREAM_URL|AGENT_WORKSPACE|VERIFIED_DIR|RUNTIME|CONTAINER_HOST|NETWORK_MODE|EGRESS_PROXY|EGRESS_CANARIES|WORK_DIR|WORK_QUOTA_MAX_MB|MIN_FREE_MB|SANDBOX_IMAGE|SANDBOX_USER|DB_IMAGE|DB_USER|MEMORY_MB|CPUS|PIDS|TMPFS_MB|DB_MEMORY_MB|DB_CPUS|DB_LOG_DRIVER|DB_LOG_MAX_MB|SECCOMP_PROFILE|EXPORT_GROUP|DEFAULT_BRANCH)|DEP_EGRESS_(LISTEN_HOST|LISTEN_PORT|ALLOWLIST_FILE|DENY_NETWORKS|MAX_CONNECTIONS|IDLE_TIMEOUT_S|CONNECT_TIMEOUT_S)|DEP_APPARMOR_POLICY)=' "$f"
	done
	kv "DEP_VERIFIER_TOKEN set" "$(grep -qE '^DEP_VERIFIER_TOKEN=.{32,}' /etc/dep-verifier/verifier.env 2>/dev/null && echo yes || echo 'no or not readable') (value never shown)"
}

if [ -n "$OUT" ]; then
	# A private directory of the caller (created 0700, or refused as it is: never chmod an existing one)
	# and an unpredictable file name created exclusively, so no planted symlink is followed.
	# shellcheck source=safe-output-dir.sh
	. "$HERE/safe-output-dir.sh"
	safe_output_dir "$OUT" || exit 1
	file="$(safe_output_file "$OUT" "dep-host-diagnostics-$(date -u +%Y%m%dT%H%M%SZ)" .txt)" || exit 1
	report | redact >"$file"
	echo "written: $file"
else
	report | redact
fi
