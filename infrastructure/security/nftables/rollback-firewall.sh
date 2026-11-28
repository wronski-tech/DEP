#!/bin/bash
# Removes the DEP sandbox egress rules: the table inet dep_sandbox and its boot unit. Touches nothing
# else. The installed file is moved to /var/backups/dep-firewall/. Run as root.
#
#   sudo ./rollback-firewall.sh [--yes] [--force] [--maintenance]
#
# Without the table dep-sandbox's network is unrestricted, so the table goes only after every sandbox
# process is gone and none can start (Phase 2.6.13; B-F1, B10-F1, A12-F2..F4, B12-F1..F3):
#   1. dep-verifier must be inactive or failed (systemctl show ActiveState, so also not activating, in a
#      pending auto-restart or deactivating). --force stops it first (its ExecStopPost kills its containers).
#   2. Under the lifecycle lock (/run/dep-sandbox-lifecycle.lock, held to the end), the boot unit is
#      disabled and removed, then the installed root copy `sandbox-cleanup.sh --remove-firewall` re-checks the
#      verifier, stops dep-sandbox's user manager, kills every process with a sandbox uid anywhere on the host,
#      verifies none is left and only then deletes the table. Any doubt (unknown or inconsistent identity,
#      survivors, unreadable state) refuses and the table stays loaded (until reboot: the boot unit is gone;
#      rerun install-firewall.sh to restore it). Concurrent rollbacks queue on the lock.
#   3. Afterwards dep-sandbox's user manager cannot start (its start gate needs the table), so nothing a
#      compromised dep-sandbox left behind (user units, timers, linger) runs without the firewall. The teardown
#      also removes a maintenance marker an earlier --maintenance rollback left (2.6.19, C18-3: it would let the
#      manager start without the table), and it refuses while the sandbox could use setuid files on a filesystem
#      mounted without nosuid (2.6.19, C18-1; check-host.sh row sandbox-setuid).
# --maintenance (image updates, docs/execution-plane.md "Updating images"): afterwards, still under the lock, writes the marker
#   /run/dep-sandbox-maintenance, which lets dep-sandbox's user manager start WITHOUT the firewall so images
#   can be built and pulled; the verifier still cannot start. install-firewall.sh ends it: it loads the
#   table, kills every sandbox process that ran without it, and removes the marker. A reboot also ends it.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config
umask 077

YES=0 FORCE=0 MAINTENANCE=0
while [ $# -gt 0 ]; do
	case "$1" in
	--yes) YES=1; shift ;;
	--force) FORCE=1; shift ;;
	--maintenance) MAINTENANCE=1; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ "$EUID" = 0 ] || { echo "run as root" >&2; exit 1; }
CLEANUP=/usr/local/libexec/dep/sandbox-cleanup.sh
LOCK=/run/dep-sandbox-lifecycle.lock
UNIT=/etc/systemd/system/dep-sandbox-firewall.service
[ -x "$CLEANUP" ] && [ ! -L "$CLEANUP" ] && [ "$(stat -c %u "$CLEANUP")" = 0 ] \
	|| { echo "$CLEANUP missing or not root's: nothing removed (install-verifier.sh installs it)" >&2; exit 1; }

verifier_down() { # inactive, failed or not installed; anything else (active, activating, auto-restart, deactivating) is not
	local s
	s="$(systemctl show -p LoadState -p ActiveState dep-verifier.service 2>/dev/null | sort | tr '\n' ' ')" || return 1
	case "$s" in *"LoadState=not-found"* | *"ActiveState=inactive "* | *"ActiveState=failed "*) return 0 ;; esac
	echo "dep-verifier: $s" >&2
	return 1
}
if ! verifier_down; then
	[ "$FORCE" = 1 ] || { echo "dep-verifier is not stopped; stop it first (systemctl stop dep-verifier) or pass --force" >&2; exit 1; }
fi
if [ "$YES" != 1 ]; then
	read -r -p "Remove the DEP sandbox firewall table? Type 'yes': " answer
	[ "$answer" = yes ] || { echo "aborted"; exit 1; }
fi
if ! verifier_down; then   # --force; stopping also cancels a pending automatic restart
	systemctl stop dep-verifier || true
	verifier_down || { echo "could not stop dep-verifier; nothing removed" >&2; exit 1; }
fi

exec 9>>"$LOCK"
[ -f "$LOCK" ] && [ ! -L "$LOCK" ] && [ "$(stat -c '%u %a' "$LOCK")" = "0 600" ] || { echo "$LOCK is not root's 0600 file; nothing removed" >&2; exit 1; }
flock -x -w 120 9 || { echo "another sandbox teardown or start holds the lifecycle lock; nothing removed" >&2; exit 1; }

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 /var/backups/dep-firewall
nft list ruleset >"/var/backups/dep-firewall/ruleset-before-rollback-$stamp.nft"
# The boot unit first: from here nothing re-loads the table behind this script's back.
systemctl disable dep-sandbox-firewall.service >/dev/null 2>&1 || true
rm -f "$UNIT"
systemctl daemon-reload
if ! DEP_LOCK_FD=9 "$CLEANUP" --remove-firewall; then
	echo "refusing: the sandbox teardown did not prove every sandbox process gone; the table stays loaded." >&2
	echo "The boot unit is removed: rerun install-firewall.sh --apply to restore it, or fix the cause and retry." >&2
	exit 1
fi
if [ -f /etc/dep-firewall/dep-sandbox.nft ]; then
	mv /etc/dep-firewall/dep-sandbox.nft "/var/backups/dep-firewall/dep-sandbox-removed-$stamp.nft"
fi
nft list table inet dep_sandbox >/dev/null 2>&1 && { echo "table still present" >&2; exit 1; }
if [ "$MAINTENANCE" = 1 ]; then
	install -m 0600 /dev/null /run/dep-sandbox-maintenance
	echo "maintenance: dep-sandbox's user manager may start without the firewall until install-firewall.sh --apply (or a reboot); the verifier cannot start"
fi
echo "removed. Backups in /var/backups/dep-firewall/."
