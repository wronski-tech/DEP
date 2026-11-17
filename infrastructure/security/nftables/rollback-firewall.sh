#!/usr/bin/env bash
# Removes the DEP sandbox egress rules: the table inet dep_sandbox and its boot unit. Touches nothing
# else. The installed file is moved to /var/backups/dep-firewall/. Run as root.
#
#   sudo ./rollback-firewall.sh [--yes]
#
# Afterwards sandbox network checks reach the host, the LAN and the metadata service again, so stop
# the verifier first (systemctl stop dep-verifier); this script refuses while it is running unless
# --force is given.
set -euo pipefail

YES=0
FORCE=0
while [ $# -gt 0 ]; do
	case "$1" in
	--yes) YES=1; shift ;;
	--force) FORCE=1; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
if [ "$FORCE" != 1 ] && systemctl is-active --quiet dep-verifier 2>/dev/null; then
	echo "dep-verifier is running; stop it first (systemctl stop dep-verifier) or pass --force" >&2
	exit 1
fi
if [ "$YES" != 1 ]; then
	read -r -p "Remove the DEP sandbox firewall table? Type 'yes': " answer
	[ "$answer" = yes ] || { echo "aborted"; exit 1; }
fi

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 /var/backups/dep-firewall
nft list ruleset >"/var/backups/dep-firewall/ruleset-before-rollback-$stamp.nft"
if systemctl list-unit-files dep-sandbox-firewall.service >/dev/null 2>&1; then
	systemctl disable dep-sandbox-firewall.service >/dev/null 2>&1 || true
fi
rm -f /etc/systemd/system/dep-sandbox-firewall.service
systemctl daemon-reload
if nft list table inet dep_sandbox >/dev/null 2>&1; then
	nft delete table inet dep_sandbox
fi
if [ -f /etc/dep-firewall/dep-sandbox.nft ]; then
	mv /etc/dep-firewall/dep-sandbox.nft "/var/backups/dep-firewall/dep-sandbox-removed-$stamp.nft"
fi
nft list table inet dep_sandbox >/dev/null 2>&1 && { echo "table still present" >&2; exit 1; }
echo "removed. Backups in /var/backups/dep-firewall/."
