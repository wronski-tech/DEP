#!/bin/bash
# Test-database network check on the execution host (docs/phase-2.6-host-validation.md, Stage 5).
# Runs check-testdb-network.py as dep-verifier with /etc/dep-verifier/verifier.env, the verifier's
# groups and interpreter, through dep-sandbox's Podman socket: the same path dep-verifier.service uses.
#
#   sudo ./check-testdb-network.sh
#
# Modifies only throwaway state: one internal network, one test-database container and one sandbox
# container, all removed at the end (and verified removed). It does not start dep-podman, pull images,
# change the firewall or contact the Control Plane. Needs the images of verifier.env present locally
# (podman --remote image ls as dep-verifier).
# Exit 0: all PASS; 1: a FAIL; 3: could not run (NOT TESTED; never counts as a pass).
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config
HERE="$(cd "$(dirname "$0")" && pwd)"
CHECKOUT="$(cd "$HERE/../.." && pwd)"
PY="$CHECKOUT/apps/api/.venv/bin/python"
ENV_FILE=/etc/dep-verifier/verifier.env

[ "$EUID" = 0 ] || { echo "NOT TESTED|testdb|run as root (it switches to dep-verifier)"; exit 3; }
for need in "$PY" "$ENV_FILE"; do
	[ -e "$need" ] || { echo "NOT TESTED|testdb|missing $need (run install-verifier.sh first)"; exit 3; }
done
# `systemctl --user -M` would START a stopped user manager (B12-F1): the system manager is asked first.
suid="$(id -u dep-sandbox 2>/dev/null)"
if [ -z "$suid" ] || ! systemctl is-active --quiet "user@$suid.service" 2>/dev/null || {
	! systemctl --user -M dep-sandbox@ is-active --quiet dep-podman.socket 2>/dev/null &&
	! systemctl --user -M dep-sandbox@ is-active --quiet dep-podman.service 2>/dev/null; }; then
	echo "NOT TESTED|testdb|dep-sandbox's user manager or dep-podman.socket is not active (not started by this check)"
	exit 3
fi

systemd-run --quiet --collect --wait --pipe \
	--uid=dep-verifier --gid=dep-verifier -p SupplementaryGroups=dep-sandbox \
	-p EnvironmentFile="$ENV_FILE" -p Environment=HOME=/var/lib/dep-verifier \
	-p Environment=PATH=/usr/bin:/bin -p WorkingDirectory=/var/lib/dep-verifier \
	-p NoNewPrivileges=true -p PrivateTmp=true \
	"$PY" -I "$HERE/check-testdb-network.py"
code=$?
case $code in
0) echo "---- test database network: PASS" ;;
1) echo "---- test database network: FAIL" ;;
*) echo "---- test database network: NOT TESTED (exit $code)"; code=3 ;;
esac
exit "$code"
