#!/bin/bash
# AppArmor state of the execution host and of sandbox containers (docs/execution-plane.md, "AppArmor").
# Read-only; used by check-host.sh (host state) and check-sandbox.sh (label seen inside a container).
#
#   check-apparmor.sh [--policy required|accept-unconfined] [--root DIR] [--os-id ID]
#                     [--container-label LABEL]
#
# Rows (status id message), one per line:
#   apparmor             PASS enabled | FAIL disabled (on Ubuntu, where it is the default) |
#                        NOT TESTED unsupported in this environment (no AppArmor in the kernel, not Ubuntu)
#   apparmor-profile-*   INFO mode of the podman, crun and passt profiles (enforce, complain, unconfined)
#   userns-apparmor      PASS/FAIL whether rootless Podman may create user namespaces
#   apparmor-containers  sandbox container confinement:
#                          PASS        label "<profile> (enforce)" seen inside a container
#                          FAIL        complain mode or unconfined, with policy "required"
#                          WARN        unconfined, with policy "accept-unconfined" (recorded risk, never PASS)
#                          NOT TESTED  AppArmor unsupported here, or no label could be read
#                        Without --container-label the row reflects what rootless Podman does: it applies
#                        no profile and refuses named ones (podman#15874), so containers are unconfined.
# --root prefixes /sys and /proc paths (tests); --os-id overrides ID from /etc/os-release.
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

POLICY=required ROOT="" OS_ID="" LABEL="" HAVE_LABEL=0
while [ $# -gt 0 ]; do
	case "$1" in
	--policy) POLICY="$2"; shift 2 ;;
	--root) ROOT="$2"; shift 2 ;;
	--os-id) OS_ID="$2"; shift 2 ;;
	--container-label) LABEL="$2"; HAVE_LABEL=1; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
case "$POLICY" in required|accept-unconfined) ;; *) echo "invalid policy: $POLICY" >&2; exit 2 ;; esac
[ -n "$OS_ID" ] || OS_ID="$(. /etc/os-release 2>/dev/null; echo "${ID:-}")"
FAILED=0
# One line per row, also when a value in the message spans lines.
row() { printf '%s|%s|%s\n' "$1" "$2" "${3//$'\n'/ }"; [ "$1" = FAIL ] && FAILED=1; return 0; }

enabled="$(cat "$ROOT/sys/module/apparmor/parameters/enabled" 2>/dev/null || echo absent)"
lsm="$(cat "$ROOT/sys/kernel/security/lsm" 2>/dev/null)"
if [ "$enabled" = Y ] && [[ ",$lsm," == *,apparmor,* ]]; then
	state=enabled
	row PASS apparmor "enabled (LSMs: $lsm)"
	profiles="$(cat "$ROOT/sys/kernel/security/apparmor/profiles" 2>/dev/null)"
	for p in podman crun passt pasta; do
		m="$(awk -v p="$p" '$1==p {print $2}' <<<"$profiles" | tr -d '()')"
		row INFO "apparmor-profile-$p" "${m:-not loaded}"
	done
	restrict="$(cat "$ROOT/proc/sys/kernel/apparmor_restrict_unprivileged_userns" 2>/dev/null || echo n/a)"
	if [ "$restrict" = 1 ]; then
		pm="$(awk '$1=="podman" {print $2}' <<<"$profiles" | tr -d '()')"
		if [ -n "$pm" ]; then row PASS userns-apparmor "unprivileged userns restricted; podman profile ($pm) grants userns"
		else row FAIL userns-apparmor "unprivileged userns restricted and no podman profile loaded: rootless Podman cannot start"; fi
	else
		row PASS userns-apparmor "apparmor_restrict_unprivileged_userns=$restrict"
	fi
elif [ "$enabled" = absent ] && [ "$OS_ID" != ubuntu ]; then
	state=unsupported
	row "NOT TESTED" apparmor "unsupported in this environment (no AppArmor in the kernel; LSMs: ${lsm:-?})"
else
	state=disabled
	row FAIL apparmor "disabled (enabled=$enabled, LSMs: ${lsm:-?}); Ubuntu 24.04 enables it by default"
fi

unconfined_msg="sandbox containers are not confined by AppArmor (rootless Podman applies no profile and refuses named ones, podman#15874)"
if [ "$state" = unsupported ]; then
	row "NOT TESTED" apparmor-containers "AppArmor unsupported in this environment${LABEL:+ (label: $LABEL)}"
elif [ "$HAVE_LABEL" = 1 ] && [[ "$LABEL" == *" (enforce)" ]]; then
	row PASS apparmor-containers "enforced: $LABEL"
elif [ "$HAVE_LABEL" = 1 ] && [[ "$LABEL" == *" (complain)" ]]; then
	row FAIL apparmor-containers "complain mode, not enforced: $LABEL"
elif [ "$HAVE_LABEL" = 1 ] && { [ -z "$LABEL" ] || [ "$LABEL" = n/a ]; }; then
	row "NOT TESTED" apparmor-containers "no AppArmor label readable inside the container"
elif [ "$POLICY" = accept-unconfined ]; then
	row WARN apparmor-containers "ACCEPTED RISK (policy accept-unconfined), not a pass: $unconfined_msg${LABEL:+; label: $LABEL}"
else
	row FAIL apparmor-containers "not enforced, policy required: $unconfined_msg${LABEL:+; label: $LABEL}"
fi
exit "$FAILED"   # 0: no FAIL row; 1: a FAIL row (check-host.sh validates the pair)
