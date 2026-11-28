#!/bin/bash
# Lifecycle of one Photonics validation run (run-photonics-validation.sh), Phase 2.6.7. Runs as root,
# started by the run script in transient units, so it outlives a SIGKILL of the run script:
#
#   validation-lifecycle.sh guard RUN VID PID START    # dep-validation-guard.service
#   validation-lifecycle.sh sample OUT                  # dep-validation-sampler.service (BindsTo the stand-in)
#   validation-lifecycle.sh cleanup RUN VID             # the run script's own EXIT trap
#
# guard: waits while the run (PID with kernel start time START, from RUN/owner) is alive, polling every
#   second; when it is gone without having stopped the guard first (SIGKILL, crash, OOM of the script), it
#   runs cleanup. A later run cannot be mistaken for this one: the PID and its start time must both match.
# sample: appends one line of resource samples every 2 s to OUT until stopped (systemd stops it with the
#   stand-in through BindsTo=, and cleanup stops it explicitly); never written to by an earlier run's
#   sampler, because each run has its own unique OUT and the unit cannot run twice.
# cleanup: stops dep-verifier, the sampler and the stand-in's service and socket, removes this run's
#   verification containers, networks and work directory, the validation drop-in (only when it belongs to
#   RUN), RUN itself, then reloads systemd. Idempotent; acts only on this run's names.
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

DROPIN_DIR=/run/systemd/system/dep-verifier.service.d
DROPIN="$DROPIN_DIR/50-validation.conf"
API_UNIT=dep-validation-api.service API_SOCKET=dep-validation-api.socket
SAMPLER_UNIT=dep-validation-sampler.service

valid_run() { [[ "$1" =~ ^/run/dep-validation\.[A-Za-z0-9]{10}$ ]]; }
valid_vid() { [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; }
start_time() { local f; f="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1; f="${f##*) }"; read -ra f <<<"$f"; echo "${f[19]}"; }
sandbox_podman() { sudo -u dep-verifier -H /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin CONTAINER_HOST=unix:///run/dep-sandbox/podman.sock podman --remote "$@"; }

cleanup() { # RUN VID
	local run="$1" vid="$2"
	systemctl stop dep-verifier.service 2>/dev/null   # its ExecStopPost kills its containers (B-F1, Phase 2.6.9)
	systemctl stop "$SAMPLER_UNIT" 2>/dev/null
	# Also when the verifier was not active any more: host-side, independent of dep-sandbox's API.
	[ ! -x /usr/local/libexec/dep/sandbox-cleanup.sh ] || /usr/local/libexec/dep/sandbox-cleanup.sh >/dev/null 2>&1
	# A verifier stopped mid-run leaves its containers, networks and work directory: remove them now (the
	# same label remove_leftovers uses) instead of at the verifier's next start.
	sandbox_podman ps -a -q --filter label=dep.verifier=1 2>/dev/null | xargs -r sudo -u dep-verifier -H \
		/usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin CONTAINER_HOST=unix:///run/dep-sandbox/podman.sock podman --remote rm -f -t 0 >/dev/null 2>&1
	sandbox_podman network ls -q --filter label=dep.verifier=1 2>/dev/null | xargs -r sudo -u dep-verifier -H \
		/usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin CONTAINER_HOST=unix:///run/dep-sandbox/podman.sock podman --remote network rm -f >/dev/null 2>&1
	[ -d "/srv/dep-sandbox/work/$vid" ] && rm -rf --one-file-system -- "/srv/dep-sandbox/work/$vid"
	if [ -n "$(sandbox_podman ps -a -q --filter label=dep.verifier=1 2>/dev/null)" ] || [ -e "/srv/dep-sandbox/work/$vid" ]; then
		echo "WARNING: verification containers or /srv/dep-sandbox/work/$vid could not be removed; check before the next run"
	fi
	systemctl stop "$API_UNIT" "$API_SOCKET" 2>/dev/null   # removes its runtime directory (no RuntimeDirectoryPreserve)
	# The drop-in is removed only when it is this run's (its EnvironmentFile is in RUN).
	if [ -f "$DROPIN" ] && grep -qx "EnvironmentFile=$run/verifier-override.env" "$DROPIN"; then rm -f -- "$DROPIN"; fi
	rmdir "$DROPIN_DIR" 2>/dev/null
	rm -rf --one-file-system -- "$run"
	systemctl daemon-reload
	systemctl reset-failed dep-verifier.service "$API_UNIT" "$API_SOCKET" "$SAMPLER_UNIT" 2>/dev/null
	return 0
}

case "${1-}" in
cleanup)
	valid_run "${2-}" && valid_vid "${3-}" || { echo "usage: $0 cleanup RUN VID" >&2; exit 2; }
	cleanup "$2" "$3" ;;
guard)
	valid_run "${2-}" && valid_vid "${3-}" && [[ "${4-}" =~ ^[1-9][0-9]*$ ]] && [[ "${5-}" =~ ^[0-9]+$ ]] \
		|| { echo "usage: $0 guard RUN VID PID START" >&2; exit 2; }
	run="$2" vid="$3" pid="$4" start="$5"
	while [ "$(start_time "$pid")" = "$start" ]; do sleep 1; done
	echo "validation run $pid is gone without cleaning up (killed or crashed): cleaning up $run"
	cleanup "$run" "$vid" ;;
sample)
	out="${2-}"
	[[ "$out" == /* ]] && [ -f "$out" ] && [ ! -L "$out" ] || { echo "usage: $0 sample OUT (an existing file)" >&2; exit 2; }
	suid="$(id -u dep-sandbox)" || exit 1
	cg_sandbox="/sys/fs/cgroup/user.slice/user-$suid.slice/user@$suid.service"
	cg_verifier=/sys/fs/cgroup/system.slice/dep-verifier.service
	quota() { xfs_quota -x -c 'report -p -N' /srv/dep-sandbox 2>/dev/null | awk '$1 ~ /dep-sandbox/ {printf "%s=%sKiB ", $1, $2}'; }
	printf 'time\tverifier_mem_bytes\tsandbox_mem_bytes\tquota\n' >>"$out"
	while sleep 2; do
		printf '%s\t%s\t%s\t%s\n' "$(date +%s)" "$(cat "$cg_verifier/memory.current" 2>/dev/null || echo 0)" \
			"$(cat "$cg_sandbox/memory.current" 2>/dev/null || echo 0)" "$(quota)" >>"$out"
	done ;;
*)
	echo "usage: $0 guard|sample|cleanup ..." >&2; exit 2 ;;
esac
