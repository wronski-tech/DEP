#!/bin/bash
# Sub-check of check-host.sh (Phase 2.6.9, A-F1): dep-sandbox's container runtime, with every row in one of
# three classes, so that nothing dep-sandbox controls can produce a PASS (docs/security.md, "Trust
# boundaries"):
#
#   host-derived (PASS/FAIL, critical in check-host): facts root reads from files only root can write and
#     from the kernel: dep-sandbox's Podman configuration (/etc/dep-sandbox) and API units
#     (/etc/systemd/user) are root's and exactly as installed, without drop-ins; the storage directory; the
#     uid of the API server process.
#   reported by dep-sandbox's Podman (INFO or FAIL): `podman info`, and the server's environment, unit,
#     executable and dep-sandbox's own unit files. dep-sandbox, the uid every container runs as, controls that server and its user manager,
#     so after a container escape any answer can be forged. An expected answer is INFO, never PASS; an
#     unexpected one is a FAIL (a wrong claim is still evidence of a problem).
#   not established (NOT TESTED, not critical): that the runtime actually enforces rootless operation,
#     seccomp, crun and netavark. No host-side evidence exists for it; this is the residual risk of a
#     compromised dep-sandbox, outside what the preflight can show (docs/security.md).
#
#   check-podman-runtime.sh CHECKOUT                          # as root, from check-host.sh
#   check-podman-runtime.sh CHECKOUT --from DIR [--socket S]  # tests, never as root
#
# Rows: STATUS|id|message. Exit 0, 1 (a FAIL) or 3 (the API server is not running: its uid is NOT TESTED).
# Read-only: never starts the server and never runs Podman as dep-sandbox.
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config
cd / || exit 2

CHECKOUT="${1:?usage: check-podman-runtime.sh CHECKOUT [--from DIR [--socket PATH]]}"; shift
FROM="" TSOCK=""
while [ $# -gt 0 ]; do
	case "$1" in
	--from) FROM="$2"; shift 2 ;;
	--socket) TSOCK="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
TPL="$CHECKOUT/infrastructure/verifier/sandbox-user"
FAILS=0 CRIT_NT=0
row() { printf '%s|%s|%s\n' "$1" "$2" "${3//$'\n'/ }"; [ "$1" = FAIL ] && FAILS=$((FAILS + 1)); return 0; }

if [ -n "$FROM" ]; then
	[ "$EUID" != 0 ] || { echo "--from is for unprivileged tests only" >&2; exit 2; }
	SHOME="$FROM/home" ETC="$FROM/etc" SUID="$(cat "$FROM/suid")" OWNER="$EUID"
	MOUNT="$(cat "$FROM/mount" 2>/dev/null || echo /srv/dep-sandbox)"
	active=0; [ -e "$FROM/active" ] && active=1
	ppid="$(cat "$FROM/pid" 2>/dev/null)"
	unit_show="$(cat "$FROM/unit-show" 2>/dev/null)"
	query() {
		if [ -f "$FROM/info.json" ]; then cat "$FROM/info.json"
		elif [ -n "$TSOCK" ]; then podman --remote --url "unix://$TSOCK" info --format json 2>/dev/null
		else return 1; fi
	}
else
	[ "$EUID" = 0 ] || { echo "run as root (from check-host.sh)" >&2; exit 2; }
	SHOME=/var/lib/dep-sandbox ETC=/etc MOUNT=/srv/dep-sandbox OWNER=0
	SUID="$(id -u dep-sandbox 2>/dev/null)" || { row FAIL podman-config-owner "user dep-sandbox missing"; exit 1; }
	active=0
	# `systemctl --user -M dep-sandbox@` STARTS a stopped user manager (B12-F1): only ask it when the system
	# manager says it is already running. (Its start gate would refuse without the firewall anyway.)
	[ -S /run/dep-sandbox/podman.sock ] && systemctl is-active --quiet "user@$SUID.service" 2>/dev/null \
		&& systemctl --user -M dep-sandbox@ is-active --quiet dep-podman.service 2>/dev/null && active=1
	ppid=""; [ "$active" = 1 ] && ppid="$(systemctl --user -M dep-sandbox@ show -p MainPID --value dep-podman.service 2>/dev/null)"
	unit_show=""; [ "$active" = 1 ] && unit_show="$(systemctl --user -M dep-sandbox@ show -p FragmentPath -p DropInPaths dep-podman.service 2>/dev/null)"
	query() { sudo -u dep-verifier -H /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin CONTAINER_HOST=unix:///run/dep-sandbox/podman.sock podman --remote info --format json 2>/dev/null; }
fi
case "$ppid" in '' | 0 | *[!0-9]*) ppid="" ;; esac
EXPECT_FRAGMENT="$ETC/systemd/user/dep-podman.service"

# --- host-derived: dep-sandbox's Podman configuration and API units are root's, exactly as installed -----------
# /etc/dep-sandbox/{containers,storage}.conf and /etc/systemd/user/dep-podman.{socket,service} (+ the enable
# link): root-owned (OWNER), not group/other-writable, real files, parents root's (install-verifier.sh,
# A-F2). Whether dep-sandbox's user manager and server actually use them is reported further down.
bad=""
for d in "$ETC" "$ETC/dep-sandbox" "$ETC/systemd" "$ETC/systemd/user" "$ETC/systemd/user/sockets.target.wants"; do
	st="$(stat -c '%u %a' -- "$d" 2>/dev/null)"
	{ [ -d "$d" ] && [ ! -L "$d" ] && [ "${st% *}" = "$OWNER" ] && ! (( 8#${st#* } & 8#022 )); } || bad="$bad $d (${st:-missing});"
done
for f in dep-sandbox/containers.conf dep-sandbox/storage.conf systemd/user/dep-podman.service systemd/user/dep-podman.socket; do
	st="$(stat -c '%u %a' -- "$ETC/$f" 2>/dev/null)"
	{ [ -f "$ETC/$f" ] && [ ! -L "$ETC/$f" ] && [ "${st% *}" = "$OWNER" ] && ! (( 8#${st#* } & 8#022 )); } || bad="$bad $ETC/$f (${st:-missing});"
done
wants="$ETC/systemd/user/sockets.target.wants/dep-podman.socket"
[ -L "$wants" ] && [ "$(readlink -- "$wants")" = ../dep-podman.socket ] && [ "$(stat -c %u -- "$wants")" = "$OWNER" ] \
	|| bad="$bad $wants (not root's link to ../dep-podman.socket);"
if [ -z "$bad" ]; then row PASS podman-config-owner "/etc/dep-sandbox and the API units in /etc/systemd/user are root's, nobody else can write them"
else row FAIL podman-config-owner "not exclusively root's (rerun install-verifier.sh):$bad"; fi

bad=""
cmp -s "$TPL/containers.conf" "$ETC/dep-sandbox/containers.conf" || bad="$bad containers.conf;"
sed "s|@SUID@|$SUID|g" "$TPL/storage.conf" | cmp -s - "$ETC/dep-sandbox/storage.conf" || bad="$bad storage.conf;"
cmp -s "$TPL/dep-podman.service" "$ETC/systemd/user/dep-podman.service" || bad="$bad dep-podman.service;"
cmp -s "$TPL/dep-podman.socket" "$ETC/systemd/user/dep-podman.socket" || bad="$bad dep-podman.socket;"
if [ -z "$bad" ]; then row PASS podman-config-content "containers.conf, storage.conf and the API units are byte-identical to the checkout's (crun, netavark, pasta --map-gw, pinned helper directories; CONTAINERS_CONF selects them)"
else row FAIL podman-config-content "differs from the checkout's templates:$bad"; fi

# Drop-ins next to root's files (Podman ignores containers.conf.d once CONTAINERS_CONF is set, but systemd
# reads unit drop-ins): none may exist in root's directories.
extra="$(ls -d "$ETC/dep-sandbox/"*.d "$ETC/systemd/user/dep-podman.service.d" "$ETC/systemd/user/dep-podman.socket.d" \
	"$ETC/systemd/user/service.d" "$ETC/systemd/user/socket.d" 2>/dev/null | tr '\n' ' ')"
[ -z "$extra" ] && row PASS podman-config-dropins "no drop-ins for the API units or the configuration in root's directories" \
	|| row FAIL podman-config-dropins "unexpected drop-ins: $extra"
sysd="$(ls -d "$ETC/containers/containers.conf.d/"* "$ETC/containers/storage.conf.d/"* 2>/dev/null | tr '\n' ' ')"
row INFO podman-system-config "system-wide containers drop-ins: ${sysd:-none} (not read: CONTAINERS_CONF names the only file)"

# --- host-derived: the storage directory --------------------------------------------------------------------
sdir="$MOUNT/storage"
st="$(stat -c '%u %a' -- "$sdir" 2>/dev/null)"
if [ -d "$sdir" ] && [ ! -L "$sdir" ] && [ "$st" = "$SUID 700" ]; then row PASS podman-storage-dir "$sdir is a directory of dep-sandbox, mode 700 (storage.conf, root's, points there)"
else row FAIL podman-storage-dir "$sdir: ${st:-missing}, expected uid $SUID mode 700, not a link"; fi

# --- host-derived: the uid of the API server process ----------------------------------------------------
if [ "$active" != 1 ]; then
	row "NOT TESTED" podman-server-uid "dep-podman.service of dep-sandbox is not running; not started by a read-only check"
	CRIT_NT=1
elif [ -z "$ppid" ] || [ ! -r "/proc/$ppid/status" ]; then
	row FAIL podman-server-uid "no MainPID for dep-podman.service"
else
	ids="$(awk '$1 == "Uid:" || $1 == "Gid:" { printf "%s ", ($2 == $3 && $3 == $4 && $4 == $5) ? $2 : "mixed" }' "/proc/$ppid/status")"
	if [ "${ids%% *}" = "$SUID" ]; then row PASS podman-server-uid "pid $ppid (the unit's MainPID) runs as uid $SUID, unprivileged; this does not show that it is Podman"
	else row FAIL podman-server-uid "pid $ppid runs as uid/gid $ids, expected uid $SUID"; fi
fi

# --- reported by dep-sandbox (untrusted): INFO when as expected, FAIL otherwise ----------------------------
if [ "$active" = 1 ] && [ -n "$ppid" ]; then
	exe="$(readlink -- "/proc/$ppid/exe" 2>/dev/null)"
	[ "$exe" = /usr/bin/podman ] && row INFO podman-reported-exe "server executable /usr/bin/podman (kernel's view; a same-uid process can still be altered)" \
		|| row FAIL podman-reported-exe "server executable is '${exe:-unknown}', not /usr/bin/podman"
	penv="$(tr '\0' '\n' <"/proc/$ppid/environ" 2>/dev/null)"
	cc="$(sed -n 's/^CONTAINERS_CONF=//p' <<<"$penv")" sc="$(sed -n 's/^CONTAINERS_STORAGE_CONF=//p' <<<"$penv")"
	ovr="$(grep -E '^(CONTAINERS_[A-Z_]*|CONTAINER_HOST|CONTAINER_CONNECTION|XDG_CONFIG_DIRS|TMPDIR|LD_PRELOAD|LD_LIBRARY_PATH)=' <<<"$penv" \
		| grep -vE '^CONTAINERS_(STORAGE_)?CONF=' | cut -d= -f1 | tr '\n' ' ')"
	if [ "$cc" = /etc/dep-sandbox/containers.conf ] && [ "$sc" = /etc/dep-sandbox/storage.conf ] && [ -z "$ovr" ]; then
		row INFO podman-reported-env "server environment selects /etc/dep-sandbox/containers.conf and storage.conf, no other override"
	else row FAIL podman-reported-env "the server's environment: CONTAINERS_CONF='$cc' CONTAINERS_STORAGE_CONF='$sc' other overrides: ${ovr:-none}"; fi
	# dep-sandbox's own copies (earlier installs) would take precedence over /etc/systemd/user.
	own="$(ls -d "$SHOME/.config/systemd/user/dep-podman."* 2>/dev/null | tr '\n' ' ')"
	[ -z "$own" ] && row INFO podman-reported-user-units "no dep-podman units in dep-sandbox's own ~/.config/systemd/user" \
		|| row FAIL podman-reported-user-units "dep-sandbox's own unit files would override root's: $own (rerun install-verifier.sh)"
	frag="$(sed -n 's/^FragmentPath=//p' <<<"$unit_show")" drop="$(sed -n 's/^DropInPaths=//p' <<<"$unit_show")"
	if [ "$frag" = "$EXPECT_FRAGMENT" ] && [ -z "$drop" ]; then row INFO podman-reported-unit "user manager loaded $frag, no drop-ins"
	else row FAIL podman-reported-unit "user manager reports FragmentPath='${frag}' DropInPaths='${drop}'"; fi
fi
if [ "$active" = 1 ] && info="$(query)" && [ -n "$info" ]; then
	get() { python3 -I -S -c "import json,sys; d=json.load(sys.stdin); print($1)" <<<"$info" 2>/dev/null; }
	srow() { # id ok what: INFO when ok, FAIL otherwise; "reported" always
		if [ "$2" = 1 ]; then row INFO "$1" "reported by dep-sandbox's Podman (untrusted): $3"; else row FAIL "$1" "dep-sandbox's Podman reports $3"; fi
	}
	v="$(get "d['host']['security']['rootless']")"; srow podman-reported-rootless "$([ "$v" = True ] && echo 1)" "rootless=$v"
	v="$(get "d['host']['cgroupVersion'] + ' ' + d['host']['cgroupManager']")"; srow podman-reported-cgroups "$([ "$v" = "v2 systemd" ] && echo 1)" "cgroups $v"
	v="$(get "d['host']['security']['seccompEnabled']")"; srow podman-reported-seccomp "$([ "$v" = True ] && echo 1)" "seccompEnabled=$v"
	v="$(get "d['store']['graphDriverName'] + ' ' + d['store']['graphRoot']")"; srow podman-reported-storage "$([ "$v" = "overlay $sdir" ] && echo 1)" "storage $v"
	v="$(get "d['host']['ociRuntime']['name'] + ' ' + d['host']['ociRuntime']['path']")"; srow podman-reported-runtime "$([ "$v" = "crun /usr/bin/crun" ] && echo 1)" "OCI runtime $v"
	v="$(get "d['host'].get('networkBackend','') + ' ' + d['host'].get('networkBackendInfo',{}).get('path','')")"
	case "$v" in "netavark /usr/libexec/podman/netavark" | "netavark /usr/lib/podman/netavark") ok=1 ;; *) ok="" ;; esac
	srow podman-reported-network "$ok" "network backend $v"
	v="$(get "d['host'].get('rootlessNetworkCmd','pasta')")"; srow podman-reported-rootless-net "$([ "$v" = pasta ] && echo 1)" "rootless network $v"
	row INFO podman-reported-version "$(get "d['version']['Version']")"
elif [ "$active" = 1 ]; then
	row FAIL podman-reported-info "the API server did not answer podman info"
fi
row "NOT TESTED" podman-runtime-integrity "not established: that containers really run rootless under crun with seccomp and netavark cannot be shown from the host, because dep-sandbox controls its Podman server (residual risk of a container escape; docs/security.md, A-F1)"

if [ "$FAILS" -gt 0 ]; then exit 1; fi
if [ "$CRIT_NT" = 1 ]; then exit 3; fi
exit 0
