#!/bin/bash
# Is dep-verifier.service, as systemd will actually run it, exactly the installed, fail-closed unit?
# (Phase 2.6.2 F6, extended in 2.6.3.) Checks the EFFECTIVE configuration, not only the start commands:
#   - the unit is loaded from /etc/systemd/system/dep-verifier.service (not a runtime copy in /run, not a
#     transient unit), that file is root-owned, not writable by group/others, not a symlink, and is
#     byte for byte the template infrastructure/verifier/dep-verifier.service rendered as install-verifier.sh
#     renders it; systemd has loaded that content (NeedDaemonReload=no);
#   - no drop-in at all (vendor, /etc, /run, system.control from set-property, global service.d), except
#     run-photonics-validation.sh's runtime drop-in, and that one only with exactly its content (BindsTo the
#     stand-in, its environment file, Restart=no), while the run that wrote it is alive (owner file: PID and
#     kernel start time) and systemd holds 127.0.0.1:18999 for dep-validation-api.socket, used by nobody but
#     the active dep-validation-api.service; the environment file holds only the three keys that script writes;
#   - environment: the service manager's environment (DefaultEnvironment, set-environment) holds only
#     LANG, LANGUAGE, LC_*, PATH and TZ (allowlist), and /etc/dep-verifier/verifier.env sets only
#     DEP_VERIFIER_* keys (it is read by the root preflight); an input that cannot be read is a FAIL;
#   - as defence in depth, the start sequence read back from systemd, every step privileged, none allowed
#     to fail; ExecStopPost exactly the root container cleanup (Phase 2.6.9, B-F1), not allowed to fail;
#     no ExecStartPost, ExecCondition, ExecStop or ExecReload.
#
#   check-verifier-unit.sh CHECKOUT
#   check-verifier-unit.sh CHECKOUT --from DIR    # tests only (refused as root): DIR holds show,
#       manager-env, api, apisock (Socket-prefixed rows), listeners (ss -Hltnpe), suid, and root/
#
# Prints "STATUS|id|message" rows (PASS, INFO, FAIL). Exit 0: no FAIL; 1: a FAIL; 2: usage error.
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

[ $# -ge 1 ] || { echo "usage: $0 CHECKOUT [--from DIR]" >&2; exit 2; }
CHECKOUT="$1"; shift
FROM=""
while [ $# -gt 0 ]; do
	case "$1" in
	--from) [ "$EUID" != 0 ] || { echo "--from is for unprivileged tests only" >&2; exit 2; }; FROM="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=listener-owner.sh
. "$HERE/listener-owner.sh"
TEMPLATE="$HERE/../verifier/dep-verifier.service"
FRAGMENT=/etc/systemd/system/dep-verifier.service
VERIFIER_ENV=/etc/dep-verifier/verifier.env
VALIDATION_DROPIN=/run/systemd/system/dep-verifier.service.d/50-validation.conf
API_UNIT=dep-validation-api.service API_SOCKET=dep-validation-api.socket API_PORT=18999
PROPS=(LoadState FragmentPath DropInPaths NeedDaemonReload Transient User ExecConditionEx ExecStartPreEx
	ExecStartEx ExecStartPostEx ExecStopEx ExecStopPostEx ExecReloadEx)

FAILED=0
# One line per row, also when a value in the message spans lines.
row() { printf '%s|%s|%s\n' "$1" "$2" "${3//$'\n'/ }"; [ "$1" = FAIL ] && FAILED=1; return 0; }
# Every input is read with its exit status: a failed or missing read is never an empty, clean result (B4).
# menv_ok/api_ok/listeners_ok stay 0 when that input could not be read.
menv_ok=1 api_ok=1 listeners_ok=1 V6_EXTRA=""
if [ -n "$FROM" ]; then
	ROOT="$FROM/root" OWNER="$EUID"
	show="$(cat "$FROM/show")" || { row FAIL unit-loaded "cannot read the unit's properties"; exit 1; }
	SUID="$(cat "$FROM/suid" 2>/dev/null)"
	menv="$(cat "$FROM/manager-env" 2>/dev/null)" || menv_ok=0
	api="$(cat "$FROM/api" "$FROM/apisock" 2>/dev/null)" || api_ok=0
	listeners="$(cat "$FROM/listeners" 2>/dev/null)" || listeners_ok=0
else
	ROOT="" OWNER=0
	show="$(systemctl show dep-verifier.service "${PROPS[@]/#/-p}")" || { row FAIL unit-loaded "systemctl show failed: the unit cannot be judged"; exit 1; }
	SUID="$(id -u dep-sandbox 2>/dev/null)"
	menv="$(systemctl show-environment)" || menv_ok=0
	api="$(systemctl show "$API_UNIT" -p ActiveState -p MainPID && systemctl show "$API_SOCKET" -p ActiveState -p Listen | sed 's/^/Socket/')" || api_ok=0
	listeners="$(ss -Hltnpe "sport = :$API_PORT")" || listeners_ok=0
fi
# "path|argv|flags" for each entry of an Ex property, in order.
entries() {
	sed -n "s/^$1={ path=\([^ ]*\) ; argv\[\]=\(.*\) ; flags=\([^;]*\) ; start_time=.*/\1|\2|\3/p" <<<"$show" | sed 's/ *$//'
}
value() { sed -n "s/^$1=//p" <<<"$2" | tail -1; }   # single-valued properties of `systemctl show`
values() { sed -n "s/^$1=//p" <<<"$2"; }           # every value: compared whole, so a second value never passes (B-N5)
# A root-owned (or, in tests, own) regular file, not a symlink, not writable by group/others.
owned_file() { # path [mask]
	local st
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	st="$(stat -c '%u %a' -- "$1")" || return 1
	[ "${st% *}" = "$OWNER" ] && ! (( 8#${st#* } & 8#${2:-022} ))
}

if [ "$(value LoadState "$show")" != loaded ]; then
	row FAIL unit-loaded "dep-verifier.service is not loaded ($(value LoadState "$show"))"
	exit 1
fi

# --- the unit file systemd loaded, and nothing else ----------------------------------------------------
frag="$(value FragmentPath "$show")"
if [ "$frag" != "$FRAGMENT" ]; then
	row FAIL unit-fragment "loaded from ${frag:-nowhere}, not $FRAGMENT (a runtime or replacement unit)"
elif ! owned_file "$ROOT$frag"; then
	row FAIL unit-fragment "$frag is a symlink, not a regular root-owned file, or writable by group/others"
elif [[ ! "$SUID" =~ ^[0-9]+$ ]] || [ ! -f "$TEMPLATE" ]; then
	row FAIL unit-fragment "cannot render the expected unit (dep-sandbox uid '${SUID:-?}', template $TEMPLATE)"
elif ! cmp -s "$ROOT$frag" <(sed "s|@DEP_CHECKOUT@|$CHECKOUT|g; s|@SUID@|$SUID|g" "$TEMPLATE"); then
	row FAIL unit-fragment "$frag differs from the template rendered for $CHECKOUT (edited unit; rerun install-verifier.sh): $(diff <(sed "s|@DEP_CHECKOUT@|$CHECKOUT|g; s|@SUID@|$SUID|g" "$TEMPLATE") "$ROOT$frag" | grep -m3 '^[<>]' | tr '\n' ' ')"
else
	row PASS unit-fragment "$frag is the installed template, rendered for $CHECKOUT"
fi
[ "$(value Transient "$show")" = no ] && [ "$(value NeedDaemonReload "$show")" = no ] \
	&& row PASS unit-loaded-state "not transient, loaded content current" \
	|| row FAIL unit-loaded-state "Transient=$(value Transient "$show") NeedDaemonReload=$(value NeedDaemonReload "$show"): the running configuration is not the file on disk"

# The validation drop-in is accepted only during its own run (B2): exactly the content
# run-photonics-validation.sh writes (BindsTo the stand-in), an environment file with only its three keys,
# the run's script still alive (PID and kernel start time in the owner file), and systemd holding
# 127.0.0.1:18999 for the stand-in's socket, used by nobody but the active stand-in service.
validation_ok() {
	local envfile line main run pid start stat_fields cmd
	envfile="$(sed -n 's/^EnvironmentFile=//p' "$ROOT$1")"
	[[ "$envfile" =~ ^/run/dep-validation\.[A-Za-z0-9]+/verifier-override\.env$ ]] || { echo "no EnvironmentFile of a validation run"; return 1; }
	if [ "$(grep -vE '^(#.*|)$' "$ROOT$1")" != "$(printf '[Unit]\nBindsTo=%s\nAfter=%s\n[Service]\nEnvironmentFile=%s\nRestart=no' "$API_UNIT" "$API_UNIT" "$envfile")" ]; then
		echo "its content is not exactly what run-photonics-validation.sh writes"; return 1
	fi
	owned_file "$ROOT$envfile" 077 || { echo "$envfile is missing, a symlink, not root's or readable by others"; return 1; }
	while IFS= read -r line; do
		case "$line" in
		DEP_VERIFIER_API_URL="http://127.0.0.1:$API_PORT") ;;
		DEP_VERIFIER_TOKEN=*) [[ "${line#*=}" =~ ^[0-9a-f]{64}$ ]] || { echo "$envfile: malformed token"; return 1; } ;;
		DEP_VERIFIER_UPSTREAM_URL=*) [[ "${line#*=}" =~ ^[A-Za-z0-9@:/._+-]+$ ]] || { echo "$envfile: malformed upstream URL"; return 1; } ;;
		*) echo "$envfile sets ${line%%=*} (only the API URL, token and upstream URL are allowed)"; return 1 ;;
		esac
	done <"$ROOT$envfile"
	[ "$(grep -c '^DEP_VERIFIER_TOKEN=' "$ROOT$envfile")" = 1 ] && grep -qx "DEP_VERIFIER_API_URL=http://127.0.0.1:$API_PORT" "$ROOT$envfile" \
		|| { echo "$envfile does not hold exactly one token and the stand-in's URL"; return 1; }
	run="${envfile%/*}"
	owned_file "$ROOT$run/owner" 077 || { echo "$run/owner (the run's identity) is missing or not root's 0600"; return 1; }
	read -r pid start <"$ROOT$run/owner"
	stat_fields="$(cat "/proc/$pid/stat" 2>/dev/null)"; stat_fields="${stat_fields##*) }"; read -ra stat_fields <<<"$stat_fields"
	cmd="$(tr '\0' ' ' 2>/dev/null <"/proc/$pid/cmdline")"
	[[ "$pid" =~ ^[1-9][0-9]*$ ]] && [ "${stat_fields[19]:-}" = "$start" ] && [[ "$cmd" == *run-photonics-validation.sh* ]] \
		|| { echo "its validation run (pid ${pid:-?}) is gone (killed or crashed): left over"; return 1; }
	[ "$api_ok" = 1 ] && [ "$listeners_ok" = 1 ] || { echo "the stand-in's state could not be read"; return 1; }
	[ "$(values SocketActiveState "$api")" = active ] && [ "$(values SocketListen "$api")" = "127.0.0.1:$API_PORT (Stream)" ] \
		|| { echo "$API_SOCKET is not active on 127.0.0.1:$API_PORT"; return 1; }
	[ "$(values ActiveState "$api")" = active ] || { echo "$API_UNIT is not active"; return 1; }
	main="$(values MainPID "$api")"
	LISTENERS_SS="$listeners" listener_owned_by "$API_PORT" "$API_SOCKET" "$main" \
		|| { echo "127.0.0.1:$API_PORT is not systemd's $API_SOCKET listener used only by $API_UNIT (MainPID ${main:-?})"; return 1; }
	V6_EXTRA="$LISTENER_V6_ONLY"   # B-F3: the verifier connects to 127.0.0.1 only; reported, not a FAIL
	return 0
}
dropins="$(value DropInPaths "$show")"
if [ -z "$dropins" ]; then
	row PASS unit-dropin "no drop-ins"
else
	for d in $dropins; do
		if [ "$d" = "$VALIDATION_DROPIN" ] && owned_file "$ROOT$d" && why="$(validation_ok "$d")"; then
			row INFO unit-dropin "validation drop-in active: $d (its run is alive; systemd holds 127.0.0.1:$API_PORT for $API_SOCKET, used only by $API_UNIT)"
			[ -z "$V6_EXTRA" ] || row WARN unit-validation-ipv6 "IPv6-only listener(s) on port $API_PORT (the verifier uses 127.0.0.1 only): $V6_EXTRA"
		else
			row FAIL unit-dropin "unexpected drop-in $d${why:+: $why}"
		fi
		why=""
	done
fi

# --- environment of the root preflight ----------------------------------------------------------------
# Allowlist (B5): only locale, PATH and TZ may come from the service manager (DefaultEnvironment,
# systemctl set-environment); every unit, including the root preflight, inherits them.
if [ "$menv_ok" != 1 ] || ! grep -q . <<<"$menv"; then
	row FAIL unit-manager-env "the service manager's environment could not be read"
else
	bad="$(grep -vE '^(LANG|LANGUAGE|LC_[A-Z_]+|PATH|TZ)=' <<<"$menv" | sed 's/=.*//' | head -8 | tr '\n' ' ')"
	[ -z "$bad" ] && row PASS unit-manager-env "the service manager passes only locale, PATH and TZ" \
		|| row FAIL unit-manager-env "the service manager's environment sets $bad(only LANG, LANGUAGE, LC_*, PATH, TZ are allowed)"
fi
if ! owned_file "$ROOT$VERIFIER_ENV"; then
	row FAIL unit-env-file "$VERIFIER_ENV is missing, a symlink, not root's or writable by group/others"
else
	bad="$(grep -vE '^(\s*#.*|\s*|DEP_VERIFIER_[A-Z0-9_]+=.*)$' "$ROOT$VERIFIER_ENV")"; rc=$?
	if [ "$rc" -gt 1 ]; then row FAIL unit-env-file "$VERIFIER_ENV could not be read"
	elif [ -z "$bad" ]; then row PASS unit-env-file "$VERIFIER_ENV sets only DEP_VERIFIER_* keys"
	else row FAIL unit-env-file "$VERIFIER_ENV sets $(sed 's/=.*//' <<<"$bad" | head -5 | tr '\n' ' ')(only DEP_VERIFIER_* keys; the root preflight reads this file)"; fi
fi

# --- the start sequence systemd will run ---------------------------------------------------------------
expected_pre="/usr/local/libexec/dep/check-checkout-trust.sh|/usr/local/libexec/dep/check-checkout-trust.sh $CHECKOUT|privileged
/usr/local/libexec/dep/sandbox-cleanup.sh|/usr/local/libexec/dep/sandbox-cleanup.sh --gate|privileged
/usr/bin/systemctl|/usr/bin/systemctl --user -M dep-sandbox@ start dep-podman.service|privileged
$CHECKOUT/infrastructure/security/check-host.sh|$CHECKOUT/infrastructure/security/check-host.sh|privileged"
actual_pre="$(entries ExecStartPreEx)"
if [ "$actual_pre" = "$expected_pre" ]; then
	row PASS unit-preflight "ExecStartPre: checkout trust, firewall gate, Podman API, check-host.sh; privileged, failures not ignored"
else
	detail="$(tr '\n' ';' <<<"$actual_pre")"
	grep -q 'ignore-failure' <<<"$actual_pre" && detail="a step ignores failures (- prefix): $detail"
	row FAIL unit-preflight "effective ExecStartPre is not the mandatory sequence: ${detail:-none}"
fi
actual_start="$(entries ExecStartEx)"
if [ "$actual_start" = "$CHECKOUT/apps/api/.venv/bin/python|$CHECKOUT/apps/api/.venv/bin/python -m dep_api.verifier|" ]; then
	row PASS unit-execstart "ExecStart runs the verifier from $CHECKOUT"
else
	row FAIL unit-execstart "unexpected ExecStart: $(tr '\n' ';' <<<"$actual_start")"
fi
[ "$(value User "$show")" = dep-verifier ] && row PASS unit-user "User=dep-verifier" || row FAIL unit-user "User=$(value User "$show")"
if [ "$(entries ExecStopPostEx)" = "/usr/local/libexec/dep/sandbox-cleanup.sh|/usr/local/libexec/dep/sandbox-cleanup.sh|privileged" ]; then
	row PASS unit-execstoppostex "ExecStopPost: root sandbox cleanup (sandbox-cleanup.sh), privileged"
else
	row FAIL unit-execstoppostex "ExecStopPost must be exactly +/usr/local/libexec/dep/sandbox-cleanup.sh: $(entries ExecStopPostEx | tr '\n' ';')"
fi
for p in ExecStartPostEx ExecConditionEx ExecStopEx ExecReloadEx; do
	[ -z "$(entries "$p")" ] && row PASS "unit-${p,,}" "none" || row FAIL "unit-${p,,}" "unexpected $p: $(entries "$p" | tr '\n' ';')"
done
exit "$FAILED"
