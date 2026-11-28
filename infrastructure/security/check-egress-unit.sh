#!/bin/bash
# Is the egress proxy, as systemd runs it, exactly the installed socket-activated pair? (Phase 2.6.3 F7,
# rewritten in 2.6.5: B1, B8.) For dep-egress.service and dep-egress.socket each:
#   - loaded from /etc/systemd/system, root-owned, not group/other-writable, not a symlink, byte for byte
#     the template in infrastructure/verifier rendered as install-verifier.sh renders it; loaded content
#     current (NeedDaemonReload=no), not transient, no drop-ins;
# and, read back from systemd (every value of a multi-value property: systemctl prints one line per rule):
#   - dep-egress.service: SocketBindDeny exactly "any" and no SocketBindAllow rule at all (the listening
#     socket comes from the socket unit; the proxy may bind nothing itself);
#   - dep-egress.socket: exactly one Listen, "127.0.0.1:3128 (Stream)".
#
#   check-egress-unit.sh CHECKOUT
#   check-egress-unit.sh CHECKOUT --from DIR   # tests only (refused as root): DIR holds service, socket
#       (systemctl show outputs), suid, and root/ (prefix for every file read)
#
# Prints "STATUS|id|message" rows. Exit 0: no FAIL; 1: a FAIL; 2: usage error.
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

[ $# -ge 1 ] || { echo "usage: $0 CHECKOUT [--from DIR]" >&2; exit 2; }
CHECKOUT="$1"; shift
FROM=""
case "${1-}" in
--from) [ "$EUID" != 0 ] || { echo "--from is for unprivileged tests only" >&2; exit 2; }; FROM="$2" ;;
"") ;;
*) echo "unknown argument: $1" >&2; exit 2 ;;
esac
HERE="$(cd "$(dirname "$0")" && pwd)"
PROPS=(-p LoadState -p FragmentPath -p DropInPaths -p NeedDaemonReload -p Transient)
FAILED=0
# One line per row, also when a value in the message spans lines.
row() { printf '%s|%s|%s\n' "$1" "$2" "${3//$'\n'/ }"; [ "$1" = FAIL ] && FAILED=1; return 0; }

if [ -n "$FROM" ]; then
	ROOT="$FROM/root" OWNER="$EUID"
	svc="$(cat "$FROM/service")" && sock="$(cat "$FROM/socket")" && SUID="$(cat "$FROM/suid")" || { row FAIL unit-egress "test input missing"; exit 1; }
else
	ROOT="" OWNER=0
	svc="$(systemctl show dep-egress.service "${PROPS[@]}" -p SocketBindAllow -p SocketBindDeny)" \
		&& sock="$(systemctl show dep-egress.socket "${PROPS[@]}" -p Listen)" && SUID="$(id -u dep-sandbox)" \
		|| { row FAIL unit-egress "systemctl show or the dep-sandbox user failed: the units cannot be judged"; exit 1; }
fi
values() { sed -n "s/^$1=//p" <<<"$2"; }        # every value, one per line, in order
value() { values "$1" "$2" | tail -1; }          # single-value properties only

installed() { # unit show-output
	local unit="$1" show="$2" frag st
	if [ "$(value LoadState "$show")" != loaded ]; then row FAIL "unit-$unit" "not loaded ($(value LoadState "$show"))"; return; fi
	frag="$(value FragmentPath "$show")"
	if [ "$frag" != "/etc/systemd/system/$unit" ]; then row FAIL "unit-$unit" "loaded from ${frag:-nowhere}, not /etc/systemd/system/$unit"; return; fi
	st="$(stat -c '%u %a' -- "$ROOT$frag" 2>/dev/null)"
	if [ ! -f "$ROOT$frag" ] || [ -L "$ROOT$frag" ] || [ "${st% *}" != "$OWNER" ] || (( 8#${st#* } & 8#022 )); then
		row FAIL "unit-$unit" "$frag is a symlink, not root's or writable by group/others"; return
	fi
	if [[ ! "$SUID" =~ ^[0-9]+$ ]] || [ ! -f "$HERE/../verifier/$unit" ] \
		|| ! cmp -s "$ROOT$frag" <(sed "s|@DEP_CHECKOUT@|$CHECKOUT|g; s|@SUID@|$SUID|g" "$HERE/../verifier/$unit"); then
		row FAIL "unit-$unit" "$frag differs from infrastructure/verifier/$unit rendered for $CHECKOUT (rerun install-verifier.sh)"; return
	fi
	if [ "$(value Transient "$show")" != no ] || [ "$(value NeedDaemonReload "$show")" != no ]; then
		row FAIL "unit-$unit" "Transient=$(value Transient "$show") NeedDaemonReload=$(value NeedDaemonReload "$show")"; return
	fi
	if [ -n "$(value DropInPaths "$show")" ]; then row FAIL "unit-$unit" "unexpected drop-ins: $(value DropInPaths "$show")"; return; fi
	row PASS "unit-$unit" "$frag is the installed template, loaded, no drop-ins"
}
installed dep-egress.service "$svc"
installed dep-egress.socket "$sock"

allow="$(values SocketBindAllow "$svc" | sed '/^$/d')" deny="$(values SocketBindDeny "$svc" | sed '/^$/d')"
if [ "$deny" = any ] && [ -z "$allow" ]; then
	row PASS unit-egress-bind "SocketBindDeny=any and no SocketBindAllow: the proxy can bind no port"
else
	row FAIL unit-egress-bind "SocketBindDeny=[$(tr '\n' ' ' <<<"$deny")] SocketBindAllow=[$(tr '\n' ' ' <<<"$allow")], expected exactly Deny any and no Allow rule"
fi
listen="$(values Listen "$sock" | sed '/^$/d')"
[ "$listen" = "127.0.0.1:3128 (Stream)" ] && row PASS unit-egress-listen "dep-egress.socket listens on 127.0.0.1:3128 only" \
	|| row FAIL unit-egress-listen "dep-egress.socket Listen=[$(tr '\n' ' ' <<<"$listen")], expected exactly 127.0.0.1:3128 (Stream)"
exit "$FAILED"
