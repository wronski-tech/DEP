#!/bin/bash
# Installs the DEP sandbox egress rules and the egress proxy's inbound protection (dep-sandbox.nft.in)
# on the execution host. Run as root.
#
#   sudo ./install-firewall.sh                 # dry run: render, validate, show the diff; changes nothing
#   sudo ./install-firewall.sh --apply         # the same, then asks for confirmation and activates
#   sudo ./install-firewall.sh --apply --yes   # non-interactive (still validates first)
#
# Options: --proxy-port N (default 3128), --dns IP (repeatable; default: the resolvers systemd-resolved
# uses, else /etc/resolv.conf), --sandbox-user NAME (default dep-sandbox), --retire-old-ranges (see below).
#
# Safety:
#   - touches only the table `inet dep_sandbox`; never flushes or replaces the ruleset, never edits
#     /etc/nftables.conf (the rules are loaded at boot by dep-sandbox-firewall.service instead);
#   - the rules match only sockets owned by the sandbox user, so SSH, the services and the admin's own
#     traffic are unaffected by construction; the script still checks that SSH keeps working rules-wise;
#   - backs up the current ruleset and any previous DEP rules under /var/backups/dep-firewall/;
#   - validates the rendered file with `nft -c` before loading; loading is atomic;
#   - rollback: rollback-firewall.sh (removes the table and the boot unit).
#
# The sandbox identity (Phase 2.6.13, A12-F1/A12-F3; sandbox-identity.sh): dep-sandbox's uid and EVERY
# subordinate uid range in /etc/subuid, validated (anything ambiguous refuses before a change), written to the
# root-owned /etc/dep-firewall/sandbox-identity and rendered into the set sandbox_uids. The teardown reads
# that file, never NSS. The boot unit's ExecStop is the guarded teardown (sandbox-cleanup.sh
# --remove-firewall), and a drop-in on user@SUID.service lets dep-sandbox's user manager start only after
# its gate found this table loaded as installed (sandbox-cleanup.sh --gate-manager). When the table was not
# Every apply kills every sandbox process right after loading (Phase 2.6.17; until 2.6.15 only after a missing
# table, an identity change or a marker -- a resolver change killed nothing, A16-F3), so stop the verifier first.
# Identity transitions (2.6.17, C16-1): the previous identity is never forgotten. Its uid and ranges that the new
# identity lacks (a removed or renumbered subordinate range, an old uid) are RETIRED: written to the new identity
# file, kept in the table's set and in every kill, because the sandbox may have left a setuid file owned by them
# and could become them again. They go only with --retire-old-ranges: under the lock it kills and verifies the
# whole recorded set (retired ranges included), searches every mounted filesystem (2.6.19: nosuid ones too, and
# directories hidden under other mounts) for a setuid or setgid file owned by a range being retired, the old primary
# gid included (refusing when it finds one or cannot search), and only
# then writes the identity without them. Retire before giving a range to another account: a retired range that
# belongs to someone else refuses the install (and keeps the teardown from killing).
# Flow admission (2.6.17, A16-F3; 2.6.19, C18-2/C18-6): the kill every apply runs right after loading the table also
# revokes every conntrack admission (the admitted bit of every existing entry is cleared) and marks every flow of a
# sandbox socket touched, so a flow admitted under the previous rules (a resolver since removed, a UDP entry that
# outlived its process) and data queued before the table was loaded never leave as admitted or socketless traffic.
# The 4-bit admission generation (/etc/dep-firewall/admit-generation, mod 16) stays as defence in depth only.
# Fail closed across interruptions (Phase 2.6.15, A14-F1; 2.6.17, C16-7): the kill-pending marker
# /run/dep-sandbox-kill-pending is written before the lifecycle lock is even waited for and only the verified
# kill removes it, so a run stopped, killed or failing at any later step leaves both gates refusing. The
# "already installed; nothing to do" shortcut is taken only when the installed files are what this run would
# write AND the root gate itself passes (identity OK, no marker, the live table exactly the installed file): a
# run interrupted between writing a file and loading it is repaired by a rerun (B16-F1).
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

APPLY=0
YES=0
PROXY_PORT=3128
SANDBOX_USER=dep-sandbox
DNS=()
RETIRE=0
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../sandbox-identity.sh
. "$HERE/../sandbox-identity.sh"
TEMPLATE="$HERE/dep-sandbox.nft.in"
TARGET=/etc/dep-firewall/dep-sandbox.nft
IDENTITY="$SBID_FILE"
GENFILE=/etc/dep-firewall/admit-generation
UNIT=/etc/systemd/system/dep-sandbox-firewall.service
BACKUPS=/var/backups/dep-firewall
MAINT=/run/dep-sandbox-maintenance
PENDING=/run/dep-sandbox-kill-pending
LOCK=/run/dep-sandbox-lifecycle.lock

while [ $# -gt 0 ]; do
	case "$1" in
	--apply) APPLY=1; shift ;;
	--yes) YES=1; shift ;;
	--proxy-port) PROXY_PORT="$2"; shift 2 ;;
	--dns) DNS+=("$2"); shift 2 ;;
	--sandbox-user) SANDBOX_USER="$2"; shift 2 ;;
	--retire-old-ranges) RETIRE=1; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done

fail() { echo "ERROR: $*" >&2; exit 1; }
[ "$EUID" = 0 ] || fail "run as root"
command -v nft >/dev/null || fail "nft not found (apt-get install nftables)"
[ -f "$TEMPLATE" ] || fail "template $TEMPLATE missing"
[[ "$PROXY_PORT" =~ ^[0-9]{1,5}$ ]] && [ "$PROXY_PORT" -ge 1 ] && [ "$PROXY_PORT" -le 65535 ] || fail "invalid --proxy-port"
[[ "$SANDBOX_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || fail "invalid --sandbox-user"

# --- preflight -----------------------------------------------------------------------------------
sbid_discover "$SANDBOX_USER" || fail "sandbox identity of $SANDBOX_USER: $SBID_WHY (install-verifier.sh creates the account and its range)"
if [ "$RETIRE" = 1 ]; then sbid_retire_from "$IDENTITY" drop; else sbid_retire_from "$IDENTITY"; fi \
	|| fail "sandbox identity of $SANDBOX_USER: $SBID_WHY"
SANDBOX_UID="$SBID_UID"
VERIFIER_UID="$(id -u dep-verifier 2>/dev/null)" || fail "user dep-verifier does not exist (run install-verifier.sh first)"
# The boot unit's ExecStop and the user-manager gate are the root copies of the checkout's scripts
# (install-verifier.sh step 9 installs them): exactly these, or the rules and the teardown could disagree.
CLEANUP=/usr/local/libexec/dep/sandbox-cleanup.sh
for f in "$CLEANUP" /usr/local/libexec/dep/sandbox-identity.sh; do
	[ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -c %u "$f")" = 0 ] && ! (( 8#$(stat -c %a "$f") & 8#022 )) \
		&& cmp -s "$f" "$HERE/../$(basename "$f")" || fail "$f missing, not root's or not the checkout's version (install-verifier.sh installs it)"
done
[ -x "$CLEANUP" ] || fail "$CLEANUP is not executable"
for other in amp-runner dep-verifier dep-publisher dep-egress root; do
	if id "$other" >/dev/null 2>&1 && [ "$(id -u "$other")" = "$SANDBOX_UID" ]; then
		fail "$SANDBOX_USER shares its UID with $other"
	fi
done
if [ ${#DNS[@]} -eq 0 ]; then
	for f in /run/systemd/resolve/resolv.conf /etc/resolv.conf; do
		[ -r "$f" ] || continue
		while read -r ip; do DNS+=("$ip"); done < <(awk '/^nameserver/ {print $2}' "$f")
		[ ${#DNS[@]} -gt 0 ] && break
	done
fi
DNS4=() DNS6=()
for ip in "${DNS[@]}"; do
	case "$ip" in
	127.*|::1) fail "resolver $ip is on loopback; pass the upstream resolvers with --dns (pasta forwards container DNS to them)" ;;
	*:*) [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] || fail "invalid resolver $ip"; DNS6+=("$ip") ;;
	*) [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fail "invalid resolver $ip"; DNS4+=("$ip") ;;
	esac
done
[ ${#DNS4[@]} -gt 0 ] || fail "no IPv4 resolver found; pass --dns"
if listen="$(ss -Hltn "sport = :$PROXY_PORT" | awk '{print $4}')" && [ -n "$listen" ]; then
	echo "proxy port $PROXY_PORT: in use (expected: dep-egress on 127.0.0.1)"
	if grep -qvE '^(127\.[0-9.]+|\[::1\]):' <<<"$listen"; then
		echo "WARNING: port $PROXY_PORT listens on a non-loopback address ($(tr '\n' ' ' <<<"$listen")); these rules drop it" >&2
		echo "         from outside, but the proxy must listen on 127.0.0.1 (DEP_EGRESS_LISTEN_HOST)" >&2
	fi
else
	echo "WARNING: nothing listens on port $PROXY_PORT yet; network checks fail until dep-egress runs" >&2
fi

# --- render and validate -------------------------------------------------------------------------
join() { local IFS=,; echo "$*"; }
dns6_elements=""
[ ${#DNS6[@]} -gt 0 ] && dns6_elements="elements = { $(join "${DNS6[@]}") }"
rendered="$(mktemp)" identity="$(mktemp -d)"
trap 'rm -rf "$rendered" "$identity"' EXIT
gen_now() { # the installed admission generation (0 when none or not root's)
	local g
	_sbid_root_file "$GENFILE" && g="$(cat "$GENFILE")" && [[ "$g" =~ ^([0-9]|1[0-5])$ ]] && echo "$g" || echo 0
}
render() { # GENERATION: the ruleset for it, into $rendered, validated
	sed -e "s/@SANDBOX_UIDS@/$(sbid_nft_elements)/g" -e "s/@SANDBOX_UID@/$SANDBOX_UID/g" -e "s/@VERIFIER_UID@/$VERIFIER_UID/g" -e "s/@PROXY_PORT@/$PROXY_PORT/g" \
		-e "s/@DNS_SERVERS_V4@/$(join "${DNS4[@]}")/" -e "s/@DNS_SERVERS_V6_ELEMENTS@/$dns6_elements/" \
		-e "s/@ADMIT_MARK@/$(printf '0x%08x' $((0x02000000 | $1 << 20)))/g" "$TEMPLATE" >"$rendered"
	! grep -q '@[A-Z0-9_]*@' "$rendered" || fail "unrendered placeholder in the ruleset"
	nft -c -f "$rendered" || fail "nft rejected the rendered ruleset"
}
render "$(gen_now)"   # as installed now, for the comparison; the apply renders the next generation
sbid_write "$identity/sandbox-identity" || fail "cannot render the sandbox identity"
echo "ruleset valid (sandbox uids $(sbid_nft_elements), proxy port $PROXY_PORT, dns ${DNS4[*]} ${DNS6[*]})"
[ -z "$SBID_RETIRED" ] || echo "retired uid ranges (still filtered and killed; see --retire-old-ranges): $SBID_RETIRED"
[ "$RETIRE" != 1 ] || echo "retiring: uids ${SBID_DROPPED:-none}, gids ${SBID_DROPPED_GIDS:-none}"

DROPIN_DIR="/etc/systemd/system/user@$SANDBOX_UID.service.d"
DROPIN="$DROPIN_DIR/50-dep-sandbox-gate.conf"
dropin_text="# DEP (install-firewall.sh, Phase 2.6.13): $SANDBOX_USER's user manager starts only after root found the
# sandbox firewall loaded exactly as installed (or the rollback-firewall.sh --maintenance marker), whoever
# starts it: linger, logind, systemctl --user -M, a PAM session, the verifier. check-host.sh verifies it.
# Ordered after the firewall unit but does not pull it in (2.6.15, B14-F9: a Wants= let a manager start
# cancel an operator's firewall stop and reload the table); without the table the gate refuses.
[Unit]
After=dep-sandbox-firewall.service

[Service]
ExecStartPre=+$CLEANUP --gate-manager"
unit_text="# Loads the DEP sandbox egress rules at boot (install-firewall.sh). Only the table inet dep_sandbox.
[Unit]
Description=DEP sandbox egress firewall
Before=network-pre.target
Wants=network-pre.target
After=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $TARGET
# One step (Phase 2.6.13): under the lifecycle lock, stop dep-sandbox's user manager, kill every process with
# a sandbox uid, verify, and only then delete the table; on any doubt it fails and the table stays.
ExecStop=$CLEANUP --remove-firewall
# The teardown may wait up to 120 s for the lifecycle lock, 60 s for the manager to stop and ~15 s to verify
# (B14-F10); systemd's default 90 s would kill it (the table would stay, but the stop would fail).
TimeoutStopSec=300

[Install]
WantedBy=multi-user.target"

if [ "$RETIRE" != 1 ] && [ -f "$TARGET" ] && cmp -s "$rendered" "$TARGET" && cmp -s "$identity/sandbox-identity" "$IDENTITY" \
	&& [ "$(cat "$UNIT" 2>/dev/null)" = "$unit_text" ] && [ "$(cat "$DROPIN" 2>/dev/null)" = "$dropin_text" ] \
	&& [ ! -e "$MAINT" ] && [ ! -e "$PENDING" ] && [ ! -L "$PENDING" ] && "$CLEANUP" --gate >/dev/null 2>&1; then
	echo "already installed and active; nothing to do"
	exit 0
fi
if [ -f "$TARGET" ]; then
	diff -u "$TARGET" "$rendered" || true
else
	echo "--- new file $TARGET"; cat "$rendered"
fi
diff -u "$IDENTITY" "$identity/sandbox-identity" 2>/dev/null || cat "$identity/sandbox-identity"

if [ "$APPLY" != 1 ]; then
	echo "dry run: nothing changed. Re-run with --apply to activate."
	exit 0
fi
if [ "$YES" != 1 ]; then
	read -r -p "Activate these rules for $SANDBOX_USER (uid $SANDBOX_UID)? Type 'yes': " answer
	[ "$answer" = yes ] || { echo "aborted"; exit 1; }
fi

# --- backup, install, activate -------------------------------------------------------------------
# From here the run is not complete until its verified kill: the marker comes first, before the lock wait, so a
# run that is stopped or fails anywhere below leaves both gates refusing (C16-7). Everything else runs under the
# lifecycle lock (the same one sandbox-cleanup.sh and rollback-firewall.sh take), so no teardown or gate
# interleaves with loading the table and killing what ran without it.
[ ! -L "$PENDING" ] && touch "$PENDING" || fail "cannot write $PENDING; nothing changed"
umask_was="$(umask)"; umask 077; exec 9>>"$LOCK"; umask "$umask_was"   # created as root's 0600 if new
[ -f "$LOCK" ] && [ ! -L "$LOCK" ] && [ "$(stat -c '%u %a' "$LOCK")" = "0 600" ] || fail "$LOCK is not root's 0600 file"
flock -x -w 120 9 || fail "another sandbox teardown or start holds the lifecycle lock; nothing changed but $PENDING (the gates refuse until a rerun)"
if [ "$RETIRE" = 1 ] && [ -n "$SBID_DROPPED$SBID_DROPPED_GIDS" ]; then
	# Nothing of the recorded set (retired ranges included) may live when they leave the set; then no file may
	# let the sandbox become them again. A start cannot interleave: this run holds the lock and the marker.
	DEP_LOCK_FD=9 "$CLEANUP" --kill || fail "retiring: the recorded sandbox uids could not all be killed and verified; nothing retired"
	# Every file-holding filesystem, nosuid or not (2.6.19, C18-4: a mount can be remounted with setuid later), with
	# directories hidden under other mounts; any error refuses (sbid_setuid_scan).
	rc=0; hits="$(sbid_setuid_scan retire "$SBID_DROPPED" "$SBID_DROPPED_GIDS" 2>&1)" || rc=$?
	case "$rc" in
	0) ;;
	1) fail "retiring: setuid/setgid files owned by the ranges being retired (remove them, then rerun): $(tr '\n' ';' <<<"$hits")" ;;
	*) fail "retiring: the filesystems cannot all be searched, so nothing is retired: $(tr '\n' ';' <<<"$hits")" ;;
	esac
	echo "retiring: no process and no setuid/setgid file of uids '$SBID_DROPPED' / gids '$SBID_DROPPED_GIDS'"
fi
gen=$(( ($(gen_now) + 1) % 16 ))
render "$gen"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$BACKUPS"
nft list ruleset >"$BACKUPS/ruleset-$stamp.nft"
[ -f "$TARGET" ] && cp -p "$TARGET" "$BACKUPS/dep-sandbox-$stamp.nft"
echo "backup: $BACKUPS/ruleset-$stamp.nft"

install -d -m 0755 "$(dirname "$TARGET")"
[ -f "$IDENTITY" ] && cp -p "$IDENTITY" "$BACKUPS/sandbox-identity-$stamp"
echo "$gen" >"$GENFILE.new" && chmod 0644 "$GENFILE.new" && mv -fT "$GENFILE.new" "$GENFILE"
install -m 0644 "$identity/sandbox-identity" "$IDENTITY"
install -m 0644 "$rendered" "$TARGET"
nft -f "$TARGET"

printf '%s\n' "$unit_text" >"$UNIT"
install -d -m 0755 "$DROPIN_DIR"
printf '%s\n' "$dropin_text" >"$DROPIN"
chmod 0644 "$UNIT" "$DROPIN"
systemctl daemon-reload
systemctl enable dep-sandbox-firewall.service >/dev/null
# B14-F11: after a rollback the old unit may linger as "not-found active" or be inactive; start it so systemd's
# view matches the loaded table (its ExecStart reloads the same file, atomically).
systemctl start dep-sandbox-firewall.service || fail "dep-sandbox-firewall.service did not start"

# --- verify ---------------------------------------------------------------------------------------
nft list table inet dep_sandbox >/dev/null || fail "table not active after loading"
# Nothing that ran before this table (without it, under other rules or another identity) continues under it:
# kill and verify every sandbox uid, retired ones included (that removes the kill-pending marker), then end
# maintenance. On failure both markers stay: the gates refuse and a rerun repeats the kill.
DEP_LOCK_FD=9 "$CLEANUP" || fail "the table is loaded, but sandbox processes from before it may survive (see above); the gates refuse until a rerun's kill succeeds"
[ ! -e "$PENDING" ] || fail "the kill did not clear $PENDING; the gates refuse; rerun"
rm -f "$MAINT"
if [ -n "${SSH_CONNECTION:-}" ]; then
	echo "your SSH session ($SSH_CONNECTION) is not owned by $SANDBOX_USER and is unaffected"
fi
echo "active. Verify with: sudo $(dirname "$HERE")/check-network.sh --control-plane <CONTROL_PLANE_HOST>:443"
echo "rollback: sudo $HERE/rollback-firewall.sh"
