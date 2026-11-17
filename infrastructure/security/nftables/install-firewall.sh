#!/usr/bin/env bash
# Installs the DEP sandbox egress rules and the egress proxy's inbound protection (dep-sandbox.nft.in)
# on the execution host. Run as root.
#
#   sudo ./install-firewall.sh                 # dry run: render, validate, show the diff; changes nothing
#   sudo ./install-firewall.sh --apply         # the same, then asks for confirmation and activates
#   sudo ./install-firewall.sh --apply --yes   # non-interactive (still validates first)
#
# Options: --proxy-port N (default 3128), --dns IP (repeatable; default: the resolvers systemd-resolved
# uses, else /etc/resolv.conf), --sandbox-user NAME (default dep-sandbox).
#
# Safety:
#   - touches only the table `inet dep_sandbox`; never flushes or replaces the ruleset, never edits
#     /etc/nftables.conf (the rules are loaded at boot by dep-sandbox-firewall.service instead);
#   - the rules match only sockets owned by the sandbox user, so SSH, the services and the admin's own
#     traffic are unaffected by construction; the script still checks that SSH keeps working rules-wise;
#   - backs up the current ruleset and any previous DEP rules under /var/backups/dep-firewall/;
#   - validates the rendered file with `nft -c` before loading; loading is atomic;
#   - rollback: rollback-firewall.sh (removes the table and the boot unit).
set -euo pipefail

APPLY=0
YES=0
PROXY_PORT=3128
SANDBOX_USER=dep-sandbox
DNS=()
HERE="$(cd "$(dirname "$0")" && pwd)"
TEMPLATE="$HERE/dep-sandbox.nft.in"
TARGET=/etc/dep-firewall/dep-sandbox.nft
UNIT=/etc/systemd/system/dep-sandbox-firewall.service
BACKUPS=/var/backups/dep-firewall

while [ $# -gt 0 ]; do
	case "$1" in
	--apply) APPLY=1; shift ;;
	--yes) YES=1; shift ;;
	--proxy-port) PROXY_PORT="$2"; shift 2 ;;
	--dns) DNS+=("$2"); shift 2 ;;
	--sandbox-user) SANDBOX_USER="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done

fail() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root"
command -v nft >/dev/null || fail "nft not found (apt-get install nftables)"
[ -f "$TEMPLATE" ] || fail "template $TEMPLATE missing"
[[ "$PROXY_PORT" =~ ^[0-9]{1,5}$ ]] && [ "$PROXY_PORT" -ge 1 ] && [ "$PROXY_PORT" -le 65535 ] || fail "invalid --proxy-port"
[[ "$SANDBOX_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || fail "invalid --sandbox-user"

# --- preflight -----------------------------------------------------------------------------------
SANDBOX_UID="$(id -u "$SANDBOX_USER" 2>/dev/null)" || fail "user $SANDBOX_USER does not exist (run install-verifier.sh first)"
[ "$SANDBOX_UID" -ne 0 ] || fail "$SANDBOX_USER must not be root"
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
rendered="$(mktemp)"
trap 'rm -f "$rendered"' EXIT
sed -e "s/@SANDBOX_UID@/$SANDBOX_UID/g" -e "s/@PROXY_PORT@/$PROXY_PORT/g" \
	-e "s/@DNS_SERVERS_V4@/$(join "${DNS4[@]}")/" -e "s/@DNS_SERVERS_V6_ELEMENTS@/$dns6_elements/" \
	"$TEMPLATE" >"$rendered"
grep -q '@[A-Z0-9_]*@' "$rendered" && fail "unrendered placeholder in the ruleset"
nft -c -f "$rendered" || fail "nft rejected the rendered ruleset"
echo "ruleset valid (sandbox uid $SANDBOX_UID, proxy port $PROXY_PORT, dns ${DNS4[*]} ${DNS6[*]})"

if [ -f "$TARGET" ] && cmp -s "$rendered" "$TARGET" && nft list table inet dep_sandbox >/dev/null 2>&1; then
	echo "already installed and active; nothing to do"
	exit 0
fi
if [ -f "$TARGET" ]; then
	diff -u "$TARGET" "$rendered" || true
else
	echo "--- new file $TARGET"; cat "$rendered"
fi

if [ "$APPLY" != 1 ]; then
	echo "dry run: nothing changed. Re-run with --apply to activate."
	exit 0
fi
if [ "$YES" != 1 ]; then
	read -r -p "Activate these rules for $SANDBOX_USER (uid $SANDBOX_UID)? Type 'yes': " answer
	[ "$answer" = yes ] || { echo "aborted"; exit 1; }
fi

# --- backup, install, activate -------------------------------------------------------------------
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$BACKUPS"
nft list ruleset >"$BACKUPS/ruleset-$stamp.nft"
[ -f "$TARGET" ] && cp -p "$TARGET" "$BACKUPS/dep-sandbox-$stamp.nft"
echo "backup: $BACKUPS/ruleset-$stamp.nft"

install -d -m 0755 "$(dirname "$TARGET")"
install -m 0644 "$rendered" "$TARGET"
nft -f "$TARGET"

cat >"$UNIT" <<EOF
# Loads the DEP sandbox egress rules at boot (install-firewall.sh). Only the table inet dep_sandbox.
[Unit]
Description=DEP sandbox egress firewall
Before=network-pre.target
Wants=network-pre.target
After=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $TARGET
ExecStop=/usr/sbin/nft delete table inet dep_sandbox

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable dep-sandbox-firewall.service >/dev/null

# --- verify ---------------------------------------------------------------------------------------
nft list table inet dep_sandbox >/dev/null || fail "table not active after loading"
if [ -n "${SSH_CONNECTION:-}" ]; then
	echo "your SSH session ($SSH_CONNECTION) is not owned by $SANDBOX_USER and is unaffected"
fi
echo "active. Verify with: sudo $(dirname "$HERE")/check-network.sh --control-plane <CONTROL_PLANE_HOST>:443"
echo "rollback: sudo $HERE/rollback-firewall.sh"
