#!/bin/bash
# Read-only capability check of the container stack the DEP sandbox depends on
# (docs/execution-plane.md, "Compatibility"). Used by install-verifier.sh before it configures anything,
# and by check-host.sh. Inspects installed binaries and their --help/--version output only; starts no
# container, touches no Podman storage, needs no root.
#
#   ./check-podman-compat.sh            # exit 1 when a required capability is missing
#
# Supported: Podman >= 4.9 (Ubuntu 24.04 ships 4.9.3; validated also with 5.4.2), crun, pasta, netavark
# with aardvark-dns, nftables. Anything that cannot be confirmed is a FAIL: the sandbox's network
# isolation and the test database's alias DNS depend on these exact components.
set -uo pipefail
# Only trusted directories (root-owned, not writable by others) on PATH: N4, trusted-path.sh.
_d="${BASH_SOURCE[0]%/*}"; [ "$_d" = "${BASH_SOURCE[0]}" ] && _d=.
# shellcheck source=trusted-path.sh
. "$_d/trusted-path.sh"
PATH="$(trusted_path "$PATH:/usr/sbin:/sbin")"; unset _d
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

FAILS=0
row() { printf '%-10s %-22s %s\n' "$1" "$2" "$3"; [ "$1" = FAIL ] && FAILS=$((FAILS + 1)); return 0; }
ver_ge() { # version minimum: true when version >= minimum (numeric dotted compare)
	[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]
}

if command -v podman >/dev/null 2>&1; then
	pv="$(podman --version 2>/dev/null | awk '{print $NF}')"
	if [[ "$pv" =~ ^[0-9]+\.[0-9]+ ]] && ver_ge "$pv" 4.9.0; then row PASS podman-version "$pv"
	else row FAIL podman-version "${pv:-unknown}; need >= 4.9 (pasta --map-gw handling, remote API, annotations)"; fi
	help="$(podman run --help 2>/dev/null)"
	for opt in --annotation --security-opt --pids-limit --memory-swap --tmpfs --read-only --init; do
		grep -q -- "$opt" <<<"$help" && row PASS "podman-run$opt" "supported" || row FAIL "podman-run$opt" "missing in podman run --help"
	done
	# Phase 2.6.9 (B-F1): conmon kills a container after --timeout seconds, with no client attached.
	grep -qE -- '^[[:space:]]+--timeout ' <<<"$(podman create --help 2>/dev/null)" && row PASS podman-create--timeout "supported" \
		|| row FAIL podman-create--timeout "missing in podman create --help: containers would outlive a dead verifier"
else
	row FAIL podman "not installed"
fi

if command -v crun >/dev/null 2>&1; then
	cv="$(crun --version 2>/dev/null | awk 'NR==1 {print $3}')"
	feats="$(crun --version 2>/dev/null | tr ' ' '\n' | grep '^[+-]' | tr '\n' ' ')"
	if [[ "$cv" =~ ^[0-9]+\.[0-9]+ ]] && ver_ge "$cv" 1.14; then row PASS crun-version "$cv"
	else row FAIL crun-version "${cv:-unknown}; need >= 1.14 (run.oci.keep_original_groups, cgroup v2)"; fi
	case " $feats " in *" +SECCOMP "*) row PASS crun-seccomp "+SECCOMP" ;; *) row FAIL crun-seccomp "crun built without seccomp ($feats)" ;; esac
else
	row FAIL crun "not installed"
fi

if command -v pasta >/dev/null 2>&1; then
	ph="$(pasta --help 2>&1)"
	pver="$(dpkg-query -W -f '${Version}' passt 2>/dev/null || pasta --version 2>&1 | head -1)"
	# The proxy path relies on pasta translating the gateway address to the host's 127.0.0.1 when
	# Podman does not pass --no-map-gw (containers.conf: --map-gw). pasta builds that know --no-map-gw
	# have that translation; it is the default since pasta's first Podman integration.
	grep -q -- '--no-map-gw' <<<"$ph" && row PASS pasta "$pver (gateway mapping available)" || row FAIL pasta "$pver: no gateway mapping (--no-map-gw unknown)"
	grep -q -- '--map-guest-addr' <<<"$ph" && row INFO pasta-guest-addr "supported: Podman >= 5.3 also maps 169.254.1.2 to the host (closed by nftables)" \
		|| row INFO pasta-guest-addr "not supported (pasta < 2024-08): only the gateway reaches the host"
else
	row FAIL pasta "not installed (apt-get install passt)"
fi

# Podman's helper binaries (A1, Phase 2.6.7; A-F4, A-F8, Phase 2.6.9). dep-sandbox's containers.conf pins
# helper_binaries_dir to exactly HELPER_DIRS, in this order, and Podman uses the FIRST of these files that
# exists, trusted or not. So the check judges that same file: when it is not trusted (trusted_exec: every
# symlink hop and the final file owned by root, nobody else can write, trusted directories), the row is a
# FAIL, never a fallback to a later directory. Any of Podman's helpers or runtimes under /usr/local is a
# FAIL as well (the stock search order and PATH both put /usr/local first). This script runs as root
# (check-host.sh, install-verifier.sh) and executes the helper it judged, by its canonical path, which only
# root can replace. DEP_PODMAN_HELPER_DIRS and DEP_PODMAN_LOCAL_DIRS replace the lists for unprivileged
# tests only; as root they are ignored.
HELPER_DIRS="/usr/libexec/podman /usr/lib/podman"
LOCAL_DIRS="/usr/local/libexec/podman /usr/local/lib/podman /usr/local/bin /usr/local/sbin"
if [ -n "${DEP_PODMAN_HELPER_DIRS:-}${DEP_PODMAN_LOCAL_DIRS:-}" ]; then
	if [ "$EUID" = 0 ]; then row INFO helper-dirs "DEP_PODMAN_HELPER_DIRS/DEP_PODMAN_LOCAL_DIRS ignored as root (fixed: $HELPER_DIRS)"
	else HELPER_DIRS="${DEP_PODMAN_HELPER_DIRS:-$HELPER_DIRS}"; LOCAL_DIRS="${DEP_PODMAN_LOCAL_DIRS:-$LOCAL_DIRS}"; fi
fi
shadow=""
for d in $LOCAL_DIRS; do
	for h in netavark aardvark-dns catatonit conmon crun pasta slirp4netns rootlessport; do
		[ -e "$d/$h" ] || [ -L "$d/$h" ] && shadow="$shadow $d/$h"
	done
done
[ -z "$shadow" ] && row PASS helper-shadow "no Podman helper or runtime under /usr/local" \
	|| row FAIL helper-shadow "found:$shadow (Podman's stock search order and PATH put these first; remove them)"
nv="" ad="" init=""
for h in netavark aardvark-dns catatonit; do
	sel=""
	for d in $HELPER_DIRS; do
		[ -e "$d/$h" ] || [ -L "$d/$h" ] || continue
		if sel="$(trusted_exec "$d/$h")"; then :; else sel="UNTRUSTED:$d/$h"; fi
		break   # Podman takes the first one that exists
	done
	case "$h" in netavark) nv="$sel" ;; aardvark-dns) ad="$sel" ;; catatonit) init="$sel" ;; esac
done
case "$nv" in
"") row FAIL netavark "missing: Podman falls back to CNI, which cannot resolve the test database alias (apt-get install netavark)" ;;
UNTRUSTED:*) row FAIL netavark "${nv#UNTRUSTED:}: the binary Podman uses is not trusted (owner, mode, or a symlink hop in an untrusted directory)" ;;
*) row PASS netavark "$nv ($("$nv" --version 2>/dev/null | awk '{print $2}'))" ;;
esac
case "$ad" in
"") row FAIL aardvark-dns "missing: no DNS on internal networks (apt-get install aardvark-dns)" ;;
UNTRUSTED:*) row FAIL aardvark-dns "${ad#UNTRUSTED:}: the binary Podman uses is not trusted" ;;
*) row PASS aardvark-dns "$ad" ;;
esac
case "$init" in
"") row FAIL init-binary "catatonit missing from $HELPER_DIRS: every container fails with --init (apt-get install catatonit)" ;;
UNTRUSTED:*) row FAIL init-binary "${init#UNTRUSTED:}: the binary Podman uses for --init is not trusted" ;;
*) row PASS init-binary "$init (--init)" ;;
esac

if [ -n "${pv:-}" ] && ! ver_ge "$pv" 5.0.0; then
	# Podman 4.x builds the rootless network namespace behind netavark networks with slirp4netns.
	command -v slirp4netns >/dev/null 2>&1 && row PASS slirp4netns "$(slirp4netns --version 2>/dev/null | head -1) (Podman 4.x rootless netns)" \
		|| row FAIL slirp4netns "missing: Podman $pv needs it for internal networks (test database) (apt-get install slirp4netns)"
fi

if command -v nft >/dev/null 2>&1; then
	nfv="$(nft --version 2>/dev/null | awk '{print $2}' | tr -d v)"
	ver_ge "$nfv" 1.0.6 && row PASS nftables "$nfv" || row FAIL nftables "${nfv:-unknown}; need >= 1.0.6 (tested 1.0.9 and 1.1.3)"
else
	row FAIL nftables "not installed"
fi

echo "---- $FAILS required capability(ies) missing"
[ "$FAILS" = 0 ]
