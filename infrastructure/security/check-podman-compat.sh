#!/usr/bin/env bash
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
PATH="$PATH:/usr/sbin:/sbin"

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

# Where Podman's helper binaries live (Debian/Ubuntu: /usr/lib/podman). Overridable for tests.
HELPER_DIRS="${DEP_PODMAN_HELPER_DIRS:-/usr/libexec/podman /usr/lib/podman /usr/local/libexec/podman}"
nv="" ad=""
for d in $HELPER_DIRS; do
	[ -x "$d/netavark" ] && nv="$d/netavark"
	[ -x "$d/aardvark-dns" ] && ad="$d/aardvark-dns"
done
[ -n "$nv" ] && row PASS netavark "$nv ($("$nv" --version 2>/dev/null | awk '{print $2}'))" || row FAIL netavark "missing: Podman falls back to CNI, which cannot resolve the test database alias (apt-get install netavark)"
[ -n "$ad" ] && row PASS aardvark-dns "$ad" || row FAIL aardvark-dns "missing: no DNS on internal networks (apt-get install aardvark-dns)"

init=""
for f in $(for d in $HELPER_DIRS; do echo "$d/catatonit"; done) /usr/bin/catatonit /usr/libexec/catatonit/catatonit; do [ -x "$f" ] && init="$f" && break; done
[ -n "$init" ] && row PASS init-binary "$init (--init)" || row FAIL init-binary "catatonit missing: every container fails with --init (apt-get install catatonit)"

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
