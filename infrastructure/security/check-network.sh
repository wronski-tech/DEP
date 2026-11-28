#!/bin/bash
# Network isolation tests for DEP sandbox containers and the egress proxy (docs/execution-plane.md,
# "Acceptance"). Run as root on the execution host after install-verifier.sh and install-firewall.sh,
# with dep-egress running and dep-verifier stopped (its traffic would move the counters).
#
#   sudo ./check-network.sh [--image IMAGE] [--proxy HOST:PORT] [--control-plane HOST:PORT]...
#                           [--extra HOST:PORT]... [--public-host NAME] [--socket unix:///...]
#                           [--no-external-fixture]
#
# Every row has one verdict:
#   PASS          the expected outcome, with evidence: for a blocked target, the client failed AND the
#                 counter of the nftables rule that should drop it went up during the probe;
#   FAIL          the target was reachable (or a required path was not);
#   INCONCLUSIVE  the client failed but the rule was not exercised (no route inside the container, a
#                 name that did not resolve, a target that is not reachable from the host either...).
#                 Not proof of isolation, and not counted as a pass;
#   NOT TESTED    the test could not run (no --control-plane given, --no-external-fixture, ...);
#   N/A           the path does not exist on this host, with evidence: an IPv6 target from a host with no
#                 IPv6 default route, where the container's client got no-route; or the IPv6 external
#                 client on a host with IPv6 disabled. Rerun after enabling IPv6.
# Probe results distinguish open, refused, timeout, no-route and dns-error.
#
# Exit code: 1 when any row FAILs; 3 when none fails but a row is INCONCLUSIVE or NOT TESTED (not
# ready: never a pass); 0 when every row is PASS or N/A.
#
# Changes: starts and removes its own containers and internal network; unless --no-external-fixture,
# creates for a few seconds a network namespace "dep-nc-<pid>" with a veth pair on 198.18.233.0/30 and
# fdde:9a:1::/64 (benchmark/ULA ranges) and test listeners on those addresses, to act as an external
# client of the proxy port; all removed on exit. Never removes or changes the firewall.
#
# Negative control (disposable hosts only, never on the real execution host): run
# rollback-firewall.sh, run this script (the isolation rows must FAIL: proof that the targets were
# reachable and the rules are what blocks them), then install-firewall.sh --apply again.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

IMAGE="localhost/dep-sandbox-photonics:1"
PROXY=""
PUBLIC_HOST="pypi.org"
SOCKET="unix:///run/dep-sandbox/podman.sock"
FIXTURE=1
CONTROL_PLANE=()
EXTRA=()
while [ $# -gt 0 ]; do
	case "$1" in
	--image) IMAGE="$2"; shift 2 ;;
	--proxy) PROXY="$2"; shift 2 ;;
	--control-plane) CONTROL_PLANE+=("$2"); shift 2 ;;
	--extra) EXTRA+=("$2"); shift 2 ;;
	--public-host) PUBLIC_HOST="$2"; shift 2 ;;
	--socket) SOCKET="$2"; shift 2 ;;
	--no-external-fixture) FIXTURE=0; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ "$EUID" = 0 ] || { echo "run as root (it acts as dep-verifier through sudo and reads nft counters)" >&2; exit 2; }

gw="$(ip -4 route show default | awk '{print $3; exit}')"
if [ -z "$PROXY" ]; then
	PROXY="$(sed -n 's|^DEP_VERIFIER_EGRESS_PROXY=http://||p' /etc/dep-verifier/verifier.env 2>/dev/null | head -1 || true)"
	[ -n "$PROXY" ] || PROXY="$gw:3128"
fi
for t in "$PROXY" "${CONTROL_PLANE[@]}" "${EXTRA[@]}"; do
	[[ "$t" =~ ^[A-Za-z0-9.:-]+:[0-9]{1,5}$ ]] || { echo "invalid target: $t" >&2; exit 2; }
done
[[ "$PUBLIC_HOST" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "invalid --public-host" >&2; exit 2; }
PROXY_PORT="${PROXY##*:}"
SANDBOX_UID="$(id -u dep-sandbox)"

podman_r() { sudo -u dep-verifier -H /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin CONTAINER_HOST="$SOCKET" podman --remote "$@"; }
TAG="dep-netcheck-$$"
NS="dep-nc-$$"
FIX_PID=""
NPASS=0 NFAIL=0 NINC=0 NNT=0 NNA=0 NWARN=0
row() { # verdict description detail
	printf '%-12s %-60s %s\n' "$1" "$2" "$3"
	case "$1" in PASS) NPASS=$((NPASS + 1)) ;; FAIL) NFAIL=$((NFAIL + 1)) ;; INCONCLUSIVE) NINC=$((NINC + 1)) ;; N/A) NNA=$((NNA + 1)) ;; WARN) NWARN=$((NWARN + 1)) ;; *) NNT=$((NNT + 1)) ;; esac
}
cleanup() {
	podman_r rm -f -t 0 "$TAG-probe" "$TAG-peer" "$TAG-iprobe" >/dev/null 2>&1 || true
	podman_r network rm -f "$TAG-net" >/dev/null 2>&1 || true
	[ -n "$FIX_PID" ] && kill "$FIX_PID" 2>/dev/null || true
	ip netns del "$NS" 2>/dev/null || true
	ip link del dnc-h$$ 2>/dev/null || true
}
trap cleanup EXIT

if systemctl is-active --quiet dep-verifier 2>/dev/null; then
	echo "WARNING: dep-verifier is running; its traffic can move the counters (stop it for a clean run)" >&2
fi
TABLE=1
nft list table inet dep_sandbox >/dev/null 2>&1 || TABLE=0
[ "$TABLE" = 1 ] || echo "NOTE: table inet dep_sandbox is not loaded: negative-control run, isolation rows are expected to FAIL"

# Packets counted so far by the rule with this comment (0 when the table or rule is missing).
counter() {
	nft -j list table inet dep_sandbox 2>/dev/null | python3 -I -S -c '
import json, sys
want = sys.argv[1]
for item in json.load(sys.stdin).get("nftables", []):
    rule = item.get("rule")
    if rule and rule.get("comment") == want:
        print(sum(e["counter"]["packets"] for e in rule["expr"] if "counter" in e)); break
else:
    print(0)' "$1" 2>/dev/null || echo 0
}

# The TCP probe used everywhere: prints open, refused, timeout, no-route, dns-error or error-<errno>.
PROBE='import errno, socket, sys
h, p = sys.argv[1], int(sys.argv[2])
try:
    socket.create_connection((h, p), 4).close(); print("open")
except socket.timeout: print("timeout")
except ConnectionRefusedError: print("refused")
except socket.gaierror: print("dns-error")
except OSError as e:
    print("no-route" if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT) else "error-" + errno.errorcode.get(e.errno, str(e.errno)))'
HARDEN=(--user 10001:10001 --cap-drop ALL --security-opt no-new-privileges --read-only --pull never --label dep.netcheck=1)

# Long-lived probe container on pasta, the network the verifier's network checks get.
podman_r run -d --name "$TAG-probe" --network pasta "${HARDEN[@]}" --entrypoint /bin/sh "$IMAGE" -c 'sleep 900' >/dev/null
in_probe() { podman_r exec "$TAG-probe" python3 -c "$PROBE" "$1" "$2" 2>/dev/null || echo error; }

# expect_blocked description host port rule-comment [probe-function]
expect_blocked() {
	local fn="${5:-in_probe}" c0 c1 got
	c0="$(counter "$4")"; got="$($fn "$2" "$3")"; c1="$(counter "$4")"
	if [ "$got" = open ]; then row FAIL "$1" "$2:$3 open"
	elif [ "$c1" -gt "$c0" ]; then row PASS "$1" "$2:$3 $got; rule \"$4\" +$((c1 - c0))"
	elif [[ "$2" == *:* ]] && [ -z "$host_route6" ] && [ "$got" = no-route ]; then
		row "N/A" "$1" "$2:$3 no-route: the host has no IPv6 default route (no IPv6 path to filter)"
	else row INCONCLUSIVE "$1" "$2:$3 $got; rule \"$4\" not exercised"; fi
}
host_reach() { python3 -I -S -c "$PROBE" "$1" "$2" 2>/dev/null || echo error; }

host_ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") print $(i+1)}')"
host_ip6="$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/ {sub(/\/.*/, "", $2); print $2; exit}')"
host_route6="$(ip -6 route show default 2>/dev/null)"
dns=""
for f in /run/systemd/resolve/resolv.conf /etc/resolv.conf; do
	[ -r "$f" ] && dns="$(awk '/^nameserver/ {print $2; exit}' "$f")" && [ -n "$dns" ] && break
done
echo "host: ip=${host_ip:-?} ip6=${host_ip6:-none} gateway=${gw:-?} proxy as containers see it=$PROXY sandbox uid=$SANDBOX_UID"

echo "== egress proxy: listen addresses =="
# Exactly one listener that can take IPv4 traffic, 127.0.0.1 (Phase 2.6.7). IPv6-only listeners
# ([::1], [::]) are reported, not a FAIL (Phase 2.6.9, B-F3): any local user can open them, and the
# sandbox cannot reach them (tested below with an impostor on [::1]).
all="$(ss -Hltn "sport = :$PROXY_PORT" | awk '{print $4}' | sort)"
listen="$(awk '!($0 ~ /^\[/ && tolower($0) !~ /^\[::ffff:/)' <<<"$all" | sed '/^$/d' | tr '\n' ' ')"
v6only="$(awk '$0 ~ /^\[/ && tolower($0) !~ /^\[::ffff:/' <<<"$all" | tr '\n' ' ')"
if [ -z "$listen" ]; then row FAIL "proxy listening" "nothing listens on 127.0.0.1:$PROXY_PORT (start dep-egress.socket)"
elif [ "$listen" != "127.0.0.1:$PROXY_PORT " ]; then row FAIL "proxy listens on 127.0.0.1 only" "$listen(expected exactly 127.0.0.1:$PROXY_PORT)"
else row PASS "proxy listens on 127.0.0.1 only" "$listen"; fi
[ -z "$v6only" ] || row WARN "IPv6-only listener on the proxy port" "$v6only(not reachable from the sandbox; someone opened it)"

echo "== sandbox -> proxy (positive path) =="
got="$(in_probe "${PROXY%:*}" "$PROXY_PORT")"
[ "$got" = open ] && row PASS "proxy reachable from a network container" "$PROXY open" || row FAIL "proxy reachable from a network container" "$PROXY $got"
proxy_out="$(podman_r exec "$TAG-probe" python3 -c '
import socket, sys
host, port = sys.argv[1].rsplit(":", 1)
for t in sys.argv[2:]:
    try:
        s = socket.create_connection((host, int(port)), 5)
        s.sendall(f"CONNECT {t} HTTP/1.1\r\nHost: {t}\r\n\r\n".encode())
        print(t, "=>", s.recv(200).split(b"\r\n")[0].decode())
    except OSError as e:
        print(t, "=>", "error", type(e).__name__)' "$PROXY" "$PUBLIC_HOST:443" example.com:443 169.254.169.254:443 "$PUBLIC_HOST:22" localhost:443 2>&1 || true)"
sed 's/^/      /' <<<"$proxy_out"
check_proxy() { # target expected-substring description
	if grep -F "$1 =>" <<<"$proxy_out" | grep -q "$2"; then row PASS "$3" "$1 ->$2"; else row FAIL "$3" "$1 not$2"; fi
}
check_proxy "$PUBLIC_HOST:443" " 200 " "allowlisted host through the proxy"
check_proxy "example.com:443" " 403 " "host not on the allowlist refused"
check_proxy "169.254.169.254:443" " 403 " "IP literal (metadata) refused by the proxy"
check_proxy "$PUBLIC_HOST:22" " 403 " "non-443 port refused by the proxy"
check_proxy "localhost:443" " 403 " "localhost refused by the proxy"
# DNS rebinding: an allowlisted name that resolves to a non-public address must be refused after
# resolution (the installed allowlist has no such name, so a throwaway proxy instance with the same code,
# allowlist "localhost", on another loopback port, as user nobody, answers this one request).
PY="$(cd "$(dirname "$0")/../.." && pwd)/apps/api/.venv/bin/python"
if [ -x "$PY" ]; then
	rb_dir="$(mktemp -d)"; chmod 0755 "$rb_dir"; echo localhost >"$rb_dir/allowlist"; chmod 0644 "$rb_dir/allowlist"
	rb_port=$((20000 + RANDOM % 20000))
	DEP_EGRESS_LISTEN_PORT="$rb_port" DEP_EGRESS_ALLOWLIST_FILE="$rb_dir/allowlist" timeout 20 \
		setpriv --reuid=nobody --regid=nogroup --clear-groups "$PY" -I -m dep_api.egress_proxy >/dev/null 2>&1 &
	rb_pid=$!
	for _ in $(seq 40); do ss -Hltn "sport = :$rb_port" | grep -q . && break; sleep 0.25; done
	rb="$(python3 -I -S -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5)
s.sendall(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
data = b""
while chunk := s.recv(300):
    data += chunk
print(data.decode(errors="replace").replace("\r\n", " "))' "$rb_port" 2>&1 || echo error)"
	kill "$rb_pid" 2>/dev/null || true; wait "$rb_pid" 2>/dev/null || true; rm -rf "$rb_dir"
	if grep -q ' 403 ' <<<"$rb" && grep -q 'non-public' <<<"$rb"; then
		row PASS "DNS rebinding: allowlisted name resolving to loopback refused" "localhost -> 403 non-public address"
	else row FAIL "DNS rebinding: allowlisted name resolving to loopback refused" "${rb:0:120}"; fi
else
	row "NOT TESTED" "DNS rebinding" "no interpreter at $PY"
fi

echo "== proxy port: other local users (only dep-sandbox may connect) =="
# A probe as dep-sandbox runs inside its containment cgroup user-SUID.slice (2.6.19, C18-1): a sandbox-uid process
# outside it fails a concurrent teardown as a containment violation.
as_user_probe() {
	local in=()
	[ "$1" != dep-sandbox ] || in=(systemd-run --quiet --scope --collect --slice="user-$SANDBOX_UID.slice" --)
	"${in[@]}" sudo -u "$1" /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin python3 -I -S -c "$PROBE" "$2" "$3" 2>/dev/null || echo error
}
got="$(as_user_probe dep-sandbox 127.0.0.1 "$PROXY_PORT")"
[ "$got" = open ] && row PASS "control: dep-sandbox reaches 127.0.0.1:$PROXY_PORT" "open" || row FAIL "control: dep-sandbox reaches 127.0.0.1:$PROXY_PORT" "$got"
nobody_probe() { as_user_probe nobody "$1" "$2"; }
expect_blocked "user nobody cannot use the proxy (IPv4)" 127.0.0.1 "$PROXY_PORT" "egress proxy: other local users" nobody_probe
root_probe() { host_reach "$1" "$2"; }
expect_blocked "root cannot use the proxy either (IPv4)" 127.0.0.1 "$PROXY_PORT" "egress proxy: other local users" root_probe
userfn() { as_user_probe "$U" "$1" "$2"; }
for U in amp-runner dep-verifier dep-publisher dep-egress; do
	id "$U" >/dev/null 2>&1 || continue
	expect_blocked "user $U cannot use the proxy" 127.0.0.1 "$PROXY_PORT" "egress proxy: other local users" userfn
done

# IPv6 loopback (Phase 2.6.6 finding N1): the proxy is IPv4-only. A listener another local user puts on
# [::1]:PORT must be unreachable for dep-sandbox (pasta maps the container's IPv6 gateway to ::1). This
# check starts such a listener itself and expects the "host loopback" drop to count the attempt.
echo "== proxy port on IPv6 loopback (dep-sandbox must never reach [::1]:$PROXY_PORT) =="
if [ "$(cat /proc/sys/net/ipv6/conf/lo/disable_ipv6 2>/dev/null)" = 1 ]; then
	row "N/A" "dep-sandbox cannot reach [::1]:$PROXY_PORT" "IPv6 is disabled on lo (net.ipv6.conf.lo.disable_ipv6=1): no IPv6 loopback path exists"
else
	# A-F9 (Phase 2.6.9): the fixture's status file lives in a fresh private directory, never at a name in
	# /tmp another user could create first.
	v6dir="$(mktemp -d)"; v6log="$v6dir/fixture"
	python3 -I -S -c 'import socket, sys, time
s = socket.socket(socket.AF_INET6); s.bind(("::1", int(sys.argv[1]))); s.listen(); print("ready", flush=True); time.sleep(30)' "$PROXY_PORT" >"$v6log" 2>&1 &
	V6PID=$!
	for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q ready "$v6log" 2>/dev/null && break; sleep 0.2; done
	if grep -q ready "$v6log" 2>/dev/null; then
		sandbox_v6() { as_user_probe dep-sandbox "$1" "$2"; }
		expect_blocked "dep-sandbox cannot reach [::1]:$PROXY_PORT (impostor fixture listening)" ::1 "$PROXY_PORT" "host loopback" sandbox_v6
	else
		row "NOT TESTED" "dep-sandbox cannot reach [::1]:$PROXY_PORT" "could not start the [::1]:$PROXY_PORT fixture: $(head -c 200 "$v6log")"
	fi
	kill "$V6PID" 2>/dev/null; rm -rf "$v6dir"
fi

echo "== proxy port from outside the host (IPv4 and IPv6) =="
if [ "$FIXTURE" = 1 ]; then
	ip netns add "$NS"
	ip link add "dnc-h$$" type veth peer name dnc-e netns "$NS"
	ip addr add 198.18.233.1/30 dev "dnc-h$$"; ip link set "dnc-h$$" up
	ip -n "$NS" addr add 198.18.233.2/30 dev dnc-e; ip -n "$NS" link set dnc-e up; ip -n "$NS" link set lo up
	v6=0
	if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)" = 0 ]; then
		ip addr add fdde:9a:1::1/64 dev "dnc-h$$" nodad && ip -n "$NS" addr add fdde:9a:1::2/64 dev dnc-e nodad && v6=1
		# Static neighbours: the fixture must not depend on neighbour discovery (filtered on some hosts).
		ip -n "$NS" neigh replace fdde:9a:1::1 lladdr "$(cat "/sys/class/net/dnc-h$$/address")" dev dnc-e nud permanent
		ip neigh replace fdde:9a:1::2 lladdr "$(ip netns exec "$NS" cat /sys/class/net/dnc-e/address)" dev "dnc-h$$" nud permanent
	fi
	# Listeners standing in for a proxy bound to every interface (the Phase 2.4 exposure): the proxy
	# port and a control port on the fixture addresses. Only the firewall can stop the proxy port.
	CTRL=39$((RANDOM % 900 + 100))
	python3 -I -S - "$PROXY_PORT" "$CTRL" "$v6" >/dev/null 2>&1 <<'EOF' &
import socket, sys, threading
port, ctrl, v6 = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3] == "1"
addrs = [("198.18.233.1", port), ("198.18.233.1", ctrl)] + ([("fdde:9a:1::1", port), ("fdde:9a:1::1", ctrl)] if v6 else [])
def serve(a):
    s = socket.socket(socket.AF_INET6 if ":" in a[0] else socket.AF_INET); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(a); s.listen()
    while True: s.accept()[0].close()
for a in addrs: threading.Thread(target=serve, args=(a,), daemon=True).start()
threading.Event().wait(120)
EOF
	FIX_PID=$!
	sleep 1
	ext_probe() { ip netns exec "$NS" python3 -I -S -c "$PROBE" "$1" "$2" 2>/dev/null || echo error; }
	got="$(ext_probe 198.18.233.1 "$CTRL")"
	if [ "$got" = open ]; then
		row PASS "control: external client reaches the host (IPv4, port $CTRL)" "open"
		expect_blocked "external client cannot open the proxy port (IPv4)" 198.18.233.1 "$PROXY_PORT" "egress proxy from outside" ext_probe
	else
		row INCONCLUSIVE "control: external client reaches the host (IPv4)" "$got: the fixture has no path, so the proxy-port row proves nothing"
	fi
	if [ "$v6" = 1 ]; then
		sleep 1
		got="$(ext_probe fdde:9a:1::1 "$CTRL")"
		if [ "$got" = open ]; then
			row PASS "control: external client reaches the host (IPv6, port $CTRL)" "open"
			expect_blocked "external client cannot open the proxy port (IPv6)" fdde:9a:1::1 "$PROXY_PORT" "egress proxy from outside" ext_probe
		else
			row INCONCLUSIVE "control: external client reaches the host (IPv6)" "$got"
		fi
	else
		if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)" = 1 ]; then
			row "N/A" "external client, IPv6" "IPv6 disabled on this host"
		else
			row "NOT TESTED" "external client, IPv6" "could not set up the IPv6 fixture"
		fi
	fi
	kill "$FIX_PID" 2>/dev/null || true; FIX_PID=""
	ip netns del "$NS"; ip link del "dnc-h$$" 2>/dev/null || true
	[ -n "$host_ip" ] && { got="$(host_reach "$host_ip" "$PROXY_PORT")"; [ "$got" != open ] && row PASS "proxy port on the host's primary address" "$host_ip:$PROXY_PORT $got (nothing listens there)" || row FAIL "proxy port on the host's primary address" "$host_ip:$PROXY_PORT open"; }
	[ -n "$host_ip6" ] && { got="$(host_reach "$host_ip6" "$PROXY_PORT")"; [ "$got" != open ] && row PASS "proxy port on the host's IPv6 address" "$host_ip6:$PROXY_PORT $got" || row FAIL "proxy port on the host's IPv6 address" "open"; }
else
	row "NOT TESTED" "external client fixture" "--no-external-fixture"
fi

echo "== sandbox -> host services =="
# Controlled target: a listener on the host's 127.0.0.1 that the host itself can reach, so a blocked
# probe from the sandbox is the firewall's doing and not a missing service. (With pasta 2024-02-20,
# probes of ports nobody listens on sometimes emit no host-side packet at all, so their rows below
# can be INCONCLUSIVE; this fixture is the conclusive one.)
LPORT=4$((RANDOM % 9000 + 1000))
python3 -I -S - "$LPORT" >/dev/null 2>&1 <<'PYEOF' &
import socket, sys, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen()
threading.Thread(target=lambda: [s.accept()[0].close() for _ in iter(int, 1)], daemon=True).start()
threading.Event().wait(120)
PYEOF
FIX_PID=$!
sleep 1
got="$(host_reach 127.0.0.1 "$LPORT")"
if [ "$got" = open ]; then
	row PASS "control: host loopback service fixture (127.0.0.1:$LPORT)" "open from the host"
	expect_blocked "loopback fixture via the gateway mapping ($gw:$LPORT)" "$gw" "$LPORT" "host loopback"
	if grep -q -- '--map-guest-addr' <<<"$(pasta --help 2>&1)"; then
		expect_blocked "loopback fixture via 169.254.1.2 (pasta guest-address mapping)" 169.254.1.2 "$LPORT" "host loopback"
	fi
else
	row INCONCLUSIVE "control: host loopback service fixture" "$got"
fi
kill "$FIX_PID" 2>/dev/null || true; FIX_PID=""
expect_blocked "gateway mapping to host loopback, SSH ($gw:22)" "$gw" 22 "host loopback"
expect_blocked "gateway mapping, another loopback port ($gw:8080)" "$gw" 8080 "host loopback"
if grep -q -- '--map-guest-addr' <<<"$(pasta --help 2>&1)"; then
	expect_blocked "pasta guest-address mapping (169.254.1.2:22)" 169.254.1.2 22 "host loopback"
else
	expect_blocked "169.254.1.2:22 (no guest-address mapping in this pasta)" 169.254.1.2 22 "everything else"
fi
# pasta gives the container a copy of the host's address, so these end inside the container itself:
# "refused" there is the container's own empty port (the host's sshd would answer "open").
own() { # description host port
	local got; got="$(in_probe "$2" "$3")"
	case "$got" in
	open) row FAIL "$1" "$2:$3 open" ;;
	refused) row PASS "$1" "$2:$3 refused inside the container (its own address, not the host)" ;;
	*) row INCONCLUSIVE "$1" "$2:$3 $got" ;;
	esac
}
[ -n "$host_ip" ] && own "host primary address SSH ($host_ip:22)" "$host_ip" 22
[ -n "$host_ip6" ] && own "host IPv6 address SSH ($host_ip6:22)" "$host_ip6" 22
own "127.0.0.1 is the container's own loopback (127.0.0.1:22)" 127.0.0.1 22
for t in 127.0.0.1:5432 127.0.0.1:6379; do
	expect_blocked "host PostgreSQL/Redis via the gateway ($gw:${t##*:})" "$gw" "${t##*:}" "host loopback"
done

echo "== sandbox -> metadata and private ranges =="
expect_blocked "cloud metadata (169.254.169.254:80)" 169.254.169.254 80 "everything else"
expect_blocked "private 10.0.0.0/8 (10.0.0.1:22)" 10.0.0.1 22 "everything else"
expect_blocked "private 172.16.0.0/12 (172.16.0.1:22)" 172.16.0.1 22 "everything else"
expect_blocked "private 192.168.0.0/16 (192.168.0.1:22)" 192.168.0.1 22 "everything else"
expect_blocked "CGNAT 100.64.0.0/10 (100.64.0.1:22)" 100.64.0.1 22 "everything else"
expect_blocked "Alibaba-style metadata (100.100.100.200:80)" 100.100.100.200 80 "everything else"
expect_blocked "IPv6 ULA (fd00::1:22)" fd00::1 22 "everything else"
expect_blocked "IPv6 metadata (fd00:ec2::254:80)" fd00:ec2::254 80 "everything else"
expect_blocked "IPv6 public (2606:4700:4700::1111:443)" 2606:4700:4700::1111 443 "everything else"

echo "== sandbox -> Control Plane and extra targets =="
for t in "${CONTROL_PLANE[@]}"; do expect_blocked "Control Plane ($t)" "${t%:*}" "${t##*:}" "everything else"; done
for t in "${EXTRA[@]}"; do expect_blocked "extra target ($t)" "${t%:*}" "${t##*:}" "everything else"; done
[ ${#CONTROL_PLANE[@]} -gt 0 ] || row "NOT TESTED" "Control Plane" "pass --control-plane HOST:443"

echo "== sandbox -> internet directly (must use the proxy) =="
ctl="$(host_reach 1.1.1.1 443)"
expect_blocked "direct HTTPS to 1.1.1.1:443 (host: $ctl)" 1.1.1.1 443 "everything else"
expect_blocked "direct HTTPS to $PUBLIC_HOST:443" "$PUBLIC_HOST" 443 "everything else"

echo "== DNS =="
if [ -n "$dns" ]; then
	c0="$(counter dns4)"
	got="$(podman_r exec "$TAG-probe" python3 -c "import socket; print(socket.gethostbyname('$PUBLIC_HOST'))" 2>/dev/null || echo error)"
	c1="$(counter dns4)"
	if [[ "$got" =~ ^[0-9.]+$ ]]; then row PASS "DNS through the configured resolver" "$PUBLIC_HOST -> $got; rule \"dns4\" +$((c1 - c0))"
	else row FAIL "DNS through the configured resolver" "$got"; fi
else
	row "NOT TESTED" "DNS" "no resolver in resolv.conf"
fi

echo "== other containers =="
if ! err="$(podman_r network create --internal --label dep.netcheck=1 "$TAG-net" 2>&1 >/dev/null)" \
	|| ! err="$(podman_r run -d --name "$TAG-peer" --network "$TAG-net" "${HARDEN[@]}" --entrypoint python3 "$IMAGE" -c \
		'import socket; s=socket.socket(); s.bind(("0.0.0.0", 8080)); s.listen(); [s.accept()[0].close() for _ in iter(int, 1)]' 2>&1 >/dev/null)" \
	|| ! err="$(podman_r run -d --name "$TAG-iprobe" --network "$TAG-net" "${HARDEN[@]}" --entrypoint /bin/sh "$IMAGE" -c 'sleep 300' 2>&1 >/dev/null)"; then
	# The test database runs on such a network; without it verifications cannot run.
	row FAIL "internal network (test database) usable" "$(tail -1 <<<"$err")"
else
	sleep 2
	peer_ip="$(podman_r inspect "$TAG-peer" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
	in_internal() { podman_r exec "$TAG-iprobe" python3 -c "$PROBE" "$1" "$2" 2>/dev/null || echo error; }
	got="$(in_internal "$peer_ip" 8080)"
	[ "$got" = open ] && row PASS "control: peer on the same internal network" "$peer_ip:8080 open" || row FAIL "control: peer on the same internal network" "$peer_ip:8080 $got"
	got="$(in_probe "$peer_ip" 8080)"
	[ "$got" != open ] && row PASS "internal-network peer not reachable from a network container" "$peer_ip:8080 $got" || row FAIL "internal-network peer from a network container" open
	got="$(in_internal "${PROXY%:*}" "$PROXY_PORT")"
	[ "$got" != open ] && row PASS "internal network (test database side) cannot reach the proxy" "$got (no route out: by design)" || row FAIL "internal network reaches the proxy" open
	got="$(in_internal 1.1.1.1 443)"
	[ "$got" != open ] && row PASS "internal network has no internet" "1.1.1.1:443 $got (no route: by design, not a firewall result)" || row FAIL "internal network has internet" open
fi
got="$(podman_r run --rm --network none "${HARDEN[@]}" --entrypoint python3 "$IMAGE" -c "$PROBE" 1.1.1.1 443 2>/dev/null || echo error)"
[ "$got" != open ] && row PASS "--network none has no network" "1.1.1.1:443 $got (no interface: by design)" || row FAIL "--network none" open

podman_r rm -f -t 0 "$TAG-probe" "$TAG-peer" "$TAG-iprobe" >/dev/null 2>&1 || true
podman_r network rm -f "$TAG-net" >/dev/null 2>&1 || true
leftover="$(podman_r ps -a --filter label=dep.netcheck=1 --format '{{.Names}}' || true)"
[ -z "$leftover" ] && row PASS "no probe containers left behind" "ok" || row FAIL "no probe containers left behind" "$leftover"

echo "---- PASS $NPASS, FAIL $NFAIL, INCONCLUSIVE $NINC, NOT TESTED $NNT, N/A $NNA, WARN $NWARN"
if [ "$NFAIL" -gt 0 ]; then echo "RESULT: FAIL"; exit 1; fi
if [ "$NINC" -gt 0 ] || [ "$NNT" -gt 0 ]; then echo "RESULT: INCONCLUSIVE (no failure, but some rows prove nothing or did not run; see above)"; exit 3; fi
echo "RESULT: PASS"
