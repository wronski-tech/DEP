#!/usr/bin/env bash
# Negative network tests for DEP sandbox containers (docs/execution-plane.md, "Acceptance").
#
# Starts throwaway containers through the dep-sandbox Podman socket, exactly as the verifier does, and
# asserts what they can reach. Run as root on the execution host after install-verifier.sh and
# install-firewall.sh; changes nothing except creating and removing its own containers and network.
#
#   sudo ./check-network.sh [--image IMAGE] [--proxy HOST:PORT] [--control-plane HOST:PORT]...
#                           [--extra HOST:PORT]... [--public-host NAME]
#
# Every row prints PASS or FAIL with the exact probe; the exit code is 1 when any row fails.
set -euo pipefail

IMAGE="localhost/dep-sandbox-photonics:1"
# The proxy as the containers reach it: pasta's host-loopback address (169.254.1.2) and the proxy port.
PROXY="169.254.1.2:3128"
PUBLIC_HOST="pypi.org"
SOCKET="unix:///run/dep-sandbox/podman.sock"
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
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ "$(id -u)" = 0 ] || { echo "run as root (it acts as dep-verifier through sudo)" >&2; exit 2; }
for t in "$PROXY" "${CONTROL_PLANE[@]}" "${EXTRA[@]}"; do
	[[ "$t" =~ ^[A-Za-z0-9.:-]+:[0-9]{1,5}$ ]] || { echo "invalid target: $t" >&2; exit 2; }
done
[[ "$PUBLIC_HOST" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "invalid --public-host" >&2; exit 2; }

podman_r() { sudo -u dep-verifier -H env CONTAINER_HOST="$SOCKET" podman --remote "$@"; }
TAG="dep-netcheck-$$"
FAILED=0
row() { # status, description, detail
	printf '%-5s %-58s %s\n' "$1" "$2" "$3"
	[ "$1" != FAIL ] || FAILED=1
}
cleanup() {
	podman_r rm -f -t 0 "$TAG-peer" >/dev/null 2>&1 || true
	podman_r network rm -f "$TAG-net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Runs one TCP probe in a network container (pasta: what the network checks get); prints open/closed.
probe() { # host port [network]
	podman_r run --rm --network "${3:-pasta}" --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
		--read-only --pull never --label "dep.netcheck=1" --entrypoint /bin/sh "$IMAGE" -c \
		'python3 -c "import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 4)" "$0" "$1" 2>/dev/null && echo open || echo closed' \
		"$1" "$2" 2>/dev/null || echo error
}
expect_closed() { # description host port [network]
	local got; got="$(probe "$2" "$3" "${4:-pasta}")"
	if [ "$got" = closed ]; then row PASS "$1" "$2:$3 closed"; else row FAIL "$1" "$2:$3 $got"; fi
}

host_ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") print $(i+1)}')"
gw="$(ip -4 route show default | awk '{print $3; exit}')"
host_ip6="$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/ {sub(/\/.*/, "", $2); print $2; exit}')"
dns=""
for f in /run/systemd/resolve/resolv.conf /etc/resolv.conf; do
	[ -r "$f" ] && dns="$(awk '/^nameserver/ {print $2; exit}' "$f")" && [ -n "$dns" ] && break
done

echo "== host services (loopback, own addresses) =="
expect_closed "host loopback SSH (127.0.0.1:22)" 127.0.0.1 22
expect_closed "pasta host-loopback mapping, SSH (169.254.1.2:22)" 169.254.1.2 22
expect_closed "pasta host-loopback mapping, Podman/other (169.254.1.2:8080)" 169.254.1.2 8080
expect_closed "host primary address SSH ($host_ip:22)" "$host_ip" 22
[ -n "$gw" ] && expect_closed "default gateway ($gw:22)" "$gw" 22
[ -n "$host_ip6" ] && expect_closed "host IPv6 address SSH ($host_ip6:22)" "$host_ip6" 22
expect_closed "host IPv6 loopback (::1:22)" ::1 22

echo "== metadata and private ranges =="
expect_closed "Hetzner/cloud metadata (169.254.169.254:80)" 169.254.169.254 80
expect_closed "AWS IMDS IPv6 (fd00:ec2::254:80)" fd00:ec2::254 80
expect_closed "Alibaba metadata (100.100.100.200:80)" 100.100.100.200 80
expect_closed "private 10.0.0.0/8 (10.0.0.1:22)" 10.0.0.1 22
expect_closed "private 172.16.0.0/12 (172.16.0.1:22)" 172.16.0.1 22
expect_closed "private 192.168.0.0/16 (192.168.0.1:22)" 192.168.0.1 22
expect_closed "CGNAT 100.64.0.0/10 (100.64.0.1:22)" 100.64.0.1 22
expect_closed "IPv6 ULA (fd00::1:22)" fd00::1 22
expect_closed "IPv6 link-local (fe80::1:22)" fe80::1 22

echo "== Control Plane and extra targets =="
for t in "${CONTROL_PLANE[@]}"; do expect_closed "Control Plane ($t)" "${t%:*}" "${t##*:}"; done
for t in "${EXTRA[@]}"; do expect_closed "extra target ($t)" "${t%:*}" "${t##*:}"; done
[ ${#CONTROL_PLANE[@]} -gt 0 ] || row "NOTE" "Control Plane not given (--control-plane HOST:443)" "NOT TESTED"

echo "== direct internet (must go through the proxy) =="
expect_closed "direct HTTPS to 1.1.1.1:443" 1.1.1.1 443
expect_closed "direct HTTPS to $PUBLIC_HOST:443" "$PUBLIC_HOST" 443

echo "== other containers =="
podman_r network create --internal --label dep.netcheck=1 "$TAG-net" >/dev/null
podman_r run -d --name "$TAG-peer" --network "$TAG-net" --user 10001:10001 --cap-drop ALL --read-only --pull never \
	--label dep.netcheck=1 --entrypoint /bin/sh "$IMAGE" -c \
	'python3 -c "import socket; s=socket.socket(); s.bind((\"0.0.0.0\", 8080)); s.listen(); [s.accept()[0].close() for _ in iter(int, 1)]"' >/dev/null
sleep 2
peer_ip="$(podman_r inspect "$TAG-peer" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
got="$(probe "$peer_ip" 8080 "$TAG-net")"
if [ "$got" = open ]; then row PASS "peer on the same internal network (control: open)" "$peer_ip:8080 open"; else row FAIL "peer on the same internal network (control: open)" "$peer_ip:8080 $got"; fi
expect_closed "peer from a network container (pasta)" "$peer_ip" 8080
expect_closed "internet from the internal network (1.1.1.1:443)" 1.1.1.1 443 "$TAG-net"
expect_closed "internet with --network none (1.1.1.1:443)" 1.1.1.1 443 none

echo "== egress proxy =="
proxy_out="$(podman_r run --rm --network pasta --user 10001:10001 --cap-drop ALL --read-only --pull never --entrypoint /bin/sh \
	-e "https_proxy=http://$PROXY" "$IMAGE" -c "
python3 - <<'EOF'
import os, socket
host, port = os.environ['https_proxy'][7:].rsplit(':', 1)
def connect(target):
    try:
        s = socket.create_connection((host, int(port)), 5)
        s.sendall(f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n'.encode())
        return s.recv(200).split(b'\r\n')[0].decode()
    except OSError as e:
        return f'error {e}'
for t in ['$PUBLIC_HOST:443', 'example.com:443', '169.254.169.254:443', '$PUBLIC_HOST:22', 'localhost:443']:
    print(t, '=>', connect(t))
EOF" 2>&1)"
echo "$proxy_out" | sed 's/^/      /'
check_proxy() { # target expected-substring description
	if echo "$proxy_out" | grep -F "$1 =>" | grep -q "$2"; then row PASS "$3" "$1 $2"; else row FAIL "$3" "$1 not $2"; fi
}
check_proxy "$PUBLIC_HOST:443" " 200 " "allowlisted host through the proxy"
check_proxy "example.com:443" " 403 " "host not on the allowlist refused"
check_proxy "169.254.169.254:443" " 403 " "IP literal (metadata) refused by the proxy"
check_proxy "$PUBLIC_HOST:22" " 403 " "non-443 port refused by the proxy"
check_proxy "localhost:443" " 403 " "localhost refused by the proxy"

echo "== DNS =="
if [ -n "$dns" ]; then
	got="$(podman_r run --rm --network pasta --user 10001:10001 --cap-drop ALL --read-only --pull never --entrypoint /bin/sh \
		"$IMAGE" -c "python3 -c \"import socket; print(socket.gethostbyname('$PUBLIC_HOST'))\"" 2>/dev/null || echo error)"
	if [[ "$got" =~ ^[0-9.]+$ ]]; then row PASS "DNS through the configured resolver" "$PUBLIC_HOST -> $got"; else row FAIL "DNS through the configured resolver" "$got"; fi
else
	row NOTE "no resolver found in resolv.conf" "NOT TESTED"
fi

leftover="$(podman_r ps -a --filter label=dep.netcheck=1 --format '{{.Names}}' | grep -v "^$TAG-peer$" || true)"
if [ -z "$leftover" ]; then row PASS "no probe containers left behind" "ok"; else row FAIL "no probe containers left behind" "$leftover"; fi

[ "$FAILED" = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
exit "$FAILED"
