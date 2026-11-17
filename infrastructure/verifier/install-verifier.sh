#!/usr/bin/env bash
# Installs the DEP verifier, publisher, sandbox runtime and egress proxy next to the Amp runner on the
# execution host (Ubuntu 24.04). Run as root after infrastructure/runner/install-runner.sh and
# infrastructure/security/setup-sandbox-fs.sh; idempotent. Not executed on any real server yet.
#
#   sudo ./install-verifier.sh --dep-checkout /opt/dep
#
# Users (docs/execution-plane.md, "Roles"):
#   amp-runner    the Amp agent. Workspace /srv/amp-workspaces/photonics. Upstream read-only key. No push key.
#   dep-verifier  trusted verification service. Its own read-only upstream key and DEP verifier token.
#                 Starts containers only through dep-sandbox's Podman socket. Writes /srv/dep-sandbox/work
#                 and /srv/dep-verified.
#   dep-sandbox   owns rootless Podman: every container runs in its user namespace. No credentials, no
#                 network beyond the egress proxy (nftables by UID). Reads the agent workspace only via
#                 a read-only bind mount (group amp-workspace, never amp-runner).
#   dep-egress    allowlisting HTTPS proxy, the only path from network checks to the internet.
#   dep-publisher pushes verified commits. The only fork write key, its DEP publisher token. Reads
#                 /srv/dep-verified. Runs no repository code.
#
# It refuses unsafe group memberships, never weakens existing settings and starts nothing: the services
# are enabled, and started by the admin after the preflight passes (docs/execution-plane.md).
set -euo pipefail

DEP_CHECKOUT=""
while [ $# -gt 0 ]; do
	case "$1" in
	--dep-checkout) DEP_CHECKOUT="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
fail() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root"
[ -n "$DEP_CHECKOUT" ] && [ -f "$DEP_CHECKOUT/apps/api/pyproject.toml" ] || fail "--dep-checkout must point to a DEP checkout"
[[ "$DEP_CHECKOUT" =~ ^/[A-Za-z0-9._/-]+$ ]] || fail "--dep-checkout must be an absolute path without special characters"
case "$DEP_CHECKOUT" in /home/*|/root/*) fail "--dep-checkout must not be under /home or /root (hidden by ProtectHome)" ;; esac
id amp-runner >/dev/null 2>&1 || fail "install the Amp runner first (install-runner.sh)"
HERE="$(cd "$(dirname "$0")" && pwd)"
SECURITY="$(cd "$HERE/../security" && pwd)"
VERIFIED=/srv/dep-verified
SANDBOX_FS=/srv/dep-sandbox
findmnt -rno FSTYPE,OPTIONS "$SANDBOX_FS" 2>/dev/null | grep -qE '^xfs .*(prjquota|pquota)' \
	|| fail "$SANDBOX_FS is not an XFS filesystem with project quotas; run infrastructure/security/setup-sandbox-fs.sh first"

# 1. System users.
for user in dep-verifier dep-publisher dep-sandbox; do
	id "$user" >/dev/null 2>&1 || useradd --system --create-home --home-dir "/var/lib/$user" --shell /usr/sbin/nologin "$user"
	chmod 0700 "/var/lib/$user"
done
id dep-egress >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin dep-egress
# dep-verifier: group dep-sandbox (owns the per-run directories the containers mount) and the Podman
# socket's group is dep-verifier. dep-sandbox: group amp-workspace (read-only access to the workspace
# tree, created by install-runner.sh), to export the agent's branch from a read-only bind mount.
getent group amp-workspace >/dev/null || fail "group amp-workspace missing; re-run install-runner.sh"
usermod -aG dep-sandbox dep-verifier
usermod -aG amp-workspace dep-sandbox
for user in dep-verifier dep-sandbox; do   # older installs used amp-runner, which can read runner.env
	if id -nG "$user" | tr ' ' '\n' | grep -qx amp-runner; then gpasswd -d "$user" amp-runner >/dev/null; fi
done
for pair in "amp-runner:dep-verifier" "amp-runner:dep-publisher" "amp-runner:dep-sandbox" "dep-verifier:dep-publisher" \
	"dep-verifier:amp-runner" "dep-verifier:amp-workspace" "dep-publisher:amp-runner" "dep-publisher:amp-workspace" \
	"dep-publisher:dep-verifier" "dep-publisher:dep-sandbox" "dep-sandbox:amp-runner" "dep-sandbox:dep-verifier" \
	"dep-sandbox:dep-publisher" "dep-egress:dep-sandbox" "dep-egress:dep-verifier" "dep-egress:amp-workspace"; do
	user="${pair%%:*}" group="${pair##*:}"
	if id -nG "$user" | tr ' ' '\n' | grep -qx "$group"; then fail "$user must not be in group $group"; fi
done
for user in dep-verifier dep-publisher dep-sandbox dep-egress; do
	for group in sudo admin wheel docker lxd adm; do
		if id -nG "$user" | tr ' ' '\n' | grep -qx "$group"; then fail "$user is in privileged group $group"; fi
	done
	if [ -n "$(find /etc/sudoers /etc/sudoers.d -type f -exec grep -l "^[^#]*\b$user\b" {} + 2>/dev/null)" ]; then
		fail "sudoers mentions $user"
	fi
done

# 2. Directories.
install -d -o dep-verifier -g dep-verifier -m 0700 /var/lib/dep-verifier/.ssh
install -d -o dep-verifier -g dep-publisher -m 2750 "$VERIFIED"
install -d -o dep-publisher -g dep-publisher -m 0700 /var/lib/dep-publisher/work /var/lib/dep-publisher/.ssh
install -d -o dep-verifier -g dep-sandbox -m 2750 "$SANDBOX_FS/work"
install -d -o dep-sandbox -g dep-sandbox -m 0700 "$SANDBOX_FS/storage"

# 3. Keys: a second read-only upstream deploy key for the verifier, and the fork write key, which only the
#    publisher can read. A fork key left in the runner's home by an older install is removed.
rm -f /var/lib/amp-runner/.ssh/photonics_fork_rw /var/lib/amp-runner/.ssh/photonics_fork_rw.pub
[ -f /var/lib/dep-verifier/.ssh/upstream_ro ] || sudo -u dep-verifier ssh-keygen -q -t ed25519 -N "" -C "dep-verifier upstream read-only" -f /var/lib/dep-verifier/.ssh/upstream_ro
[ -f /var/lib/dep-publisher/.ssh/fork_rw ] || sudo -u dep-publisher ssh-keygen -q -t ed25519 -N "" -C "dep-publisher fork write" -f /var/lib/dep-publisher/.ssh/fork_rw
hosts="$(curl -fsSL https://api.github.com/meta | python3 -c 'import json,sys; [print("github.com", k) for k in json.load(sys.stdin)["ssh_keys"]]')"
[ -n "$hosts" ] || fail "could not fetch GitHub's SSH host keys"
for user in dep-verifier dep-publisher; do
	printf '%s\n' "$hosts" >"/var/lib/$user/.ssh/known_hosts"
	chown "$user:$user" "/var/lib/$user/.ssh/known_hosts"
	chmod 0644 "/var/lib/$user/.ssh/known_hosts"
done

# 4. Rootless Podman for dep-sandbox: packages, subordinate IDs (a range no other user has), a lingering
#    user manager with delegated cgroup controllers, its configuration, and the API socket.
apt-get install -y --no-install-recommends podman crun uidmap passt fuse-overlayfs nftables xfsprogs >/dev/null
if ! grep -q '^dep-sandbox:' /etc/subuid; then
	grep -qE '^[^:]+:400000:' /etc/subuid /etc/subgid && fail "subordinate range 400000-465535 is taken; edit this script"
	usermod --add-subuids 400000-465535 --add-subgids 400000-465535 dep-sandbox
fi
loginctl enable-linger dep-sandbox
SUID="$(id -u dep-sandbox)"
for _ in $(seq 30); do [ -d "/run/user/$SUID" ] && break; sleep 1; done
[ -d "/run/user/$SUID" ] || fail "user manager of dep-sandbox did not start"
controllers="$(cat "/sys/fs/cgroup/user.slice/user-$SUID.slice/user@$SUID.service/cgroup.controllers" 2>/dev/null || true)"
for c in cpu memory pids; do
	case " $controllers " in *" $c "*) ;; *) fail "cgroup controller $c is not delegated to dep-sandbox; sandbox limits would not apply (docs/execution-plane.md, cgroups)" ;; esac
done
[ "$(stat -c %a /dev/net/tun)" = 666 ] || fail "/dev/net/tun is not 0666; pasta (rootless networking) needs it"
cfg=/var/lib/dep-sandbox/.config
install -d -o dep-sandbox -g dep-sandbox -m 0755 "$cfg" "$cfg/containers" "$cfg/systemd" "$cfg/systemd/user"
install -o dep-sandbox -g dep-sandbox -m 0644 "$HERE/sandbox-user/containers.conf" "$cfg/containers/containers.conf"
sed "s|@SUID@|$SUID|g" "$HERE/sandbox-user/storage.conf" >"$cfg/containers/storage.conf"
chown dep-sandbox:dep-sandbox "$cfg/containers/storage.conf"
install -o dep-sandbox -g dep-sandbox -m 0644 "$HERE/sandbox-user/dep-podman.socket" "$HERE/sandbox-user/dep-podman.service" "$cfg/systemd/user/"
install -d -o dep-sandbox -g dep-verifier -m 2750 /run/dep-sandbox
cat >/etc/tmpfiles.d/dep-sandbox.conf <<'EOF'
# Socket directory of dep-sandbox's Podman API (install-verifier.sh); only dep-verifier may connect.
d /run/dep-sandbox 2750 dep-sandbox dep-verifier -
EOF
as_sandbox() { sudo -u dep-sandbox -H env XDG_RUNTIME_DIR="/run/user/$SUID" "$@"; }
systemctl --user -M dep-sandbox@ daemon-reload
systemctl --user -M dep-sandbox@ enable --now dep-podman.socket
as_sandbox podman system migrate >/dev/null 2>&1 || true
[ "$(as_sandbox podman info --format '{{.Store.GraphRoot}}')" = "$SANDBOX_FS/storage" ] || fail "Podman storage of dep-sandbox is not on $SANDBOX_FS/storage"
# Images are fetched by dep-sandbox, whose network the sandbox firewall (step 9) restricts to the
# egress proxy. So they are built and pulled only while the firewall is not active yet; later image
# updates: see docs/execution-plane.md, "Updating images" (rollback-firewall.sh, rebuild, install).
if nft list table inet dep_sandbox >/dev/null 2>&1; then
	for image in localhost/dep-sandbox-photonics:1 docker.io/pgvector/pgvector:pg16; do
		as_sandbox podman image exists "$image" || fail "image $image is missing and the sandbox firewall blocks fetching it (docs/execution-plane.md, Updating images)"
	done
	echo "sandbox firewall active: keeping the existing images"
else
	as_sandbox podman build --pull -t dep-sandbox-photonics:1 -f "$HERE/sandbox.Dockerfile" "$HERE"
	as_sandbox podman pull docker.io/pgvector/pgvector:pg16
fi

# 5. Seccomp profile for every sandbox container (docs/execution-plane.md, "Seccomp").
install -d -m 0755 /etc/dep-verifier
install -m 0644 "$SECURITY/seccomp/dep-sandbox.json" /etc/dep-verifier/seccomp.json

# 6. DEP code, owned by root and read-only for the services.
(cd "$DEP_CHECKOUT/apps/api" && uv sync --frozen --no-dev)

# 7. Egress proxy: allowlist and settings (root-owned, world-readable: no secrets).
install -d -m 0755 /etc/dep-egress
[ -f /etc/dep-egress/allowlist ] || install -m 0644 "$SECURITY/egress-allowlist.photonics" /etc/dep-egress/allowlist
[ -f /etc/dep-egress/egress.env ] || cat >/etc/dep-egress/egress.env <<'EOF'
# The proxy must listen where pasta delivers container connections to 169.254.1.2 (the host's own
# address on the loopback interface); 0.0.0.0 with the host firewall closing the port to the outside.
DEP_EGRESS_LISTEN_HOST=0.0.0.0
DEP_EGRESS_LISTEN_PORT=3128
DEP_EGRESS_ALLOWLIST_FILE=/etc/dep-egress/allowlist
# Additionally refused networks, as a JSON list, for example the Control Plane's public address:
# DEP_EGRESS_DENY_NETWORKS=["203.0.113.10/32"]
EOF

# 8. Environment files, filled in manually (tokens from the API's DEP_VERIFIER_TOKEN / DEP_PUBLISHER_TOKEN).
install -d -m 0750 -g dep-verifier /etc/dep-verifier
install -d -m 0750 -g dep-publisher /etc/dep-publisher
chmod 0755 /etc/dep-verifier   # the seccomp profile must be readable by dep-sandbox; verifier.env stays 0640
if [ ! -f /etc/dep-verifier/verifier.env ]; then
	install -m 0640 -g dep-verifier /dev/null /etc/dep-verifier/verifier.env
	cat >/etc/dep-verifier/verifier.env <<EOF
DEP_VERIFIER_API_URL=https://dep.lab.wronski.tech
# DEP_VERIFIER_TOKEN=...   (same value as DEP_VERIFIER_TOKEN on the API)
DEP_VERIFIER_PROJECT=photonics
DEP_VERIFIER_REPOSITORY=wronski-tech/photonics
DEP_VERIFIER_DEFAULT_BRANCH=main
DEP_VERIFIER_UPSTREAM_URL=git@github.com:wronski-tech/photonics.git
DEP_VERIFIER_SSH_KEY=/var/lib/dep-verifier/.ssh/upstream_ro
DEP_VERIFIER_KNOWN_HOSTS=/var/lib/dep-verifier/.ssh/known_hosts
DEP_VERIFIER_AGENT_WORKSPACE=/srv/amp-workspaces/photonics
DEP_VERIFIER_WORK_DIR=$SANDBOX_FS/work
DEP_VERIFIER_WORK_QUOTA_MAX_MB=$(( $(df --output=size -m "$SANDBOX_FS/work" | tail -1) + 1 ))
DEP_VERIFIER_MIN_FREE_MB=4096
DEP_VERIFIER_VERIFIED_DIR=$VERIFIED
DEP_VERIFIER_RUNTIME=podman
DEP_VERIFIER_CONTAINER_HOST=unix:///run/dep-sandbox/podman.sock
DEP_VERIFIER_SECCOMP_PROFILE=/etc/dep-verifier/seccomp.json
DEP_VERIFIER_SANDBOX_IMAGE=localhost/dep-sandbox-photonics:1
DEP_VERIFIER_EXPORT_GROUP=keep-groups
DEP_VERIFIER_NETWORK_MODE=pasta
DEP_VERIFIER_EGRESS_PROXY=http://169.254.1.2:3128
# Must be unreachable from a network container before any network check runs (fail closed).
# Add the Control Plane, for example "CONTROL_PLANE_IP:443".
DEP_VERIFIER_EGRESS_CANARIES=["169.254.169.254:80","169.254.1.2:22","1.1.1.1:443","10.0.0.1:22","192.168.0.1:22"]
DEP_VERIFIER_DB_IMAGE=docker.io/pgvector/pgvector:pg16
DEP_VERIFIER_DB_NAME=photonics_test
DEP_VERIFIER_DB_URL_SCHEME=postgresql+psycopg
DEP_VERIFIER_DB_ENV_VARS=["DATABASE_URL","TEST_DATABASE_URL"]
DEP_VERIFIER_DB_LOG_DRIVER=k8s-file
EOF
fi
if [ ! -f /etc/dep-publisher/publisher.env ]; then
	install -m 0640 -g dep-publisher /dev/null /etc/dep-publisher/publisher.env
	cat >/etc/dep-publisher/publisher.env <<EOF
DEP_PUBLISHER_API_URL=https://dep.lab.wronski.tech
# DEP_PUBLISHER_TOKEN=...  (same value as DEP_PUBLISHER_TOKEN on the API)
DEP_PUBLISHER_PROJECT=photonics
DEP_PUBLISHER_REPOSITORY=wronski-tech/photonics
# DEP_PUBLISHER_FORK_REPOSITORY=FORK_OWNER/photonics
# DEP_PUBLISHER_FORK_PUSH_URL=git@github.com:FORK_OWNER/photonics.git
DEP_PUBLISHER_SSH_KEY=/var/lib/dep-publisher/.ssh/fork_rw
DEP_PUBLISHER_KNOWN_HOSTS=/var/lib/dep-publisher/.ssh/known_hosts
DEP_PUBLISHER_VERIFIED_DIR=$VERIFIED
DEP_PUBLISHER_WORK_DIR=/var/lib/dep-publisher/work
EOF
fi

# 9. Sandbox egress firewall (table inet dep_sandbox only; the verifier unit requires it). Validated,
#    backed up and activated by install-firewall.sh; it changes nothing when already current.
"$SECURITY/nftables/install-firewall.sh" --apply --yes

# 10. systemd units (enabled, not started).
for unit in dep-verifier dep-publisher dep-egress; do
	sed "s|@DEP_CHECKOUT@|$DEP_CHECKOUT|g; s|@SUID@|$SUID|g" "$HERE/$unit.service" >"/etc/systemd/system/$unit.service"
done
systemctl daemon-reload
for unit in dep-verifier dep-publisher dep-egress; do
	systemd-analyze verify "/etc/systemd/system/$unit.service" || fail "$unit.service does not verify"
done
systemctl enable dep-verifier.service dep-publisher.service dep-egress.service

echo
echo "Add to wronski-tech/photonics (Settings > Deploy keys) WITHOUT write access (verifier):"
cat /var/lib/dep-verifier/.ssh/upstream_ro.pub
echo
echo "Add to the dedicated fork (Settings > Deploy keys) WITH write access (publisher):"
cat /var/lib/dep-publisher/.ssh/fork_rw.pub
echo
echo "Next (docs/execution-plane.md): fill the tokens and fork settings in /etc/dep-verifier/verifier.env and"
echo "/etc/dep-publisher/publisher.env, start dep-egress, then check-host.sh, check-sandbox.sh and"
echo "check-network.sh must pass before"
echo "starting dep-verifier and dep-publisher."
