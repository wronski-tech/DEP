#!/usr/bin/env bash
# Installs the DEP verifier and publisher next to the Amp runner on the runner host (Ubuntu 24.04).
# Run as root after infrastructure/runner/install-runner.sh; idempotent. Not executed on any server yet.
#
#   sudo ./install-verifier.sh --dep-checkout /opt/dep
#
# Users and what each may touch (docs/security.md, "Runner host"):
#   amp-runner    the Amp agent. Workspace /srv/amp-workspaces/photonics. Upstream read-only key. No push key.
#   dep-verifier  tests commits in rootless Podman containers. Reads the agent workspace (group amp-runner,
#                 only through a read-only container mount), its own read-only upstream key, its DEP
#                 verifier token. Writes /var/lib/dep-verifier and /srv/dep-verified.
#   dep-publisher pushes verified commits. The only fork write key, its DEP publisher token. Reads
#                 /srv/dep-verified (group dep-publisher). Runs no repository code.
set -euo pipefail

DEP_CHECKOUT=""
while [ $# -gt 0 ]; do
	case "$1" in
	--dep-checkout) DEP_CHECKOUT="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ -n "$DEP_CHECKOUT" ] && [ -f "$DEP_CHECKOUT/apps/api/pyproject.toml" ] || { echo "--dep-checkout must point to a DEP checkout" >&2; exit 2; }
id amp-runner >/dev/null 2>&1 || { echo "install the Amp runner first (install-runner.sh)" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
VERIFIED=/srv/dep-verified

# 1. System users. dep-verifier joins amp-runner (read the workspace); nobody joins dep-publisher but
#    the publisher itself, and the verified directory is the only thing shared with it.
for user in dep-verifier dep-publisher; do
	id "$user" >/dev/null 2>&1 || useradd --system --create-home --home-dir "/var/lib/$user" --shell /usr/sbin/nologin "$user"
	chmod 0700 "/var/lib/$user"
done
usermod -aG amp-runner dep-verifier
for pair in "amp-runner:dep-verifier" "amp-runner:dep-publisher" "dep-verifier:dep-publisher" "dep-publisher:amp-runner" "dep-publisher:dep-verifier"; do
	user="${pair%%:*}" group="${pair##*:}"
	if id -nG "$user" | tr ' ' '\n' | grep -qx "$group"; then
		echo "refusing: $user must not be in group $group" >&2; exit 1
	fi
done
for user in dep-verifier dep-publisher; do
	for group in sudo admin wheel docker; do
		if id -nG "$user" | tr ' ' '\n' | grep -qx "$group"; then
			echo "refusing: $user is in privileged group $group" >&2; exit 1
		fi
	done
	if [ -n "$(find /etc/sudoers /etc/sudoers.d -type f -exec grep -l "^[^#]*\b$user\b" {} + 2>/dev/null)" ]; then
		echo "refusing: sudoers mentions $user" >&2; exit 1
	fi
done

# 2. Directories.
install -d -o dep-verifier -g dep-verifier -m 0700 /var/lib/dep-verifier/work /var/lib/dep-verifier/.ssh
install -d -o dep-verifier -g dep-publisher -m 2750 "$VERIFIED"
install -d -o dep-publisher -g dep-publisher -m 0700 /var/lib/dep-publisher/work /var/lib/dep-publisher/.ssh

# 3. Keys: a second read-only upstream deploy key for the verifier, and the fork write key, which only the
#    publisher can read. A fork key left in the runner's home by an older install is removed.
rm -f /var/lib/amp-runner/.ssh/photonics_fork_rw /var/lib/amp-runner/.ssh/photonics_fork_rw.pub
[ -f /var/lib/dep-verifier/.ssh/upstream_ro ] || sudo -u dep-verifier ssh-keygen -q -t ed25519 -N "" -C "dep-verifier upstream read-only" -f /var/lib/dep-verifier/.ssh/upstream_ro
[ -f /var/lib/dep-publisher/.ssh/fork_rw ] || sudo -u dep-publisher ssh-keygen -q -t ed25519 -N "" -C "dep-publisher fork write" -f /var/lib/dep-publisher/.ssh/fork_rw
hosts="$(curl -fsSL https://api.github.com/meta | python3 -c 'import json,sys; [print("github.com", k) for k in json.load(sys.stdin)["ssh_keys"]]')"
for user in dep-verifier dep-publisher; do
	printf '%s\n' "$hosts" >"/var/lib/$user/.ssh/known_hosts"
	chown "$user:$user" "/var/lib/$user/.ssh/known_hosts"
	chmod 0644 "/var/lib/$user/.ssh/known_hosts"
done

# 4. Rootless Podman for dep-verifier: subordinate IDs, a lingering user manager (cgroup delegation),
#    and the sandbox image. Containers then run inside dep-verifier's user namespace, never as root.
apt-get install -y --no-install-recommends podman uidmap passt fuse-overlayfs >/dev/null
grep -q '^dep-verifier:' /etc/subuid || usermod --add-subuids 300000-365535 --add-subgids 300000-365535 dep-verifier
loginctl enable-linger dep-verifier
VUID="$(id -u dep-verifier)"
for _ in $(seq 30); do [ -d "/run/user/$VUID" ] && break; sleep 1; done
as_verifier() { sudo -u dep-verifier -H env XDG_RUNTIME_DIR="/run/user/$VUID" "$@"; }
controllers="$(cat "/sys/fs/cgroup/user.slice/user-$VUID.slice/user@$VUID.service/cgroup.controllers" 2>/dev/null || true)"
for c in cpu memory pids; do
	case " $controllers " in *" $c "*) ;; *) echo "WARNING: cgroup controller $c is not delegated to dep-verifier; sandbox limits would not apply" >&2 ;; esac
done
as_verifier podman build --pull -t dep-sandbox-photonics:1 -f "$HERE/sandbox.Dockerfile" "$HERE"
as_verifier podman pull docker.io/pgvector/pgvector:pg16

# 5. DEP code, owned by root and read-only for the services.
(cd "$DEP_CHECKOUT/apps/api" && uv sync --frozen --no-dev)

# 6. Environment files, filled in manually (tokens from the API's DEP_VERIFIER_TOKEN / DEP_PUBLISHER_TOKEN).
install -d -m 0750 -g dep-verifier /etc/dep-verifier
install -d -m 0750 -g dep-publisher /etc/dep-publisher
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
DEP_VERIFIER_WORK_DIR=/var/lib/dep-verifier/work
DEP_VERIFIER_VERIFIED_DIR=$VERIFIED
DEP_VERIFIER_RUNTIME=podman
DEP_VERIFIER_SANDBOX_IMAGE=localhost/dep-sandbox-photonics:1
DEP_VERIFIER_EXPORT_GROUP=keep-groups
DEP_VERIFIER_DB_IMAGE=docker.io/pgvector/pgvector:pg16
DEP_VERIFIER_DB_NAME=photonics_test
DEP_VERIFIER_DB_URL_SCHEME=postgresql+psycopg
DEP_VERIFIER_DB_ENV_VARS=["DATABASE_URL","TEST_DATABASE_URL"]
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

# 7. systemd units (enabled, not started).
sed "s|@DEP_CHECKOUT@|$DEP_CHECKOUT|g; s|@VUID@|$VUID|g" "$HERE/dep-verifier.service" >/etc/systemd/system/dep-verifier.service
sed "s|@DEP_CHECKOUT@|$DEP_CHECKOUT|g" "$HERE/dep-publisher.service" >/etc/systemd/system/dep-publisher.service
systemctl daemon-reload
systemctl enable dep-verifier.service dep-publisher.service

echo
echo "Add to wronski-tech/photonics (Settings > Deploy keys) WITHOUT write access (verifier):"
cat /var/lib/dep-verifier/.ssh/upstream_ro.pub
echo
echo "Add to the dedicated fork (Settings > Deploy keys) WITH write access (publisher):"
cat /var/lib/dep-publisher/.ssh/fork_rw.pub
echo
echo "Next: fill the tokens and fork settings in /etc/dep-verifier/verifier.env and /etc/dep-publisher/publisher.env,"
echo "block sandbox egress to private and link-local ranges (docs/runbook.md), then start both services."
