#!/bin/bash
# Installs the DEP Amp runner for the Photonics pilot on hetzner-cx23-helsinki (Ubuntu 24.04).
# Run as root; idempotent. The agent only reads the upstream and commits locally (docs/architecture.md):
#   - the upstream repository is cloned and fetched with a READ-ONLY deploy key;
#   - the runner has no write key at all and its push URL is disabled; the DEP verifier tests each
#     commit and the DEP publisher (infrastructure/verifier/install-verifier.sh) pushes it to the fork.
#
#   sudo ./install-runner.sh                                                   # user, workspace, Amp CLI, key, unit
#   sudo ./install-runner.sh --clone git@github-photonics-upstream:wronski-tech/photonics.git   # after adding the key
#
# It does not start the runner; see docs/pilot-photonics.md and docs/runbook.md for the manual steps.
set -euo pipefail
# Only trusted directories (root-owned, not writable by others) on PATH: N4, trusted-path.sh.
_d="${BASH_SOURCE[0]%/*}"; [ "$_d" = "${BASH_SOURCE[0]}" ] && _d=.
# shellcheck source=../security/trusted-path.sh
. "$_d/../security/trusted-path.sh"
# shellcheck source=../security/safe-install.sh
. "$_d/../security/safe-install.sh"   # A-F2 (Phase 2.6.9): writes into amp-runner's directories run as amp-runner
PATH="$(trusted_path "$PATH:/usr/sbin:/sbin")"; unset _d
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

RUNNER_USER=amp-runner
RUNNER_HOME=/var/lib/amp-runner
WORKSPACE=/srv/amp-workspaces/photonics
ENV_FILE=/etc/amp-runner/runner.env
UPSTREAM_KEY="$RUNNER_HOME/.ssh/photonics_upstream_ro"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLONE_URL=""

while [ $# -gt 0 ]; do
	case "$1" in
	--clone) CLONE_URL="$2"; shift 2 ;;
	--push-fork) echo "--push-fork was removed: the runner never pushes; the DEP publisher does" >&2; exit 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done

[ "$EUID" = 0 ] || { echo "run as root" >&2; exit 1; }
as_runner() { as_user "$RUNNER_USER" "$@"; }   # setpriv, HOME from passwd ($RUNNER_HOME)
# A-F2 (Phase 2.6.9): amp-runner is the agent, so everything in its home and workspace is the agent's to
# change. Root never writes there: every write below runs as amp-runner (safe-install.sh), so a symlink
# the agent plants can only lead to what the agent could write itself. Root touches only entries of
# root-owned directories (/srv, /etc), and refuses those when they are links.
for p in /srv/amp-workspaces /etc/amp-runner /etc/systemd/system/amp-runner.service; do
	no_symlink_path "$p" || { echo "refusing: $p is or passes through a symbolic link" >&2; exit 1; }
done

# 1. Unprivileged system user: no sudo, no docker group, no login shell password.
if ! id "$RUNNER_USER" >/dev/null 2>&1; then
	useradd --system --create-home --home-dir "$RUNNER_HOME" --shell /bin/bash "$RUNNER_USER"
fi
for group in sudo admin docker wheel; do
	if id -nG "$RUNNER_USER" | tr ' ' '\n' | grep -qx "$group"; then
		echo "refusing: $RUNNER_USER is in privileged group $group" >&2
		exit 1
	fi
done
if [ -n "$(find /etc/sudoers /etc/sudoers.d -type f -exec grep -l "^[^#]*\b$RUNNER_USER\b" {} + 2>/dev/null)" ]; then
	echo "refusing: sudoers mentions $RUNNER_USER" >&2
	exit 1
fi

# 2. Workspace directory, owned by the runner and closed to other users. Its group is amp-workspace, which
#    grants read access to the workspace tree only (setgid, so new files inherit the group; the unit's
#    UMask 0027 keeps them group-readable, never group-writable). The DEP sandbox user joins
#    amp-workspace to export the agent's branch read-only; it must never join amp-runner, which can read
#    /etc/amp-runner/runner.env (the runner's Amp token).
#    amp-runner is in amp-workspace too (Phase 2.6.9), only so that the repair below can run as amp-runner:
#    setting a group, or setgid, needs membership. The group grants nothing beyond the workspace tree,
#    which amp-runner owns anyway.
getent group amp-workspace >/dev/null || groupadd --system amp-workspace
usermod -aG amp-workspace "$RUNNER_USER"
install -d -o "$RUNNER_USER" -g amp-workspace -m 2750 /srv/amp-workspaces   # an entry of root's /srv
as_runner /bin/sh -c 'umask 027; [ -d "$1" ] || mkdir -- "$1"' sh "$WORKSPACE"   # inherits group and setgid
# Repair of older installs, as amp-runner and without following links (-P; chmod skips links).
# Entries amp-runner does not own are reported, not changed: fix them by hand.
{ as_runner chgrp -R -P -h amp-workspace /srv/amp-workspaces \
	&& as_runner find -P /srv/amp-workspaces -type d -exec chmod g+s,g-w {} + \
	&& as_runner chmod -R g-w,o-rwx /srv/amp-workspaces; } \
	|| echo "WARNING: some entries below /srv/amp-workspaces are not amp-runner's and were left unchanged (see above)" >&2

# 3. Amp CLI for the runner user (official installer; installs under the runner's home).
if [ ! -x "$RUNNER_HOME/.local/bin/amp" ]; then
	as_runner bash -c 'curl -fsSL https://ampcode.com/install.sh | bash'
fi
as_runner "$RUNNER_HOME/.local/bin/amp" --version

# 4. One deploy key, read-only on the upstream repository. A fork key from an earlier install is removed:
#    only dep-publisher may hold write credentials.
user_mkdir "$RUNNER_USER" 0700 "$RUNNER_HOME/.ssh"
as_runner rm -f "$RUNNER_HOME/.ssh/photonics_fork_rw" "$RUNNER_HOME/.ssh/photonics_fork_rw.pub"
[ -f "$UPSTREAM_KEY" ] || as_runner ssh-keygen -q -t ed25519 -N "" -C "dep-photonics-cx23 upstream read-only" -f "$UPSTREAM_KEY"
user_write "$RUNNER_USER" 0600 "$RUNNER_HOME/.ssh/config" <<EOF
Host github-photonics-upstream
	HostName github.com
	User git
	IdentityFile $UPSTREAM_KEY
	IdentitiesOnly yes
	StrictHostKeyChecking yes
EOF
# GitHub's published host keys (verify against https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints).
hosts="$(curl -fsSL https://api.github.com/meta | python3 -I -S -c 'import json,sys; [print("github.com", k) for k in json.load(sys.stdin)["ssh_keys"]]')"
[ -n "$hosts" ] || { echo "could not fetch GitHub's SSH host keys" >&2; exit 1; }
printf '%s\n' "$hosts" | user_write "$RUNNER_USER" 0644 "$RUNNER_HOME/.ssh/known_hosts"

as_runner git config --global user.name "DEP Amp Runner"
as_runner git config --global user.email "dep-runner@users.noreply.github.com"
as_runner git config --global push.default current

# 5. Optional: clone the upstream, disable pushing, install the push guard hook.
if [ -n "$CLONE_URL" ]; then
	if [ ! -d "$WORKSPACE/.git" ]; then
		as_runner git clone "$CLONE_URL" "$WORKSPACE"
	fi
	# `git fetch origin` reads the upstream; `git push` has nowhere to go (and no key to go there with).
	as_runner git -C "$WORKSPACE" remote set-url --push origin DISABLED-the-dep-publisher-pushes
	user_write "$RUNNER_USER" 0755 "$WORKSPACE/.git/hooks/pre-push" <"$HERE/pre-push"
	as_runner git -C "$WORKSPACE" remote -v
fi

# 6. Environment file (filled in manually): the runner's own Amp token and the test database URLs.
install -d -m 0750 -g "$RUNNER_USER" /etc/amp-runner
if [ ! -f "$ENV_FILE" ]; then
	install -m 0640 -g "$RUNNER_USER" /dev/null "$ENV_FILE"
	cat >"$ENV_FILE" <<'EOF'
# AMP_API_KEY=sgamp_...                      (dedicated token for this runner)
# Optional, only for the agent's own development checks (the DEP verifier brings its own database):
# DATABASE_URL=postgresql+psycopg://...      (isolated local Photonics test database, never production)
# TEST_DATABASE_URL=postgresql+psycopg://... (same server, database photonics_test)
EOF
fi

# 7. systemd unit (enabled, not started until the token and toolchain are in place).
install -m 0644 "$HERE/amp-runner.service" /etc/systemd/system/amp-runner.service
systemctl daemon-reload
systemctl enable amp-runner.service

echo
echo "Add to wronski-tech/photonics (Settings > Deploy keys) WITHOUT write access:"
cat "$UPSTREAM_KEY.pub"
echo
echo "Next: fill $ENV_FILE, clone with --clone if not done, install the verifier and publisher"
echo "(infrastructure/verifier/install-verifier.sh), then: systemctl start amp-runner"
