#!/usr/bin/env bash
# Installs the DEP Amp runner on hetzner-cx23-helsinki (Ubuntu 24.04). Run as root; idempotent.
#
#   sudo ./install-runner.sh                         # user, workspace dir, Amp CLI, deploy key, systemd unit
#   sudo ./install-runner.sh --clone git@github.com:OWNER/COOKIEONCE.git   # after adding the deploy key
#
# It does not start the runner; see docs/runbook.md for the remaining manual steps.
set -euo pipefail

RUNNER_USER=amp-runner
RUNNER_HOME=/var/lib/amp-runner
WORKSPACE=/srv/amp-workspaces/cookieonce
ENV_FILE=/etc/amp-runner/runner.env
HERE="$(cd "$(dirname "$0")" && pwd)"
CLONE_URL=""

while [ $# -gt 0 ]; do
	case "$1" in
	--clone) CLONE_URL="$2"; shift 2 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
as_runner() { sudo -u "$RUNNER_USER" -H env HOME="$RUNNER_HOME" "$@"; }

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

# 2. Workspace directory, owned by the runner and closed to other users.
install -d -o "$RUNNER_USER" -g "$RUNNER_USER" -m 0750 /srv/amp-workspaces "$WORKSPACE"

# 3. Amp CLI for the runner user (official installer; installs under the runner's home).
if [ ! -x "$RUNNER_HOME/.local/bin/amp" ]; then
	as_runner bash -c 'curl -fsSL https://ampcode.com/install.sh | bash'
fi
as_runner "$RUNNER_HOME/.local/bin/amp" --version

# 4. Repository-scoped deploy key (add the public key to CookieOnce with write access).
install -d -o "$RUNNER_USER" -g "$RUNNER_USER" -m 0700 "$RUNNER_HOME/.ssh"
if [ ! -f "$RUNNER_HOME/.ssh/cookieonce_deploy" ]; then
	as_runner ssh-keygen -t ed25519 -N "" -C "dep-cookieonce-cx23 deploy key" -f "$RUNNER_HOME/.ssh/cookieonce_deploy"
fi
cat >"$RUNNER_HOME/.ssh/config" <<EOF
Host github.com
	IdentityFile $RUNNER_HOME/.ssh/cookieonce_deploy
	IdentitiesOnly yes
	StrictHostKeyChecking yes
EOF
# GitHub's published host keys (verify against https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints).
curl -fsSL https://api.github.com/meta | python3 -c 'import json,sys; [print("github.com", k) for k in json.load(sys.stdin)["ssh_keys"]]' >"$RUNNER_HOME/.ssh/known_hosts"
chown "$RUNNER_USER:$RUNNER_USER" "$RUNNER_HOME/.ssh/config" "$RUNNER_HOME/.ssh/known_hosts"
chmod 0600 "$RUNNER_HOME/.ssh/config"

as_runner git config --global user.name "DEP Amp Runner"
as_runner git config --global user.email "dep-runner@users.noreply.github.com"
as_runner git config --global push.default current

# 5. Optional: clone CookieOnce and install the push guard hook.
if [ -n "$CLONE_URL" ]; then
	if [ ! -d "$WORKSPACE/.git" ]; then
		as_runner git clone "$CLONE_URL" "$WORKSPACE"
	fi
	install -o "$RUNNER_USER" -g "$RUNNER_USER" -m 0755 "$HERE/pre-push" "$WORKSPACE/.git/hooks/pre-push"
fi

# 6. Environment file for the runner's own Amp access token (filled in manually).
install -d -m 0750 -g "$RUNNER_USER" /etc/amp-runner
if [ ! -f "$ENV_FILE" ]; then
	install -m 0640 -g "$RUNNER_USER" /dev/null "$ENV_FILE"
	echo "# AMP_API_KEY=sgamp_...   (dedicated token for this runner)" >"$ENV_FILE"
fi

# 7. systemd unit (enabled, not started until the token is in place).
install -m 0644 "$HERE/amp-runner.service" /etc/systemd/system/amp-runner.service
systemctl daemon-reload
systemctl enable amp-runner.service

echo
echo "Deploy key to add to the CookieOnce repository (Settings > Deploy keys, allow write access):"
cat "$RUNNER_HOME/.ssh/cookieonce_deploy.pub"
echo
echo "Next: put AMP_API_KEY in $ENV_FILE, clone with --clone if not done, then: systemctl start amp-runner"
