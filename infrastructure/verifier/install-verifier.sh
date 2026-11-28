#!/bin/bash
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
# Only trusted directories (root-owned, not writable by others) on PATH: N4, trusted-path.sh.
_d="${BASH_SOURCE[0]%/*}"; [ "$_d" = "${BASH_SOURCE[0]}" ] && _d=.
# shellcheck source=../security/trusted-path.sh
. "$_d/../security/trusted-path.sh"
# shellcheck source=../security/safe-install.sh
. "$_d/../security/safe-install.sh"   # A-F2 (Phase 2.6.9): writes into other users' directories run as them
PATH="$(trusted_path "$PATH:/usr/sbin:/sbin")"; unset _d
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

DEP_CHECKOUT="" PREFLIGHT_ONLY=0
while [ $# -gt 0 ]; do
	case "$1" in
	--dep-checkout) DEP_CHECKOUT="$2"; shift 2 ;;
	--preflight-only) PREFLIGHT_ONLY=1; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
fail() { echo "ERROR: $*" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd -P)"
SECURITY="$(cd "$HERE/../security" && pwd)"
VERIFIED=/srv/dep-verified
SANDBOX_FS=/srv/dep-sandbox

# 0. Read-only preflight (Phase 2.6.7, A4). Everything that can be checked before changing the system is
#    checked here, every problem is reported, and on any problem nothing at all has been changed: no
#    package, user, file, firewall rule or unit. `--preflight-only` stops after this step.
PROBLEMS=()
problem() { PROBLEMS+=("$*"); }
set +e +o pipefail   # a failing probe is a reported problem, never an abort halfway through the preflight
[ "$EUID" = 0 ] || problem "run as root"
if [ -z "$DEP_CHECKOUT" ] || [ ! -f "$DEP_CHECKOUT/apps/api/pyproject.toml" ]; then problem "--dep-checkout must point to a DEP checkout"
elif [[ ! "$DEP_CHECKOUT" =~ ^/[A-Za-z0-9._/-]+$ ]]; then problem "--dep-checkout must be an absolute path without special characters"
else
	case "$DEP_CHECKOUT" in /home/*|/root/*) problem "--dep-checkout must not be under /home or /root (hidden by ProtectHome)" ;; esac
	# dep-verifier.service runs code from the checkout as root before every start: refuse a checkout that
	# anyone but root can change (no repair: the operator fixes ownership).
	"$SECURITY/check-checkout-trust.sh" "$DEP_CHECKOUT" || problem "unsafe DEP checkout $DEP_CHECKOUT (see the UNTRUSTED lines above)"
	# A-F10 (Phase 2.6.9): root runs this script's own scripts, units and templates ($HERE, $SECURITY).
	# They must come from the checkout that was just judged, not from some other tree.
	[ "$(cd "$HERE/../.." && pwd -P)" = "$(realpath -e -- "$DEP_CHECKOUT" 2>/dev/null)" ] \
		|| problem "run the installer from the checkout it installs: $HERE is not in --dep-checkout $DEP_CHECKOUT"
fi
for cmd in apt-get curl systemctl systemd-analyze loginctl useradd usermod gpasswd install findmnt ip sed stat sudo ssh-keygen /usr/bin/python3 /usr/bin/setpriv; do
	command -v "$cmd" >/dev/null 2>&1 || problem "required command missing: $cmd"
done
# uv (DEP needs Python 3.13; Ubuntu 24.04 has 3.12): looked up explicitly, because root's PATH here never
# includes /usr/local. trusted_exec (A-F3, Phase 2.6.9): the candidate, every symlink hop and the final file
# must be root-owned in directories nobody else can write; UV is the canonical file, checked again right
# before it runs (step 6). /usr/local/bin is not a candidate: trusted_exec refuses /usr/local.
UV=""
for c in /usr/bin/uv /root/.local/bin/uv /root/.cargo/bin/uv; do
	[ -e "$c" ] || [ -L "$c" ] || continue
	if UV="$(trusted_exec "$c")"; then break; fi
	UV=""
	problem "$c is not root-owned, is writable by others, or it or a symlink hop lies in an untrusted directory: not run as root"
done
[ -n "$UV" ] || problem "uv not found as a trusted root-owned binary (/usr/bin/uv, /root/.local/bin/uv, /root/.cargo/bin/uv); install it first (docs/runbook.md)"
id amp-runner >/dev/null 2>&1 || problem "user amp-runner missing: install the Amp runner first (install-runner.sh)"
getent group amp-workspace >/dev/null 2>&1 || problem "group amp-workspace missing: re-run install-runner.sh"
# Test database image, pinned by digest (pgvector/pgvector:pg16, multi-arch index digest; how to update
# and review it: docs/execution-plane.md, "Updating images"). Anchored: registry/name@sha256:<64 hex>, nothing else.
DB_IMAGE="$(cat "$HERE/db-image.ref" 2>/dev/null)"   # the one reviewed pin; check-host.sh compares verifier.env with it
[[ "$DB_IMAGE" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)+@sha256:[0-9a-f]{64}$ ]] \
	|| problem "$HERE/db-image.ref is not an image reference pinned by digest (registry/name@sha256:<64 hex>)"
if [ -f /etc/dep-verifier/verifier.env ]; then
	# An existing verifier.env is kept, but never with another test database image than the reviewed pin
	# (installs before Phase 2.6.2 used the mutable tag pgvector/pgvector:pg16). Refuse; do not rewrite it.
	[ -r /etc/dep-verifier/verifier.env ] || problem "/etc/dep-verifier/verifier.env exists but cannot be read"
	dbimg="$(sed -n 's/^DEP_VERIFIER_DB_IMAGE=//p' /etc/dep-verifier/verifier.env 2>/dev/null | tail -1)"
	[ "$dbimg" = "$DB_IMAGE" ] || problem "DEP_VERIFIER_DB_IMAGE in /etc/dep-verifier/verifier.env is '${dbimg:-unset}', not the reviewed pin $DB_IMAGE (infrastructure/verifier/db-image.ref; docs/execution-plane.md, \"Updating images\"): set it and rerun"
fi
findmnt -rno FSTYPE,OPTIONS "$SANDBOX_FS" 2>/dev/null | grep -qE '^xfs .*(prjquota|pquota)' \
	|| problem "$SANDBOX_FS is not an XFS filesystem with project quotas; run infrastructure/security/setup-sandbox-fs.sh first"
for pair in "amp-runner:dep-verifier" "amp-runner:dep-publisher" "amp-runner:dep-sandbox" "dep-verifier:dep-publisher" \
	"dep-verifier:amp-runner" "dep-verifier:amp-workspace" "dep-publisher:amp-runner" "dep-publisher:amp-workspace" \
	"dep-publisher:dep-verifier" "dep-publisher:dep-sandbox" "dep-sandbox:amp-runner" "dep-sandbox:dep-verifier" \
	"dep-sandbox:dep-publisher" "dep-egress:dep-sandbox" "dep-egress:dep-verifier" "dep-egress:amp-workspace"; do
	user="${pair%%:*}" group="${pair##*:}"
	id "$user" >/dev/null 2>&1 || continue
	# dep-verifier and dep-sandbox in amp-runner: older installs; step 1 removes that membership.
	case "$pair" in dep-verifier:amp-runner|dep-sandbox:amp-runner) continue ;; esac
	if id -nG "$user" | tr ' ' '\n' | grep -qx "$group"; then problem "$user must not be in group $group"; fi
done
for user in dep-verifier dep-publisher dep-sandbox dep-egress; do
	id "$user" >/dev/null 2>&1 || continue
	for group in sudo admin wheel docker lxd adm; do
		if id -nG "$user" | tr ' ' '\n' | grep -qx "$group"; then problem "$user is in privileged group $group"; fi
	done
	if [ -n "$(find /etc/sudoers /etc/sudoers.d -type f -exec grep -l "^[^#]*\b$user\b" {} + 2>/dev/null)" ]; then problem "sudoers mentions $user"; fi
done
if ! grep -q '^dep-sandbox:' /etc/subuid 2>/dev/null && grep -qE '^[^:]+:400000:' /etc/subuid /etc/subgid 2>/dev/null; then
	problem "subordinate range 400000-465535 is taken; edit this script"
fi
# Phase 2.6.13: after rollback-firewall.sh, dep-sandbox's user manager cannot start (its root gate needs the
# table), and step 4 needs it. Image updates go through the explicit maintenance mode instead.
if suid="$(id -u dep-sandbox 2>/dev/null)" && [ -e "/etc/systemd/system/user@$suid.service.d/50-dep-sandbox-gate.conf" ] \
	&& ! nft list table inet dep_sandbox >/dev/null 2>&1 && [ ! -e /run/dep-sandbox-maintenance ]; then
	problem "the sandbox firewall is rolled back, so dep-sandbox's user manager cannot start: run install-firewall.sh --apply first, or for image updates rollback-firewall.sh --maintenance (docs/execution-plane.md, Updating images)"
fi
[ "$(stat -c %a /dev/net/tun 2>/dev/null)" = 666 ] || problem "/dev/net/tun is missing or not 0666; pasta (rootless networking) needs it"
# Containers reach the egress proxy at the host's default IPv4 gateway address, which pasta's --map-gw
# translates to the host's 127.0.0.1 (containers.conf).
GW="$(ip -4 route show default 2>/dev/null | awk '{print $3; exit}')"
[[ "$GW" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || problem "no IPv4 default gateway: containers could not reach the egress proxy"
# The root-run copy of the trust check goes to /usr/local/libexec/dep (step 9). Clean Ubuntu 24.04 has no
# /usr/local/libexec (base-files creates bin, etc, games, include, lib, sbin, share, src): then /usr/local
# itself must be trusted, and step 9 creates libexec root:root 0755 and checks it again. Every existing
# level is checked now, before anything changes (N3, A4).
if [ ! -d /usr/local ]; then problem "/usr/local does not exist"
elif ! out="$("$SECURITY/check-checkout-trust.sh" --path-only /usr/local 2>&1)"; then problem "/usr/local is not root-owned or is writable by group/others: $(tr '\n' ' ' <<<"$out")"
else
	for d in /usr/local/libexec /usr/local/libexec/dep; do
		[ -e "$d" ] || [ -L "$d" ] || continue
		out="$("$SECURITY/check-checkout-trust.sh" --path-only "$d" 2>&1)" || problem "$d is not a root-owned directory nobody else can write: $(tr '\n' ' ' <<<"$out")"
	done
fi
# A-F2 (Phase 2.6.9): no managed path may be or pass through a symlink. Root writes only below root-owned
# directories, and writes inside service homes run as that user (safe-install.sh), so a link could not
# redirect a root write anyway; a link here means someone tampered, and the operator decides.
for p in /var/lib/dep-verifier /var/lib/dep-verifier/.ssh /var/lib/dep-verifier/.ssh/known_hosts \
	/var/lib/dep-publisher /var/lib/dep-publisher/.ssh /var/lib/dep-publisher/.ssh/known_hosts /var/lib/dep-publisher/work \
	/var/lib/dep-sandbox /var/lib/amp-runner/.ssh "$VERIFIED" "$SANDBOX_FS/work" "$SANDBOX_FS/storage" /run/dep-sandbox \
	/etc/dep-verifier /etc/dep-publisher /etc/dep-egress /etc/dep-sandbox /etc/systemd/user /etc/tmpfiles.d/dep-sandbox.conf \
	/etc/dep-firewall /etc/cron.deny /etc/at.deny /usr/local/libexec/dep; do
	no_symlink_path "$p" || problem "$p is or passes through a symbolic link: refusing to install through it (remove the link; docs/runbook.md)"
done
hosts="$(curl -fsSL https://api.github.com/meta 2>/dev/null | /usr/bin/python3 -I -S -c 'import json,sys; [print("github.com", k) for k in json.load(sys.stdin)["ssh_keys"]]' 2>/dev/null)"
[ -n "$hosts" ] || problem "could not fetch GitHub's SSH host keys (https://api.github.com/meta)"
if [ "${#PROBLEMS[@]}" != 0 ]; then
	printf 'PREFLIGHT FAIL: %s\n' "${PROBLEMS[@]}" >&2
	echo "preflight failed (${#PROBLEMS[@]} problem(s)): nothing was changed" >&2
	exit 1
fi
set -eo pipefail
echo "preflight passed"
[ "$PREFLIGHT_ONLY" = 0 ] || { echo "--preflight-only: nothing was changed"; exit 0; }
# ---- preflight complete: every command below may change the system ----

# 1a. Packages first (the only change made before the Podman compatibility check).
# netavark and aardvark-dns explicitly: without them Ubuntu's Podman 4.9 silently uses CNI, which cannot
# resolve the test database's network alias (containers.conf also pins network_backend = "netavark").
# slirp4netns: Podman 4.9 (Ubuntu 24.04) sets up the rootless network namespace behind netavark
# networks, here the test database's internal network, with slirp4netns even when containers use
# pasta (Podman 5 uses pasta for it). Found by running the network checks on 4.9.3.
# catatonit: the init process behind --init, only "Recommended" by Ubuntu's podman (without it every
# container fails: 'lookup init binary: exec: "catatonit"').
apt-get install -y --no-install-recommends podman crun uidmap passt slirp4netns catatonit fuse-overlayfs \
	netavark aardvark-dns nftables xfsprogs >/dev/null
"$SECURITY/check-podman-compat.sh" || fail "this Podman/pasta/crun combination is not supported (see above); only packages were installed"

# 1. System users. /var/lib/<user> is an entry of root's /var/lib: root may change its mode (never a link:
#    the preflight checked, and checked again here).
for user in dep-verifier dep-publisher dep-sandbox; do
	id "$user" >/dev/null 2>&1 || useradd --system --create-home --home-dir "/var/lib/$user" --shell /usr/sbin/nologin "$user"
	[ ! -L "/var/lib/$user" ] || fail "/var/lib/$user is a symbolic link"
	chmod 0700 "/var/lib/$user"
done
id dep-egress >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin dep-egress
# dep-verifier: group dep-sandbox (owns the per-run directories the containers mount) and the Podman
# socket's group is dep-verifier. dep-sandbox: group amp-workspace (read-only access to the workspace
# tree, created by install-runner.sh), to export the agent's branch from a read-only bind mount.
usermod -aG dep-sandbox dep-verifier
usermod -aG amp-workspace dep-sandbox
for user in dep-verifier dep-sandbox; do   # older installs used amp-runner, which can read runner.env
	if id -nG "$user" | tr ' ' '\n' | grep -qx amp-runner; then gpasswd -d "$user" amp-runner >/dev/null; fi
done
# A12-F2 (Phase 2.6.13): dep-sandbox starts processes only through its gated user manager: no cron or at jobs
# (check-host.sh rows sandbox-cron and sandbox-at; SSH needs "DenyUsers dep-sandbox", docs/runbook.md). A deny
# entry never weakens anything.
for f in /etc/cron.deny /etc/at.deny; do
	grep -qsx dep-sandbox "$f" || echo dep-sandbox >>"$f"
done
# Group memberships of the (possibly just created) users, checked again now that they all exist.
for pair in "amp-runner:dep-verifier" "amp-runner:dep-publisher" "amp-runner:dep-sandbox" "dep-verifier:dep-publisher" \
	"dep-verifier:amp-runner" "dep-verifier:amp-workspace" "dep-publisher:amp-runner" "dep-publisher:amp-workspace" \
	"dep-publisher:dep-verifier" "dep-publisher:dep-sandbox" "dep-sandbox:amp-runner" "dep-sandbox:dep-verifier" \
	"dep-sandbox:dep-publisher" "dep-egress:dep-sandbox" "dep-egress:dep-verifier" "dep-egress:amp-workspace"; do
	user="${pair%%:*}" group="${pair##*:}"
	if id -nG "$user" | tr ' ' '\n' | grep -qx "$group"; then fail "$user must not be in group $group"; fi
done

# 2. Directories. In the service users' homes as those users (A-F2); the others below root-owned parents.
user_mkdir dep-verifier 0700 /var/lib/dep-verifier/.ssh
install -d -o dep-verifier -g dep-publisher -m 2750 "$VERIFIED"
user_mkdir dep-publisher 0700 /var/lib/dep-publisher/work /var/lib/dep-publisher/.ssh
install -d -o dep-verifier -g dep-sandbox -m 2750 "$SANDBOX_FS/work"
install -d -o dep-sandbox -g dep-sandbox -m 0700 "$SANDBOX_FS/storage"

# 3. Keys: a second read-only upstream deploy key for the verifier, and the fork write key, which only the
#    publisher can read. A fork key left in the runner's home by an older install is removed.
as_user amp-runner rm -f /var/lib/amp-runner/.ssh/photonics_fork_rw /var/lib/amp-runner/.ssh/photonics_fork_rw.pub
[ -f /var/lib/dep-verifier/.ssh/upstream_ro ] || sudo -u dep-verifier /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin ssh-keygen -q -t ed25519 -N "" -C "dep-verifier upstream read-only" -f /var/lib/dep-verifier/.ssh/upstream_ro
[ -f /var/lib/dep-publisher/.ssh/fork_rw ] || sudo -u dep-publisher /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin ssh-keygen -q -t ed25519 -N "" -C "dep-publisher fork write" -f /var/lib/dep-publisher/.ssh/fork_rw
for user in dep-verifier dep-publisher; do
	printf '%s\n' "$hosts" | user_write "$user" 0644 "/var/lib/$user/.ssh/known_hosts"
done

# 4. Rootless Podman for dep-sandbox (packages: step 1a): subordinate IDs (a range no other user has), a
#    lingering user manager with delegated cgroup controllers, its configuration, and the API socket.
if ! grep -q '^dep-sandbox:' /etc/subuid; then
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
# dep-sandbox's Podman configuration and API units are root's files outside its home (A-F2, Phase 2.6.9):
# /etc/dep-sandbox/{containers,storage}.conf, which the API service selects with CONTAINERS_CONF and
# CONTAINERS_STORAGE_CONF, and /etc/systemd/user/dep-podman.{socket,service}, which only dep-sandbox's
# user manager runs (ConditionUser). Root writes nothing into /var/lib/dep-sandbox: rootless Podman needs
# ~/.config to be dep-sandbox's own, so dep-sandbox can change anything there. Earlier installs put these
# files in ~/.config, where they would override the ones in /etc: they are removed AS dep-sandbox.
install -d -o root -g root -m 0755 /etc/dep-sandbox /etc/systemd/user /etc/systemd/user/sockets.target.wants
install -o root -g root -m 0644 "$HERE/sandbox-user/containers.conf" /etc/dep-sandbox/containers.conf
sed "s|@SUID@|$SUID|g" "$HERE/sandbox-user/storage.conf" | install -o root -g root -m 0644 /dev/stdin /etc/dep-sandbox/storage.conf
install -o root -g root -m 0644 "$HERE/sandbox-user/dep-podman.socket" "$HERE/sandbox-user/dep-podman.service" /etc/systemd/user/
ln -sfnT ../dep-podman.socket /etc/systemd/user/sockets.target.wants/dep-podman.socket   # what `systemctl --global enable` writes
as_user dep-sandbox rm -f /var/lib/dep-sandbox/.config/systemd/user/dep-podman.socket /var/lib/dep-sandbox/.config/systemd/user/dep-podman.service \
	/var/lib/dep-sandbox/.config/systemd/user/sockets.target.wants/dep-podman.socket \
	/var/lib/dep-sandbox/.config/containers/containers.conf /var/lib/dep-sandbox/.config/containers/storage.conf
install -d -o dep-sandbox -g dep-verifier -m 2750 /run/dep-sandbox
cat >/etc/tmpfiles.d/dep-sandbox.conf <<'EOF'
# Socket directory of dep-sandbox's Podman API (install-verifier.sh); only dep-verifier may connect.
d /run/dep-sandbox 2750 dep-sandbox dep-verifier -
EOF
# Inside dep-sandbox's containment cgroup (2.6.19, C18-1): podman leaves a pause process behind, and nothing of the
# sandbox may live outside user-SUID.slice (sandbox-cleanup.sh fails a teardown that finds one).
as_sandbox() { systemd-run --quiet --scope --collect --slice="user-$SUID.slice" -- sudo -u dep-sandbox -H /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin XDG_RUNTIME_DIR="/run/user/$SUID" \
	CONTAINERS_CONF=/etc/dep-sandbox/containers.conf CONTAINERS_STORAGE_CONF=/etc/dep-sandbox/storage.conf "$@"; }
systemctl --user -M dep-sandbox@ daemon-reload
systemctl --user -M dep-sandbox@ restart dep-podman.socket   # now from /etc/systemd/user
# A running API service keeps the containers.conf it started with (found in testing: an updated
# pasta_options had no effect until the restart). Containers run under conmon and survive it.
systemctl --user -M dep-sandbox@ try-restart dep-podman.service
as_sandbox podman system migrate >/dev/null 2>&1 || true
[ "$(as_sandbox podman info --format '{{.Store.GraphRoot}}')" = "$SANDBOX_FS/storage" ] || fail "Podman storage of dep-sandbox is not on $SANDBOX_FS/storage"
# Images are fetched by dep-sandbox, whose network the sandbox firewall (step 10) restricts to the
# egress proxy. So they are built and pulled only while the firewall is not active yet; later image
# updates: see docs/execution-plane.md, "Updating images" (rollback-firewall.sh, rebuild, install).
if nft list table inet dep_sandbox >/dev/null 2>&1; then
	for image in localhost/dep-sandbox-photonics:1 "$DB_IMAGE"; do
		as_sandbox podman image exists "$image" || fail "image $image is missing and the sandbox firewall blocks fetching it (docs/execution-plane.md, Updating images)"
	done
	echo "sandbox firewall active: keeping the existing images"
else
	as_sandbox podman build --pull -t dep-sandbox-photonics:1 -f "$HERE/sandbox.Dockerfile" "$HERE"
	as_sandbox podman pull "$DB_IMAGE"
fi

# 5. Seccomp profile for every sandbox container (docs/execution-plane.md, "Seccomp").
install -d -m 0755 /etc/dep-verifier
install -m 0644 "$SECURITY/seccomp/dep-sandbox.json" /etc/dep-verifier/seccomp.json

# 6. DEP code, owned by root and read-only for the services.
# DEP needs Python 3.13; Ubuntu 24.04 has 3.12, so uv installs its own interpreter. It must not land in
# root's home (the default): the services run as other users with ProtectHome=true and could not
# execute it. Found on Ubuntu 24.04 in a container test.
export UV_PYTHON_INSTALL_DIR=/opt/dep-python
# A-F3: uv is judged again right before root runs it, by the canonical path chosen in the preflight.
[ "$(trusted_exec "$UV")" = "$UV" ] || fail "$UV is no longer a trusted root-owned binary; not run"
(cd "$DEP_CHECKOUT/apps/api" && "$UV" sync --frozen --no-dev)
# uv creates its lock file world-writable (0666); it is uv's own, never executed, but the trust check
# allows no group/other-writable file in the checkout.
[ -f "$DEP_CHECKOUT/apps/api/.venv/.lock" ] && chmod go-w "$DEP_CHECKOUT/apps/api/.venv/.lock"
[ -d /opt/dep-python ] && chmod -R a+rX /opt/dep-python
py="$(readlink -f "$DEP_CHECKOUT/apps/api/.venv/bin/python")"
case "$py" in /root/*|/home/*) fail "the venv's interpreter $py is under /root or /home; services cannot run it" ;; esac
sudo -u dep-egress /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin "$DEP_CHECKOUT/apps/api/.venv/bin/python" -I -c 'import dep_api' || fail "dep-egress cannot run $py"

# 7. Egress proxy: allowlist and settings (root-owned, world-readable: no secrets).
install -d -m 0755 /etc/dep-egress
[ -f /etc/dep-egress/allowlist ] || install -m 0644 "$SECURITY/egress-allowlist.photonics" /etc/dep-egress/allowlist
[ -f /etc/dep-egress/egress.env ] || cat >/etc/dep-egress/egress.env <<'EOF'
# Loopback only (the proxy refuses anything else): containers reach it through pasta's gateway
# mapping, which ends on the host's 127.0.0.1. nftables also drops the port on every other interface.
DEP_EGRESS_LISTEN_HOST=127.0.0.1
DEP_EGRESS_LISTEN_PORT=3128
DEP_EGRESS_ALLOWLIST_FILE=/etc/dep-egress/allowlist
# Additionally refused networks, as a JSON list, for example the Control Plane's public address:
# DEP_EGRESS_DENY_NETWORKS=["203.0.113.10/32"]
EOF
if grep -qE '^DEP_EGRESS_LISTEN_HOST=' /etc/dep-egress/egress.env && ! grep -qE '^DEP_EGRESS_LISTEN_HOST=127\.0\.0\.1\s*(#.*)?$' /etc/dep-egress/egress.env; then
	# Phase 2.4 installs listened on 0.0.0.0. Tightening it is never a weakening; the old file is kept.
	cp -p /etc/dep-egress/egress.env "/etc/dep-egress/egress.env.bak-$(date -u +%Y%m%dT%H%M%SZ)"
	sed -i -E 's/^DEP_EGRESS_LISTEN_HOST=.*/DEP_EGRESS_LISTEN_HOST=127.0.0.1/' /etc/dep-egress/egress.env
	echo "egress proxy: listen address changed to 127.0.0.1 (backup next to /etc/dep-egress/egress.env)"
fi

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
# The host's default gateway as containers see it; pasta (--map-gw) maps it to 127.0.0.1:3128.
DEP_VERIFIER_EGRESS_PROXY=http://$GW:3128
# Must be unreachable from a network container before any network check runs (fail closed).
# Add the Control Plane, for example "CONTROL_PLANE_IP:443".
DEP_VERIFIER_EGRESS_CANARIES=["$GW:22","169.254.1.2:22","169.254.169.254:80","1.1.1.1:443","10.0.0.1:22","192.168.0.1:22"]
DEP_VERIFIER_DB_IMAGE=$DB_IMAGE
DEP_VERIFIER_DB_NAME=photonics_test
DEP_VERIFIER_DB_URL_SCHEME=postgresql+psycopg
DEP_VERIFIER_DB_ENV_VARS=["DATABASE_URL","TEST_DATABASE_URL"]
DEP_VERIFIER_DB_LOG_DRIVER=k8s-file
EOF
fi
dbimg="$(sed -n 's/^DEP_VERIFIER_DB_IMAGE=//p' /etc/dep-verifier/verifier.env | tail -1)"   # checked in the preflight; a new file has the pin
[ "$dbimg" = "$DB_IMAGE" ] || fail "DEP_VERIFIER_DB_IMAGE in /etc/dep-verifier/verifier.env is '${dbimg:-unset}', not the reviewed pin $DB_IMAGE (infrastructure/verifier/db-image.ref; docs/execution-plane.md, \"Updating images\"): set it and rerun"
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

if ! grep -qx "DEP_VERIFIER_EGRESS_PROXY=http://$GW:3128" /etc/dep-verifier/verifier.env; then
	echo "WARNING: DEP_VERIFIER_EGRESS_PROXY in /etc/dep-verifier/verifier.env is not http://$GW:3128 (the" >&2
	echo "         gateway address containers reach the proxy at); network checks fail closed until it is." >&2
fi

# 9. Root-run copies outside the checkout, so they cannot be replaced through the checkout: the trust check
#    (the verifier's first preflight) and the sandbox lifecycle (sandbox-cleanup.sh with its identity helper:
#    the verifier's firewall gate and ExecStopPost, the user manager's start gate and the firewall unit's
#    ExecStop; it runs even when the checkout failed the trust check).
"$SECURITY/check-checkout-trust.sh" "$DEP_CHECKOUT" || fail "unsafe DEP checkout after installation (see above)"
# Never install a root-run file below a directory someone else could change (N3, A4): /usr/local was
# checked in the preflight; libexec is created when missing (clean Ubuntu), then checked before use.
[ -d /usr/local/libexec ] || install -d -o root -g root -m 0755 /usr/local/libexec
"$SECURITY/check-checkout-trust.sh" --path-only /usr/local/libexec || fail "/usr/local/libexec is not a root-owned directory nobody else can write (see above)"
install -d -o root -g root -m 0755 /usr/local/libexec/dep
"$SECURITY/check-checkout-trust.sh" --path-only /usr/local/libexec/dep || fail "/usr/local/libexec/dep is not safe (see above)"
install -o root -g root -m 0755 "$SECURITY/check-checkout-trust.sh" "$SECURITY/sandbox-cleanup.sh" /usr/local/libexec/dep/
install -o root -g root -m 0644 "$SECURITY/sandbox-identity.sh" /usr/local/libexec/dep/

# 10. Sandbox egress firewall (table inet dep_sandbox only; the verifier unit requires it). Validated,
#     backed up and activated by install-firewall.sh; it changes nothing when already current.
"$SECURITY/nftables/install-firewall.sh" --apply --yes

# 11. systemd units (enabled, not started).
# check-host.sh compares the installed dep-verifier, dep-egress and dep-egress.socket units byte for byte
# with these templates rendered the same way.
for unit in dep-verifier.service dep-publisher.service dep-egress.service dep-egress.socket; do
	sed "s|@DEP_CHECKOUT@|$DEP_CHECKOUT|g; s|@SUID@|$SUID|g" "$HERE/$unit" >"/etc/systemd/system/$unit"
	chmod 0644 "/etc/systemd/system/$unit"
done
systemctl daemon-reload
for unit in dep-verifier.service dep-publisher.service dep-egress.service dep-egress.socket; do
	systemd-analyze verify "/etc/systemd/system/$unit" || fail "$unit does not verify"
done
# The proxy is socket-activated: systemd holds 127.0.0.1:3128 from boot (dep-egress.socket).
systemctl enable dep-verifier.service dep-publisher.service dep-egress.socket dep-egress.service

echo
echo "Add to wronski-tech/photonics (Settings > Deploy keys) WITHOUT write access (verifier):"
cat /var/lib/dep-verifier/.ssh/upstream_ro.pub
echo
echo "Add to the dedicated fork (Settings > Deploy keys) WITH write access (publisher):"
cat /var/lib/dep-publisher/.ssh/fork_rw.pub
echo
echo "Next (docs/execution-plane.md): fill the tokens and fork settings in /etc/dep-verifier/verifier.env and"
echo "/etc/dep-publisher/publisher.env, start dep-egress.socket, then check-host.sh, check-sandbox.sh and"
echo "check-network.sh must pass before"
echo "starting dep-verifier and dep-publisher."
