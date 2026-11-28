#!/bin/bash
# Photonics host validation (docs/phase-2.6-host-validation.md, Stage 6): one complete verification of a
# Photonics commit by the installed dep-verifier.service on this host, with the stand-in API
# (stand-in-api.py) instead of the Control Plane, and resource measurements.
#
#   sudo ./run-photonics-validation.sh --branch dep/task-... --commit <40-hex> [--upstream-url URL]
#                                      [--out DIR] [--timeout-min 90] --yes
#
# Without --yes it only checks the preconditions and prints what it would do.
#
# MODIFIES THE HOST for the duration of the run (operator approval required, Stage 6):
#   - a runtime drop-in /run/systemd/system/dep-verifier.service.d/50-validation.conf pointing the
#     verifier at the stand-in API with a throwaway token (EnvironmentFile overrides; the real
#     DEP_VERIFIER_TOKEN is neither read nor changed) and Restart=no; optionally a different upstream
#     URL (a mirror), and BindsTo= the stand-in service (the verifier stops when it stops); the drop-in
#     lives in /run, so a reboot also removes it; the verifier's preflight accepts it only while this
#     script runs (its PID and start time in /run/dep-validation.*/owner) and systemd holds the port;
#   - transient units dep-validation-api.socket (systemd holds 127.0.0.1:18999 for the whole run) and
#     dep-validation-api.service (socket-activated, DynamicUser, bounded memory and lifetime) serving one job with a
#     verification ID made for this run; its report file is named after that ID, lives in the unit's
#     runtime directory (removed when the unit stops) and is accepted only if it is bound to this run's
#     verification ID, commit and policy hash and passes the real API's rules (stand-in-api.py
#     check-report);
#   - starts dep-verifier.service (its preflight gate, check-host.sh, still decides whether it starts),
#     which runs the 11 Photonics checks in containers, with network only for the policy's network
#     checks, through the egress proxy;
#   - leaves the bundle of a passed verification in /srv/dep-verified (the publisher's input; dep-publisher
#     stays stopped, so nothing is pushed).
# Everything else is restored on exit (also on Ctrl-C, SIGTERM, SIGHUP; restoring twice is harmless):
# drop-in, token directory and stand-in unit removed, verifier stopped, and the containers, networks and work
# directory of a verification stopped mid-run removed. Evidence (report copy, samples)
# goes to --out, a private directory (created 0700, or refused if it exists and is not root's own 0700
# directory), under unpredictable file names.
# Exit 0 with --yes: the verification passed. Exit 0 WITHOUT --yes only means "preconditions met, nothing
# was run" (dry run). 1: it failed or a precondition failed; 3: no usable report for this run (missing,
# malformed, from another run; never a pass).
set -uo pipefail
# Only trusted directories (root-owned, not writable by others) on PATH: N4, trusted-path.sh.
_d="${BASH_SOURCE[0]%/*}"; [ "$_d" = "${BASH_SOURCE[0]}" ] && _d=.
# shellcheck source=../../security/trusted-path.sh
. "$_d/../../security/trusted-path.sh"
PATH="$(trusted_path "$PATH:/usr/sbin:/sbin")"; unset _d
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

HERE="$(cd "$(dirname "$0")" && pwd)"
CHECKOUT="$(cd "$HERE/../../.." && pwd)"
BRANCH="" COMMIT="" UPSTREAM="" OUT="/var/tmp/dep-validation" TIMEOUT_MIN=90 YES=0
while [ $# -gt 0 ]; do
	case "$1" in
	--branch) BRANCH="$2"; shift 2 ;;
	--commit) COMMIT="$2"; shift 2 ;;
	--upstream-url) UPSTREAM="$2"; shift 2 ;;
	--out) OUT="$2"; shift 2 ;;
	--timeout-min) TIMEOUT_MIN="$2"; shift 2 ;;
	--yes) YES=1; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ "$EUID" = 0 ] || { echo "run as root" >&2; exit 2; }
[[ "$BRANCH" =~ ^dep/task-[A-Za-z0-9._-]+$ ]] || { echo "--branch must be a dep/task-... branch" >&2; exit 2; }
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "--commit must be a full 40-character SHA" >&2; exit 2; }
[[ "$TIMEOUT_MIN" =~ ^[0-9]+$ ]] || { echo "--timeout-min must be a number" >&2; exit 2; }
[ -z "$UPSTREAM" ] || [[ "$UPSTREAM" =~ ^[A-Za-z0-9@:/._+-]+$ ]] || { echo "invalid --upstream-url" >&2; exit 2; }

WS=/srv/amp-workspaces/photonics
DROPIN_DIR=/run/systemd/system/dep-verifier.service.d
DROPIN="$DROPIN_DIR/50-validation.conf"
PORT=18999
API_UNIT=dep-validation-api.service API_SOCKET=dep-validation-api.socket
SAMPLER_UNIT=dep-validation-sampler.service GUARD_UNIT=dep-validation-guard.service
LIFECYCLE="$HERE/validation-lifecycle.sh"
FAILED=0
pre() { # status id message
	printf '%-6s %-28s %s\n' "$1" "$2" "$3"
	[ "$1" = FAIL ] && FAILED=1
	return 0
}

echo "== preconditions =="
# One run at a time (B-N6): the lock is held by this process until it exits (also on SIGKILL, when the
# kernel releases it); a second run stops here, before it changes anything or installs its cleanup trap.
exec 9>>/run/dep-validation.lock
flock -n 9 && pre PASS single-run "no other validation run" || pre FAIL single-run "another run-photonics-validation.sh holds /run/dep-validation.lock"
systemctl cat dep-verifier.service >/dev/null 2>&1 && pre PASS verifier-installed "dep-verifier.service" || pre FAIL verifier-installed "dep-verifier.service not installed"
systemctl is-active --quiet dep-verifier && pre FAIL verifier-stopped "dep-verifier is running: stop it first (one verifier only)" || pre PASS verifier-stopped "dep-verifier is not running"
others="$(pgrep -u dep-verifier -f 'dep_api.verifier' | tr '\n' ' ')"
[ -z "$others" ] && pre PASS one-verifier "no other verifier process" || pre FAIL one-verifier "verifier processes running: $others"
systemctl is-active --quiet dep-publisher && pre FAIL publisher-stopped "dep-publisher is running: stop it (nothing may be published)" || pre PASS publisher-stopped "dep-publisher is not running"
systemctl is-active --quiet dep-egress.socket && systemctl is-active --quiet dep-egress.service \
	&& pre PASS egress-proxy "dep-egress.socket and dep-egress.service active" || pre FAIL egress-proxy "dep-egress.socket or dep-egress.service not active"
left=""
for u in "$API_UNIT" "$API_SOCKET" "$SAMPLER_UNIT" "$GUARD_UNIT"; do systemctl is-active --quiet "$u" && left="$left $u"; done
[ -n "$left" ] && pre FAIL stand-in-stopped "still active from an earlier run:$left (systemctl stop$left)" \
	|| pre PASS stand-in-stopped "no stand-in, sampler or guard unit active"
[ -e "$DROPIN" ] && pre FAIL no-dropin "$DROPIN exists (an earlier run?): remove it and systemctl daemon-reload" || pre PASS no-dropin "no validation drop-in"
# B-F3 (Phase 2.6.9): only listeners that can take IPv4 traffic block the run; the stand-in and the verifier
# use 127.0.0.1 only, so an IPv6-only listener (which any local user can open) is reported, not a FAIL.
plisten="$(ss -Hltn "sport = :$PORT")"
pv4="$(awk 'NF && !($4 ~ /^\[/ && tolower($4) !~ /^\[::ffff:/) { print $4 }' <<<"$plisten" | tr '\n' ' ')"
pv6="$(awk '$4 ~ /^\[/ && tolower($4) !~ /^\[::ffff:/ { print $4 }' <<<"$plisten" | tr '\n' ' ')"
[ -n "$pv4" ] && pre FAIL port-free "port $PORT is in use for IPv4: $pv4" || pre PASS port-free "127.0.0.1:$PORT free"
[ -z "$pv6" ] || pre WARN port-ipv6 "IPv6-only listener(s) on port $PORT, not used by the run: $pv6"
push="$(sudo -u amp-runner /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin git -C "$WS" remote get-url --push origin 2>/dev/null)"
[ "$push" = DISABLED-the-dep-publisher-pushes ] && pre PASS runner-push-disabled "$push" || pre FAIL runner-push-disabled "push URL is '${push:-?}'"
keys="$(find /var/lib/amp-runner -name '*fork*' 2>/dev/null | tr '\n' ' ')"
[ -z "$keys" ] && pre PASS runner-no-fork-key "no *fork* key under /var/lib/amp-runner" || pre FAIL runner-no-fork-key "$keys"
sudo -u amp-runner /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin test -r /var/lib/dep-publisher/.ssh/fork_rw 2>/dev/null && pre FAIL runner-no-publisher-key "amp-runner can read the publisher key" || pre PASS runner-no-publisher-key "publisher key not readable by amp-runner"
head="$(sudo -u amp-runner /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin git -C "$WS" rev-parse --verify -q "refs/heads/$BRANCH" 2>/dev/null)"
[ "$head" = "$COMMIT" ] && pre PASS commit-in-workspace "$BRANCH at $COMMIT" || pre FAIL commit-in-workspace "$BRANCH is at '${head:-missing}', not $COMMIT"
up="${UPSTREAM:-$(sed -n 's/^DEP_VERIFIER_UPSTREAM_URL=//p' /etc/dep-verifier/verifier.env | tail -1)}"
pre INFO upstream "${up:-?} (read-only: the deploy key of upstream_ro must have no write access; check in GitHub, Stage 6)"
[ -x "$CHECKOUT/apps/api/.venv/bin/python" ] && pre PASS interpreter "$CHECKOUT/apps/api/.venv/bin/python" || pre FAIL interpreter "missing venv in $CHECKOUT/apps/api"
# This script runs the checkout's venv Python as root (check-report) and starts the stand-in from it (A9):
# the checkout and its interpreter must pass the trust check first, with the installed copy outside the
# checkout (a checkout cannot vouch for itself).
SYS_TRUST=/usr/local/libexec/dep/check-checkout-trust.sh
if [ ! -x "$SYS_TRUST" ]; then pre FAIL checkout-trust "$SYS_TRUST missing (install-verifier.sh installs it)"
elif out="$("$SYS_TRUST" "$CHECKOUT" 2>&1)"; then pre PASS checkout-trust "$CHECKOUT (and its venv interpreter) trusted by $SYS_TRUST"
else pre FAIL checkout-trust "$(grep -m2 UNTRUSTED <<<"$out" | tr '\n' ' ')"; fi
[ "$FAILED" = 0 ] || { echo "precondition failed: nothing was changed"; exit 1; }
if [ "$YES" != 1 ]; then
	echo "preconditions met. With --yes: runtime drop-in $DROPIN (stand-in API, throwaway token${UPSTREAM:+, upstream $UPSTREAM}),"
	echo "transient socket-activated dep-validation-api on 127.0.0.1:$PORT, start dep-verifier (preflight gate applies),"
	echo "measure, stop and restore. Nothing was changed."
	exit 0
fi

SUID="$(id -u dep-sandbox)"
CG_SANDBOX="/sys/fs/cgroup/user.slice/user-$SUID.slice/user@$SUID.service"
CG_VERIFIER="/sys/fs/cgroup/system.slice/dep-verifier.service"
umask 077
# shellcheck source=../../security/safe-output-dir.sh
. "$CHECKOUT/infrastructure/security/safe-output-dir.sh"
# shellcheck source=../../security/listener-owner.sh
. "$CHECKOUT/infrastructure/security/listener-owner.sh"
safe_output_dir "$OUT" || exit 1
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT="$(safe_output_file "$OUT" "photonics-report-$STAMP" .json)" || exit 1
SAMPLES="$(safe_output_file "$OUT" "photonics-samples-$STAMP" .tsv)" || exit 1
VID="$(cat /proc/sys/kernel/random/uuid)"   # this run's identity: job, report name and binding
API_REPORT="/run/dep-validation-api/report-$VID.json"
RUN=""

sandbox_podman() { sudo -u dep-verifier -H /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin CONTAINER_HOST=unix:///run/dep-sandbox/podman.sock podman --remote "$@"; }
GUARD_STARTED=0
restore() {
	# This process cleans up itself; the guard unit exists for when it cannot (SIGKILL, crash), so stop it first.
	[ "$GUARD_STARTED" = 1 ] && systemctl stop "$GUARD_UNIT" 2>/dev/null
	[ -n "$RUN" ] && "$LIFECYCLE" cleanup "$RUN" "$VID"
	systemctl reset-failed "$GUARD_UNIT" 2>/dev/null
	[ -f "${REPORT:-}" ] && [ ! -s "$REPORT" ] && rm -f -- "$REPORT"   # no report arrived: leave no empty evidence file
	RUN="" GUARD_STARTED=0
	echo "restored: drop-in, throwaway token, stand-in, sampler and guard removed, dep-verifier stopped"
}
trap restore EXIT
trap 'exit 130' INT TERM HUP

RUN="$(mktemp -d /run/dep-validation.XXXXXXXXXX)"   # root-only (0700), unique per run
(umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$RUN/token")
{
	echo "DEP_VERIFIER_API_URL=http://127.0.0.1:$PORT"
	echo "DEP_VERIFIER_TOKEN=$(cat "$RUN/token")"
	[ -n "$UPSTREAM" ] && echo "DEP_VERIFIER_UPSTREAM_URL=$UPSTREAM"
} >"$RUN/verifier-override.env"
chmod 0600 "$RUN/verifier-override.env"
# This run's identity for check-verifier-unit.sh: PID and kernel start time of this script. A drop-in
# whose run is gone (SIGKILL, crash) is refused by the verifier's preflight gate.
stat_fields="$(</proc/$$/stat)"; stat_fields="${stat_fields##*) }"; read -ra stat_fields <<<"$stat_fields"
echo "$$ ${stat_fields[19]}" >"$RUN/owner"
chmod 0600 "$RUN/owner"
# The guard (B2, Phase 2.6.7): a transient root unit that cleans up as soon as this process is gone
# without having done so itself (SIGKILL, crash, OOM): verifier, stand-in, socket, sampler, drop-in, RUN.
systemd-run --quiet --unit="${GUARD_UNIT%.service}" --collect -p Restart=no \
	"$LIFECYCLE" guard "$RUN" "$VID" "$$" "${stat_fields[19]}" || { echo "could not start $GUARD_UNIT: nothing started"; exit 3; }
GUARD_STARTED=1
install -d -m 0755 "$DROPIN_DIR"
# BindsTo: the verifier is stopped by systemd as soon as the stand-in service stops (crash, OOM, its
# RuntimeMaxSec, or the end of the run): it never keeps talking to the port after its API is gone.
cat >"$DROPIN" <<EOF
# Photonics host validation (run-photonics-validation.sh); removed when the run ends or on reboot.
[Unit]
BindsTo=$API_UNIT
After=$API_UNIT
[Service]
EnvironmentFile=$RUN/verifier-override.env
Restart=no
EOF
systemctl daemon-reload

# Socket-activated: systemd (PID 1) holds 127.0.0.1:$PORT for $API_SOCKET until the run ends, so no other
# local user can bind it, also not while the stand-in is down (B2). Bounded: memory, tasks, lifetime.
systemd-run --quiet --unit="${API_UNIT%.service}" --collect \
	--socket-property=ListenStream="127.0.0.1:$PORT" --socket-property=FreeBind=no --socket-property=ReusePort=no \
	-p DynamicUser=yes -p Restart=no -p MemoryMax=256M -p TasksMax=32 -p RuntimeMaxSec="$(( (TIMEOUT_MIN + 15) * 60 ))" \
	-p LoadCredential=token:"$RUN/token" -p RuntimeDirectory=dep-validation-api \
	-p IPAddressDeny=any -p IPAddressAllow=localhost -p ProtectSystem=strict -p ProtectHome=true -p PrivateTmp=true \
	-p NoNewPrivileges=true \
	"$CHECKOUT/apps/api/.venv/bin/python" -I "$HERE/stand-in-api.py" serve --verification-id "$VID" \
	--branch "$BRANCH" --commit "$COMMIT" --report "$API_REPORT" --port "$PORT" \
	|| { echo "systemd-run could not create $API_SOCKET/$API_UNIT (another unit of that name?)"; exit 3; }
# Ready only when systemd holds 127.0.0.1:$PORT for $API_SOCKET and only the stand-in uses it. If another
# local user had bound the port first, the socket unit fails to start and nothing below runs.
api_ready() {
	systemctl is-active --quiet "$API_SOCKET" && systemctl is-active --quiet "$API_UNIT" \
		&& listener_owned_by "$PORT" "$API_SOCKET" "$(systemctl show -p MainPID --value "$API_UNIT")"
}
systemctl start "$API_UNIT" 2>/dev/null   # start the stand-in now (it gets the socket from systemd)
for _ in $(seq 20); do api_ready && break; sleep 0.5; done
if ! api_ready; then
	echo "the stand-in API did not start, or 127.0.0.1:$PORT is held by another process: $(ss -Hltnpe "sport = :$PORT" | awk '{print $4, $6, $NF}')"
	journalctl -u "$API_UNIT" --no-pager -o cat 2>/dev/null | tail -5
	exit 3
fi

quota() { xfs_quota -x -c 'report -p -N' /srv/dep-sandbox 2>/dev/null | awk '$1 ~ /dep-sandbox/ {printf "%s=%sKiB ", $1, $2}'; }
cpu() { awk '/^usage_usec/ {print $2}' "$1/cpu.stat" 2>/dev/null || echo 0; }
oom() { awk '/^oom_kill/ {print $2}' "$1/memory.events" 2>/dev/null || echo 0; }
cpu_s0="$(cpu "$CG_SANDBOX")" oom_s0="$(oom "$CG_SANDBOX")"
echo "quota before: $(quota)"
# The sampler is a unit bound to the stand-in (N3): it ends with the stand-in, with cleanup and with the
# guard, never as an orphan of a killed shell writing into this run's evidence.
systemd-run --quiet --unit="${SAMPLER_UNIT%.service}" --collect -p Restart=no \
	-p BindsTo="$API_UNIT" -p After="$API_UNIT" "$LIFECYCLE" sample "$SAMPLES" \
	|| { echo "could not start $SAMPLER_UNIT"; exit 3; }

echo "== verification (timeout ${TIMEOUT_MIN} min) =="
t0="$(date +%s)"
if ! systemctl start dep-verifier.service; then
	echo "dep-verifier did not start: the preflight gate or the service failed (journalctl -u dep-verifier):"
	journalctl -u dep-verifier --since "@$t0" --no-pager -o cat | grep -E '^(FAIL|NOT TESTED|----)' | tail -15
	exit 3
fi
while [ ! -s "$API_REPORT" ]; do
	sleep 5
	[ -s "$API_REPORT" ] && break   # arrived while sleeping: never time out over a report that is there
	if [ $(($(date +%s) - t0)) -gt $((TIMEOUT_MIN * 60)) ]; then echo "timed out without a report"; exit 3; fi
	if ! systemctl is-active --quiet dep-verifier; then echo "dep-verifier stopped without a report"; exit 3; fi
	if ! systemctl is-active --quiet "$API_UNIT" || ! systemctl is-active --quiet "$API_SOCKET"; then echo "the stand-in API stopped without a report"; exit 3; fi
done
t1="$(date +%s)"   # the stand-in publishes the report complete (link(2) of a finished file)
cat -- "$API_REPORT" >"$REPORT"
peak_v="$(cat "$CG_VERIFIER/memory.peak" 2>/dev/null || echo ?)"   # before the stand-in stops (BindsTo stops the verifier)
systemctl stop "$API_UNIT" "$API_SOCKET"
systemctl stop dep-verifier.service "$SAMPLER_UNIT"

echo "== result =="
"$CHECKOUT/apps/api/.venv/bin/python" -I "$HERE/stand-in-api.py" check-report "$REPORT" --verification-id "$VID" --commit "$COMMIT"
verdict=$?
python3 -I -S - "$REPORT" <<'EOF' || true
import json, sys
d = json.load(open(sys.argv[1]))
r = d["report"]
print(f"reported: {r['status']}  judged: {d['api']['status']} ({d['api']['reason']})  commit: {r['commit_sha']}  image: {r.get('sandbox_image')}")
print(f"heartbeats: {d['heartbeats']}")
for s in r["steps"]:
    d = (s.get("duration_ms") or 0) / 1000
    print(f"  {s['position']:>2} {s['status']:<9} exit={s.get('exit_code')!s:<4} {d:7.1f}s net={'yes' if s['network'] else 'no ':<3} {s['command']}")
EOF
echo "== resources =="
echo "duration: $((t1 - t0)) s"
echo "verifier memory.peak: $peak_v bytes"
awk -F'\t' 'NR > 1 { if ($3 > m) m = $3 } END { printf "dep-sandbox (containers) memory.current max: %d MiB\n", m / 1048576 }' "$SAMPLES"
echo "dep-sandbox CPU: $(( ($(cpu "$CG_SANDBOX") - cpu_s0) / 1000000 )) s; OOM kills during the run: $(( $(oom "$CG_SANDBOX") - oom_s0 ))"
echo "quota after: $(quota)"
echo "== cleanup =="
left="$(sandbox_podman ps -a -q --filter label=dep.verifier=1 2>/dev/null | wc -l)"
nets="$(sandbox_podman network ls -q --filter label=dep.verifier=1 2>/dev/null | wc -l)"
vid="$VID"
[ "$left" = 0 ] && [ "$nets" = 0 ] && echo "PASS containers and networks removed" || echo "FAIL left behind: $left containers, $nets networks"
[ ! -e "/srv/dep-sandbox/work/$vid" ] && echo "PASS work directory removed" || echo "FAIL /srv/dep-sandbox/work/$vid left behind"
[ -e "/srv/dep-verified/$vid.bundle" ] && echo "INFO bundle kept for the publisher: /srv/dep-verified/$vid.bundle (dep-publisher stopped: nothing pushed)"
echo "report: $REPORT  samples: $SAMPLES"
# The verdict of check-report alone: 0 only for a report bound to this run and passed by the API's rules.
case "$verdict" in 0) exit 0 ;; 1) exit 1 ;; *) exit 3 ;; esac
