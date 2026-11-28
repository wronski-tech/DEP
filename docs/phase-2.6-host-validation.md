# Phase 2.6: dedicated Ubuntu host validation (operator runbook)

**Status: prepared, not executed.** No Hetzner server exists for DEP yet. Nothing in this document was
run on a real host; the tools it uses were exercised only in the Amp orb (Debian 13, Podman 5.4.2, no
AppArmor) and, in Phase 2.5, in a disposable `ubuntu:24.04` container. Every result recorded so far is
evidence about those environments, not about the target host. Phase 2.6.2 remediated the findings of
the Phase 2.6.1 review (F1 to F7, F13); the history of the orb evidence is under "Test evidence and its
conditions" at the end.

Goal: establish, with test evidence from the real host, whether DEP's execution plane can run safely on
a dedicated Ubuntu 24.04 VM, and end with one of three decisions (Stage 7): **NOT READY**, **READY FOR
FURTHER VALIDATION**, **READY FOR CONTROLLED PILOT**.

Conventions used below:

- **RO** = read-only; **MOD** = modifies the host. **Approval** = the operator (Admin) explicitly starts
  this step after reading it; nothing in DEP runs it automatically.
- All host commands run as root (`sudo`) from a root-owned DEP checkout at `/opt/dep` (not under `/home`,
  which the units hide). `S=/opt/dep/infrastructure/security`, `V=/opt/dep/infrastructure/verifier`.
- Verdicts: PASS (expected outcome with evidence), FAIL, WARN (accepted or minor risk, never a pass for a
  security control), NOT TESTED / INCONCLUSIVE (could not run or proved nothing: **never a pass**), N/A
  (the path does not exist on this host, with evidence). Scripts exit 0 only when nothing failed and every
  critical control was tested; 1 on a FAIL; 3 when a critical control was not tested or was inconclusive.

## Phase 2.5 findings mapped to validation steps

| Finding (Phase 2.5) | Validated by | Stage |
| --- | --- | --- |
| Proxy bound to 127.0.0.1:3128, nftables drops 3128 from outside and from other UIDs | `check-host.sh` (proxy-bind, firewall rows), `check-network.sh` (listen addresses, external-client fixture IPv4/IPv6, other-users rows), external scan from the admin machine | 4 |
| Strict CONNECT parser, DNS validation, connect to validated IP | `check-network.sh` (allowlisted 200; not allowlisted, IP literal, port 22, localhost 403; **DNS rebinding row**: allowlisted name resolving to loopback refused after resolution) | 4 |
| `pasta --map-gw` on Podman 4.9 (pasta 2024-02-20) | `check-podman-compat.sh` (pasta row), `check-network.sh` (proxy reachable at the gateway; loopback fixture via the gateway blocked by "host loopback") | 2, 4 |
| Hetzner Cloud Firewall is an operator responsibility | Stage 1 rules; external scan in Stage 4 | 1, 4 |
| Ubuntu compatibility only seen in a nested container | `host-diagnostics.sh`, `check-host.sh`, `check-sandbox.sh` on the real kernel, systemd and cgroups | 2, 4 |
| AppArmor: rootless Podman cannot apply a named profile; `required` is the default | `check-apparmor.sh` via `host-diagnostics.sh` and `check-host.sh`; container label in `check-sandbox.sh`; operator decision D1 | 2, 4 |
| Podman 4.9 internal network for the test database unvalidated | `check-testdb-network.sh` (verifier's own code path) | 5 |
| Photonics only validated on Podman 5.4.2 | `run-photonics-validation.sh` through `dep-verifier.service` | 6 |
| Resource headroom on 8 GiB unmeasured | `run-photonics-validation.sh` samples + docs/execution-plane.md section 17 | 6 |

## Operator decisions needed before or during validation

- **D1 AppArmor policy.** With the default `required`, `check-host.sh` FAILs "apparmor-containers" on
  Ubuntu (rootless containers run `unconfined` or as `crun (unconfined)`; docs/execution-plane.md
  section 10) and the verifier's preflight gate keeps `dep-verifier` from starting: Stage 6 cannot run.
  Running Stage 6 requires the Admin to accept the residual risk explicitly:
  `echo DEP_APPARMOR_POLICY=accept-unconfined > /etc/dep-verifier/host-policy.env`. The checks then
  report WARN "ACCEPTED RISK", never PASS. DEP never writes this file itself.
- **D2 Podman 4.9 versus an alternative** if Stage 5 fails (see Stage 5).
- **D3 IPv6.** Keep the Hetzner primary IPv6 (then IPv6 rows must PASS) or run IPv4-only (IPv6 rows are
  N/A with evidence; rerun Stage 4 if IPv6 is ever enabled).
- **D4 Control Plane address** for canaries and deny lists (`DEP_VERIFIER_EGRESS_CANARIES`,
  `DEP_EGRESS_DENY_NETWORKS`, `check-network.sh --control-plane`).
- **D5 Runtime-integrity trust model (A-F1 variant b), Admin sign-off required before host validation.**
  DEP deliberately does not try to detect a fully compromised dep-sandbox runtime (the chosen variant b;
  variant a, a root-owned Podman server identity with exe/environment checks and `ptrace_scope`, was not
  built). The Admin must record acceptance that:
  1. a critical `check-host.sh` PASS certifies the **host configuration**, not runtime integrity;
  2. `podman-runtime-integrity` stays `NOT TESTED`;
  3. runtime facts dep-sandbox reports can never raise a critical PASS (they are INFO, or FAIL on drift);
  4. a compromised dep-sandbox can manipulate container execution and therefore verification results;
  5. **human review of every proposed PR is the independent backstop**, since a passed verification proves
     only that the commit passed *these* checks;
  6. this model does not defend against a compromised host root.
  `check-host.sh` must not be read as proof that runtime isolation was independently verified. This is a
  documented risk acceptance, not a technical fix; DEP does not record it automatically.

## Stage 1: provisioning (operator, Hetzner console; DEP does nothing here)

**1. Host prerequisites / 2. Hetzner VM requirements**

| Item | Requirement |
| --- | --- |
| Type | dedicated cloud VM for DEP only (no Coolify, n8n, Docker or other workloads); x86_64 |
| Size | 4 vCPU / 8 GB RAM to start (e.g. CX33/CPX31 class); move to 16 GB if Stage 6 leaves < 0.5 GiB `MemAvailable` at the worst point |
| Image | Ubuntu Server 24.04 LTS (kernel 6.8 GA; HWE 7.0 is also supported by the scripts) |
| Root disk | ≥ 80 GB |
| Sandbox storage | a separate Hetzner Volume ≥ 60 GB, **not** auto-formatted/auto-mounted by Hetzner (formatted XFS by `setup-sandbox-fs.sh`); alternative: preallocated image file (`--image`) |
| Network | public IPv4; primary IPv6 per decision D3; no private network attached unless needed (a private network would add RFC 1918 targets that must stay blocked) |
| Secrets | none in the image, user data or labels; SSH keys of admins only |

**3. Hetzner Cloud Firewall** (applied to this server only):

| Direction | Protocol / port | Source / destination | Why |
| --- | --- | --- | --- |
| Inbound | TCP 22 | each approved admin IPv4 `/32` and IPv6 `/128` (or the admin's `/64`) | SSH administration |
| Inbound | ICMP + ICMPv6 (optional) | any | path MTU discovery and diagnostics; no service |
| Inbound | everything else, **including TCP 3128** | – | not opened: no rule = dropped |
| Outbound | TCP 443 | any | GitHub over HTTPS, ampcode.com (runner), Control Plane API, registries (install only), proxy allowlist: pypi.org, files.pythonhosted.org, registry.npmjs.org, fonts.googleapis.com, fonts.gstatic.com |
| Outbound | TCP 22 | github.com (`140.82.112.0/20`, `143.55.64.0/20`, `192.30.252.0/22`, `185.199.108.0/22`, and GitHub's IPv6 ranges; check `api.github.com/meta`) | git over SSH with the read-only and fork deploy keys |
| Outbound | TCP 80 | any | Ubuntu mirrors / security updates |
| Outbound | UDP+TCP 53 | the configured resolvers (Hetzner: `185.12.64.1`, `185.12.64.2`, `2a01:4ff:ff00::add:1`, `2a01:4ff:ff00::add:2`) | DNS |
| Outbound | UDP 123 | any (or `ntp.ubuntu.com`) | time sync |

Hetzner's firewall allows all outbound traffic while no outbound rule exists; adding the outbound rules
above turns that into an allowlist. Either is acceptable for the sandbox, whose egress is restricted by
the host's nftables per UID regardless; the restricted outbound list limits a compromised agent too.

**4. SSH hardening prerequisites** (operator, before DEP is installed): key-only login
(`PasswordAuthentication no`, `KbdInteractiveAuthentication no`), `PermitRootLogin no` (admin user with
sudo), unattended-upgrades for security updates, no agent forwarding to this host. Do not add a host
firewall that could cut SSH: DEP's nftables table matches only dep-sandbox's sockets and port 3128.

## Stage 2: read-only host inspection (after provisioning)

Copy the DEP checkout to the host as root-owned `/opt/dep` (e.g. `git clone` of the repository at the
validated commit, `chown -R root:root /opt/dep`). Then:

| Op | Command | RO/MOD | Priv. | Expected | Fails when | Approval |
| --- | --- | --- | --- | --- | --- | --- |
| 2.1 Inventory (OS, kernel, arch, packages, systemd, cgroups, AppArmor, filesystem, network, Podman stack) | `sudo $S/host-diagnostics.sh --out /root/dep-validation` | RO | root (works without, fewer rows) | report file `dep-host-diagnostics-<time>.<random>.txt` (0600) in a new or existing private (0700, root's own) directory; an existing directory with other owner or permissions is refused unchanged; no secret values (env files only through a key allowlist; redaction filter) | – (inventory, no verdicts) | no |
| 2.2 Ubuntu version and kernel (5) | `grep PRETTY /etc/os-release; uname -rm` | RO | none | Ubuntu 24.04.x LTS; kernel ≥ 6.8 (`6.8.0-*` GA or `7.0.0-*` HWE); x86_64 | other release or kernel < 6.8 | no |
| 2.3 systemd and cgroup delegation (6) | `systemctl --version`; `stat -fc %T /sys/fs/cgroup`; `cat /sys/fs/cgroup/cgroup.subtree_control` | RO | none | systemd 255; `cgroup2fs`; `cpu memory pids` (and io) in subtree_control | cgroup v1/hybrid; controllers missing | no |
| 2.4 AppArmor (8) | `sudo aa-status`; `$S/check-apparmor.sh`; `sysctl kernel.apparmor_restrict_unprivileged_userns` | RO | root for aa-status | AppArmor enabled; `podman`, `crun` profiles `unconfined` (they only grant userns); restriction 1; `apparmor-containers` FAIL under `required` (expected, D1) | AppArmor disabled on Ubuntu → FAIL | no |
| 2.5 Packages available | `apt-cache policy podman crun passt netavark aardvark-dns slirp4netns catatonit nftables xfsprogs` | RO | none | candidates 4.9.3+ds1-1ubuntu0.2, 1.14.1-1, 0.0~git20240220.1e6f92b-1, 1.4.0-4, 1.4.0-5, … (docs/execution-plane.md section 16) | different major versions: re-check compatibility first | no |
| 2.6 Pre-install preflight | `sudo $S/check-host.sh` | RO | root | many FAIL / NOT TESTED before installation (expected); read OS, kernel, CPU, RAM, cgroup, userns, AppArmor rows | – | no |
| 2.7 Storage device | `lsblk -f`; `sudo $S/setup-sandbox-fs.sh --device /dev/sdb` (dry run) | RO | root | the empty volume is visible, no filesystem; dry run lists the planned changes | the device has data or is mounted | no |
| 2.8 IPv4/IPv6 (11) | `ip -br addr; ip -4 route show default; ip -6 route show default` | RO | none | public IPv4 + default route; IPv6 per D3 | no IPv4 default route | no |

`check-podman-compat.sh` and Podman rows of `check-host.sh` are NOT TESTED before installation; that is
not a pass.

## Stage 3: controlled installation (operator starts each step)

Order and details: docs/execution-plane.md section 4 and docs/runbook.md section 3. Every script verifies
its prerequisites before changing anything, is idempotent, and stops on the first error.

| Op | Command | RO/MOD | Expected | Fails when | Rollback |
| --- | --- | --- | --- | --- | --- |
| 3.1 Packages (record versions first: Stage 2.1 report) | `sudo apt-get install --no-install-recommends podman crun uidmap passt slirp4netns catatonit fuse-overlayfs netavark aardvark-dns nftables xfsprogs` + `uv` | MOD | `$S/check-podman-compat.sh` exits 0 | any FAIL row (fail closed) | `apt-get purge` the same list |
| 3.2 Sandbox filesystem (9) | `sudo $S/setup-sandbox-fs.sh --device /dev/sdb --format --apply` | MOD (formats the **new, empty** volume) | XFS with `prjquota` on `/srv/dep-sandbox`, projects 2001 (work) and 2002 (storage) with hard limits | device not empty without `--format`; mount fails | `umount /srv/dep-sandbox`, remove its fstab/projects/projid lines |
| 3.3 Runner | `sudo /opt/dep/infrastructure/runner/install-runner.sh`, add the printed key **read-only**, then `--clone git@github-photonics-upstream:wronski-tech/photonics.git` | MOD | user `amp-runner`, workspace, push URL `DISABLED-the-dep-publisher-pushes` | unsafe groups/sudoers | `systemctl disable amp-runner`, `userdel -r amp-runner`, remove `/srv/amp-workspaces` |
| 3.4 Verifier, sandbox, proxy, firewall (7, 10, 12) | `sudo $V/install-verifier.sh --dep-checkout /opt/dep` | MOD | refuses a checkout that is not root-owned or has anything group/other-writable on its path or inside (`check-checkout-trust.sh`; it never repairs: `chown -R root:root /opt/dep; chmod -R go-w /opt/dep`), installs that check to `/usr/local/libexec/dep/`; users, rootless Podman for dep-sandbox (subuids, linger, delegation, storage on the quota FS, API socket), images, seccomp, proxy on 127.0.0.1, nftables table `inet dep_sandbox` + boot unit, env files, units enabled **not started** | any prerequisite missing | `$S/nftables/rollback-firewall.sh --yes` (it stops dep-sandbox's user manager, kills and verifies; do not run `systemctl --user -M dep-sandbox@ …` afterwards: it asks for the manager, whose gate refuses without the table); `systemctl disable --now dep-verifier dep-publisher dep-egress`; remove units (also `/etc/systemd/user/dep-podman.*` and its `sockets.target.wants` link), `/etc/dep-*` and `/usr/local/libexec/dep` |
| 3.5 Keys and settings | add the verifier key **without** write access (upstream), publisher key **with** write access (fork only); fill tokens; D4 into canaries and `DEP_EGRESS_DENY_NETWORKS` | MOD (config) | env files `root:<service> 0640` | – | revert files |
| 3.6 Start the proxy | `sudo systemctl start dep-egress.socket dep-egress.service` | MOD | systemd (PID 1) holds 127.0.0.1:3128 for `dep-egress.socket` (`ss -Hltnpe 'sport = :3128'`: `("systemd",pid=1,...)` and `cgroup:/system.slice/dep-egress.socket`), the proxy uses that socket | anything else | `systemctl stop dep-egress.service dep-egress.socket` |

`dep-verifier`, `dep-publisher` and `amp-runner` stay stopped through Stage 5.

## Stage 4: security validation (verifier and publisher stopped)

| Op | Command | RO/MOD | Expected | Fails when | Approval |
| --- | --- | --- | --- | --- | --- |
| 4.1 Host preflight (6, 7, 8, 9, 10, 13) | `sudo $S/check-host.sh` | RO | exit 0 with D1 = accept-unconfined (AppArmor WARN); exit 1 with `required` (apparmor-containers FAIL). Also FAILs: an untrusted checkout, a missing or changed trust-check copy, a trust-check copy whose directory or parents are writable, an effective `dep-verifier` unit that is not exactly the installed template (loaded from elsewhere, edited, not reloaded, transient, any drop-in but the validation one while the run that wrote it is alive and systemd holds 127.0.0.1:18999 for its stand-in), a start sequence that differs (missing, reordered, extra, `-` prefix, not privileged, replaced ExecStart, ExecStartPost, ExecStop/StopPost/Reload), shell, loader or interpreter variables in the service manager's environment, keys other than `DEP_VERIFIER_*` in `verifier.env`, `/srv/dep-sandbox` without `nosuid`/`nodev`, `dep-egress.service` or `dep-egress.socket` not exactly their installed templates (or with drop-ins), any `SocketBindAllow` rule or a `SocketBindDeny` other than exactly `any`, a socket listening on anything but `127.0.0.1:3128`, 127.0.0.1:3128 not held by systemd for `dep-egress.socket` (or used by another process than the proxy), a `DEP_VERIFIER_DB_IMAGE` that is not the checkout's `db-image.ref` pin, a sub-check that is missing, crashes or prints no or malformed rows, an unreadable manager environment or `verifier.env`, manager variables other than LANG/LANGUAGE/LC_*/PATH/TZ, port 22 owned by anything but root's ssh service (cgroup `ssh.service`/`sshd.service`/`ssh.socket`), and every other non-loopback listener without a matching exception; an unreadable listener list is NOT TESTED | any other FAIL; exit 3 (a critical control untested) | no |
| 4.1a Listener exceptions (only if 4.1 lists unavoidable listeners, e.g. the DHCP client) | one line per exact socket in `/etc/dep-verifier/listener-exceptions` (root:root 0644): `udp 0.0.0.0%eth0:68 /system.slice/systemd-networkd.service systemd-network <admin> <reason>` (protocol and address exactly as `ss -Hltnupe` shows them; the cgroup exactly as the FAIL row of `check-listeners.sh` prints it; the socket's user) | MOD (config) | the row becomes WARN "ACCEPTED EXCEPTION (owner: reason)", never PASS; the socket must still be closed in the Hetzner Cloud Firewall | a malformed line or a file writable by others: FAIL, all exceptions ignored; the socket owned by another unit (cgroup) or user, or held by a process outside that unit: FAIL | **yes (Admin decision, recorded)** |
| 4.2 Sandbox smoke test (7, 8, 13) | `sudo $S/check-sandbox.sh` | MOD (throwaway containers) | `RESULT: PASS`; container label `crun (unconfined)`/`unconfined` → WARN under D1 | any FAIL | yes |
| 4.3 Network isolation (10, 11, 12) | `sudo $S/check-network.sh --control-plane <CP_IP>:443 --control-plane <CP_IP>:22` | MOD (throwaway containers, a netns/veth fixture for seconds) | `RESULT: PASS` exit 0 | exit 1 (FAIL) or 3 (INCONCLUSIVE or NOT TESTED) | yes |
| 4.4 External exposure, from the admin machine (not the host) | `nmap -Pn -p 22,3128 <host IPv4>` and `nmap -6 -Pn -p 22,3128 <host IPv6>`; `nc -vz -w3 <host> 3128` | RO (external probe) | 22 open from an admin IP only; 3128 filtered | 3128 open; 22 open from a non-admin IP | yes (scans the operator's own host) |

What `check-network.sh` proves and how it distinguishes outcomes: blocked traffic is PASS only if the
probe failed **and** the counter of the nftables rule that must drop it rose during the probe; allowed
traffic (proxy, DNS, the internal-network peer) needs an `open`/`200`; probes report open, refused,
timeout, no-route, dns-error; a failed probe without the rule's counter rising is INCONCLUSIVE (missing
route or listener), never PASS; missing inputs (`--control-plane`, `--no-external-fixture`) are NOT
TESTED and keep the exit code at 3. Covered rows: external TCP 3128 (IPv4 and IPv6 fixture on a veth pair,
plus the host's primary addresses), proxy use by root, nobody, amp-runner, dep-verifier, dep-publisher,
dep-egress (UID rule), proxy from the sandbox (positive), metadata `169.254.169.254` and `fd00:ec2::254`,
RFC 1918, CGNAT, ULA, Control Plane, direct internet (IPv4 and IPv6), DNS only to the configured
resolvers, CONNECT policy and DNS rebinding.

**IPv4-only host (D3).** If the host has no IPv6 default route, sandbox IPv6 targets end in `no-route`:
reported N/A ("no IPv6 path to filter"), which does not block exit 0. With IPv6 disabled entirely
(`disable_ipv6=1`) the IPv6 external-client fixture is N/A too. If IPv6 is configured, every IPv6 row
must PASS. The nftables table is `inet` and covers IPv6 either way.

**Phase 2.6.9 behaviour the orb could not prove (Ubuntu 24.04, Podman 4.9.3, systemd 255, util-linux
2.39, nftables 1.0.9).** Each was orb-tested only on Podman 5.4.2 / systemd 257. Record the output; a
different result is a FAIL of the remediation it supports, not of the host.

| Op | Command (as root) | Expected | Supports |
| --- | --- | --- | --- |
| 4.5 Config selected by env | `sudo $S/check-host.sh` rows `podman-config-*`, `podman-reported-*`; then, as dep-sandbox, a drop-in `~/.config/containers/containers.conf.d/99-x.conf` with `[engine.runtimes] crun = ["/tmp/x"]` and `podman info --format '{{.Host.OCIRuntime.Path}}'` with `CONTAINERS_CONF=/etc/dep-sandbox/containers.conf` (remove the drop-in afterwards) | `/usr/bin/crun`: with `CONTAINERS_CONF` set, Podman 4.9 ignores the user's `containers.conf` and `containers.conf.d` (as 5.4.2 does) | A-F1, A-F4 |
| 4.6 Storage location | `podman info --format '{{.Store.GraphRoot}}'` through the API (`check-host.sh` row `podman-reported-storage`) | the `rootless_storage_path` of `/etc/dep-sandbox/storage.conf` on the quota volume (containers/storage ignores `graphroot` for rootless) | A-F2 (/etc layout) |
| 4.7 Global user units | `systemctl --user -M dep-sandbox@ status dep-podman.socket`; `systemctl --user -M dep-verifier@ status dep-podman.socket` (if that manager runs) | active for dep-sandbox; `ConditionUser=dep-sandbox` not met for anyone else | A-F2 |
| 4.8 Container timeout | `podman --remote create --timeout 5 … sleep 60` as dep-verifier, then `podman wait` | the container ends after about 5 s (`check-podman-compat.sh` checks only that 4.9 accepts the flag) | B-F1 |
| 4.9 Cleanup boundary (B10-F1, A12-F2) | during a Stage 6 run start, as dep-sandbox, one process in a non-container scope (`sudo -u dep-sandbox XDG_RUNTIME_DIR=/run/user/$(id -u dep-sandbox) systemd-run --user --scope sleep 600`) and one outside the subtree (`sudo -u dep-sandbox /usr/bin/sleep 600`); then `systemctl stop dep-verifier`, then `sudo /usr/local/libexec/dep/sandbox-cleanup.sh` | both processes killed; the cleanup exits 0 and reports no process with a sandbox uid; `user@<uid>.service` inactive; `systemctl start dep-verifier` passes its `--gate` and restores Podman | B-F1, B10-F1, A12-F2 |
| 4.10 Firewall rule rendering | `nft list table inet dep_sandbox`; `cat /etc/dep-firewall/sandbox-identity`; `grep dep-sandbox /etc/subuid` | set `sandbox_uids` holds dep-sandbox's uid and exactly its subordinate ranges (nftables 1.0.9 accepts the `typeof meta skuid` interval set); the 18999 rule names `skuid 0` and dep-verifier's uid; `meta skuid @sandbox_uids ct direction reply counter drop` present; `check-host.sh` firewall rows PASS | B-F2, B-F4, A12-F1 |
| 4.13 Subordinate-uid egress (A12-F1; B14-F2) | as dep-sandbox, `unshare --user --map-auto --map-root-user setpriv --reuid=1 --regid=1 --clear-groups sh -c 'cat /proc/self/uid_map; curl -m5 https://1.1.1.1'` (inner uid 0 is dep-sandbox's own uid, which every table version drops; inner uid 1 is the first subordinate uid; the shell stays in the host network namespace). While curl waits, `ps -o uid= -C curl` on the host | the host uid of curl is in dep-sandbox's subordinate range (not its uid; otherwise the row proves nothing); curl times out; counter `"everything else"` rises. With the 2.6.12 rules it connected (orb) | A12-F1 |
| 4.14 Manager gate (B12-F1) | `systemctl stop dep-verifier`; `sudo $S/nftables/rollback-firewall.sh --yes` on a disposable copy, then `systemctl start user@<uid>.service` and `systemctl --user -M dep-sandbox@ is-active dep-podman.service` | both fail (`--gate-manager` refuses without the table); journal shows the gate; `install-firewall.sh --apply` restores the table and the gate passes | B12-F1, B12-F5 |
| 4.15 Verifier state guard (B12-F2; B14-F3; B16-F3) | **Action:** make `check-host.sh` fail once so `dep-verifier` sits in `activating (auto-restart)` (`systemctl show -p ActiveState,SubState dep-verifier` shows it). (a) Rollback pre-check: `sudo $S/nftables/rollback-firewall.sh --yes; echo rc=$?`. (b) The guard itself, which (a) never reaches, **only while** ActiveState is still `activating`, in one line: `[ "$(systemctl show -p ActiveState --value dep-verifier)" = activating ] && sudo /usr/local/libexec/dep/sandbox-cleanup.sh --remove-firewall; echo rc=$?` (if the state changed before the command ran, the guard may find the verifier stopped and remove the table: run this row only on a disposable copy). Then `nft list table inet dep_sandbox >/dev/null; echo table=$?`. **Always finish with** `sudo $S/nftables/install-firewall.sh --apply --yes` and `nft list table inet dep_sandbox >/dev/null; echo table=$?` (table=0), whatever happened. Do not repeat (b) after stopping the verifier: that removes the table by design (2.6.18, B18-F4) | **Expected:** (a) rc=1, stderr "dep-verifier is not stopped; stop it first (systemctl stop dep-verifier) or pass --force" (rollback's own pre-check, before the lock); (b) rc=1, stderr "dep-verifier.service is not stopped" (the guard in `--remove-firewall`); table=0 after both; the final install restores the table if anything removed it. **FAIL if:** either step exits 0 or the table is gone while the verifier is `activating`/`deactivating`; (b) prints rollback's message (wrong path). **Evidence:** the two rc lines, stderr, `systemctl show` ActiveState/SubState before each step, `nft list tables`. **Limits:** the auto-restart window lasts `RestartSec`; if ActiveState is no longer `activating` when (b) runs, redo the setup. `systemctl stop dep-sandbox-firewall` cannot test this guard: `Requires=` stops the verifier first | B12-F2 |
| 4.16 Identity fails closed (A12-F3, B14-F1; B14-F3; B16-F3) | on a disposable copy, in this order: move dep-sandbox's line out of `/etc/passwd`; `sudo /usr/local/libexec/dep/sandbox-cleanup.sh; echo rc=$?`; `sudo /usr/local/libexec/dep/sandbox-cleanup.sh --gate-manager; echo rc=$?`; `sudo /usr/local/libexec/dep/sandbox-cleanup.sh --gate; echo rc=$?`; `systemctl stop dep-sandbox-firewall; echo rc=$?` (**before** any rollback, while the unit file exists); `systemctl show -p ActiveState,Result dep-sandbox-firewall`; `journalctl -u dep-sandbox-firewall -n 20`; `nft list table inet dep_sandbox >/dev/null; echo table=$?`; then `sudo $S/nftables/rollback-firewall.sh --yes; echo rc=$?`; restore the passwd line, `install-firewall.sh --apply --yes`, and the cleanup | **Expected:** cleanup rc=3 ("identity MISSING"); both gates rc=1 (identity not OK); `systemctl stop` rc=0 (systemd never fails a stop on a failing `ExecStop`) with ActiveState=failed, Result=exit-code and the journal line "refusing" from `--remove-firewall`; table=0; rollback rc=1 ("refusing: the sandbox teardown did not prove every sandbox process gone"), table still 0; after the restore, install rc=0 and cleanup rc=0. **FAIL if:** any gate exits 0, the table disappears, or the cleanup exits 0 while the account is missing. **Evidence:** every rc line, the `systemctl show` output, the journal excerpt, `nft list tables`. **Limits:** `systemctl start user@<uid>.service` is no test of the gate here: with the account gone, `user-runtime-dir@<uid>` fails first (observed on systemd 257; an ASSUMPTION on 255), so the gate is run directly. After a rollback the unit file is gone: a later `systemctl stop` runs no `ExecStop` and ends `inactive` | A12-F3, B14-F1 |
| 4.18 Interrupted install keeps the gates closed (A14-F1; C16-7; B16-F4) | `sudo $S/nftables/rollback-firewall.sh --maintenance --yes`. (a) Deterministic window before the load: in a second root shell `flock -x /run/dep-sandbox-lifecycle.lock sleep 300`; run `sudo $S/nftables/install-firewall.sh --apply --yes` (it waits for the lock), press Ctrl-C, end the `flock`. (b) During the apply: rerun the install and press Ctrl-C right after the `backup:` line (it is printed just **before** `nft -f`, so the interrupt lands before, during or after the load and the kill). After each: `ls -l /run/dep-sandbox-*`; `nft list table inet dep_sandbox >/dev/null; echo table=$?`; `sudo /usr/local/libexec/dep/sandbox-cleanup.sh --gate; echo rc=$?`; `sudo /usr/local/libexec/dep/sandbox-cleanup.sh --gate-manager; echo rc=$?`; `sudo $S/check-host.sh` rows `firewall` and `kill-pending`; then rerun `install-firewall.sh --apply --yes` | **Expected:** after (a): `/run/dep-sandbox-kill-pending` and `/run/dep-sandbox-maintenance` exist (the `ls`), the table is still absent (table=1), so `check-host.sh` shows `firewall` FAIL and prints **no** `kill-pending` row (that row is only printed while the table is loaded; 2.6.18, B18-F3); both gates rc=1. After (b): if the table is loaded, `kill-pending` FAIL unless the interrupt came after the verified kill (then only the maintenance marker may remain, and a gate still refuses while it exists); if not loaded, as after (a). The rerun never prints "nothing to do", kills, removes both markers; then both gates rc=0, `kill-pending` PASS. **FAIL if:** after an interrupt no marker exists and a gate passes; the rerun takes the shortcut while a marker exists or the table differs from the rules file. **Evidence:** the `ls` output, gate rc lines and `check-host.sh` rows after each interrupt and after the rerun. **Limits:** (b) is a timing window (the kill takes 1–2 s with no sandbox process); the in-namespace tests interrupt every step deterministically. Conntrack attribution needs `conntrack -L` (package conntrack); it can only confirm that no other component sets bits 0x06f00000 | A14-F1, A14-F3, C16-7 |
| 4.19 Host IPv6 neighbour discovery (B14-F6; B16-F4) | if the host has IPv6, with the table loaded: `nft list chain inet dep_sandbox output \| grep -E 'everything else\|host loopback\|socketless'` (counters before); `ip -6 route show default` (gateway G, device D); `ip -6 neigh del G dev D` (a **cold** entry: a warm one passes even on the broken table); `ping -6 -c3 G`; `ip -6 neigh show G dev D`; counters again | **Expected:** ping 3/3 answered, the entry REACHABLE again, and the three sandbox drop counters unchanged by the ping (neighbour solicitations carry no socket and must not hit them). **FAIL if:** the ping fails after the deletion, the entry stays INCOMPLETE/FAILED, or a drop counter rises during the ping. **Evidence:** both counter listings, ping output, neigh state. **Limits:** deleting the gateway entry costs one router round trip of IPv6 connectivity; without IPv6 the row is N/A. Without the deletion the row cannot detect the pre-2.6.15 regression (reproduced in a namespace: warm cache passes on the old table) | B14-F6 |
| 4.17 Logins denied | `getent passwd dep-sandbox`, `passwd -S dep-sandbox`, `sshd -T -C user=dep-sandbox \| grep denyusers`, `/etc/cron.deny`, `/etc/at.deny` (`check-host.sh` rows `sandbox-login`, `sandbox-ssh`, `sandbox-cron`, `sandbox-at`) | nologin shell, `L`, denied everywhere (Ubuntu 24.04 cron honours `cron.deny` for a nologin account: untested) | A12-F2 |
| 4.20 Setuid exposure (2.6.19, C18-1/C18-4) | `sudo $S/check-host.sh` row `sandbox-setuid`; `findmnt -o TARGET,FSTYPE,OPTIONS /tmp /var/tmp /var/crash /dev/shm /run "$(getent passwd dep-sandbox \| cut -d: -f6)"`. Then, on a disposable copy, make it fail once: `sudo mkdir -m 1777 /var/dep-suid-probe` on the root filesystem, run `sudo /usr/local/libexec/dep/sandbox-cleanup.sh; echo rc=$?`, `ls /run/dep-sandbox-kill-pending`, remove the directory and run the cleanup again | **Expected:** row PASS on the prepared host (every listed place `nosuid` or on a `nosuid` filesystem). With the probe directory: the row FAILs naming it, the cleanup exits 3 with "setuid exposure" and the marker stays; after removing it the cleanup exits 0. **FAIL if:** the row passes while a sandbox-writable directory sits on a filesystem mounted without `nosuid`, or the cleanup exits 0 with the probe present. **Evidence:** the row, the `findmnt` output, both cleanup rc lines. **Limits:** the scan walks every such filesystem (seconds on a cold cache) | C18-1, C18-4 |
| 4.21 Containment cgroup (2.6.19, C18-1) | with the verifier stopped: `sudo systemd-run --scope --slice=user-<uid>.slice -- sudo -u dep-sandbox sleep 60 &` and `sudo -u dep-sandbox sleep 60 &` (the second outside the slice); `sudo /usr/local/libexec/dep/sandbox-cleanup.sh; echo rc=$?`; again; `ps -u dep-sandbox` | **Expected:** first run rc=3 with "outside the containment cgroup /user.slice/user-<uid>.slice" for the second sleep and "containment violation"; both sleeps gone; the second run rc=0. **FAIL if:** the first run exits 0 or a sleep survives. **Evidence:** both runs' output. **Limits:** none known | C18-1 |
| 4.22 Conntrack admissions revoked (2.6.19, C18-2/C18-6) | needs `conntrack` (package conntrack): after a DNS lookup through a container (or `systemd-run --scope --slice=user-<uid>.slice -- sudo -u dep-sandbox dig @<resolver> example.com`), `sudo conntrack -L -m 0x02000000/0x02000000 \| wc -l` (≥ 1), then `sudo /usr/local/libexec/dep/sandbox-cleanup.sh` and the same `conntrack -L` | **Expected:** 0 admitted entries after the cleanup; the former entries show mark `0x04…` (touched, not admitted). **FAIL if:** an admitted entry survives a cleanup that exited 0. **Evidence:** both listings. **Limits:** without the package the row is NOT TESTED (the in-namespace tests cover it) | C18-2, C18-6 |
| 4.11 `setpriv --reset-env` | `setpriv --reuid dep-publisher --regid dep-publisher --init-groups --reset-env /usr/bin/env` | only the reset environment (HOME of dep-publisher, fixed PATH); the installer's user writes rely on it | A-F2 |
| 4.12 `dev.tty.legacy_tiocsti` (A10-F2) | `sysctl dev.tty.legacy_tiocsti` | `0` on Ubuntu 24.04 (legacy TIOCSTI off by default); confirms the installer's `setpriv` without a new pty cannot be used to push input into root's terminal. If `1`, run the installer from a non-interactive context or set it to 0 first | A10-F2 |

## Stage 5: Podman 4.9 test-database networking (14)

The open Phase 2.5 question: the nested Ubuntu container could not create Podman 4.9's rootless netns
for internal networks. This test runs the verifier's own code (`ContainerRuntime.create_network`,
`Verifier._start_db`, `ContainerRuntime.run`) as dep-verifier with `verifier.env`, so the result applies
to verifications.

| Op | Command | RO/MOD | Expected | Fails when | Approval |
| --- | --- | --- | --- | --- | --- |
| 5.1 Test-DB network check | `sudo $S/check-testdb-network.sh` | MOD (one internal network, the pgvector container, one sandbox container; all removed and verified removed) | exit 0; rows: db-image-pinned (digest), engine, network-internal, db-start (pg_isready + `vector`), db-no-published-port; sandbox side: positive controls sandbox-getent-db, sandbox-resolves-db, sandbox-pg-login (SCRAM login with the run's password, `vector` present), then sandbox-isolated (canaries, proxy, 1.1.1.1/8.8.8.8/9.9.9.9 closed) and sandbox-no-external-dns; db side: positive control db-probe-control (its own 127.0.0.1:5432 open), then db-isolated and db-no-external-dns; cleanup | exit 1 (an isolation or connectivity FAIL, unpinned image); exit 3 (could not run, a probe tool missing in an image, a positive control failing so isolation could not be judged, e.g. "failed to mount runtime directory for rootless netns") | yes |
| 5.2 Evidence on failure | `journalctl --user -M dep-sandbox@ -u dep-podman.service --since -10min`; `$S/host-diagnostics.sh` Podman section | RO | – | – | no |

Orb rehearsal (Podman 5.4.2), Phase 2.6.2 version: all 14 rows PASS. The Phase 2.6 version (12 rows,
without positive controls on the db side) also passed, and a negative control with reachable canaries
(`db:5432`, `127.0.0.1:5432`) gave FAIL rows and exit 1.

**If Podman 4.9 cannot provide it (D2)**, do not weaken isolation (no `--network pasta` for the database,
no published port, no host network). Safe alternatives, in order of preference:

1. Diagnose on the host first: slirp4netns present (`check-podman-compat.sh`), `XDG_RUNTIME_DIR` of
   dep-sandbox (`/run/user/<uid>`) exists and is owned by it, `podman --remote info` network backend
   netavark; re-run 5.1 after a fix.
2. **Ubuntu 26.04 LTS** (Podman 5.x, pasta 2025+, from the distribution, with security updates): re-run
   Stages 2 to 6 on it. Known issue to check there: Ubuntu's pasta AppArmor profile blocks Podman from
   signalling pasta on 26.04 (LP #2154379, #2174446).
3. Not recommended: third-party or self-built Podman 5.x on 24.04 (no distribution security updates; a
   binary outside `/usr/bin/podman` matches no AppArmor userns profile and needs its own).

## Stage 6: Photonics workload validation (15, 16)

Prerequisites: Stages 4 and 5 passed; D1 recorded (otherwise the preflight gate blocks the start);
`dep-verifier`, `dep-publisher`, `amp-runner` stopped; a Photonics task commit present on a
`dep/task-*` branch in `/srv/amp-workspaces/photonics` (produced by a documentation-only task, or a
prepared branch); confirm in GitHub that the verifier's deploy key on `wronski-tech/photonics` has **no
write access** (upstream stays read-only).

| Op | Command | RO/MOD | Expected | Fails when | Approval |
| --- | --- | --- | --- | --- | --- |
| 6.1 Preconditions only | `sudo $V/validation/run-photonics-validation.sh --branch dep/task-<id> --commit <sha>` | RO (takes `/run/dep-validation.lock` while it runs) | all PASS: no other run, one verifier, publisher stopped, proxy up, no stand-in, sampler or guard unit left, runner push URL disabled, no fork/publisher key for amp-runner, commit present, checkout trusted; exit 0 here only means "preconditions met, nothing was run" | any FAIL (exit 1, nothing changed) | no |
| 6.2 Run | same with `--yes` (optional `--upstream-url <mirror>`, `--out DIR`) | MOD (runtime drop-in in `/run`, a per-run token directory `/run/dep-validation.XXXXXXXXXX`, transient socket-activated stand-in API (systemd holds 127.0.0.1:18999 for `dep-validation-api.socket` for the whole run; `dep-verifier` BindsTo the stand-in, so it stops when the stand-in stops) serving one job with a verification ID made for this run, starts `dep-verifier` through its preflight gate) | exit 0 only when the report is bound to this run's verification ID, commit and policy hash and passes the real API's rules (`stand-in-api.py check-report`, `judge_report`): 11 steps each with exit code and duration, network only on the 3 policy network steps (uv sync, pnpm install, pnpm build); resources and cleanup printed; report and samples under unpredictable names in `/var/tmp/dep-validation/` (created 0700; an existing directory that is not root's own 0700 directory is refused) | exit 1 (verification failed or judged failed); exit 3 (gate blocked the start, no report, a report of another run, malformed report, timeout) | **yes** |

The script restores everything on exit, also on Ctrl-C, SIGTERM and SIGHUP (drop-in, token directory and
stand-in unit removed, verifier stopped; a reboot also clears `/run`). A verification stopped mid-run
(timeout, Ctrl-C) has its containers and networks (label `dep.verifier=1`) and its work directory
`/srv/dep-sandbox/work/<verification ID>` removed too, with a WARNING if any remain. The stand-in's runtime directory,
with its report, disappears when the unit stops, so nothing of one run is visible to the next. After a
SIGKILL of the script (or a crash or OOM kill), the guard unit cleans up (Phase 2.6.7, B2): right after
writing the run's owner file the script starts `dep-validation-guard.service` (a transient root unit
running `validation-lifecycle.sh guard`), which polls once a second whether the script's PID still has its
recorded kernel start time. When the script is gone without having stopped the guard first, the guard
stops dep-verifier, the sampler, the stand-in service and its socket, removes the run's containers,
networks and work directory, removes the drop-in (only when its `EnvironmentFile` is in this run's
directory) and the run directory, and reloads systemd: within about a second, not at the stand-in's
`RuntimeMaxSec` (timeout + 15 minutes, still the upper bound if the guard itself were killed). Until then
the verifier's preflight gate refuses the left-over drop-in (owner PID and start time no longer match) and
systemd keeps holding 127.0.0.1:18999, so no other local user can take the port. Residual: while the
socket unit exists, a connection from any local user starts the stand-in again (bounded by `MemoryMax`,
`TasksMax`, `RuntimeMaxSec`, no token); the verifier is never restarted (`Restart=no`, and the gate refuses
a dead owner). Further rules: one run at a time (`flock` on `/run/dep-validation.lock`, taken before
anything changes; a second run stops at its preconditions and installs no cleanup trap, so it cannot tear
down the first run's units); every `systemd-run` exit status is checked; the guard, sampler and stand-in
units must all be inactive before a run; the checkout and its venv interpreter must pass the installed
trust check (`/usr/local/libexec/dep/check-checkout-trust.sh`) before the script runs any Python from them
as root (A9). The resource sampler is a unit too (`dep-validation-sampler.service`, `BindsTo=` the
stand-in), so it ends with the stand-in, with cleanup or with the guard, and never keeps writing into
evidence files as an orphan of a killed shell (N3). The stand-in serves each connection in its own
thread, at most 12 at once (the next gets 503 unread), with 5 s per read or write and 20 s per connection
(N2); the verifier retries connection failures and 503 for every request, and a result submission whose
reply was lost, a bounded number of times (1, 2, 4, 8 s); a 409 after such a retry is reported as
ambiguous instead of guessing a status. Claims are never retried after they were sent.
It keeps the bundle of a passed verification in `/srv/dep-verified` (dep-publisher stays stopped: nothing
is pushed, no PR). It measures: duration; verifier `memory.peak`; dep-sandbox (containers) memory
maximum sampled every 2 s; dep-sandbox CPU seconds; OOM kills (`memory.events`); XFS project usage
before, during and after. Add the per-service peaks of docs/execution-plane.md section 17 (proxy, Podman
API) and `free -m` at the worst point; decide 8 versus 16 GB on `MemAvailable` (threshold 0.5 GiB).

The verifier's preflight gate (`ExecStartPre` in `dep-verifier.service`): before every start it runs the
checkout trust check (the copy in `/usr/local/libexec/dep/`, so the checkout cannot replace it), starts
dep-sandbox's Podman API and runs `check-host.sh`; any failure keeps the verifier from starting
(`journalctl -u dep-verifier` shows the failing rows), and after three failed attempts in 15 minutes the
unit stays failed. `check-host.sh` itself FAILs if the effective unit no longer has this exact sequence.
Orb evidence: "Test evidence and its conditions" below.

## Stage 7: final assessment

Fill in, with evidence files attached (diagnostics report, outputs of every script, the Stage 6 report
and samples, scan output):

| Area | Result (PASS/FAIL/WARN/NOT TESTED) | Evidence |
| --- | --- | --- |
| Host configuration and versions | | Stage 2.1 report |
| Hetzner Cloud Firewall + external scan | | 4.4 |
| Host preflight | | 4.1 |
| Sandbox controls (seccomp, caps, read-only, cgroup limits, quotas, AppArmor label) | | 4.2 |
| Network isolation IPv4 / IPv6 / proxy / DNS rebinding | | 4.3 |
| Podman 4.9 test-database network | | 5.1 |
| Photonics 11 checks through dep-verifier.service | | 6.2 |
| Resources (peak memory, CPU, disk, OOM, headroom) | | 6.2 |
| Cleanup and rollback | | 6.2, 17 |

Decision rule: any FAIL in a security control or in 5.1/6.2 → **NOT READY**; anything NOT TESTED,
INCONCLUSIVE or an unresolved decision → **READY FOR FURTHER VALIDATION**; all required controls PASS
on the real host, residual risks (at least: AppArmor unconfined containers if D1 accepted) documented
and approved by the Admin → **READY FOR CONTROLLED PILOT**. This phase never yields "production-ready".

## 17. Cleanup and rollback

| What | Command | Effect |
| --- | --- | --- |
| Stage 6 run killed (SIGKILL) | normally nothing: `dep-validation-guard.service` cleans up within seconds (`journalctl -u dep-validation-guard`). Only if the guard was killed too: `systemctl stop dep-verifier dep-validation-sampler dep-validation-api.service dep-validation-api.socket dep-validation-guard; rm -f /run/systemd/system/dep-verifier.service.d/50-validation.conf; rm -rf /run/dep-validation.*; systemctl daemon-reload` | back to the installed configuration (the script does this itself on any other exit) |
| Leftover containers | `sudo /usr/local/libexec/dep/sandbox-cleanup.sh` (kills every process with a sandbox uid and dep-sandbox's user-manager subtree, exit 0 only when none is left; also run by the verifier's `ExecStopPost` and the firewall unit's `ExecStop`); the verifier also removes leftovers at start | – |
| Services (first, B-F1 order) | `systemctl disable --now dep-verifier dep-publisher amp-runner`; `sandbox-cleanup.sh` exit 0 (no `systemctl --user -M dep-sandbox@`: it would start the manager); `rm /etc/systemd/user/sockets.target.wants/dep-podman.socket` | no container and no Podman API left |
| Firewall | `sudo $S/nftables/rollback-firewall.sh --yes` (refuses unless dep-verifier is inactive or failed and no sandbox-uid process is left; holds the lifecycle lock) | table and boot unit removed; backups kept in `/var/backups/dep-firewall/` |
| Proxy | `systemctl disable --now dep-egress.socket dep-egress` | nothing of DEP runs |
| Full removal | the rollback column of Stage 3, in reverse order; finally detach and delete the Hetzner Volume (console) | – |
| Validation artifacts | `/root/dep-validation/`, `/var/tmp/dep-validation/` | contain no secrets (reports are redacted; tokens never written there) |

## Tools added in Phase 2.6

| File | Purpose | Kind |
| --- | --- | --- |
| `infrastructure/security/host-diagnostics.sh` | Stage 2 inventory with secret redaction | RO |
| `infrastructure/security/check-testdb-network.sh` + `.py` | Stage 5 test-database network check (verifier's code path) | MOD (throwaway) |
| `infrastructure/verifier/validation/run-photonics-validation.sh` | Stage 6 run with measurements and cleanup checks | MOD (temporary) |
| `infrastructure/verifier/validation/stand-in-api.py` | one-job stand-in for the internal API (policy from the seed) | local service |
| `dep-verifier.service` `ExecStartPre` | fail-closed preflight gate: checkout trust, Podman API, check-host.sh | – |
| `infrastructure/security/check-checkout-trust.sh` | is the checkout safe to run as root (owner, write bits, path, symlinks that stay inside, the venv interpreter and its standard library); installer, gate and check-host | RO |
| `infrastructure/security/check-verifier-unit.sh` | the effective dep-verifier unit is exactly the installed template, no drop-in (validation one only during its run), clean environment, exact gate (check-host) | RO |
| `infrastructure/security/check-egress-unit.sh` | dep-egress.service and dep-egress.socket exactly their templates, no drop-ins; the proxy may bind nothing (`SocketBindDeny=any`, no allow rule; every rule line read); the socket only on 127.0.0.1:3128 (check-host) | RO |
| `infrastructure/security/check-listeners.sh` | non-loopback listeners: FAIL unless an exact exception for that socket, its cgroup (unit) and user exists; identity from the kernel, never process names (check-host) | RO |
| `infrastructure/security/listener-owner.sh` | is a loopback port held by systemd for the expected socket unit and used only by its service (stand-in API readiness, validation drop-in, egress proxy) | – |
| `infrastructure/security/trusted-path.sh` | PATH of root-owned, not group/other-writable directories only (canonical entries, never `/usr/local`), and `trusted_exec` for one binary (every symlink hop), for root-run scripts | – |
| `infrastructure/security/check-podman-runtime.sh` | Phase 2.6.9: dep-sandbox's Podman configuration (root-owned `/etc/dep-sandbox`, `/etc/systemd/user` units, exact templates, no drop-ins) and the server's uid as critical rows; what Podman reports only as INFO or FAIL, never PASS (check-host) | RO |
| `infrastructure/security/sandbox-cleanup.sh` | Phase 2.6.13: kills every sandbox-uid process and the user-manager subtree (2.6.15: root sweep first, incl. processes in namespaces the sandbox owns; bounded helper last; `/run/dep-sandbox-kill-pending`; gates refuse a non-OK identity; 2.6.17: per-uid kill over every sandbox uid instead of the helper, success only after two complete passes, retired ranges, marker before the lock wait); `--kill` (install-firewall.sh `--retire-old-ranges`); `--gate`/`--gate-manager` (start only with the installed table); `--remove-firewall` (verifier `ExecStopPost`, user@ drop-in, firewall `ExecStop`, rollback, operator) | MOD (processes, table) |
| `infrastructure/security/sandbox-identity.sh` | Phase 2.6.13: dep-sandbox's uid and subordinate ranges, recorded in `/etc/dep-firewall/sandbox-identity` (install-firewall) and judged at teardown | – |
| `infrastructure/security/safe-install.sh` | Phase 2.6.9: installer writes in service homes as that user, never following a planted link | – |
| `infrastructure/verifier/dep-egress.socket` | systemd holds 127.0.0.1:3128 for the proxy (socket activation) | unit |
| `infrastructure/verifier/db-image.ref` | the reviewed digest pin of the test-database image (installer, check-host, tests) | – |
| `infrastructure/security/safe-output-dir.sh` | private output directories, exclusive unpredictable file names | – |
| `check-network.sh` | NOT TESTED now exits 3; N/A with evidence for absent IPv6; DNS-rebinding row | MOD (throwaway) |

## Test evidence and its conditions

**No real Ubuntu host was validated, in any phase.** Everything below ran in the Amp orb (Debian 13,
kernel 6.1, Podman 5.4.2, crun 1.21, pasta 2025-05-03, systemd 257, no AppArmor), which is not the target.

Phase 2.6 (before the review):

- Gate blocked the verifier with exit 3 (AppArmor unsupported, policy `required`, the default) and
  stopped after three attempts (start limit).
- Gate blocked with exit 1 when a non-loopback listener (`envd`'s socat on port 3128) appeared. **This run
  used a temporary, orb-only `/etc/dep-verifier/host-policy.env` with `DEP_APPARMOR_POLICY=accept-unconfined`,
  written by hand for that one test and deleted right after**; it was not an operator decision and is not
  part of any installation. Under `required` the same run would have been blocked by AppArmor first.
- Photonics 11/11 through `dep-verifier.service`: the run that passed (461 s) used an orb-only runtime
  drop-in that **replaced the preflight gate with the Podman API start only** (no `check-host.sh`), because
  the orb has no AppArmor and the real gate can never open there. The run with the **real** gate was
  blocked by it (exit 3), as intended. So the Photonics pass shows the workload and the validation
  tooling, not a passing preflight.

Phase 2.6.2 (after the remediation): see docs/status.md, "Phase 2.6.2".
