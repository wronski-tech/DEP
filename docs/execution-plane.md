# Execution Plane: architecture, hardening and deployment runbook

The execution plane is the dedicated Hetzner server that runs the Amp agent, the DEP verifier and
publisher, the test sandboxes and the egress proxy. It is **not** part of the trusted Control Plane (CX33):
it runs untrusted repository code, so nothing on it may reach the Control Plane except the authenticated
DEP API, and nothing on the Control Plane trusts it beyond what the API checks.

Status labels used below:
- **Code**: implemented in this repository.
- **Orb-tested**: exercised in an Amp orb (Debian 13, kernel 6.1, systemd 257, Podman 5.4.2, crun 1.21,
  pasta 2025-05-03, real rootless Podman, real nftables, loop-mounted XFS). This is **not** the target host.
- **Host**: must be validated on the real server (Ubuntu 24.04) with the scripts named.
- **Admin**: a manual action.
- **Not implemented**.

Nothing in this document has been run on a Hetzner server.

## 1. Architecture

```
CONTROL PLANE (CX33, trusted)                         EXECUTION PLANE (dedicated server, untrusted code)
  Coolify: DEP API (FastAPI, MCP, /internal/*)         amp-runner      Amp CLI, agent workspace, local commits
           Dispatcher, PostgreSQL, Redis               dep-verifier    trusted verifier service (no runtime)
           n8n (unrelated)                             dep-sandbox     rootless Podman (all containers), no credentials
                                                       dep-egress      allowlisting HTTPS proxy
                                                       dep-publisher   pushes verified SHAs to the fork
```

### Roles on the execution plane

| User | Runs | Reads | Writes | Credentials | Network |
| --- | --- | --- | --- | --- | --- |
| `amp-runner` | Amp CLI, agent's commands | its workspace, upstream (RO key) | `/srv/amp-workspaces` | runner Amp token, upstream RO key | outbound (Amp, GitHub) |
| `dep-verifier` | verifier (Python, git, Podman **client**) | its repos | `/srv/dep-sandbox/work`, `/srv/dep-verified` | verifier token, own upstream RO key | API (HTTPS), GitHub (SSH), Podman socket |
| `dep-sandbox` | rootless Podman API, every container | agent workspace via read-only bind mount (group `amp-workspace`) | its Podman storage | none | **only** the egress proxy port and DNS (nftables by UID) |
| container (UID 10001 → subordinate UID of dep-sandbox) | repository code: the checks, git export/clone | the bind mounts of one run | run workspace, tmpfs `/tmp` | none (per-run DB password) | none / per-run internal network / pasta via proxy |
| `dep-egress` | egress proxy | `/etc/dep-egress` | nothing | none | outbound HTTPS to allowlisted hosts |
| `dep-publisher` | publisher (Python, git) | `/srv/dep-verified` | `/var/lib/dep-publisher/work` | publisher token, fork write key | API (HTTPS), GitHub (SSH) |

Group memberships (enforced by `install-verifier.sh`, checked by `check-host.sh`): `dep-verifier` ∈
`dep-sandbox`; `dep-sandbox` ∈ `amp-workspace`. Forbidden: anyone but `amp-runner` in `amp-runner` (it can
read `/etc/amp-runner/runner.env`); `dep-sandbox` in `dep-verifier`/`dep-publisher`; anyone in
`dep-publisher`; any service user in `sudo`, `admin`, `wheel`, `docker`, `lxd`, `adm`.

**Why a separate `dep-sandbox` user (change from Phase 2.3).** Phase 2.3 ran rootless Podman as
`dep-verifier`. Testing in the orb showed:
1. With pasta, a container reaches **every service bound to the host's loopback** through the address
   `169.254.1.2` (host.containers.internal), and that traffic leaves the host as the Podman user.
   Verified: a server bound to `127.0.0.1` on the host was reachable from a container.
2. A firewall rule by UID cannot separate container traffic from the verifier's own API and GitHub
   traffic if both run as `dep-verifier`. cgroup-based matching (`socket cgroupv2`) needs the
   `nft_socket` kernel module, unavailable in the orb and not verified on Ubuntu.

So containers now belong to `dep-sandbox`, which has no credentials and whose sockets the firewall
restricts. The verifier talks to dep-sandbox's Podman **API socket** (`/run/dep-sandbox/podman.sock`,
`0660 dep-sandbox:dep-verifier`) and runs no runtime itself: its unit needs no setuid helpers, so it now
sets `NoNewPrivileges=true` (Phase 2.3 could not). Only `dep-sandbox`'s user manager uses
`newuidmap`/`newgidmap` (setuid root, from `uidmap`), as every rootless Podman does.

Socket access is still powerful: whoever can use it can start containers as dep-sandbox, with any bind
mount dep-sandbox can read (its own files, the agent workspace, world-readable host files) and any
network dep-sandbox has (only the proxy). It cannot grant more than dep-sandbox has. Only `dep-verifier`
can connect.

### Network boundaries

| Source | Destination | Port | Purpose | Enforced by |
| --- | --- | --- | --- | --- |
| Dispatcher (CX33) | Amp service | 443 | start/continue agent threads on the runner | Amp; no inbound to the execution plane |
| Amp runner (`amp-runner`) | Amp service, GitHub | 443, 22 | agent operation, upstream fetch (RO key) | Hetzner firewall (outbound) |
| Verifier (`dep-verifier`) | DEP API `https://dep.lab.wronski.tech/internal/verifications/*` | 443 | claim, heartbeat, report | verifier token (API), TLS |
| Verifier | GitHub upstream | 22 | fetch the default branch | its RO deploy key |
| Publisher (`dep-publisher`) | DEP API `/internal/publications/*` | 443 | claim, heartbeat, report | publisher token |
| Publisher | GitHub fork | 22 | push the verified SHA | fork write key (only key with write) |
| Sandbox network checks (`dep-sandbox` → `dep-egress`) | allowlisted hosts (`egress-allowlist.photonics`) | 443 | `uv sync`, `pnpm install`, `pnpm build` | nftables (UID) + egress proxy |
| Sandbox, all other checks | per-run internal network (throwaway DB) or none | – | tests | netavark `--internal`, no route |
| Admin | SSH on the execution plane | 22 | administration | Hetzner firewall, sshd |

There is **no** connection from the Control Plane into the execution plane: the dispatcher reaches the
runner only through Amp, and the verifier/publisher poll the API. The API's internal endpoints accept
only IDs and reports. The Control Plane's PostgreSQL and Redis are not published (Compose network only).

Recommended (Admin, not implemented): a Hetzner Cloud Firewall on the execution plane with inbound SSH
from admin addresses only and no other inbound; optionally restrict the Control Plane's inbound 443 to
Coolify's proxy. A private network/VPN between the planes is not needed: the only traffic is HTTPS to the
public API, authenticated per role. If one is added later, the canaries and the egress proxy's
`DEP_EGRESS_DENY_NETWORKS` must include its range. TLS authenticates the API; it does not isolate
networks, which is why the sandbox is blocked from the Control Plane by firewall, not by TLS.

## 2. Threat model

| # | Threat | Path | Controls | Status |
| --- | --- | --- | --- | --- |
| T1 | Repository code steals credentials | tests read keys, tokens, env | containers get no host paths but the run's, no runtime socket, env from a fixed list; keys are in other users' 0700 homes; dep-sandbox owns none | Code; orb-tested (canaries) |
| T2 | Repository code reaches internal services | pasta host-loopback mapping, LAN, metadata, Control Plane, other containers | nftables: dep-sandbox sockets may reach only the proxy port and DNS; proxy refuses non-public addresses; verifier self-test before network checks | Code; orb-tested (negative tests, control run without firewall) |
| T3 | Exfiltration via allowed egress | network checks run lifecycle scripts | only allowlisted hosts on 443; no credentials to exfiltrate; repository source is not secret from the agent | Accepted residual risk (package registries can receive data) |
| T4 | Container escape | kernel or runtime bug | rootless user namespace (escape lands in dep-sandbox or a subordinate UID), no capabilities, `no-new-privileges`, hardened seccomp denying namespaces, mount, keyring, ptrace, bpf | Code; orb-tested; kernel exploits remain possible |
| T5 | Resource exhaustion | memory, CPU, fork bomb, disk | cgroup v2 limits via delegated controllers, PID limit, XFS project quotas, tmpfs sizes, one run at a time, timeouts | Code; orb-tested (host cgroup values, OOM, fork bomb, ENOSPC) |
| T6 | Persistence after a run | containers left running | every container removed after its command; leftovers removed at start; `--init`; SIGTERM-ignoring containers killed | Code; orb-tested |
| T7 | Agent tampers with verification | agent edits repo config/hooks, moves branch | git never runs on the agent repo outside a container; tip must equal the reported SHA; policy hash | Phase 2.3; tested |
| T8 | Agent or verifier obtains push rights | read fork key | fork key 0600 dep-publisher, hidden by `InaccessiblePaths` in other units | Phase 2.3; orb-tested |
| T9 | Sandbox reads the agent's Amp token | group amp-runner can read runner.env | dep-sandbox is in `amp-workspace` (workspace tree only), never `amp-runner` | Code; found and fixed in this phase (check-host.sh caught it) |
| T10 | Verifier code or socket abused | compromise of dep-verifier | dep-verifier can start containers as dep-sandbox, which has nothing; verifier unit has NoNewPrivileges, ProtectSystem=strict, InaccessiblePaths | Code |
| T11 | AppArmor not confining containers | rootless Podman does not apply containers-default (podman#15874) | seccomp + user namespace + no capabilities | Accepted residual risk; Host check reports it |

## 3. Server requirements

| | Minimum | Measured basis |
| --- | --- | --- |
| OS | Ubuntu 24.04 LTS, kernel ≥ 5.15 (24.04 ships 6.8) | scripts target it; orb tests ran on Debian 13 |
| CPU | 4 vCPU | sandbox 1.5 CPU, DB 1.0, agent 1.5 |
| RAM | 8 GiB | see section 13 |
| Disk | 80 GB root + sandbox filesystem ≥ 60 GB (a Hetzner Volume, or a preallocated image) | images 0.9 GB, work peak 1.5 GiB per run |
| Filesystem | XFS with project quotas for `/srv/dep-sandbox` | ext4 has project quotas only with a feature flag set at mkfs; not supported by the scripts |
| Swap | optional; containers cannot use it (`--memory-swap` = `--memory`) | |

## 4. Installation order

All commands as root on the execution host, from a root-owned DEP checkout at `/opt/dep` (not under
`/home`, which the units hide). Each script is idempotent and stops on the first error.

```sh
# 0. Packages (also installed by the scripts) and the sandbox filesystem
apt-get install -y podman crun uidmap passt fuse-overlayfs nftables xfsprogs
/opt/dep/infrastructure/security/setup-sandbox-fs.sh --device /dev/sdb               # dry run
/opt/dep/infrastructure/security/setup-sandbox-fs.sh --device /dev/sdb --format --apply   # new volume only
# 1. Agent runner (user amp-runner, group amp-workspace, workspace, RO key, unit)
/opt/dep/infrastructure/runner/install-runner.sh
# (add the printed key to GitHub, then)
/opt/dep/infrastructure/runner/install-runner.sh --clone git@github-photonics-upstream:wronski-tech/photonics.git
# 2. Verifier, publisher, sandbox runtime, egress proxy, seccomp profile, firewall
/opt/dep/infrastructure/verifier/install-verifier.sh --dep-checkout /opt/dep
# 3. Secrets (Admin): tokens and fork settings in /etc/dep-verifier/verifier.env, /etc/dep-publisher/publisher.env;
#    add the Control Plane address to DEP_VERIFIER_EGRESS_CANARIES and DEP_EGRESS_DENY_NETWORKS
# 4. Proxy, then the three checks; all must exit 0
systemctl start dep-egress
/opt/dep/infrastructure/security/check-host.sh
/opt/dep/infrastructure/security/check-sandbox.sh
/opt/dep/infrastructure/security/check-network.sh --control-plane <CX33_PUBLIC_IP>:443 --control-plane <CX33_PUBLIC_IP>:22
# 5. Start the services
systemctl start dep-verifier dep-publisher amp-runner
```

`install-verifier.sh` loads the firewall itself (step 9 of the script, via `install-firewall.sh --apply
--yes`), after building the sandbox image and pulling `pgvector/pgvector:pg16`: once the firewall is
active, dep-sandbox can no longer reach registries. Orb-tested: the full sequence, a second run that
changes nothing, and the three checks afterwards.

## 5. Rootless Podman (dep-sandbox)

Configuration installed by `install-verifier.sh` (files in `infrastructure/verifier/sandbox-user/`):

- Subordinate IDs: `dep-sandbox:400000:65536` in `/etc/subuid` and `/etc/subgid` (the script refuses an
  overlap). Container UID 10001 becomes host UID 410000.
- `loginctl enable-linger dep-sandbox`: a user manager (`user@<uid>.service`) runs without a login and
  owns the containers' cgroups.
- `~/.config/containers/containers.conf`: `runtime = "crun"`, `cgroup_manager = "systemd"`,
  `default_rootless_network_cmd = "pasta"`, `pasta_options = ["--no-map-gw"]`,
  `host_containers_internal_ip = "none"`, `base_hosts_file = "none"`, `log_driver = "k8s-file"` with
  `log_size_max = 8 MiB`.
- `~/.config/containers/storage.conf`: overlay driver, `graphroot = /srv/dep-sandbox/storage` (quota
  project 2002). Native overlay in a user namespace (kernel ≥ 5.13); `fuse-overlayfs` is the fallback.
- `dep-podman.socket` + `dep-podman.service` (user units): `podman system service --time=0` on
  `/run/dep-sandbox/podman.sock`; `/etc/tmpfiles.d/dep-sandbox.conf` recreates the directory at boot.
- `/dev/net/tun` must be `0666` (Ubuntu default) for pasta.
- Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns=1`; the `podman`, `crun` and other
  profiles shipped in `/etc/apparmor.d/` grant `userns`. `check-host.sh` fails if the restriction is on
  and no such profile exists. **Host**: not verified (the orb has no AppArmor).

Verifier settings that use it: `DEP_VERIFIER_RUNTIME=podman`,
`DEP_VERIFIER_CONTAINER_HOST=unix:///run/dep-sandbox/podman.sock`, `DEP_VERIFIER_EXPORT_GROUP=keep-groups`
(crun annotation `run.oci.keep_original_groups=1`, so the export container keeps dep-sandbox's
`amp-workspace` membership; `--group-add keep-groups` is refused by remote Podman).

Rootless file access: the container user maps to a subordinate UID in no host group, so it reaches the
run's bind mounts through their "other" bits. The verifier creates each run directory `0711` inside
`/srv/dep-sandbox/work` (`2750 dep-verifier:dep-sandbox`), `input/` `0755`, workspace and export `0777`;
no other host user can traverse `work/`. Orb-tested.

Cleanup: every container is removed after its command (`podman rm --force`), leftovers labelled
`dep.verifier=1` are removed when the verifier starts, the run directory is deleted by a container
running as the sandbox user and then by the verifier. Orb-tested: no containers, networks or run
directories after a full Photonics run; a SIGTERM-ignoring container is killed.

## 6. cgroups v2 and systemd

Required: unified cgroup v2 and the `cpu`, `memory` and `pids` controllers delegated to
`user@<dep-sandbox uid>.service` (systemd's default `Delegate=pids memory cpu` for user managers since
v244). `install-verifier.sh` fails if they are not delegated; `check-host.sh` re-checks.

Orb-tested, read from the **host** cgroup of a container started through the socket
(`/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service/user.slice/libpod-<id>.scope/container`):
`memory.max=134217728`, `memory.swap.max=0`, `cpu.max=50000 100000`, `pids.max=32` for `--memory 128m
--cpus 0.5 --pids-limit 32`. Behaviour: a 400 MiB allocation under a 64 MiB limit is OOM-killed (exit
137); a 200-process fork loop hits the PID limit; a busy loop under `--cpus 0.5` used 2515 ms of CPU in
5 s and was throttled 50 times.

Units (`systemd-analyze verify` passes for all; `dep-egress` exposure score 1.3):

| Setting | amp-runner | dep-verifier | dep-publisher | dep-egress |
| --- | --- | --- | --- | --- |
| User | amp-runner | dep-verifier (+ dep-sandbox) | dep-publisher | dep-egress |
| NoNewPrivileges | yes | **yes** (new) | yes | yes |
| ProtectSystem / ProtectHome / PrivateTmp | strict / yes / yes | strict / yes / yes | strict / yes / yes | strict / yes / yes |
| PrivateDevices | yes | yes (new) | yes | yes |
| ReadWritePaths | /var/lib/amp-runner, /srv/amp-workspaces | /var/lib/dep-verifier, /srv/dep-sandbox/work, /srv/dep-verified | /var/lib/dep-publisher | none |
| InaccessiblePaths | verifier/publisher state and env | publisher, runner, sandbox state, agent workspace | verifier, runner, workspace | everything under /srv and all DEP state |
| RestrictAddressFamilies | UNIX INET INET6 NETLINK | UNIX INET INET6 | UNIX INET INET6 | INET INET6 UNIX |
| CapabilityBoundingSet | empty | empty | empty | empty |
| RestrictNamespaces | – | yes | – | yes |
| MemoryDenyWriteExecute | – (Node JIT) | yes | – | yes |
| SystemCallFilter | – | @system-service | @system-service | @system-service, not @privileged @resources |
| Limits | CPUQuota 150 %, MemoryMax 2G, TasksMax 512 | MemoryMax 512M, TasksMax 256 | 256M, 64 | 256M, 64 |

The verifier unit `Requires=dep-sandbox-firewall.service`: it does not start without the firewall. The
agent unit keeps no `MemoryDenyWriteExecute` (the Amp CLI runs Node.js, whose JIT needs W+X memory).
dep-sandbox's own user manager is a standard `user@.service` and keeps setuid `newuidmap`, which is what
rootless Podman requires.

## 7. Firewall (nftables)

Files: `infrastructure/security/nftables/dep-sandbox.nft.in` (template), `install-firewall.sh`,
`rollback-firewall.sh`.

Rules (table `inet dep_sandbox`, output and input hooks at priority `filter - 10`):

```
meta skuid != <dep-sandbox uid> accept               # everyone else: untouched (SSH, services, admin)
ct state established,related accept
oifname "lo" tcp dport 3128 accept                   # the egress proxy (pasta delivers via lo, see below)
oifname "lo" drop                                    # every other host service
ip daddr @dns4 udp/tcp dport 53 accept               # configured resolvers only
ip6 daddr @dns6 udp/tcp dport 53 accept
drop                                                 # internet, LAN, metadata, Control Plane, host addresses
input: ct state new meta skuid <dep-sandbox uid> drop   # no inbound to sandbox sockets
```

pasta delivers a container's connection to `169.254.1.2:<port>` through the host's loopback interface
with the host's primary address as destination (verified with nft counters), so the proxy rule matches
the port on `lo`, and the proxy listens on `0.0.0.0:3128`. The Hetzner firewall must not expose 3128.

Safety of `install-firewall.sh`: touches only its own table; never flushes the ruleset or edits
`/etc/nftables.conf` (a separate unit `dep-sandbox-firewall.service` loads the file at boot); refuses a
sandbox UID shared with another user and loopback resolvers; renders and validates with `nft -c`;
default is a dry run with the diff; `--apply` asks for confirmation (`--yes` skips); backs up the full
ruleset to `/var/backups/dep-firewall/`; loading is atomic; re-running with the same input changes
nothing. Because the rules match only dep-sandbox's sockets, an administrator's SSH session cannot be cut.

Rollback: `rollback-firewall.sh` (refuses while `dep-verifier` runs unless `--force`), which removes the
table and the boot unit and keeps backups. Orb-tested: dry run leaves no table; apply; second apply
"nothing to do"; Docker's iptables-nft tables untouched; rollback; boot unit restart reloads the table.

**Not relying on container flags.** With the table removed, the same probes reached host SSH via
`169.254.1.2:22`, the metadata address, a Docker-network PostgreSQL, the "Control Plane" stand-in and the
internet directly (7 of 32 checks failed). With the table, all passed.

## 8. Network policy for checks

| Category | Commands (Photonics) | Network | Database |
| --- | --- | --- | --- |
| No network | ruff ×2, mypy, alembic ×2, pytest, pnpm lint, pnpm test | `--network none` or the per-run `--internal` network | yes, on the internal network |
| Dependency preparation | `uv sync --frozen`, `pnpm install --frozen-lockfile` | pasta, HTTPS via the egress proxy only | no |
| Network-dependent build | `pnpm build` (`next/font/google` downloads fonts) | pasta, HTTPS via the egress proxy only | no |

Measured through the proxy (all three passed): `pypi.org`, `files.pythonhosted.org` (uv),
`registry.npmjs.org` (corepack fetching pnpm 12 and pnpm install), `fonts.googleapis.com`,
`fonts.gstatic.com` (next build). That is the shipped allowlist (`egress-allowlist.photonics`).

The proxy (`apps/api/src/dep_api/egress_proxy.py`, unit `dep-egress`): only `CONNECT host:443`; host names
only (no IP literals); allowlist match; resolves the name itself and refuses if **any** address is not
global (private, loopback, link-local incl. 169.254.169.254, CGNAT, ULA, NAT64, IPv4-mapped, plus
`DEP_EGRESS_DENY_NETWORKS`), then connects to the checked address (no DNS rebinding between check and
connect); 256 concurrent tunnels; idle timeout; logs host, decision and byte counts, never content. No
TLS interception.

Before the first network check of every run the verifier probes `DEP_VERIFIER_EGRESS_CANARIES` (host
SSH via pasta, metadata, a public IP directly, private ranges, the Control Plane) from a pasta container
and requires them closed and the proxy open; otherwise the run stops as an infrastructure error (not
reported; retried after the fix). Orb-tested both ways.

An internal network is not assumed to isolate on its own: `check-network.sh` probes from it too (no route
to the internet; the peer on the same network reachable, as intended for the database).

## 9. Seccomp

`infrastructure/security/seccomp/dep-sandbox.json` is the runtime's maintained default profile
(`containers-common` 0.62.2, sha256 `a3799372…0ccb` of `/usr/share/containers/seccomp.json`) with these
changes only:

| Change | Why |
| --- | --- |
| `unshare`, `setns`, `mount`, `umount`, `umount2`, `pivot_root`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `move_mount`, `open_tree`, `mount_setattr` → EPERM | the default allows them unconditionally; in a rootless container `unshare(CLONE_NEWUSER)` then `mount` succeeded (verified), the usual first step of kernel exploits via user namespaces |
| `clone` allowed only without namespace flags (masked argument check); `clone3` → ENOSYS (glibc falls back to `clone`) | seccomp cannot read clone3's flag struct |
| `keyctl`, `add_key`, `request_key` → EPERM | kernel keyring has a history of bugs; no check needs it |
| `ptrace`, `process_vm_readv`, `process_vm_writev` → EPERM | no debugging of other processes |

Every other rule and the default action are unchanged. The profile is passed explicitly on every
container (`--security-opt seccomp=/etc/dep-verifier/seccomp.json`), so an unreadable profile makes the
container fail instead of running unconfined (tested). Orb-tested with real syscalls: with the runtime
default, `unshare`, `mount`, `keyctl` and `ptrace` succeed; with this profile they return EPERM, `bpf`,
`perf_event_open`, `userfaultfd`, `kexec_load`, `init_module`, `open_by_handle_at` stay denied, and fork,
`subprocess`, Node `child_process` and all 11 Photonics checks work. Regenerate after a
`containers-common` upgrade with `infrastructure/security/seccomp/derive.py` (see the README there), then
rerun `check-sandbox.sh` and a Photonics verification.

## 10. AppArmor

Rootless Podman does not apply the `containers-default` AppArmor profile to containers (it is applied
only for root; podman issue #15874). On Ubuntu 24.04, AppArmor still matters for rootless Podman because
the `podman`/`crun` profiles are what allow unprivileged user namespaces at all. The orb kernel has no
AppArmor (LSMs: capability, landlock), so nothing about AppArmor is verified here.

Decision required (Admin): accept "no AppArmor confinement of sandbox containers" as a residual risk,
with seccomp + user namespace + no capabilities + no-new-privileges as the container boundary, or invest
in a custom AppArmor profile loaded by root and passed with `--security-opt apparmor=<profile>` (Podman
then requires it to be loaded; not implemented, would need testing of all checks). `check-host.sh`
reports AppArmor as WARN, `check-sandbox.sh` shows the profile containers actually get.

## 11. Disk quotas

Mechanism: a dedicated XFS filesystem at `/srv/dep-sandbox` mounted with `prjquota`, two projects with
hard limits (`setup-sandbox-fs.sh`): `work` (project 2001, default 20 GiB; the verifier's work directory
and every sandbox workspace) and `storage` (2002, default 30 GiB; dep-sandbox's images and layers).
Containers have read-only root filesystems; `/tmp` is a tmpfs (64–256 MiB, counted in memory); the test
database is a tmpfs inside its 1 GiB memory limit. So nothing a check writes reaches the root filesystem.

Per-run allocation = the `work` quota, because only one verification runs at a time (one verifier
process, one claim at a time). Before each run the verifier fails closed if `statvfs(work_dir)` reports
more than `DEP_VERIFIER_WORK_QUOTA_MAX_MB` (an XFS project quota with the inherit flag reports itself as
the filesystem size, so a missing quota is detected) or less than `DEP_VERIFIER_MIN_FREE_MB` free.

Orb-tested on a loop-mounted XFS image: a container writing until failure stopped at exactly the quota
(1 GiB, then 2.5 GiB) with ENOSPC; the root filesystem was unchanged; the verifier refused a work
directory without a quota (test). Photonics peak in `work`: 1547 MiB. ext4 is not supported (fails
`setup-sandbox-fs.sh` and `check-host.sh`). Disk monitoring: `check-host.sh` (free space), the verifier's
per-run check, `xfs_quota -x -c 'report -p -h' /srv/dep-sandbox`.

## 12. PostgreSQL sandbox

Per run: a dedicated `--internal` network (`dep-v-<id>`), no published port, alias `db`, user 999, no
capabilities, `no-new-privileges`, the seccomp profile, read-only root, data and socket directories on
tmpfs (data size = half the memory limit), `--memory 1024m --memory-swap 1024m`, `--cpus 1.0`,
`--pids-limit 256`, `fsync=off`. A random 48-hex password per run, scrubbed from recorded output.
Destroyed (container and network) after the run, also on failure; nothing persists.

The 512 MiB failure in Phase 2.3: tmpfs pages count against the container's memory limit; PostgreSQL
was restarted at the limit (peak 504 MiB). With 1 GiB, the peaks were 633 MiB (Docker) and 646 MiB
(rootless Podman). The default stays 1 GiB.

Logging: `k8s-file` driver with `--log-opt max-size=8m` (Podman truncates at that size; Docker uses
`json-file` with `max-file=2`), deleted with the container. PostgreSQL runs with `log_statement=none`,
`log_min_error_statement=panic`, `log_connections=off`, so statements and parameters are never logged.
When a check that used the database fails, the last 200 log lines (password scrubbed, at most 8 KB) are
appended to that step's stderr. Tested (Docker): a malformed connection's server-side error appears in
the failing step without credentials.

The ephemeral database cannot reach the Control Plane PostgreSQL (internal network: no route; and the
dep-sandbox firewall), and nothing can reach it after the run (destroyed).

## 13. Capacity (4 vCPU / 8 GiB)

Measured peaks (orb, rootless Podman, full Photonics run, 419 s, 11/11 passed):

| Component | Peak | Limit |
| --- | --- | --- |
| sandbox, `pnpm build` | 1665 MiB | 2048 MiB |
| sandbox, `pnpm install` | 1402 MiB | 2048 MiB |
| sandbox, `mypy` / `pytest` | 543 / 284 MiB | 2048 MiB |
| test database (whole run) | 646 MiB | 1024 MiB |
| verifier process | not measured (< 100 MiB expected) | 512 MiB |
| egress proxy | not measured | 256 MiB |
| Amp runner (Phase 1 measurement) | ~170 MiB + the agent's own commands | 2048 MiB |
| work directory | 1547 MiB | quota |

Concurrent worst case during a verification: sandbox 2.0 + DB 1.0 (limits) + verifier 0.5 + proxy 0.25
+ publisher 0.25 + agent 2.0 = **6.0 GiB**, plus OS, systemd, Podman API and page cache ≈ 1 GiB:
**7.0 GiB of 7.6 GiB usable**. Measured, the sandbox and DB peaks overlap at ≈ 2.3 GiB, so a typical
verification needs ≈ 3 GiB next to an active agent. CPU: sandbox 1.5 + DB 1.0 + agent 1.5 = 4.0 vCPU at
most. Verdict: **sufficient for one verification at a time**, with about 0.6 GiB headroom in the worst
case where every limit is reached at once. Do not raise limits or add concurrent verifications without
measuring on the target. If the agent's own builds grow beyond 2 GiB, use 16 GiB (e.g. CX43) rather than
lowering sandbox limits.

Performance measurement on the target (Host): run one verification of a documentation-only commit and
record `journalctl -u dep-verifier` durations, container peaks from
`/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service/user.slice/libpod-*.scope/memory.peak`,
`xfs_quota -x -c 'report -p' /srv/dep-sandbox`, and `systemd-cgtop`. The orb driver used for the numbers
above samples exactly these files every 0.5 s.

## 14. Smoke tests and acceptance

| Script | What it proves | Orb result |
| --- | --- | --- |
| `check-host.sh` | read-only preflight: OS, kernel, CPU, RAM, disk, cgroups and delegation, user namespaces, subuid/subgid, newuidmap, `/dev/net/tun`, Podman rootless/storage/runtime/network, seccomp, AppArmor, firewall and boot unit, egress proxy, quotas and project IDs, users and groups, file permissions, credential isolation from dep-sandbox, unit hardening | 61 PASS, 0 FAIL, 4 WARN (not Ubuntu, no swap, no AppArmor, extra orb listeners) |
| `check-sandbox.sh` | starts real containers like the verifier: UID/GID, capabilities, NoNewPrivs, seccomp mode and denied syscalls, AppArmor, memory/CPU/PID limits inside and in the host cgroup, OOM, fork bomb, CPU throttling, canary files, host paths, read-only root, disk quota ENOSPC, `/tmp` tmpfs, no sockets, network blocks, proxy, cleanup | 47 PASS, 0 FAIL |
| `check-network.sh` | host loopback, pasta host mapping, host addresses, gateway, IPv6 loopback, 5 metadata endpoints, RFC 1918, CGNAT, ULA, link-local, Control Plane (`--control-plane`), extra targets, direct internet, other containers, internal network, proxy allow/deny (allowlisted, not allowlisted, IP literal, wrong port, localhost), DNS, cleanup | 32 PASS, 0 FAIL |

Acceptance criteria before the first real task: all three exit 0 on the target host with
`--control-plane` set to CX33's address; `check-network.sh` run once with the firewall rolled back shows
failures (proves the firewall is what blocks); one verification of a documentation-only commit passes and
its measurements fit section 13.

## 15. Updating images, rollback, monitoring, troubleshooting

**Updating images**: dep-sandbox cannot reach registries while the firewall is active. Stop the verifier,
`rollback-firewall.sh`, rebuild (`podman build` as dep-sandbox, see install-verifier.sh step 4),
`install-firewall.sh --apply`, run the three checks, start the verifier.

**Rollback of the whole phase**: stop `dep-verifier dep-publisher dep-egress`; `rollback-firewall.sh`;
`systemctl --user -M dep-sandbox@ disable --now dep-podman.socket`; `loginctl disable-linger
dep-sandbox`; leave the filesystem and users in place (no data loss) or remove them deliberately.

**Monitoring**: `journalctl -u dep-verifier -u dep-publisher -u dep-egress` (JSON; egress lines show every
allowed and refused host), `nft list table inet dep_sandbox` (drop counters rising outside network checks
mean something tried to escape), `xfs_quota -x -c 'report -p -h' /srv/dep-sandbox`, `check-host.sh`
daily (read-only).

**Troubleshooting**:
- `cannot clone: Operation not permitted` from Podman: the caller runs Podman locally instead of through
  the socket (check `DEP_VERIFIER_CONTAINER_HOST`), or the AppArmor userns restriction lacks a profile.
- `Failed to open() /dev/net/tun`: `/dev/net/tun` is not 0666.
- `egress firewall not effective` in the verifier log: a canary is reachable; run `check-network.sh`.
- `the egress proxy … is not reachable`: `dep-egress` not running or not on `0.0.0.0:3128`.
- `no disk quota is in effect`: `/srv/dep-sandbox` not mounted with `prjquota` or the project lost its
  inherit flag; re-run `setup-sandbox-fs.sh --apply`.
- `unknown mount option "uid=999"`: an old verifier with Docker-only tmpfs options against Podman.
- Permission denied on `/input` in a container: run directory modes (section 5).
