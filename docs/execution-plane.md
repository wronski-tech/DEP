# Execution Plane: architecture, hardening and deployment runbook

The execution plane is the dedicated Hetzner server that runs the Amp agent, the DEP verifier and
publisher, the test sandboxes and the egress proxy. It is **not** part of the trusted Control Plane (CX33):
it runs untrusted repository code, so nothing on it may reach the Control Plane except the authenticated
DEP API, and nothing on the Control Plane trusts it beyond what the API checks.

Status labels used below:
- **Code**: implemented in this repository.
- **Orb-tested**: exercised in an Amp orb (Debian 13, kernel 6.1, systemd 257, Podman 5.4.2, crun 1.21,
  pasta 2025-05-03, real rootless Podman, real nftables, loop-mounted XFS). This is **not** the target host.
- **Ubuntu-container-tested**: exercised in a disposable, privileged `ubuntu:24.04` container on the orb
  (Ubuntu's own packages: Podman 4.9.3, crun 1.14.1, pasta 2024-02-20, netavark 1.4.0, nftables 1.0.9),
  but on the orb's kernel 6.1 without AppArmor and without systemd as PID 1. It validates package
  behaviour (pasta address mapping, Podman CLI and API, crun, seccomp, nft syntax), **not** host
  properties (AppArmor, cgroup delegation, systemd units, the Ubuntu 6.8 kernel). Section 16.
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

**Required (Admin, not testable from the host):** a Hetzner Cloud Firewall on the execution plane that
allows inbound TCP 22 from the administrators' addresses only and drops every other inbound connection,
IPv4 and IPv6, in particular TCP 3128 (the egress proxy). This is the outer of three layers for the proxy
(section 7); the host never relies on it alone. Optionally restrict the Control Plane's inbound 443 to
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
| T11 | AppArmor not confining containers | rootless Podman applies no profile and refuses named ones (podman#15874; also on 4.9) | seccomp + user namespace + no capabilities + no-new-privileges | **Open: needs an Admin policy decision** (section 10); preflight FAILs until `accept-unconfined` is recorded |
| T12 | Egress proxy used as a public or local relay | Phase 2.4 bound it to `0.0.0.0:3128`; any client reaching the port could tunnel to the allowlist | proxy listens on 127.0.0.1 only and refuses other listen addresses and non-loopback peers; nftables drops 3128 on every interface but `lo` and from every local user but dep-sandbox; Hetzner Cloud Firewall | Fixed in Phase 2.5; orb-tested and Ubuntu-container-tested (section 7) |

## 3. Server requirements

| | Minimum | Measured basis |
| --- | --- | --- |
| OS | Ubuntu 24.04 LTS, kernel ≥ 5.15 (24.04 ships 6.8; HWE 7.0) | scripts target it; orb tests ran on Debian 13; package behaviour in an Ubuntu container (section 16) |
| Packages | podman crun uidmap passt slirp4netns catatonit fuse-overlayfs netavark aardvark-dns nftables xfsprogs, uv | `--no-install-recommends` leaves out catatonit, netavark, aardvark-dns and slirp4netns on Ubuntu; each is required (section 16) |
| CPU | 4 vCPU | sandbox 1.5 CPU, DB 1.0, agent 1.5 |
| RAM | 8 GiB | see section 13 |
| Disk | 80 GB root + sandbox filesystem ≥ 60 GB (a Hetzner Volume, or a preallocated image) | images 0.9 GB, work peak 1.5 GiB per run |
| Filesystem | XFS with project quotas for `/srv/dep-sandbox` | ext4 has project quotas only with a feature flag set at mkfs; not supported by the scripts |
| Swap | optional; containers cannot use it (`--memory-swap` = `--memory`) | |

## 4. Installation order

**This is a procedure for the administrator of the real host. Nothing here was executed on a Hetzner
server in this project; Phase 2.5 ran the scripts only in the orb and in a disposable Ubuntu container.**

All commands as root on the execution host, from a root-owned DEP checkout at `/opt/dep` (not under
`/home`, which the units hide). Each script is idempotent and stops on the first error.

1. **Prepare a dedicated Ubuntu 24.04 host** (nothing else on it: no Docker, no Coolify). Attach a
   separate volume for `/srv/dep-sandbox`.
2. **Configure the Hetzner Cloud Firewall** (Admin, in the Hetzner console): inbound TCP 22 from admin
   addresses only; nothing else inbound, IPv4 and IPv6. Outbound: allow (the host firewall restricts the
   sandbox).
3. **Install and verify packages**: `apt-get install --no-install-recommends podman crun uidmap passt
   slirp4netns catatonit fuse-overlayfs netavark aardvark-dns nftables xfsprogs`; install `uv` (from its
   official installer or package); then `infrastructure/security/check-podman-compat.sh` must exit 0.
4. **Verify AppArmor**: `aa-status` shows AppArmor enabled with the `podman` and `crun` profiles loaded;
   `sysctl kernel.apparmor_restrict_unprivileged_userns` (1 on Ubuntu). Decide the AppArmor policy
   (section 10) and record it in `/etc/dep-verifier/host-policy.env`.
5. **Run the read-only preflight**: `check-host.sh`. Before installation most rows FAIL or are NOT TESTED;
   read the OS, kernel, CPU, RAM, swap, cgroup, userns and AppArmor rows now.
6. **Prepare the XFS storage**: `setup-sandbox-fs.sh --device /dev/sdb` (dry run), then `--format --apply`
   on the new, empty volume only.
7. **Install the runner**: `install-runner.sh`, add the printed key, `install-runner.sh --clone ...`.
8. **Install verifier and sandbox**: `install-verifier.sh --dep-checkout /opt/dep` (users, rootless Podman
   for dep-sandbox, images, seccomp profile, proxy settings, verifier settings with the proxy at the
   default gateway, units enabled but not started).
9. **Configure firewall and proxy**: `install-verifier.sh` already ran `install-firewall.sh --apply --yes`;
   review `nft list table inet dep_sandbox`; fill tokens and fork settings (Admin), add the Control Plane
   address to `DEP_VERIFIER_EGRESS_CANARIES` and `DEP_EGRESS_DENY_NETWORKS`; `systemctl start dep-egress`.
10. **Run host checks**: `check-host.sh` must exit 0 (1 = a FAIL, 3 = a critical control NOT TESTED).
11. **Run sandbox smoke tests**: `check-sandbox.sh` must print `RESULT: PASS`.
12. **Run network isolation tests**: `check-network.sh --control-plane <CX33_IP>:443 --control-plane
    <CX33_IP>:22` must print `RESULT: PASS` (exit 0). Exit 3 (INCONCLUSIVE) is not a pass: read the rows.
    IPv6 rows are conclusive only if the host has IPv6.
13. **Controlled rollback test, in a disposable environment only** (a throwaway VM with the same image,
    never the real host): `rollback-firewall.sh --yes`, `check-network.sh` must FAIL on the isolation
    rows, `install-firewall.sh --apply --yes`, `check-network.sh` must pass again.
14. **One documentation-only verification task** with `dep-verifier` started (`systemctl start
    dep-verifier`), watched in `journalctl -u dep-verifier`.
15. **Inspect resource usage** (section 17) and compare with section 13.
16. **Only then consider enabling the Photonics workflow** (`systemctl start dep-publisher amp-runner`).

`install-verifier.sh` loads the firewall itself (step 9 of the script), after building the sandbox image
and pulling `pgvector/pgvector:pg16`: once the firewall is active, dep-sandbox can no longer reach
registries. It restarts dep-sandbox's Podman API service so a changed `containers.conf` takes effect
(found in testing: the running service kept the old pasta options). Orb-tested: the full sequence, a
second run that changes nothing, and the three checks afterwards.

## 5. Rootless Podman (dep-sandbox)

Configuration installed by `install-verifier.sh` (files in `infrastructure/verifier/sandbox-user/`):

- Subordinate IDs: `dep-sandbox:400000:65536` in `/etc/subuid` and `/etc/subgid` (the script refuses an
  overlap). Container UID 10001 becomes host UID 410000.
- `loginctl enable-linger dep-sandbox`: a user manager (`user@<uid>.service`) runs without a login and
  owns the containers' cgroups.
- `~/.config/containers/containers.conf`: `runtime = "crun"`, `cgroup_manager = "systemd"`,
  `network_backend = "netavark"`, `default_rootless_network_cmd = "pasta"` (Ubuntu's default is
  slirp4netns), `pasta_options = ["--map-gw"]` (the container's gateway address is translated to the
  host's 127.0.0.1, the only way to reach the loopback-only proxy that works with both pasta 2024-02-20
  and 2025; section 16), `host_containers_internal_ip = "none"`, `base_hosts_file = "none"`,
  `log_driver = "k8s-file"` with `log_size_max = 8 MiB`.
- `~/.config/containers/storage.conf`: overlay driver, `graphroot = /srv/dep-sandbox/storage` (quota
  project 2002). Native overlay in a user namespace (kernel ≥ 5.13); `fuse-overlayfs` is the fallback.
- `dep-podman.socket` + `dep-podman.service` (user units): `podman system service --time=0` on
  `/run/dep-sandbox/podman.sock`; `/etc/tmpfiles.d/dep-sandbox.conf` recreates the directory at boot.
- `/dev/net/tun` must be `0666` (Ubuntu default) for pasta.
- Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns=1` (`/usr/lib/sysctl.d/10-apparmor.conf`);
  the `podman` and `crun` profiles shipped by the `apparmor` package (`flags=(unconfined)`, `userns,`) are
  what allow rootless Podman to create user namespaces. `check-host.sh` fails if the restriction is on and
  no podman profile is loaded. **Host**: not verified (the orb has no AppArmor).
- Python: DEP needs 3.13 and Ubuntu 24.04 ships 3.12, so `uv` installs an interpreter; `install-verifier.sh`
  puts it in `/opt/dep-python` (not root's home, which the services cannot read) and checks that
  dep-egress can run the venv (Ubuntu-container-tested: with the default location the proxy failed with
  "Permission denied").

At start the verifier asks the Podman API for its version and host data and refuses to run unless it is
Podman ≥ 4.9, rootless, seccomp enabled, crun, netavark and cgroup v2 (`ContainerRuntime.check_compat`;
fail closed). Orb-tested in the installed unit: `"engine": "podman 5.4.2, crun, netavark, cgroup v2,
rootless"`.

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

## 7. Firewall (nftables) and the egress proxy's exposure

Files: `infrastructure/security/nftables/dep-sandbox.nft.in` (template), `install-firewall.sh`,
`rollback-firewall.sh`.

Rules (table `inet dep_sandbox`, IPv4 and IPv6, output and input hooks at priority `filter - 10`; every
rule has a counter and a comment that `check-network.sh` reads):

```
output:
  oifname "lo" tcp dport 3128 ct state new meta skuid != <dep-sandbox> drop   "egress proxy: other local users"
  meta skuid != <dep-sandbox uid> accept               # everyone else: untouched (SSH, services, admin)
  ct state established,related accept
  oifname "lo" tcp dport 3128 accept                   "egress proxy"
  oifname "lo" drop                                    "host loopback"  (every other host service)
  ip daddr @dns4 udp/tcp dport 53 accept               "dns4"  (configured resolvers only)
  ip6 daddr @dns6 udp/tcp dport 53 accept              "dns6"
  drop                                                 "everything else" (internet, LAN, metadata, Control Plane)
input:
  iifname != "lo" tcp dport 3128 drop                  "egress proxy from outside"
  ct state new meta skuid <dep-sandbox uid> drop       "inbound to sandbox sockets"
```

**Egress proxy exposure (fixed in Phase 2.5).** Phase 2.4 bound the proxy to `0.0.0.0:3128`, and its
table filtered only sandbox-originated traffic: any client that could reach the host's public address,
and any local user, could use it as an HTTPS relay to the allowlisted hosts. Now there are three
independent layers:

1. **Bind address**: `DEP_EGRESS_LISTEN_HOST=127.0.0.1`. The proxy refuses to start with any non-loopback
   address (`EgressSettings`, unit-tested with `0.0.0.0`, `::`, `169.254.1.2`, a public IP and `localhost`)
   and answers 403 to any peer that is not on loopback. The unit allows binding only port 3128
   (`SocketBindAllow=tcp:3128`). `IPAddressDeny=` was rejected: it cannot be limited to inbound traffic and
   would cut the proxy's own outbound connections.
2. **Host firewall**: input drops TCP 3128 on every interface except `lo` (IPv4 and IPv6), so even a
   proxy misconfigured to `0.0.0.0` is unreachable from outside, from a Docker bridge or a VPN; output
   lets only dep-sandbox open `127.0.0.1:3128`, so neither root nor the agent, verifier, publisher or
   other users' containers can use the proxy.
3. **Hetzner Cloud Firewall** (Admin, section 1): no inbound but SSH.

How containers still reach it: pasta's gateway mapping (`--map-gw`) translates the container's
gateway address to the host's 127.0.0.1; pasta, running as dep-sandbox, connects to `127.0.0.1:3128`
over `lo`. The verifier's `DEP_VERIFIER_EGRESS_PROXY` is therefore `http://<default IPv4 gateway>:3128`
(written by `install-verifier.sh`; `check-host.sh` fails if it no longer matches the gateway). The
gateway mapping makes every loopback port reachable by pasta, and on Podman ≥ 5.3 `169.254.1.2` reaches
the host too; the `host loopback` rule closes all of them except 3128 (tested with a listener fixture).

Evidence (`check-network.sh`, counters must rise for a PASS):

| Test | Orb (Podman 5.4.2) | Ubuntu container (Podman 4.9.3) |
| --- | --- | --- |
| proxy listens only on 127.0.0.1 | PASS* | PASS |
| network container → proxy at the gateway, CONNECT pypi.org 200, example.com/IP literal/port 22/localhost 403 | PASS | PASS |
| root, nobody, amp-runner, dep-verifier, dep-publisher, dep-egress → 127.0.0.1:3128 | blocked, rule +3 each | blocked, rule +3 each |
| external client (network namespace over a veth pair) → fixture listener on the host's veth address port 3128, IPv4 | blocked, rule "egress proxy from outside" +3 (control port open) | same |
| same, IPv6 (ULA on the veth pair) | blocked, +3 (control open) | blocked, +3 (control open) |
| host's primary address :3128 | not open | not open |

\* In the orb, Amp's own environment daemon (`envd`) forwards every loopback listener to the orb's
external address with `socat` (`169.254.0.21:3128 → localhost:3128`, as root). `check-host.sh` and
`check-network.sh` report that listener as FAIL, which is correct; the firewall drops its connections
(root may not use the proxy), and a real host has no such daemon.

The external-client fixture simulates the Phase 2.4 exposure exactly: a listener on the host's veth
address port 3128 is what a `0.0.0.0` bind would offer; only the input rule stops it, and its counter
proves it did.

Safety of `install-firewall.sh`: touches only its own table; never flushes the ruleset or edits
`/etc/nftables.conf` (a separate unit `dep-sandbox-firewall.service` loads the file at boot); refuses a
sandbox UID shared with another user and loopback resolvers; renders and validates with `nft -c`;
default is a dry run with the diff; `--apply` asks for confirmation (`--yes` skips); warns when port 3128
listens on a non-loopback address; backs up the full ruleset to `/var/backups/dep-firewall/`; loading is
atomic (one nft transaction: `table`, `delete table`, `table {...}`); re-running with the same input
changes nothing. Because the rules match only dep-sandbox's sockets and port 3128, an administrator's SSH
session cannot be cut. Ubuntu-container-tested with nftables 1.0.9: `nft -c` accepts the template, the
table loads next to an unrelated admin table, which stays.

Rollback: `rollback-firewall.sh` (refuses while `dep-verifier` runs unless `--force`), which removes the
table and the boot unit and keeps backups. Orb-tested: dry run leaves no table; apply; second apply
"nothing to do"; Docker's iptables-nft tables untouched; rollback; boot unit restart reloads the table.

**Not relying on container flags.** With the table removed, the same probes reached host services, the
metadata address, the "Control Plane" stand-in and the internet directly (negative control, orb).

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
connect); 256 concurrent tunnels (503 beyond); 10 s to send the request head, 64 KiB at most; strict
request line (`CONNECT host:443 HTTP/1.x`, ASCII only, host-name characters only, otherwise 400); idle
timeout; static error texts (no internal addresses); logs host, decision and byte counts, never content.
No TLS interception. Listens on 127.0.0.1 only (section 7).

Before the first network check of every run the verifier probes `DEP_VERIFIER_EGRESS_CANARIES` (host
SSH via the gateway mapping and via 169.254.1.2, metadata, a public IP directly, private ranges, the
Control Plane) from a pasta container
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

Findings (source and package inspection; the orb kernel has no AppArmor, so **nothing about enforcement
was executed**):

- Ubuntu 24.04's `apparmor` package ships profiles `podman`, `crun`, `runc`, `buildah`, all
  `flags=(unconfined)` with `userns,`: they exist to let these binaries create user namespaces under
  `kernel.apparmor_restrict_unprivileged_userns=1`; they confine nothing. `passt` ships a `passt`
  profile; there is no `pasta` profile on noble (LP #2077158), so pasta runs unconfined there (Debian 13
  confines it).
- Rootless Podman applies **no** profile to containers and **rejects** named ones: containers/common's
  `apparmor.IsEnabled()` returns false for rootless (`AppAmor is not supported on rootless containers`),
  and Podman then fails `--security-opt apparmor=<name>` with "Apparmor is not enabled on this system"
  (same code in 0.57.4/Podman 4.9.3 and 0.62.3/Podman 5.4.2; podman#15874 is open). Only
  `apparmor=unconfined` is accepted. Ubuntu-container-tested: exactly these two outcomes.
- A custom profile (Option B) can therefore not be applied through Podman. crun 1.14.1 itself would
  write a profile from the OCI spec, but reaching it would mean bypassing Podman (hooks or driving crun
  directly), an untested design change. Not implemented; no profile was invented that could not be
  tested with the 11 Photonics checks.

Option A (distribution profiles) gives no container confinement either. So the remaining choice is a
**policy decision for the Admin**:

- `required` (default): `check-host.sh` and `check-sandbox.sh` FAIL on "AppArmor not enforced for
  containers". Deployment is blocked.
- `accept-unconfined`: an explicit risk acceptance, recorded on the host as
  `DEP_APPARMOR_POLICY=accept-unconfined` in `/etc/dep-verifier/host-policy.env` (and in `status.md`).
  The checks then report WARN "ACCEPTED RISK", never PASS. The container boundary stays: rootless user
  namespace, no capabilities, `no-new-privileges`, the hardened seccomp profile, read-only root, cgroup
  limits, nftables by UID.

Detection (`check-apparmor.sh`, used by both checks; unit-tested against fake `/sys` trees): AppArmor
enabled (PASS), disabled on Ubuntu (FAIL), unsupported in this environment (NOT TESTED), mode of the
podman, crun, passt and pasta profiles (enforce, complain, unconfined), the userns restriction, and the
label read inside a container: `<profile> (enforce)` PASS, `(complain)` FAIL (not enforced, also under
accept-unconfined), unconfined FAIL or ACCEPTED RISK, unreadable NOT TESTED.

**Host**: run `aa-status` and `check-sandbox.sh` on the real server; expect the container label
`crun (unconfined)` or `unconfined`.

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
| verifier process (`dep-verifier.service` memory.peak, Phase 2.5) | 81 MiB (orb, during a full run) | 512 MiB |
| egress proxy (`dep-egress.service` memory.peak, Phase 2.5) | 48 MiB (orb, full run) | 256 MiB |
| Podman API service of dep-sandbox (Phase 2.5) | 76 MiB (orb, full run) | – |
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

All numbers above are **orb measurements**, not host measurements. Measurement procedure for the target
host: section 17. The orb driver used for the container peaks samples the same cgroup files every 0.5 s.

## 14. Smoke tests and acceptance

| Script | What it proves | Orb result (Phase 2.5) |
| --- | --- | --- |
| `check-podman-compat.sh` | read-only: Podman ≥ 4.9 and its run options, crun ≥ 1.14 with seccomp, pasta with gateway mapping, netavark, aardvark-dns, catatonit, slirp4netns (Podman 4.x), nftables ≥ 1.0.6 | 0 missing (orb and Ubuntu container); a fresh `ubuntu:24.04` with only `podman` installed: 6 FAIL, exit 1 |
| `check-host.sh` | read-only preflight (never starts Podman as dep-sandbox; Podman's view only through an already running API): OS, kernel, CPU, RAM, swap, disk, seccomp, userns, cgroups and delegation, subuid/subgid, newuidmap, `/dev/net/tun`, container stack, containers.conf pins, Podman rootless/storage/runtime/backend, socket permissions, seccomp profile, AppArmor (section 10), firewall rules incl. the proxy rules, boot unit, proxy service, bind address, config, verifier proxy address = gateway, public listeners, quotas and project IDs, mount options, users and groups, file permissions, credential isolation from dep-sandbox and dep-egress, unit hardening | see section 16 |
| `check-sandbox.sh` | starts real containers like the verifier: UID/GID, capabilities, NoNewPrivs, seccomp mode and denied syscalls, AppArmor label, memory/CPU/PID limits inside and in the host cgroup, OOM, fork bomb, CPU throttling, canary files, host paths, read-only root, disk quota ENOSPC, `/tmp` tmpfs, no sockets, network blocks, proxy, cleanup | see section 16 |
| `check-network.sh` | every probe reports open, refused, timeout, no-route or dns-error; a blocked target passes only if the expected nft rule's counter rose during the probe, otherwise INCONCLUSIVE; controls show the target was reachable. Proxy bind, sandbox → proxy and the proxy's allow/deny decisions, other local users, external IPv4/IPv6 client fixture, host loopback fixture via the gateway and 169.254.1.2, host services, metadata, RFC 1918, CGNAT, IPv6 ULA/metadata/public, Control Plane, direct internet, DNS, internal network, `--network none`, cleanup | see section 16 |

Exit codes: `check-host.sh` 0 / 1 (FAIL) / 3 (critical control NOT TESTED); `check-network.sh` 0 / 1
(FAIL) / 3 (INCONCLUSIVE rows). Neither 3 is a pass.

Acceptance criteria before the first real task: `check-podman-compat.sh` and `check-host.sh` exit 0,
`check-sandbox.sh` and `check-network.sh` print `RESULT: PASS` on the target host with
`--control-plane` set to CX33's address; `check-network.sh` run once with the firewall rolled back in a
disposable copy of the host shows failures; one verification of a documentation-only commit passes and its
measurements (section 17) fit section 13.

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
- `the egress proxy … is not reachable`: `dep-egress` not running, `DEP_VERIFIER_EGRESS_PROXY` is not
  the current default gateway, `containers.conf` lacks `--map-gw`, or dep-podman.service still runs with an
  old `containers.conf` (`systemctl --user -M dep-sandbox@ restart dep-podman.service`).
- `lookup init binary: exec: "catatonit"`: install `catatonit`.
- `could not find slirp4netns` when the test database starts (Podman 4.x): install `slirp4netns`.
- The proxy refuses to start with `listen_host must be a loopback address`: an old `egress.env` with
  `0.0.0.0`; `install-verifier.sh` rewrites it to 127.0.0.1 (keeping a backup).
- `no disk quota is in effect`: `/srv/dep-sandbox` not mounted with `prjquota` or the project lost its
  inherit flag; re-run `setup-sandbox-fs.sh --apply`.
- `unknown mount option "uid=999"`: an old verifier with Docker-only tmpfs options against Podman.
- Permission denied on `/input` in a container: run directory modes (section 5).

## 16. Ubuntu 24.04 compatibility

**What was actually tested.** No Ubuntu 24.04 host or VM was available (the orb has no KVM). Three kinds
of evidence are kept apart:

- **Executed, orb host** (Debian 13, kernel 6.1, Podman 5.4.2, crun 1.21, pasta 2025-05-03, nftables
  1.1.3, netavark 1.14, systemd 257, no AppArmor).
- **Executed, disposable `ubuntu:24.04` container** (Ubuntu 24.04.5, privileged, on the orb's kernel 6.1,
  no systemd as PID 1, no AppArmor). Packages from noble/noble-updates: Podman 4.9.3+ds1-1ubuntu0.2,
  crun 1.14.1-1, passt 0.0~git20240220.1e6f92b-1, golang-github-containers-common 0.57.4+ds1-2ubuntu0.2,
  netavark 1.4.0-4, aardvark-dns 1.4.0-5, slirp4netns 1.2.1, catatonit, conmon 2.1.10, nftables 1.0.9,
  apparmor 4.0.1really4.0.1-0ubuntu0.24.04.9, xfsprogs 6.6.0, systemd 255.4-1ubuntu8.18 (package only).
- **Static inspection** of Ubuntu's packages and the exact upstream sources (containers/common v0.57.4 and
  v0.62.3, Podman v4.9.3 and v5.4.2, crun 1.14.1, passt 2024_02_20). Podman 5.x is not available for noble
  through any official Ubuntu channel (not in noble-backports).

| Component | Required version / capability | How discovered | How tested | Mandatory | Failure behaviour |
| --- | --- | --- | --- | --- | --- |
| Podman | ≥ 4.9; rootless; API socket; `--annotation`, `--security-opt`, `--init`, `--pids-limit` | `podman --version`, `podman run --help` (`check-podman-compat.sh`); server version via the API (verifier `check_compat`) | Ubuntu container: 4.9.3 through `podman system service` and `--remote` as dep-verifier (version, run, exec, rm, inspect) | yes | install-verifier and the verifier refuse to run |
| crun | ≥ 1.14 with +SECCOMP; `run.oci.keep_original_groups` | `crun --version` | Ubuntu container: 1.14.1; the annotation keeps dep-sandbox's group (`groups=0,65534`), a group-only file in a read-only mount is readable with it and denied without | yes | compat check FAIL; verifier refuses a non-crun runtime |
| pasta | gateway mapping (`--no-map-gw` known) | `pasta --help`, `dpkg-query` | Ubuntu container: 2024-02-20 maps the gateway to host 127.0.0.1 only with `--map-gw`; no `--map-host-loopback`/`--map-guest-addr`; 169.254.1.2 does not reach the host. Orb: 2025-05-03 does both | yes | proxy unreachable → verifier self-test stops the run |
| netavark + aardvark-dns | present; backend = netavark | helper binaries; `podman info` | Ubuntu container: without them Podman 4.9 silently used CNI (no alias DNS for the test database) | yes | compat check FAIL; `network_backend` pinned; verifier refuses CNI |
| slirp4netns | present with Podman 4.x | binary | Ubuntu container: Podman 4.9 needs it for the rootless netns behind internal networks ("could not find slirp4netns") | yes (4.x) | compat check FAIL |
| catatonit | present | helper binary | Ubuntu container: without it every `--init` container fails | yes | compat check FAIL |
| nftables | ≥ 1.0.6; inet family, `meta skuid`, `ct state`, inline counters | `nft --version` | Ubuntu container (1.0.9): `nft -c` accepts the template, table loads atomically next to an unrelated table (kept), rules behave as on the orb in `check-network.sh` | yes | install-firewall refuses an invalid ruleset |
| systemd | ≥ 249 (`SocketBindAllow`), user manager with delegation (≥ 244) | `systemctl --version`, cgroup.controllers of user@ | orb only (257); Ubuntu ships 255 (package inspection) | yes | check-host FAIL |
| cgroups v2 | unified; cpu, memory, pids delegated to user@dep-sandbox | `/sys/fs/cgroup` | orb only; the Ubuntu container has no systemd, so limits were **not** enforced there (fork-bomb test failed as expected) | yes | install-verifier and check-host FAIL |
| subuid/subgid | ≥ 65536 IDs for dep-sandbox, no overlap; setuid newuidmap/newgidmap | `/etc/subuid`, file modes | orb; Ubuntu container (uidmap 4.13) | yes | check-host FAIL |
| seccomp | kernel filter support; profile with default ERRNO loads | `/proc/sys/kernel/seccomp`, `podman info` | Ubuntu container: `dep-sandbox.json` loads with crun 1.14.1/libseccomp 2.5.5; unshare, mount, setns, keyctl, ptrace, bpf → EPERM, clone with namespace flags and clone3 → ENOSYS, subprocess works | yes | an unloadable profile fails the container (tested) |
| AppArmor | enabled; podman/crun profiles for userns; container confinement per policy | `/sys/module/apparmor`, `/sys/kernel/security/apparmor/profiles` (`check-apparmor.sh`) | **not executed** (no AppArmor in the orb kernel); Podman's refusal of named profiles reproduced in the Ubuntu container | yes (policy) | policy `required`: FAIL; `accept-unconfined`: WARN, never PASS |
| XFS project quotas | `prjquota`, projects 2001/2002 with hard limits | `findmnt`, `xfs_quota report` | orb (loop-mounted XFS, ENOSPC at the limit); xfsprogs 6.6 on Ubuntu not executed | yes | check-host FAIL; verifier refuses a work dir without quota |
| pgvector | `docker.io/pgvector/pgvector:pg16` on a per-run internal network | image | orb (Photonics 11/11). Ubuntu container: **not completed**: Podman 4.9's rootless netns setup fails inside the nested container ("failed to mount runtime directory for rootless netns"), a nesting limitation not seen on hosts but unproven | yes | verification fails (infrastructure error) |
| uv / Python | Python 3.13 via uv in `/opt/dep-python` | `readlink` of the venv interpreter | Ubuntu container: noble has 3.12; the default uv location (root's home) made the proxy fail with "Permission denied"; fixed in install-verifier | yes | install-verifier FAIL |
| Node / pnpm | inside the sandbox image (`node:24-bookworm-slim`), not on the host | image | orb (Photonics `pnpm install/build/test`) | yes | check fails |

### Podman 4.9 versus 5.x: findings

| Topic | Podman 4.9.3 (Ubuntu) | Podman 5.4.2 (orb) | Consequence |
| --- | --- | --- | --- |
| pasta default arguments | `--config-net`, options, `-t/-u/-T/-U none`, `--no-map-gw` unless `--map-gw` | also `--dns-forward 169.254.1.1`, `--quiet`, `--map-guest-addr 169.254.1.2` | only the gateway mapping exists on both: `pasta_options = ["--map-gw"]`, proxy at the gateway |
| `169.254.1.2` | not mapped (timeout) | mapped to the host; reaches loopback listeners | blocked by the `host loopback` rule; probed by `check-network.sh` |
| `host_containers_internal_ip` | supported (common 0.57.4); auto value would be the container's own address under pasta | supported | set to `none` |
| `pasta_options` in a drop-in (`~/.config/containers/containers.conf.d/`) | did not replace the main file's value in the Ubuntu container test | – | the installer writes the main file only |
| unknown containers.conf keys | ignored (debug log) | ignored | no failure, but no protection either: pins are checked by check-host |
| rootless network for internal networks | slirp4netns rootless netns | pasta | install slirp4netns |
| default rootless network | slirp4netns | pasta | `default_rootless_network_cmd = "pasta"`; the verifier passes `--network pasta` explicitly |
| `keep_original_groups`, tmpfs `U`, `--log-opt max-size` (k8s-file), `rm -f -t 0`, remote API | same behaviour (Ubuntu container: groups kept; tmpfs `999:999 700` writable; 1 MB limit kept the log at 0.77 MB of 6.7 MB written; SIGTERM-ignoring container removed in 1 s) | same | none |
| AppArmor named profile, rootless | rejected | rejected | section 10 |
| API service and containers.conf | (not observed) | a running `podman system service` keeps the configuration it started with | install-verifier restarts it |

### Phase 2.5 results

| Check | Orb (Podman 5.4.2) | Ubuntu container (Podman 4.9.3) |
| --- | --- | --- |
| `check-podman-compat.sh` | 0 missing | 0 missing (fresh image with only `podman`: 6 FAIL, exit 1) |
| `check-host.sh` | 89 PASS, 4 WARN, 0 FAIL, 2 NOT TESTED (AppArmor unsupported; critical) → exit 3 | 46 PASS, 2 WARN, 18 FAIL, 7 NOT TESTED → exit 1 (nothing installed there: no systemd, XFS, units, env files; expected) |
| `check-host.sh` with dep-podman.service stopped | Podman rows NOT TESTED, service not started, no file changed, ruleset unchanged | – |
| `check-sandbox.sh` | 47 PASS, AppArmor NOT TESTED | not run (needs systemd delegation, XFS) |
| `check-network.sh` | 45 PASS, 0 FAIL, 3 INCONCLUSIVE (IPv6 egress: the orb has no IPv6 route) → exit 3 | 39 PASS, 1 FAIL (internal network: nested rootless-netns limitation), 4 INCONCLUSIVE (3 IPv6 egress, 1 unlistened port with pasta 2024) |
| `check-network.sh` without the firewall (negative control) | 18 FAIL, 11 INCONCLUSIVE, no false PASS | – |
| `tests/verifier/test_sandbox.py` with Podman | – | 11 of 14 pass; failing: internal network (nested), PID limit (no cgroup delegation without systemd), `CapDrop` shown as an explicit list instead of `ALL` by Podman 4.9 (the effective capability set is empty: `CapEff 0`) |
| Photonics 11/11 through `dep-verifier.service` | passed, 416 s | not run |

## 17. Resource measurement on the host

Do not raise limits or add concurrency without these numbers from the real host; if the worst case leaves
less than about 0.5 GiB of `MemAvailable`, move to 16 GiB rather than lowering sandbox limits. Run during
one documentation-only verification (step 14 of section 4), as root:

| Quantity | Command |
| --- | --- |
| Total and available RAM, swap | `free -m`; `grep -E 'MemTotal|MemAvailable|SwapTotal' /proc/meminfo` (sample every 5 s: `vmstat -SM 5`) |
| Verifier peak memory | `cat /sys/fs/cgroup/system.slice/dep-verifier.service/memory.peak` (systemd 255 / kernel ≥ 5.19) |
| Proxy peak memory | `cat /sys/fs/cgroup/system.slice/dep-egress.service/memory.peak` |
| Podman API service | `cat /sys/fs/cgroup/user.slice/user-$(id -u dep-sandbox).slice/user@$(id -u dep-sandbox).service/app.slice/dep-podman.service/memory.peak` |
| Agent | `cat /sys/fs/cgroup/system.slice/amp-runner.service/memory.peak` |
| Sandbox and database peaks | `for d in /sys/fs/cgroup/user.slice/user-$U.slice/user@$U.service/user.slice/libpod-*.scope; do echo $d; cat $d/container/memory.peak 2>/dev/null \|\| cat $d/memory.peak; done` while the containers run (they are removed afterwards); `podman --remote stats --no-stream` through the socket |
| CPU throttling | `grep -E 'nr_throttled|throttled_usec' <container scope>/cpu.stat`; `systemd-cgtop -d 5` |
| OOM events | `grep -E 'oom|oom_kill' <container scope>/memory.events`; `journalctl -k | grep -i 'out of memory'`; the verifier report marks `oom_killed` |
| Disk | `xfs_quota -x -c 'report -p -h' /srv/dep-sandbox`; `df -h / /srv/dep-sandbox` |
| Verification duration | step durations in the verification report; `journalctl -u dep-verifier -o cat | grep verification` |

Limits that stay as they are (enforced, measured on the orb only): one verification at a time (one
verifier process, one claim); per container `--memory 2048m --memory-swap 2048m --cpus 1.5 --pids-limit
512`, `/tmp` tmpfs 256 MiB; database `--memory 1024m --cpus 1.0 --pids-limit 256` with its data on tmpfs;
command timeout 1800 s, export 300 s; work quota (XFS project 2001); containers removed after every
command, leftovers at verifier start. Swap policy: containers get none (`--memory-swap` = `--memory`);
host swap is optional and reported by `check-host.sh`.
