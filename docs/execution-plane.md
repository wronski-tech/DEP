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
The Phase 2.6 validation runbook (docs/phase-2.6-host-validation.md) wraps these steps in stages with
read-only inspection first, approvals and evidence for each operation.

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
   address to `DEP_VERIFIER_EGRESS_CANARIES` and `DEP_EGRESS_DENY_NETWORKS`; `systemctl start dep-egress.socket
   dep-egress.service` (the proxy is socket-activated: systemd holds 127.0.0.1:3128, Phase 2.6.5).
10. **Run host checks**: `check-host.sh` must exit 0 (1 = a FAIL, 3 = a critical control NOT TESTED).
    `dep-verifier.service` runs the same check as a fail-closed `ExecStartPre` gate before every start,
    after a checkout trust check (`/usr/local/libexec/dep/check-checkout-trust.sh`, a copy installed by
    `install-verifier.sh` outside the checkout): the checkout must be root-owned and nothing in it or on
    its path writable by group or others, because the gate runs its code as root.

**How the root scripts find programs (Phase 2.6.7).** Software under `/usr/local` is outside the package
manager, and on some systems (Debian's `staff` group setup, the orb's 777 directories) others can write
it. So:
- Every root script sets a fixed `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, or `trusted_path`, which keeps only
  root-owned directories nobody else can write and always drops `/usr/local/*`. The scripts compare bash's
  `$EUID` to tell whether they run as root, never the output of a looked-up `id`.
- `sudo -u USER` always runs `/usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin COMMAND`: sudo's
  `secure_path` (Ubuntu's default too) starts with `/usr/local/sbin:/usr/local/bin`, so a bare command name
  after `sudo -u` could run a planted `test`, `podman`, `python3` or `git` as a service user (A2).
- Podman's helpers (`netavark`, `aardvark-dns`, `catatonit`) are looked up only in `/usr/libexec/podman`
  and `/usr/lib/podman`, the order `/etc/dep-sandbox/containers.conf` pins for Podman itself
  (`helper_binaries_dir`, with `conmon_path` and `[engine.runtimes] crun = ["/usr/bin/crun"]`), so the
  compatibility check judges the binary Podman runs (Phase 2.6.9, A-F4; before, Podman's default list
  started with `/usr/local/libexec/podman`, which was never checked). The first existing helper is judged
  and there is no fallback: an untrusted one is a FAIL. Every symlink hop and its directory must be
  trusted (A-F8). Any helper or runtime under `/usr/local/{libexec,lib}/podman` or `/usr/local/bin` is a
  FAIL (`helper-shadow`). `DEP_PODMAN_HELPER_DIRS` (for unprivileged tests) is ignored as root (A1).
- Right after its PATH line every root script sets `HOME=/root` and unsets `XDG_*`, `CONTAINERS_*`,
  `CONTAINER_HOST`, `DOCKER_HOST`, `REGISTRY_AUTH_FILE` and `TMPDIR`, so root's `podman --version` in the
  preflight never reads `/var/lib/dep-verifier/.config/containers/containers.conf` (the unit sets
  `HOME=/var/lib/dep-verifier`, which also reaches its `+` ExecStartPre commands) (A6).
- The verifier and publisher units use `PATH=/usr/bin:/bin`.
- `uv` is looked up explicitly by the installer (`/usr/bin/uv`, `/root/.local/bin/uv`, `/root/.cargo/bin/uv`)
  through `trusted_exec` (`trusted-path.sh`): the candidate, every symlink hop, every directory on the way
  and the final file must be root-owned and not group/other-writable, no hop may contain `..`, nothing may
  resolve under `/usr/local`, and the installer runs the canonical path it returns, judged again right
  before `uv sync` (Phase 2.6.9, A-F3: before, a symlink in a writable `/usr/local/bin` passed and could be
  swapped before root ran it). `trusted_path` compares and returns canonical (`realpath`) entries, so
  `//usr/local/bin`, `/usr//local/bin` or a symlink to `/usr/local/bin` is dropped too (A-F5).

**Installer order (Phase 2.6.7, A4).** `install-verifier.sh` first runs a read-only preflight that checks
everything it can before changing anything (root, checkout and its trust, required commands, a trusted
`uv`, the runner's user and group, the digest pin, an existing `verifier.env`, the XFS volume, group
memberships and sudoers entries of existing users, the subordinate id range, `/dev/net/tun`, the IPv4
gateway, `/usr/local` and any existing `/usr/local/libexec[/dep]`, GitHub's host keys). It reports every
problem, says "nothing was changed" and exits 1; `--preflight-only` stops after it. Only then come
packages (step 1a, the first change), the compatibility check, users and so on. Clean Ubuntu 24.04 has no
`/usr/local/libexec`: the preflight then requires `/usr/local` itself to be trusted, and step 9 creates
`libexec` as root:root 0755 and checks it again before installing the trust check's and
`sandbox-cleanup.sh`'s copies into `dep/`.

**Re-runs and service-owned paths (Phase 2.6.9, A-F2).** A re-run of either installer used to follow
symlinks a service account (or `amp-runner`, the agent) had planted in its own home: `install -d -o`, `>`
and `chown` as root changed or wrote the link target, e.g. `/etc/systemd/system` or `/etc/ld.so.preload`
(reproduced as root in a private mount namespace). Now root never creates, writes or chowns anything
inside a service home or the agent workspace: `safe-install.sh` runs `install -d` and file writes as that
user (`setpriv --reuid --regid --init-groups --reset-env` with a fixed PATH; a file is written to a
`mktemp` file in the same directory and moved over the target with `mv -fT`, which replaces a link instead
of following it), so a planted link can only reach what the user could already write. The preflight
lists managed paths that are symlinks (`no_symlink_path`) and stops. dep-sandbox's Podman configuration
and units are no longer in its home at all (section 5). `install-runner.sh` adds `amp-runner` to
`amp-workspace` so the workspace repair runs as `amp-runner` too.

**Which failures leave partial state (A-F10).** The preflight changes nothing. The installer also
requires that it runs from the checkout given as `--dep-checkout` (the scripts, units, templates and the
seccomp profile it installs as root come from its own location, which was never trust-checked). Checks
that can still fail after the preflight, leaving the steps before them applied: the Podman compatibility
check (after step 1a, packages), cgroup delegation and the sandbox user's storage (step 4, after users,
directories, keys and linger), the graphroot and quota project, image presence (after the pull or build),
the firewall render and load (step 10) and `systemd-analyze verify` (step 11). Not moved into the preflight in Phase 2.6.9.
11. **Run sandbox smoke tests**: `check-sandbox.sh` must print `RESULT: PASS`.
12. **Run network isolation tests**: `check-network.sh --control-plane <CX33_IP>:443 --control-plane
    <CX33_IP>:22` must print `RESULT: PASS` (exit 0). Exit 3 (INCONCLUSIVE or NOT TESTED) is not a pass:
    read the rows. On a host without an IPv6 default route the IPv6 egress rows are N/A (with evidence).
    Then the test-database network: `check-testdb-network.sh` must exit 0. Non-loopback listeners other than
    root's ssh service on TCP 22 are a FAIL unless recorded, one exact socket per line with the systemd unit
    (cgroup) and user owning it, the Admin who accepted it and the reason (`PROTO ADDRESS:PORT CGROUP USER
    OWNER REASON`, e.g. `udp 0.0.0.0%eth0:68 /system.slice/systemd-networkd.service systemd-network
    <admin> <reason>`), in `/etc/dep-verifier/listener-exceptions` (then WARN "ACCEPTED EXCEPTION"). The
    identity is what the kernel records (the socket's cgroup and uid; every holding process must run in that
    cgroup), never a process name, which any process can choose (Phase 2.6.5); another unit or user is a
    FAIL. `check-listeners.sh` prints the cgroup of each listener it FAILs.
13. **Controlled rollback test, in a disposable environment only** (a throwaway VM with the same image,
    never the real host): `rollback-firewall.sh --yes`, `check-network.sh` must FAIL on the isolation
    rows, `install-firewall.sh --apply --yes`, `check-network.sh` must pass again.
14. **One documentation-only verification task** (or the Photonics validation run,
    docs/phase-2.6-host-validation.md Stage 6) with `dep-verifier` started (`systemctl start
    dep-verifier`), watched in `journalctl -u dep-verifier`.
15. **Inspect resource usage** (section 17) and compare with section 13.
16. **Only then consider enabling the Photonics workflow** (`systemctl start dep-publisher amp-runner`).

`install-verifier.sh` loads the firewall itself (step 10 of the script), after building the sandbox image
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
- Since Phase 2.6.9 (A-F2) every file below is root's and lives outside dep-sandbox's home: the installer
  writes nothing into `/var/lib/dep-sandbox` (rootless Podman refuses to start when `~/.config` is not
  owned by its user, so that directory must stay dep-sandbox's, and root never writes where another user
  could plant a link). Earlier installs' copies in `~/.config` are removed as dep-sandbox.
- `/etc/dep-sandbox/containers.conf` (selected with `CONTAINERS_CONF` in `dep-podman.service`; Podman then
  reads no other containers.conf and no `containers.conf.d`, checked with 5.4.2): `runtime = "crun"`
  (path pinned to `/usr/bin/crun`), `helper_binaries_dir` and `conmon_path` without `/usr/local` (A-F4),
  `cgroup_manager = "systemd"`,
  `network_backend = "netavark"`, `default_rootless_network_cmd = "pasta"` (Ubuntu's default is
  slirp4netns), `pasta_options = ["--map-gw"]` (the container's gateway address is translated to the
  host's 127.0.0.1, the only way to reach the loopback-only proxy that works with both pasta 2024-02-20
  and 2025; section 16), `host_containers_internal_ip = "none"`, `base_hosts_file = "none"`,
  `log_driver = "k8s-file"` with `log_size_max = 8 MiB`.
- `/etc/dep-sandbox/storage.conf` (`CONTAINERS_STORAGE_CONF`): overlay driver, `graphroot` and
  `rootless_storage_path = /srv/dep-sandbox/storage` (quota project 2002). A rootless user's graphroot is
  taken only from `~/.config/containers/storage.conf`; from any other file containers/storage uses
  `rootless_storage_path` (found on the orb: without it the store silently moved to `~/.local/share`).
  Native overlay in a user namespace (kernel ≥ 5.13); `fuse-overlayfs` is the fallback.
- `dep-podman.socket` + `dep-podman.service` in `/etc/systemd/user/` with `ConditionUser=dep-sandbox`
  (enabled through `/etc/systemd/user/sockets.target.wants/`): `podman system service --time=0` on
  `/run/dep-sandbox/podman.sock`, `PATH` without `/usr/local`; `/etc/tmpfiles.d/dep-sandbox.conf`
  recreates the directory at boot. dep-sandbox's own `~/.config/systemd/user` would take precedence: it
  holds no such units (reported by `check-podman-runtime.sh`).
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

**Container lifetime when the verifier stops (Phase 2.6.9, B-F1).** Containers run under conmon in
dep-sandbox's user manager, outside the verifier's cgroup, so stopping the verifier never stopped them:
a check that ignores SIGTERM (`trap "" TERM`) kept running, with its network, after an operator stop, a
stop of `dep-egress.socket` (BindsTo) or of `dep-sandbox-firewall.service` (Requires), and after the
documented firewall rollback it ran unfiltered. The Phase 2.6.7 claim (N4) that BindsTo bounded an
interrupted verification was true for the verifier and false for its containers. Now:

1. Every Podman container gets `--timeout ceil(timeout_s) + 60` (the DB service: its `max_seconds`), so
   conmon kills an honest-but-hung container without the verifier. This is a **cooperative** timeout: it
   is enforced by dep-sandbox's own Podman server, which a compromised dep-sandbox controls and can
   ignore, so it is not a boundary against a compromised runtime (Phase 2.6.11, B10-F2). The independent
   bound is the host-controlled cgroup kill below; if that cannot empty the subtree, the firewall stays.
2. **Who the sandbox is** (Phase 2.6.13, A12-F1, A12-F3). The firewall, the cleanup and the gates use one
   root-owned record, `/etc/dep-firewall/sandbox-identity` (`sandbox-identity.sh`), written by
   `install-firewall.sh`: dep-sandbox's uid, gid, **every subordinate uid range** from `/etc/subuid` and
   (2.6.15, A14-F5) every subordinate gid range from `/etc/subgid`.
   Subordinate uids are part of the sandbox: dep-sandbox can become any of them through the setuid
   `newuidmap` without leaving the host network namespace, so until 2.6.12 such a process passed
   `meta skuid != <dep-sandbox> accept` unfiltered (A12-F1, P1). Discovery refuses an NSS `subid:` source
   other than files, malformed or overlapping ranges, a range containing any `/etc/passwd` uid, a shared
   uid, NSS disagreeing with `/etc/passwd`, a range owned by another NSS name of the same uid, and files that
   are not root's; `/etc/subgid` gets the same refusals against `/etc/group` and dep-sandbox's primary gid
   (2.6.15). At teardown NSS is never the source of truth: the account is judged against the record (OK,
   STALE, MISSING, MISMATCH, UNKNOWN) and anything but OK keeps the firewall (exit 3) **and keeps both gates
   closed** (2.6.15, B14-F1: until then the gates logged a non-OK state and passed). STALE (2.6.15) is the
   same account and uid with other valid ranges in `/etc/subuid`/`/etc/subgid` than recorded: a new range is
   not in the table yet, so its sockets would be unfiltered; the teardown kills the recorded **and** the new
   ranges, and `install-firewall.sh --apply` (which records the new ranges and kills) is the only way back.
   **Retired ranges** (2.6.17, C16-1/A16-F6). Until 2.6.15 a reinstall wrote the new identity and killed by
   it alone: a process of a range removed from `/etc/subuid` survived with unfiltered egress, and a setuid
   file the sandbox had made while it owned the range let it become that uid again at any time. Now every
   uid and range the previous identity had and the new one lacks (old primary uid, removed or renumbered
   subordinate ranges, earlier retired ranges) is recorded as `retired_uids=`/`retired_gids=` in the new
   identity: still in the table's uid set, still killed by every cleanup and teardown, still refused to any
   other account (a retired range that is someone's uid or subuid line is MISMATCH; retired gids are checked
   only against other owners' `/etc/subgid` lines, 2.6.19). The uid set of the new identity contains every
   uid of the old one (as current or retired), so writing it never forgets a uid that still has to be killed;
   the pending marker keeps both gates closed until the kill by the union is verified. A range leaves only
   with `install-firewall.sh --apply --retire-old-ranges`: under the lock it kills and verifies the whole
   recorded set, then searches every mounted filesystem (2.6.19, C18-4: `nosuid` ones too, and directories
   hidden under other mounts) for a setuid/setgid file owned by a range or gid being retired (the old primary
   gid included, C18-5), refuses if it finds one, cannot search or the kill failed (nothing retired; the marker stays
   until the next good run), and only then writes the identity without it. The file search is an addition
   to the kill, not a substitute.
   With MISSING (account deleted) or UNKNOWN (NSS down) the recorded uids are still killed; with MISMATCH
   (uid reassigned) or no valid record nothing is.
3. **The boundary is a cgroup: `user-<uid>.slice`** (2.6.19, C18-1; until 2.6.17 the uid set, A12-F2).
   2.6.17 counted on uid-based steps, and a process outside `user@<uid>.service` that changed its pid on
   every fork and switched between two sandbox uids through setuid files it made outran every per-uid pass:
   cleanups exited 0 with it alive and rollback deleted the table (2.6.18, A18-F1). No sequence of per-uid
   passes can be atomic across uids (`commit_creds` does not take the task-list lock). Now:
   - **containment**: the cgroup v2 subtree `user-<uid>.slice` holds `user@<uid>.service` with its delegated
     subtree and every logind session of the account; `install-verifier.sh` and `check-network.sh` put the
     commands they run as dep-sandbox there too (`systemd-run --scope --slice=user-<uid>.slice`). Cgroup
     membership is inherited on fork, exec, setuid and unshare, and a process can move only with write access
     to `cgroup.procs` of the common ancestor of source and target (root's), so nothing started inside can get
     out (tested: not as the primary uid, not as a subordinate uid, not as root of its own user namespace, not
     from a new cgroup namespace, not even into a cgroup it may write). `cgroup.kill` of the slice is the kill:
     fork-race-free, independent of uids and pids, frozen tasks included;
   - **verification** (`sandbox-cleanup.sh`, the verifier's `ExecStopPost=+`, `--remove-firewall`): the slice
     reports `populated 0` (or does not exist), a root `/proc` snapshot finds no live sandbox process anywhere
     (any of the four uids in the set, or a user namespace a sandbox uid owns; judged by every thread), and
     the run recorded no doubt. Doubts: a failed `cgroup.kill` write, an entry the sweep could not judge, a
     **containment violation** (a sandbox process found outside the slice: it is killed, but the run cannot
     prove nothing else is out there), an incomplete per-uid kill, a failed conntrack step, and a **setuid
     path** (below). Any doubt is exit 3: the marker and the table stay. A later run that finds nothing may
     succeed;
   - **no setuid path** (host requirement, `check-host.sh` row `sandbox-setuid`, critical): no teardown
     succeeds while `sbid_setuid_scan exposure` finds, on any filesystem some mount exposes without
     `nosuid`, an inode owned by a sandbox uid, a setgid file or group-writable directory of a sandbox gid, or
     a directory dep-sandbox can reach and write (each mount root bound non-recursively into a private mount
     namespace, so directories hidden under other mounts are searched; a mount covered by another on the same
     mountpoint, or any read error, refuses). Without that primitive a sandbox process can neither switch
     uids in the initial user namespace nor be started outside the slice by another user, so a process
     outside the slice (only root can create one) keeps a fixed uid;
   - kill order: conntrack step, `cgroup.kill` of the slice, root sweep (kills, and records violations), one
     per-uid `kill(-1)` pass (a forked root child, own session, stdio on `/dev/null`, `setresuid(u, u, 0)` +
     `kill(-1, SIGKILL)` per uid: reaches a fixed-uid process outside the slice that changes its pid on every
     fork), the sweep again, the conntrack step again. The 2.6.17 second per-uid pass is gone: it never gave a
     guarantee against uid hopping, and a fixed-uid process dies in the first. The per-uid pass is bounded by
     10 s + uids × (processes + 64) × 0.5 µs (it walks every process once per uid; measured about 0.12 µs per
     pair on 6.1) and must fit in what is left of the teardown's 270 s budget, or it does not start (exit 3).
   **Kill pending** (2.6.15, A14-F1; 2.6.17, C16-6/C16-7). `/run/dep-sandbox-kill-pending` (root, tmpfs) is
   created before any step that could block: at the start of every cleanup **before it waits for the
   lifecycle lock** (until 2.6.15 it came after the wait, so a cleanup killed by the verifier's 90 s stop
   timeout during a 120 s lock wait left no marker; the verifier's `TimeoutStopSec` is now 300 s, like the
   firewall unit's), before a firewall removal kills, and by `install-firewall.sh` before its lock wait, on
   every apply. Only a verified kill with identity OK removes it, and only if the marker's mtime is still
   the one that cleanup wrote after taking the lock: a marker another run wrote meanwhile stays. Both gates refuse while it exists, `check-host.sh` row `kill-pending` FAILs, and the install's
   "already installed; nothing to do" shortcut is never taken while it or the maintenance marker exists. So an
   install interrupted during its kill (the A14-F1 case: the operator killed a hung run, the rerun said
   "nothing to do") cannot be mistaken for a finished one.
4. **Serialization and no resurrection** (A12-F4, B12-F1, B12-F2). Every lifecycle action holds
   `/run/dep-sandbox-lifecycle.lock` (root 0600, flock; the gates shared, teardown exclusive, bounded waits
   that fail closed). dep-sandbox's user manager can start only through the drop-in
   `/etc/systemd/system/user@<uid>.service.d/50-dep-sandbox-gate.conf` (`ExecStartPre=+... --gate-manager`;
   `check-host.sh` requires the effective `ExecStartPreEx` to be exactly that, privileged, without `-`,
   2.6.15 B14-F4; the manager gate takes the lock without waiting, so a start during a teardown fails at
   once instead of populating the subtree with a waiting gate, B14-F5),
   whoever asks for it (linger, logind, PAM, `systemctl --user -M dep-sandbox@`, the verifier), and the gate
   passes only while the identity is OK, no kill is pending, and the live table is identical to the
   installed rules with the recorded uid set, or with the explicit maintenance marker (below) and no table.
   A maintenance marker left behind while the table is loaded (an interrupted `install-firewall.sh --apply`)
   also closes both gates. The verifier has its own `ExecStartPre=+... --gate` before it
   starts the manager (A12-F5). `--remove-firewall` (firewall unit `ExecStop`, `rollback-firewall.sh`)
   accepts the verifier only `inactive`/`failed`/not-found (activating and deactivating are refused), stops
   the manager, kills, verifies and only then deletes the table; a start waiting on the lock then finds the
   table gone and fails. `cgroup.kill` also stops the Podman API and the user manager; the next verifier
   start brings them back through the gate.
5. Shutdown order: the verifier is ordered after `dep-egress.socket` and the firewall, so systemd stops it,
   and runs its cleanup, before either goes away.

Tested hermetically (`tests/verifier/test_sandbox_lifecycle.py`, Phase 2.6.13, extended in 2.6.15 and
2.6.17): the
real scripts and real nft run in user, mount, network, pid and cgroup namespaces with a delegated throwaway
cgroup and a pivot_root fixture; systemd is a stub that models the gates (with systemd's `+`/`-` prefix and
drop-in reset semantics, run inside `user@<uid>.service/.control`), the verifier states and `-M`. Covered:
subuid egress (with the 2.6.12 template as a control that leaks), forking and cgroup-hopping processes, a
respawner, processes outside the subtree and with subordinate uids, every identity failure (subgid included),
every verifier state, lock serialization and a crashed lock holder, diagnostics after rollback, maintenance;
since 2.6.17 pid-changing processes (primary and subordinate uid, with and without SIGSTOP of every process
of their uid) under repeated cleanups and rollbacks, a removed and a renumbered range with a setuid
re-entry file, an identity transition killed in its lock wait, after loading and at the unit start, a
cleanup killed in its lock wait, an installed but never loaded rules file, orphaned TCP data, a resolver
change with old UDP/TCP flows and port reuse, the uid set against the identity, and the new `check-host.sh`
rows; and since 2.6.15 hostile processes (a SIGSTOP-er of the kill, a zombie leader, an unreadable `/proc`
entry, a namespace the sandbox owns mapping an uid outside every range), an install interrupted during
maintenance with a live connection under conntrack, a failed kill during install, stale markers, UDP flow
reuse, STALE identities, the `check-host.sh` door and gate rows, and host IPv6 neighbour discovery. Each
harness run uses its own uniquely named cgroups and removes them; two runs may share an orb. Real systemd
behaviour of the gate (it blocks every start path; a teardown stop against a waiting start does not
deadlock) was observed by the 2.6.14 reviewer on systemd 257 only. Orb-tested
earlier (Podman 5.4.2, systemd 257): `--timeout`, operator stop, SIGKILL of the verifier, socket stop.
`systemctl kill dep-verifier` (default `--kill-whom=all`) also kills the `ExecStopPost` process; the
firewall then stays. Not tested on systemd 255, Podman 4.9.3 or nftables 1.0.9 with the named interval set
(host checks, docs/phase-2.6-host-validation.md).

## 7. Firewall (nftables) and the egress proxy's exposure

Files: `infrastructure/security/nftables/dep-sandbox.nft.in` (template), `install-firewall.sh`,
`rollback-firewall.sh`.

Rules (table `inet dep_sandbox`, IPv4 and IPv6, output and input hooks at priority `filter - 10`; every
rule has a counter and a comment that `check-network.sh` reads):

```
output:
  oifname "lo" tcp dport 3128 ct state new meta skuid != <dep-sandbox> drop   "egress proxy: other local users"
  oifname "lo" tcp dport 18999 ct state new meta skuid != { 0, <dep-verifier> } drop   "validation api: other local users" (2.6.9)
  meta skuid != @sandbox_uids accept                   # everyone else: untouched (SSH, services, admin)
  meta skuid @sandbox_uids ct mark |= 0x04000000      # touched (2.6.17)
  meta skuid @sandbox_uids ct direction reply drop     "inbound to sandbox sockets" (2.6.9)
  meta skuid @sandbox_uids ct state established ct mark & 0x02f00000 == ADMIT accept   (2.6.15; generation and no RELATED 2.6.17)
  meta skuid @sandbox_uids ct state established,related drop   "sandbox flow not admitted by this table" (2.6.15)
  oifname "lo" meta nfproto ipv4 ip daddr 127.0.0.1 tcp dport 3128 ct mark := ADMIT accept   "egress proxy"  (IPv4 only, 2.6.7)
  oifname "lo" meta skuid @sandbox_uids drop           "host loopback"  (every other host service)
  meta skuid <dep-sandbox uid> ip daddr @dns4 udp/tcp dport 53 ct mark := ADMIT accept    "dns4"  (resolvers; primary uid only, 2.6.13)
  meta skuid <dep-sandbox uid> ip6 daddr @dns6 udp/tcp dport 53 ct mark := ADMIT accept   "dns6"
  meta skuid @sandbox_uids drop                        "everything else" (internet, LAN, metadata, Control Plane)
  ct mark & 0x04000000 ct mark & 0x02f00000 != ADMIT drop   "socketless packet of an unadmitted sandbox flow" (2.6.17)
input:
  iifname != "lo" tcp dport 3128 drop                  "egress proxy from outside"
set sandbox_uids { typeof meta skuid; flags interval; elements = { <uid>, <subuid ranges>, <retired ranges> } }   (2.6.13; retired 2.6.17)
ADMIT = 0x02000000 | generation << 20; ct mark := ADMIT keeps every other bit (and 0xfd0fffff or ADMIT)
```

The proxy and DNS rules name only the primary uid: a subordinate uid opens no new flow anywhere.

**Established flows only if this table admitted them (Phase 2.6.15, A14-F1, A14-F3).** Conntrack keys on
addresses and ports, not sockets. Until 2.6.14 a sandbox socket's packet was accepted on any flow conntrack
already knew: a connection opened during maintenance (no table) survived the reload whenever another table
kept conntrack running (Docker, ufw), and a sandbox socket could reuse another local user's answered UDP
flow by binding its local port. Now the proxy and DNS accepts set bit `0x02000000` of the flow's conntrack
mark, and established sandbox traffic is accepted only with that bit; the rest is dropped and
counted. Residual, accepted: a subordinate uid can reuse the primary uid's admitted DNS or proxy flow, which
reaches nothing the sandbox may not reach anyway. Root components must not use bits `0x06f00000`
(`check-host.sh` row `ct-mark-bits` warns when another table sets ct marks).

**No RELATED (Phase 2.6.17, C16-4/A16-F1).** 2.6.15 accepted `established,related` with the admitted bit.
The kernel copies a master flow's mark to its related (expected) flows, so a conntrack helper that another
root component attached to the proxy or DNS flow (FTP, SIP, ...) would have admitted a connection to any
port the helper announced, e.g. 127.0.0.1:any through an FTP `PORT` the sandbox sends. No sandbox socket has
legitimate related traffic at the output hook (ICMP errors about sandbox flows are generated by the kernel,
not sent from a sandbox socket), so only `ct state established` is accepted; related is dropped and counted.
Not testable on the orb (its kernel has no helpers and rejects `ct expectation`); the rule text is checked
(`check-host.sh` FAILs any sandbox rule accepting related) and proxy and DNS still work. Row
`conntrack-helpers` warns when helpers or expectations are configured.

**Admission revocation (Phase 2.6.19, C18-2; 2.6.17 generation, C16-5/A16-F3).** Replacing the table does not
touch conntrack. 2.6.17 made a 4-bit generation (`/etc/dep-firewall/admit-generation`, mod 16) part of the
admission mark; but the sandbox keeps an entry alive with its own (dropped) packets, and after 16 applies an
old admitted UDP entry to a removed resolver was admitted again (2.6.18, A18-F2). Now the teardown's conntrack
step (`sandbox-cleanup.sh` `FLOWS`: ctnetlink and sock_diag from Python, `conntrack-tools` not needed) runs
before and after every kill, and so on every apply right after `nft -f`: every entry with the admitted bit
loses it and its generation and gets the touched bit, so an old admission can never come back; after the kill
it dumps the table again and fails closed (exit 3) if any admitted entry remains or a netlink call failed.
The generation stays, as defence in depth only. The proxy accept also requires `meta skuid <uid>` (A18-F12),
so a socketless packet is never stamped admitted.

**Orphaned sandbox data (Phase 2.6.17, C16-3/A16-F2).** "Sandbox packets always carry a socket" (2.6.15)
was false: data a sandbox socket queued leaves without a socket once the socket is orphaned (close or
process death: queued data, retransmissions, FIN), and such packets match no skuid rule. 2.6.15 let them out
(reproduced: 200/200 lines written after the table was back reached the peer once the process was killed).
Now every flow a sandbox socket sends on is *touched* (`0x04000000`), and the last rule drops a socketless
packet of a touched flow that is not admitted in this generation. Untouched flows (other users, NDP, MLD,
root) are never affected; admitted flows (proxy, DNS) end normally. Proposal B (destroying sockets and flows
at cleanup) was not chosen: it needs `ss -K`/conntrack deletion for every uid, covers only flows alive at
cleanup time, and the mark rule already covers FIN, RST, retransmissions and TIME_WAIT of a touched flow,
IPv4 and IPv6. Residual: a flow opened while the table was absent whose socket is orphaned before it sends
any packet under the table was not touched, and data it queued left after the kill (2.6.18, A18-F6, reproduced
with a closed peer window). Since 2.6.19 the conntrack step also lists every TCP/UDP socket of a sandbox uid in
the host's network namespace (orphans included) and marks its flows touched before the kill; after the kill a
sandbox socket without a touched conntrack entry is destroyed (`SOCK_DESTROY`), and if that fails the run fails
closed. Residual: a sandbox socket whose conntrack entry expired while it was idle (UDP 120 s, established TCP
5 days) gets a new, untouched entry from its first orphaned packet only if it could not be destroyed.

**Host IPv6 neighbour discovery (Phase 2.6.15, B14-F6).** Until 2.6.14 the two final drops had no uid
qualifier, so socketless packets (the kernel's NS/NA, MLD) fell into `"host loopback"`/`"everything else"`
and the host's own IPv6 broke for every user while the table was loaded. Both drops now carry
`meta skuid @sandbox_uids`; socketless packets of sandbox flows are handled by the touched bit (2.6.17,
above), not by these drops.
Tested with the real template on a real kernel in a network namespace, with the old rules as a control.

**Inbound to sandbox sockets (Phase 2.6.9, B-F4).** Until 2.6.8 this was an input-chain rule
`ct state new meta skuid <dep-sandbox> drop`. At the input hook an arriving packet has no local socket yet,
so it never matched (reviewer B, and the control in `test_sandbox_sockets_never_accept_inbound_...`). The
replacement sits in the output chain: a dep-sandbox socket's reply to a connection someone else opened
(conntrack direction `reply`, which includes a listener's SYN-ACK) is dropped and counted. `skuid` is part
of the rule on purpose: socketless packets (the kernel's RST for a closed port, time-wait ACKs) pass the
`skuid !=` accept without matching and must not be dropped for every user (found while testing; the
namespace test checks that another user still gets `ConnectionRefused` from a closed port).

**Egress proxy exposure (fixed in Phase 2.5).** Phase 2.4 bound the proxy to `0.0.0.0:3128`, and its
table filtered only sandbox-originated traffic: any client that could reach the host's public address,
and any local user, could use it as an HTTPS relay to the allowlisted hosts. Now there are three
independent layers:

1. **Bind address**: `DEP_EGRESS_LISTEN_HOST=127.0.0.1`. The proxy refuses to start with any non-loopback
   address (`EgressSettings`, unit-tested with `0.0.0.0`, `::`, `169.254.1.2`, a public IP and `localhost`)
   and answers 403 to any peer that is not on loopback. Since Phase 2.6.5 the proxy is socket-activated:
   `dep-egress.socket` makes systemd (PID 1) create and hold `127.0.0.1:3128` for as long as the socket unit
   is active, also while the proxy restarts or is down, so no other local user can bind the port and pose
   as the proxy (the port was free during `RestartSec=5` before). The proxy accepts only that socket
   (`dep_api/sd_listen.py`: exactly one listening TCP socket on the configured loopback address and port,
   for its own PID) and may bind no port at all (`SocketBindDeny=any`, no `SocketBindAllow`).
   `check-host.sh` requires the listener on 3128 to be in the cgroup `/system.slice/dep-egress.socket`,
   held by PID 1 and otherwise only by the proxy's MainPID (`listener-owner.sh`); `check-egress-unit.sh`
   compares both units with their templates and reads every SocketBind rule (systemd prints one line per
   rule). `IPAddressDeny=` was rejected: it cannot be limited to inbound traffic and would cut the proxy's
   own outbound connections. Residual: `listen()` on an unbound socket auto-binds an ephemeral port without
   the cgroup bind hook; `check-listeners.sh` detects such a listener at the next check.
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

**IPv4-only egress (Phase 2.6.7, decision).** The proxy stays IPv4-only: its only socket is
`127.0.0.1:3128`, held by systemd. Until 2.6.6 the accept rule matched `tcp dport 3128` on `lo` in the
`inet` table, so it also accepted IPv6 to `[::1]:3128`. Nobody holds that address, so any local user (for
example amp-runner) could bind it, and pasta maps the container's IPv6 gateway to the host's `::1` just as
it maps the IPv4 gateway to 127.0.0.1. Sandbox traffic to the IPv6 gateway on 3128 therefore reached
whatever listened on `[::1]:3128`, an unfiltered relay (Phase 2.6.6 review, B-N1; reproduced in a
namespace). Now the accept rule matches only `meta nfproto ipv4 ip daddr 127.0.0.1`, so IPv6 loopback
traffic falls to `host loopback` and is dropped and counted. A second, systemd-held `[::1]:3128` socket was
rejected: it adds a second passed file descriptor, a second address to own and check, and buys nothing,
because the verifier's proxy URL is the IPv4 gateway (D3 keeps IPv6 optional for the host). Checks:
`check-host.sh` requires this exact accept rule and only one accept rule for the port, and accepts only
`127.0.0.1` as the proxy's listen address; `listener-owner.sh` FAILs unless exactly one socket listens on
the port at all (any address) and it is `127.0.0.1:3128`; `check-network.sh` requires the listen
addresses to be exactly `127.0.0.1:3128` and starts a `[::1]:3128` fixture that dep-sandbox must not reach
(the `host loopback` counter must rise; N/A only when `lo` has no IPv6, NOT TESTED if the fixture cannot
start). Test: the real template in a network namespace, as the sandbox uid: `127.0.0.1:3128` answers, a
`[::1]:3128` impostor gets nothing (`host loopback` counted), private and metadata addresses stay dropped;
with the 2.6.6 rule the same impostor answers.

**IPv6-only listeners are reported, not refused (Phase 2.6.9, B-F3).** The 2.6.7 rule "exactly one
listener on the port, any address" turned an unprivileged `[::1]:3128` (or `[::1]:18999`) bind into a way
to stop the verifier: any local user, the agent included, could keep it from starting. Now
`listener-owner.sh` requires exactly one listener that can take IPv4 traffic (`127.0.0.1`, `0.0.0.0`,
other IPv4 addresses, dual-stack `*`, IPv4-mapped `[::ffff:…]`), and it must be systemd's
`127.0.0.1:PORT`; IPv6-only listeners (`[::1]`, `[::]`) are returned and reported as WARN
(`proxy-bind-ipv6` in check-host, `unit-validation-ipv6` in check-verifier-unit, `port-ipv6` in the
validation run, a WARN row in check-network). IPv6 is not ignored: the sandbox cannot reach such a
listener because the table accepts the port only for IPv4 127.0.0.1 and drops IPv6 on `lo` as `host
loopback` (check-host requires both rules; check-network still starts its own `[::1]:3128` impostor and
requires the drop counter to rise), and the input chain drops the port from outside for both families.
A systemd-held `[::1]` socket was not chosen, for the reasons above.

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

Rollback: `rollback-firewall.sh` refuses while `dep-verifier` is anything but inactive/failed unless
`--force` (which stops it), takes the lifecycle lock, removes the boot unit and then runs
`sandbox-cleanup.sh --remove-firewall`, which refuses (table stays) unless every sandbox-uid process is gone;
it removes the table and the boot unit and keeps backups. Orb-tested: dry run leaves no table; apply; second apply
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

**Sub-checks (Phase 2.6.7, A5).** `check-host.sh` runs `check-apparmor.sh`, `check-listeners.sh`,
`check-verifier-unit.sh` and `check-egress-unit.sh` through `subcheck`, which judges each one's rows and
exit status together. Exit 0 counts only with no FAIL row and every required id present; exit 1 only with
at least one FAIL row; exit 3 only with at least one NOT TESTED row; any other status (a missing script,
a signal, the 120 s timeout) is refused. Every row must be `STATUS|id|message` with a known status and an
expected id, at least one row must exist, and an id may appear once unless it is a per-item id (one per
listener, for example). Anything else adds a critical `subcheck-NAME` FAIL, so a script that prints PASS
rows and then crashes (exit 1 from `set -u`, for example) can no longer pass. The sub-checks print one
line per row even when a value in a message spans lines.

**Podman's own answers (Phase 2.6.9, A-F1, replaces 2.6.7 N10).** Reviewer A showed that the 2.6.7
"corroboration" did not work: a Python process that was not Podman made all six critical Podman rows PASS
through the real `podman --remote` client, because root's "own evidence" was satisfied by any dep-sandbox
process or came from files dep-sandbox owned, and a `containers.conf.d` drop-in redirected a real Podman's
OCI runtime without root noticing. Decision (option b): dep-sandbox, its processes, environment, user
manager, rootless Podman API and anything it controls are untrusted and are not trust anchors. Rows of
`check-podman-runtime.sh` (run by `check-host.sh` through `subcheck`) fall in three classes:
- host-derived, critical PASS/FAIL: `/etc/dep-sandbox/{containers,storage}.conf` and the API units in
  `/etc/systemd/user` are root's, byte-identical to the checkout's templates, without drop-ins
  (`podman-config-*`); `/srv/dep-sandbox/storage` is dep-sandbox's mode-700 directory
  (`podman-storage-dir`); the unit's MainPID runs as dep-sandbox's uid (`podman-server-uid`, which says
  nothing about whether it is Podman);
- reported by dep-sandbox (untrusted), INFO when as expected and a critical FAIL otherwise, never PASS:
  `podman info` (rootless, cgroups, seccomp, storage, OCI runtime and path, network backend and helper
  path, rootless network), the server's executable (`/proc/PID/exe`), environment (`CONTAINERS_CONF` and
  `CONTAINERS_STORAGE_CONF` naming root's files, no other override), the unit the user manager loaded, and
  dep-sandbox's own unit files;
- not established: `podman-runtime-integrity` is NOT TESTED (not critical, so it does not block the gate):
  that containers really run rootless under crun with seccomp and netavark cannot be shown from the host
  once dep-sandbox is compromised. That is the residual risk of a container escape (docs/security.md).
The verifier still passes its own seccomp profile, `--security-opt`s and limits on every `podman run`, and
the dep_sandbox table (root's, kernel-enforced, by uid) limits what any dep-sandbox process can reach,
whatever runs the containers.

**pyvenv.cfg (Phase 2.6.7, A3).** The trust check reads the checkout venv's `pyvenv.cfg` more strictly
than CPython does: any byte other than tab and printable ASCII (vertical tab, a lone carriage return,
CRLF, non-ASCII) refuses the file, and every line must be empty or `key = value` with a key starting with
a letter or underscore. CPython's `site.py` and `getpath` split lines and trim whitespace differently
(universal newlines, `str.strip()`, first or last match wins depending on the key), so two such files
could be read differently by the checker and by Python; refusing them removes the ambiguity. Keys are
compared case-insensitively, each may appear once, exactly one absolute `home` and
`include-system-site-packages = false` are required. A real CPython 3.13 run confirms that the lone-CR
PoC turns on system site-packages, which is why it is refused. A `find` that fails inside the checkout
(an unreadable directory, an I/O error) makes the checkout UNTRUSTED (A7).

Acceptance criteria before the first real task: `check-podman-compat.sh` and `check-host.sh` exit 0,
`check-sandbox.sh` and `check-network.sh` print `RESULT: PASS` on the target host with
`--control-plane` set to CX33's address; `check-network.sh` run once with the firewall rolled back in a
disposable copy of the host shows failures; one verification of a documentation-only commit passes and its
measurements (section 17) fit section 13.

## 15. Updating images, rollback, monitoring, troubleshooting

**Updating images**: dep-sandbox cannot reach registries while the firewall is active. Stop the verifier,
`rollback-firewall.sh --maintenance` (plain `rollback-firewall.sh`, and stopping the firewall unit, leave
dep-sandbox's manager unable to start and remove an older maintenance marker, 2.6.19 C18-3), rebuild (`podman build` as dep-sandbox with `CONTAINERS_CONF=/etc/dep-sandbox/containers.conf`
and `CONTAINERS_STORAGE_CONF=/etc/dep-sandbox/storage.conf`, as `as_sandbox` in install-verifier.sh step 4
does; without them the image lands in `~/.local/share`),
`install-firewall.sh --apply` (loads the table, then kills everything that ran in maintenance and clears both
markers; if it is interrupted, `/run/dep-sandbox-kill-pending` keeps the gates closed until a rerun), run the three
checks, start the verifier.

**Test database image (pinned by digest)**: the single source is `infrastructure/verifier/db-image.ref`,
`docker.io/pgvector/pgvector@sha256:<index digest>` (the multi-arch index of the `pg16` tag), never the
mutable tag. `install-verifier.sh` writes it to `DEP_VERIFIER_DB_IMAGE` and refuses an existing
`verifier.env` with any other value; at runtime the verifier refuses a value without a digest
(`VerifierSettings.db_image`) and `check-host.sh` (row `db-image`, so before every verifier start) FAILs
a `verifier.env` that differs from the checkout's pin; `check-testdb-network.sh` FAILs an unpinned image. To update it: read the current index
digest of the tag (`skopeo inspect --raw docker://docker.io/pgvector/pgvector:pg16 | sha256sum`, or the
`Docker-Content-Digest` header of the registry's manifest response), review the upstream release notes
and the image's PostgreSQL and pgvector versions, change `infrastructure/verifier/db-image.ref` and
`infrastructure/verifier/examples/verifier.env.example` in one reviewed commit, update the checkout and
`/etc/dep-verifier/verifier.env` together (the gate FAILs while they differ), pull it as dep-sandbox in maintenance mode (`rollback-firewall.sh --maintenance`, which leaves the marker `/run/dep-sandbox-maintenance` so only the manager gate lets the user manager start without the table; the verifier gate never does; `install-firewall.sh --apply` clears it), then run
`check-testdb-network.sh` and a Photonics validation before starting the verifier. Current pin
(2026-11-17): `sha256:484e838076e04939d27d3e176e91c86eea96236126023be8d3059761122e579f`.

**Rollback of the whole phase** (order matters, B-F1): stop `dep-verifier dep-publisher` (the verifier's
`ExecStopPost` kills its containers); `sudo /usr/local/libexec/dep/sandbox-cleanup.sh` must exit 0;
remove `/etc/systemd/user/sockets.target.wants/dep-podman.socket` (the units are global user units, enabled by
that link; do not use `systemctl --user -M dep-sandbox@` here: it starts the manager, B12-F1); `rollback-firewall.sh`
(refuses unless no sandbox-uid process is left; afterwards the manager gate keeps dep-sandbox's manager down); stop `dep-egress.socket dep-egress`; `loginctl
disable-linger dep-sandbox`; leave the filesystem and users in place (no data loss) or remove them deliberately.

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
| systemd | ≥ 249 (`SocketBindDeny`; socket activation), user manager with delegation (≥ 244) | `systemctl --version`, cgroup.controllers of user@ | orb only (257); Ubuntu ships 255 (package inspection) | yes | check-host FAIL |
| cgroups v2 | unified; cpu, memory, pids delegated to user@dep-sandbox | `/sys/fs/cgroup` | orb only; the Ubuntu container has no systemd, so limits were **not** enforced there (fork-bomb test failed as expected) | yes | install-verifier and check-host FAIL |
| subuid/subgid | ≥ 65536 IDs for dep-sandbox, no overlap; setuid newuidmap/newgidmap | `/etc/subuid`, file modes | orb; Ubuntu container (uidmap 4.13) | yes | check-host FAIL |
| seccomp | kernel filter support; profile with default ERRNO loads | `/proc/sys/kernel/seccomp`, `podman info` | Ubuntu container: `dep-sandbox.json` loads with crun 1.14.1/libseccomp 2.5.5; unshare, mount, setns, keyctl, ptrace, bpf → EPERM, clone with namespace flags and clone3 → ENOSYS, subprocess works | yes | an unloadable profile fails the container (tested) |
| AppArmor | enabled; podman/crun profiles for userns; container confinement per policy | `/sys/module/apparmor`, `/sys/kernel/security/apparmor/profiles` (`check-apparmor.sh`) | **not executed** (no AppArmor in the orb kernel); Podman's refusal of named profiles reproduced in the Ubuntu container | yes (policy) | policy `required`: FAIL; `accept-unconfined`: WARN, never PASS |
| XFS project quotas | `prjquota`, projects 2001/2002 with hard limits | `findmnt`, `xfs_quota report` | orb (loop-mounted XFS, ENOSPC at the limit); xfsprogs 6.6 on Ubuntu not executed | yes | check-host FAIL; verifier refuses a work dir without quota |
| pgvector | `docker.io/pgvector/pgvector:pg16` on a per-run internal network | image | orb (Photonics 11/11; `check-testdb-network.sh` 12/12). Ubuntu container: **not completed**: Podman 4.9's rootless netns setup fails inside the nested container ("failed to mount runtime directory for rootless netns"), a nesting limitation not seen on hosts but unproven; host test: `check-testdb-network.sh` (Phase 2.6 Stage 5) | yes | verification fails (infrastructure error) |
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
