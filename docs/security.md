# Security

## Checklist

Status: ✅ implemented and tested · 🔧 implemented, needs deployment-time action · ⚠️ known gap.

**Exposure and authentication**
- ✅ `/mcp` requires `Authorization: Bearer`; constant-time comparison; 401 with `WWW-Authenticate`. Health endpoints are public and reveal nothing but status.
- ✅ Token must be ≥ 32 characters; startup fails otherwise.
- ✅ DNS-rebinding protection: `/mcp` accepts only Host headers in `DEP_ALLOWED_HOSTS`.
- ✅ No OpenAPI/docs endpoints are served.
- ⚠️ A single static development token. Before public production use, replace `StaticTokenVerifier`
  (apps/api/src/dep_api/auth.py) with an OAuth 2.1 verifier: it already implements the MCP SDK's
  `TokenVerifier` protocol, so the switch is a JWT/introspection verifier plus the SDK's `AuthSettings`
  (issuer, `resource_server_url=https://dep.lab.wronski.tech/mcp`, required scopes), which also serves
  RFC 9728 protected-resource metadata. Until then keep the token secret and rotate it if exposed.
- 🔧 HTTPS terminates at Coolify's proxy (Let's Encrypt). The API port is never published on the host.

**Tool surface**
- ✅ Eight tools with strict schemas (patterns, lengths, enums, UUIDs). No shell, file, or arbitrary-command tool. `get_task_verification` only reads; no MCP tool sets a verification or publication state (tested).
- ✅ The verifier and publisher reach only `/internal/*`, each with its own token (`DEP_VERIFIER_TOKEN`, `DEP_PUBLISHER_TOKEN`, ≥ 32 characters; all three tokens must differ). The MCP token, the other role's token, or none get 401 (tested). The endpoints accept IDs and reports, never commands, paths, repository URLs or push destinations.
- ✅ Projects are allow-listed in the database; modes are allow-listed per project and per platform policy.
- ✅ Idempotency keys stop retried tool calls from starting duplicate runs.

**Secrets**
- ✅ `AMP_API_KEY` is configured only on the dispatcher service. The API never sees it.
- ✅ GitHub App key only on the API. Settings use `SecretStr`, so values never appear in reprs or logs.
- ✅ Logs are JSON; known token shapes (`sgamp_…`, `gh?_…`, `Bearer …`) and connection strings are redacted in both services, and in task events copied from Amp output.
- ✅ No secrets in the database, images, or repository (`.env.example` has empty values).
- ⚠️ The runner needs its own Amp access token (`/etc/amp-runner/runner.env`, root:amp-runner 0640). Amp threads on a runner inherit the runner's environment, so the agent on the execution host can read that token. Use a dedicated, revocable token (or a service account) for the runner, never the dispatcher's.
- ✅ The agent's only key is the upstream read-only deploy key. The fork write key exists only in `/var/lib/dep-publisher/.ssh` (0600 dep-publisher), hidden from the runner unit with `InaccessiblePaths`; install-runner.sh deletes a fork key left by older installs (permissions checked in an Ubuntu 24.04 container: amp-runner and dep-verifier are denied).

**Repository safety**
- ✅ The runner cannot push at all: its only key is read-only and its push URL is disabled; the publisher pushes verified commits to the fork, never the upstream (its push URL must name the fork, checked at startup). A GitHub ruleset on the default branch (runbook 1.1) needs GitHub Pro for a private repository and is not available on the current plan.
- ✅ Protected paths (per project, `projects.protected_paths`) are enforced by the API: a PR is refused when the branch changes or renames any protected file, or when GitHub reports 300 or more changed files. Agent rules in the prompt are advisory (docs/pilot-photonics.md).
- ✅ The runner's `pre-push` hook rejects pushes to anything but fast-forward `dep/task-*` branches (tested with real git). It is a guard rail: an agent could bypass it with `--no-verify`. With the verifier it is redundant.
- ✅ Amp is told to push only its task branch and never merge, deploy, or touch secrets (prompts/). DEP accepts a result only for the task's own branch and a full SHA.
- ✅ Pull requests are opened by the API only after GitHub confirms the upstream and fork identities from the project configuration (never from the MCP caller), that the branch exists on the fork with the reported commit as head, and that the complete diff is non-empty and free of protected paths. Matching open PRs are reused, closed ones are not reopened or duplicated. Agent-reported failed tests, failed or empty runs never get a PR. DEP has no merge code path.
- ✅ For verification_required projects, the results that gate publication and PRs come from the DEP verifier's own sandbox runs, bound to the exact commit SHA and policy hash; the agent's own test report decides nothing (tested end to end with local repositories and Docker).
- ✅ Protected paths are checked three times by code: by the verifier before any check runs, by the publisher before the push, and by the API on the GitHub diff before the PR.
- ✅ The GitHub App needs only Metadata (read), Contents (read), Pull requests (read/write), installed on the upstream's account (only `photonics`) and on the fork's account (only the fork). No organization permissions. Its private key exists only on the API, never on the runner.

**Execution plane: roles** (details, tests and the threat model: docs/execution-plane.md)

| | `amp-runner` (Amp agent) | `dep-verifier` | `dep-sandbox` + containers | `dep-egress` | `dep-publisher` |
| --- | --- | --- | --- | --- | --- |
| Runs | Amp CLI and whatever the agent runs | DEP verifier (Python, git, Podman client) | rootless Podman API; every container (repository code) | allowlisting HTTPS proxy | DEP publisher (Python), git |
| Reads | its workspace, upstream (RO key) | its own repositories, upstream (own RO key) | the agent workspace through a read-only bind mount (group `amp-workspace`); per run only that run's mounts | `/etc/dep-egress` | `/srv/dep-verified` bundles |
| Writes | its workspace | `/srv/dep-sandbox/work`, `/srv/dep-verified` | its Podman storage (quota), run workspace, tmpfs | nothing | `/var/lib/dep-publisher/work` |
| Credentials | runner Amp token | verifier token, upstream RO key | none (per-run DB password) | none | publisher token, fork write key |
| Network | yes | API (HTTPS), GitHub (SSH), Podman socket | only the egress proxy port and DNS (nftables by UID) | listens on 127.0.0.1:3128 only; out: allowlisted hosts, 443 | API (HTTPS), GitHub (SSH) |

- ✅ Containers belong to `dep-sandbox`, a user with no credentials; the verifier starts them through dep-sandbox's Podman API socket (`/run/dep-sandbox/podman.sock`, `0660 dep-sandbox:dep-verifier`) and runs no runtime itself, so its unit sets `NoNewPrivileges`. Orb-tested with real rootless Podman 5.4.2: container processes run as subordinate UID 410000; a full Photonics verification passed (11/11) through the installed `dep-verifier.service`.
- ✅ Network: the nftables table `inet dep_sandbox` lets dep-sandbox's sockets reach only the egress proxy port on loopback and the configured DNS resolvers; everything else (host services, pasta's gateway and `169.254.1.2` host mappings, LAN, metadata, the Control Plane, the internet directly, other containers) is dropped. The proxy accepts only `CONNECT` to allowlisted host names on 443 that resolve only to public addresses, with a strict request parser and a connection limit (unit-tested, including DNS rebinding: it dials the address it checked). `check-network.sh` counts a blocked probe as PASS only when the expected rule's counter rose; otherwise it reports INCONCLUSIVE. The verifier re-checks canary destinations from a container before every run's first network check and stops if one is reachable.
- ✅ Egress proxy exposure (Phase 2.4 bound it to `0.0.0.0:3128`): fixed with three layers. It listens on 127.0.0.1 only and refuses any other listen address and non-loopback peers; nftables drops TCP 3128 on every interface except `lo` (IPv4 and IPv6) and lets only dep-sandbox open it locally (root, the agent, verifier, publisher and other users are dropped); the Hetzner Cloud Firewall must allow only SSH inbound. Orb- and Ubuntu-container-tested with an external client in a separate network namespace (blocked, rule counter rising, control port open) and as six local users (blocked).
- 🔧 Hetzner Cloud Firewall on the execution host: inbound TCP 22 from admin addresses only, nothing else, IPv4 and IPv6 (Admin; not testable from the host; `check-host.sh` lists every non-loopback listener).
- ✅ Containers: UID 10001 (mapped to a subordinate UID), `--cap-drop ALL` (CapEff and CapBnd 0), `no-new-privileges`, hardened seccomp profile (runtime default plus denial of namespaces, mounts, keyring, ptrace; `infrastructure/security/seccomp/`), read-only root, tmpfs `/tmp`, no runtime socket, `--ipc private`, memory = memory+swap, CPU and PID limits verified in the host cgroup, `--pull never`, removed after each command.
- ✅ Disk: XFS project quotas on `/srv/dep-sandbox` (work and image storage); a container filling its workspace gets ENOSPC at the quota and the root filesystem is untouched (orb-tested on a loop-mounted XFS). The verifier refuses to run when the work directory has no quota.
- ✅ The sandbox receives no SSH keys, tokens or production variables (Phase 2.3 tests, plus canary files in `check-sandbox.sh`). dep-sandbox cannot read `/etc/amp-runner/runner.env` (it is in `amp-workspace`, not `amp-runner`; check-host.sh found the earlier layout's exposure and now checks it).
- ✅ Container engine pinned and checked: the verifier refuses to start unless Podman ≥ 4.9, rootless, seccomp, crun, netavark and cgroup v2; `check-podman-compat.sh` fails closed on a missing component (a fresh Ubuntu 24.04 with only `podman`: 6 FAIL).
- 🔧 Everything above must be re-run on the target host with `check-podman-compat.sh`, `check-host.sh`, `check-sandbox.sh` and `check-network.sh`. Ubuntu 24.04's packages (Podman 4.9.3, crun 1.14.1, pasta 2024-02-20) were exercised in a disposable Ubuntu container, not on an Ubuntu host (docs/execution-plane.md, section 16).
- ⚠️ AppArmor: rootless Podman applies no AppArmor profile to containers and rejects named profiles (podman#15874; same in 4.9 and 5.x), so neither the distribution profiles nor a custom profile can confine sandbox containers through Podman. The orb has no AppArmor, so enforcement was not executed anywhere. **Open Admin decision**: keep policy `required` (preflight FAILs, no deployment) or record `accept-unconfined` (preflight WARN "ACCEPTED RISK", never PASS) (docs/execution-plane.md, section 10).
- ⚠️ pasta runs unconfined on Ubuntu 24.04 (no `pasta` AppArmor profile in noble, LP #2077158); it is a dep-sandbox process limited by the same nftables table.
- ⚠️ Containers share the host kernel; a kernel exploit escapes any container. User namespaces, seccomp and no capabilities reduce the attack surface but are not a VM boundary.
- ⚠️ The network checks can send data to the allowlisted package and font hosts. They hold no secrets.
- ⚠️ `dep-verifier` can start containers as dep-sandbox with any bind mount dep-sandbox can read; a compromised verifier gains dep-sandbox's (minimal) rights, not more.

**Execution plane: the agent**
- ✅ Dedicated system user `amp-runner`; the install script refuses to continue if it is in `sudo`, `admin`, `wheel`, or `docker` groups or mentioned in sudoers (tested in an Ubuntu 24.04 container).
- ✅ systemd sandboxing: `NoNewPrivileges`, empty capability set, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, writable only `/var/lib/amp-runner` and `/srv/amp-workspaces` (unit passes `systemd-analyze verify`).
- ✅ Resource caps (`CPUQuota=150%`, `MemoryMax=2G`, `TasksMax=512`) leave room for the verifier and sandboxes on the 4 vCPU / 8 GiB execution host (docs/execution-plane.md, Capacity).
- ✅ Workspace directories are 0750, owned by `amp-runner`.
- ⚠️ The agent can reach the network and anything `amp-runner` can read on the host (for example world-readable files). Do not put production secrets or other workloads on the execution host.

**Control plane (cx33)**
- ✅ PostgreSQL and Redis are on a private Compose network with no published ports.
- ✅ Containers run as non-root users; memory and CPU limits are set.
- ✅ Only the `api` service is attached to a domain.

**Supply chain**
- ✅ Python dependencies pinned in `uv.lock`, Node dependencies in `package-lock.json`; the Amp SDK and Amp CLI are pinned exactly.
- ⚠️ `npm audit` reports a high-severity advisory in `zod` < 4.6.6 (memory exhaustion on oversized collections), pulled in by `@ampcode/sdk`. The SDK uses zod only to validate options DEP constructs itself, not untrusted input. Update when the SDK does.

## Threat notes

- **Prompt injection via repository content.** Amp reads Photonics code, which could contain instructions. Limits: the runner's OS permissions, no write credentials for the agent at all, protected paths checked by the verifier (before checks), the publisher (before the push) and the API (before the PR), sandboxed checks, and human review of every PR. DEP never merges or deploys.
- **Malicious code in a commit.** Runs only inside sandbox containers (no secrets, limits, mostly no network). It can make its own checks pass, so passing checks prove the commit passed *these* checks, not that it is safe; human review stays required.
- **Compromised verifier.** Could mark a bad commit as passed or write a forged bundle, but cannot push (no fork key) and does not decide protected paths downstream: the publisher and the API re-check them. Through the Podman socket it can start containers as dep-sandbox, which can read the agent's workspace and reach only the egress proxy.
- **Sandbox escape to dep-sandbox.** Lands in a user with no credentials whose network the host firewall limits to the egress proxy; it can read the agent workspace (group `amp-workspace`) and fill only its quota-limited storage. A kernel exploit beyond that reaches root.
- **Compromised publisher.** Can push anything to the fork, not the upstream. PRs still require the API's checks, including protected paths on the GitHub diff and a passed verification of the exact commit.
- **Compromised MCP token.** Gives the ability to queue tasks on Photonics, read task history, and cancel tasks. It does not expose Amp or GitHub credentials. Rotate `DEP_API_TOKEN` in Coolify.
- **Compromised dispatcher.** Holds the Amp token; can start Amp threads on the allow-listed runner. Network-isolated from the internet-facing proxy except through the Compose network.
