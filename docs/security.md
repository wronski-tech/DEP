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
- ⚠️ The runner needs its own Amp access token (`/etc/amp-runner/runner.env`, root:amp-runner 0640). Amp threads on a runner inherit the runner's environment, so an agent on cx23 could read that token. Use a dedicated, revocable token (or a service account) for the runner, never the dispatcher's.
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

**Runner host (cx23): three roles**

| | `amp-runner` (Amp agent) | `dep-verifier` | sandbox containers | `dep-publisher` |
| --- | --- | --- | --- | --- |
| Runs | Amp CLI and whatever the agent runs | DEP verifier (Python), rootless Podman | repository code: the policy's checks; git export and clone | DEP publisher (Python), git |
| Reads | its workspace, upstream (read-only key) | its own repositories, upstream (own read-only key); the agent workspace (group `amp-runner`: the user can read it directly, the verifier code only opens it through a read-only container mount) | only what is mounted: the run's workspace copy; for the export, the agent workspace (read-only) | `/srv/dep-verified` bundles |
| Writes | its workspace | `/var/lib/dep-verifier`, `/srv/dep-verified` | the run's workspace copy, `/tmp` tmpfs | `/var/lib/dep-publisher/work` |
| Credentials | runner Amp token | verifier token, upstream read-only key | none (a per-run password of the throwaway test database) | publisher token, fork write key |
| Network | yes | API (HTTPS), GitHub (SSH) | none; a per-run internal network to the throwaway database; the default bridge only for the 3 network checks | API (HTTPS), GitHub (SSH) |
| Cannot | push anywhere, read verifier or publisher state | read the fork key or publisher token, write the agent workspace | see host files, tokens, keys, the runtime socket; gain privileges | read the agent workspace, run repository code |

- ✅ The sandbox receives no SSH keys, GitHub tokens or App key, DEP tokens, Amp key, Redis or production database credentials, and no production variables: the runtime CLI is started with a minimal environment and the container environment is built from a fixed list (`SANDBOX_ENV`) plus the throwaway database URL. Tested against Docker with planted values in the verifier's environment and a planted key file on the host, by scanning the container's filesystem and environment.
- ✅ Containers: UID 10001, `--cap-drop ALL` (CapEff 0), `no-new-privileges` (NoNewPrivs 1), read-only root, tmpfs `/tmp`, no runtime socket, `--ipc private`, memory and swap, CPU and PID limits, `--pull never`, labelled and removed after each command; leftovers are removed when the verifier starts. Tested: limits visible in `inspect`, PID and memory limits enforced, OOM and timeout detected, abort and cleanup.
- ✅ Repository code never runs in the verifier or publisher processes. git runs only in repositories they created, with system and global config ignored, hooks and fsmonitor off, replace refs ignored, fsck on fetch, and strict `-z` diff parsing. Tested, including a hostile `.git/config` and hooks in the agent workspace that would create a marker file if git ran on it outside a sandbox.
- 🔧 Rootless Podman under `dep-verifier` is required on cx23 (install-verifier.sh), so a container escape lands in an unprivileged user, not root. The tests use rootful Docker in the orb; rootless Podman, cgroup delegation (cpu, memory, pids) to `user@<uid>.service`, `--group-add keep-groups` for the export container and pasta networking are not verified on cx23.
- ⚠️ Containers share the host kernel: a kernel exploit escapes any container. Docker or Podman isolation is not a VM boundary. The orb's Docker runs without seccomp or AppArmor profiles; Ubuntu's Podman applies its default seccomp profile, which is not verified here.
- ⚠️ The three network checks (`uv sync --frozen`, `pnpm install --frozen-lockfile`, `pnpm build`) run repository-controlled code (build backends, lifecycle scripts, `next build`) with outbound network. They hold no secrets, but could reach the host's LAN, the Hetzner metadata service (169.254.169.254) or staging apps on cx23 unless the host firewall blocks it (runbook step 3). Exfiltrating repository source this way gives nothing the agent does not already have.
- ⚠️ No disk quota for the sandbox workspace; a check can fill the disk until it times out.
- ⚠️ The dep-verifier unit cannot set `NoNewPrivileges` (rootless Podman needs the setuid `newuidmap`/`newgidmap`). The publisher and runner units do.

**Runner host (cx23): the agent**
- ✅ Dedicated system user `amp-runner`; the install script refuses to continue if it is in `sudo`, `admin`, `wheel`, or `docker` groups or mentioned in sudoers (tested in an Ubuntu 24.04 container).
- ✅ systemd sandboxing: `NoNewPrivileges`, empty capability set, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, writable only `/var/lib/amp-runner` and `/srv/amp-workspaces` (unit passes `systemd-analyze verify`).
- ✅ Resource caps (`CPUQuota=150%`, `MemoryMax=2G`, `TasksMax=512`) protect the staging apps on the same host.
- ✅ Workspace directories are 0750, owned by `amp-runner`.
- ⚠️ The agent can reach the network and anything `amp-runner` can read on the host (for example world-readable files). Do not put production secrets on cx23; keep staging app secrets out of world-readable paths.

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
- **Compromised verifier.** Could mark a bad commit as passed or write a forged bundle, but cannot push (no fork key) and does not decide protected paths downstream: the publisher and the API re-check them. It can read the agent's workspace.
- **Compromised publisher.** Can push anything to the fork, not the upstream. PRs still require the API's checks, including protected paths on the GitHub diff and a passed verification of the exact commit.
- **Compromised MCP token.** Gives the ability to queue tasks on Photonics, read task history, and cancel tasks. It does not expose Amp or GitHub credentials. Rotate `DEP_API_TOKEN` in Coolify.
- **Compromised dispatcher.** Holds the Amp token; can start Amp threads on the allow-listed runner. Network-isolated from the internet-facing proxy except through the Compose network.
