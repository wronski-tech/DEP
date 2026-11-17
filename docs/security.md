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
- ✅ Seven tools with strict schemas (patterns, lengths, enums, UUIDs). No shell, file, or arbitrary-command tool.
- ✅ Projects are allow-listed in the database; modes are allow-listed per project and per platform policy.
- ✅ Idempotency keys stop retried tool calls from starting duplicate runs.

**Secrets**
- ✅ `AMP_API_KEY` is configured only on the dispatcher service. The API never sees it.
- ✅ GitHub App key only on the API. Settings use `SecretStr`, so values never appear in reprs or logs.
- ✅ Logs are JSON; known token shapes (`sgamp_…`, `gh?_…`, `Bearer …`) and connection strings are redacted in both services, and in task events copied from Amp output.
- ✅ No secrets in the database, images, or repository (`.env.example` has empty values).
- ⚠️ The runner needs its own Amp access token (`/etc/amp-runner/runner.env`, root:amp-runner 0640). Amp threads on a runner inherit the runner's environment, so an agent on cx23 could read that token. Use a dedicated, revocable token (or a service account) for the runner, never the dispatcher's.
- ⚠️ The deploy keys live in the runner's home and are readable by the agent. The upstream key (`wronski-tech/photonics`) is read-only; the write key is scoped to the dedicated fork only (docs/pilot-photonics.md).

**Repository safety**
- 🔧 The runner cannot write to the upstream at all: its upstream deploy key is read-only and task branches go to a fork. A GitHub ruleset on the default branch (runbook 1.1) needs GitHub Pro for a private repository and is not available on the current plan.
- ✅ Protected paths (per project, `projects.protected_paths`) are enforced by the API: a PR is refused when the branch changes or renames any protected file, or when GitHub reports 300 or more changed files. Agent rules in the prompt are advisory (docs/pilot-photonics.md).
- ✅ The runner's `pre-push` hook rejects pushes to anything but fast-forward `dep/task-*` branches (tested with real git). It is a guard rail: an agent could bypass it with `--no-verify`.
- ✅ Amp is told to push only its task branch and never merge, deploy, or touch secrets (prompts/). DEP accepts a result only for the task's own branch and a full SHA.
- ✅ Pull requests are opened by the API only after GitHub confirms the upstream and fork identities from the project configuration (never from the MCP caller), that the branch exists on the fork with the reported commit as head, and that the complete diff is non-empty and free of protected paths. Matching open PRs are reused, closed ones are not reopened or duplicated. Agent-reported failed tests, failed or empty runs never get a PR. DEP has no merge code path.
- ⚠️ Test results are reported by the agent and not verified independently, and the agent holds the fork write key, so protected paths are enforced before the PR, not before the push. A design for a separate verifier on cx23 is proposed in docs/pilot-photonics.md and not implemented.
- ✅ The GitHub App needs only Metadata (read), Contents (read), Pull requests (read/write), installed on the upstream's account (only `photonics`) and on the fork's account (only the fork). No organization permissions. Its private key exists only on the API, never on the runner.

**Runner host (cx23)**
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

- **Prompt injection via repository content.** Amp reads Photonics code, which could contain instructions. Limits: the runner's OS permissions, the read-only upstream key and fork-only write key, protected paths, and human review of every PR. DEP never merges or deploys.
- **Compromised MCP token.** Gives the ability to queue tasks on Photonics, read task history, and cancel tasks. It does not expose Amp or GitHub credentials. Rotate `DEP_API_TOKEN` in Coolify.
- **Compromised dispatcher.** Holds the Amp token; can start Amp threads on the allow-listed runner. Network-isolated from the internet-facing proxy except through the Compose network.
