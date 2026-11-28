# Dev Engineering Platform (DEP) – PoC

DEP lets ChatGPT (user interface and independent reviewer) hand software tasks to Amp (autonomous
engineering agent) over MCP. ChatGPT calls DEP's MCP tools; DEP queues the task, runs Amp on a remote
Amp runner through the official Amp SDK, records every step, and opens a pull request after verifying
the work. For the Photonics pilot, Amp only commits: the DEP verifier tests the exact commit in sandbox
containers and the DEP publisher, the only holder of the fork write key, pushes it. ChatGPT reviews the
result and sends follow-ups to the same Amp thread.

```
ChatGPT ──MCP (Streamable HTTP, Bearer)──▶ api (FastAPI + MCP SDK) ──▶ PostgreSQL (source of truth)
                                               │  └─ GitHub App: verify branch, open PR        ▲
                                               └──▶ Redis (wake-up queue) ──▶ dispatcher ──────┘
                                                                              (@ampcode/sdk)
                                                                                   │ executor: "runner"
                                                                                   ▼
                                     execution host: Amp runner dep-photonics-cx23 (amp-runner): commits only
                                               dep-verifier ◀──/internal──▶ api
                                                 └─ socket ─▶ dep-sandbox (rootless Podman, firewalled)
                                               dep-publisher ──git push <verified sha>──▶ fork on GitHub
```

More detail: [docs/architecture.md](docs/architecture.md) · deployment: [docs/runbook.md](docs/runbook.md) ·
execution plane (runner host hardening, firewall, sandbox, Ubuntu 24.04 compatibility, acceptance checks):
[docs/execution-plane.md](docs/execution-plane.md) · host validation runbook (Phase 2.6):
[docs/phase-2.6-host-validation.md](docs/phase-2.6-host-validation.md) · security: [docs/security.md](docs/security.md) · test
evidence and limitations: [docs/status.md](docs/status.md).

## Repository layout

| Path | Contents |
| --- | --- |
| `apps/api/` | Python 3.13 FastAPI app: `/healthz`, `/readyz`, MCP at `/mcp`, bearer auth, PR worker, internal verifier/publisher endpoints; also the verifier (`python -m dep_api.verifier`), publisher (`python -m dep_api.publisher`) and sandbox egress proxy (`python -m dep_api.egress_proxy`) |
| `apps/dispatcher/` | TypeScript worker on `@ampcode/sdk`: claims tasks, runs Amp on the runner, persists results |
| `database/migrations/`, `database/seeds/` | SQL schema and the Photonics pilot seed (docs/pilot-photonics.md) |
| `config/execution-policy.json` | Platform guard rails the dispatcher enforces (allowed runners, modes, limits) |
| `prompts/` | Task, follow-up, and stop prompts sent to Amp |
| `infrastructure/docker/` | Compose deployment, dev Compose, Dockerfiles |
| `infrastructure/runner/` | systemd unit, install script, and push guard hook for the runner host |
| `infrastructure/verifier/` | verifier, publisher and egress units, install script, dep-sandbox Podman configuration, Photonics sandbox image, example env files |
| `infrastructure/security/` | execution host: container-stack and AppArmor checks, read-only preflight, sandbox and network acceptance checks, sandbox filesystem with XFS quotas, nftables firewall (install, rollback), seccomp profile, egress allowlist |
| `tests/` | API, verifier (git, sandbox), dispatcher, runner hook, and live end-to-end tests |

## MCP tools

| Tool | Purpose |
| --- | --- |
| `list_projects` | Enabled projects |
| `start_amp_task(project, title, prompt, mode?, create_pull_request?, idempotency_key?)` | Queue a task; returns `task_id` and status at once |
| `get_task_status(task_id)` | Status, stage, progress, Amp thread reference |
| `get_task_result(task_id)` | Report, tests (as reported by Amp), branch, commit SHA, PR URL and number, errors |
| `continue_amp_thread(thread_id, message, mode?, create_pull_request?, idempotency_key?)` | Follow-up on the same Amp thread and branch |
| `get_task_verification(task_id)` | Independent verification: commit, policy hash, every check's exit code and output tail, publication (read-only) |
| `list_task_events(task_id, after_seq?, limit?)` | Execution history |
| `cancel_amp_task(task_id)` | Cancel a queued, running or verifying task |

There is no shell or arbitrary-command tool.

## Local development

Requirements: Docker with Compose, Python 3.13 with [uv](https://docs.astral.sh/uv/), Node.js 24.

```sh
docker compose -f infrastructure/docker/docker-compose.dev.yml up -d --wait   # PostgreSQL :55432, Redis :56379

# API
cd apps/api && uv sync
export DATABASE_URL=postgresql://dep:dep@127.0.0.1:55432/dep REDIS_URL=redis://127.0.0.1:56379/0
export DEP_API_TOKEN=$(openssl rand -hex 32)
uv run python -m dep_api.migrate --seed
uv run uvicorn dep_api.main:app --factory --port 8000

# Dispatcher (another shell; needs an Amp access token and a running runner the policy allows)
cd apps/dispatcher && npm ci
export DATABASE_URL=... REDIS_URL=... AMP_API_KEY=sgamp_...
node src/main.ts            # or: npm run build && npm start
```

## Tests

```sh
docker compose -f infrastructure/docker/docker-compose.dev.yml up -d --wait
(cd apps/api && uv run pytest)                                   # API, MCP, auth, PR worker (GitHub mocked),
                                                                 # verifier git + sandbox + flow (needs Docker)
(cd apps/dispatcher && npx tsc --noEmit && npm test)             # dispatcher (Amp SDK mocked)
bash tests/runner/pre-push.test.sh                               # push guard hook with real git
# On the execution host only (root; changes nothing except throwaway containers and, for a few seconds,
# check-network.sh's network-namespace fixture). check-host.sh exits 3 when a critical control is untested;
# check-network.sh exits 3 when a row is inconclusive. Neither 3 is a pass.
sudo infrastructure/security/check-podman-compat.sh && sudo infrastructure/security/check-host.sh \
  && sudo infrastructure/security/check-sandbox.sh \
  && sudo infrastructure/security/check-network.sh --control-plane <cx33-ip>:443
# Live, billed, opt-in: real API + dispatcher + Amp runner + git remote
(cd apps/api && DEP_IT_MCP_URL=... DEP_IT_TOKEN=... DEP_IT_GIT_REMOTE=... uv run pytest ../../tests/integration -v -s)
```

## Versions

- `@ampcode/sdk` `0.1.0-20261112185908-g97703e7` and `@ampcode/cli` `0.0.1794859247-g306079`, both pinned
  in `apps/dispatcher/package.json` (with an npm override so the SDK uses exactly this CLI). The SDK
  refuses a CLI older than the version it depends on. The runner host runs its own Amp CLI, which
  updates itself; any release at or after the pinned version is supported.
- MCP Python SDK `mcp==2.3.0`, FastAPI `0.163.1`, SQLAlchemy `2.1.9`; see `apps/api/uv.lock`.
