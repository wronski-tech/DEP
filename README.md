# Dev Engineering Platform (DEP) – PoC

DEP lets ChatGPT (user interface and independent reviewer) hand software tasks to Amp (autonomous
engineering agent) over MCP. ChatGPT calls DEP's MCP tools; DEP queues the task, runs Amp on a remote
Amp runner through the official Amp SDK, records every step, and opens a pull request after verifying
the pushed branch. ChatGPT reviews the result and sends follow-ups to the same Amp thread.

```
ChatGPT ──MCP (Streamable HTTP, Bearer)──▶ api (FastAPI + MCP SDK) ──▶ PostgreSQL (source of truth)
                                               │  └─ GitHub App: verify branch, open PR        ▲
                                               └──▶ Redis (wake-up queue) ──▶ dispatcher ──────┘
                                                                              (@ampcode/sdk)
                                                                                   │ executor: "runner"
                                                                                   ▼
                                               Amp runner dep-photonics-cx23 (systemd, non-root)
                                               /srv/amp-workspaces/photonics ──git push dep/task-*──▶ fork on GitHub
```

More detail: [docs/architecture.md](docs/architecture.md) · deployment: [docs/runbook.md](docs/runbook.md) ·
security: [docs/security.md](docs/security.md) · test evidence and limitations: [docs/status.md](docs/status.md).

## Repository layout

| Path | Contents |
| --- | --- |
| `apps/api/` | Python 3.13 FastAPI app: `/healthz`, `/readyz`, MCP at `/mcp`, bearer auth, PR worker |
| `apps/dispatcher/` | TypeScript worker on `@ampcode/sdk`: claims tasks, runs Amp on the runner, persists results |
| `database/migrations/`, `database/seeds/` | SQL schema and the Photonics pilot seed (docs/pilot-photonics.md) |
| `config/execution-policy.json` | Platform guard rails the dispatcher enforces (allowed runners, modes, limits) |
| `prompts/` | Task, follow-up, and stop prompts sent to Amp |
| `infrastructure/docker/` | Compose deployment, dev Compose, Dockerfiles |
| `infrastructure/runner/` | systemd unit, install script, and push guard hook for the runner host |
| `tests/` | API, dispatcher, runner hook, and live end-to-end tests |

## MCP tools

| Tool | Purpose |
| --- | --- |
| `list_projects` | Enabled projects |
| `start_amp_task(project, title, prompt, mode?, create_pull_request?, idempotency_key?)` | Queue a task; returns `task_id` and status at once |
| `get_task_status(task_id)` | Status, stage, progress, Amp thread reference |
| `get_task_result(task_id)` | Report, tests (as reported by Amp), branch, commit SHA, PR URL and number, errors |
| `continue_amp_thread(thread_id, message, mode?, create_pull_request?, idempotency_key?)` | Follow-up on the same Amp thread and branch |
| `list_task_events(task_id, after_seq?, limit?)` | Execution history |
| `cancel_amp_task(task_id)` | Cancel a queued or running task |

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
(cd apps/api && uv run pytest)                                   # API, MCP, auth, PR worker (GitHub mocked)
(cd apps/dispatcher && npx tsc --noEmit && npm test)             # dispatcher (Amp SDK mocked)
bash tests/runner/pre-push.test.sh                               # push guard hook with real git
# Live, billed, opt-in: real API + dispatcher + Amp runner + git remote
(cd apps/api && DEP_IT_MCP_URL=... DEP_IT_TOKEN=... DEP_IT_GIT_REMOTE=... uv run pytest ../../tests/integration -v -s)
```

## Versions

- `@ampcode/sdk` `0.1.0-20261112185908-g97703e7` and `@ampcode/cli` `0.0.1794859247-g306079`, both pinned
  in `apps/dispatcher/package.json` (with an npm override so the SDK uses exactly this CLI). The SDK
  refuses a CLI older than the version it depends on. The runner host runs its own Amp CLI, which
  updates itself; any release at or after the pinned version is supported.
- MCP Python SDK `mcp==2.3.0`, FastAPI `0.163.1`, SQLAlchemy `2.1.9`; see `apps/api/uv.lock`.
