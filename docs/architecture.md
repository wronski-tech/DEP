# Architecture

## Components

```
                         ┌──────────────── hetzner-cx33-helsinki (control plane, Coolify) ───────────────┐
 ChatGPT                 │                                                                                │
 (UI + reviewer) ──HTTPS─┼─▶ Coolify proxy ──▶ api :8000                                                  │
   MCP Streamable HTTP   │                     FastAPI + MCP SDK 2.3 (stateless, JSON responses)          │
   Authorization: Bearer │                     ├─ BearerAuthMiddleware (dev token; OAuth 2.1 later)        │
                         │                     ├─ TaskService ──SQL──▶ postgres (tasks, events, threads)   │
                         │                     │              └─LPUSH─▶ redis  dep:tasks:queue             │
                         │                     └─ PR worker ──GitHub App──▶ api.github.com                 │
                         │                                                                                │
                         │                     dispatcher (Node 24, @ampcode/sdk + pinned @ampcode/cli)    │
                         │                     ├─ BRPOP redis (wake-up) / poll postgres (truth)           │
                         │                     ├─ atomic claim, heartbeat, recovery, policy check         │
                         │                     └─ execute({executor:"runner", runnerId, runnerDir, ...})  │
                         └───────────────────────────────────────────┬────────────────────────────────────┘
                                                                     │ Amp service (ampcode.com)
                         ┌──────────── hetzner-cx23-helsinki (execution plane) ─────────────┐
                         │ systemd amp-runner.service (user amp-runner, no sudo, no docker)  │
                         │ amp --no-tui --runner-id dep-photonics-cx23                       │
                         │     --dir /srv/amp-workspaces/photonics                           │
                         │ clone of Photonics (read-only key), fork key (write), pre-push    │──push dep/task-*──▶ fork
                         └───────────────────────────────────────────────────────────────────┘
```

## Task lifecycle

```
start_amp_task ─▶ queued ──claim (UPDATE … FOR UPDATE SKIP LOCKED)──▶ running ──▶ succeeded
                    ▲  │                                                │  │   └─▶ failed
                    │  └─cancel─▶ cancelled                             │  └─cancel─▶ cancelling ─(Amp confirms turn ended)─▶ cancelled
                    └──── retry (only if Amp never started) ────────────┘
```

1. **Queue.** `start_amp_task` validates input, resolves the project and mode, and inserts a task with an
   idempotency key (client-supplied, or derived from the request so a retried tool call returns the same
   task). It then pushes the task ID to Redis as a wake-up signal. PostgreSQL is the source of truth: if
   Redis loses the message, the dispatcher still finds the task on its next poll.
2. **Claim.** The dispatcher moves the oldest available `queued` task to `running` in one `UPDATE … WHERE id
   = (SELECT … FOR UPDATE SKIP LOCKED)`. A partial unique index (`tasks_single_active_idx`) allows at most
   one `running`/`cancelling` task in the whole database, so the PoC concurrency limit of one holds even
   with several dispatcher replicas.
3. **Policy.** Before Amp starts, the dispatcher checks the project against `config/execution-policy.json`:
   project enabled, runner ID and directory allow-listed, mode allowed by both the platform and the
   project, prompt length.
4. **Run.** The dispatcher renders `prompts/task.md` (or `prompts/continue.md`) and calls the SDK's
   `execute()` with `executor: "runner"`, `runnerId`, `runnerDir`, `mode`, `visibility`, a title and
   labels, and `noArchiveAfterExecute: true`. Each streamed message updates progress and appends
   `task_events` (`amp.started`, `amp.tool_use`, `amp.message`, …). Messages are redacted and truncated.
5. **Thread identity.** The SDK's stream reports `session_id`. DEP stores it as an Amp thread ID only
   after `threads.markdown({ threadId })` returns a document whose front matter names the same
   `threadId`; only verified threads can be continued.
6. **Result.** Amp ends each turn with a `<dep-result>` JSON block. The dispatcher accepts
   `changes_pushed` only for the task's own branch `dep/task-<root task id>` with a full commit SHA.
   `failed` and `blocked` fail the task. If a PR was requested and Amp pushed changes with tests that did
   not fail, the task gets `pr_status = pending`; otherwise `skipped`.
7. **Pull request.** The API's PR worker claims `pending` tasks. With a fork configured on the project it
   checks that the upstream and the fork are what the project names (the fork's parent is the upstream,
   the upstream's default branch is the configured one), reads the task branch on the fork and compares
   its head with the reported commit, takes the complete diff `base...FORK_OWNER:branch` (fail closed at
   GitHub's 300-file cap or on incomplete responses), refuses protected paths, then reuses a matching open
   PR or opens one with `head=FORK_OWNER:branch` (docs/pilot-photonics.md). Projects without a fork use the
   same checks on the upstream branch. It never merges. Test results in the PR are the agent's report;
   DEP does not run the tests itself.
8. **Continue.** `continue_amp_thread` queues a `continue` task for a verified thread. The dispatcher
   calls `execute({ continue: threadId, executor: "runner", runnerId, … })` (the SDK keeps the thread's
   directory), checks that the stream reports the same thread, and Amp keeps working on the same branch,
   so an open PR updates.

## Failure handling

| Situation | Behaviour |
| --- | --- |
| Duplicate tool call | Same idempotency key ⇒ the existing task is returned (`duplicate: true`); a reused key with a different prompt is rejected |
| Two dispatchers race | Row locks and the single-active index ⇒ one claim |
| Amp fails before a thread exists (runner offline, CLI error) | Retried with exponential backoff (30 s, 60 s, …) up to `max_attempts` (3) |
| Amp fails after the thread started | Failed, never retried automatically (the workspace may have changed); thread reference kept for `continue_amp_thread` |
| Dispatcher dies | Heartbeats stop; after `DEP_STALE_AFTER_MS` (60 s) any dispatcher returns the task to `queued` (Amp never started), `failed` with `dispatcher_interrupted` (Amp started), or `cancelled` (was cancelling) |
| Dispatcher lost ownership | Every write is fenced by `claimed_by`; a worker that lost its task stops and writes nothing |
| Cancel while queued | Immediately `cancelled` |
| Cancel while running | `cancelling`; the dispatcher aborts its SDK stream, then sends `prompts/stop.md` to the thread. Amp queues that message until the in-flight runner turn ends, so its reply confirms the runner stopped; only then does the task become `cancelled` and free the slot |
| Run exceeds `taskTimeoutMinutes` | Same stop handshake, then `failed` with `timeout` |
| GitHub transient error | PR retried on the next poll, up to 5 times |

## Data model

`projects` (one row per repository; runner ID and directory, allowed modes, test command) ·
`tasks` (status, stage, progress, idempotency key, attempts, heartbeat, branch, commit, result and error
as JSONB, PR status) · `task_events` (append-only history ordered by an identity `seq`) ·
`agent_threads` (Amp thread ID, runner, branch, `verified_at`) · `agent_messages` (prompt and final
answer per turn). UUID primary keys; no secrets are stored.

## Why the dispatcher is separate

The Amp SDK spawns the Amp CLI as a subprocess and needs `AMP_API_KEY`. Keeping that in a separate
worker means the internet-facing API never holds the Amp token, and the API stays a thin, stateless
MCP front end that can be restarted without interrupting a run.
