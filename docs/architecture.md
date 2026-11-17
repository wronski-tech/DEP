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
                         │                     ├─ PR worker ──GitHub App──▶ api.github.com                 │
                         │                     └─ /internal/* verifier + publisher endpoints, reaper       │
                         │                                                                                │
                         │                     dispatcher (Node 24, @ampcode/sdk + pinned @ampcode/cli)    │
                         │                     ├─ BRPOP redis (wake-up) / poll postgres (truth)           │
                         │                     ├─ atomic claim, heartbeat, recovery, policy check         │
                         │                     └─ execute({executor:"runner", runnerId, runnerDir, ...})  │
                         └───────────────────────────────────────────┬────────────────────────────────────┘
                                                                     │ Amp service (ampcode.com)
                         ┌──────── dedicated execution host (4 vCPU / 8 GiB, untrusted code) ───────────────┐
                         │ amp-runner.service (user amp-runner): the Amp agent                               │
                         │   /srv/amp-workspaces/photonics, upstream read-only key, NO push key: commits only │
                         │                                                                                   │
                         │ dep-verifier.service (user dep-verifier, no runtime)       ──HTTPS /internal/───▶┼── api
                         │   trusted repo (own RO key), protected paths ─▶ /srv/dep-verified bundle          │
                         │   │ Podman API socket /run/dep-sandbox/podman.sock                                │
                         │   ▼                                                                               │
                         │ dep-sandbox (rootless Podman, no credentials)                                     │
                         │   export container (workspace read-only), one container per check, test DB       │
                         │   network: nftables by UID ─▶ only dep-egress 127.0.0.1:3128 (via pasta gw) + DNS │
                         │ dep-egress.service (allowlisting HTTPS proxy)  ──443 to allowlisted hosts──────▶ │── PyPI, npm, fonts
                         │                                                                                   │
                         │ dep-publisher.service (user dep-publisher)                 ──HTTPS /internal/───▶┼── api
                         │   verified bundle ─▶ re-check ─▶ git push <sha>:dep/task-* (only fork write key)  │──▶ fork
                         └───────────────────────────────────────────────────────────────────────────────────┘
```

Projects with `verification_required` (Photonics) use the verifier and publisher; other projects keep the
PoC flow where the agent pushes its branch itself.

## Task lifecycle

```
start_amp_task ─▶ queued ──claim──▶ running ──▶ succeeded            (projects without verification)
                    ▲  │               │  │   └─▶ failed
                    │  └─cancel─▶ cancelled  └─cancel─▶ cancelling ─(Amp confirms turn ended)─▶ cancelled
                    └── retry (only if Amp never started)
                                       │
                                       └─(verification_required, Amp reported changes_committed)─▶ verifying
   verifying stages: verification_pending ─▶ verifying ─▶ publishing ─▶ (published) ─▶ succeeded
                                     └─ failed / timed_out / blocked / invalidated ─▶ failed
                                     └─ cancel ─▶ cancelled (open verification invalidated)
   succeeded + create_pull_request ─▶ pr_status pending ─▶ PR worker ─▶ created | failed
```

1. **Queue.** `start_amp_task` validates input, resolves the project and mode, and inserts a task with an
   idempotency key (client-supplied, or derived from the request so a retried tool call returns the same
   task). It then pushes the task ID to Redis as a wake-up signal. PostgreSQL is the source of truth: if
   Redis loses the message, the dispatcher still finds the task on its next poll.
2. **Claim.** The dispatcher moves the oldest available `queued` task to `running` in one `UPDATE … WHERE id
   = (SELECT … FOR UPDATE SKIP LOCKED)`. A partial unique index (`tasks_single_active_idx`) allows at most
   one `running`/`cancelling`/`verifying` task in the whole database, so the PoC concurrency limit of one holds even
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
6. **Result.** Amp ends each turn with a `<dep-result>` JSON block. The dispatcher accepts a commit only
   for the task's own branch `dep/task-<root task id>` with a full commit SHA. `failed` and `blocked` fail
   the task. For projects without verification, Amp reports `changes_pushed`; if a PR was requested and
   the reported tests did not fail, the task gets `pr_status = pending`. For projects with
   `verification_required`, Amp reports `changes_committed` (it cannot push), and the dispatcher moves
   the task to `verifying` and inserts a `task_verifications` row in the same statement. The agent's own
   test report is stored for the reviewer and decides nothing.
7. **Verification and publication** (verification_required only), described below. When the publisher
   reports the verified commit pushed, the API marks the task `succeeded` and, if requested, sets
   `pr_status = pending`.
8. **Pull request.** The API's PR worker claims `pending` tasks. With a fork configured on the project it
   checks that the upstream and the fork are what the project names (the fork's parent is the upstream,
   the upstream's default branch is the configured one), reads the task branch on the fork and compares
   its head with the reported commit, takes the complete diff `base...FORK_OWNER:branch` (fail closed at
   GitHub's 300-file cap or on incomplete responses), refuses protected paths, then reuses a matching open
   PR or opens one with `head=FORK_OWNER:branch` (docs/pilot-photonics.md). Projects without a fork use the
   same checks on the upstream branch. For verification_required projects it also requires a published,
   passed verification of exactly the task's commit, and lists the verifier's check results in the PR.
   It never merges.
9. **Continue.** `continue_amp_thread` queues a `continue` task for a verified thread. The dispatcher
   calls `execute({ continue: threadId, executor: "runner", runnerId, … })` (the SDK keeps the thread's
   directory), checks that the stream reports the same thread, and Amp keeps working on the same local
   branch (never reset). A new commit goes through verification and publication again and the
   publisher fast-forwards the fork branch, so an open PR updates.

## Verification and publication

Roles on the execution plane (the dedicated runner host), each its own system user (details, network
boundaries and the threat model in docs/execution-plane.md; permissions in docs/security.md):

| Role | User | May | Holds |
| --- | --- | --- | --- |
| Amp agent | `amp-runner` | read the upstream, edit and commit in its workspace | upstream read-only key, its Amp token |
| Verifier | `dep-verifier` | export commits and run checks through the sandbox runtime's socket, write verified bundles | its own upstream read-only key, verifier token |
| Sandbox runtime | `dep-sandbox` | own rootless Podman; every container runs in its user namespace | nothing; network limited to the egress proxy by the host firewall |
| Egress proxy | `dep-egress` | relay HTTPS to allowlisted hosts for the network checks | nothing |
| Publisher | `dep-publisher` | push a verified SHA to the fork | fork write key, publisher token |

The verifier and publisher talk only to the API's `/internal/*` endpoints, each with its own token; the
endpoints take identifiers and reports, never commands, paths, URLs or push targets.

**Verifier run** (`dep_api/verifier/verify.py`):

1. Claim a pending verification. The API re-checks the task (`verifying`, same commit, same project,
   branch `dep/task-<root>`), the project (enabled, fork configured) and the repository, snapshots the
   project's test policy (`test_commands`, `network_test_commands`, `protected_paths`, policy version)
   and stores its SHA-256 `policy_hash`.
2. Check the job against the verifier's local configuration (project, repository, default branch) and
   recompute the policy hash. Refuse to start when the work directory has no disk quota or too little
   free space.
3. Export the task branch from the agent's workspace with `git bundle create`, inside a sandbox
   container that mounts the workspace read-only. The verifier never runs git on the agent's repository
   itself, so its `.git/config` and hooks (for example `core.fsmonitor`) cannot run code outside a sandbox.
4. In a fresh repository (no template, no hooks, system and global config ignored, `transfer.fsckObjects`):
   fetch the upstream default branch with the verifier's own read-only key, fetch the bundle (objects are
   hashed and fsck-checked), and require the task branch tip to equal the reported commit exactly.
5. Compute the merge base with the upstream branch and the changed paths with
   `git diff --name-status -z -M -C`, parsed strictly (old and new names of renames and copies). Block on a
   protected path, a submodule (gitlink), an empty change, or anything that cannot be parsed. Nothing from
   the commit has run yet.
6. Check out the commit in the trusted repository (must be clean), bundle it, and clone that bundle into a
   fresh sandbox workspace. Start a throwaway PostgreSQL (pgvector) on a per-run `--internal` network.
7. Run every configured check, in order, each in its own container (`/bin/sh -c <command>` from the
   policy only): non-root UID 10001, no capabilities, `no-new-privileges`, hardened seccomp profile,
   read-only root filesystem, memory, CPU and PID limits, per-command timeout, capped output. Checks listed
   in `network_test_commands` get pasta networking, whose only reachable destination is the allowlisting
   egress proxy (host firewall), plus the proxy variables, and no database; before the first of them the
   verifier proves from a container that canary destinations (host services, metadata, private ranges,
   the Control Plane, the internet directly) are closed, and stops otherwise. All other checks get only
   the internal network with the database. The first failure stops the run; later checks are recorded
   as `skipped`. When a check that had the database fails, the database's bounded log tail is appended.
8. Re-check the trusted checkout (same SHA, clean) and the policy hash. On success, write
   `/srv/dep-verified/<verification id>.bundle` with the verified commit and its base, for the publisher.
9. Report every check (exit code, timeout, signal, timestamps, capped and scrubbed output, container
   name) to the API. Infrastructure errors (runtime, upstream fetch) are not reported as results; the
   API requeues the run when heartbeats stop.

**API acceptance.** A report is accepted only from the worker that claimed the run, for the claimed
commit and policy hash. If the project's policy changed since the claim, or the task was cancelled or its
commit changed, the result is `invalidated`. A `passed` report must contain every configured check at its
position, each with exit code 0 and no timeout, plus the base commit; otherwise it is stored as `failed`.
Only then is a `task_publications` row created. At most one open verification per task and one passed
verification per (task, commit, policy hash) exist (partial unique indexes).

**Publisher run** (`dep_api/publisher.py`). Claims a publication only after the API re-checked that the
verification passed, the policy hash still matches the project, the task is still `verifying` with the
same commit, the project is enabled and its fork unchanged. It checks the job against its local
configuration (project, upstream, fork; the push URL comes only from that configuration and must name the
fork), fetches the verifier's bundle into a fresh repository, requires exactly the verified commit and
base, re-checks protected paths and submodules with git plumbing, and runs
`git push <fork url> <sha>:refs/heads/dep/task-<root>` (never forced), then confirms the fork branch with
`git ls-remote`. Pushing the same SHA again is a no-op success.

**Events** (`task_events`, each with project ID, commit SHA, verification ID and policy hash):
`verification.requested`, `verification.started`, `verification.completed`, `verification.failed`
(also timeouts), `verification.blocked`, `verification.invalidated`, `publication.started`,
`publication.completed`, `publication.failed`.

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
| Verifier stops heartbeating | After `DEP_VERIFICATION_STALE_SECONDS` (120 s) the run returns to `pending`; after `DEP_VERIFICATION_MAX_ATTEMPTS` (3) it fails and so does the task |
| No verifier picks a run up | After `DEP_VERIFICATION_PENDING_TIMEOUT_MINUTES` (120) the verification and the task fail |
| Verifier infrastructure error | Not reported; the run is requeued as above |
| Check fails or times out | Verification `failed` / `timed_out`, task `failed`, nothing published, no PR |
| Protected path, submodule, moved branch | Verification `blocked` before any check runs |
| Policy changes during or after verification | `invalidated`; the task fails and nothing (more) is published |
| Cancel while verifying | Task `cancelled` at once; the open verification is invalidated, the verifier's next heartbeat aborts the running container |
| Publisher stops or push fails | Requeued while attempts remain, then `publication_failed`; the push is idempotent |

## Data model

`projects` (one row per repository; runner ID and directory, allowed modes, checks, protected paths,
fork, `verification_required`, `network_test_commands`) ·
`tasks` (status, stage, progress, idempotency key, attempts, heartbeat, branch, commit, result and error
as JSONB, PR status) · `task_events` (append-only history ordered by an identity `seq`) ·
`agent_threads` (Amp thread ID, runner, branch, `verified_at`) · `agent_messages` (prompt and final
answer per turn) · `task_verifications` (commit, base, policy snapshot and hash, status, worker,
attempts) · `task_verification_steps` (one row per check: command, network, exit code, timeout, signal,
timestamps, capped output, container) · `task_publications` (verified commit, fork, branch, status).
UUID primary keys; no secrets are stored.

## Why the dispatcher is separate

The Amp SDK spawns the Amp CLI as a subprocess and needs `AMP_API_KEY`. Keeping that in a separate
worker means the internet-facing API never holds the Amp token, and the API stays a thin, stateless
MCP front end that can be restarted without interrupting a run.
