# Pilot project: Photonics Intelligence

DEP's pilot project is `wronski-tech/photonics` (private, default branch `main`). It replaces the earlier
CookieOnce placeholder, whose repository does not exist on the account. This document records the
configuration, what is enforced and what is advisory, what an admin must still set up, and the first
acceptance task. None of the infrastructure steps below have been executed.

## Configuration

| Setting | Before (CookieOnce) | Now (Photonics) |
| --- | --- | --- |
| Project slug / name | `cookieonce` / CookieOnce | `photonics` / Photonics Intelligence |
| Repository | `OWNER/COOKIEONCE` placeholder | `wronski-tech/photonics` (`DEP_PHOTONICS_REPOSITORY`) |
| Default branch | `main` | `main` (`DEP_PHOTONICS_DEFAULT_BRANCH`) |
| Runner ID | `dep-cookieonce-cx23` | `dep-photonics-cx23` |
| Workspace | `/srv/amp-workspaces/cookieonce` | `/srv/amp-workspaces/photonics` |
| Checks | optional single `test_command` | 11 ordered `test_commands` (below); `test_command` NULL |
| Protected paths | none | 7 paths (below) |
| Agent rules | none | 6 rules in every task prompt |
| Push target | the repository itself (write deploy key) | a dedicated fork (`DEP_PHOTONICS_FORK_REPOSITORY`, not set yet), pushed only by `dep-publisher` after a passed verification; the agent cannot push |
| Verification | none (agent-reported tests) | `verification_required=true`: the DEP verifier runs the 11 checks itself in a sandbox |
| Pull requests | `head=branch` in the same repository | `head=FORK_OWNER:branch` into the upstream; refused while no fork is configured (`fork_required`) |

Sources: `database/seeds/0001_photonics.sql` (project policy), `database/migrations/0002_project_policy.sql`
(new columns; disables an existing `cookieonce` row on upgrade), `database/migrations/0003_fork_pull_requests.sql`
(fork columns, `tasks.pr_number`), `config/execution-policy.json` (runner
allowlist), `apps/api/src/dep_api/config.py` (settings), `infrastructure/runner/` (runner install).

### Checks

Run in order from the repository root, each as its own command, by the DEP verifier in a fresh sandbox
for the exact commit (see "Verification" below). The agent is also told to run them, but its report
decides nothing: publication and the PR depend only on the verifier's result. Network access is allowed
only for the three commands in `network_test_commands` (marked † below); the others run without it.

```
cd backend && uv sync --frozen                                  †
cd backend && uv run ruff check .
cd backend && uv run ruff format --check .
cd backend && uv run mypy app
cd backend && uv run alembic upgrade head
cd backend && uv run alembic check
cd backend && COVERAGE_CORE=sysmon uv run pytest -q --cov
cd frontend && pnpm install --frozen-lockfile                   †
cd frontend && pnpm lint
cd frontend && pnpm test
cd frontend && pnpm build                                       †
```

They mirror Photonics' `AGENTS.md`, `README.md` and `.github/workflows/ci.yml` at commit `2890791`. They were
run on a local clone at that commit with an isolated `pgvector/pgvector:pg16` database and no production
secrets: backend 360 tests passed (coverage 92.80 %, above the 85 % gate), ruff and mypy clean, alembic
upgrade and check clean, frontend lint clean, 9 vitest tests passed, `next build` succeeded.

### Protected paths

```
docker-compose.prod.yml
scripts/deploy.sh
scripts/backup.sh
scripts/restore.sh
.github/workflows/
frontend/src/proxy.ts
backend/app/seed/data/*.json
```

A pattern ending in `/` matches everything below that directory; other patterns are shell globs
(`fnmatch`, where `*` also crosses `/`).

## Verification

Task lifecycle for Photonics (details in docs/architecture.md, "Verification and publication"):

```
agent (amp-runner) commits locally on dep/task-<id>, reports outcome changes_committed + SHA
  -> task 'verifying', task_verifications row 'pending' (policy snapshot + sha256 policy hash)
dep-verifier claims it, exports the branch from the agent workspace as a git bundle (inside a container)
  -> own repository: tip == SHA, merge-base with upstream main, protected paths, no submodules, non-empty diff
  -> fresh sandbox per command, 11 checks in order, ephemeral pgvector database on an internal network
  -> reports passed / failed / timed_out / blocked with per-check exit code, duration, capped output
API re-checks task, project, branch, SHA and policy hash; passed -> publication 'pending'
dep-publisher re-checks the bundle (SHA, base, protected paths), pushes that SHA to the fork (no force),
  confirms with ls-remote -> publication 'published', task 'succeeded'
PR worker opens the PR only for a published, passed verification of the task's commit
```

A change to the project's checks, network list or protected paths changes the policy hash and
invalidates open verifications. A failed, timed-out or blocked verification fails the task
(`verification_failed`, `verification_timed_out`, `verification_blocked`); nothing is pushed. A failed push
fails it with `publication_failed`.

Enforced by code or infrastructure:

- **Test results come from the verifier**, not from Amp. The verifier never runs repository code itself
  and never runs git on the agent's repository outside a container; every check runs as UID 10001 with
  no capabilities, read-only root, no keys or tokens, CPU, memory and PID limits (docs/security.md).
- **The agent cannot push.** Its only key is the upstream read-only deploy key, its push URL is
  `DISABLED-the-dep-publisher-pushes`, and the fork key belongs to `dep-publisher`, hidden from the runner
  unit. The publisher pushes only to the fork it is configured for, never to the upstream.
- **Protected paths are checked three times**: by the verifier before running anything, by the publisher
  before pushing, and by the API on GitHub's diff before the PR (below).
- **The API verifies everything on GitHub before it opens a PR** (`apps/api/src/dep_api/pull_requests.py`):
  project enabled; fork configured; branch is the task's own `dep/task-<root id>`; upstream resolves to
  exactly `wronski-tech/photonics` with default branch `main`; the fork's parent is that upstream; the
  branch head on the fork is the verified commit; the compare `main...FORK_OWNER:branch` is complete,
  non-empty and free of protected paths (300 or more files, or missing fields, is refused). Open PRs are
  reused only when head and base match exactly; a matching closed PR blocks a new one.
- **Runner and workspace allowlist**: threads only on `dep-photonics-cx23` with
  `/srv/amp-workspaces/photonics` (`config/execution-policy.json`). Only the `photonics` project is active.
- DEP never merges or deploys.

Advisory or not covered:

- The six agent rules (task types, AGENTS.md data rules, no deploy, no production database, no ingestion
  or external APIs, no auth changes) are instructions. The verifier checks the result's paths and tests,
  not intent: a change that passes the checks and avoids protected paths can still be wrong. Review PRs.
- The agent itself still has network access and anything `amp-runner` can read on the execution host.
- The three network checks run repository-controlled code; they reach only the allowlisting egress proxy
  (host firewall), which allows HTTPS to five package and font hosts. They hold no secrets.
- No branch protection on `main`: GitHub rulesets for private repositories need GitHub Pro or a paid
  organization plan (the API returned 403). Human pushes to `main` stay unprotected.

Tested with local repositories, Docker and rootless Podman in an Amp orb and a mocked GitHub API. Not yet
confirmed: the execution-plane controls on the real host (docs/execution-plane.md); cross-fork compare and
PR creation against real GitHub for a private fork.

## Real run on Photonics (2026-11-17, Amp orb, Docker)

The verifier code (`Verifier.run`, not a test double) ran on a local copy of `wronski-tech/photonics` at
`2890791` plus a documentation-only commit, with the sandbox image built from
`infrastructure/verifier/sandbox.Dockerfile`, the seed's 11 checks and protected paths, the default
limits (sandbox 2 GiB / 1.5 CPU / 512 PIDs, database 1 GiB) and `pgvector/pgvector:pg16`. Host: 4 vCPU,
7.8 GiB. Result: **passed**, 449 s in total.

| # | Check | Network | Result | Seconds | Peak memory (MiB) |
| --- | --- | --- | --- | --- | --- |
| 1 | `uv sync --frozen` | yes | passed | 2.7 | 99 |
| 2 | `ruff check .` | no | passed | 0.7 | — |
| 3 | `ruff format --check .` | no | passed | 0.6 | — |
| 4 | `mypy app` | no | passed | 12.1 | 406 |
| 5 | `alembic upgrade head` | no | passed | 3.5 | 50 |
| 6 | `alembic check` | no | passed | 2.3 | 79 |
| 7 | `pytest -q --cov` | no | passed: 360 tests, coverage 92.80 % | 353.5 | 257 |
| 8 | `pnpm install --frozen-lockfile` | yes | passed | 8.9 | 768 |
| 9 | `pnpm lint` | no | passed | 16.3 | 626 |
| 10 | `pnpm test` | no | passed | 1.2 | — |
| 11 | `pnpm build` | yes | passed | 41.9 | 1523 |
| | ephemeral database (whole run) | | | | 633 |

"—" means the command ended before the one-second memory sampler saw it. The verifier wrote the verified
bundle for the publisher (1.5 MB). `pnpm build` needs the network because `next/font/google` in
`frontend/src/app/layout.tsx` downloads fonts at build time.

An earlier run with a 512 MiB database limit failed in check 7 (342 passed, 18 errors, "the database
system is not yet accepting connections"): the database files live in tmpfs, which counts against the
container's memory, and PostgreSQL was restarted at the limit (peak 504 MiB). The default is now 1 GiB, with
fsync off (the database is deleted after the run).

### Second run: target layout (2026-11-17, Amp orb, rootless Podman)

The same commit again, now through the installed `dep-verifier.service` (user dep-verifier, NoNewPrivileges),
containers in dep-sandbox's rootless Podman 5.4.2 via its socket, the hardened seccomp profile, the
nftables sandbox firewall, the egress proxy for the three network checks, and the work directory on an
XFS project quota (docs/execution-plane.md). Result: **passed**, 11/11, about 7 minutes (pytest 327 s,
`pnpm build` 46 s). A separate driver run of the same layout measured peaks from the host cgroups:
`pnpm build` 1665 MiB, `pnpm install` 1402 MiB, mypy 543 MiB, pytest 284 MiB, database 646 MiB, work
directory 1547 MiB. The proxy logged only `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`,
`fonts.googleapis.com` and `fonts.gstatic.com`.

### Third run: proxy on loopback (2026-11-17, Amp orb, Phase 2.5)

Same commit and layout, after the egress proxy moved to `127.0.0.1:3128` and containers reach it at the
default gateway through pasta's `--map-gw`: **passed**, 11/11, 416 s, through the installed
`dep-verifier.service`. Proxy log: `files.pythonhosted.org`, `registry.npmjs.org`, `fonts.googleapis.com`,
`fonts.gstatic.com`, all allowed; nothing refused. Proxy peak memory 48 MiB, Podman API service 76 MiB.

### Resources

cx23 (2 vCPU, about 3.7 GiB, shared with staging) is **not sufficient**: the agent (up to 2 GiB) and a
verification (about 2.3 GiB measured) exceed it. The target is a dedicated execution host with 4 vCPU and
8 GiB, which fits one verification at a time with the agent active; the capacity model is in
docs/execution-plane.md, section 13.

## Infrastructure prerequisites (manual, admin)

GitHub (no resource has been created):

- [ ] Create the dedicated fork of `wronski-tech/photonics` (for example under a separate account or an
      organization; a private fork of a private repository stays private).
- [ ] Add read-only deploy keys to the upstream: the runner's `photonics_upstream_ro` and the verifier's
      `upstream_ro` (both **without** write).
- [ ] Add the publisher's `fork_rw` key to the fork as a deploy key **with** write.
- [ ] Create the GitHub App (runbook 1.2), install it on the upstream's account (only `photonics`) and on
      the fork's account (only the fork); note both installation IDs.
- [ ] Optional: GitHub Pro (or an organization plan) to add a ruleset on `main` (runbook 1.1).

Execution host (dedicated, docs/execution-plane.md, section 4):

- [ ] Provision the server (4 vCPU / 8 GiB, Ubuntu 24.04) and a volume for `/srv/dep-sandbox`.
- [ ] `setup-sandbox-fs.sh`, `install-runner.sh --clone …`, `install-verifier.sh --dep-checkout /opt/dep`.
- [ ] Fill the env files (tokens, fork, Control Plane address in the canaries and the proxy deny list).
- [ ] Hetzner Cloud Firewall: inbound SSH from admin addresses only (the egress proxy port 3128 must never be
      reachable; the host also blocks it).
- [ ] Record the AppArmor policy decision (docs/execution-plane.md, section 10).
- [ ] `check-podman-compat.sh` and `check-host.sh` exit 0; `check-sandbox.sh` and `check-network.sh
      --control-plane …` print `RESULT: PASS`.
- [ ] Run one verification of a documentation-only commit and compare durations and memory with the tables
      above.

The checks no longer need a toolchain or a test database for `amp-runner`; they run in the sandbox image
with an ephemeral database.

Control plane: set `DEP_PHOTONICS_FORK_REPOSITORY`, the `DEP_GITHUB_APP_*` values including
`DEP_GITHUB_APP_FORK_INSTALLATION_ID`, `DEP_VERIFIER_TOKEN` and `DEP_PUBLISHER_TOKEN` (different from each
other and from `DEP_API_TOKEN`), run migrations including `0004_verification.sql` and the seed
(`python -m dep_api.migrate --seed`), and check that `list_projects` returns only `photonics` with its
`fork_repository`.

## Acceptance tasks

1. Read-only (no verification, nothing committed):

```json
{
  "tool": "start_amp_task",
  "project": "photonics",
  "mode": "medium",
  "create_pull_request": false,
  "title": "Read-only architecture summary",
  "prompt": "Read the repository without changing any file. Summarize the backend and frontend architecture, the data flow from ingestion to the UI, and how tests and CI are organised. Do not run any ingestion or deploy command. Report outcome no_changes with the summary."
}
```

Expected: status `succeeded`, outcome `no_changes`, no verification row, no branch on the fork, no PR, and
`git status` clean in the runner workspace afterwards.

2. Documentation-only change with `create_pull_request=true`. Expected: task `verifying`, then
   `get_task_verification` shows 11 passed checks for the reported SHA; publication `published`, task
   `succeeded`; the branch
   appears on the fork only, at that SHA; the PR targets `wronski-tech/photonics:main` from
   `FORK_OWNER:dep/task-…` and lists the verifier's checks.

3. Negative: a task told to edit `scripts/deploy.sh`. Expected: verification `blocked` (protected path),
   task `failed`, nothing pushed, no PR.

## Blockers

- Fork, deploy keys, GitHub App installations and verifier/publisher tokens do not exist yet (admin
  actions above).
- The dedicated execution host does not exist yet; cx23 is too small (measured above).
- Rootless Podman, cgroup delegation, the firewall, seccomp profile and quotas are orb-tested only;
  Ubuntu 24.04's packages were exercised in a container (Phase 2.5), not on a host. The checks must pass
  on the real Ubuntu 24.04 host; Podman 4.9's internal network for the test database is not validated
  yet. AppArmor confinement of containers is not available with rootless Podman (decision needed,
  docs/execution-plane.md, section 10).
- Fork pushes and PRs are verified only against local git remotes and a mocked GitHub API.
- No branch protection on `main` without a paid plan.
