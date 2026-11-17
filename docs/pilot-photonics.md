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
| Push target | the repository itself (write deploy key) | a dedicated fork; upstream key is read-only |

Sources: `database/seeds/0001_photonics.sql` (project policy), `database/migrations/0002_project_policy.sql`
(new columns; disables an existing `cookieonce` row on upgrade), `config/execution-policy.json` (runner
allowlist), `apps/api/src/dep_api/config.py` (settings), `infrastructure/runner/` (runner install).

### Checks

Run in order from the repository root, each as its own command. Amp is told to run all of them and to
report `tests_failed` when one fails; DEP opens a PR only for `tests_passed` (or `not_applicable`).

```
cd backend && uv sync --frozen
cd backend && uv run ruff check .
cd backend && uv run ruff format --check .
cd backend && uv run mypy app
cd backend && uv run alembic upgrade head
cd backend && uv run alembic check
cd backend && COVERAGE_CORE=sysmon uv run pytest -q --cov
cd frontend && pnpm install --frozen-lockfile
cd frontend && pnpm lint
cd frontend && pnpm test
cd frontend && pnpm build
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

## Enforced and advisory protections

Enforced by code or infrastructure (cannot be bypassed by the agent):

- **Protected paths block the PR.** Before opening a pull request, the API compares the task branch with
  the default branch through GitHub and refuses if any changed file, or the old name of a renamed file,
  matches a protected path. It also refuses when GitHub reports 300 or more files, because the compare
  response is capped there and the rest could not be checked. The task keeps its result and branch; its
  `pr_status` becomes `failed` with a `pr_note` naming the paths. There is no per-task override yet; a
  change to these files needs a human-made PR.
- **Runner and workspace allowlist.** The dispatcher starts threads only on `dep-photonics-cx23` with
  `/srv/amp-workspaces/photonics` (`config/execution-policy.json`); the old CookieOnce runner is rejected.
- **Only the photonics project is active.** Tasks for unknown or disabled projects are rejected.
- **Upstream is read-only for the runner** (after setup): its deploy key on `wronski-tech/photonics` has no
  write access, so nothing on cx23 can push to the upstream, including `main`.
- **Existing DEP controls:** PRs only after tests pass, branch exists with the reported SHA and differs from
  the default branch; DEP never merges or deploys; result accepted only for the task's own branch.

Advisory (the agent is instructed, but nothing technically stops it on the runner):

- The six agent rules: allowed task types, AGENTS.md data rules, no deploy or production compose, no
  production database, no ingestion CLI or external data APIs, no API keys and no auth changes.
- Stopping with `blocked` before touching a protected path (the PR check above still enforces the result).
- Running all 11 checks; DEP trusts the reported test outcome.
- The runner `pre-push` hook (only `dep/task-*`, fast-forward); `--no-verify` bypasses it.
- The isolated test database: the runner only has the test DB URLs; no production URL exists on cx23, but
  the agent can reach the network.

Not available: GitHub rulesets and branch protection for private repositories need GitHub Pro or a paid
organization plan (the API returned 403 on the current plan). The read-only upstream key replaces them for
the runner; human pushes to `main` stay unprotected.

## Fork workflow

The runner clones and fetches the upstream with a read-only key and pushes task branches to a dedicated
fork with a separate write key (GitHub requires one key per repository; SSH aliases
`github-photonics-upstream` and `github-photonics-fork` select them). Without a fork, `origin`'s push URL is
`DISABLED-no-fork-configured` and every push fails.

**Not implemented yet: PRs from the fork.** The API PR worker still looks for the task branch in the
upstream. Until it is extended, Photonics tasks with `create_pull_request=true` end with `pr_status=failed`
(branch not found), which is safe. Smallest change, for a later phase:

1. Add a nullable `projects.push_repo_owner` (fork owner) column, seeded from a `DEP_PHOTONICS_FORK_OWNER`
   setting, and install the GitHub App on the fork too.
2. In the PR worker, read the branch from the fork, compare `main...FORK_OWNER:dep/task-…` on the
   upstream (the protected-path check reuses this response), and create the PR with
   `head=FORK_OWNER:dep/task-…`.
3. Tests for the cross-fork compare and the head format.

Until then, use tasks with `create_pull_request=false` and open PRs by hand from the fork after review.

## Infrastructure prerequisites (manual, admin)

GitHub (no resource has been created):

- [ ] Create the dedicated fork of `wronski-tech/photonics` (for example under a separate account or an
      organization; a private fork of a private repository stays private).
- [ ] Add the runner's `photonics_upstream_ro` public key to the upstream as a deploy key **without** write.
- [ ] Add the runner's `photonics_fork_rw` public key to the fork as a deploy key **with** write.
- [ ] Create the GitHub App (runbook 1.2) and install it on the upstream (and the fork, once fork PRs exist).
- [ ] Optional: GitHub Pro (or an organization plan) to add a ruleset on `main` (runbook 1.1).

cx23 runner:

- [ ] `sudo infrastructure/runner/install-runner.sh`, then after adding the keys
      `sudo infrastructure/runner/install-runner.sh --clone git@github-photonics-upstream:wronski-tech/photonics.git --push-fork git@github-photonics-fork:FORK_OWNER/photonics.git`.
- [ ] Toolchain available to `amp-runner`: `uv` with Python 3.12, Node.js 24, pnpm (version from
      `frontend/package.json` `packageManager`, via corepack), `git`, and `fonts-dejavu-core` (used by the
      PDF tests). `next build` and the backend tests must fit the unit's `MemoryMax=2G`; check on cx23.
- [ ] Isolated test database: PostgreSQL 16 with pgvector, local to cx23, not exposed publicly. A dedicated
      role with `CREATEDB` (the test suite creates databases) and the `vector` extension in `template1`.
      Put `DATABASE_URL` and `TEST_DATABASE_URL` (both pointing to it) plus `AMP_API_KEY` in
      `/etc/amp-runner/runner.env`. Never a production URL or Photonics API keys.
- [ ] Run all 11 checks once as `amp-runner` in `/srv/amp-workspaces/photonics`.

Control plane: set `DEP_PHOTONICS_REPOSITORY` and `DEP_PHOTONICS_DEFAULT_BRANCH` (defaults are already
correct), run migrations and the seed (`python -m dep_api.migrate --seed`), and check that `list_projects`
returns only `photonics`.

## First acceptance task (read-only)

After the runner is registered and the checks pass on cx23:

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

Expected: status `completed`, outcome `no_changes`, no branch pushed, no PR, a summary in the report, and
`git status` clean in the runner workspace afterwards. A second task can then exercise the checks with a
documentation-only change and `create_pull_request=false`, verifying the branch appears on the fork only.

## Blockers

- Fork, deploy keys and GitHub App do not exist yet (admin actions above).
- PR creation from the fork is not implemented (see above).
- No branch protection on `main` without a paid plan.
- cx23 toolchain, test database and memory headroom for the checks are unverified on the real server.
