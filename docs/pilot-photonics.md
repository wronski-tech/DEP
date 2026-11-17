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
| Push target | the repository itself (write deploy key) | a dedicated fork (`DEP_PHOTONICS_FORK_REPOSITORY`, not set yet); upstream key is read-only |
| Pull requests | `head=branch` in the same repository | `head=FORK_OWNER:branch` into the upstream; refused while no fork is configured (`fork_required`) |

Sources: `database/seeds/0001_photonics.sql` (project policy), `database/migrations/0002_project_policy.sql`
(new columns; disables an existing `cookieonce` row on upgrade), `database/migrations/0003_fork_pull_requests.sql`
(fork columns, `tasks.pr_number`), `config/execution-policy.json` (runner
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

- **The API verifies everything on GitHub before it opens a PR** (`apps/api/src/dep_api/pull_requests.py`).
  Repository identity comes only from the project row, never from an MCP caller. Checks, in order:
  project enabled; fork configured when `fork_required`; branch is the task's own `dep/task-<root id>`;
  the upstream resolves to exactly `wronski-tech/photonics` and its default branch is the configured
  `main`; the fork is a fork whose parent is exactly that upstream; the branch exists on the fork and its
  head is the reported commit; the cross-fork compare `main...FORK_OWNER:branch` is complete and non-empty.
- **Protected paths block the PR.** Every changed file, and the old name of every renamed file, is matched
  against the protected paths (added, modified, deleted, renamed onto or away from a protected path). A
  compare response listing 300 or more files (GitHub's cap, the list may be truncated), or missing fields
  (for example a rename without its old name), is treated as unverifiable and refused. The task keeps its
  result and branch; `pr_status` becomes `failed` with a `pr_note`. There is no per-task override.
- **No duplicate PRs.** Before creating a PR the API lists the upstream's PRs for `FORK_OWNER:branch` in any
  state. An open PR is reused only when its head repository, head branch, base repository and base branch
  all match; its paginated file list is checked again (and must add up to its `changed_files`). PRs from
  other forks, to other bases, or from deleted forks are ignored. If only a matching closed PR exists, DEP
  refuses rather than opening a second one. The PR URL and number are stored on the task.
- **Runner and workspace allowlist.** The dispatcher starts threads only on `dep-photonics-cx23` with
  `/srv/amp-workspaces/photonics` (`config/execution-policy.json`); the old CookieOnce runner is rejected.
- **Only the photonics project is active.** Tasks for unknown or disabled projects are rejected.
- **Upstream is read-only for the runner** (after setup): its deploy key on `wronski-tech/photonics` has no
  write access, so nothing on cx23 can push to the upstream, including `main`. The GitHub App key exists
  only on the API.
- **Existing DEP controls:** DEP never merges or deploys; a result is accepted only for the task's own
  branch and a full SHA.

Advisory (the agent is instructed, but nothing technically stops it on the runner):

- **Test results.** DEP still trusts the test outcome Amp reports; PR bodies say so. Independent
  verification is not implemented (see below).
- **Pushing to the fork.** The agent holds the fork write key, so it decides what and when to push. The
  protected-path check therefore happens only before the PR, not before the push.
- The six agent rules: allowed task types, AGENTS.md data rules, no deploy or production compose, no
  production database, no ingestion CLI or external data APIs, no API keys and no auth changes.
- Stopping with `blocked` before touching a protected path (the PR check above still enforces the result).
- The runner `pre-push` hook (only `dep/task-*`, fast-forward); `--no-verify` bypasses it.
- The isolated test database: the runner only has the test DB URLs; no production URL exists on cx23, but
  the agent can reach the network.

Not available: GitHub rulesets and branch protection for private repositories need GitHub Pro or a paid
organization plan (the API returned 403 on the current plan). The read-only upstream key replaces them for
the runner; human pushes to `main` stay unprotected.

## Fork workflow

```
wronski-tech/photonics (upstream) --read-only deploy key--> runner clone on cx23 (amp-runner)
runner clone --fork write deploy key, git push origin dep/task-*--> FORK_OWNER/photonics
API (GitHub App, installations on upstream and fork) --verifies, then POST /pulls head=FORK_OWNER:dep/task-*--> upstream main
```

The runner clones and fetches the upstream with a read-only key and pushes task branches to a dedicated
fork with a separate write key (GitHub requires one key per repository; SSH aliases
`github-photonics-upstream` and `github-photonics-fork` select them). Without a fork, `origin`'s push URL is
`DISABLED-no-fork-configured` and every push fails.

The API acts through two installations of the same GitHub App: `DEP_GITHUB_APP_INSTALLATION_ID` on the
upstream's account (repository metadata, compare, PR list and creation) and
`DEP_GITHUB_APP_FORK_INSTALLATION_ID` on the fork's account (fork metadata and branch head). A fork always
belongs to another account than its parent, so the second installation is needed in practice; it defaults
to the first. Set `DEP_PHOTONICS_FORK_REPOSITORY=FORK_OWNER/photonics` and rerun the seed to enable PRs.

Retries: GitHub 5xx, timeouts and rate limits (429, or 403 with `x-ratelimit-remaining: 0` or
`retry-after`) leave the PR `pending` and are retried up to 5 times on later polls; 401 (authorization),
other 4xx, and every failed check end in `pr_status=failed` with the reason in `pr_note`. Events:
`pr.created`, `pr.reused`, `pr.retry`, `pr.failed`, each with the branch and commit SHA.

Tested only against a mocked GitHub API (`tests/api/test_pull_requests.py`). Not yet confirmed against
real GitHub: cross-fork compare and PR creation for a private fork through installation tokens, the
`parent` field for a private fork, and pagination links of the PR files API.

## Not implemented: independent test verification and pre-push enforcement (decision needed)

The current architecture cannot provide either safely:

- The dispatcher runs on cx33 and reaches cx23 only through the Amp SDK. Every command on the runner is
  run by the agent's own turn (`amp-runner`), so a test result recorded there is still produced by the
  agent. The SDK stream does carry Bash tool calls and their exit status, but the agent can change
  git-ignored state first (`.venv`, `node_modules`) and chooses when to run what.
- The agent holds the fork write key, so a check "before push" can only be a hook or instruction that the
  agent can bypass (`git push --no-verify`).

Proposed design (needs approval; adds one service and two OS users on cx23, no new infrastructure):

1. `amp-runner` (the agent) loses the fork key and only commits locally; its result names the commit.
2. A `dep-verifier` systemd service on cx23 holds the fork write key and a dedicated DEP verifier token.
   It polls the DEP API for tasks awaiting verification, fetches the exact commit from the agent's
   workspace into its own clone, checks `git diff --name-status -z -M` against upstream `main` for
   protected paths (fail closed on unparsable output), and runs the 11 configured commands one by one
   as a third user `dep-test` (no keys, no tokens, only the test DB URLs; started through a fixed
   systemd-run/sudo rule), with per-command timeout, exit code, capped output, and the SHA plus a clean
   `git status` checked before and after.
3. Only if everything passes does it push that exact SHA to the fork and report the run; the API stores it
   (new `task_verifications` and step rows), and the PR worker opens a PR only for a passed verification
   of the same `commit_sha`. A changed SHA invalidates the run.

Until then, keep `create_pull_request=false` for anything but documentation changes and review every
branch and its CI result by hand.

## Infrastructure prerequisites (manual, admin)

GitHub (no resource has been created):

- [ ] Create the dedicated fork of `wronski-tech/photonics` (for example under a separate account or an
      organization; a private fork of a private repository stays private).
- [ ] Add the runner's `photonics_upstream_ro` public key to the upstream as a deploy key **without** write.
- [ ] Add the runner's `photonics_fork_rw` public key to the fork as a deploy key **with** write.
- [ ] Create the GitHub App (runbook 1.2), install it on the upstream's account (only `photonics`) and on
      the fork's account (only the fork); note both installation IDs.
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
correct), `DEP_PHOTONICS_FORK_REPOSITORY`, the `DEP_GITHUB_APP_*` values including
`DEP_GITHUB_APP_FORK_INSTALLATION_ID`, run migrations and the seed (`python -m dep_api.migrate --seed`), and
check that `list_projects` returns only `photonics` with its `fork_repository`.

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
documentation-only change and `create_pull_request=true`, verifying the branch appears on the fork only
and the PR targets `wronski-tech/photonics:main` from `FORK_OWNER:dep/task-…`.

## Blockers

- Fork, deploy keys and GitHub App installations do not exist yet (admin actions above).
- Fork PRs are implemented but verified only against a mocked GitHub API.
- Test results are reported by the agent, and the agent controls pushes to the fork (see "Not implemented").
- No branch protection on `main` without a paid plan.
- cx23 toolchain, test database and memory headroom for the checks are unverified on the real server.
