-- Photonics Intelligence, the DEP pilot project (docs/pilot-photonics.md).
-- Repository, branch, fork, runner ID and workspace are bound by `python -m dep_api.migrate --seed` from
-- DEP_PHOTONICS_* environment variables. The fork stays NULL until DEP_PHOTONICS_FORK_REPOSITORY is set;
-- fork_required keeps the API from opening PRs until then. Checks, protected paths and rules are project policy and
-- live here so they are reviewed with the code.
-- Note for editors: this file is a SQLAlchemy text() statement, so a colon directly followed by a
-- letter would be read as a bind parameter. Keep such sequences out of the literals below.
INSERT INTO projects (slug, name, repo_owner, repo_name, default_branch, runner_id, runner_dir, test_command,
                      allowed_modes, test_commands, protected_paths, agent_rules, fork_owner, fork_repo_name, fork_required,
                      verification_required, network_test_commands)
VALUES (
    'photonics', 'Photonics Intelligence', :repo_owner, :repo_name, :default_branch, :runner_id, :runner_dir, NULL,
    ARRAY['low', 'medium', 'high'],
    -- Verified against wronski-tech/photonics at 2890791 (AGENTS.md, README.md, .github/workflows/ci.yml).
    -- DATABASE_URL and TEST_DATABASE_URL must point to the runner's isolated PostgreSQL 16 + pgvector test database.
    ARRAY[
        'cd backend && uv sync --frozen',
        'cd backend && uv run ruff check .',
        'cd backend && uv run ruff format --check .',
        'cd backend && uv run mypy app',
        'cd backend && uv run alembic upgrade head',
        'cd backend && uv run alembic check',
        'cd backend && COVERAGE_CORE=sysmon uv run pytest -q --cov',
        'cd frontend && pnpm install --frozen-lockfile',
        'cd frontend && pnpm lint',
        'cd frontend && pnpm test',
        'cd frontend && pnpm build'
    ],
    ARRAY[
        'docker-compose.prod.yml',
        'scripts/deploy.sh',
        'scripts/backup.sh',
        'scripts/restore.sh',
        '.github/workflows/',
        'frontend/src/proxy.ts',
        'backend/app/seed/data/*.json'
    ],
    ARRAY[
        'Allowed task types for this pilot are read-only repository analysis, documentation-only changes, and pure calculation or domain logic changes with tests. If a task needs anything else, stop and report the outcome blocked.',
        'Follow the data rules in AGENTS.md. Never invent financial data, contracts, quotes or announcements.',
        'Do not deploy anything and do not run docker compose with docker-compose.prod.yml or the scripts in scripts/.',
        'Never connect to a production database. DATABASE_URL and TEST_DATABASE_URL must point to the isolated local test database; do not run alembic or the CLI against any other database.',
        'Do not run commands that ingest or import external data (python -m app.cli ingest-*, import-*, research-run-once, startup) and do not call external data APIs.',
        'Do not add or read API keys or tokens (OPENAI_API_KEY, EODHD_API_TOKEN, EPO_OPS_KEY, EPO_OPS_SECRET, OPENALEX_API_KEY) and do not change authentication or authorization code.'
    ],
    :fork_owner, :fork_repo_name, true,
    -- Amp only commits; the DEP verifier tests the exact commit in a sandbox and the DEP publisher pushes it.
    true,
    -- The only checks that get network access in the sandbox: dependency downloads, and next build, which
    -- fetches Google fonts (frontend/src/app/layout.tsx uses next/font/google).
    ARRAY[
        'cd backend && uv sync --frozen',
        'cd frontend && pnpm install --frozen-lockfile',
        'cd frontend && pnpm build'
    ]
)
ON CONFLICT (slug) DO UPDATE SET
    repo_owner      = EXCLUDED.repo_owner,
    repo_name       = EXCLUDED.repo_name,
    default_branch  = EXCLUDED.default_branch,
    runner_id       = EXCLUDED.runner_id,
    runner_dir      = EXCLUDED.runner_dir,
    test_command    = EXCLUDED.test_command,
    allowed_modes   = EXCLUDED.allowed_modes,
    test_commands   = EXCLUDED.test_commands,
    protected_paths = EXCLUDED.protected_paths,
    agent_rules     = EXCLUDED.agent_rules,
    fork_owner      = EXCLUDED.fork_owner,
    fork_repo_name  = EXCLUDED.fork_repo_name,
    fork_required   = EXCLUDED.fork_required,
    verification_required = EXCLUDED.verification_required,
    network_test_commands = EXCLUDED.network_test_commands,
    enabled         = true,
    updated_at      = now();
