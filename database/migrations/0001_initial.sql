-- DEP initial schema. Applied once by `python -m dep_api.migrate`.
-- No secrets are stored in any table.

CREATE TABLE projects (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name            text NOT NULL,
    repo_owner      text NOT NULL,
    repo_name       text NOT NULL,
    default_branch  text NOT NULL DEFAULT 'main',
    runner_id       text NOT NULL,
    runner_dir      text NOT NULL CHECK (runner_dir LIKE '/%'),
    test_command    text,
    allowed_modes   text[] NOT NULL DEFAULT ARRAY['low', 'medium', 'high'],
    enabled         boolean NOT NULL DEFAULT true,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- One row per Amp thread. amp_thread_id is the ID Amp reports; verified_at is set
-- only after the SDK's threads.markdown() confirmed that the thread exists under that ID.
CREATE TABLE agent_threads (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      uuid NOT NULL REFERENCES projects (id),
    amp_thread_id   text NOT NULL UNIQUE CHECK (amp_thread_id ~ '^T-[0-9a-f-]{36}$'),
    runner_id       text NOT NULL,
    runner_dir      text NOT NULL,
    branch          text,
    verified_at     timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX agent_threads_project_idx ON agent_threads (project_id, created_at DESC);

CREATE TABLE tasks (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id          uuid NOT NULL REFERENCES projects (id),
    kind                text NOT NULL CHECK (kind IN ('start', 'continue')),
    parent_task_id      uuid REFERENCES tasks (id),
    agent_thread_id     uuid REFERENCES agent_threads (id),
    title               text NOT NULL,
    prompt              text NOT NULL,
    mode                text NOT NULL,
    create_pull_request boolean NOT NULL DEFAULT false,
    idempotency_key     text NOT NULL,
    status              text NOT NULL DEFAULT 'queued'
                        CHECK (status IN ('queued', 'running', 'cancelling', 'succeeded', 'failed', 'cancelled')),
    stage               text NOT NULL DEFAULT 'queued',
    progress            jsonb NOT NULL DEFAULT '{}'::jsonb,
    attempts            integer NOT NULL DEFAULT 0,
    max_attempts        integer NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    available_at        timestamptz NOT NULL DEFAULT now(),
    claimed_by          text,
    heartbeat_at        timestamptz,
    started_at          timestamptz,
    -- Set when Amp reported the thread for this run. Runs that never reached Amp are safe to retry;
    -- runs that did may have changed the workspace, so they are never retried automatically.
    amp_started_at      timestamptz,
    finished_at         timestamptz,
    branch              text,
    commit_sha          text CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{40}$'),
    result              jsonb,
    error               jsonb,
    pr_status           text NOT NULL DEFAULT 'not_requested'
                        CHECK (pr_status IN ('not_requested', 'pending', 'creating', 'created', 'skipped', 'failed')),
    pr_url              text,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT tasks_idempotency_key_unique UNIQUE (project_id, idempotency_key),
    CONSTRAINT tasks_continue_has_thread CHECK (kind = 'start' OR agent_thread_id IS NOT NULL)
);

CREATE INDEX tasks_queue_idx ON tasks (status, available_at, created_at);
CREATE INDEX tasks_project_idx ON tasks (project_id, created_at DESC);
CREATE INDEX tasks_thread_idx ON tasks (agent_thread_id, created_at);
CREATE INDEX tasks_pr_pending_idx ON tasks (pr_status, updated_at) WHERE pr_status IN ('pending', 'creating');

-- PoC concurrency limit: at most one active Amp task across the platform.
-- Enforced by the database so two dispatchers cannot both claim a task.
CREATE UNIQUE INDEX tasks_single_active_idx ON tasks ((true)) WHERE status IN ('running', 'cancelling');

CREATE TABLE task_events (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id     uuid NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
    seq         bigint GENERATED ALWAYS AS IDENTITY,
    type        text NOT NULL,
    data        jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX task_events_task_seq_idx ON task_events (task_id, seq);

CREATE TABLE agent_messages (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_thread_id uuid NOT NULL REFERENCES agent_threads (id) ON DELETE CASCADE,
    task_id         uuid NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
    role            text NOT NULL CHECK (role IN ('user', 'assistant')),
    content         text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX agent_messages_thread_idx ON agent_messages (agent_thread_id, created_at);
