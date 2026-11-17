-- Independent verification and trusted publishing (docs/architecture.md, "Verification").
--
-- For projects with verification_required, Amp only commits locally. The dispatcher then moves the task
-- to status 'verifying' and queues a task_verifications row. The DEP verifier on the runner host claims
-- it through the internal API, tests the exact commit in a sandbox, and reports per-command results.
-- Only a passed verification creates a task_publications row, which the DEP publisher (the only holder
-- of the fork write key) pushes. Only the API's internal endpoints change these rows; MCP cannot.
--
-- Manual rollback: database/migrations/down/0004_verification.down.sql.

ALTER TABLE projects
    ADD COLUMN verification_required boolean NOT NULL DEFAULT false,
    -- Subset of test_commands that need network access (dependency downloads); all others run offline.
    ADD COLUMN network_test_commands text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT projects_network_commands_subset CHECK (network_test_commands <@ test_commands);

ALTER TABLE tasks DROP CONSTRAINT tasks_status_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_status_check
    CHECK (status IN ('queued', 'running', 'cancelling', 'verifying', 'succeeded', 'failed', 'cancelled'));

-- A verifying task still owns the runner workspace: the verifier exports its commit from there, so no
-- other Amp task may start until verification and publication finish.
DROP INDEX tasks_single_active_idx;
CREATE UNIQUE INDEX tasks_single_active_idx ON tasks ((true)) WHERE status IN ('running', 'cancelling', 'verifying');

CREATE TABLE task_verifications (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id         uuid NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
    project_id      uuid NOT NULL REFERENCES projects (id),
    repository      text NOT NULL,
    branch          text NOT NULL CHECK (branch ~ '^dep/task-[0-9a-f-]{36}$'),
    commit_sha      text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    -- Set by the verifier from its own fetch of the upstream: merge base with the default branch, and
    -- the commit's first parent.
    base_sha        text CHECK (base_sha ~ '^[0-9a-f]{40}$'),
    parent_sha      text CHECK (parent_sha ~ '^[0-9a-f]{40}$'),
    -- Snapshot of the project's test policy taken when the verifier claims the row, and its hash.
    policy          jsonb,
    policy_hash     text CHECK (policy_hash ~ '^[0-9a-f]{64}$'),
    status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'running', 'passed', 'failed', 'timed_out', 'invalidated', 'blocked')),
    reason          text,
    sandbox_image   text,
    worker_id       text,
    attempts        integer NOT NULL DEFAULT 0,
    heartbeat_at    timestamptz,
    started_at      timestamptz,
    finished_at     timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    -- Rows that were never claimed (pending, or failed/invalidated before a claim) have no policy yet.
    CONSTRAINT verification_claimed_has_policy CHECK (status IN ('pending', 'failed', 'invalidated') OR policy_hash IS NOT NULL),
    CONSTRAINT verification_passed_complete CHECK (status <> 'passed' OR (base_sha IS NOT NULL AND finished_at IS NOT NULL))
);

-- One open verification per task, and never two passed records for the same commit and policy.
CREATE UNIQUE INDEX task_verifications_open_idx ON task_verifications (task_id) WHERE status IN ('pending', 'running');
CREATE UNIQUE INDEX task_verifications_passed_idx ON task_verifications (task_id, commit_sha, policy_hash) WHERE status = 'passed';
CREATE INDEX task_verifications_queue_idx ON task_verifications (status, created_at) WHERE status IN ('pending', 'running');
CREATE INDEX task_verifications_task_idx ON task_verifications (task_id, created_at DESC);

CREATE TABLE task_verification_steps (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    verification_id   uuid NOT NULL REFERENCES task_verifications (id) ON DELETE CASCADE,
    position          integer NOT NULL CHECK (position >= 0),
    test_id           text NOT NULL,
    command           text NOT NULL,
    network           boolean NOT NULL,
    status            text NOT NULL CHECK (status IN ('passed', 'failed', 'timed_out', 'skipped', 'error')),
    exit_code         integer,
    timed_out         boolean NOT NULL DEFAULT false,
    signal            text,
    started_at        timestamptz,
    finished_at       timestamptz,
    duration_ms       integer,
    stdout            text NOT NULL DEFAULT '',
    stderr            text NOT NULL DEFAULT '',
    stdout_truncated  boolean NOT NULL DEFAULT false,
    stderr_truncated  boolean NOT NULL DEFAULT false,
    sandbox_id        text,
    CONSTRAINT verification_step_unique UNIQUE (verification_id, position),
    CONSTRAINT verification_step_passed CHECK (status <> 'passed' OR (exit_code = 0 AND NOT timed_out))
);

CREATE TABLE task_publications (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id          uuid NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
    verification_id  uuid NOT NULL UNIQUE REFERENCES task_verifications (id) ON DELETE CASCADE,
    project_id       uuid NOT NULL REFERENCES projects (id),
    fork_repository  text NOT NULL,
    branch           text NOT NULL CHECK (branch ~ '^dep/task-[0-9a-f-]{36}$'),
    commit_sha       text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    status           text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'publishing', 'published', 'failed')),
    reason           text,
    worker_id        text,
    attempts         integer NOT NULL DEFAULT 0,
    heartbeat_at     timestamptz,
    started_at       timestamptz,
    finished_at      timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX task_publications_queue_idx ON task_publications (status, created_at) WHERE status IN ('pending', 'publishing');
CREATE INDEX task_publications_task_idx ON task_publications (task_id, commit_sha);
