-- Per-project checks and guard rails.
--   test_commands:   checks Amp runs from the repository root, in order (replaces the single
--                    test_command for projects that set it; test_command stays as the fallback).
--   protected_paths: paths a task must not change. Enforced by the API's pull request worker on the
--                    GitHub diff; also shown to Amp. A trailing "/" means the whole directory,
--                    otherwise the pattern is a glob on the full path.
--   agent_rules:     advisory rules added to every prompt for the project.
ALTER TABLE projects
    ADD COLUMN test_commands   text[] NOT NULL DEFAULT '{}',
    ADD COLUMN protected_paths text[] NOT NULL DEFAULT '{}',
    ADD COLUMN agent_rules     text[] NOT NULL DEFAULT '{}';

-- Photonics Intelligence replaced CookieOnce as the pilot; keep any existing row, but stop new tasks.
UPDATE projects SET enabled = false, updated_at = now() WHERE slug = 'cookieonce';
