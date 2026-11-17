-- Manual rollback of 0004_verification.sql. Not applied by `python -m dep_api.migrate` (it only reads
-- database/migrations/*.sql). Run inside a transaction after stopping the API, dispatcher, verifier and
-- publisher; it deletes all verification and publication history.
BEGIN;
UPDATE tasks SET status = 'failed', stage = 'rolled_back', finished_at = now(), updated_at = now() WHERE status = 'verifying';
DROP TABLE task_publications;
DROP TABLE task_verification_steps;
DROP TABLE task_verifications;
DROP INDEX tasks_single_active_idx;
CREATE UNIQUE INDEX tasks_single_active_idx ON tasks ((true)) WHERE status IN ('running', 'cancelling');
ALTER TABLE tasks DROP CONSTRAINT tasks_status_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_status_check
    CHECK (status IN ('queued', 'running', 'cancelling', 'succeeded', 'failed', 'cancelled'));
ALTER TABLE projects DROP CONSTRAINT projects_network_commands_subset,
    DROP COLUMN network_test_commands, DROP COLUMN verification_required;
DELETE FROM schema_migrations WHERE name = '0004_verification.sql';
COMMIT;
