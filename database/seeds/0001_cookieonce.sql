-- CookieOnce project. Values are bound by `python -m dep_api.migrate --seed` from
-- DEP_COOKIEONCE_* environment variables; the repository defaults to the
-- placeholder OWNER/COOKIEONCE until the real GitHub owner is configured.
INSERT INTO projects (slug, name, repo_owner, repo_name, default_branch, runner_id, runner_dir, test_command, allowed_modes)
VALUES ('cookieonce', 'CookieOnce', :repo_owner, :repo_name, :default_branch, :runner_id, :runner_dir, :test_command,
        ARRAY['low', 'medium', 'high'])
ON CONFLICT (slug) DO UPDATE SET
    repo_owner     = EXCLUDED.repo_owner,
    repo_name      = EXCLUDED.repo_name,
    default_branch = EXCLUDED.default_branch,
    runner_id      = EXCLUDED.runner_id,
    runner_dir     = EXCLUDED.runner_dir,
    test_command   = EXCLUDED.test_command,
    updated_at     = now();
