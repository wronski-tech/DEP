-- Fork-based pull requests (docs/pilot-photonics.md).
--   fork_owner / fork_repo_name: the fork the runner pushes task branches to. The API reads the branch
--                                there and opens the PR into repo_owner/repo_name with head=fork_owner:branch.
--   fork_required:               when true, the API refuses to open a PR until the fork is configured,
--                                instead of looking for the branch in the upstream repository.
--   tasks.pr_number:             number of the pull request recorded in pr_url.
ALTER TABLE projects
    ADD COLUMN fork_owner     text,
    ADD COLUMN fork_repo_name text,
    ADD COLUMN fork_required  boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT projects_fork_complete CHECK ((fork_owner IS NULL) = (fork_repo_name IS NULL));

ALTER TABLE tasks ADD COLUMN pr_number integer CHECK (pr_number IS NULL OR pr_number > 0);
