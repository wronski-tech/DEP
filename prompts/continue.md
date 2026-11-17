Follow-up for DEP task {{task_id}} on {{repository}}, from the reviewer:

{{message}}

## Required workflow

Continue on the branch `{{branch}}`.

1. Run `git status --porcelain`. If it prints anything you did not create in this thread, stop and report the outcome `blocked`.
2. Run `git fetch origin`. If the local branch `{{branch}}` exists, check it out: it holds this thread's earlier commits. Otherwise, if `origin/{{branch}}` exists, run `git checkout -b {{branch}} origin/{{branch}}`. Only if neither exists, create it with `git checkout -B {{branch}} origin/{{default_branch}}`. Never recreate or reset a branch that already has this thread's commits.
3. If the follow-up needs code changes: implement them, run the tests ({{test_instruction}}), commit, and run `git push -u origin {{branch}}`.
4. If the follow-up only asks a question, answer it without changing files.

The rules from the original task still apply: push only `{{branch}}`, never merge or force-push, never deploy, never touch secrets or other repositories, and do not open pull requests.

## Project rules

{{project_rules}}

## Final message

End your final message with exactly one block with valid JSON inside:

<dep-result>
{"outcome": "changes_pushed", "branch": "{{branch}}", "commit_sha": "<40-character SHA of the pushed commit>", "tests": {"command": "<command you ran>", "passed": true, "summary": "<one line>"}, "summary": "<your answer or what you changed>"}
</dep-result>

Use `"outcome": "no_changes"` (with `branch` and `commit_sha` null) when you only answered or nothing needed to change, `"failed"` when you could not do it, and `"blocked"` when something outside your control stopped you. Set `tests` to null if you ran no tests.
