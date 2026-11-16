#!/usr/bin/env bash
# Exercises infrastructure/runner/pre-push with real git pushes to a local bare repository.
set -euo pipefail
HOOK="$(cd "$(dirname "$0")/../.." && pwd)/infrastructure/runner/pre-push"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git init -q --bare -b main "$tmp/origin.git"
git clone -q "$tmp/origin.git" "$tmp/work" 2>/dev/null
cd "$tmp/work"
git config user.name t && git config user.email t@t
git commit -q --allow-empty -m init && git push -q --no-verify origin HEAD:main
cp "$HOOK" .git/hooks/pre-push && chmod +x .git/hooks/pre-push

fail=0
expect() { # expect ok|reject description command...
	local want="$1" what="$2"; shift 2
	if "$@" >/dev/null 2>&1; then got=ok; else got=reject; fi
	if [ "$got" = "$want" ]; then echo "ok   - $what"; else echo "FAIL - $what (wanted $want, got $got)"; fail=1; fi
}

git checkout -q -b dep/task-1 && git commit -q --allow-empty -m one
expect ok     "push dep/task-* branch"         git push origin dep/task-1
git commit -q --allow-empty -m two
expect ok     "fast-forward dep/task-* branch" git push origin dep/task-1
expect reject "push to main"                   git push origin dep/task-1:main
expect reject "push to another branch"         git push origin HEAD:feature/x
expect reject "delete a dep/task-* branch"     git push origin :dep/task-1
git reset -q --hard HEAD~2 && git commit -q --allow-empty -m rewritten
expect reject "force-push a dep/task-* branch" git push --force origin dep/task-1
exit $fail
