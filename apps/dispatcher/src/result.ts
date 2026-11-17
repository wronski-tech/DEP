// Parses the structured block Amp is asked to end every turn with (see prompts/).

export type Outcome = 'changes_pushed' | 'changes_committed' | 'no_changes' | 'failed' | 'blocked'

export interface DepResult {
	outcome: Outcome
	branch: string | null
	commit_sha: string | null
	tests: { command: string | null; passed: boolean | null; summary: string | null } | null
	summary: string
}

const OUTCOMES: readonly string[] = ['changes_pushed', 'changes_committed', 'no_changes', 'failed', 'blocked']
const BLOCK = /<dep-result>\s*([\s\S]*?)\s*<\/dep-result>/g

export function parseDepResult(text: string, expectedBranch: string): { ok: true; value: DepResult } | { ok: false; error: string } {
	const blocks = [...text.matchAll(BLOCK)]
	const last = blocks.at(-1)?.[1]
	if (last === undefined) return { ok: false, error: 'Amp did not return a <dep-result> block' }

	let raw: Record<string, unknown>
	try {
		raw = JSON.parse(last.replace(/^```(?:json)?\s*|\s*```$/g, '')) as Record<string, unknown>
	} catch {
		return { ok: false, error: '<dep-result> block is not valid JSON' }
	}
	if (typeof raw.outcome !== 'string' || !OUTCOMES.includes(raw.outcome)) {
		return { ok: false, error: `<dep-result> outcome must be one of ${OUTCOMES.join(', ')}` }
	}
	const outcome = raw.outcome as Outcome
	const branch = typeof raw.branch === 'string' ? raw.branch : null
	const commitSha = typeof raw.commit_sha === 'string' ? raw.commit_sha.toLowerCase() : null

	const changes = outcome === 'changes_pushed' || outcome === 'changes_committed'
	if (changes) {
		if (branch !== expectedBranch) return { ok: false, error: `reported branch ${branch} is not ${expectedBranch}` }
		if (!commitSha || !/^[0-9a-f]{40}$/.test(commitSha)) return { ok: false, error: `${outcome} needs a full 40-character commit_sha` }
	}

	const t = raw.tests as Record<string, unknown> | null | undefined
	const tests =
		t && typeof t === 'object'
			? {
					command: typeof t.command === 'string' ? t.command : null,
					passed: typeof t.passed === 'boolean' ? t.passed : null,
					summary: typeof t.summary === 'string' ? t.summary.slice(0, 2000) : null,
				}
			: null

	return {
		ok: true,
		value: {
			outcome,
			branch: changes ? branch : null,
			commit_sha: changes ? commitSha : null,
			tests,
			summary: typeof raw.summary === 'string' ? raw.summary.slice(0, 4000) : '',
		},
	}
}
