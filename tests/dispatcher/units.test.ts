// Pure unit tests: result parsing, SDK option mapping, thread verification, configuration, logging.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { executeOptions, verifyThread } from '../../apps/dispatcher/src/amp.ts'
import { ConfigError, loadConfig } from '../../apps/dispatcher/src/config.ts'
import { redact } from '../../apps/dispatcher/src/logger.ts'
import { render } from '../../apps/dispatcher/src/prompts.ts'
import { parseDepResult } from '../../apps/dispatcher/src/result.ts'
import { FakeAmp } from './helpers.ts'

const BRANCH = 'dep/task-0198c0de-0000-7000-8000-000000000001'
const block = (o: unknown) => `text\n<dep-result>\n${JSON.stringify(o)}\n</dep-result>`

test('parses the last result block and normalises the commit SHA', () => {
	const text = block({ outcome: 'failed', summary: 'old' }) + block({ outcome: 'changes_pushed', branch: BRANCH, commit_sha: 'A'.repeat(40), tests: { command: 'npm test', passed: true, summary: 'ok' }, summary: 'done' })
	const parsed = parseDepResult(text, BRANCH)
	assert.ok(parsed.ok)
	assert.equal(parsed.value.outcome, 'changes_pushed')
	assert.equal(parsed.value.commit_sha, 'a'.repeat(40))
})

test('rejects results that would let a PR target the wrong branch or commit', () => {
	const cases = [
		block({ outcome: 'changes_pushed', branch: 'main', commit_sha: 'a'.repeat(40) }),
		block({ outcome: 'changes_pushed', branch: BRANCH, commit_sha: 'abc123' }),
		block({ outcome: 'merged', branch: BRANCH }),
		'<dep-result>{not json}</dep-result>',
		'no block at all',
	]
	for (const text of cases) assert.equal(parseDepResult(text, BRANCH).ok, false, text)
})

test('no_changes ignores any branch or SHA the agent mentions', () => {
	const parsed = parseDepResult(block({ outcome: 'no_changes', branch: 'main', commit_sha: 'b'.repeat(40), tests: null, summary: 's' }), BRANCH)
	assert.ok(parsed.ok)
	assert.deepEqual([parsed.value.branch, parsed.value.commit_sha, parsed.value.tests], [null, null, null])
})

test('maps new and continued runs to the documented SDK options', () => {
	const signal = new AbortController().signal
	const base = { prompt: 'p', mode: 'low', runnerId: 'r1', runnerDir: '/srv/x', visibility: 'private' as const, title: 't', labels: ['dep'], signal }
	assert.deepEqual(executeOptions(base).options, { executor: 'runner', runnerId: 'r1', mode: 'low', noArchiveAfterExecute: true, runnerDir: '/srv/x', visibility: 'private', title: 't', labels: ['dep'] })
	assert.deepEqual(executeOptions({ ...base, continueThreadId: 'T-1' }).options, { executor: 'runner', runnerId: 'r1', mode: 'low', noArchiveAfterExecute: true, continue: 'T-1' })
})

test('verifies a thread only when its document names the same thread ID', async () => {
	const id = 'T-0198c0de-0000-7000-8000-000000000001'
	const amp = new FakeAmp(async function* () {})
	assert.equal(await verifyThread(amp, id), true)
	amp.markdownFor = () => `---\nthreadId: ${id}0\n---\n`
	assert.equal(await verifyThread(amp, id), false)
	amp.markdownFor = () => `# Notes\n\nthreadId: ${id}\n`
	assert.equal(await verifyThread(amp, id), false, 'only front matter counts')
})

test('prompt rendering inserts values once and refuses unknown placeholders', () => {
	assert.equal(render('a {{x}} b', { x: '{{y}}' }), 'a {{y}} b')
	assert.throws(() => render('{{missing}}', {}), /unknown placeholder/)
})

test('configuration validation reports every problem at once', () => {
	assert.throws(
		() => loadConfig({ DEP_AMP_DEFAULT_MODE: 'turbo', DEP_EXECUTION_POLICY_FILE: '/nonexistent.json' }),
		(error: unknown) => {
			assert.ok(error instanceof ConfigError)
			for (const part of ['DATABASE_URL', 'REDIS_URL', 'AMP_API_KEY', 'DEP_AMP_DEFAULT_MODE', 'execution policy']) assert.match(error.message, new RegExp(part))
			return true
		},
	)
	const ok = loadConfig({ DATABASE_URL: 'postgresql://x', REDIS_URL: 'redis://x', AMP_API_KEY: 'sgamp_x' })
	assert.deepEqual(ok.policy.allowedRunners, [{ runnerId: 'dep-cookieonce-cx23', runnerDirs: ['/srv/amp-workspaces/cookieonce'] }])
})

test('log redaction removes tokens and connection strings', () => {
	const out = redact('key sgamp_abc123 gh ghs_XYZ auth Bearer abc db postgresql://dep:pw@pg/dep redis://r:6379')
	assert.doesNotMatch(out, /sgamp_abc|ghs_XYZ|abc db|pw@|r:6379/)
})
