// Acceptance tests 5, 8, 9, 10, 11, 12 (prompt/branch contract) and 14 for the dispatcher,
// with a real PostgreSQL and Redis and a scripted fake of the Amp SDK.

import assert from 'node:assert/strict'
import { after, before, beforeEach, describe, test } from 'node:test'
import {
	FakeAmp, RUNNER_DIR, RUNNER_ID, THREAD, REDIS_URL, assistantTool, config, createClient, createDatabase, depBlock,
	dispatcher, eventTypes, insertTask, pushed, resetData, success, system, task, untilAborted,
} from './helpers.ts'

let pool: any
let projectId: string

before(async () => {
	pool = await createDatabase()
})
after(async () => {
	await pool.end()
})
beforeEach(async () => {
	projectId = await resetData(pool)
})

describe('queue processing and result persistence', () => {
	test('runs a queued task on the configured runner and persists the result', async () => {
		const id = await insertTask(pool, projectId, { create_pull_request: true, mode: 'high' })
		const branch = `dep/task-${id}`
		const amp = new FakeAmp(async function* () {
			yield system()
			yield assistantTool('shell_command')
			yield success(pushed(branch))
		})

		assert.equal(await dispatcher(pool, amp).runOnce(), true)

		const opts = amp.calls[0]!.options!
		assert.deepEqual(
			{ executor: opts.executor, runnerId: opts.runnerId, runnerDir: opts.runnerDir, mode: opts.mode, noArchive: opts.noArchiveAfterExecute, continue: opts.continue },
			{ executor: 'runner', runnerId: RUNNER_ID, runnerDir: RUNNER_DIR, mode: 'high', noArchive: true, continue: undefined },
		)
		const prompt = amp.calls[0]!.prompt as string
		assert.match(prompt, /## Project rules\n\n- None beyond the rules above\./)
		assert.match(prompt, new RegExp(`git checkout -B ${branch} origin/main`))
		assert.match(prompt, new RegExp(`git push -u origin ${branch}`))
		assert.match(prompt, /run `npm test`/)
		assert.match(prompt, /Add a footer with the copyright year\./)

		const row = await task(pool, id)
		assert.equal(row.status, 'succeeded')
		assert.equal(row.branch, branch)
		assert.equal(row.commit_sha, 'a'.repeat(40))
		assert.equal(row.pr_status, 'pending')
		assert.equal(row.stage, 'awaiting_pull_request')
		assert.equal(row.result.outcome, 'changes_pushed')
		assert.deepEqual(row.result.tests, { command: 'npm test', passed: true, summary: '12 passed' })
		assert.equal(row.progress.tool_calls, 1)
		assert.equal(row.claimed_by, null)

		const thread = (await pool.query('SELECT * FROM agent_threads WHERE id = $1', [row.agent_thread_id])).rows[0]
		assert.equal(thread.amp_thread_id, THREAD)
		assert.ok(thread.verified_at, 'thread verified through threads.markdown')
		const roles = (await pool.query('SELECT role FROM agent_messages WHERE task_id = $1 ORDER BY created_at', [id])).rows.map((r: any) => r.role)
		assert.deepEqual(roles, ['user', 'assistant'])
		assert.deepEqual(await eventTypes(pool, id), ['task.claimed', 'amp.started', 'amp.tool_use', 'amp.thread_verified', 'task.succeeded'])
	})

	test('puts the project checks, rules and protected paths into the task and follow-up prompts', async () => {
		await pool.query(
			`UPDATE projects SET test_commands = ARRAY['cd backend && uv run pytest', 'cd frontend && pnpm lint'],
				protected_paths = ARRAY['docker-compose.prod.yml', '.github/workflows/'], agent_rules = ARRAY['Follow AGENTS.md.']`,
		)
		const id = await insertTask(pool, projectId)
		const amp = new FakeAmp(async function* () {
			yield system()
			yield success(pushed(`dep/task-${id}`))
		})
		await dispatcher(pool, amp).runOnce()
		const follow = await insertTask(pool, projectId, { kind: 'continue', parent_task_id: id, agent_thread_id: (await task(pool, id)).agent_thread_id, prompt: 'Rename foo.' })
		await dispatcher(pool, amp).runOnce()
		assert.equal((await task(pool, follow)).status, 'succeeded')
		for (const call of amp.calls) {
			const prompt = call.prompt as string
			assert.match(prompt, /1\. `cd backend && uv run pytest`\n {3}2\. `cd frontend && pnpm lint`/)
			assert.match(prompt, /- Follow AGENTS\.md\./)
			assert.match(prompt, /protected paths .*`docker-compose\.prod\.yml`, `\.github\/workflows\/`/)
			assert.doesNotMatch(prompt, /npm test/)
		}
	})

	test('a Redis push wakes the running loop', async () => {
		const id = await insertTask(pool, projectId)
		const amp = new FakeAmp(async function* () {
			yield system()
			yield success(depBlock({ outcome: 'no_changes', branch: null, commit_sha: null, tests: null, summary: 'Nothing to do.' }))
		})
		const redis = createClient({ url: REDIS_URL })
		await redis.connect()
		const waiter = createClient({ url: REDIS_URL })
		await waiter.connect()
		const cfg = config({ pollSeconds: 30 })
		await redis.del(cfg.queueKey)
		// Mark the task not yet available so the first pass finds nothing and the loop blocks on BRPOP.
		await pool.query(`UPDATE tasks SET available_at = now() + interval '1 hour' WHERE id = $1`, [id])
		const d = dispatcher(pool, amp, cfg, async (s) => void (await waiter.brPop(cfg.queueKey, s)))
		const loop = d.run()
		await new Promise((r) => setTimeout(r, 300))
		await pool.query('UPDATE tasks SET available_at = now() WHERE id = $1', [id])
		const t0 = Date.now()
		await redis.lPush(cfg.queueKey, id)
		while ((await task(pool, id)).status !== 'succeeded') {
			assert.ok(Date.now() - t0 < 5000, 'task processed well before the 30 s poll interval')
			await new Promise((r) => setTimeout(r, 50))
		}
		d.stop()
		await redis.lPush(cfg.queueKey, 'stop')
		await loop
		await redis.quit()
		await waiter.quit()
	})

	test('records failure details when Amp reports an error', async () => {
		const id = await insertTask(pool, projectId, { create_pull_request: true })
		const amp = new FakeAmp(async function* () {
			yield system()
			yield { type: 'result', subtype: 'error_during_execution', is_error: true, error: 'model overloaded', session_id: THREAD, duration_ms: 5, num_turns: 1 }
		})
		await dispatcher(pool, amp).runOnce()
		const row = await task(pool, id)
		assert.equal(row.status, 'failed')
		assert.deepEqual(row.error, { code: 'amp_error', message: 'model overloaded' })
		assert.equal(row.pr_status, 'skipped')
		assert.equal(row.attempts, 1, 'a run that reached Amp is never retried')
	})

	for (const [name, text, code] of [
		['missing result block', 'I did it.', 'invalid_result'],
		['result for another branch', pushed('main'), 'invalid_result'],
		['agent blocked by dirty workspace', depBlock({ outcome: 'blocked', summary: 'dirty: a.txt' }), 'agent_blocked'],
	] as const) {
		test(`fails the task on ${name}`, async () => {
			const id = await insertTask(pool, projectId, { create_pull_request: true })
			const amp = new FakeAmp(async function* () {
				yield system()
				yield success(text)
			})
			await dispatcher(pool, amp).runOnce()
			const row = await task(pool, id)
			assert.equal(row.status, 'failed')
			assert.equal(row.error.code, code)
			assert.equal(row.pr_status, 'skipped')
			assert.equal(row.branch, null)
		})
	}

	test('skips the pull request when tests failed or nothing changed', async () => {
		const failing = await insertTask(pool, projectId, { create_pull_request: true })
		await dispatcher(pool, new FakeAmp(async function* () {
			yield system()
			yield success(pushed(`dep/task-${failing}`, false))
		})).runOnce()
		const nothing = await insertTask(pool, projectId, { create_pull_request: true })
		await dispatcher(pool, new FakeAmp(async function* () {
			yield system('T-0198c0de-0000-7000-8000-000000000002')
			yield success(depBlock({ outcome: 'no_changes', branch: null, commit_sha: null, tests: null, summary: 'Already done.' }), 'T-0198c0de-0000-7000-8000-000000000002')
		})).runOnce()
		const a = await task(pool, failing)
		const b = await task(pool, nothing)
		assert.deepEqual([a.status, a.pr_status, a.result.pr_note], ['succeeded', 'skipped', 'tests failed; no pull request for failing work'])
		assert.deepEqual([b.status, b.pr_status, b.result.pr_note], ['succeeded', 'skipped', 'no changes were pushed'])
	})

	test('rejects tasks the execution policy does not allow, without calling Amp', async () => {
		await pool.query(`UPDATE projects SET runner_id = 'someone-elses-runner'`)
		const id = await insertTask(pool, projectId)
		const amp = new FakeAmp(async function* () {})
		await dispatcher(pool, amp).runOnce()
		const row = await task(pool, id)
		assert.equal(row.status, 'failed')
		assert.equal(row.error.code, 'policy_violation')
		assert.equal(amp.calls.length, 0)
	})

	test('does not trust a thread ID that threads.markdown does not confirm', async () => {
		const id = await insertTask(pool, projectId)
		const amp = new FakeAmp(async function* () {
			yield system()
			yield success(depBlock({ outcome: 'no_changes', summary: 'ok' }))
		})
		amp.markdownFor = () => '---\nthreadId: T-ffffffff-0000-7000-8000-000000000000\n---\n'
		await dispatcher(pool, amp).runOnce()
		const thread = (await pool.query('SELECT verified_at FROM agent_threads WHERE amp_thread_id = $1', [THREAD])).rows[0]
		assert.equal(thread.verified_at, null)
		assert.ok((await eventTypes(pool, id)).includes('amp.thread_unverified'))
	})
})

describe('thread continuation', () => {
	async function finishedThread(): Promise<{ root: string; threadRow: string }> {
		const root = await insertTask(pool, projectId)
		await dispatcher(pool, new FakeAmp(async function* () {
			yield system()
			yield success(pushed(`dep/task-${root}`))
		})).runOnce()
		return { root, threadRow: (await task(pool, root)).agent_thread_id }
	}

	test('continues the same Amp thread on the root task branch', async () => {
		const { root, threadRow } = await finishedThread()
		const follow = await insertTask(pool, projectId, { kind: 'continue', parent_task_id: root, agent_thread_id: threadRow, prompt: 'Rename foo to bar.' })
		const amp = new FakeAmp(async function* () {
			yield system()
			yield success(pushed(`dep/task-${root}`))
		})
		await dispatcher(pool, amp).runOnce()

		const opts = amp.calls[0]!.options!
		assert.equal(opts.continue, THREAD)
		assert.equal(opts.runnerId, RUNNER_ID)
		assert.equal(opts.runnerDir, undefined, 'a continued thread keeps its directory')
		assert.equal(opts.title, undefined)
		assert.match(amp.calls[0]!.prompt as string, /Rename foo to bar\./)
		// Local branch first: with a fork as push target, origin (upstream) never has the task branch.
		assert.match(amp.calls[0]!.prompt as string, new RegExp(`If the local branch \`dep/task-${root}\` exists, check it out`))
		const row = await task(pool, follow)
		assert.equal(row.status, 'succeeded')
		assert.equal(row.branch, `dep/task-${root}`)
		assert.equal((await pool.query('SELECT count(*)::int AS n FROM agent_threads')).rows[0].n, 1)
	})

	test('fails instead of recording a different thread', async () => {
		const { root, threadRow } = await finishedThread()
		const follow = await insertTask(pool, projectId, { kind: 'continue', parent_task_id: root, agent_thread_id: threadRow, prompt: 'Rename foo.' })
		const other = 'T-0198c0de-0000-7000-8000-00000000beef'
		await dispatcher(pool, new FakeAmp(async function* () {
			yield system(other)
			yield success('x', other)
		})).runOnce()
		const row = await task(pool, follow)
		assert.equal(row.status, 'failed')
		assert.equal(row.error.code, 'thread_mismatch')
	})
})

describe('failure recovery and retries', () => {
	test('retries a run that failed before reaching Amp, with backoff', async () => {
		const id = await insertTask(pool, projectId, { max_attempts: 2 })
		const amp = new FakeAmp(async function* () {
			throw new Error('runner dep-cookieonce-cx23 is offline')
		})
		await dispatcher(pool, amp).runOnce()
		let row = await task(pool, id)
		assert.equal(row.status, 'queued')
		assert.equal(row.stage, 'retry_scheduled')
		assert.ok(new Date(row.available_at).getTime() > Date.now() + 20_000, 'backoff applied')
		assert.equal(await dispatcher(pool, amp).runOnce(), false, 'not claimable during backoff')

		await pool.query('UPDATE tasks SET available_at = now() WHERE id = $1', [id])
		await dispatcher(pool, amp).runOnce()
		row = await task(pool, id)
		assert.equal(row.status, 'failed')
		assert.equal(row.error.code, 'amp_start_failed')
		assert.equal(row.attempts, 2)
	})

	test('does not retry when Amp crashes after the thread started', async () => {
		const id = await insertTask(pool, projectId)
		const amp = new FakeAmp(async function* () {
			yield system()
			throw new Error('Amp CLI process exited with code 1')
		})
		await dispatcher(pool, amp).runOnce()
		const row = await task(pool, id)
		assert.equal(row.status, 'failed')
		assert.equal(row.error.code, 'amp_error')
		assert.equal(row.attempts, 1)
		assert.ok(row.agent_thread_id, 'thread reference kept for review and continuation')
	})

	test('requeues or cancels dead runs that never reached Amp', async () => {
		const retry = await insertTask(pool, projectId)
		const exhausted = await insertTask(pool, projectId, { idempotency_key: 'exhausted', max_attempts: 1 })
		const cancelling = await insertTask(pool, projectId, { idempotency_key: 'cancelling' })
		const amp = new FakeAmp(async function* () {})
		// One at a time: the single-active index allows only one running task.
		for (const [id, status] of [[retry, 'running'], [exhausted, 'running'], [cancelling, 'cancelling']] as const) {
			await pool.query(`UPDATE tasks SET status = $2, attempts = 1, claimed_by = 'dead', heartbeat_at = now() - interval '5 minutes' WHERE id = $1`, [id, status])
			assert.equal(await dispatcher(pool, amp).recoverStale(), 1)
		}
		assert.deepEqual(
			[(await task(pool, retry)).status, (await task(pool, exhausted)).status, (await task(pool, cancelling)).status],
			['queued', 'failed', 'cancelled'],
		)
		assert.equal(amp.calls.length, 0, 'no stop message for runs that never reached Amp')
	})

	test('adopts a dead run that reached Amp and frees the slot only after the runner turn stopped', async () => {
		const root = await insertTask(pool, projectId)
		const next = await insertTask(pool, projectId, { idempotency_key: 'next' })
		let claimDuringStop: unknown = 'not attempted'
		const amp = new FakeAmp(async function* (call) {
			yield system()
			if (call.options?.continue) {
				assert.match(call.prompt as string, /interrupted/)
				claimDuringStop = await dispatcher(pool, amp).claim()
				yield success('STOPPED')
				return
			}
			await untilAborted(call.signal!)
		})
		const first = dispatcher(pool, amp)
		const firstRun = first.runOnce()
		while (!(await task(pool, root)).amp_started_at) await new Promise((r) => setTimeout(r, 20))
		// Simulate the first dispatcher dying: its claim goes stale. (Its next heartbeat notices it lost
		// the task and stops without writing.)
		await pool.query(`UPDATE tasks SET claimed_by = 'dead-worker', heartbeat_at = now() - interval '5 minutes' WHERE id = $1`, [root])
		await firstRun

		const second = dispatcher(pool, amp)
		assert.equal(await second.recoverStale(), 1)
		const row = await task(pool, root)
		assert.equal(row.status, 'failed')
		assert.equal(row.error.code, 'dispatcher_interrupted')
		assert.match(row.error.message, /Amp confirmed the runner turn stopped/)
		assert.equal(amp.calls[1]!.options!.continue, THREAD)
		assert.equal(claimDuringStop, null)
		assert.equal((await task(pool, next)).status, 'queued')
		assert.equal(row.attempts, 1, 'never re-run automatically')
	})

	test('leaves tasks with a fresh heartbeat alone', async () => {
		const id = await insertTask(pool, projectId)
		await pool.query(`UPDATE tasks SET status = 'running', claimed_by = 'alive', heartbeat_at = now() WHERE id = $1`, [id])
		assert.equal(await dispatcher(pool, new FakeAmp(async function* () {})).recoverStale(), 0)
		assert.equal((await task(pool, id)).status, 'running')
	})

	test('times out a run that does not finish', async () => {
		const id = await insertTask(pool, projectId)
		const amp = new FakeAmp(async function* (call) {
			yield system()
			if (call.options?.continue) {
				yield success('STOPPED')
				return
			}
			await untilAborted(call.signal!)
		})
		await dispatcher(pool, amp, config({}, { taskTimeoutMinutes: 0.003 })).runOnce()
		const row = await task(pool, id)
		assert.equal(row.status, 'failed')
		assert.equal(row.error.code, 'timeout')
		assert.match(amp.calls[1]!.prompt as string, /timed out/)
	})
})

describe('duplicate execution prevention', () => {
	test('concurrent dispatchers claim a task exactly once and run one task at a time', async () => {
		const a = await insertTask(pool, projectId)
		const b = await insertTask(pool, projectId, { idempotency_key: 'second' })
		const amp = new FakeAmp(async function* () {})
		const workers = Array.from({ length: 6 }, () => dispatcher(pool, amp))
		const claims = (await Promise.all(workers.map((w) => w.claim()))).filter(Boolean)
		assert.equal(claims.length, 1, 'only one active task across all dispatchers')
		assert.equal(claims[0].id, a, 'oldest task first')
		assert.equal((await task(pool, b)).status, 'queued')
		const claimed = (await pool.query(`SELECT count(*)::int AS n FROM task_events WHERE type = 'task.claimed'`)).rows[0].n
		assert.equal(claimed, 1)
	})

	test('the database rejects a second active task even if a claim query is bypassed', async () => {
		const a = await insertTask(pool, projectId)
		const b = await insertTask(pool, projectId, { idempotency_key: 'second' })
		await pool.query(`UPDATE tasks SET status = 'running' WHERE id = $1`, [a])
		await assert.rejects(pool.query(`UPDATE tasks SET status = 'running' WHERE id = $1`, [b]), /tasks_single_active_idx/)
	})
})

describe('cancellation', () => {
	test('cancelling aborts the run and holds the slot until the runner turn has stopped', async () => {
		const id = await insertTask(pool, projectId, { create_pull_request: true })
		const other = await insertTask(pool, projectId, { idempotency_key: 'next-task' })
		let aborted = false
		let claimDuringStop: unknown = 'not attempted'
		const amp = new FakeAmp(async function* (call) {
			if (call.options?.continue) {
				// The stop message: Amp answers only after the in-flight turn ended.
				assert.match(call.prompt as string, /cancelled\. Stop working now/)
				assert.equal((await task(pool, id)).stage, 'stopping_remote_turn')
				claimDuringStop = await dispatcher(pool, amp).claim()
				yield system()
				yield success('STOPPED')
				return
			}
			yield system()
			await pool.query(`UPDATE tasks SET status = 'cancelling' WHERE id = $1`, [id])
			await untilAborted(call.signal!, () => {
				aborted = true
			})
		})
		await dispatcher(pool, amp).runOnce()
		const row = await task(pool, id)
		assert.equal(aborted, true)
		assert.equal(amp.calls.length, 2)
		assert.equal(amp.calls[1]!.options!.continue, THREAD)
		assert.equal(claimDuringStop, null, 'no other task starts while the cancelled turn may still run')
		assert.deepEqual([row.status, row.pr_status, row.error.message], ['cancelled', 'skipped', 'cancelled by request'])
		assert.deepEqual((await eventTypes(pool, id)).slice(-3), ['amp.stop_requested', 'amp.remote_turn_stopped', 'task.cancelled'])
		assert.equal((await task(pool, other)).status, 'queued')
	})

	test('a cancelled task says so when the runner never confirmed the stop', async () => {
		const id = await insertTask(pool, projectId)
		const amp = new FakeAmp(async function* (call) {
			if (call.options?.continue) throw new Error('runner offline')
			yield system()
			await pool.query(`UPDATE tasks SET status = 'cancelling' WHERE id = $1`, [id])
			await untilAborted(call.signal!)
		})
		await dispatcher(pool, amp).runOnce()
		const row = await task(pool, id)
		assert.equal(row.status, 'cancelled')
		assert.match(row.error.message, /did not confirm/)
	})

	test('a task cancelled before Amp started needs no stop message', async () => {
		const id = await insertTask(pool, projectId)
		const amp = new FakeAmp(async function* (call) {
			await pool.query(`UPDATE tasks SET status = 'cancelling' WHERE id = $1`, [id])
			await untilAborted(call.signal!)
		})
		await dispatcher(pool, amp).runOnce()
		assert.equal((await task(pool, id)).status, 'cancelled')
		assert.equal(amp.calls.length, 1)
	})

	test('stop() during a run leaves the task claimed for adoption after restart', async () => {
		const id = await insertTask(pool, projectId)
		let d: any
		const amp = new FakeAmp(async function* (call) {
			yield system()
			d.stop()
			await untilAborted(call.signal!)
		})
		d = dispatcher(pool, amp)
		await d.runOnce()
		const row = await task(pool, id)
		assert.equal(row.status, 'running', 'not marked finished while the runner may still be working')
		assert.equal(row.claimed_by, d.deps.config.workerId)
		assert.equal(amp.calls.length, 1)
	})
})

describe('independent verification (verification_required projects)', () => {
	function committed(branch: string, sha = 'b'.repeat(40)): string {
		return depBlock({ outcome: 'changes_committed', branch, commit_sha: sha, tests: { command: 'all', passed: true, summary: 'all green' }, summary: 'Added a footer.' })
	}

	beforeEach(async () => {
		await pool.query(`UPDATE projects SET verification_required = true, test_commands = ARRAY['npm test']`)
	})

	test('the agent only commits; its success claim leaves the task verifying, not succeeded', async () => {
		const id = await insertTask(pool, projectId, { create_pull_request: true })
		const branch = `dep/task-${id}`
		const amp = new FakeAmp(async function* () {
			yield system()
			yield success(committed(branch))
		})
		await dispatcher(pool, amp).runOnce()

		const prompt = amp.calls[0]!.prompt as string
		assert.doesNotMatch(prompt, /git push -u/)
		assert.match(prompt, /Do not push: this workspace has no push access/)
		assert.match(prompt, /Never run `git push`/)
		assert.match(prompt, /"outcome": "changes_committed"/)
		assert.doesNotMatch(prompt, /reset --hard/)

		const row = await task(pool, id)
		assert.equal(row.status, 'verifying')
		assert.equal(row.stage, 'verification_pending')
		assert.equal(row.finished_at, null)
		assert.equal(row.commit_sha, 'b'.repeat(40))
		assert.equal(row.pr_status, 'not_requested', 'no pull request is requested on the agent\'s word')
		assert.equal(row.claimed_by, null)
		const v = (await pool.query('SELECT * FROM task_verifications WHERE task_id = $1', [id])).rows
		assert.equal(v.length, 1)
		assert.deepEqual(
			{ status: v[0].status, sha: v[0].commit_sha, branch: v[0].branch, repo: v[0].repository, hash: v[0].policy_hash },
			{ status: 'pending', sha: 'b'.repeat(40), branch, repo: 'acme/cookieonce', hash: null },
		)
		const types = await eventTypes(pool, id)
		assert.deepEqual(types.slice(-2), ['task.verifying', 'verification.requested'])
	})

	test('a verifying task holds the single active slot, so no other Amp run touches the workspace', async () => {
		const first = await insertTask(pool, projectId)
		await dispatcher(pool, new FakeAmp(async function* () {
			yield system()
			yield success(committed(`dep/task-${first}`))
		})).runOnce()
		await insertTask(pool, projectId)
		const amp = new FakeAmp(async function* () {
			yield system()
		})
		assert.equal(await dispatcher(pool, amp).runOnce(), false)
		assert.equal(amp.calls.length, 0)
	})

	test('rejects changes_pushed from a project that must not push, and changes_committed from one that pushes', async () => {
		const id = await insertTask(pool, projectId, { create_pull_request: true })
		await dispatcher(pool, new FakeAmp(async function* () {
			yield system()
			yield success(pushed(`dep/task-${id}`))
		})).runOnce()
		let row = await task(pool, id)
		assert.deepEqual([row.status, row.error.code, row.pr_status], ['failed', 'invalid_result', 'skipped'])

		await pool.query('UPDATE projects SET verification_required = false')
		const other = await insertTask(pool, projectId)
		await dispatcher(pool, new FakeAmp(async function* () {
			yield system()
			yield success(committed(`dep/task-${other}`))
		})).runOnce()
		row = await task(pool, other)
		assert.deepEqual([row.status, row.error.code], ['failed', 'invalid_result'])
		assert.equal((await pool.query('SELECT count(*)::int AS n FROM task_verifications')).rows[0].n, 0)
	})

	test('a commit on another branch or without a full SHA is never sent to verification', async () => {
		const id = await insertTask(pool, projectId)
		await dispatcher(pool, new FakeAmp(async function* () {
			yield system()
			yield success(committed('dep/task-someone-else'))
		})).runOnce()
		assert.equal((await task(pool, id)).error.code, 'invalid_result')
		assert.equal((await pool.query('SELECT count(*)::int AS n FROM task_verifications')).rows[0].n, 0)
	})

	test('follow-ups continue the local branch without pushing or resetting it', async () => {
		const root = await insertTask(pool, projectId)
		await dispatcher(pool, new FakeAmp(async function* () {
			yield system()
			yield success(committed(`dep/task-${root}`, 'c'.repeat(40)))
		})).runOnce()
		// Verification and publication finished.
		await pool.query(`UPDATE tasks SET status = 'succeeded' WHERE id = $1`, [root])
		await pool.query(`UPDATE task_verifications SET status = 'invalidated' WHERE task_id = $1`, [root])
		const follow = await insertTask(pool, projectId, { kind: 'continue', parent_task_id: root, agent_thread_id: (await task(pool, root)).agent_thread_id, prompt: 'Rename foo.' })
		const amp = new FakeAmp(async function* () {
			yield system()
			yield success(committed(`dep/task-${root}`, 'd'.repeat(40)))
		})
		await dispatcher(pool, amp).runOnce()
		const prompt = amp.calls[0]!.prompt as string
		assert.match(prompt, new RegExp(`If the local branch \`dep/task-${root}\` exists, check it out`))
		assert.match(prompt, /Never recreate or reset a branch/)
		assert.doesNotMatch(prompt, /git push -u/)
		const v = (await pool.query('SELECT commit_sha, branch FROM task_verifications WHERE task_id = $1', [follow])).rows
		assert.deepEqual(v, [{ commit_sha: 'd'.repeat(40), branch: `dep/task-${root}` }])
	})
})
