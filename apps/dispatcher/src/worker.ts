// The dispatcher loop: claim a queued task atomically, check policy, run it on the Amp runner,
// stream progress into task_events, and persist the final result.
//
// PostgreSQL is the source of truth. Redis only wakes the loop early; every wake-up (or poll timeout)
// re-reads the queue from PostgreSQL, so lost Redis messages and restarts never lose tasks.

import { writeFileSync } from 'node:fs'
import type { StreamMessage } from '@ampcode/sdk'
import type { Pool } from 'pg'
import { executeOptions, verifyThread, type AmpClient } from './amp.ts'
import type { Config } from './config.ts'
import { redact, type Logger } from './logger.ts'
import { render, type Templates } from './prompts.ts'
import { parseDepResult } from './result.ts'

interface TaskRow {
	id: string
	project_id: string
	kind: 'start' | 'continue'
	parent_task_id: string | null
	agent_thread_id: string | null
	title: string
	prompt: string
	mode: string
	create_pull_request: boolean
	attempts: number
	max_attempts: number
}

interface ProjectRow {
	slug: string
	repo_owner: string
	repo_name: string
	default_branch: string
	runner_id: string
	runner_dir: string
	test_command: string | null
	test_commands: string[]
	protected_paths: string[]
	agent_rules: string[]
	allowed_modes: string[]
	enabled: boolean
	/** Amp only commits; the DEP verifier tests the commit and the DEP publisher pushes it. */
	verification_required: boolean
}

type AbortReason = 'cancel' | 'lost' | 'timeout' | 'shutdown' | 'thread_mismatch'

interface Final {
	status: 'succeeded' | 'failed' | 'cancelled' | 'verifying'
	stage: string
	error?: { code: string; message: string } | undefined
	result?: Record<string, unknown> | undefined
	branch?: string | null | undefined
	commitSha?: string | null | undefined
	prStatus?: 'not_requested' | 'pending' | 'skipped' | undefined
}

export interface DispatcherDeps {
	pool: Pool
	amp: AmpClient
	config: Config
	templates: Templates
	log: Logger
	/** Resolves when new work may be available (Redis wake-up) or after `seconds`. */
	wait: (seconds: number) => Promise<void>
	aliveFile?: string
}

const THREAD_ID = /^T-[0-9a-f-]{36}$/
const MAX_REPORT_CHARS = 20000
const RETRY_BASE_SECONDS = 30

export class Dispatcher {
	private stopping = false
	private current: AbortController | null = null

	private readonly deps: DispatcherDeps

	constructor(deps: DispatcherDeps) {
		this.deps = deps
	}

	async run(): Promise<void> {
		const { log, config } = this.deps
		log.info('dispatcher started', { worker: config.workerId })
		while (!this.stopping) {
			this.touchAlive()
			try {
				await this.recoverStale()
				while (!this.stopping && (await this.runOnce())) {
					// keep draining the queue
				}
			} catch (error) {
				log.error('dispatcher loop error', { error: errorMessage(error) })
			}
			if (!this.stopping) await this.deps.wait(config.pollSeconds)
		}
		log.info('dispatcher stopped')
	}

	stop(): void {
		this.stopping = true
		this.current?.abort('shutdown' satisfies AbortReason)
	}

	/**
	 * Returns tasks whose dispatcher died to a safe state. A run that never reached Amp is requeued (or
	 * failed after max_attempts). A run that did reach Amp may still be working on the runner, so this
	 * dispatcher adopts it, keeps the active-task slot, and finishes it only after the stop handshake.
	 */
	async recoverStale(): Promise<number> {
		const { rows } = await this.deps.pool.query<{ id: string; next: string }>(
			`WITH stale AS (
				SELECT id, CASE
					WHEN amp_started_at IS NOT NULL THEN 'adopt'
					WHEN status = 'cancelling' THEN 'cancelled'
					WHEN attempts < max_attempts THEN 'queued'
					ELSE 'failed' END AS next
				FROM tasks
				WHERE status IN ('running', 'cancelling') AND heartbeat_at < now() - ($1::int * interval '1 millisecond')
				FOR UPDATE SKIP LOCKED
			)
			UPDATE tasks t SET
				status = CASE s.next WHEN 'adopt' THEN t.status ELSE s.next END,
				stage = CASE s.next WHEN 'adopt' THEN 'recovering' ELSE s.next END,
				claimed_by = CASE s.next WHEN 'adopt' THEN $2 END,
				heartbeat_at = CASE s.next WHEN 'adopt' THEN now() END,
				finished_at = CASE WHEN s.next IN ('cancelled', 'failed') THEN now() END,
				error = CASE WHEN s.next = 'failed' THEN $3::jsonb ELSE t.error END,
				pr_status = CASE WHEN s.next IN ('cancelled', 'failed') AND t.create_pull_request THEN 'skipped' ELSE t.pr_status END,
				updated_at = now()
			FROM stale s WHERE t.id = s.id
			RETURNING t.id, s.next`,
			[
				this.deps.config.staleAfterMs,
				this.deps.config.workerId,
				JSON.stringify({ code: 'dispatcher_interrupted', message: 'the dispatcher stopped before Amp started; retries exhausted' }),
			],
		)
		for (const row of rows) await this.event(row.id, 'task.recovered', { action: row.next, worker: this.deps.config.workerId })
		if (rows.length > 0) this.deps.log.warn('recovered stale tasks', { tasks: rows })
		for (const row of rows.filter((r) => r.next === 'adopt')) await this.finishInterrupted(row.id)
		return rows.length
	}

	private async finishInterrupted(taskId: string): Promise<void> {
		const { pool } = this.deps
		const task = (
			await pool.query<TaskRow & { status: string; amp_thread_id: string | null }>(
				`SELECT t.*, th.amp_thread_id FROM tasks t LEFT JOIN agent_threads th ON th.id = t.agent_thread_id WHERE t.id = $1`,
				[taskId],
			)
		).rows[0]!
		const project = (await pool.query<ProjectRow>('SELECT * FROM projects WHERE id = $1', [task.project_id])).rows[0]!
		const wasCancelling = task.status === 'cancelling'
		const stopped = task.amp_thread_id ? await this.stopRemoteTurn(task, project, task.amp_thread_id, wasCancelling ? 'cancelled' : 'interrupted') : false
		const note = stopped ? 'Amp confirmed the runner turn stopped' : 'the runner did not confirm that the Amp turn stopped; check the thread before starting new work'
		if (wasCancelling) {
			await this.finish(task, { status: 'cancelled', stage: 'cancelled', error: { code: 'cancelled', message: `cancelled by request; ${note}` }, ...prSkip(task) })
			return
		}
		await this.finish(task, {
			status: 'failed',
			stage: 'interrupted',
			error: {
				code: 'dispatcher_interrupted',
				message: `The dispatcher stopped while Amp was running (${note}). Review the thread and use continue_amp_thread instead of starting the task again.`,
			},
			...prSkip(task),
		})
	}

	/** Atomically moves the oldest queued task to running. Returns null when the queue is empty or a task is active. */
	async claim(): Promise<TaskRow | null> {
		try {
			const { rows } = await this.deps.pool.query<TaskRow>(
				`UPDATE tasks SET status = 'running', stage = 'claimed', attempts = attempts + 1, claimed_by = $1,
					heartbeat_at = now(), started_at = COALESCE(started_at, now()), updated_at = now()
				WHERE id = (
					SELECT id FROM tasks WHERE status = 'queued' AND available_at <= now()
					ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
				RETURNING id, project_id, kind, parent_task_id, agent_thread_id, title, prompt, mode,
					create_pull_request, attempts, max_attempts`,
				[this.deps.config.workerId],
			)
			const task = rows[0] ?? null
			if (task) await this.event(task.id, 'task.claimed', { worker: this.deps.config.workerId, attempt: task.attempts })
			return task
		} catch (error) {
			// tasks_single_active_idx: another task is running; wait for it to finish.
			if ((error as { code?: string }).code === '23505') return null
			throw error
		}
	}

	async runOnce(): Promise<boolean> {
		const task = await this.claim()
		if (!task) return false
		try {
			await this.process(task)
		} catch (error) {
			this.deps.log.error('task processing crashed', { task_id: task.id, error: errorMessage(error) })
			await this.finish(task, { status: 'failed', stage: 'failed', error: { code: 'dispatcher_error', message: errorMessage(error) } })
		}
		return true
	}

	private async process(task: TaskRow): Promise<void> {
		const { config, log, pool, amp } = this.deps
		const ctx = { task_id: task.id, kind: task.kind }
		const project = (await pool.query<ProjectRow>('SELECT * FROM projects WHERE id = $1', [task.project_id])).rows[0]
		if (!project) throw new Error('project not found')

		const violation = checkPolicy(config, project, task)
		if (violation) {
			log.warn('task rejected by policy', { ...ctx, violation })
			await this.finish(task, { status: 'failed', stage: 'rejected', error: { code: 'policy_violation', message: violation }, ...prSkip(task) })
			return
		}

		let expectedThreadId: string | undefined
		if (task.kind === 'continue') {
			const thread = (
				await pool.query<{ amp_thread_id: string; verified_at: Date | null }>(
					'SELECT amp_thread_id, verified_at FROM agent_threads WHERE id = $1',
					[task.agent_thread_id],
				)
			).rows[0]
			if (!thread?.verified_at) {
				await this.finish(task, { status: 'failed', stage: 'rejected', error: { code: 'thread_unverified', message: 'cannot continue an unverified thread' } })
				return
			}
			expectedThreadId = thread.amp_thread_id
		}

		const branch = `${config.policy.branchPrefix}${task.parent_task_id ?? task.id}`
		const vars = {
			task_id: task.parent_task_id ?? task.id,
			repository: `${project.repo_owner}/${project.repo_name}`,
			default_branch: project.default_branch,
			branch,
			test_instruction: testInstruction(project),
			project_rules: projectRules(project),
			...publishVars(project, branch, project.default_branch),
		}
		const prompt =
			task.kind === 'start'
				? render(this.deps.templates.task, { ...vars, title: task.title, prompt: task.prompt })
				: render(this.deps.templates.continue, { ...vars, message: task.prompt })

		const controller = new AbortController()
		this.current = controller
		const heartbeat = setInterval(() => void this.heartbeat(task, controller), config.heartbeatMs)
		const timeout = setTimeout(() => controller.abort('timeout' satisfies AbortReason), config.policy.taskTimeoutMinutes * 60_000)

		let threadId: string | null = null
		let threadRowId: string | null = task.agent_thread_id
		let result: Extract<StreamMessage, { type: 'result' }> | null = null
		let runError: unknown = null
		const progress = { turns: 0, tool_calls: 0, last_tool: null as string | null, last_activity_at: new Date().toISOString() }

		await this.stage(task, 'starting_amp')
		log.info('starting amp run', { ...ctx, runner_id: project.runner_id, mode: task.mode, continue: Boolean(expectedThreadId) })
		try {
			const run = executeOptions({
				prompt,
				mode: task.mode,
				runnerId: project.runner_id,
				runnerDir: project.runner_dir,
				visibility: config.visibility,
				title: `[DEP] ${task.title}`.slice(0, 200),
				labels: ['dep', `dep-${project.slug}`],
				...(expectedThreadId ? { continueThreadId: expectedThreadId } : {}),
				signal: controller.signal,
			})
			for await (const message of amp.execute(run)) {
				if (threadId === null) {
					threadId = message.session_id
					if (!THREAD_ID.test(threadId)) throw new Error('Amp reported an unexpected thread identifier format')
					if (expectedThreadId && threadId !== expectedThreadId) {
						controller.abort('thread_mismatch' satisfies AbortReason)
						break
					}
					threadRowId = await this.onAmpStarted(task, project, threadId, branch, prompt)
				}
				if (message.type === 'assistant') {
					progress.turns += 1
					progress.last_activity_at = new Date().toISOString()
					for (const block of message.message.content) {
						if (block.type === 'tool_use') {
							progress.tool_calls += 1
							progress.last_tool = block.name
							await this.event(task.id, 'amp.tool_use', { tool: block.name })
						} else if (block.text.trim()) {
							await this.event(task.id, 'amp.message', { text: redact(block.text).slice(0, 1000) })
						}
					}
					await pool.query(`UPDATE tasks SET progress = $2, stage = 'running', updated_at = now() WHERE id = $1`, [task.id, JSON.stringify(progress)])
				} else if (message.type === 'result') {
					result = message
				}
			}
		} catch (error) {
			runError = error
		} finally {
			clearInterval(heartbeat)
			clearTimeout(timeout)
			this.current = null
		}

		const reason = controller.signal.aborted ? (String(controller.signal.reason) as AbortReason) : null
		if (reason === 'lost') {
			log.warn('lost ownership of task; another worker recovered it', ctx)
			return
		}

		if (threadId && threadRowId && task.kind === 'start') await this.verify(task, threadRowId, threadId)
		if (threadRowId && result && !result.is_error) {
			await pool.query(`INSERT INTO agent_messages (agent_thread_id, task_id, role, content) VALUES ($1, $2, 'assistant', $3)`, [
				threadRowId,
				task.id,
				result.result.slice(0, MAX_REPORT_CHARS),
			])
		}

		const started = threadRowId !== null && threadId !== null
		if (reason === 'cancel' || reason === 'timeout') {
			// Aborting only stops this process's stream; the turn keeps running on the runner. Hold the
			// active-task slot until Amp confirms the turn ended, so the next task never shares the workspace.
			const stopped = started && threadId ? await this.stopRemoteTurn(task, project, threadId, reason === 'cancel' ? 'cancelled' : 'timed out') : true
			const note = stopped ? '' : '; the runner did not confirm that the Amp turn stopped, check the thread before starting new work'
			if (reason === 'cancel') {
				await this.finish(task, { status: 'cancelled', stage: 'cancelled', error: { code: 'cancelled', message: `cancelled by request${note}` }, ...prSkip(task) })
			} else {
				await this.finish(task, { status: 'failed', stage: 'timed_out', error: { code: 'timeout', message: `no result within ${config.policy.taskTimeoutMinutes} minutes${note}` }, ...prSkip(task) })
			}
		} else if (reason === 'thread_mismatch') {
			await this.finish(task, { status: 'failed', stage: 'failed', error: { code: 'thread_mismatch', message: `Amp continued ${threadId}, not ${expectedThreadId}` }, ...prSkip(task) })
		} else if (reason === 'shutdown' && !started) {
			await this.retryOrFail(task, { code: 'dispatcher_shutdown', message: 'dispatcher stopped before Amp started' })
		} else if (reason === 'shutdown') {
			// The turn may still be running on the runner. Leave the task claimed: once its heartbeat is
			// stale, the next dispatcher adopts it and runs the stop handshake (recoverStale).
			log.warn('shutting down during an Amp run; the task will be recovered after restart', ctx)
		} else if (result) {
			await this.finish(task, this.evaluate(task, project, branch, result))
		} else if (runError && !started) {
			await this.retryOrFail(task, { code: 'amp_start_failed', message: redact(errorMessage(runError)).slice(0, 2000) })
		} else {
			const message = runError ? redact(errorMessage(runError)).slice(0, 2000) : 'Amp ended without a result'
			await this.finish(task, { status: 'failed', stage: 'failed', error: { code: 'amp_error', message }, ...prSkip(task) })
		}
	}

	private evaluate(task: TaskRow, project: ProjectRow, branch: string, result: Extract<StreamMessage, { type: 'result' }>): Final {
		const base = { duration_ms: result.duration_ms, num_turns: result.num_turns }
		if (result.is_error) {
			return { status: 'failed', stage: 'failed', result: base, error: { code: 'amp_error', message: redact(result.error).slice(0, 2000) }, ...prSkip(task) }
		}
		const report = result.result.slice(0, MAX_REPORT_CHARS)
		const parsed = parseDepResult(result.result, branch)
		if (!parsed.ok) {
			return { status: 'failed', stage: 'failed', result: { ...base, report }, error: { code: 'invalid_result', message: parsed.error }, ...prSkip(task) }
		}
		const r = parsed.value
		const fields = { ...base, report, outcome: r.outcome, summary: r.summary, tests: r.tests }
		if (r.outcome === 'failed' || r.outcome === 'blocked') {
			return { status: 'failed', stage: r.outcome, result: fields, error: { code: `agent_${r.outcome}`, message: r.summary.slice(0, 2000) }, ...prSkip(task) }
		}
		const expected = project.verification_required ? 'changes_committed' : 'changes_pushed'
		const unexpected = project.verification_required ? 'changes_pushed' : 'changes_committed'
		if (r.outcome === unexpected) {
			return { status: 'failed', stage: 'failed', result: fields, error: { code: 'invalid_result', message: `this project expects ${expected}, not ${unexpected}` }, ...prSkip(task) }
		}
		if (r.outcome === 'changes_committed') {
			// The agent's own test report is kept for the reviewer but decides nothing: the task stays
			// 'verifying' until the DEP verifier has tested this exact commit and the publisher pushed it.
			return { status: 'verifying', stage: 'verification_pending', result: fields, branch: r.branch, commitSha: r.commit_sha }
		}
		let prStatus: Final['prStatus'] = 'not_requested'
		let prNote: string | null = null
		if (task.create_pull_request) {
			if (r.outcome !== 'changes_pushed') [prStatus, prNote] = ['skipped', 'no changes were pushed']
			else if (r.tests?.passed === false) [prStatus, prNote] = ['skipped', 'tests failed; no pull request for failing work']
			else prStatus = 'pending'
		}
		return { status: 'succeeded', stage: prStatus === 'pending' ? 'awaiting_pull_request' : 'done', result: { ...fields, pr_note: prNote }, branch: r.branch, commitSha: r.commit_sha, prStatus }
	}

	private async onAmpStarted(task: TaskRow, project: ProjectRow, threadId: string, branch: string, prompt: string): Promise<string> {
		const { pool } = this.deps
		let threadRowId = task.agent_thread_id
		if (task.kind === 'start') {
			const { rows } = await pool.query<{ id: string }>(
				`INSERT INTO agent_threads (project_id, amp_thread_id, runner_id, runner_dir, branch)
				VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (amp_thread_id) DO UPDATE SET updated_at = now() RETURNING id`,
				[task.project_id, threadId, project.runner_id, project.runner_dir, branch],
			)
			threadRowId = rows[0]!.id
		}
		await pool.query(`UPDATE tasks SET agent_thread_id = $2, amp_started_at = now(), stage = 'running', updated_at = now() WHERE id = $1`, [task.id, threadRowId])
		await pool.query(`INSERT INTO agent_messages (agent_thread_id, task_id, role, content) VALUES ($1, $2, 'user', $3)`, [threadRowId, task.id, prompt])
		await this.event(task.id, 'amp.started', { amp_thread_id: threadId })
		this.deps.log.info('amp thread started', { task_id: task.id, amp_thread_id: threadId })
		return threadRowId!
	}

	private async verify(task: TaskRow, threadRowId: string, threadId: string): Promise<void> {
		try {
			if (await verifyThread(this.deps.amp, threadId)) {
				await this.deps.pool.query('UPDATE agent_threads SET verified_at = now(), updated_at = now() WHERE id = $1', [threadRowId])
				await this.event(task.id, 'amp.thread_verified', { amp_thread_id: threadId })
				return
			}
			await this.event(task.id, 'amp.thread_unverified', { amp_thread_id: threadId, reason: 'thread document names a different thread' })
		} catch (error) {
			await this.event(task.id, 'amp.thread_unverified', { amp_thread_id: threadId, reason: redact(errorMessage(error)).slice(0, 500) })
		}
	}

	/**
	 * Sends a stop message to the thread. Amp queues it until the in-flight turn ends, so its result
	 * doubles as confirmation that the runner is no longer working in the workspace.
	 */
	private async stopRemoteTurn(task: TaskRow, project: ProjectRow, threadId: string, reason: string): Promise<boolean> {
		const { config, amp } = this.deps
		await this.stage(task, 'stopping_remote_turn')
		await this.event(task.id, 'amp.stop_requested', { amp_thread_id: threadId })
		const controller = new AbortController()
		this.current = controller
		const heartbeat = setInterval(() => void this.heartbeat(task, controller, false), config.heartbeatMs)
		const timeout = setTimeout(() => controller.abort('timeout' satisfies AbortReason), config.policy.taskTimeoutMinutes * 60_000)
		try {
			const run = executeOptions({
				prompt: render(this.deps.templates.stop, { reason }),
				mode: task.mode,
				runnerId: project.runner_id,
				runnerDir: project.runner_dir,
				visibility: config.visibility,
				title: '',
				labels: [],
				continueThreadId: threadId,
				signal: controller.signal,
			})
			for await (const message of amp.execute(run)) {
				if (message.type === 'result') {
					await this.event(task.id, 'amp.remote_turn_stopped', { amp_thread_id: threadId })
					return true
				}
			}
			return false
		} catch (error) {
			this.deps.log.warn('could not confirm that the remote turn stopped', { task_id: task.id, error: errorMessage(error) })
			return false
		} finally {
			clearInterval(heartbeat)
			clearTimeout(timeout)
			this.current = null
		}
	}

	private async heartbeat(task: TaskRow, controller: AbortController, abortOnCancel = true): Promise<void> {
		try {
			const { rows } = await this.deps.pool.query<{ status: string }>(
				`UPDATE tasks SET heartbeat_at = now() WHERE id = $1 AND claimed_by = $2 AND status IN ('running', 'cancelling') RETURNING status`,
				[task.id, this.deps.config.workerId],
			)
			this.touchAlive()
			if (rows.length === 0) controller.abort('lost' satisfies AbortReason)
			else if (abortOnCancel && rows[0]!.status === 'cancelling') controller.abort('cancel' satisfies AbortReason)
		} catch (error) {
			this.deps.log.warn('heartbeat failed', { task_id: task.id, error: errorMessage(error) })
		}
	}

	private async retryOrFail(task: TaskRow, error: { code: string; message: string }): Promise<void> {
		if (task.attempts >= task.max_attempts) {
			await this.finish(task, { status: 'failed', stage: 'failed', error, ...prSkip(task) })
			return
		}
		const delay = RETRY_BASE_SECONDS * 2 ** (task.attempts - 1)
		const { rowCount } = await this.deps.pool.query(
			`UPDATE tasks SET status = 'queued', stage = 'retry_scheduled', claimed_by = NULL, heartbeat_at = NULL,
				available_at = now() + ($3::int * interval '1 second'), error = $4, updated_at = now()
			WHERE id = $1 AND claimed_by = $2 AND status IN ('running', 'cancelling')`,
			[task.id, this.deps.config.workerId, delay, JSON.stringify(error)],
		)
		if (rowCount) await this.event(task.id, 'task.retry_scheduled', { ...error, attempt: task.attempts, delay_seconds: delay })
		this.deps.log.warn('task will be retried', { task_id: task.id, code: error.code, delay_seconds: delay })
	}

	/**
	 * Writes the final state, but only while this worker still owns the task. A task that moves to
	 * 'verifying' gets its verification request in the same statement, so it can never wait for a
	 * verification that does not exist.
	 */
	private async finish(task: TaskRow, final: Final): Promise<void> {
		const { rows } = await this.deps.pool.query<{ updated: string; verification_id: string | null }>(
			`WITH updated AS (
				UPDATE tasks SET status = $3, stage = $4, error = $5, result = COALESCE($6, result),
					branch = COALESCE($7, branch), commit_sha = COALESCE($8, commit_sha),
					pr_status = COALESCE($9, pr_status), claimed_by = NULL, heartbeat_at = NULL,
					finished_at = CASE WHEN $3 = 'verifying' THEN NULL ELSE now() END, updated_at = now()
				WHERE id = $1 AND claimed_by = $2 AND status IN ('running', 'cancelling')
				RETURNING id, project_id, status, branch, commit_sha
			), requested AS (
				INSERT INTO task_verifications (task_id, project_id, repository, branch, commit_sha)
				SELECT u.id, u.project_id, p.repo_owner || '/' || p.repo_name, u.branch, u.commit_sha
				FROM updated u JOIN projects p ON p.id = u.project_id WHERE u.status = 'verifying'
				RETURNING id
			)
			SELECT (SELECT count(*) FROM updated) AS updated, (SELECT id FROM requested) AS verification_id`,
			[
				task.id,
				this.deps.config.workerId,
				final.status,
				final.stage,
				final.error ? JSON.stringify(final.error) : null,
				final.result ? JSON.stringify(final.result) : null,
				final.branch ?? null,
				final.commitSha ?? null,
				final.prStatus ?? null,
			],
		)
		if (!Number(rows[0]?.updated)) {
			this.deps.log.warn('task finished after losing ownership; result not written', { task_id: task.id })
			return
		}
		await this.event(task.id, `task.${final.status}`, { stage: final.stage, ...(final.error ? { error: final.error } : {}) })
		const verificationId = rows[0]?.verification_id
		if (verificationId) {
			await this.event(task.id, 'verification.requested', { verification_id: verificationId, commit_sha: final.commitSha, project_id: task.project_id })
		}
		this.deps.log.info('task finished', { task_id: task.id, status: final.status, stage: final.stage, code: final.error?.code })
	}

	private async stage(task: TaskRow, stage: string): Promise<void> {
		await this.deps.pool.query('UPDATE tasks SET stage = $2, updated_at = now() WHERE id = $1', [task.id, stage])
	}

	private async event(taskId: string, type: string, data: Record<string, unknown>): Promise<void> {
		await this.deps.pool.query('INSERT INTO task_events (task_id, type, data) VALUES ($1, $2, $3)', [taskId, type, JSON.stringify(data)])
	}

	private touchAlive(): void {
		if (!this.deps.aliveFile) return
		try {
			writeFileSync(this.deps.aliveFile, new Date().toISOString())
		} catch {
			// liveness is best effort
		}
	}
}

export function checkPolicy(config: Config, project: ProjectRow, task: TaskRow): string | null {
	const { policy } = config
	if (!project.enabled) return `project ${project.slug} is disabled`
	const runner = policy.allowedRunners.find((r) => r.runnerId === project.runner_id)
	if (!runner) return `runner ${project.runner_id} is not allowed by the execution policy`
	if (!runner.runnerDirs.includes(project.runner_dir)) return `directory ${project.runner_dir} is not allowed for runner ${project.runner_id}`
	if (!policy.allowedModes.includes(task.mode) || !project.allowed_modes.includes(task.mode)) return `mode ${task.mode} is not allowed`
	if (task.prompt.length > policy.maxPromptChars) return `prompt exceeds ${policy.maxPromptChars} characters`
	return null
}

export function testInstruction(project: Pick<ProjectRow, 'test_command' | 'test_commands'>): string {
	if (project.test_commands.length > 0) {
		const steps = project.test_commands.map((c, i) => `   ${i + 1}. \`${c}\``).join('\n')
		return `run each of these checks from the repository root, in order, and report the result of each (stop at the first failure you cannot fix):\n${steps}`
	}
	if (project.test_command) return `run \`${project.test_command}\``
	return "find and run the project's test suite (check package.json, Makefile, pyproject.toml, or the README)"
}

/** Advisory rules for the prompt. Protected paths are also enforced when DEP opens a pull request. */
export function projectRules(project: Pick<ProjectRow, 'protected_paths' | 'agent_rules'>): string {
	const lines = project.agent_rules.map((rule) => `- ${rule}`)
	if (project.protected_paths.length > 0) {
		lines.push(
			`- Do not modify these protected paths (a trailing / means the whole directory): ${project.protected_paths.map((p) => `\`${p}\``).join(', ')}. ` +
				'If the task cannot be done without changing one, stop and report the outcome blocked. DEP refuses to open a pull request for a branch that changes them.',
		)
	}
	return lines.length > 0 ? lines.join('\n') : '- None beyond the rules above.'
}

/** Prompt wording for how the agent hands over its work: push itself, or only commit for the verifier. */
export function publishVars(project: Pick<ProjectRow, 'verification_required'>, branch: string, defaultBranch: string): Record<string, string> {
	if (project.verification_required) {
		return {
			commit_step: `If you changed files, commit them on \`${branch}\` with a descriptive message. Do not push: this workspace has no push access, and DEP tests your commit independently and publishes it.`,
			push_rule: `Never run \`git push\`, and never move \`${branch}\` to a commit you did not make in this task.`,
			changes_outcome: 'changes_committed',
		}
	}
	return {
		commit_step: `If you changed files, commit them with a descriptive message and run \`git push -u origin ${branch}\`.`,
		push_rule: `Push only the branch \`${branch}\`. Never push to \`${defaultBranch}\` or any other branch.`,
		changes_outcome: 'changes_pushed',
	}
}

/** A requested pull request is skipped when the task did not succeed; the reason is in `error`. */
function prSkip(task: TaskRow): Pick<Final, 'prStatus'> {
	return task.create_pull_request ? { prStatus: 'skipped' } : {}
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error)
}
