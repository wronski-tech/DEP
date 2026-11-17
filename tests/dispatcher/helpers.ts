// Shared fixtures for dispatcher tests: a dedicated PostgreSQL database with the real migration,
// and a scripted fake of the Amp SDK. Requires docker-compose.dev.yml (or DEP_TEST_* URLs).

import { readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import type { ExecuteOptions, StreamMessage } from '@ampcode/sdk' // type-only: erased at runtime
import type { AmpClient } from '../../apps/dispatcher/src/amp.ts'
import type { Config } from '../../apps/dispatcher/src/config.ts'
import { createLogger } from '../../apps/dispatcher/src/logger.ts'
import { loadTemplates } from '../../apps/dispatcher/src/prompts.ts'
import { Dispatcher } from '../../apps/dispatcher/src/worker.ts'

// Resolve runtime dependencies from the dispatcher package.
const require = createRequire(new URL('../../apps/dispatcher/package.json', import.meta.url))
export const pg = require('pg')
export const { createClient } = require('redis')

const root = new URL('../../', import.meta.url)
const ADMIN_URL = process.env.DEP_TEST_DATABASE_URL ?? 'postgresql://dep:dep@127.0.0.1:55432/dep'
export const REDIS_URL = process.env.DEP_TEST_REDIS_URL ?? 'redis://127.0.0.1:56379/0'
const TEST_DB = 'dep_dispatcher_test'
export const TEST_DATABASE_URL = ADMIN_URL.replace(/\/[^/]+$/, `/${TEST_DB}`)

export const RUNNER_ID = 'dep-cookieonce-cx23'
export const RUNNER_DIR = '/srv/amp-workspaces/cookieonce'

export async function createDatabase(): Promise<any> {
	const admin = new pg.Client({ connectionString: ADMIN_URL })
	await admin.connect()
	await admin.query(`DROP DATABASE IF EXISTS ${TEST_DB} WITH (FORCE)`)
	await admin.query(`CREATE DATABASE ${TEST_DB}`)
	await admin.end()
	const pool = new pg.Pool({ connectionString: TEST_DATABASE_URL, max: 8 })
	const migrations = new URL('database/migrations/', root)
	for (const file of readdirSync(migrations).filter((f) => f.endsWith('.sql')).sort()) {
		await pool.query(readFileSync(new URL(file, migrations), 'utf8'))
	}
	await pool.query('CREATE TABLE schema_migrations (name text PRIMARY KEY)')
	return pool
}

export async function resetData(pool: any): Promise<string> {
	await pool.query('TRUNCATE projects, tasks, agent_threads CASCADE')
	const { rows } = await pool.query(
		`INSERT INTO projects (slug, name, repo_owner, repo_name, runner_id, runner_dir, test_command)
		VALUES ('cookieonce', 'CookieOnce', 'acme', 'cookieonce', $1, $2, 'npm test') RETURNING id`,
		[RUNNER_ID, RUNNER_DIR],
	)
	return rows[0].id
}

export async function insertTask(pool: any, projectId: string, fields: Record<string, unknown> = {}): Promise<string> {
	const values = {
		kind: 'start',
		title: 'Add a footer',
		prompt: 'Add a footer with the copyright year.',
		mode: 'low',
		create_pull_request: false,
		idempotency_key: crypto.randomUUID(),
		...fields,
	}
	const cols = Object.keys(values)
	const { rows } = await pool.query(
		`INSERT INTO tasks (project_id, ${cols.join(', ')}) VALUES ($1, ${cols.map((_, i) => `$${i + 2}`).join(', ')}) RETURNING id`,
		[projectId, ...Object.values(values)],
	)
	return rows[0].id
}

export async function task(pool: any, id: string): Promise<any> {
	return (await pool.query('SELECT * FROM tasks WHERE id = $1', [id])).rows[0]
}

export async function eventTypes(pool: any, id: string): Promise<string[]> {
	return (await pool.query('SELECT type FROM task_events WHERE task_id = $1 ORDER BY seq', [id])).rows.map((r: any) => r.type)
}

export function config(overrides: Partial<Config> = {}, policy: Partial<Config['policy']> = {}): Config {
	return {
		databaseUrl: TEST_DATABASE_URL,
		redisUrl: REDIS_URL,
		queueKey: 'dep:test:dispatcher',
		workerId: `test-${crypto.randomUUID().slice(0, 8)}`,
		defaultMode: 'medium',
		visibility: 'private',
		promptsDir: new URL('prompts', root).pathname,
		pollSeconds: 1,
		heartbeatMs: 50,
		staleAfterMs: 1000,
		policy: {
			allowedRunners: [{ runnerId: RUNNER_ID, runnerDirs: [RUNNER_DIR] }],
			allowedModes: ['low', 'medium', 'high', 'ultra'],
			maxPromptChars: 20000,
			taskTimeoutMinutes: 5,
			branchPrefix: 'dep/task-',
			...policy,
		},
		...overrides,
	}
}

export const THREAD = 'T-0198c0de-0000-7000-8000-000000000001'

type Script = (call: ExecuteOptions) => AsyncIterable<StreamMessage>

/** A stand-in for the Amp SDK that records calls and plays back scripted stream messages. */
export class FakeAmp implements AmpClient {
	calls: ExecuteOptions[] = []
	markdownFor: (threadId: string) => string = (id) => `---\ntitle: x\nthreadId: ${id}\n---\n\n# x\n`
	script: Script
	constructor(script: Script) {
		this.script = script
	}
	execute(options: ExecuteOptions): AsyncIterable<StreamMessage> {
		this.calls.push(options)
		return this.script(options)
	}
	async threadMarkdown(threadId: string): Promise<string> {
		return this.markdownFor(threadId)
	}
}

/** Rejects like the SDK does once the run's AbortSignal fires (immediately if it already has). */
export function untilAborted(signal: AbortSignal, onAbort: () => void = () => {}): Promise<never> {
	return new Promise((_, reject) => {
		const fail = () => {
			onAbort()
			reject(new Error('Amp CLI process was aborted'))
		}
		if (signal.aborted) fail()
		else signal.addEventListener('abort', fail, { once: true })
	})
}

export function system(threadId = THREAD): StreamMessage {
	return { type: 'system', subtype: 'init', session_id: threadId, cwd: '/', tools: [], mcp_servers: [] }
}

export function assistantTool(name: string, threadId = THREAD): StreamMessage {
	return {
		type: 'assistant',
		session_id: threadId,
		parent_tool_use_id: null,
		message: {
			id: 'm',
			type: 'message',
			role: 'assistant',
			model: 'x',
			content: [{ type: 'tool_use', id: 't', name, input: { cmd: 'echo sgamp_secret' } }],
			stop_reason: 'tool_use',
			stop_sequence: null,
		},
	}
}

export function success(text: string, threadId = THREAD): StreamMessage {
	return { type: 'result', subtype: 'success', is_error: false, result: text, session_id: threadId, duration_ms: 1200, num_turns: 3 }
}

export function depBlock(fields: Record<string, unknown>): string {
	return `All done.\n\n<dep-result>\n${JSON.stringify(fields)}\n</dep-result>`
}

export function pushed(branch: string, passed = true): string {
	return depBlock({
		outcome: 'changes_pushed',
		branch,
		commit_sha: 'a'.repeat(40),
		tests: { command: 'npm test', passed, summary: passed ? '12 passed' : '1 failed' },
		summary: 'Added a footer.',
	})
}

export function dispatcher(pool: any, amp: AmpClient, cfg: Config = config(), wait: (s: number) => Promise<void> = async () => {}): Dispatcher {
	const lines: string[] = []
	const d = new Dispatcher({ pool, amp, config: cfg, templates: loadTemplates(cfg.promptsDir), log: createLogger('test', (l) => lines.push(l)), wait })
	;(d as any).logLines = lines
	return d
}
