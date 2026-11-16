// Configuration, validated at startup. Throws one error listing every problem.

import { readFileSync } from 'node:fs'
import { hostname } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..')
const MODES = ['low', 'medium', 'high', 'ultra'] as const

export interface ExecutionPolicy {
	allowedRunners: { runnerId: string; runnerDirs: string[] }[]
	allowedModes: string[]
	maxPromptChars: number
	taskTimeoutMinutes: number
	branchPrefix: string
}

export interface Config {
	databaseUrl: string
	redisUrl: string
	queueKey: string
	workerId: string
	defaultMode: string
	visibility: 'private' | 'workspace'
	promptsDir: string
	policy: ExecutionPolicy
	pollSeconds: number
	heartbeatMs: number
	staleAfterMs: number
}

export class ConfigError extends Error {}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
	const problems: string[] = []
	const required = (name: string): string => {
		const value = env[name]
		if (!value) problems.push(`${name} is required`)
		return value ?? ''
	}

	const databaseUrl = required('DATABASE_URL')
	const redisUrl = required('REDIS_URL')
	// The Amp CLI reads AMP_API_KEY itself; the dispatcher only checks that it is present. Running in an
	// environment that is already signed in to Amp (an Amp orb, or `amp login`) needs an explicit opt-in.
	if (!env.AMP_API_KEY && env.DEP_ALLOW_AMBIENT_AMP_AUTH !== 'true') {
		problems.push('AMP_API_KEY is required (or DEP_ALLOW_AMBIENT_AMP_AUTH=true for local development)')
	}

	const defaultMode = env.DEP_AMP_DEFAULT_MODE ?? 'medium'
	if (!(MODES as readonly string[]).includes(defaultMode)) problems.push(`DEP_AMP_DEFAULT_MODE must be one of ${MODES.join(', ')}`)

	const visibility = env.DEP_AMP_VISIBILITY ?? 'private'
	if (visibility !== 'private' && visibility !== 'workspace') problems.push('DEP_AMP_VISIBILITY must be private or workspace')

	const policyFile = env.DEP_EXECUTION_POLICY_FILE ?? path.join(REPO_ROOT, 'config', 'execution-policy.json')
	let policy: ExecutionPolicy | undefined
	try {
		policy = parsePolicy(JSON.parse(readFileSync(policyFile, 'utf8')))
	} catch (error) {
		problems.push(`execution policy ${policyFile}: ${error instanceof Error ? error.message : String(error)}`)
	}

	const number = (name: string, fallback: number): number => {
		const value = Number(env[name] ?? fallback)
		if (!Number.isFinite(value) || value <= 0) problems.push(`${name} must be a positive number`)
		return value
	}
	const pollSeconds = number('DEP_POLL_SECONDS', 5)
	const heartbeatMs = number('DEP_HEARTBEAT_MS', 5000)
	const staleAfterMs = number('DEP_STALE_AFTER_MS', 60000)
	if (staleAfterMs < heartbeatMs * 3) problems.push('DEP_STALE_AFTER_MS must be at least 3 heartbeats')

	if (problems.length > 0 || !policy) throw new ConfigError(`invalid configuration:\n- ${problems.join('\n- ')}`)

	return {
		databaseUrl,
		redisUrl,
		queueKey: env.DEP_QUEUE_KEY ?? 'dep:tasks:queue',
		workerId: env.DEP_WORKER_ID ?? `${hostname()}-${process.pid}`,
		defaultMode,
		visibility: visibility as Config['visibility'],
		promptsDir: env.DEP_PROMPTS_DIR ?? path.join(REPO_ROOT, 'prompts'),
		policy,
		pollSeconds,
		heartbeatMs,
		staleAfterMs,
	}
}

function parsePolicy(raw: unknown): ExecutionPolicy {
	const p = raw as Partial<ExecutionPolicy>
	if (!Array.isArray(p.allowedRunners) || p.allowedRunners.length === 0) throw new Error('allowedRunners must be a non-empty array')
	for (const r of p.allowedRunners) {
		if (typeof r.runnerId !== 'string' || !Array.isArray(r.runnerDirs) || !r.runnerDirs.every((d) => typeof d === 'string' && d.startsWith('/'))) {
			throw new Error('each allowed runner needs a runnerId and absolute runnerDirs')
		}
	}
	if (!Array.isArray(p.allowedModes) || !p.allowedModes.every((m) => (MODES as readonly string[]).includes(m))) {
		throw new Error(`allowedModes must contain only ${MODES.join(', ')}`)
	}
	if (typeof p.maxPromptChars !== 'number' || p.maxPromptChars <= 0) throw new Error('maxPromptChars must be positive')
	if (typeof p.taskTimeoutMinutes !== 'number' || p.taskTimeoutMinutes <= 0) throw new Error('taskTimeoutMinutes must be positive')
	if (typeof p.branchPrefix !== 'string' || !/^[a-z0-9/-]+$/.test(p.branchPrefix)) throw new Error('branchPrefix is invalid')
	return p as ExecutionPolicy
}
