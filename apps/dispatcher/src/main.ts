import pg from 'pg'
import { createClient } from 'redis'
import { sdkClient } from './amp.ts'
import { ConfigError, loadConfig } from './config.ts'
import { createLogger } from './logger.ts'
import { loadTemplates } from './prompts.ts'
import { Dispatcher } from './worker.ts'

const log = createLogger('dep.dispatcher')

async function main(): Promise<void> {
	const config = loadConfig()
	const templates = loadTemplates(config.promptsDir)
	const pool = new pg.Pool({ connectionString: config.databaseUrl, max: 4 })
	await pool.query('SELECT 1 FROM schema_migrations LIMIT 1')

	// A dedicated connection for the blocking BRPOP wake-up.
	const redis = createClient({ url: config.redisUrl })
	redis.on('error', (error: Error) => log.warn('redis error', { error: error.message }))
	await redis.connect()

	const wait = async (seconds: number): Promise<void> => {
		try {
			await redis.brPop(config.queueKey, seconds)
		} catch {
			// Redis down: fall back to plain polling of PostgreSQL.
			await new Promise((resolve) => setTimeout(resolve, seconds * 1000))
		}
	}

	const dispatcher = new Dispatcher({ pool, amp: sdkClient, config, templates, log, wait, aliveFile: process.env.DEP_ALIVE_FILE ?? '/tmp/dep-dispatcher-alive' })
	for (const signal of ['SIGTERM', 'SIGINT'] as const) {
		process.once(signal, () => {
			log.info('shutdown requested', { signal })
			dispatcher.stop()
		})
	}
	await dispatcher.run()
	redis.destroy()
	await pool.end()
}

main().catch((error: unknown) => {
	log.error(error instanceof ConfigError ? error.message : 'dispatcher failed to start', {
		error: error instanceof Error ? error.message : String(error),
	})
	process.exit(1)
})
