// Structured JSON logs on stdout. Secrets are never passed in, and known token shapes are redacted anyway.

const SECRET_PATTERN = /(sgamp_[A-Za-z0-9_-]+|gh[pousr]_[A-Za-z0-9]+|Bearer\s+\S+|postgres(?:ql)?:\/\/[^\s"]+|redis:\/\/[^\s"]+)/g

export function redact(text: string): string {
	return text.replace(SECRET_PATTERN, '[REDACTED]')
}

type Level = 'debug' | 'info' | 'warn' | 'error'

export interface Logger {
	debug(msg: string, ctx?: Record<string, unknown>): void
	info(msg: string, ctx?: Record<string, unknown>): void
	warn(msg: string, ctx?: Record<string, unknown>): void
	error(msg: string, ctx?: Record<string, unknown>): void
}

export function createLogger(name: string, write: (line: string) => void = (l) => process.stdout.write(l + '\n')): Logger {
	const log = (level: Level, msg: string, ctx: Record<string, unknown> = {}) => {
		const entry = { ts: new Date().toISOString(), level, logger: name, msg, ...ctx }
		write(redact(JSON.stringify(entry, (_k, v: unknown) => (v instanceof Error ? v.message : v))))
	}
	return {
		debug: (msg, ctx) => log('debug', msg, ctx),
		info: (msg, ctx) => log('info', msg, ctx),
		warn: (msg, ctx) => log('warn', msg, ctx),
		error: (msg, ctx) => log('error', msg, ctx),
	}
}
