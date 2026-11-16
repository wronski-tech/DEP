import { readFileSync } from 'node:fs'
import path from 'node:path'

export interface Templates {
	task: string
	continue: string
	stop: string
}

export function loadTemplates(dir: string): Templates {
	return {
		task: readFileSync(path.join(dir, 'task.md'), 'utf8'),
		continue: readFileSync(path.join(dir, 'continue.md'), 'utf8'),
		stop: readFileSync(path.join(dir, 'stop.md'), 'utf8'),
	}
}

/** Replaces {{name}} placeholders; an unknown placeholder is a bug, so it throws. */
export function render(template: string, vars: Record<string, string>): string {
	return template.replace(/\{\{(\w+)\}\}/g, (_m, name: string) => {
		const value = vars[name]
		if (value === undefined) throw new Error(`prompt template uses unknown placeholder {{${name}}}`)
		return value
	})
}
