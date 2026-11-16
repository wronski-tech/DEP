// The only module that talks to Amp, through the official @ampcode/sdk.
//
// Facts this relies on, verified against SDK 0.1.0-20261112185908-g97703e7 and a real runner:
// - execute() with executor "runner" + runnerId (+ runnerDir for new threads) runs the agent on the runner.
// - Threads created by execute() are archived when it finishes unless noArchiveAfterExecute is set, and
//   archived threads cannot be continued, so every run sets it.
// - Stream messages carry `session_id`. DEP treats it as a thread ID only after threads.markdown()
//   returns a document whose front matter names the same threadId (see verifyThread).

import { execute, threads, type ExecuteOptions, type StreamMessage } from '@ampcode/sdk'

export interface AmpClient {
	execute(options: ExecuteOptions): AsyncIterable<StreamMessage>
	threadMarkdown(threadId: string): Promise<string>
}

export const sdkClient: AmpClient = {
	execute,
	threadMarkdown: (threadId) => threads.markdown({ threadId }),
}

export interface AmpRun {
	prompt: string
	mode: string
	runnerId: string
	runnerDir: string
	visibility: 'private' | 'workspace'
	title: string
	labels: string[]
	/** Amp thread ID to continue; omitted for a new thread. */
	continueThreadId?: string
	signal: AbortSignal
}

export function executeOptions(run: AmpRun): ExecuteOptions {
	const common = {
		executor: 'runner' as const,
		runnerId: run.runnerId,
		mode: run.mode,
		noArchiveAfterExecute: true,
	}
	if (run.continueThreadId) {
		// The SDK ignores runnerDir and rejects title when continuing: the thread keeps its directory.
		return { prompt: run.prompt, signal: run.signal, options: { ...common, continue: run.continueThreadId } }
	}
	return {
		prompt: run.prompt,
		signal: run.signal,
		options: { ...common, runnerDir: run.runnerDir, visibility: run.visibility, title: run.title, labels: run.labels },
	}
}

/** True when Amp confirms that `threadId` names an existing thread. */
export async function verifyThread(amp: AmpClient, threadId: string): Promise<boolean> {
	const markdown = await amp.threadMarkdown(threadId)
	const frontMatter = /^---\n([\s\S]*?)\n---/.exec(markdown)?.[1] ?? ''
	return /^threadId:\s*(\S+)\s*$/m.exec(frontMatter)?.[1] === threadId
}
