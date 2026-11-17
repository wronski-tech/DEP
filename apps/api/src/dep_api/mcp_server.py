"""MCP tool definitions. Each tool validates its input and delegates to TaskService."""

import uuid
from collections.abc import Coroutine
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from dep_api.tasks import TaskError, TaskService

Mode = Literal["low", "medium", "high", "ultra"]
ProjectSlug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$", description="Project slug from list_projects")]
TaskId = Annotated[uuid.UUID, Field(description="task_id returned by start_amp_task or continue_amp_thread")]
ThreadId = Annotated[str, Field(pattern=r"^T-[0-9a-f-]{36}$", description="Amp thread ID from get_task_status")]
IdempotencyKey = Annotated[
    str | None,
    Field(
        pattern=r"^[A-Za-z0-9._:-]{8,128}$",
        description="Optional. Reusing a key returns the existing task instead of starting a new run. "
        "When omitted, a key is derived from the request, so an identical request returns the earlier task.",
    ),
]

INSTRUCTIONS = """\
DEP runs Amp, an autonomous coding agent, on a remote runner against registered projects.
Start work with start_amp_task, then poll get_task_status until the status is succeeded, failed,
or cancelled, and read get_task_result. For projects with verification_required, Amp only commits;
the task stays 'verifying' while DEP tests the exact commit in a sandbox and publishes it, and
get_task_verification shows the recorded check results. Review the result independently; send follow-ups or review
findings to the same Amp thread with continue_amp_thread. DEP never merges to main or deploys.
"""


def build_mcp(service: TaskService) -> MCPServer:
    mcp = MCPServer("dep", title="Dev Engineering Platform", instructions=INSTRUCTIONS, version="0.1.0")

    async def call(coro: Coroutine[Any, Any, dict[str, Any]]) -> dict[str, Any]:
        try:
            return await coro
        except TaskError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(description="List enabled projects that Amp tasks can target.")
    async def list_projects() -> dict[str, Any]:
        return {"projects": await service.list_projects()}

    @mcp.tool(
        description="Queue an Amp task on a project. Returns task_id and the initial status immediately; "
        "Amp works on a branch dep/task-<task_id>. With create_pull_request, DEP opens a pull request after "
        "verifying the pushed branch and the test result."
    )
    async def start_amp_task(
        project: ProjectSlug,
        title: Annotated[str, Field(min_length=3, max_length=200)],
        prompt: Annotated[str, Field(min_length=10, max_length=20000, description="What Amp should do")],
        mode: Annotated[Mode | None, Field(description="Amp agent mode; defaults to the platform default")] = None,
        create_pull_request: bool = False,
        idempotency_key: IdempotencyKey = None,
    ) -> dict[str, Any]:
        return await call(
            service.start_task(
                project=project,
                title=title.strip(),
                prompt=prompt,
                mode=mode,
                create_pull_request=create_pull_request,
                idempotency_key=idempotency_key,
            )
        )

    @mcp.tool(description="Status, stage, progress, and Amp thread reference of a task.")
    async def get_task_status(task_id: TaskId) -> dict[str, Any]:
        return await call(service.get_status(task_id))

    @mcp.tool(
        description="Final report, test results, branch, commit SHA, pull request URL, and errors of a task. "
        "`final` is false while the task is still queued or running."
    )
    async def get_task_result(task_id: TaskId) -> dict[str, Any]:
        return await call(service.get_result(task_id))

    @mcp.tool(
        description="Send a follow-up message (for example review findings) to an existing Amp thread. "
        "Queues a new task that continues the same thread and branch; returns its task_id."
    )
    async def continue_amp_thread(
        thread_id: ThreadId,
        message: Annotated[str, Field(min_length=3, max_length=20000)],
        mode: Annotated[Mode | None, Field(description="Defaults to the thread's previous mode")] = None,
        create_pull_request: bool = False,
        idempotency_key: IdempotencyKey = None,
    ) -> dict[str, Any]:
        return await call(
            service.continue_thread(
                thread_id=thread_id,
                message=message,
                mode=mode,
                create_pull_request=create_pull_request,
                idempotency_key=idempotency_key,
            )
        )

    @mcp.tool(
        description="Independent verification of a task's commit: status, the exact commit and policy hash, and the "
        "recorded result of every configured check (exit code, timeout, output tail), plus whether the verified "
        "commit was published to the fork. Read-only: verification results are set only by the DEP verifier."
    )
    async def get_task_verification(task_id: TaskId) -> dict[str, Any]:
        return await call(service.get_verification(task_id))

    @mcp.tool(description="Execution history of a task, oldest first. Page with after_seq.")
    async def list_task_events(
        task_id: TaskId,
        after_seq: Annotated[int, Field(ge=0)] = 0,
        limit: Annotated[int, Field(ge=1, le=500)] = 100,
    ) -> dict[str, Any]:
        return await call(service.list_events(task_id, after_seq, limit))

    @mcp.tool(
        description="Cancel a queued, running or verifying task. A queued or verifying task is cancelled at once "
        "(a verifying task's open verification is invalidated and nothing more is published). A running task becomes "
        "'cancelling': DEP stops following the run and asks Amp to stop, and marks it 'cancelled' once the runner "
        "confirms the turn ended (that can take as long as the command Amp is running)."
    )
    async def cancel_amp_task(task_id: TaskId) -> dict[str, Any]:
        return await call(service.cancel(task_id))

    return mcp
