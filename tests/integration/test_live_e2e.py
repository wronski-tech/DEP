"""Live end-to-end tests: real DEP API, real dispatcher, real Amp SDK, real Amp runner, real git remote.

Skipped unless DEP_IT_MCP_URL is set. These start real Amp threads (billed usage). Configure:

  DEP_IT_MCP_URL     e.g. https://dep.lab.wronski.tech/mcp or http://127.0.0.1:8765/mcp
  DEP_IT_TOKEN       bearer token of that API
  DEP_IT_GIT_REMOTE  git URL or path of the project's origin, to verify pushed branches with ls-remote
  DEP_IT_PROJECT     project slug (required). The prompts below target the small Node fixture repository
                     described in docs/status.md, not Photonics; see docs/pilot-photonics.md for the
                     Photonics acceptance tasks.
  DEP_IT_MODE        Amp mode (default low)
  DEP_IT_CREATE_PR   "true" to also require a GitHub pull request (needs the GitHub App configured)

Run: cd apps/api && uv run pytest ../../tests/integration -v -s
"""

import os
import subprocess
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

URL = os.environ.get("DEP_IT_MCP_URL")
TOKEN = os.environ.get("DEP_IT_TOKEN", "")
REMOTE = os.environ.get("DEP_IT_GIT_REMOTE")
PROJECT = os.environ.get("DEP_IT_PROJECT", "")
MODE = os.environ.get("DEP_IT_MODE", "low")
CREATE_PR = os.environ.get("DEP_IT_CREATE_PR") == "true"
RUN = uuid.uuid4().hex[:8]

pytestmark = [pytest.mark.anyio,
              pytest.mark.skipif(not URL or not PROJECT, reason="DEP_IT_MCP_URL and DEP_IT_PROJECT not set")]
state: dict[str, Any] = {}


@pytest.fixture(scope="module")
def anyio_backend() -> str:
    return "asyncio"


@asynccontextmanager
async def client() -> AsyncIterator[Client]:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"}, timeout=60)
    async with Client(streamable_http_client(str(URL), http_client=http)) as c:
        yield c


async def call(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    async with client() as c:
        result = await c.call_tool(tool, args)
    assert not result.is_error, result.content
    assert result.structured_content is not None
    return result.structured_content


async def wait_for(task_id: str, done: Any, timeout: float = 1200) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        status = await call("get_task_status", {"task_id": task_id})
        if done(status):
            return status
        assert time.monotonic() < deadline, f"timed out waiting; last status {status}"
        time.sleep(5)


def remote_head(branch: str) -> str | None:
    out = subprocess.run(["git", "ls-remote", str(REMOTE), f"refs/heads/{branch}"],
                         check=True, capture_output=True, text=True).stdout
    return out.split()[0] if out else None


async def test_start_task_runs_on_runner_and_pushes_branch() -> None:
    created = await call("start_amp_task", {
        "project": PROJECT,
        "title": f"Add farewell helper ({RUN})",
        "prompt": f"Add an exported function farewell(name) to src/greet.js that returns 'Goodbye, <name>!' "
                  f"and a unit test for it. Mention run id {RUN} in the commit message.",
        "mode": MODE,
        "create_pull_request": CREATE_PR,
    })
    assert created["status"] == "queued"
    state["task_id"] = created["task_id"]

    # Retried tool call: same task, no second run.
    again = await call("start_amp_task", {
        "project": PROJECT, "title": f"Add farewell helper ({RUN})",
        "prompt": f"Add an exported function farewell(name) to src/greet.js that returns 'Goodbye, <name>!' "
                  f"and a unit test for it. Mention run id {RUN} in the commit message.",
        "mode": MODE, "create_pull_request": CREATE_PR,
    })
    assert again == {**created, "status": again["status"], "duplicate": True}

    status = await wait_for(created["task_id"], lambda s: s["status"] in ("succeeded", "failed", "cancelled"))
    result = await call("get_task_result", {"task_id": created["task_id"]})
    print("\nstart result:", {k: result[k] for k in ("status", "outcome", "branch", "commit_sha", "tests", "errors")})
    assert status["status"] == "succeeded", result
    assert status["amp_thread_verified"] is True
    assert result["outcome"] == "changes_pushed"
    assert result["branch"] == f"dep/task-{created['task_id']}"
    assert result["tests"]["passed"] is True
    if REMOTE:
        assert remote_head(result["branch"]) == result["commit_sha"]
    events = [e["type"] for e in (await call("list_task_events", {"task_id": created["task_id"], "limit": 500}))["events"]]
    assert events[0] == "task.queued" and "amp.started" in events and "amp.thread_verified" in events
    state.update(thread_id=status["amp_thread_id"], branch=result["branch"], sha=result["commit_sha"])


async def test_continue_thread_reuses_thread_and_branch() -> None:
    assert "thread_id" in state, "depends on the previous test"
    follow = await call("continue_amp_thread", {
        "thread_id": state["thread_id"],
        "message": "Review feedback: also document greet() and farewell() in README.md under a 'Usage' heading. "
                   "Tell me in your summary which function you added in the previous turn.",
    })
    status = await wait_for(follow["task_id"], lambda s: s["status"] in ("succeeded", "failed", "cancelled"))
    result = await call("get_task_result", {"task_id": follow["task_id"]})
    print("\ncontinue result:", {k: result[k] for k in ("status", "outcome", "branch", "commit_sha", "summary", "errors")})
    assert status["status"] == "succeeded", result
    assert status["amp_thread_id"] == state["thread_id"]
    assert result["branch"] == state["branch"]
    assert result["commit_sha"] != state["sha"]
    assert "farewell" in (result["summary"] or "").lower(), "the thread kept its earlier context"
    if REMOTE:
        assert remote_head(state["branch"]) == result["commit_sha"]


async def test_cancel_running_task() -> None:
    created = await call("start_amp_task", {
        "project": PROJECT,
        "title": f"Long-running task to cancel ({RUN})",
        "prompt": "Run the shell command `sleep 90` in the foreground and wait for it to finish, then report "
                  "'slept'. Do not change any files.",
        "mode": MODE,
    })
    await wait_for(created["task_id"], lambda s: s["progress"].get("tool_calls", 0) >= 2, timeout=300)
    cancelled = await call("cancel_amp_task", {"task_id": created["task_id"]})
    assert cancelled["status"] == "cancelling"
    started = time.monotonic()
    status = await wait_for(created["task_id"], lambda s: s["status"] not in ("running", "cancelling"), timeout=600)
    events = [e["type"] for e in (await call("list_task_events", {"task_id": created["task_id"], "limit": 500}))["events"]]
    result = await call("get_task_result", {"task_id": created["task_id"]})
    print(f"\ncancelled after {time.monotonic() - started:.1f}s; thread {status['amp_thread_id']}; errors {result['errors']}")
    assert status["status"] == "cancelled"
    # DEP held the task until Amp confirmed the runner turn ended.
    assert events[-3:] == ["amp.stop_requested", "amp.remote_turn_stopped", "task.cancelled"]
