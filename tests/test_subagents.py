"""Claude Code sends every subagent's calls under one session id. Several of them at work side by side are not a loop;
one of them that repeats itself still is, and what they spend and how much they do counts for the task as a whole."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from helpers import Upstream, anthropic_json, running_app

pytestmark = pytest.mark.anyio

SESSION = {"x-claude-code-session-id": "sess-1", "user-agent": "claude-cli/2.1.358 (external, cli)"}
WORK = [("Read", {"file_path": "/w/README.md"}), ("Glob", {"pattern": "**/*.py"}), ("Read", {"file_path": "/w/app.py"}),
        ("Grep", {"pattern": "def main", "path": "/w"})]


def _model(next_call):
    """A stand-in model: next_call(turn, body) is the tool call it makes, or None when it is done."""
    def up(request):
        body = json.loads(request.content)
        turn = sum(1 for m in body["messages"] if m["role"] == "assistant")
        call = next_call(turn, body)
        if call is None:
            return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Here is what I found in it."}]))
        return httpx.Response(200, json=anthropic_json(
            [{"type": "tool_use", "id": f"t{turn}", "name": call[0], "input": call[1]}], stop="tool_use"))
    return Upstream(up)


async def _run(client, task: str, helper: str = "", turns: int = 20, first: list | None = None, head: dict | None = None):
    """One conversation: the calls it got through, and why it was refused ('' when it was not)."""
    headers = {k: v for k, v in {**SESSION, "x-claude-code-agent-id": helper, **(head or {})}.items() if v}
    messages = first if first is not None else [{"role": "user", "content": task}]
    for turn in range(turns):
        r = await client.post("/anthropic/v1/messages", headers=headers, json={
            "model": "claude-haiku-5-5", "max_tokens": 500, "messages": messages,
            "tools": [{"name": "Read", "input_schema": {}}]})
        if r.status_code != 200:
            return turn, r.json()["error"]["message"]
        content = r.json()["content"]
        messages.append({"role": "assistant", "content": content})
        if content[0]["type"] != "tool_use":
            return turn + 1, ""
        messages.append({"role": "user", "content": [{
            "type": "tool_result", "tool_use_id": content[0]["id"],
            "content": f"contents of {json.dumps(content[0]['input'])}\nline two\nline three"}]})
        await asyncio.sleep(0)
    return turns, ""


async def _signals(app):
    await app.state.wd.drain()
    return [s["rule_id"] for s in await app.state.wd.repo.list_signals(session_id="sess-1")]


@pytest.mark.parametrize("same_words", [False, True])
@pytest.mark.parametrize("n", [4, 16])
async def test_subagents_reading_the_same_files_are_not_a_loop(tmp_path, n, same_words):
    async with running_app(tmp_path, _model(lambda t, _b: WORK[t] if t < len(WORK) else None)) as (app, client):
        out = await asyncio.gather(*(
            _run(client, "Review the project" if same_words else f"Review part {i} of the project", f"a{i}")
            for i in range(n)))
        assert out == [(len(WORK) + 1, "")] * n
        assert await _signals(app) == []
        assert "sess-1" not in app.state.wd.paused_sessions


async def test_a_subagent_that_repeats_itself_is_still_stopped(tmp_path):
    def next_call(turn, body):
        if "stuck" in body["messages"][0]["content"]:
            return "Read", {"file_path": "/w/same.py"}
        return ("Read", {"file_path": f"/w/{turn}.py"}) if turn < 4 else None

    async with running_app(tmp_path, _model(next_call)) as (app, client):
        for i in range(3):
            assert (await _run(client, f"fine {i}", f"ok{i}"))[1] == ""
        turns, why = await _run(client, "stuck", "bad")
        assert turns < 10 and "Repeated `Read`" in why
        assert "W03" in await _signals(app) and "sess-1" in app.state.wd.paused_sessions
        office = (await client.get("/api/v1/office")).json()
        desk = next(d for d in office["desks"] if d["task"] and d["task"]["id"] == "sess-1")
        assert desk["status"] in ("looping", "paused")

        # a person lets it go on: every subagent starts its counts again, and the same one can be stopped again
        await app.state.wd.resume_session("sess-1", "test")
        st = app.state.wd.engine.sessions["sess-1"]
        assert not st.fired and all(h.np_steps == 0 and h.grace_until_step == h.steps + 10 for h in st.helpers.values())
        turns, why = await _run(client, "stuck", "bad", turns=40)
        assert 10 <= turns < 40 and why


async def test_the_step_limit_counts_all_subagents_together(tmp_path):
    async with running_app(tmp_path, _model(lambda t, b: ("Read", {"file_path": f"/w/{b['messages'][0]['content']}/{t}.py"})),
                           max_steps_per_session=30) as (app, client):
        out = await asyncio.gather(*(_run(client, f"part-{i}", f"a{i}") for i in range(5)))
        assert all("Task reached 30 model calls" in why for _n, why in out)
        assert sum(n for n, _why in out) <= 35  # calls already on their way when the limit was reached


async def test_only_the_latest_subagents_are_remembered(tmp_path):
    async with running_app(tmp_path, _model(lambda _t, _b: None)) as (app, client):
        for i in range(134):
            assert (await _run(client, f"part {i}", f"a{i}"))[1] == ""
        await app.state.wd.drain()
        st = app.state.wd.engine.sessions["sess-1"]
        assert st.steps == 134 and len(st.helpers) == 128 and "a133" in st.helpers and "a0" not in st.helpers
