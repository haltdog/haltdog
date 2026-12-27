"""Claude Code (2.1.358, measured) puts messages of its own, with the role "system", after what the person typed and
after what a tool gave back. The newest message is then not the last one: Haltdog must still read the person's words
("stop", "don't delete anything until I say") and the tool's results."""

from __future__ import annotations

import json

import httpx
import pytest
from helpers import Upstream, anthropic_json, running_app

from haltdog.proxy.protocols import parse_request

NOTE = {"role": "system", "content": [{"type": "text", "text": "# Environment\nYou are in /w. It is not a git repository."}]}
READ = {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "/w/a.py"}}
RESULT = {"type": "tool_result", "tool_use_id": "t1", "content": "line one"}


def _anthropic(*messages):
    return parse_request("anthropic", "/v1/messages", "", json.dumps({"model": "m", "messages": list(messages)}).encode())


def test_the_persons_words_and_results_are_read_past_the_notes():
    asked = {"role": "user", "content": [{"type": "text", "text": "stop"}]}
    plain, noted = _anthropic(asked), _anthropic(asked, NOTE, NOTE)
    assert noted.new_user_text == plain.new_user_text == "stop"
    assert (noted.new_chars, noted.prefix_hash) == (plain.new_chars, plain.prefix_hash)

    got = [asked, {"role": "assistant", "content": [READ]}, {"role": "user", "content": [RESULT]}]
    info = _anthropic(*got, NOTE)
    assert [(r.name, r.text) for r in info.tool_results] == [("Read", "line one")] and info.new_user_text == ""
    # the person typed while the tool was running: both are new
    info = _anthropic(*got, NOTE, {"role": "user", "content": "use b.py instead"}, NOTE)
    assert [r.text for r in info.tool_results] == ["line one"] and info.new_user_text == "use b.py instead"
    # notes and nothing else, or none at all, are read as before
    assert _anthropic(NOTE).new_user_text == "" and _anthropic().n_messages == 0


def test_notes_from_other_agents():
    note = {"role": "developer", "content": "Be brief."}
    call = {"role": "assistant", "tool_calls": [{"id": "c1", "function": {"name": "read", "arguments": "{}"}}]}
    chat = [{"role": "user", "content": "hello"}, call, {"role": "tool", "tool_call_id": "c1", "content": "line one"}, note]
    info = parse_request("openai", "/v1/chat/completions", "", json.dumps({"model": "m", "messages": chat}).encode())
    assert [(r.name, r.text) for r in info.tool_results] == [("read", "line one")]
    info = parse_request("openai", "/v1/chat/completions", "", json.dumps(
        {"model": "m", "messages": [{"role": "user", "content": "stop"}, note]}).encode())
    assert info.new_user_text == "stop"

    items = [{"role": "user", "content": "hello"}, {"type": "function_call", "call_id": "c1", "name": "read", "arguments": "{}"},
             {"type": "function_call_output", "call_id": "c1", "output": "line one"}, note]
    info = parse_request("openai", "/v1/responses", "", json.dumps({"model": "m", "input": items}).encode())
    assert [(r.name, r.text) for r in info.tool_results] == [("read", "line one")]
    info = parse_request("openai", "/v1/responses", "", json.dumps(
        {"model": "m", "input": [{"role": "user", "content": "stop"}, note]}).encode())
    assert info.new_user_text == "stop"


HEAD = {"x-claude-code-session-id": "sess-1", "user-agent": "claude-cli/2.1.358 (external, cli)"}


def _body(messages):
    return {"model": "claude-haiku-5-5", "max_tokens": 200, "messages": messages, "tools": [{"name": "Read", "input_schema": {}}]}


@pytest.mark.anyio
async def test_a_stop_and_a_standing_instruction_typed_to_claude_code_hold(tmp_path):
    delete = {"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "rm notes/old.md"}}
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([delete], stop="tool_use")))
    async with running_app(tmp_path, up) as (_app, client):
        first = {"role": "user", "content": [{"type": "text", "text": "Tidy up my notes. Don't delete anything until I say so."}]}
        r = await client.post("/anthropic/v1/messages", headers=HEAD, json=_body([first, NOTE]))
        assert r.status_code == 403 and "until I say so" in r.text  # the very first message has a note after it
        sent = len(up.requests)
        r = await client.post("/anthropic/v1/messages", headers=HEAD, json=_body(
            [first, NOTE, {"role": "assistant", "content": "OK."}, {"role": "user", "content": "STOP"}, NOTE]))
        assert r.status_code == 403 and len(up.requests) == sent  # stopped before it reached the model


@pytest.mark.anyio
async def test_a_loop_is_seen_when_every_result_has_a_note_after_it(tmp_path):
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([READ], stop="tool_use")))
    async with running_app(tmp_path, up) as (app, client):
        talk = [{"role": "user", "content": "Look at a.py"}, NOTE]
        for turn in range(12):
            r = await client.post("/anthropic/v1/messages", headers=HEAD, json=_body(talk))
            if r.status_code != 200:
                break
            talk += [{"role": "assistant", "content": [READ]}, {"role": "user", "content": [RESULT]}, NOTE]
        assert r.status_code == 403 and "Repeated `Read`" in r.text and turn < 6
        await app.state.wd.drain()
