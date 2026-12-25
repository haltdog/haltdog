"""A tool call a model takes minutes to write (one long file) is held until it is whole. Claude Code and Codex give up on
an answer that sends nothing for 5 minutes and ask for all of it again, so the client gets signs of life meanwhile."""

import asyncio
import json

import httpx
import pytest

from haltdog.proxy import forward
from helpers import Upstream, anthropic_body, running_app, sse

pytestmark = pytest.mark.anyio
PING = b'event: ping\ndata: {"type": "ping"}\n\n'
HEAD = {"x-haltdog-session": "task-1", "x-haltdog-agent": "coder"}


def _slowly(parts, pause=0.02):
    async def body():
        for p in parts:
            yield p
            await asyncio.sleep(pause)
    return Upstream(lambda r: httpx.Response(200, content=body(), headers={"content-type": "text/event-stream"}))


def _write_call(command=None, ping_at=None):
    """An Anthropic answer that is one tool call, its arguments in ten pieces."""
    name, args = ("Bash", json.dumps({"command": command})) if command else (
        "Write", json.dumps({"file_path": "/w/a.txt", "content": "line of a long file\n" * 20}))
    size = len(args) // 10 + 1
    parts = [sse([("message_start", {"type": "message_start", "message": {
        "id": "m", "type": "message", "role": "assistant", "model": "claude-sonnet-5-6", "content": [], "stop_reason": None,
        "usage": {"input_tokens": 9, "output_tokens": 1}}})]),
        sse([("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {
            "type": "tool_use", "id": "t1", "name": name, "input": {}}})])]
    parts += [sse([("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {
        "type": "input_json_delta", "partial_json": args[i:i + size]}})]) for i in range(0, len(args), size)]
    if ping_at:
        parts.insert(ping_at, PING)
    return parts + [sse([("content_block_stop", {"type": "content_block_stop", "index": 0}),
                         ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 90}}),
                         ("message_stop", {"type": "message_stop"})])]


async def test_a_long_tool_call_never_leaves_the_client_in_silence(tmp_path, monkeypatch):
    monkeypatch.setattr(forward, "KEEPALIVE_S", 0.05)
    parts = _write_call()
    async with running_app(tmp_path, _slowly(parts)) as (app, client):
        got = (await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD)).content
    held = got.split(b"event: content_block_start")[0]
    assert held.startswith(parts[0]) and held.count(PING) >= 2  # before the call, which came in one go once checked
    assert got.replace(PING, b"") == b"".join(parts)  # nothing else was added, lost or moved


async def test_the_providers_own_ping_is_passed_on_at_once(tmp_path):
    parts = _write_call(ping_at=6)
    async with running_app(tmp_path, _slowly(parts, 0)) as (app, client):
        got = (await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD)).content
    assert got.split(b"event: content_block_start")[0] == parts[0] + PING and got.count(PING) == 1


async def test_a_dangerous_call_written_slowly_is_still_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(forward, "KEEPALIVE_S", 0.05)
    async with running_app(tmp_path, _slowly(_write_call("rm -rf ~/ # " + "x" * 80))) as (app, client):
        got = (await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD)).content
    assert PING in got and b"rm -rf" not in got and b"content_block_start" not in got and b"Haltdog" in got


async def test_codex_gets_an_event_it_counts(tmp_path, monkeypatch):
    """Codex's 5 minutes run on while only comment lines come; OpenAI's own "in progress" event is one it knows."""
    monkeypatch.setattr(forward, "KEEPALIVE_S", 0.05)
    rsp = {"id": "r1", "object": "response", "status": "in_progress", "model": "gpt-6.2-sol", "output": []}
    item = {"type": "function_call", "id": "f1", "call_id": "c1", "name": "shell", "arguments": ""}
    args = json.dumps({"command": ["ls", "-la"]})
    events = [("response.created", {"type": "response.created", "response": rsp, "sequence_number": 0}),
              ("response.in_progress", {"type": "response.in_progress", "response": rsp, "sequence_number": 1}),
              ("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": item, "sequence_number": 2})]
    events += [("response.function_call_arguments.delta", {
        "type": "response.function_call_arguments.delta", "item_id": "f1", "output_index": 0, "delta": c, "sequence_number": 3 + i})
        for i, c in enumerate(args)]
    done = {**item, "arguments": args}
    events += [("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": done, "sequence_number": 90}),
               ("response.completed", {"type": "response.completed", "sequence_number": 91, "response": {
                   **rsp, "status": "completed", "output": [done], "usage": {"input_tokens": 9, "output_tokens": 9, "total_tokens": 18}}})]
    async with running_app(tmp_path, _slowly([sse([e]) for e in events], 0.01)) as (app, client):
        r = await client.post("/openai/v1/responses", json={"model": "gpt-6.2-sol", "input": "hi", "stream": True}, headers=HEAD)
    got = [json.loads(ln[6:]) for ln in r.text.splitlines() if ln.startswith("data: ")]
    extra = got[2:len(got) - len(events) + 2]
    assert extra and all(e == events[1][1] for e in extra)  # its number does not go back or ahead
    assert got[:2] + got[2 + len(extra):] == [d for _, d in events]


async def test_other_clients_get_only_what_they_can_read(tmp_path, monkeypatch):
    monkeypatch.setattr(forward, "KEEPALIVE_S", 0.05)
    args = json.dumps({"path": "a.txt", "content": "x" * 40})

    def chunk(delta, finish=None):
        return sse([(None, {"id": "c", "object": "chat.completion.chunk", "model": "gpt-6.2-sol",
                            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})])

    chat = [chunk({"role": "assistant", "tool_calls": [{"index": 0, "id": "t", "type": "function", "function": {"name": "write", "arguments": ""}}]})]
    chat += [chunk({"tool_calls": [{"index": 0, "function": {"arguments": c}}]}) for c in args]
    chat += [chunk({}, "tool_calls"), b"data: [DONE]\n\n"]
    async with running_app(tmp_path / "a", _slowly(chat, 0.01)) as (app, client):
        got = (await client.post("/openai/v1/chat/completions", headers=HEAD, json={
            "model": "gpt-6.2-sol", "stream": True, "stream_options": {"include_usage": True}, "messages": [{"role": "user", "content": "hi"}]})).content
    assert got.startswith(b": waiting\n\n") and got.replace(b": waiting\n\n", b"") == b"".join(chat)

    def part(fc, **more):
        return sse([(None, {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": fc}]}, "index": 0, **more}]})])

    gem = [part({"name": "write", "willContinue": True})]
    gem += [part({"partialArgs": [{"jsonPath": "$.content", "stringValue": "x"}], "willContinue": True}) for _ in range(12)]
    gem += [part({}, finishReason="STOP")]
    async with running_app(tmp_path / "b", _slowly(gem, 0.01)) as (app, client):
        got = (await client.post("/gemini/v1beta/models/gemini-3-pro:streamGenerateContent?alt=sse", headers=HEAD,
                                 json={"contents": [{"role": "user", "parts": [{"text": "hi"}]}]})).content
    assert got == b"".join(gem)  # Google's Python SDK takes a comment line for an answer it cannot read
