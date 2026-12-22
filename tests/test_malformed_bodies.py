"""Agents send odd bodies. Reading them never raises, so the gate (pause, budgets, personal IDs) always runs,
and a call whose text a database cannot hold is still recorded."""

import json
import random

import httpx
import pytest

from haltdog.proxy.protocols import parse_request
from helpers import Upstream, anthropic_json, running_app

ODD = [None, 0, -1, 1.5, True, "", "x", [], {}, [None], [1, 2], {"a": 1}, [[[]]], {"type": None},
       {"type": "text", "text": None}, {"type": "text", "text": 5}, {"type": "tool_result", "content": 7},
       {"type": "tool_use", "id": [], "name": {}}, {"role": None}, {"role": "user", "content": None},
       {"role": "assistant", "tool_calls": "x"}, {"role": "assistant", "tool_calls": [None, {"function": "f"}]},
       {"role": "tool", "tool_call_id": 5, "content": [{"type": "text", "text": 1}]},
       {"type": "function_call_output", "call_id": {}, "output": [1]}, {"parts": "x"}, {"parts": [{"text": 5}]},
       {"parts": [{"functionResponse": "x"}]}]

ROUTES = [("anthropic", "/v1/messages"), ("openai", "/v1/chat/completions"), ("openai", "/v1/responses"),
          ("ollama", "/api/chat"), ("ollama", "/api/generate"),
          ("gemini", "/v1beta/models/gemini-2.5-flash:generateContent")]


def _odd(rnd):
    return rnd.choice(ODD)


def test_parse_request_never_raises_on_odd_shapes():
    rnd = random.Random(7)
    for _ in range(3000):
        body = {k: rnd.choice([_odd(rnd), [_odd(rnd), _odd(rnd)]]) for k in rnd.sample(
            ["model", "messages", "system", "tools", "stream", "input", "instructions", "contents",
             "systemInstruction", "prompt", "metadata", "functions"], 5)}
        protocol, path = rnd.choice(ROUTES)
        info = parse_request(protocol, path, "", json.dumps(body).encode())
        assert info.model is None or isinstance(info.model, str)
        assert isinstance(info.new_user_text, str) and isinstance(info.first_user_text, str)


def test_the_readable_part_of_an_odd_body_is_still_read():
    # One message is a bare string (not allowed by the API), the last one carries the new text.
    body = {"model": "claude-sonnet-5-6", "messages": ["oops", {"role": "user", "content": [
        {"type": "text", "text": "TFN 123 456 782"}, 7]}]}
    info = parse_request("anthropic", "/v1/messages", "", json.dumps(body).encode())
    assert info.new_user_text == "TFN 123 456 782" and info.n_messages == 1
    body = {"model": 5, "messages": [{"role": "assistant", "tool_calls": "x"}, {"role": "user", "content": "hi"}]}
    info = parse_request("openai", "/v1/chat/completions", "", json.dumps(body).encode())
    assert info.model is None and info.new_user_text == "hi"


def test_personal_id_is_refused_even_when_the_body_is_odd():
    body = {"model": "x", "messages": [{"role": "user", "content": "TFN 123 456 782"}], "tools": "not a list",
            "system": 5, "metadata": [1]}
    info = parse_request("anthropic", "/v1/messages", "", json.dumps(body).encode())
    assert "123 456 782" in info.new_user_text


@pytest.mark.anyio
async def test_half_an_emoji_is_still_recorded(tmp_path):
    reply = json.dumps(anthropic_json([{"type": "text", "text": "ok \ud83d"}])).encode()  # escaped, as JSON allows
    up = Upstream(lambda r: httpx.Response(200, content=reply, headers={"content-type": "application/json"}))
    raw = b'{"model": "claude-sonnet-5-6", "max_tokens": 5, "messages": [{"role": "user", "content": "hi \\ud800 there"}]}'
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", content=raw,
                              headers={"x-api-key": "k", "content-type": "application/json",
                                       "x-haltdog-session": "half-emoji"})
        assert r.status_code == 200
        assert up.requests[0].content == raw  # what is sent is never changed
        await app.state.wd.drain()
        s = await app.state.wd.repo.get_session("half-emoji")
        assert s is not None and s["steps"] == 1 and "hi ? there" in (s["title"] or "")


def test_stream_usage_patch_keeps_half_an_emoji_escaped():
    from haltdog.proxy.forward import _with_stream_usage

    raw = b'{"model": "gpt-5", "stream": true, "messages": [{"role": "user", "content": "hi \\ud800 \xc3\xa4"}]}'
    out = _with_stream_usage(raw)
    assert out is not None and b"\\ud800" in out
    data = json.loads(out)
    assert data["stream_options"] == {"include_usage": True} and data["messages"] == json.loads(raw)["messages"]
