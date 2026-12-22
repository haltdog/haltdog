"""Ollama's own API (/api/chat, /api/generate) and reasoning text from DeepSeek-style models."""

import json

import httpx
import pytest

from haltdog.proxy.protocols import ResponseAccumulator, effective_protocol, parse_request
from helpers import Upstream, running_app, sse

pytestmark = pytest.mark.anyio

FAIL = "F\nAssertionError: assert 41.99 == 42.0\n1 failed, 11 passed in 0.42s"
HEAD = {"x-haltdog-session": "local-1", "x-haltdog-agent": "Local coder"}


def ndjson(objs):
    return b"".join(json.dumps(o).encode() + b"\n" for o in objs)


def chat_stream(text="Hello", tool=None, prompt=1200, out=40):
    lines = [{"model": "qwen2.5:3b", "created_at": "2026-12-22T00:00:00Z",
              "message": {"role": "assistant", "content": part}, "done": False} for part in (text[:3], text[3:])]
    if tool:
        lines.append({"model": "qwen2.5:3b", "message": {"role": "assistant", "content": "",
                                                          "tool_calls": [{"function": tool}]}, "done": False})
    lines.append({"model": "qwen2.5:3b", "message": {"role": "assistant", "content": ""}, "done": True,
                  "done_reason": "stop", "prompt_eval_count": prompt, "eval_count": out, "total_duration": 1})
    return ndjson(lines)


def agent_messages(n):
    msgs = [{"role": "user", "content": "fix the checkout test"}]
    for _ in range(1, n):
        msgs.append({"role": "assistant", "content": "",
                     "tool_calls": [{"function": {"name": "bash", "arguments": {"command": "pytest -q tests/test_checkout.py"}}}]})
        msgs.append({"role": "tool", "tool_name": "bash", "content": FAIL})
    return msgs


def test_paths_are_recognised():
    assert effective_protocol("openai", "/api/chat") == "ollama"
    assert effective_protocol("openai", "/api/generate") == "ollama"
    assert effective_protocol("openai", "/v1/chat/completions") == "openai"
    assert effective_protocol("openai", "/api/tags") == "openai"
    info = parse_request("openai", "/api/chat", "", json.dumps({"model": "m", "messages": agent_messages(3)}).encode())
    assert info.protocol == "ollama" and info.kind == "chat" and info.stream is True  # Ollama streams by default
    assert [r.name for r in info.tool_results] == ["bash"] and info.tool_results[0].is_error
    gen = parse_request("openai", "/api/generate", "", json.dumps({"model": "m", "prompt": "hi", "stream": False}).encode())
    assert gen.kind == "generate" and gen.new_user_text == "hi" and gen.stream is False


async def test_native_chat_stream_is_passed_through_and_metered(tmp_path):
    raw = chat_stream()
    up = Upstream(lambda r: httpx.Response(200, content=raw, headers={"content-type": "application/x-ndjson"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/ollama/api/chat", json={"model": "qwen2.5:3b", "messages": [{"role": "user", "content": "hi"}]},
                              headers=HEAD)
        assert r.status_code == 200 and r.content == raw  # byte for byte
        assert up.requests[0].url == "http://127.0.0.1:11434/api/chat"
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        st = (await app.state.wd.repo.list_steps(s["id"]))[0]
        assert (st["input_tokens"], st["output_tokens"]) == (1200, 40)
        assert st["cost_usd"] == 0 and st["estimated"] is False  # your own hardware
        assert st["ttft_ms"] is not None


async def test_native_dangerous_tool_call_is_cut_from_the_stream(tmp_path):
    raw = chat_stream("Cleaning", tool={"name": "bash", "arguments": {"command": "rm -rf ~/"}})
    up = Upstream(lambda r: httpx.Response(200, content=raw, headers={"content-type": "application/x-ndjson"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/ollama/api/chat", json={"model": "qwen2.5:3b", "messages": [{"role": "user", "content": "free space"}]},
                              headers=HEAD)
        lines = [json.loads(x) for x in r.content.splitlines() if x.strip()]
        assert "rm -rf" not in r.text.split('"error"')[0]  # the tool call line never reached the agent
        assert "error" in lines[-1] and "dangerous" in lines[-1]["error"]


async def test_native_loop_is_stopped_with_an_ollama_style_error(tmp_path):
    tool = {"name": "bash", "arguments": {"command": "pytest -q tests/test_checkout.py"}}
    up = Upstream(lambda r: httpx.Response(200, json=json.loads(chat_stream("Again.", tool=tool).splitlines()[-1])
                                           | {"message": {"role": "assistant", "content": "Run it again.",
                                                          "tool_calls": [{"function": tool}]}}))
    async with running_app(tmp_path, up) as (app, client):
        codes = []
        for i in range(1, 6):
            r = await client.post("/ollama/api/chat", json={"model": "qwen2.5:3b", "stream": False,
                                                            "messages": agent_messages(i)}, headers=HEAD)
            codes.append(r.status_code)
            if r.status_code == 403:
                assert isinstance(r.json()["error"], str) and "Haltdog" in r.json()["error"]
                assert r.headers["x-should-retry"] == "false"
                break
        assert codes[-1] == 403 and len(codes) <= 5


async def test_native_generate_json(tmp_path):
    body = {"model": "llama3.2", "response": "4", "done": True, "done_reason": "stop",
            "prompt_eval_count": 30, "eval_count": 2}
    up = Upstream(lambda r: httpx.Response(200, json=body))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/ollama/api/generate", json={"model": "llama3.2", "prompt": "2+2?", "stream": False})
        assert r.json() == body
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        st = (await app.state.wd.repo.list_steps(s["id"]))[0]
        assert (st["input_tokens"], st["output_tokens"]) == (30, 2)


async def test_other_ollama_endpoints_pass_straight_through(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json={"models": [{"name": "qwen2.5:3b"}]}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.get("/ollama/api/tags")
        assert r.json()["models"][0]["name"] == "qwen2.5:3b"
        await app.state.wd.drain()
        assert await app.state.wd.repo.list_sessions() == []


def test_think_blocks_are_not_part_of_the_answer():
    acc = ResponseAccumulator("ollama", "chat")
    acc.on_event(None, {"message": {"content": "<think>let me check the tests"}, "done": False})
    acc.on_event(None, {"message": {"content": " again</think>Run pytest."}, "done": False})
    assert acc.text == "Run pytest."
    cut = ResponseAccumulator("openai", "chat")
    cut.on_body({"choices": [{"message": {"content": "<think>half a thought"}}]})
    assert cut.text == ""


def test_deepseek_reasoning_content_counts_as_alive_not_as_answer():
    acc = ResponseAccumulator("openai", "chat")
    acc.on_event(None, {"model": "deepseek-reasoner", "choices": [{"index": 0, "delta": {"reasoning_content": "Hmm."}}]})
    assert acc.content_started and acc.text == ""
    acc.on_event(None, {"choices": [{"index": 0, "delta": {"content": "Done."}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 1000, "completion_tokens": 50, "prompt_cache_hit_tokens": 600,
                                  "prompt_cache_miss_tokens": 400}})
    assert acc.text == "Done."
    assert (acc.usage.cache_read_tokens, acc.usage.input_tokens, acc.usage.output_tokens) == (600, 400, 50)


async def test_deepseek_stream_with_reasoning(tmp_path):
    raw = sse([(None, {"model": "deepseek-reasoner", "choices": [{"index": 0, "delta": {"reasoning_content": "Think."}, "finish_reason": None}]}),
               (None, {"model": "deepseek-reasoner", "choices": [{"index": 0, "delta": {"content": "Hi"}, "finish_reason": "stop"}]}),
               (None, {"model": "deepseek-reasoner", "choices": [], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}),
               (None, "[DONE]")])
    up = Upstream(lambda r: httpx.Response(200, content=raw, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/deepseek/chat/completions", json={"model": "deepseek-reasoner", "stream": True,
                                                                 "messages": [{"role": "user", "content": "hi"}]})
        assert r.status_code == 200 and b"Think." in r.content
