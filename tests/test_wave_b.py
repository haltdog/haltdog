"""Day 4 test batch 1, Wave B (2026-12-25): each finding as a test that failed before its fix."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from helpers import Upstream, anthropic_body, anthropic_json, running_app, sse

pytestmark = pytest.mark.anyio


# ---------------------------------------------------------------------------------------------- D4B1-P1-03
async def test_p103_a_long_stream_does_not_start_a_task_per_chunk(tmp_path):
    n = 2000
    events = [("message_start", {"type": "message_start", "message": {
        "model": "claude-sonnet-5-6", "usage": {"input_tokens": 10, "output_tokens": 1}}})]
    events += [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                        "delta": {"type": "text_delta", "text": "x"}})] * n
    events += [("message_stop", {"type": "message_stop"})]
    body = sse(events)

    async def chunks():
        for i in range(0, len(body), 64):  # 64-byte pieces, as a slow network gives them
            yield body[i:i + 64]

    up = Upstream(lambda r: httpx.Response(200, content=chunks(), headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        loop = asyncio.get_running_loop()
        made = []
        old = loop.get_task_factory()

        def factory(lp, coro, **kw):
            made.append(coro)
            return asyncio.Task(coro, loop=lp, **kw)
        loop.set_task_factory(factory)
        try:
            r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers={
                "x-api-key": "k", "x-haltdog-agent": "streamer", "x-haltdog-session": "p103"})
        finally:
            loop.set_task_factory(old)
        assert r.status_code == 200 and r.text.count("text_delta") == n
        assert len(body) // 64 > 1000
        assert len(made) < 50, len(made)  # was one per piece


def test_p103_hundreds_of_connections_to_the_provider():
    from haltdog import app as app_module

    assert app_module.UPSTREAM_CONNECTIONS >= 500


# ---------------------------------------------------------------------------------------------- D4B1-P1-07
def _ollama_stream() -> bytes:
    lines = [{"model": "qwen2.5:3b", "message": {"role": "assistant", "content": "ok"}, "done": False},
             {"model": "qwen2.5:3b", "message": {"role": "assistant", "content": ""}, "done": True,
              "prompt_eval_count": 100, "eval_count": 10}]
    return b"".join(json.dumps(x).encode() + b"\n" for x in lines)


async def test_p107_dollar_budgets_never_stop_local_ollama(tmp_path):
    def handler(r):
        if "11434" in str(r.url):
            return httpx.Response(200, content=_ollama_stream(), headers={"content-type": "application/x-ndjson"})
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}],
                                                       usage={"input_tokens": 100_000, "output_tokens": 10_000}))

    async with running_app(tmp_path, Upstream(handler), mode="enforce", daily_budget_usd=0.05,
                           global_daily_budget_usd=0.10, project_budgets={"site": 0.05}) as (app, client):
        wd = app.state.wd
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(max_tokens=10_000), headers={
            "x-api-key": "k", "x-haltdog-agent": "coder", "x-haltdog-session": "paid", "x-haltdog-project": "site"})
        assert r.status_code == 200
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(max_tokens=10), headers={
            "x-api-key": "k", "x-haltdog-agent": "coder", "x-haltdog-session": "paid2", "x-haltdog-project": "site"})
        assert r.status_code == 403  # the paid budgets (agent, project, everyone) are spent
        await wd.drain()
        for agent in ["coder", "helper"]:
            for j in range(5):
                r = await client.post("/ollama/api/chat", json={"model": "qwen2.5:3b", "messages": [
                    {"role": "user", "content": f"step {j}"}]}, headers={
                    "x-haltdog-agent": agent, "x-haltdog-session": f"local-{agent}-{j}", "x-haltdog-project": "site"})
                assert r.status_code == 200, (agent, j, r.text[:200])
        await wd.drain()
        assert "coder" not in wd.paused_actors
        local = [s for s in await wd.repo.list_signals(limit=100) if s["session_id"].startswith("local-")]
        assert not [s for s in local if s["rule_id"] in ("B01", "B05", "B06")]


# ---------------------------------------------------------------------------------------------- D4B1-P1-08
def _cap(body, protocol="openai", kind="chat", cap=1500, base=""):
    from haltdog.proxy.forward import _with_output_cap

    return json.loads(_with_output_cap(json.dumps(body).encode(), protocol, kind, cap, base))


def test_p108_deepseek_and_other_openai_style_services_get_max_tokens():
    for base in ("https://api.deepseek.com", "https://openrouter.ai/api/v1", "https://api.groq.com/openai/v1"):
        out = _cap({"model": "deepseek-reasoner", "messages": []}, base=base)
        assert out.get("max_tokens") == 1500 and "max_completion_tokens" not in out, base
    out = _cap({"model": "o3", "messages": []}, base="https://api.openai.com/v1")
    assert out.get("max_completion_tokens") == 1500 and "max_tokens" not in out


@pytest.mark.parametrize("body,protocol,kind,path,want", [
    ({"max_tokens": 800}, "openai", "chat", ["max_tokens"], 800),
    ({"max_completion_tokens": 9000}, "openai", "chat", ["max_completion_tokens"], 1500),
    ({"max_tokens": 700, "max_completion_tokens": 9000}, "openai", "chat", ["max_completion_tokens"], 1500),
    ({"max_tokens": 700, "max_completion_tokens": 9000}, "openai", "chat", ["max_tokens"], 700),
    ({"max_output_tokens": 600}, "openai", "responses", ["max_output_tokens"], 600),
    ({"max_tokens": 900}, "anthropic", "chat", ["max_tokens"], 900),
    ({"generationConfig": {"maxOutputTokens": 512}}, "gemini", "chat", ["generationConfig", "maxOutputTokens"], 512),
    ({"options": {"num_predict": 256}}, "ollama", "chat", ["options", "num_predict"], 256),
    ({"options": {"num_predict": -1}}, "ollama", "chat", ["options", "num_predict"], 1500),
])
def test_p108_a_cap_never_raises_a_lower_limit_the_client_set(body, protocol, kind, path, want):
    out = _cap(body, protocol, kind)
    for key in path:
        out = out[key]
    assert out == want
