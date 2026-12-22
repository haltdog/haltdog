"""Module 2: transparent proxy, metering, fail-open, provider health."""

import json

import httpx
import pytest

from helpers import FIXTURES, Upstream, anthropic_body, anthropic_json, running_app, sse

pytestmark = pytest.mark.anyio


async def test_anthropic_stream_is_byte_identical_and_metered(tmp_path):
    raw = (FIXTURES / "anthropic_stream.txt").read_bytes()
    up = Upstream(lambda r: httpx.Response(200, content=raw, headers={"content-type": "text/event-stream",
                                                                       "request-id": "req_123"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True),
                              headers={"x-api-key": "sk-ant-test", "anthropic-version": "2023-06-01",
                                       "anthropic-beta": "some-beta", "x-haltdog-agent": "Writer"})
        assert r.status_code == 200
        assert r.content == raw  # byte for byte
        assert r.headers["request-id"] == "req_123"
        # upstream saw the original auth + beta headers, not ours
        sent = up.requests[0]
        assert sent.headers["x-api-key"] == "sk-ant-test"
        assert sent.headers["anthropic-beta"] == "some-beta"
        assert "x-haltdog-agent" not in sent.headers
        assert sent.url == "https://api.anthropic.com/v1/messages"
        await app.state.wd.drain()
        sessions = await app.state.wd.repo.list_sessions()
        assert len(sessions) == 1
        steps = await app.state.wd.repo.list_steps(sessions[0]["id"])
        st = steps[0]
        assert (st["input_tokens"], st["output_tokens"], st["cache_read_tokens"], st["cache_write_tokens"]) == (1200, 42, 5000, 300)
        # Sonnet 5.6: $2 in, $10 out, $0.10 cache read, $2.50 cache write per MTok
        expected = (1200 * 2 + 42 * 10 + 5000 * 0.10 + 300 * 2.5) / 1e6
        assert abs(st["cost_usd"] - expected) < 1e-9
        assert st["estimated"] is False
        assert st["ttft_ms"] is not None
        assert sessions[0]["actor_id"] == "writer"


async def test_anthropic_json_passthrough(tmp_path):
    body = json.dumps(anthropic_json([{"type": "text", "text": "hey"}])).encode()
    up = Upstream(lambda r: httpx.Response(200, content=body, headers={"content-type": "application/json"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body())
        assert r.status_code == 200 and r.content == body


async def test_openai_stream_with_usage_and_query_string_preserved(tmp_path):
    chunks = sse([(None, {"id": "c1", "object": "chat.completion.chunk", "model": "gpt-5", "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]}),
                  (None, {"id": "c1", "object": "chat.completion.chunk", "model": "gpt-5", "choices": [{"index": 0, "delta": {"content": "Hi"}, "finish_reason": None}]}),
                  (None, {"id": "c1", "object": "chat.completion.chunk", "model": "gpt-5", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}),
                  (None, {"id": "c1", "object": "chat.completion.chunk", "model": "gpt-5", "choices": [], "usage": {"prompt_tokens": 900, "completion_tokens": 7, "prompt_tokens_details": {"cached_tokens": 400}}}),
                  (None, "[DONE]")])
    up = Upstream(lambda r: httpx.Response(200, content=chunks, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/openai/v1/chat/completions?foo=bar", json={
            "model": "gpt-5", "stream": True, "stream_options": {"include_usage": True},
            "messages": [{"role": "user", "content": "hi"}]}, headers={"authorization": "Bearer sk-test"})
        assert r.content == chunks
        assert str(up.requests[0].url) == "https://api.openai.com/v1/chat/completions?foo=bar"
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        st = (await app.state.wd.repo.list_steps(s["id"]))[0]
        assert (st["input_tokens"], st["cache_read_tokens"], st["output_tokens"]) == (500, 400, 7)
        assert st["estimated"] is True  # gpt-5 is not in the verified price table


async def test_openai_stream_without_usage_is_estimated(tmp_path):
    chunks = sse([(None, {"choices": [{"index": 0, "delta": {"content": "x" * 400}, "finish_reason": "stop"}]}), (None, "[DONE]")])
    up = Upstream(lambda r: httpx.Response(200, content=chunks, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        await client.post("/deepseek/chat/completions", json={"model": "deepseek-chat", "stream": True,
                                                                "messages": [{"role": "user", "content": "hi"}]})
        assert str(up.requests[0].url) == "https://api.deepseek.com/chat/completions"
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        st = (await app.state.wd.repo.list_steps(s["id"]))[0]
        assert st["estimated"] is True and st["output_tokens"] == 100


async def test_gemini_native_stream_and_key_in_query(tmp_path):
    chunks = sse([(None, {"candidates": [{"content": {"parts": [{"text": "Hel"}], "role": "model"}}], "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 1}}),
                  (None, {"candidates": [{"content": {"parts": [{"text": "lo"}], "role": "model"}, "finishReason": "STOP"}],
                          "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 9, "totalTokenCount": 59}, "modelVersion": "gemini-3-pro"})])
    up = Upstream(lambda r: httpx.Response(200, content=chunks, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/gemini/v1beta/models/gemini-3-pro:streamGenerateContent?alt=sse&key=AIzaTEST",
                              json={"contents": [{"role": "user", "parts": [{"text": "hi"}]}]})
        assert r.content == chunks
        assert "key=" not in str(up.requests[0].url) and "alt=sse" in str(up.requests[0].url)
        assert up.requests[0].headers["x-goog-api-key"] == "AIzaTEST"  # moved out of the URL
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        st = (await app.state.wd.repo.list_steps(s["id"]))[0]
        assert st["model"] == "gemini-3-pro" and st["input_tokens"] == 50 and st["output_tokens"] == 9


async def test_gemini_openai_compatible_endpoint(tmp_path):
    body = json.dumps({"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                       "usage": {"prompt_tokens": 10, "completion_tokens": 2}}).encode()
    up = Upstream(lambda r: httpx.Response(200, content=body, headers={"content-type": "application/json"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/gemini/v1beta/openai/chat/completions",
                              json={"model": "gemini-3-flash", "messages": [{"role": "user", "content": "hi"}]})
        assert r.content == body
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        st = (await app.state.wd.repo.list_steps(s["id"]))[0]
        assert st["input_tokens"] == 10


async def test_upstream_errors_pass_through_and_count_in_health(tmp_path):
    err = json.dumps({"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}}).encode()
    up = Upstream(lambda r: httpx.Response(429, content=err, headers={"content-type": "application/json", "retry-after": "3"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body())
        assert r.status_code == 429 and r.content == err and r.headers["retry-after"] == "3"
        await app.state.wd.drain()
        h = app.state.wd.health.snapshot()
        assert h[0]["rate_limited_pct"] == 100.0 and h[0]["light"] == "red"


async def test_unreachable_upstream_returns_502(tmp_path):
    def boom(r):
        raise httpx.ConnectError("refused", request=r)
    async with running_app(tmp_path, Upstream(boom)) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body())
        assert r.status_code == 502
        assert r.json()["error"]["type"] == "api_error"


async def test_fail_open_when_watchdog_breaks(tmp_path, monkeypatch):
    body = json.dumps(anthropic_json([{"type": "text", "text": "fine"}])).encode()
    up = Upstream(lambda r: httpx.Response(200, content=body, headers={"content-type": "application/json"}))
    async with running_app(tmp_path, up) as (app, client):
        def broken(*a, **k):
            raise RuntimeError("rule engine exploded")
        monkeypatch.setattr(app.state.wd, "prepare", broken)
        monkeypatch.setattr(app.state.wd.engine, "evaluate", broken)
        r = await client.post("/anthropic/v1/messages", json=anthropic_body())
        assert r.status_code == 200 and r.content == body
        assert app.state.wd.stats["fail_open"] >= 1


async def test_fail_closed_when_configured(tmp_path, monkeypatch):
    up = Upstream(lambda r: httpx.Response(200, json={}))
    async with running_app(tmp_path, up, fail_open=False) as (app, client):
        monkeypatch.setattr(app.state.wd, "prepare", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
        r = await client.post("/anthropic/v1/messages", json=anthropic_body())
        assert r.status_code == 503 and not up.requests


async def test_non_model_paths_are_forwarded_untouched(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json={"data": [{"id": "claude-opus-5-6"}]}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.get("/anthropic/v1/models")
        assert r.status_code == 200 and r.json()["data"][0]["id"] == "claude-opus-5-6"
        await app.state.wd.drain()
        assert await app.state.wd.repo.list_sessions() == []


async def test_unknown_provider_404(tmp_path):
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200))) as (app, client):
        r = await client.post("/nope/v1/messages", json={})
        assert r.status_code == 404


async def test_rule_overhead_is_small(tmp_path):
    body = json.dumps(anthropic_json([{"type": "text", "text": "ok"}])).encode()
    up = Upstream(lambda r: httpx.Response(200, content=body, headers={"content-type": "application/json"}))
    async with running_app(tmp_path, up) as (app, client):
        for i in range(30):
            await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": f"task {i}"}]))
        await app.state.wd.drain()
        steps = await app.state.wd.repo.steps_since(0)
        rule_ms = sorted(s["rule_ms"] for s in steps)
        assert rule_ms[len(rule_ms) // 2] < 10  # median rule evaluation under 10 ms
        assert rule_ms[-1] < 50  # worst case under 50 ms


def _oa_stream_handler(seen):
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body)
        events = [(None, {"id": "c2", "object": "chat.completion.chunk", "model": "gpt-5",
                          "choices": [{"index": 0, "delta": {"content": "Hello"}, "finish_reason": None}]}),
                  (None, {"id": "c2", "object": "chat.completion.chunk", "model": "gpt-5",
                          "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})]
        if (body.get("stream_options") or {}).get("include_usage"):
            events.append((None, {"id": "c2", "object": "chat.completion.chunk", "model": "gpt-5", "choices": [],
                                  "usage": {"prompt_tokens": 1234, "completion_tokens": 56}}))
        events.append((None, "[DONE]"))
        return httpx.Response(200, content=sse(events), headers={"content-type": "text/event-stream"})
    return handler


async def test_openai_stream_usage_is_requested_and_hidden_from_the_client(tmp_path):
    seen: list = []
    up = Upstream(_oa_stream_handler(seen))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/openai/v1/chat/completions", json={
            "model": "gpt-5", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
        assert seen[0]["stream_options"] == {"include_usage": True}
        assert b'"usage"' not in r.content  # the client did not ask for the usage chunk
        assert r.content.endswith(b"data: [DONE]\n\n") and b"Hello" in r.content
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        st = (await app.state.wd.repo.list_steps(s["id"]))[0]
        assert (st["input_tokens"], st["output_tokens"]) == (1234, 56)  # exact, not estimated from text


async def test_openai_stream_client_choice_is_respected(tmp_path):
    seen: list = []
    up = Upstream(_oa_stream_handler(seen))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/openai/v1/chat/completions", json={
            "model": "gpt-5", "stream": True, "stream_options": {"include_usage": False},
            "messages": [{"role": "user", "content": "hi"}]})
        assert seen[0]["stream_options"] == {"include_usage": False}
        assert b'"usage"' not in r.content
        r = await client.post("/openai/v1/chat/completions", json={
            "model": "gpt-5", "stream": True, "stream_options": {"include_usage": True},
            "messages": [{"role": "user", "content": "hi"}]})
        assert b'"usage"' in r.content  # asked for it, gets it


async def test_stream_usage_injection_can_be_turned_off(tmp_path):
    seen: list = []
    up = Upstream(_oa_stream_handler(seen))
    async with running_app(tmp_path, up, stream_usage_providers=[]) as (app, client):
        body = {"model": "gpt-5", "stream": True, "messages": [{"role": "user", "content": "hi"}]}
        await client.post("/openai/v1/chat/completions", json=body)
        assert "stream_options" not in seen[0]


async def test_overhead_header_reports_haltdog_time(tmp_path):
    body = json.dumps(anthropic_json([{"type": "text", "text": "hey"}])).encode()
    up = Upstream(lambda r: httpx.Response(200, content=body, headers={"content-type": "application/json"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body())
        assert r.content == body
        ms = float(r.headers["x-haltdog-overhead-ms"])
        assert 0 <= ms < 1000


async def test_local_models_cost_nothing(tmp_path):
    body = {"id": "x", "object": "chat.completion", "model": "qwen2.5:3b",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 900_000, "completion_tokens": 400_000}}
    up = Upstream(lambda r: httpx.Response(200, json=body))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/ollama/v1/chat/completions", json={"model": "qwen2.5:3b",
                                                                   "messages": [{"role": "user", "content": "hi"}]})
        assert r.status_code == 200
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        st = (await app.state.wd.repo.list_steps(s["id"]))[0]
        assert st["cost_usd"] == 0 and st["estimated"] is False
        assert st["input_tokens"] == 900_000  # tokens are still counted


async def test_custom_local_provider(tmp_path):
    from haltdog.config import ProviderConfig
    body = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "model": "llama-4", "usage": {"prompt_tokens": 50_000, "completion_tokens": 50_000}}
    up = Upstream(lambda r: httpx.Response(200, json=body))
    providers = {"vllm": ProviderConfig(base_url="http://127.0.0.1:8000", protocol="openai", local=True)}
    async with running_app(tmp_path, up, providers=providers) as (app, client):
        await client.post("/vllm/v1/chat/completions", json={"model": "llama-4", "messages": [{"role": "user", "content": "hi"}]})
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        assert (await app.state.wd.repo.list_steps(s["id"]))[0]["cost_usd"] == 0
