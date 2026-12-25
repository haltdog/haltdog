"""Wave H2: providers that fail, again and again or in odd ways. Haltdog passes failures on faithfully, never
crashes, pauses calls to a model that keeps failing (circuit breaker) and can send them to a fallback model."""

import json

import httpx
import pytest

from haltdog.proxy.breaker import CircuitBreaker, failed, retry_after, with_model
from helpers import Upstream, anthropic_body, anthropic_json, running_app, sse

pytestmark = pytest.mark.anyio

OK = json.dumps(anthropic_json([{"type": "text", "text": "fine"}])).encode()
OVERLOADED = json.dumps({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}).encode()
HEADERS = {"x-api-key": "sk-ant-test", "anthropic-version": "2023-06-01"}


def _json(status, body, **headers):
    return httpx.Response(status, content=body, headers={"content-type": "application/json", **headers})


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


# ------------------------------------------------------------------ the breaker on its own
def test_breaker_opens_after_failures_in_a_row_and_a_success_resets():
    clock = Clock()
    b = CircuitBreaker(clock)
    key = ("anthropic", "claude-opus-5-6")
    for _ in range(4):
        assert b.record(key, 529) is False
    assert b.wait(key) == 0
    assert b.record(key, 529) is True  # the fifth in a row opens it
    assert 4.9 < b.wait(key) <= 5.0
    clock.t += 5
    assert b.wait(key) == 0  # the trial call may go
    assert b.wait(key) == 1.0  # the others wait for its answer
    b.record(key, 200)
    assert b.wait(key) == 0 and b.snapshot() == []


def test_breaker_pause_doubles_on_a_failed_trial_and_honours_retry_after():
    clock = Clock()
    b = CircuitBreaker(clock)
    key = ("openai", "gpt-5")
    for _ in range(5):
        b.record(key, 503)
    assert b.wait(key) == pytest.approx(5.0)
    clock.t += 5
    assert b.wait(key) == 0
    b.record(key, 500)  # the trial failed: twice as long
    assert b.wait(key) == pytest.approx(10.0)
    clock.t += 10
    b.wait(key)
    b.record(key, 429, after=45)  # the provider asks for 45 s
    assert b.wait(key) == pytest.approx(45.0)
    snap = b.snapshot()
    assert snap[0]["state"] == "open" and snap[0]["last_status"] == 429


def test_breaker_counts_only_failures_in_a_row():
    b = CircuitBreaker(Clock())
    key = ("anthropic", "m")
    for status in (500, 500, 200, 500, 500, 400, 500, 500):  # a 400 is the caller's mistake, not the provider's
        b.record(key, status)
    assert b.wait(key) == 0


def test_breaker_trial_that_never_answers_lets_another_try():
    clock = Clock()
    b = CircuitBreaker(clock)
    key = ("anthropic", "m")
    for _ in range(5):
        b.record(key, 0)  # not reached
    clock.t += 5
    assert b.wait(key) == 0
    clock.t += 31
    assert b.wait(key) == 0  # the first trial's agent hung up: a new trial


def test_helpers():
    assert failed(0) and failed(429) and failed(529) and failed(500) and not failed(404) and not failed(200)
    assert retry_after("12") == 12 and retry_after("Wed, 21 Oct 2026 07:28:00 GMT") is None
    assert retry_after("-1") is None and retry_after("nan") is None and retry_after(None) is None
    assert json.loads(with_model(b'{"model":"a","x":"\xc3\xa9"}', "b")) == {"model": "b", "x": "é"}
    assert with_model(b"not json", "b") is None and with_model(b'{"x":1}', "b") is None


# ------------------------------------------------------------------ through the proxy
async def test_overloaded_provider_is_paused_then_tried_again(tmp_path):
    answers = iter([_json(529, OVERLOADED)] * 5 + [_json(200, OK)])
    up = Upstream(lambda r: next(answers))
    async with running_app(tmp_path, up) as (app, client):
        for _ in range(5):  # passed on as the provider sent them
            r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEADERS)
            assert r.status_code == 529 and r.content == OVERLOADED
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEADERS)
        assert r.status_code == 529  # answered by Haltdog: nothing sent
        assert len(up.requests) == 5
        body = r.json()
        assert body["type"] == "error" and body["error"]["type"] == "overloaded_error"
        assert "Nothing was sent" in body["error"]["message"]
        assert 1 <= int(r.headers["retry-after"]) <= 5 and r.headers["x-should-retry"] == "true"
        ov = (await client.get("/api/v1/overview")).json()
        held = [p for p in ov["providers"] if p.get("paused_s")]
        assert held and held[0]["light"] == "red"
        # the agent is not counted as stopped and nothing alerts
        await app.state.wd.drain()
        assert not app.state.wd.paused_sessions and not app.state.wd.paused_actors
        assert app.state.wd.breaker.fast_failed == 1
        # after the pause one call goes through, works, and the breaker closes
        app.state.wd.breaker._circuits[("anthropic", "claude-sonnet-5-6")].until = 0
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEADERS)
        assert r.status_code == 200 and r.content == OK and len(up.requests) == 6
        assert app.state.wd.breaker.snapshot() == []


async def test_openai_provider_paused_answers_503_with_retry_after(tmp_path):
    up = Upstream(lambda r: _json(502, b'{"error":{"message":"bad gateway"}}'))
    async with running_app(tmp_path, up, breaker_failures=2) as (app, client):
        body = {"model": "gpt-5", "messages": [{"role": "user", "content": "hi"}]}
        for _ in range(2):
            r = await client.post("/openai/v1/chat/completions", json=body, headers={"authorization": "Bearer sk-x"})
            assert r.status_code == 502
        r = await client.post("/openai/v1/chat/completions", json=body, headers={"authorization": "Bearer sk-x"})
        assert r.status_code == 503 and r.headers["retry-after"] and len(up.requests) == 2
        assert r.json()["error"]["code"] == "provider_paused"


async def test_breaker_off_always_sends(tmp_path):
    up = Upstream(lambda r: _json(529, OVERLOADED))
    async with running_app(tmp_path, up, upstream_breaker=False) as (app, client):
        for _ in range(8):
            r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEADERS)
            assert r.status_code == 529 and r.content == OVERLOADED
        assert len(up.requests) == 8


async def test_one_model_paused_does_not_hold_another(tmp_path):
    def answer(r):
        model = json.loads(r.content)["model"]
        return _json(529, OVERLOADED) if model == "claude-opus-5-6" else _json(200, OK)
    up = Upstream(answer)
    async with running_app(tmp_path, up) as (app, client):
        for _ in range(6):
            await client.post("/anthropic/v1/messages", json=anthropic_body(model="claude-opus-5-6"), headers=HEADERS)
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEADERS)
        assert r.status_code == 200 and r.content == OK


async def test_fallback_model_answers_when_the_first_is_overloaded(tmp_path):
    def answer(r):
        model = json.loads(r.content)["model"]
        return _json(529, OVERLOADED) if model == "claude-opus-5-6" else _json(200, OK)
    up = Upstream(answer)
    async with running_app(tmp_path, up, fallback_models={"claude-opus-5-6": "claude-sonnet-5-6"}) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(model="claude-opus-5-6",
                                                                            system="Ünïcode stays"), headers=HEADERS)
        assert r.status_code == 200 and r.content == OK
        assert r.headers["x-haltdog-fallback-model"] == "claude-sonnet-5-6"
        sent = [json.loads(q.content) for q in up.requests]
        assert [s["model"] for s in sent] == ["claude-opus-5-6", "claude-sonnet-5-6"]
        assert sent[1]["system"] == "Ünïcode stays" and sent[1]["messages"] == sent[0]["messages"]
        assert up.requests[1].headers["x-api-key"] == "sk-ant-test"
        # once the first model's breaker is open, calls go straight to the fallback
        for i in range(5):  # different questions: the same answer to the same call again and again is a loop
            await client.post("/anthropic/v1/messages", headers=HEADERS, json=anthropic_body(
                model="claude-opus-5-6", messages=[{"role": "user", "content": f"question {i}"}]))
        before = len(up.requests)
        r = await client.post("/anthropic/v1/messages", headers=HEADERS, json=anthropic_body(
            model="claude-opus-5-6", messages=[{"role": "user", "content": "one more"}]))
        assert r.status_code == 200 and len(up.requests) == before + 1
        assert json.loads(up.requests[-1].content)["model"] == "claude-sonnet-5-6"


async def test_fallback_is_tried_once_and_a_failing_fallback_is_passed_on(tmp_path):
    up = Upstream(lambda r: _json(529, OVERLOADED))
    async with running_app(tmp_path, up, fallback_models={"a": "b", "b": "a"}) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(model="a"), headers=HEADERS)
        assert r.status_code == 529 and len(up.requests) == 2  # a, then b once; no ping-pong


async def test_caller_mistakes_never_go_to_the_fallback(tmp_path):
    up = Upstream(lambda r: _json(400, b'{"type":"error","error":{"type":"invalid_request_error","message":"no"}}'))
    async with running_app(tmp_path, up, fallback_models={"a": "b"}) as (app, client):
        for _ in range(7):
            r = await client.post("/anthropic/v1/messages", json=anthropic_body(model="a"), headers=HEADERS)
            assert r.status_code == 400
        assert len(up.requests) == 7


async def test_unreachable_provider_counts_and_pauses(tmp_path):
    def down(r):
        raise httpx.ConnectError("refused", request=r)
    up = Upstream(down)
    async with running_app(tmp_path, up) as (app, client):
        for _ in range(5):
            r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEADERS)
            assert r.status_code == 502
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEADERS)
        assert r.status_code == 529 and len(up.requests) == 5


# ------------------------------------------------------------------ odd answers are passed on, never crash
@pytest.mark.parametrize("status,body,ctype", [
    (500, b"<html><body>Internal Server Error</body></html>", "text/html"),
    (503, b"", "text/plain"),
    (502, b"\x00\xff\xfe garbage", "application/octet-stream"),
    (429, b'{"error":{"type":"rate_limit_error"}}', "application/json"),
    (200, b'{"truncated": ', "application/json"),
])
async def test_odd_answers_pass_through(tmp_path, status, body, ctype):
    up = Upstream(lambda r: httpx.Response(status, content=body, headers={"content-type": ctype,
                                                                          "retry-after": "7"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEADERS)
        assert r.status_code == status and r.content == body
        if status == 429:
            assert r.headers["retry-after"] == "7"  # the provider's own advice reaches the agent
        assert (await client.get("/healthz")).status_code == 200


async def test_stream_that_ends_early_is_passed_on(tmp_path):
    cut = sse([("message_start", {"type": "message_start", "message": {"id": "m", "type": "message", "role": "assistant",
                                                                        "model": "claude-sonnet-5-6", "content": [],
                                                                        "usage": {"input_tokens": 5, "output_tokens": 0}}}),
               ("content_block_start", {"type": "content_block_start", "index": 0,
                                        "content_block": {"type": "text", "text": ""}})])[:-3]  # cut mid-event
    up = Upstream(lambda r: httpx.Response(200, content=cut, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEADERS)
        assert r.status_code == 200 and r.content.startswith(cut[:40])
        await app.state.wd.drain()
        assert (await client.get("/healthz")).status_code == 200


async def test_overload_event_inside_a_stream_is_passed_on(tmp_path):
    raw = sse([("error", {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}})])
    up = Upstream(lambda r: httpx.Response(200, content=raw, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEADERS)
        assert r.status_code == 200 and b"overloaded_error" in r.content


async def test_settings_reject_a_bad_fallback_table(tmp_path):
    async with running_app(tmp_path) as (app, client):
        with pytest.raises(ValueError):
            await app.state.wd.update_settings({"fallback_models": {"a": 3}})
        with pytest.raises(ValueError):
            await app.state.wd.update_settings({"breaker_failures": 0})
        await app.state.wd.update_settings({"fallback_models": {"claude-opus-5-6": "claude-sonnet-5-6"},
                                            "breaker_failures": 3})
        assert app.state.wd.settings.breaker_failures == 3
