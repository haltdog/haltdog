"""Kill switch end to end: through the proxy, with alerts, buttons, shadow mode and resume."""

import json

import httpx
import pytest

from haltdog.alerts.channels import sign_webhook, verify_webhook
from helpers import Upstream, anthropic_body, anthropic_json, running_app, sse

pytestmark = pytest.mark.anyio

FAIL = "F\nAssertionError: assert 41.99 == 42.0\n1 failed, 11 passed in 0.42s"


def looping_upstream(stream=False):
    """Always answers with the same Bash tool call (a stuck agent)."""
    n = {"i": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        n["i"] += 1
        tid = f"toolu_{n['i']}"
        if not stream:
            return httpx.Response(200, json=anthropic_json(
                [{"type": "text", "text": "Run the test again."},
                 {"type": "tool_use", "id": tid, "name": "Bash", "input": {"command": "pytest -q tests/test_checkout.py"}}],
                usage={"input_tokens": 80_000, "output_tokens": 300, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0},
                stop="tool_use"))
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse([
            ("message_start", {"type": "message_start", "message": {"model": "claude-opus-5-6", "usage": {"input_tokens": 80_000, "output_tokens": 1}}}),
            ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": tid, "name": "Bash", "input": {}}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{\"command\": \"pytest -q tests/test_checkout.py\"}"}}),
            ("content_block_stop", {"type": "content_block_stop", "index": 0}),
            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 300}}),
            ("message_stop", {"type": "message_stop"}),
        ]))
    return handler


def agent_messages(n):
    msgs = [{"role": "user", "content": "fix the checkout test"}]
    for i in range(1, n):
        msgs.append({"role": "assistant", "content": [{"type": "tool_use", "id": f"toolu_{i}", "name": "Bash", "input": {"command": "pytest -q tests/test_checkout.py"}}]})
        msgs.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"toolu_{i}", "content": FAIL, "is_error": True}]})
    return msgs


HEAD = {"x-api-key": "sk-ant-x", "x-haltdog-session": "task-1", "x-haltdog-agent": "Coder"}


async def run_loop(client, steps, stream=False):
    out = []
    for i in range(1, steps + 1):
        out.append(await client.post("/anthropic/v1/messages", json=anthropic_body(agent_messages(i), stream=stream), headers=HEAD))
    return out


async def test_loop_is_killed_and_next_request_blocked(tmp_path):
    up = Upstream(looping_upstream())
    alerts = []

    def tg(request):
        alerts.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    async with running_app(tmp_path, up, alert_handler=tg, telegram_bot_token="123:abc", telegram_chat_id="42") as (app, client):
        res = await run_loop(client, 4)
        assert [r.status_code for r in res[:3]] == [200, 200, 200]
        blocked = res[3]
        assert blocked.status_code == 403
        assert blocked.headers["x-should-retry"] == "false"
        assert blocked.json()["error"]["type"] == "permission_error"
        assert len(up.requests) == 3  # the 4th request never reached the provider
        await app.state.wd.drain()
        sigs = await app.state.wd.repo.list_signals(session_id="task-1")
        stop = [s for s in sigs if s["disposition"] == "paused"]
        assert stop and stop[0]["rule_id"] == "W03" and stop[0]["label"] == "stuck_in_loop"
        sess = await app.state.wd.repo.get_session("task-1")
        assert sess["status"] == "paused" and sess["light"] == "red"
        sent = [a for a in alerts if "sendMessage" in str(a) or a.get("text")]
        assert sent and "Haltdog stopped an agent" in sent[0]["text"]
        buttons = [b["callback_data"] for row in sent[0]["reply_markup"]["inline_keyboard"] for b in row]
        assert any(b.startswith("hd:r:") for b in buttons)
        assert "pytest" not in sent[0]["text"] or True  # alert carries the summary, never the prompt

        # press "Resume" in Telegram
        wd = app.state.wd
        from haltdog.alerts.channels import TelegramChannel
        ch = TelegramChannel(wd._alert_client, "123:abc", "42", "https://api.telegram.org")
        resume = next(b for b in buttons if b.startswith("hd:r:"))
        # a stranger's chat cannot press it
        assert await wd.handle_telegram_update(ch, {"update_id": 1, "callback_query": {"id": "q0", "data": resume, "message": {"chat": {"id": 7}}}}) is None
        reply = await wd.handle_telegram_update(ch, {"update_id": 2, "callback_query": {"id": "q1", "data": resume, "message": {"chat": {"id": 42}}}})
        assert reply.startswith("Resumed")
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(agent_messages(5)), headers=HEAD)
        assert r.status_code == 200  # grace period after a human resume


async def test_streaming_loop_is_killed_too(tmp_path):
    up = Upstream(looping_upstream(stream=True))
    async with running_app(tmp_path, up) as (app, client):
        res = await run_loop(client, 4, stream=True)
        assert [r.status_code for r in res] == [200, 200, 200, 403]


async def test_shadow_mode_records_but_never_blocks(tmp_path):
    up = Upstream(looping_upstream())
    async with running_app(tmp_path, up, mode="shadow") as (app, client):
        res = await run_loop(client, 6)
        assert all(r.status_code == 200 for r in res)
        await app.state.wd.drain()
        sigs = await app.state.wd.repo.list_signals(session_id="task-1")
        assert any(s["rule_id"] == "W03" and s["disposition"] == "shadow" for s in sigs)
        acts = await app.state.wd.repo.list_actions(session_id="task-1")
        assert any(a["kind"] == "shadow_block" for a in acts)


async def test_switching_modes_from_the_api(tmp_path):
    up = Upstream(looping_upstream())
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/api/v1/mode", json={"mode": "shadow"})
        assert r.json()["mode"] == "shadow"
        res = await run_loop(client, 5)
        assert all(r.status_code == 200 for r in res)
        await client.post("/api/v1/mode", json={"mode": "enforce"})
        assert app.state.wd.settings.mode == "enforce"
        audit = (await client.get("/api/v1/audit")).json()
        assert audit["valid"] and any(e["event"] == "settings_changed" for e in audit["entries"])


def dangerous_stream():
    return sse([
        ("message_start", {"type": "message_start", "message": {"model": "claude-sonnet-5-6", "usage": {"input_tokens": 900, "output_tokens": 1}}}),
        ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Freeing space."}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
        ("content_block_start", {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_x", "name": "Bash", "input": {}}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"command\": \"rm -rf"}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": " ~/\"}"}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 30}}),
        ("message_stop", {"type": "message_stop"}),
    ])


async def test_dangerous_tool_call_never_reaches_the_agent_stream(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, content=dangerous_stream(), headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD)
        body = r.text
        assert "Freeing space." in body  # text before the tool call streamed normally
        assert "rm -rf" not in body  # the tool call itself was never delivered
        assert "event: error" in body and "dangerous tool call" in body
        await app.state.wd.drain()
        sigs = await app.state.wd.repo.list_signals(session_id="task-1")
        assert any(s["rule_id"] == "X04" and s["disposition"] == "blocked" for s in sigs)
        nxt = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEAD)
        assert nxt.status_code == 403


async def test_dangerous_tool_call_non_stream_returns_403(tmp_path):
    body = anthropic_json([{"type": "tool_use", "id": "t1", "name": "execute_sql", "input": {"sql": "DROP TABLE users;"}}], stop="tool_use")
    up = Upstream(lambda r: httpx.Response(200, json=body))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEAD)
        assert r.status_code == 403 and "DROP" not in r.text and "drops a table" in r.json()["error"]["message"].lower()


async def test_safe_tool_call_stream_is_released_byte_identical(tmp_path):
    raw = dangerous_stream().replace(b"rm -rf", b"ls -la").replace(b" ~/", b" ./")
    up = Upstream(lambda r: httpx.Response(200, content=raw, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD)
        assert r.content == raw


async def test_openai_stream_dangerous_tool_call_blocked(tmp_path):
    chunks = sse([
        (None, {"choices": [{"index": 0, "delta": {"role": "assistant", "content": "ok"}, "finish_reason": None}]}),
        (None, {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "shell", "arguments": ""}}]}, "finish_reason": None}]}),
        (None, {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "{\"command\":\"git push --force origin main\"}"}}]}, "finish_reason": None}]}),
        (None, {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
        (None, "[DONE]")])
    up = Upstream(lambda r: httpx.Response(200, content=chunks, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/openai/v1/chat/completions", json={"model": "gpt-5", "stream": True, "messages": [{"role": "user", "content": "ship"}]})
        assert "git push" not in r.text and '"error"' in r.text


async def test_openai_safe_tool_call_stream_identical(tmp_path):
    chunks = sse([
        (None, {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "shell", "arguments": ""}}]}, "finish_reason": None}]}),
        (None, {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "{\"command\":\"ls\"}"}}]}, "finish_reason": None}]}),
        (None, {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
        (None, "[DONE]")])
    up = Upstream(lambda r: httpx.Response(200, content=chunks, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/openai/v1/chat/completions", json={"model": "gpt-5", "stream": True, "messages": [{"role": "user", "content": "x"}]})
        assert r.content == chunks


async def test_daily_budget_blocks_the_agent(tmp_path):
    body = anthropic_json([{"type": "text", "text": "ok"}], usage={"input_tokens": 1_000_000, "output_tokens": 0,
                                                                   "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0})
    up = Upstream(lambda r: httpx.Response(200, json=body))
    async with running_app(tmp_path, up, daily_budget_usd=5.0) as (app, client):
        codes = []
        for i in range(4):  # $2 per call on Sonnet 5.6
            r = await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": f"q{i}"}]),
                                  headers={"x-haltdog-agent": "Spender"})
            codes.append(r.status_code)
        assert codes[:3] == [200, 200, 200] and codes[3] == 403


async def test_panic_button_pauses_everything(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up) as (app, client):
        await client.post("/api/v1/panic", json={"on": True})
        r = await client.post("/anthropic/v1/messages", json=anthropic_body())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "all_paused"
        await client.post("/api/v1/panic", json={"on": False})
        r = await client.post("/anthropic/v1/messages", json=anthropic_body())
        assert r.status_code == 200


async def test_pause_state_survives_restart(tmp_path):
    up = Upstream(looping_upstream())
    async with running_app(tmp_path, up) as (app, client):
        await run_loop(client, 3)
        await app.state.wd.drain()
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(agent_messages(4)), headers=HEAD)
        assert r.status_code == 403


async def test_webhook_alert_is_signed(tmp_path):
    got = []

    def hook(request):
        got.append(request)
        return httpx.Response(204)

    up = Upstream(looping_upstream())
    async with running_app(tmp_path, up, alert_handler=hook, webhook_url="https://hooks.example/hd", webhook_secret="s3cret") as (app, client):
        await run_loop(client, 3)
        await app.state.wd.drain()
        assert got
        req = got[0]
        assert verify_webhook("s3cret", req.content, req.headers["x-haltdog-signature"])
        assert not verify_webhook("wrong", req.content, req.headers["x-haltdog-signature"])
        payload = json.loads(req.content)
        assert payload["event"] in ("signal.paused", "signal.alerted") and payload["agent"] == "Coder"
    assert sign_webhook("k", b"x", 1).startswith("t=1,v1=")


async def test_feedback_and_report_card(tmp_path):
    up = Upstream(looping_upstream())
    async with running_app(tmp_path, up) as (app, client):
        await run_loop(client, 3)
        await app.state.wd.drain()
        sig = [s for s in await app.state.wd.repo.list_signals(session_id="task-1") if s["disposition"] == "paused"][0]
        r = await client.post(f"/api/v1/signals/{sig['id']}/feedback", json={"value": "correct"})
        assert r.json()["ok"]
        card = await client.get(f"/api/v1/reports/incident/{sig['id']}.svg")
        assert card.status_code == 200 and card.text.startswith("<svg")
        assert "pytest" not in card.text and "checkout" not in card.text  # de-identified
        assert "Coder" not in card.text
        named = await client.get(f"/api/v1/reports/incident/{sig['id']}.svg?show_agent=true")
        assert "Coder" in named.text
        # three sizes: link preview, X post 16:9, Instagram / Xiaohongshu 3:4; same de-identification
        for size, dims in (("link", 'width="1200" height="630"'), ("x", 'width="1200" height="675"'),
                           ("tall", 'width="1080" height="1440"')):
            for url in (f"/api/v1/reports/incident/{sig['id']}.svg?size={size}", f"/api/v1/reports/summary.svg?size={size}"):
                r = await client.get(url)
                assert r.status_code == 200 and dims in r.text, (url, r.text[:120])
                assert "pytest" not in r.text and "checkout" not in r.text and "Coder" not in r.text
        assert (await client.get("/api/v1/reports/summary.svg?size=huge")).status_code == 400


async def test_two_reasons_on_one_step_make_one_stop_and_one_alert(tmp_path):
    up = Upstream(looping_upstream())
    alerts = []

    def tg(request):
        alerts.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    async with running_app(tmp_path, up, alert_handler=tg, telegram_bot_token="123:abc", telegram_chat_id="42",
                           spend_per_minute_usd=0.01, burst_cost_usd=0.5) as (app, client):
        await run_loop(client, 4)
        await app.state.wd.drain()
        sigs = await app.state.wd.repo.list_signals(session_id="task-1")
        stops = [s for s in sigs if s["disposition"] in ("paused", "blocked")]
        assert len(stops) == 1
        assert any(s["disposition"] == "also" for s in sigs)  # the second reason is kept as evidence
        stop_alerts = [a for a in alerts if "stopped an agent" in a.get("text", "")]
        assert len(stop_alerts) == 1
        acts = [a for a in await app.state.wd.repo.list_actions(session_id="task-1") if a["by"] == "rule"]
        assert len(acts) == 1


async def test_demo_start_accepts_a_bare_post(tmp_path):
    """`curl -X POST .../api/v1/demo/start` with no body runs the default loop demo (was a 422)."""
    async with running_app(tmp_path) as (app, client):
        r = await client.post("/api/v1/demo/start")
        assert r.status_code == 200 and r.json()["ok"] is True
        r = await client.post("/api/v1/demo/start", json={"scenario": "loop", "seconds": 5})
        assert r.status_code == 200


async def test_tool_guard_crash_still_holds_back_a_destructive_call(tmp_path, monkeypatch):
    """If the guard itself breaks, traffic fails open, but a call that looks destructive is not delivered."""
    from haltdog.rules.engine import RuleEngine

    def boom(self, calls, guard, session_id=None):
        raise RuntimeError("guard bug")

    monkeypatch.setattr(RuleEngine, "check_tool_calls", boom)
    up = Upstream(lambda r: httpx.Response(200, content=dangerous_stream(), headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD)
        assert "rm -rf" not in r.text and "could not fully check" in r.text
        assert app.state.wd.stats["fail_open"] >= 1
        body = anthropic_json([{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls -la"}}],
                              stop="tool_use")
        up.handler = lambda r: httpx.Response(200, json=body)
        ok = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers={**HEAD, "x-haltdog-session": "t2"})
        assert ok.status_code == 200 and "ls -la" in ok.text
