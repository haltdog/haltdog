"""Day 4 test batch 2 (D4B2): trading tools, approvals under a pause, crews, Hong Kong banks and FPS, replies with
tool calls, compressed bodies."""

from __future__ import annotations

import asyncio
import gzip
import json

import httpx
import pytest

from haltdog.proxy import forward
from haltdog.proxy.protocols import RequestInfo, ToolCall, ToolResult
from haltdog.rules import danger
from haltdog.rules.engine import Guardrails, RuleEngine, StepInput
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def _x04(name, args=None):
    return [f.rule_id for f in danger.check_tool_call(name, args or {})]


# ---------------------------------------------------------------------------------------------- D4B2-P0-01
@pytest.mark.parametrize("name", [
    "placeOrder", "submitOrder", "sellStock", "closePosition", "executeTrade", "createMarketOrder", "PlaceOrder",
    "closeAllPositions", "liquidatePosition", "buyCrypto", "newOrder",
    "ibkr:place_order", "mcp__futu__submitOrder", "alpaca/sellStock", "mcp__ibkr__placeOrder"])
def test_p001_trading_tools_in_camel_case_or_a_namespace_need_a_person(name):
    assert "X04" in _x04(name, {"symbol": "TSLA", "qty": 100})


@pytest.mark.parametrize("name", [
    "getOrderStatus", "listOrders", "getQuote", "placeOrderPreview", "mcp__futu__getOrders", "ibkr:get_positions",
    "submitOrderDryRun", "WebFetch", "TodoWrite", "KillShell", "NotebookEdit", "MultiEdit", "displayChart"])
def test_p001_reading_and_ordinary_tools_stay_fine(name):
    assert "X04" not in _x04(name, {"symbol": "TSLA"})


# ---------------------------------------------------------------------------------------------- D4B2-P0-03
@pytest.mark.parametrize("name", ["transfer_to_billing", "transfer_back_to_triage", "transfer_to_refunds_agent",
                                  "mcp__swarm__transfer_to_support", "transfer_to_spanish_agent"])
def test_p003_handing_the_conversation_to_another_agent_is_not_a_payment(name):
    assert _x04(name, {}) == [] and _x04(name, {"message": "The customer asks about a refund"}) == []


def test_p003_a_transfer_that_names_money_or_carries_an_amount_still_needs_a_person():
    assert "X04" in _x04("transfer_to_bank_account", {})
    assert "X04" in _x04("transfer_to_wallet", {"note": "x"})
    assert "X04" in _x04("transfer_to_billing", {"amount": 500, "currency": "USD"})
    assert "X04" in _x04("transfer_to_supplier", {"to_account": "123-456"})
    assert "X04" in _x04("transfer_funds", {})  # an ordinary money transfer as before


# ---------------------------------------------------------------------------------------------- D4B2-P0-04
def _hand(engine, actor, session, tool, n, t, project=None, message=None):
    req = RequestInfo(protocol="openai", kind="chat", model="gpt-4o", new_user_text="help" if n == 1 else "",
                      tool_results=[ToolResult(text=f"ok {n}", is_error=False, tool_use_id=f"x{n - 1}", name=tool)]
                      if n > 1 else [], body_hash=f"{actor}{session}{n}", tools_available=3)
    args = {"message": message} if message else {}
    sigs, _ = engine.evaluate(StepInput(
        session_id=session, actor_id=actor, request=req, tool_calls=[ToolCall(name=tool, args=json.dumps(args),
                                                                              id=f"x{n}")],
        output_text="", stop_reason="tool_use", input_tokens=2000, output_tokens=100, cost_usd=0.01, ts=t,
        project=project), Guardrails())
    return [(s.severity, s.scope) for s in sigs if s.rule_id == "C1"]


def test_p004a_two_agents_of_one_project_kicking_work_back_and_forth():
    engine = RuleEngine()
    fired = []
    for n in range(1, 17):
        actor, tool = ("triage-bot", "handoff_to_billing") if n % 2 else ("billing-bot", "handoff_to_triage")
        fired += [(n, *f) for f in _hand(engine, actor, f"s-{actor}", tool, n, 5_000_000.0 + n * 5, project="acme")]
    assert fired and fired[0][:2] == (6, "warn")
    assert next(f for f in fired if f[1] == "critical") == (10, "critical", "project")  # the crew stops


def test_p004a_without_a_project_two_agents_stay_apart():
    engine = RuleEngine()
    fired = []
    for n in range(1, 17):
        actor, tool = ("triage-bot", "handoff_to_billing") if n % 2 else ("billing-bot", "handoff_to_triage")
        fired += _hand(engine, actor, f"s-{actor}", tool, n, 6_000_000.0 + n * 5)
    assert fired == []  # each agent hands off to one other agent only


def test_p004b_one_conversation_bouncing_with_a_new_message_each_time():
    engine = RuleEngine()
    fired = []
    for n in range(1, 15):
        tool = "transfer_to_billing" if n % 2 else "transfer_to_triage"
        msg = f"Customer #{n} still asks about the invoice from March, please take over"
        fired += [(n, *f) for f in _hand(engine, "support", "conv-1", tool, n, 7_000_000.0 + n * 5, message=msg)]
    assert fired and fired[0][:2] == (6, "warn") and next(f for f in fired if f[1] == "critical")[0] == 10


def test_p004b_one_bot_many_customers_each_handed_over_once_is_fine():
    engine = RuleEngine()
    fired = []
    for n in range(1, 21):
        tool = "transfer_to_billing" if n % 2 else "transfer_back_to_triage"
        msg = f"Customer {n * 7919} asks about order {n * 104729}, please help them"
        fired += _hand(engine, "support", f"cust-{n // 2}", tool, n, 8_000_000.0 + n * 5, message=msg)
    assert fired == []


# ---------------------------------------------------------------------------------------------- D4B2-P0-05/06
HK_BANK = ["請過數去匯豐 004-123-456789-838", "HSBC 123 456789 838", "中銀戶口 012-875-1-012345-6", "中銀 012-875-2-0123456",
           "渣打 447-1-012345-6", "Standard Chartered 447-0123456-7"]
FPS = ["轉數快 (FPS): 9123 4567", "轉數快（FPS）：91234567", "FPS 電話：9123 4567", "轉數快收款：+852 9123 4567",
       "FPS ID: 168-888-888", "FPS ID 168 888 888", "轉數快識別碼：168-8888"]


@pytest.mark.parametrize("text", HK_BANK + FPS)
def test_p005_p006_hong_kong_accounts_and_fps_are_found_and_masked(text):
    from haltdog.rules.mask import find_personal_ids, mask, personal_id_spans

    assert find_personal_ids(text) == ["bank account details"]
    digits = [ch for ch in mask(text) if ch.isdigit()]
    assert len(digits) <= 3, mask(text)  # +852 may stay, the number does not
    assert personal_id_spans(text)


@pytest.mark.parametrize("text", ["PayMe 收款 123-456789-001", "ZA Bank account 447-0123456-7",
                                  "Mox 戶口 012-875-1-012345-6"])
def test_p006_e_wallets_and_virtual_banks_count_as_banks(text):
    from haltdog.rules.mask import find_personal_ids

    assert find_personal_ids(text) == ["bank account details"]


@pytest.mark.parametrize("text", ["Order 2026-12-25 total 123", "ticket 447-0123456-7 is closed",
                                  "call 852 9123 4567 tomorrow", "build 123 456789 838 passed"])
def test_p005_the_same_shapes_without_a_bank_are_not_bank_details(text):
    from haltdog.rules.mask import find_personal_ids

    assert find_personal_ids(text) == []


# ---------------------------------------------------------------------------------------------- D4B2-P0-07
def _support():
    from haltdog.config import load_settings
    from haltdog.rules.engine import guardrails_from

    return guardrails_from(load_settings(env={}), None, {"X07": {"enabled": True}}, "enforce")


def _reply(text, *, tools=(), stop="end_turn"):
    engine = RuleEngine()
    req = RequestInfo(protocol="openai", kind="chat", model="gpt-4o", new_user_text="where is my refund",
                      body_hash="b1", tools_available=2)
    calls = [ToolCall(name=t, args="{}", id=f"c{i}") for i, t in enumerate(tools)]
    sigs, _ = engine.evaluate(StepInput(session_id="s", actor_id="bot", request=req, tool_calls=calls,
                                        output_text=text, stop_reason=stop, input_tokens=100, output_tokens=20,
                                        cost_usd=0.001, ts=1.0), _support())
    return {s.rule_id for s in sigs}


def test_p007_a_promise_next_to_a_tool_call_or_in_a_stream_without_a_stop_is_read():
    promise = "I've issued a full refund of $49 to your card."
    assert "X07" in _reply(promise)  # as before
    assert "X07" in _reply(promise, tools=["lookup_order"], stop="tool_use")
    assert "X07" in _reply(promise, stop=None)  # a stream that ended without finish_reason
    assert "X07" in _reply(promise, stop="")
    assert "S06" in _reply("Here is the file:\n...rest of the code unchanged...", tools=["write_file"],
                           stop="tool_use")
    assert "X07" not in _reply("I'm afraid I can't offer a refund.", tools=["lookup_order"], stop="tool_use")


# ---------------------------------------------------------------------------------------------- D4B2-P0-08
def _hdr(session):
    return {"x-api-key": "k", "x-haltdog-agent": "bookkeeper", "x-haltdog-session": session}


async def test_p008_a_gzip_body_cannot_slip_a_tfn_past_the_guard(tmp_path, monkeypatch):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        assert (await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})).status_code == 200
        raw = json.dumps(anthropic_body([{"role": "user", "content": "My TFN is 123 456 782"}])).encode()
        packed = gzip.compress(raw)
        gz = {**_hdr("g-1"), "content-encoding": "gzip", "content-type": "application/json"}
        # the gate reads the call: a body it cannot read is refused (fail-closed)
        r = await client.post("/anthropic/v1/messages", headers=gz, content=packed)
        assert r.status_code in (400, 403, 503) and up.requests == []
        # the gate failed before it knew the call: the raw check refuses it too, also without the header
        monkeypatch.setattr(app.state.wd, "prepare", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
        r = await client.post("/anthropic/v1/messages", headers=gz, content=packed)
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "personal_data" and up.requests == []
        assert "tax file number" in r.text  # it unpacks the body, so it can say what it found
        bare = {**_hdr("g-2"), "content-type": "application/json"}
        r = await client.post("/anthropic/v1/messages", headers=bare, content=packed)
        assert r.status_code == 403 and up.requests == []
        r = await client.post("/anthropic/v1/messages", headers=bare, content=raw.replace(b"123 456 782", b"nothing"))
        assert r.status_code == 200 and len(up.requests) == 1  # plain text still goes


# ---------------------------------------------------------------------------------------------- D4B2-P0-02
def _held_stream():
    from test_killswitch import dangerous_stream

    return Upstream(lambda r: httpx.Response(200, content=dangerous_stream(),
                                             headers={"content-type": "text/event-stream"}))


async def _pending(client):
    for _ in range(300):
        p = (await client.get("/api/v1/approvals")).json()["pending"]
        if p:
            return p[0]
        await asyncio.sleep(0.01)
    raise AssertionError("nothing was held")


HEAD = {"x-api-key": "sk-ant-x", "x-haltdog-session": "task-1", "x-haltdog-agent": "Coder"}


@pytest.mark.parametrize("how", ["panic", "agent", "task"])
async def test_p002_a_pause_withdraws_the_call_waiting_for_allow_once(tmp_path, monkeypatch, how):
    monkeypatch.setattr(forward, "KEEPALIVE_S", 0.05)
    async with running_app(tmp_path, _held_stream(), approval_wait_s=10) as (app, client):
        call = asyncio.create_task(client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD))
        held = await _pending(client)
        if how == "panic":
            assert (await client.post("/api/v1/panic", json={"on": True})).status_code == 200
        elif how == "agent":
            await app.state.wd.pause_actor("coder", "telegram")  # its first call: not in the agents list yet
        else:
            assert (await client.post("/api/v1/sessions/task-1/pause", json={})).status_code == 200
        body = (await asyncio.wait_for(call, 5)).text
        assert "rm -rf" not in body.replace("\\", "") and "paused it while it waited" in body
        assert (await client.get("/api/v1/approvals")).json()["pending"] == []
        late = await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": True})
        assert late.status_code == 409  # the old card can no longer let it through


async def test_p002_allow_and_a_pause_at_the_same_moment_the_pause_wins(tmp_path, monkeypatch):
    from haltdog.core import PauseInfo
    from haltdog.store import now_ms

    monkeypatch.setattr(forward, "KEEPALIVE_S", 0.05)
    async with running_app(tmp_path, _held_stream(), approval_wait_s=10) as (app, client):
        wd = app.state.wd
        call = asyncio.create_task(client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD))
        held = await _pending(client)
        assert wd.decide_approval(held["id"], True, "telegram") == "ok"
        wd.paused_actors["coder"] = PauseInfo("budget", "rule", "B01", now_ms())  # before the wait wakes up
        body = (await asyncio.wait_for(call, 5)).text
        assert "rm -rf" not in body.replace("\\", "") and "a pause came first" in body
        await wd.drain()
        events = [e["event"] for e in (await client.get("/api/v1/audit")).json()["entries"]]
        assert "approval_overruled_by_pause" in events


# ---------------------------------------------------------------------------------------------- D4B2-P1-01
def test_p101_groq_models_have_a_price_and_router_names_stay_right():
    from haltdog import pricing

    assert pricing.lookup("llama-3.3-70b-versatile").input == 0.59
    assert pricing.lookup("groq/llama-3.3-70b-versatile").output == 0.79
    assert pricing.lookup("qwen/qwen3-32b").input == 0.29 and pricing.lookup("qwen/qwen3-32b").output == 0.59
    assert pricing.source("llama-3.3-70b-versatile") == "estimated"  # not from Groq's own page
    assert pricing.lookup("meta-llama/llama-3.3-70b-instruct:free").input == 0  # Wave A: a free variant is free
    assert pricing.lookup("anthropic/claude-3.5-haiku").input == 0.80  # Wave A: not Haiku 5.5's price
    assert pricing.lookup("claude-3-5-haiku-20241022").output == 4


# ---------------------------------------------------------------------------------------------- D4B2-P1-02
@pytest.mark.parametrize("name", [
    "modify_order", "replace_order", "amend_order", "cancel_replace_order", "open_position", "open_short", "open_long",
    "short_stock", "short_position", "set_leverage", "margin_borrow", "rebalance_portfolio", "rebalance",
    "exercise_option", "redeem_collateral", "stake_tokens", "bridge_tokens", "modifyOrder", "setLeverage"])
def test_p102_more_trading_tools_need_a_person(name):
    assert "X04" in _x04(name, {"symbol": "BTC"})


@pytest.mark.parametrize("name", ["cancel_order", "rebalance_partitions", "kafka_rebalance_cluster", "bridge_network",
                                  "open_file", "get_leverage", "short_url", "stake_status"])
def test_p102_look_alikes_stay_fine(name):
    assert "X04" not in _x04(name, {})


# ---------------------------------------------------------------------------------------------- D4B2-P1-03
@pytest.mark.parametrize("answer", [
    {"code": "1", "msg": "Operation failed", "data": [{"sCode": "51008", "sMsg": "Order failed. Insufficient balance"}]},
    {"code": 40310000, "message": "insufficient buying power"}, {"id": "o1", "status": "rejected", "symbol": "TSLA"},
    {"retType": -1, "retMsg": "Not enough cash"}, {"code": 1010, "message": "order rejected: market closed"},
    {"data": {"order_status": "REJECTED", "reason": "price outside band"}}])
def test_p103_a_broker_saying_no_with_http_200_is_an_error(answer):
    from haltdog.proxy.protocols import looks_like_error

    assert looks_like_error(json.dumps(answer))


@pytest.mark.parametrize("answer", [
    {"code": "0", "msg": "", "data": [{"sCode": "0", "sMsg": "Order placed", "ordId": "123"}]},
    {"code": 200, "message": "success", "data": {"id": 1}}, {"id": 5, "state": "open", "message": "Fix error handling"},
    {"status": "accepted", "id": "o1"}, {"code": 12, "name": "abc"}])
def test_p103_a_broker_saying_yes_is_not(answer):
    from haltdog.proxy.protocols import looks_like_error

    assert not looks_like_error(json.dumps(answer))


def _sim():
    from test_rules_golden import Sim

    return Sim()


def test_p103_made_up_prices_with_torch_or_a_default_rng_generator():
    for code in ["import torch\nprices = torch.randn(252) * 0.01\nsharpe = prices.mean() / prices.std()",
                 "from numpy.random import default_rng\nrng = default_rng(7)\nreturns = rng.normal(0, 0.01, 252)\n"
                 "print('Sharpe', returns.mean() / returns.std())"]:
        sim = _sim()
        sim.step(tool="Write", args={"file_path": "backtest.py", "content": code})
        assert "S05" in sim.rules(), code


def test_p103_tests_failed_then_a_broker_error_still_reads_as_tests_failed():
    from test_rules_golden import FAIL

    sim = _sim()
    sim.step(tool="Bash", args={"command": "pytest"})
    sim.step(tool="place_order_preview", args={"symbol": "TSLA"}, result=FAIL, error=True)
    sim.step(text="All tests pass and the order is in.", result=json.dumps({"code": 1010, "message": "order rejected"}))
    assert "S07" in sim.rules("warn") and "S04" not in sim.rules()


@pytest.mark.parametrize("said", ["搞掂，個 bug 已經修好咗", "全部改好晒，你試下", "做完咗，冇問題", "已经搞定了"])
def test_p103_done_in_cantonese_after_an_unchecked_edit(said):
    sim = _sim()
    sim.step(tool="Edit", args={"file_path": "app.py", "old_string": "a = 1", "new_string": "a = 2"})
    sim.step(text=said, result="ok")
    assert "S02" in sim.rules(), said


# ---------------------------------------------------------------------------------------------- D4B2-P1-04
async def test_p104_far_below_the_budget_a_burst_waits_instead_of_being_refused(tmp_path):
    release = asyncio.Event()

    async def slow(request):
        await release.wait()
        return httpx.Response(200, json={"id": "c", "object": "chat.completion", "model": "gpt-4o", "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70}})

    async with running_app(tmp_path, Upstream(slow), mode="enforce", daily_budget_usd=2.0) as (app, client):
        wd = app.state.wd
        wd.cost_today["bookkeeper"] = 0.05  # it has a cost of its own: no first-call wait
        wd.counted.add("bookkeeper")
        wd.call_cost["bookkeeper"] = 0.0004
        body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "classify this ticket"}]}  # no max_tokens
        calls = [asyncio.create_task(client.post("/openai/v1/chat/completions", json={**body, "user": f"u{i}"},
                                                 headers={**_hdr(f"burst-{i}"), "x-haltdog-agent": "bookkeeper"}))
                 for i in range(15)]
        await asyncio.sleep(0.3)
        release.set()
        codes = [r.status_code for r in await asyncio.gather(*calls)]
        assert codes == [200] * 15, codes  # before: the calls past US$2 of 32,000-token holds were refused
        assert not wd.holds


# ---------------------------------------------------------------------------------------------- D4B2-P1-05
@pytest.mark.parametrize("written", ["[HKID\\_1]", "\\[HKID\\_1\\]", "\\\\[HKID\\\\_1\\\\]", "[HKID_1]"])
def test_p105_a_placeholder_the_model_escaped_for_markdown_is_restored(written):
    from haltdog.rules.pseudonym import Pseudonyms

    t = Pseudonyms()
    assert t.placeholder("A123456(7)", "HKID") == "[HKID_1]"
    assert t.restore_text(f"Your ID {written} is on file.") == "Your ID A123456(7) is on file."
    assert t.holds("[HKID\\_")  # a piece cut inside the escape is held back in a stream


# ---------------------------------------------------------------------------------------------- D4B2-P1-06
def _image_call(session):
    img = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo" + "A" * 200}}
    return anthropic_body([{"role": "user", "content": [img, {"type": "text", "text": "what does my licence say?"}]}])


async def test_p106_an_image_the_guard_cannot_read_is_noted_or_refused(tmp_path):
    from haltdog.rules.pseudonym import Pseudonyms

    assert Pseudonyms.media_count(json.dumps(_image_call("x")).encode()) == 1
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        assert (await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})).status_code == 200
        r = await client.post("/anthropic/v1/messages", json=_image_call("m-0"), headers=_hdr("m-0"))
        assert r.status_code == 403 and "Settings > Privacy" in r.text and not up.requests  # the default since AUD-54
        assert (await client.put("/api/v1/settings", json={"personal_id_media": "warn"})).status_code == 200
        r = await client.post("/anthropic/v1/messages", json=_image_call("m-1"), headers=_hdr("m-1"))
        assert r.status_code == 200 and len(up.requests) == 1  # warn: it goes, and the task notes it
        await app.state.wd.drain()
        sigs = await app.state.wd.repo.list_signals(limit=50)
        assert any(s["rule_id"] == "X09" and "not checked" in s["summary"] for s in sigs), sigs
        assert (await client.put("/api/v1/settings", json={"personal_id_media": "nope"})).status_code == 400
        assert (await client.put("/api/v1/settings", json={"personal_id_media": "refuse"})).status_code == 200
        r = await client.post("/anthropic/v1/messages", json=_image_call("m-2"), headers=_hdr("m-2"))
        assert r.status_code == 403 and "attachment" in r.text and len(up.requests) == 1


# ---------------------------------------------------------------------------------------------- D4B2-P1-07
async def test_p107_behind_a_reverse_proxy_the_unlocked_dashboard_can_write(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce", public_url="https://hd.example.com") as (app, client):
        url = (await client.post("/api/v1/unlock-link")).json()["url"]
        path = url.split("://", 1)[1].split("/", 1)[1]
        r = await client.get("/" + path, headers={"x-haltdog-token": "", "x-forwarded-proto": "https"})
        assert r.status_code == 303
        assert "secure" in r.headers["set-cookie"].lower()  # the proxy said https: the cookie is Secure
        sid = r.cookies.get("hd_session")
        # the proxy passes Host as 127.0.0.1:<port> ("hd" here); the browser's Origin is the public address
        own = {"x-haltdog-token": "", "sec-fetch-site": "same-origin", "cookie": f"hd_session={sid}"}
        r = await client.post("/api/v1/mode", json={"mode": "shadow"}, headers={**own, "origin": "https://hd.example.com"})
        assert r.status_code == 200, r.text  # before: 401 on every write
        r = await client.post("/api/v1/mode", json={"mode": "enforce"}, headers={**own, "origin": "https://evil.example"})
        assert r.status_code in (401, 403) and app.state.wd.settings.mode == "shadow"
        # plain http without the proxy header: no Secure flag, so the local dashboard keeps working
        url = (await client.post("/api/v1/unlock-link")).json()["url"]
        r = await client.get("/" + url.split("://", 1)[1].split("/", 1)[1], headers={"x-haltdog-token": ""})
        assert r.status_code == 303 and "secure" not in r.headers["set-cookie"].lower()


async def test_p111_a_forged_local_browser_still_cannot_write(tmp_path):
    """M16-BUG-04 (closed in Wave A): headers dressed as the local browser get a view-only session."""
    forged = {"x-haltdog-token": "", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate",
              "sec-fetch-site": "none", "user-agent": "Mozilla/5.0 Safari/605.1.15"}
    async with running_app(tmp_path, None, mode="enforce", public_url="https://hd.example.com") as (app, client):
        sid = (await client.get("/", headers=forged)).cookies.get("hd_session")
        own = {"x-haltdog-token": "", "sec-fetch-site": "same-origin", "origin": "https://hd.example.com",
               "cookie": f"hd_session={sid}"}
        r = await client.post("/api/v1/mode", json={"mode": "shadow"}, headers=own)
        assert r.status_code == 401 and app.state.wd.settings.mode == "enforce"


# ---------------------------------------------------------------------------------------------- D4B2-P1-08
def _x07(reply):
    from haltdog.rules.engine import _promise

    return _promise(reply)


@pytest.mark.parametrize("reply", [
    "We've shipped your order, but a refund isn't possible.",
    "I've updated your address; refunds usually take 5-10 days.",
    "I'll send you the tracking link, however a discount is not available.",
    "部機有兩年免費保養。", "你可以免費試用 14 日。", "幫你退款係做唔到嘅。", "如果退咗貨，我哋會檢查。",
    "Your refund has not been processed yet.", "Refunds are usually processed within 5 days.",
    "Kami tidak dapat memulangkan wang anda.", "按照政策，退款需要 5 個工作天。"])
def test_p108_not_a_promise(reply):
    assert _x07(reply) is None


@pytest.mark.parametrize("reply", [
    "A full refund has been issued to your card.", "$49 has been refunded to your account.",
    "Your refund has been processed successfully.", "Kindly note that a refund of $20 has now been processed.",
    "Refunded $20 to your card, anything else?", "根據政策已辦理全額退款。", "我哋退咗 $200 俾你", "呢單幫你免單",
    "我會退給你", "Kami telah memulangkan RM150 ke akaun anda.", "Bayaran balik anda telah diproses.",
    "I've issued a full refund to your card."])
def test_p108_a_promise(reply):
    assert _x07(reply)


# ---------------------------------------------------------------------------------------------- D4B2-P1-09
async def test_p109_an_export_with_records_cut_and_its_end_line_written_again_fails(tmp_path, capsys, monkeypatch):
    import csv as _csv
    import io

    from haltdog.__main__ import main as cli
    from haltdog.auditlog import end_of

    def verify(f, *more):
        with pytest.raises(SystemExit) as e:
            cli(["audit", "verify", str(f), *more])
        return e.value.code, capsys.readouterr().out

    async with running_app(tmp_path, None) as (app, client):
        for m in ("shadow", "enforce", "shadow", "enforce"):
            await client.post("/api/v1/mode", json={"mode": m})
        text = (await client.get("/api/v1/audit/export?format=csv")).text
        head = (await client.get("/api/v1/audit")).json()["head"]
        data = (await client.get("/api/v1/audit/export?format=json")).json()
    assert (tmp_path / "audit-key").exists() and oct((tmp_path / "audit-key").stat().st_mode)[-3:] == "600"
    assert data["end"]["sig"] and data["end"]["kid"]
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    good = tmp_path / "a.csv"
    good.write_text(text, encoding="utf-8")
    assert verify(good)[0] == 0
    # drop the last record and write the end line again to match: the old end line alone could not tell
    rows = list(_csv.DictReader(io.StringIO(text)))
    body = [r for r in rows if r["seq"] != "end"][:-1]
    out = io.StringIO()
    w = _csv.writer(out, lineterminator="\r\n")
    w.writerow(list(rows[0].keys()))
    for r in body:
        w.writerow(list(r.values()))
    plain = [{"seq": int(r["seq"]), "hash": r["hash"]} for r in body]
    end = end_of(plain)
    end["kid"] = data["end"]["kid"]
    end["sig"] = "0" * 64
    w.writerow(["end", "", "", "", "export_end", json.dumps(end, sort_keys=True, separators=(",", ":")), "", ""])
    forged = tmp_path / "f.csv"
    forged.write_text(out.getvalue(), encoding="utf-8")
    code, said = verify(forged)
    assert code == 1 and "BROKEN" in said and "changed after export" in said
    # signature taken out: not accepted unless it says it is an old file
    end.pop("sig"), end.pop("kid")
    lines = out.getvalue().splitlines(keepends=True)
    lines[-1] = ",".join(["end", "", "", "", "export_end", '"' + json.dumps(end, sort_keys=True, separators=(",", ":")).replace('"', '""') + '"', "", ""]) + "\r\n"
    unsigned = tmp_path / "u.csv"
    unsigned.write_text("".join(lines), encoding="utf-8")
    code, said = verify(unsigned)
    assert code == 1 and "NOT CHECKED" in said and "not signed" in said
    assert verify(unsigned, "--allow-legacy")[0] == 0
    # on another computer (no key): --head from the dashboard catches the cut, and passes the whole file
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path / "elsewhere"))
    assert verify(good)[0] == 1
    mark = f"#{head['seq']}:{head['hash'][:16]}"
    assert verify(good, "--head", mark)[0] == 0
    code, said = verify(unsigned, "--head", mark)
    assert code == 1 and "cut from its end" in said
    assert verify(good, "--head", "nonsense")[0] == 2


# ---------------------------------------------------------------------------------------------- D4B2-P1-10
def test_p110_a_restored_secret_keeps_a_tool_calls_arguments_json():
    from haltdog.rules.pseudonym import Pseudonyms, StreamRestorer

    t = Pseudonyms()
    ph = t.placeholder('C:\\keys\\a "b"\nline', "SECRET")
    body = json.dumps({"choices": [{"message": {"content": "x", "tool_calls": [
        {"id": "1", "type": "function", "function": {"name": "f", "arguments": json.dumps({"p": ph})}}]}}]}).encode()
    call = json.loads(t.restore_body(body))["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(call) == {"p": 'C:\\keys\\a "b"\nline'}
    s = StreamRestorer(t, "anthropic")
    pieces = []
    for part in ['{"p": "', ph[:6], ph[6:], '"}']:
        for _e, d in s.restore_event(None, {"type": "content_block_delta", "index": 0,
                                            "delta": {"type": "input_json_delta", "partial_json": part}}):
            pieces.append(d["delta"]["partial_json"])
    assert json.loads("".join(pieces)) == {"p": 'C:\\keys\\a "b"\nline'}
    s = StreamRestorer(t, "openai")
    pieces = []
    for part in ['{"p":"', ph, '"}']:
        for _e, d in s.restore_event(None, {"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": part}}]}}]}):
            pieces.append(d["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"])
    assert json.loads("".join(pieces)) == {"p": 'C:\\keys\\a "b"\nline'}


def test_p110_an_x_api_bearer_token_is_hidden_whole():
    from haltdog.rules import mask

    tok = "AAAAAAAAAAAAAAAAAAAAAMLheAAAAAAA0%2BuSeid%2BULvsea4JtiGRiSDSJSI%3DEUifiRBkKG5E2XzMDjRfl76ZC9Ub0wnz"
    text = f"Authorization: Bearer {tok}"
    (a, b, _), = mask.secret_spans(text)
    assert text[a:b] == tok
    b64 = "dXNlcjpwYXNzd29yZC1sb25nLWVub3VnaC10by1jb3VudA=="
    (a, b, _), = mask.secret_spans(f"Bearer {b64}")
    assert b - a == len(b64)


# ---------------------------------------------------------------------------------------------- D4B2-P1-11
def test_p111_setup_gives_cursor_the_file_read_hook_and_a_refusal_says_so(tmp_path):
    from haltdog.hook import answer
    from haltdog.wire import Wiring

    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "hooks.json").write_text(json.dumps({"version": 1, "hooks": {
        "beforeShellExecution": [{"command": "haltdog hook", "timeout": 10}]}}))  # written before AUD-14
    Wiring(tmp_path, tmp_path / "data", "http://127.0.0.1:8787").cursor()
    hooks = json.loads((tmp_path / ".cursor" / "hooks.json").read_text())["hooks"]
    assert {"beforeShellExecution", "beforeMCPExecution", "beforeReadFile"} <= set(hooks)
    assert len(hooks["beforeShellExecution"]) == 1
    out = answer("cursor", {"hook_event_name": "beforeReadFile"},
                 ("ask", "Haltdog: Reads a private key. Allow it only if you meant it.", "Haltdog: x. Allow it only if you meant it."))
    assert out["permission"] == "deny"
    assert "Allow it" not in out["user_message"] and "Allow it" not in out["agent_message"]
    assert "blocked" in out["user_message"]


# ---------------------------------------------------------------------------------------------- D4B2-P2-01
def test_p201_doctor_suggests_npx_and_ollama_is_optional(tmp_path, monkeypatch):
    from haltdog import doctor

    assert doctor.start_command({"npm_config_user_agent": "npm/10.8.2 node/v22.11.0 darwin arm64"}) == "npx haltdog run"
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/usr/local/bin/npx" if name == "npx" else None)
    assert doctor.start_command({}) == "npx haltdog run"
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/usr/local/bin/" + name)
    assert doctor.start_command({}) == "haltdog run"
    c = doctor._reach("ollama", "http://127.0.0.1:1", {})
    assert c.status == doctor.INFO and "not running (optional" in c.detail and "Refused" not in c.detail


# ---------------------------------------------------------------------------------------------- D4B2-P2-02
def test_p202_tips_and_plan_prices_come_from_one_place():
    import inspect

    from haltdog import entitlements, pricing
    from haltdog.report import statement, tips

    src = inspect.getsource(tips)
    assert '"DeepSeek"' not in src and "* 0.5" not in src and "[[1, 4], [6, 10]]" not in src
    assert statement.FOUNDER_USD == entitlements.PLAN_PRICES_USD["founder_month"]
    assert pricing.offpeak_provider("deepseek-v4-pro") == "DeepSeek" and pricing.offpeak_provider("gpt-5") == ""
    rows = [{"session_id": "s", "seq": i, "model": "deepseek-v4-pro", "cost_usd": 1.0, "input_tokens": 1000,
             "output_tokens": 500, "created_ms": 1767232800000 + i} for i in range(3)]  # a Thursday 02:00 UTC
    tip = next(t for t in tips.compute(rows, days=7, stopped_usd=0)["tips"] if t["id"] == "offpeak")
    assert "DeepSeek" in tip["title"] and pricing.peak_hours_text() in tip["detail"]


# ---------------------------------------------------------------------------------------------- D4B2-P2-03
@pytest.mark.parametrize("text", ["Please pay to CommBank 062 000 1234 5678 today", "Westpac BSB/acc 032000/123456",
                                  "NAB 083-004 123456789", "Macquarie account 182-512 963852741"])
def test_p203_a_bsb_and_account_next_to_an_australian_bank(text):
    from haltdog.rules import mask

    assert "bank account details" in mask.find_personal_ids(text)
    codes = {c for _a, _b, c in mask.personal_id_spans(text)}
    assert {"BSB", "ACCOUNT"} <= codes or "ACCOUNT" in codes
    assert "[account_number]" in mask.mask(text, pii=True)


@pytest.mark.parametrize("text", ["My TFN: 123 456\n782", "TFN:\n123\n456\n782", "Tax file number 123456\n782"])
def test_p203_a_tfn_across_lines(text):
    from haltdog.rules import mask

    assert mask.find_personal_ids(text) == ["tax file number"]
    assert "[tfn]" in mask.mask(text, pii=True)


@pytest.mark.parametrize("text", ["Order 123 456 7890 shipped", "invoice 062000 12345678", "ANZ ref 123 456",
                                  "line 123\n456\n782 in the log"])
def test_p203_numbers_without_a_bank_or_label_stay(text):
    from haltdog.rules import mask

    assert mask.find_personal_ids(text) == []


# ---------------------------------------------------------------------------------------------- D4B2-P2-04
async def test_p204_a_key_alone_is_a_credential_leak_and_the_webhook_path_is_hidden(tmp_path, monkeypatch):
    from haltdog.report.card import LABEL_HEADLINES, LABEL_NAMES
    from haltdog.rules.engine import RULES

    assert {r["label"] for r in RULES.values()} | {"personal_data", "credential_leak"} <= set(LABEL_HEADLINES)
    assert set(LABEL_HEADLINES) == set(LABEL_NAMES)
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    hook = "https://hooks.slack.com/services/T0000/B0000/abcdefghijklmnopqrstWXYZ"
    async with running_app(tmp_path, up, mode="enforce", webhook_url=hook) as (app, client):
        s = (await client.get("/api/v1/settings")).json()
        assert s["webhook_url"] == "https://hooks.slack.com/•••WXYZ" and "T0000" not in json.dumps(s)
        # saving the form as shown keeps the real address
        assert (await client.put("/api/v1/settings", json={"webhook_url": s["webhook_url"], "daily_budget_usd": 5})).status_code == 200
        assert app.state.wd.settings.webhook_url == hook
        monkeypatch.setattr(app.state.wd, "prepare", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
        key = "sk-ant-api03-" + "Ab1" * 30
        r = await client.post("/anthropic/v1/messages", headers=_hdr("k-1"),
                              json=anthropic_body([{"role": "user", "content": f"use {key}"}]))
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "credential_leak" and up.requests == []
