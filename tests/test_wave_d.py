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
        assert "compressed" in r.text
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
