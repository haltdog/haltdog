"""Wave C (growth proposals, round 2): what the product does for people setting it up and running it."""

from __future__ import annotations

import httpx
import pytest

from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio
REPLY = "Thanks for waiting! A colleague will reply to you here shortly."


def _ok():
    usage = {"input_tokens": 200_000, "output_tokens": 20_000}  # about $0.90 a call
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Happy to help."}],
                                                                       usage=usage)))


def _body(user, text="Where is my order?"):
    return anthropic_body([{"role": "user", "content": text}], metadata={"user_id": user})


# ---------------------------------------------------------------------------------------------- R2-03
async def test_r203_a_support_bot_is_set_up_before_its_first_call(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce", daily_budget_usd=0) as (app, client):
        wd = app.state.wd
        r = await client.post("/api/v1/agents", json={"name": "Support Bot", "customer_reply": REPLY,
                                                      "customer_daily_budget_usd": 2})
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["id"] == "support-bot" and d["header"] == "x-haltdog-agent: Support Bot" and d["path"] == "/as/support-bot/"
        assert d["config"] == {"customer_reply": REPLY, "customer_daily_budget_usd": 2.0}
        listed = {a["id"]: a for a in (await client.get("/api/v1/agents")).json()}
        assert listed["support-bot"]["tool"] == "preset" and listed["support-bot"]["effective"]["customer_reply"] == REPLY
        assert "support-bot" not in wd.known_actors  # still new to the budgets until it calls
        # the sheet's other settings can be changed before it calls, too (this was a 404)
        assert (await client.put("/api/v1/agents/support-bot/config", json={"customer_reply": REPLY,
                "customer_daily_budget_usd": 2, "daily_budget_usd": 50})).status_code == 200
        # from its very first calls, one customer is held at their budget with the reply
        hdr = {"x-api-key": "k", "x-haltdog-agent": "Support Bot"}
        texts = [(await client.post("/anthropic/v1/messages", headers=hdr, json=_body("cust_a", f"try {i}"))).text
                 for i in range(5)]
        assert any(REPLY in t for t in texts) and "Happy to help" in texts[0]
        await wd.drain()
        row = await wd.repo.get_actor("support-bot")
        assert row["tool"] != "preset" and row["name"] == "Support Bot"  # its first call took it over
        assert (await client.post("/api/v1/agents", json={"name": "support bot"})).json()["id"] == "support-bot"


async def test_r203_names_are_checked_and_waiting_agents_are_limited(tmp_path, monkeypatch):
    from haltdog import api

    async with running_app(tmp_path, _ok()) as (app, client):
        assert (await client.post("/api/v1/agents", json={"name": "  \u200b "})).status_code == 400
        r = await client.post("/api/v1/agents", json={"name": "Bot", "customer_daily_budget_usd": -1})
        assert r.status_code == 400
        r = await client.post("/api/v1/agents", json={"name": "Bot", "customer_reply": "x" * 1001})
        assert r.status_code == 400
        assert (await client.post("/api/v1/agents", json={"name": "Bot"}, headers={"x-haltdog-token": ""})).status_code == 401
        monkeypatch.setattr(api, "PRESETS_MAX", 2)
        for n in ("A", "B"):
            assert (await client.post("/api/v1/agents", json={"name": n})).status_code == 200
        r = await client.post("/api/v1/agents", json={"name": "C"})
        assert r.status_code == 400 and "waiting for their first call" in r.json()["detail"]
        assert (await client.post("/api/v1/agents", json={"name": "A", "daily_budget_usd": 3})).status_code == 200


async def test_r203_a_preset_agent_is_still_new_after_a_restart(tmp_path):
    async with running_app(tmp_path, _ok()) as (app, client):
        await client.post("/api/v1/agents", json={"name": "Night Bot", "daily_budget_usd": 1})
    async with running_app(tmp_path, _ok()) as (app, client):
        wd = app.state.wd
        assert "night-bot" not in wd.known_actors and wd.guardrails_for("night-bot").daily_budget_usd == 1


def test_r203_the_dashboard_speaks_plainly_and_takes_limits_in_the_shown_currency():
    from pathlib import Path

    js = (Path(__file__).parent.parent / "src/haltdog/dashboard/static/app.js").read_text()
    assert "Each customer's limit per day (${curSym()}; start with ${curSym()}0.50)" in js
    assert "<summary>For IT: how a customer is recognised</summary>" in js  # the field names, folded away
    assert "Limits stay in US$" not in js and "Daily budget per agent (US$)" not in js
    assert 'm.has(k) ? toUsd(v, rate)' in js and 'toUsd(f[k].value, formRate)' in js  # typed in A$, kept in US$
    assert 'api("/agents", { body })' in js and "Set up an agent first" in js


# ---------------------------------------------------------------------------------------------- R2-04
import json  # noqa: E402
import time  # noqa: E402

from haltdog.proxy.protocols import RequestInfo, ToolCall, ToolResult  # noqa: E402
from haltdog.rules.engine import Guardrails, RuleEngine, StepInput  # noqa: E402

SUMMARY = ("This session is being continued from a previous conversation that ran out of context. The conversation "
           "is summarized below: the agent was checking the database permission columns.")
FILES = {name: "\n".join(f"{name}: line {i} of the real contents, value {i * 7}" for i in range(40))
         for name in ("src/billing/invoice.py", "src/api/routes.py", "docs/permissions.md")}


class Agent:
    """An agent loop for the engine: each call's tool call is answered in the next request."""

    def __init__(self, guard=None):
        self.engine, self.guard = RuleEngine(), guard or Guardrails(loop_repeat=99)
        self.pending, self.t, self.n, self.signals = [], time.time(), 0, []

    def call(self, *, tool=None, args=None, result=None, user="", in_tokens=60_000, cached=0, cost=0.02, dt=20.0):
        self.n += 1
        self.t += dt
        results = [ToolResult(text=result, is_error=False, tool_use_id=self.pending[0].id, name=self.pending[0].name)] \
            if self.pending and result is not None else []
        req = RequestInfo(protocol="anthropic", kind="chat", model="claude-sonnet-5-6", tool_results=results,
                          new_user_text=user or ("check the permission columns" if self.n == 1 else ""),
                          body_hash=f"b{self.n}", tools_available=3)
        calls = [ToolCall(name=tool, args=json.dumps(args or {}), id=f"t{self.n}")] if tool else []
        sigs, _ = self.engine.evaluate(StepInput(
            session_id="s1", actor_id="a1", request=req, tool_calls=calls, stop_reason="tool_use" if tool else "end_turn",
            input_tokens=in_tokens, output_tokens=300, cached_tokens=cached, cost_usd=cost, ts=self.t), self.guard)
        self.pending = calls
        self.signals.extend(sigs)
        return sigs

    def rules(self, severity=None):
        return [s.rule_id for s in self.signals if severity is None or s.severity == severity]


def _read_cycle(agent, first_result=None, in_tokens=60_000):
    """Read the three files in turn; the first read answers the call before it with first_result."""
    names = list(FILES)
    prev = first_result
    for name in names:
        agent.call(tool="Read", args={"file_path": name}, result=prev, in_tokens=in_tokens)
        prev = FILES[name]
    return prev


def test_r204_a_compaction_loop_with_no_errors_is_stopped():
    """arXiv 2612.29384: compaction evicts the files the step needs, the agent reads them again (no error), which
    fills the context and compacts again. Every call succeeds; nothing new is learnt."""
    a = Agent()
    a.call(tool="Read", args={"file_path": "src/billing/invoice.py"})
    last = _read_cycle(a, first_result="ok")  # the first reading is new information
    assert "L03" not in a.rules()
    for _ in range(3):  # compaction, then the same three files again
        a.call(tool="Read", args={"file_path": "src/billing/invoice.py"}, result=last, user=SUMMARY, in_tokens=20_000)
        last = _read_cycle(a, first_result=FILES["src/billing/invoice.py"], in_tokens=150_000)
    assert "L03" in a.rules("critical"), a.rules()
    crit = next(s for s in a.signals if s.rule_id == "L03" and s.severity == "critical")
    assert "compaction" in crit.summary and "2 compactions" in crit.summary or "3 compactions" in crit.summary


def test_r204_reading_again_after_a_compaction_then_working_is_fine():
    a = Agent()
    a.call(tool="Read", args={"file_path": "src/billing/invoice.py"})
    last = _read_cycle(a, first_result="ok")
    for k in range(3):
        a.call(tool="Read", args={"file_path": "src/api/routes.py"}, result=last, user=SUMMARY, in_tokens=20_000)
        a.call(tool="Read", args={"file_path": "docs/permissions.md"}, result=FILES["src/api/routes.py"])
        a.call(tool="Edit", args={"file_path": "src/api/routes.py", "old_string": f"v{k}", "new_string": f"v{k + 1}"},
               result=FILES["docs/permissions.md"])
        last = f"The file src/api/routes.py has been updated (change {k})."
    assert "L03" not in a.rules("critical") and "L03" not in a.rules("warn")


def test_r204_a_cheap_cached_loop_hits_the_token_budget():
    """Microsoft, 2026-12-23: 1.6 billion tokens for about $30, with 95% of the input from the prompt cache."""
    a = Agent(Guardrails(loop_repeat=99, max_tokens_per_session=1_000_000, tokens_per_minute=0))
    for i in range(6):
        a.call(tool="Bash", args={"command": f"curl -s https://target-{i}.example/api"}, result=f"page {i} " * 20,
               in_tokens=300_000, cached=285_000, cost=0.004)
    warn = next(s for s in a.signals if s.rule_id == "B07" and s.severity == "warn")
    crit = next(s for s in a.signals if s.rule_id == "B07" and s.severity == "critical")
    assert "95% from the prompt cache" in crit.summary and "1,000,000" in crit.summary
    assert "80%" in warn.summary and "$0.0" in crit.evidence


def test_r204_token_and_call_rate_per_minute():
    a = Agent(Guardrails(loop_repeat=99, tokens_per_minute=1_000_000))
    for i in range(7):
        a.call(tool="Bash", args={"command": f"echo {i}"}, result=f"out {i}", in_tokens=400_000, dt=5)
    assert "B08" in a.rules("warn") and "B08" in a.rules("critical")
    b = Agent(Guardrails(loop_repeat=99, tokens_per_minute=0, requests_per_minute=5))
    for i in range(6):
        b.call(tool="Bash", args={"command": f"echo {i}"}, result=f"out {i}", dt=2)
    assert "B08" in b.rules("critical")
    c = Agent(Guardrails(loop_repeat=99, tokens_per_minute=0, requests_per_minute=5))
    for i in range(6):
        c.call(tool="Bash", args={"command": f"echo {i}"}, result=f"out {i}", dt=15)
    assert "B08" not in c.rules()


async def test_r204_the_limits_are_settings_and_agent_settings(tmp_path):
    async with running_app(tmp_path, _ok()) as (app, client):
        wd = app.state.wd
        r = await client.put("/api/v1/settings", json={"max_tokens_per_session": 2_000_000, "tokens_per_minute": 0})
        assert r.status_code == 200, r.text
        g = wd.guardrails_for("anyone")
        assert g.max_tokens_per_session == 2_000_000 and g.tokens_per_minute == 0 and g.requests_per_minute == 0
        await wd.repo.upsert_actor("bot", "bot")
        assert (await client.put("/api/v1/agents/bot/config", json={"requests_per_minute": 30})).status_code == 200
        assert wd.guardrails_for("bot").requests_per_minute == 30
        assert (await client.put("/api/v1/agents/bot/config", json={"tokens_per_minute": -1})).status_code == 400
        rules = {r.get("rule_id") or r.get("id") or r.get("rule") for r in (await client.get("/api/v1/rules")).json()}
        assert {"B07", "B08", "L03"} <= rules


async def test_r204_the_proxy_stops_a_task_over_its_token_budget(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce", max_tokens_per_session=500_000) as (app, client):
        hdr = {"x-api-key": "k", "x-haltdog-agent": "looper", "x-haltdog-session": "t1"}
        codes = [(await client.post("/anthropic/v1/messages", headers=hdr, json=_body("u", f"go {i}"))).status_code
                 for i in range(4)]
        assert codes[:2] == [200, 200] and codes[-1] != 200  # 220k tokens a call: stopped once over 500k
        await app.state.wd.drain()
        assert [s for s in await app.state.wd.repo.list_signals() if s["rule_id"] == "B07"]
