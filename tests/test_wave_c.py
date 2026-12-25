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


# ---------------------------------------------------------------------------------------------- R2-05
import os  # noqa: E402
import stat  # noqa: E402


def _hello():
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "hi"}])))


async def test_r205_the_client_project_can_be_in_the_address(tmp_path):
    up = _hello()
    async with running_app(tmp_path, up) as (app, client):
        wd = app.state.wd
        r = await client.post("/as/OpenClaw/project/acme-site/anthropic/v1/messages", headers={"x-api-key": "k"},
                              json=anthropic_body())
        assert r.status_code == 200, r.text
        sent = up.requests[-1]
        assert sent.url.path == "/v1/messages"
        assert not [k for k in sent.headers if k.lower().startswith("x-haltdog-")]  # nothing of ours goes upstream
        r = await client.post("/as/OpenClaw/project/acme-site/anthropic/v1/messages",
                              headers={"x-api-key": "k", "x-haltdog-project": "Other client"}, json=anthropic_body("x"))
        assert r.status_code == 200  # a header the tool does send wins
        await wd.drain()
        assert {"acme-site", "Other client"} <= set(wd.session_project.values())
        assert set(wd.actor_names.values()) >= {"OpenClaw"}
        assert {"openclaw"} == {wd.session_actor[s] for s in wd.session_project}
        # the plain agent address still works, and a provider named "project" is never taken for a project
        r = await client.post("/as/OpenClaw/anthropic/v1/messages", headers={"x-api-key": "k"}, json=anthropic_body())
        assert r.status_code == 200 and up.requests[-1].url.path == "/v1/messages"


def _shadow(wd, sid, actor, rule, summary, days_ago=0.0):
    ms = int((time.time() - days_ago * 86_400) * 1000)
    return wd.repo.add_signal({"session_id": sid, "actor_id": actor, "rule_id": rule, "label": "policy_violation",
                               "severity": "critical", "source": "rule", "summary": summary, "evidence": None,
                               "disposition": "shadow", "created_ms": ms})


async def test_r205_seven_days_of_what_protect_would_have_stopped(tmp_path):
    async with running_app(tmp_path, _hello(), mode="shadow") as (app, client):
        wd = app.state.wd
        for actor in ("coder", "night-bot", "careful"):
            await wd.repo.upsert_actor(actor, actor.replace("-", " ").title())
            await wd.repo.upsert_session(f"s-{actor}", actor, started_ms=1, last_ms=1, source="proxy")
        assert (await client.put("/api/v1/agents/careful/config", json={"mode": "shadow"})).status_code == 200
        assert (await client.put("/api/v1/rules/X13", json={"enabled": True, "mode": "alert"})).status_code == 200
        await _shadow(wd, "s-coder", "coder", "X01", "Deletes the home folder: rm -rf ~/ sk-ant-api03-SECRETSECRETSECRET")
        await _shadow(wd, "s-coder", "coder", "X01", "Deletes the home folder again")
        await _shadow(wd, "s-night-bot", "night-bot", "B01", "Over the daily budget")
        await _shadow(wd, "s-careful", "careful", "X01", "Its own Watch only setting")  # stays Watch only
        await _shadow(wd, "s-coder", "coder", "X13", "Adds an SSH key")  # the rule is Alert only
        await _shadow(wd, "s-coder", "coder", "X01", "Too long ago", days_ago=8)
        (tmp_path / "hook-shadow.jsonl").write_text(json.dumps({
            "ms": int(time.time() * 1000), "tool": "claude", "session": "h1", "name": "Bash", "rule_id": "X01",
            "summary": "Haltdog: would stop rm -rf ~/"}) + "\n")
        assert await wd.ingest_hook_shadow() == 1
        await wd.drain()
        p = (await client.get("/api/v1/protect-preview?days=7")).json()
        assert p["would_stop"] == 4 and p["stays_watch_only"] == 2 and p["from_hook"] == 1
        top = p["by_rule"][0]
        assert top["rule_id"] == "X01" and top["count"] == 3 and top["name"]
        assert {a["agent"] for a in top["agents"]} >= {"Coder"}
        assert "SECRETSECRET" not in json.dumps(p)  # samples are masked
        assert {a["agent"]: a["count"] for a in p["by_agent"]}["Coder"] == 2
        assert (await client.get("/api/v1/protect-preview?days=30")).json()["would_stop"] == 5
        # nothing is changed by looking
        assert wd.settings.mode == "shadow"
    js = (__import__("pathlib").Path(__file__).parents[1] / "src/haltdog/dashboard/static/app.js").read_text()
    assert "/protect-preview?days=7" in js and "Turn on Protect?" in js


async def test_r205_team_invite_codes(tmp_path):
    from test_lan_setup import _from

    async with running_app(tmp_path, _hello(), lan=True) as (app, local):
        wd = app.state.wd
        assert (await local.post("/api/v1/invites", json={"seats": 0})).status_code == 400
        assert (await local.post("/api/v1/invites", json={"seats": 2, "days": 91})).status_code == 400
        r = await local.post("/api/v1/invites", json={"label": "Design team", "seats": 2, "days": 14})
        assert r.status_code == 200, r.text
        code, inv = r.json()["code"], r.json()["invite"]
        assert code.startswith("HD-") and len(code) == 17 and inv["state"] == "open" and inv["seats"] == 2
        assert r.json()["join"] == f"npx haltdog join --invite {code}"
        f = tmp_path / "invites.json"
        assert code not in f.read_text() and code.replace("-", "") not in f.read_text()  # only a hash is kept
        assert stat.S_IMODE(os.stat(f).st_mode) == 0o600
        assert code not in (await local.get("/api/v1/invites")).text
        async with _from(app, "192.168.0.21") as a, _from(app, "192.168.0.22") as b, _from(app, "192.168.0.23") as c:
            assert (await a.post("/api/v1/invites", json={"seats": 9})).status_code == 401  # not from the network
            r = await a.post("/api/v1/join", json={"machine": "Design-iMac", "agents": ["claude"],
                                                   "password": code.lower().replace("-", " ")})
            assert r.status_code == 200, r.text  # typed loosely still works
            assert (await b.post("/api/v1/join", json={"machine": "Studio-Mac", "invite": code})).status_code == 200
            r = await c.post("/api/v1/join", json={"machine": "Third", "invite": code})
            assert r.status_code == 401 and "Every place" in r.json()["detail"]
            assert (await a.post("/api/v1/join", json={"machine": "Design-iMac", "invite": code})).status_code == 200
            r = await c.post("/api/v1/join", json={"machine": "Third", "invite": "HD-2222-3333-4444"})
            assert r.status_code == 401 and "not known" in r.json()["detail"]
            # the joined computer's agents (named by `haltdog join` in their calls) work
            hdr = {"x-api-key": "k", "x-haltdog-agent": "Claude Code", "x-haltdog-machine": "Design-iMac"}
            assert (await a.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())).status_code == 200
            await wd.drain()
            office = (await local.get("/api/v1/office")).json()
            assert office["coverage"]["expected"] == 2 and office["coverage"]["active"] >= 2
            listed = (await local.get("/api/v1/invites")).json()["invites"][0]
            assert listed["used"] == 2 and listed["state"] == "full"
            # withdrawn: nobody else joins, and the computers that joined with it are blocked, calls too
            r = await local.delete(f"/api/v1/invites/{inv['id']}")
            assert r.status_code == 200 and {"192.168.0.21", "192.168.0.22", "design-imac"} <= set(r.json()["blocked"])
            r = await a.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body("again"))
            assert r.status_code == 403 and "blocked" in r.text
            r = await b.post("/anthropic/v1/messages", headers={"x-api-key": "k", "x-haltdog-machine": "Studio-Mac"},
                             json=anthropic_body())
            assert r.status_code == 403  # blocked under its name before it ever called
            r = await a.post("/api/v1/join", json={"machine": "Design-iMac", "invite": code})
            assert r.status_code == 401 and "withdrawn" in r.json()["detail"]
            # an expired code
            code2 = (await local.post("/api/v1/invites", json={"seats": 1, "days": 1})).json()["code"]
            app.state.invites.rows[-1]["expires_ms"] = 1
            r = await c.post("/api/v1/join", json={"machine": "Third", "invite": code2})
            assert r.status_code == 401 and "expired" in r.json()["detail"]
            # guessing: ten wrong codes from one address, then even a right one waits
            code3 = (await local.post("/api/v1/invites", json={"seats": 1, "days": 1})).json()["code"]
            for _ in range(10):
                await c.post("/api/v1/join", json={"machine": "Third", "invite": "HD-AAAA-BBBB-CCCC"})
            r = await c.post("/api/v1/join", json={"machine": "Third", "invite": code3})
            assert r.status_code == 401 and "Too many" in r.json()["detail"]
        events = [e["event"] for e in (await local.get("/api/v1/audit")).json()["entries"]]
        assert {"invite_created", "invite_used", "invite_withdrawn"} <= set(events)
    # after a restart the codes, the joined computers and the blocks are kept
    async with running_app(tmp_path, _hello(), lan=True) as (app, local):
        assert len((await local.get("/api/v1/invites")).json()["invites"]) == 3
        assert app.state.wd.machines["design-imac"]["status"] == "blocked"
    # a hub without --lan takes no codes from other computers
    async with running_app(tmp_path, _hello()) as (app, local):
        async with _from(app, "192.168.0.24") as d:
            r = await d.post("/api/v1/join", json={"machine": "x", "invite": code3})
            assert r.status_code == 401 and "--lan" in r.json()["detail"]


def test_r205_join_takes_an_invite_code(monkeypatch, capsys):
    import io
    import urllib.error

    from haltdog import __main__ as cli
    from haltdog import join

    seen = {}

    def register(url, name, tools, password=""):
        seen["password"] = password
        raise urllib.error.HTTPError(url, 401, "no", {}, io.BytesIO(b'{"detail": "That invite code has expired."}'))

    monkeypatch.setattr(join, "probe", lambda url: {"app": "haltdog"})
    monkeypatch.setattr(join, "register", register)
    with pytest.raises(SystemExit) as e:
        cli.main(["join", "http://192.168.0.10:8787", "--invite", "HD-ABCD-EFGH-JKMN"])
    assert seen["password"] == "HD-ABCD-EFGH-JKMN"
    assert "has expired" in str(e.value) and "Ask whoever sent it" in str(e.value)
