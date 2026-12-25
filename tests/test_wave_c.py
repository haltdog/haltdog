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
