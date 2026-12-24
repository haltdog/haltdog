"""Growth round 1 (AI Monitor product proposals, 2026-12-24): what makes the free version show its worth and say
plainly what Pro adds, without nagging and without locking anything that is free."""

import pytest

from haltdog import entitlements
from haltdog.store.repository import now_ms
from helpers import running_app

pytestmark = pytest.mark.anyio


# ---------------------------------------------------------------------------------------------- R1-01
async def test_r101_a_pro_note_only_after_haltdog_showed_its_worth(tmp_path, monkeypatch):
    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd

        async def hint():
            wd._hint_totals = None  # noqa: SLF001 - the totals are kept 5 minutes
            return (await client.get("/api/v1/overview")).json()["upgrade_hint"]

        assert await hint() is None  # nothing shown before Haltdog did anything
        await wd.repo.meter_add(now_ms(), "a", blocked=1)
        first = await hint()
        assert first["reason"] == "first_stop" and "Slack" in first["text"]
        await wd.repo.meter_add(now_ms(), "a", saved_usd=23.4)
        saved = await hint()
        assert saved["reason"] == "saved" and "$23" in saved["title"]
        monkeypatch.setattr(entitlements, "current_plan", lambda: {"plan": "pro", "label": "Pro"})
        assert await hint() is None  # never while Pro is on


async def test_r101_alerts_to_a_webhook_point_at_team_alerts(tmp_path):
    async with running_app(tmp_path, webhook_url="https://hooks.example/x") as (app, client):
        h = (await client.get("/api/v1/overview")).json()["upgrade_hint"]
        assert h["reason"] == "team_alerts" and "Microsoft Teams" in h["text"]


# ---------------------------------------------------------------------------------------------- R1-05
def test_r105_lights_say_which_agent_needs_a_look_and_why():
    from haltdog.report.weekly import digest_text, weekly_health

    def day(**actors):
        return {a: {"requests": r, "cost_usd": c, "saved_usd": s} for a, (r, c, s) in actors.items()}

    this = [day(coder=(100, 2.0, 5.0), bot=(50, 3.0, 0.0), calm=(10, 0.1, 0.0)), day(coder=(20, 1.0, 0.0), bot=(10, 1.0, 0.0))]
    prev = [day(bot=(30, 1.0, 0.0), calm=(10, 0.1, 0.0))]
    since = 1_000
    sig = lambda actor, label, disp, rule="W01", ms=2_000: {"actor_id": actor, "label": label, "disposition": disp,  # noqa: E731
                                                          "rule_id": rule, "created_ms": ms}
    sigs = [sig("coder", "policy_violation", "blocked", "X01"), sig("coder", "stuck_in_loop", "paused"),
            sig("calm", "other", "paused", "U02"),  # held by the user's own instruction: not a stop
            sig("calm", "stuck_in_loop", "paused", ms=500)]  # before the week: not counted
    r = weekly_health(this, prev, sigs, {"coder": "Coder", "bot": "Support bot"}, since_ms=since,
                      first_day="2026-12-18", last_day="2026-12-24")
    by = {a["agent_id"]: a for a in r["agents"]}
    assert by["coder"]["light"] == "red" and "dangerous" in by["coder"]["why"] and by["coder"]["stops"] == 2
    assert by["bot"]["light"] == "yellow" and by["bot"]["spend_change_pct"] == 300 and "Spend up 300%" in by["bot"]["why"]
    assert by["calm"]["light"] == "green" and by["calm"]["held"] == 1 and by["calm"]["stops"] == 0
    assert [a["agent_id"] for a in r["agents"]] == ["coder", "bot", "calm"]  # red first
    assert r["totals"]["calls"] == 190 and r["totals"]["stops"] == 2 and r["totals"]["lights"]["green"] == 1
    assert r["look_at"][0].startswith("Coder: Tried a dangerous action once")
    text = digest_text(r)
    assert "🔴 Coder" in text and "🟡 Support bot" in text and "🟢 1 agent ran without trouble" in text


@pytest.mark.parametrize(("name", "hide", "shown"), [
    ("Support bot for Acme", ["Acme"], "Support bot"),
    ("acme-support", ["ACME"], "support"),
    ("client_42 refunds bot", [], "refunds bot"),
    ("Refunds cus_N8f2aB91", [], "Refunds"),
    ("ops@acme.com runner", [], "runner"),
    ("shop.example.com agent", [], "agent"),
    ("agent 3f2a9c1d7e", [], "agent"),
    ("客服 · 好味餐廳", ["好味餐廳"], "客服"),
    ("Acme", ["Acme"], ""),  # nothing safe left: the card says "An AI agent"
    ("Coder", ["Acme"], "Coder"),
    ("Acmebot", ["Acme"], "Acmebot"),  # whole words only: a project called "test" keeps "Tester"
])
def test_r105_safe_share_takes_client_brands_and_ids_out_of_names(name, hide, shown):
    from haltdog.report.weekly import safe_name
    assert safe_name(name, hide) == shown


async def test_r105_weekly_report_api_monday_send_once_and_safe_cards(tmp_path):
    import json
    import time

    import httpx
    sent = []

    def hook(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200)

    async with running_app(tmp_path, alert_handler=hook, webhook_url="https://hooks.example/x") as (app, client):
        wd = app.state.wd
        await wd.repo.upsert_actor("a1", "Support bot for Acme")
        wd.actor_names["a1"] = "Support bot for Acme"
        await wd.repo.meter_add(now_ms(), "a1", requests=12, cost_usd=0.5, saved_usd=2.0)
        await wd.repo.upsert_session("s1", "a1", started_ms=now_ms(), last_ms=now_ms(), cost_usd=0.5, steps=12)
        sid = await wd.repo.add_signal({"session_id": "s1", "actor_id": "a1", "label": "stuck_in_loop", "rule_id": "W01",
                                        "severity": "critical", "summary": "loop", "disposition": "paused"})
        r = (await client.get("/api/v1/reports/weekly")).json()
        assert r["agents"][0]["agent"] == "Support bot for Acme" and r["agents"][0]["stops"] == 1
        assert r["weekly_report"] is True and r["channels"] == 1

        # Safe-Share: the shown name loses the client's brand, from the setting or a project name
        assert (await client.put("/api/v1/settings", json={"share_hide_words": "Acme, Globex"})).status_code == 200
        svg = (await client.get(f"/api/v1/reports/incident/{sid}.svg?show_agent=true")).text
        assert "Support bot" in svg and "Acme" not in svg
        assert "Support bot" not in (await client.get(f"/api/v1/reports/incident/{sid}.svg")).text
        assert (await client.put("/api/v1/settings", json={"share_hide_words": 5})).status_code == 400

        # sent once on Monday from 09:00 local time, not before, not twice
        monday = time.mktime((2026, 12, 28, 10, 0, 0, 0, 0, -1))
        sunday = time.mktime((2026, 12, 27, 23, 0, 0, 0, 0, -1))
        assert await wd.send_weekly(now=sunday) is False
        assert await wd.send_weekly(now=monday - 2 * 3600) is False  # 08:00
        assert await wd.send_weekly(now=monday) is True
        assert await wd.send_weekly(now=monday + 3600) is False
        assert json.loads((tmp_path / "weekly.json").read_text())["sent"] == "2026-W53"
        body = sent[-1]
        assert body["event"] == "report.weekly" and body["report"]["totals"]["calls"] == 12
        assert "1 agent, 12 model calls" in body["summary"]

        # Send it now works any day; switched off, Monday sends nothing
        n = len(sent)
        assert (await client.post("/api/v1/reports/weekly/send")).json() == {"sent": True}
        assert len(sent) == n + 1
        await client.put("/api/v1/settings", json={"weekly_report": False})
        (tmp_path / "weekly.json").unlink()
        assert await wd.send_weekly(now=monday) is False


async def test_r105_weekly_send_now_needs_a_channel(tmp_path):
    async with running_app(tmp_path) as (_, client):
        r = await client.post("/api/v1/reports/weekly/send")
        assert r.status_code == 409 and "Alerts page" in r.json()["detail"]


# ---------------------------------------------------------------------------------------------- R1-02
def test_r102_statement_finds_the_payback_day():
    from datetime import date

    from haltdog.report.statement import month_days, month_statement, statement_csv
    days = month_days("2026-12", date(2026, 12, 5))
    assert days == ["2026-12-01", "2026-12-02", "2026-12-03", "2026-12-04", "2026-12-05"]
    assert len(month_days("2026-11", date(2026, 12, 5))) == 30
    for bad in ("2026-13", "26-12", "2027-01", ""):
        with pytest.raises(ValueError):
            month_days(bad, date(2026, 12, 5))
    per = [{"a": {"requests": 5, "cost_usd": 1.0, "saved_usd": 4.0}}, {}, {"a": {"requests": 1, "cost_usd": 0.5, "saved_usd": 20.0},
                                                                         "b": {"requests": 2, "cost_usd": 2.0, "saved_usd": 0.0}},
           {}, {}]
    s = month_statement("2026-12", days, per, {"a": "Coder"}, stops=2)
    assert s["payback_day"] == "2026-12-03" and s["payback_days"] == 3 and s["net_usd"] == 5.0
    assert s["spend_usd"] == 3.5 and s["saved_usd"] == 24.0 and s["without_haltdog_usd"] == 27.5
    assert s["agents"][0]["agent"] == "Coder" and s["agents"][1]["agent"] == "b"
    assert s["days"][2]["saved_to_date_usd"] == 24.0
    assert month_statement("2026-12", days, per, {}, price_usd=39.0)["payback_day"] is None
    csv = statement_csv(s)
    assert csv.splitlines()[0].startswith("day,spend_usd") and csv.splitlines()[-1] == "total,3.5000,24.00,24.00"


async def test_r102_month_statement_api(tmp_path, monkeypatch):
    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd
        await wd.repo.meter_add(now_ms(), "a1", requests=3, cost_usd=0.25, saved_usd=30.0)
        r = (await client.get("/api/v1/reports/month")).json()
        assert r["saved_usd"] == 30.0 and r["payback_days"] is not None and r["plan"] == "free" and r["price_usd"] == 19.0
        assert (await client.get("/api/v1/reports/month?month=2999-01")).status_code == 400
        assert (await client.get("/api/v1/reports/month?month=bad")).status_code == 400
        csv = await client.get(f"/api/v1/reports/month?month={r['month']}&format=csv")
        assert csv.headers["content-type"].startswith("text/csv") and "total," in csv.text
        monkeypatch.setattr(entitlements, "current_plan", lambda: {"plan": "pro", "label": "Pro", "price_usd": 39})
        r = (await client.get("/api/v1/reports/month")).json()
        assert r["plan"] == "pro" and r["price_usd"] == 39.0 and r["net_usd"] == -9.0


# ---------------------------------------------------------------------------------------------- R1-03
def test_r103_new_rules_watch_first_then_turn_on_or_wait(tmp_path):
    from haltdog.rules import pack
    s, new = pack.on_start(tmp_path, ["A1", "B1"], "0.3.1", configured=[], default_off=[], now_ms=1_000)
    assert new == [] and s["known"] == ["A1", "B1"] and not s["trials"]  # a fresh install: rules as designed
    s, new = pack.on_start(tmp_path, ["A1", "B1", "C1", "D1", "E1", "F1"], "0.3.2", configured=["D1"],
                           default_off=["E1"], now_ms=2_000)
    assert new == ["C1", "F1"] and s["previous"] == "0.3.1" and s["version"] == "0.3.2"
    assert pack.watching(s, []) == {"C1", "F1"} and pack.watching(s, ["C1"]) == {"F1"}
    assert pack.load(tmp_path)["trials"]["C1"]["until_ms"] == 2_000 + pack.TRIAL_DAYS * 86_400_000
    s2, new2 = pack.on_start(tmp_path, ["A1", "B1", "C1", "D1", "E1", "F1"], "0.3.2", configured=[], default_off=[],
                             now_ms=3_000)
    assert new2 == [] and pack.watching(s2, []) == {"C1", "F1"}  # a restart does not start the week again
    assert pack.settle(s2, {"F1": 2}, 3_000) == []  # not yet
    end = 2_000 + pack.TRIAL_DAYS * 86_400_000
    assert sorted(pack.settle(s2, {"F1": 2}, end)) == [("C1", "on"), ("F1", "waiting")]
    assert pack.watching(s2, []) == {"F1"}  # found something: waits for the person
    assert pack.decided(s2, "F1", end + 1) and pack.watching(s2, []) == set()
    assert not pack.decided(s2, "C1", end + 1)


async def test_r103_upgrade_puts_a_new_rule_in_watch_only_until_turned_on(tmp_path, monkeypatch):
    import json

    from haltdog import hook
    from haltdog.rules.engine import RULES
    (tmp_path / "rule-pack.json").write_text(json.dumps({"known": [r for r in RULES if r != "W08"], "version": "0.3.0",
                                                         "trials": {}}))
    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd
        assert wd.trial_rules == {"W08"} and wd.guardrails_for("someone").rule_modes["W08"] == "shadow"
        pk = (await client.get("/api/v1/rules/pack")).json()
        assert pk["previous"] == "0.3.0" and [t["rule_id"] for t in pk["trials"]] == ["W08"]
        assert pk["trials"][0]["status"] == "watching" and pk["trials"][0]["days_left"] == 7
        assert any(n["version"] == "0.3.1" for n in pk["notes"])
        # the hook watches the same rule
        assert "W08" in hook.quiet_rules({"HALTDOG_DATA_DIR": str(tmp_path)})
        # a week later with nothing found: on by itself
        changed = await wd.settle_rule_pack(now=now_ms() + 8 * 86_400_000)
        assert changed == [("W08", "on")] and wd.trial_rules == set()
        assert "shadow" != wd.guardrails_for("someone").rule_modes.get("W08", "inherit")
        assert (await client.get("/api/v1/rules/pack")).json()["trials"] == []
        assert "W08" not in hook.quiet_rules({"HALTDOG_DATA_DIR": str(tmp_path)})


async def test_r103_turn_on_now_ends_the_watch(tmp_path):
    import json

    from haltdog.rules.engine import RULES
    (tmp_path / "rule-pack.json").write_text(json.dumps({"known": [r for r in RULES if r != "W08"], "version": "0.3.0",
                                                         "trials": {}}))
    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd
        assert (await client.put("/api/v1/rules/W08", json={"enabled": True, "mode": "inherit"})).status_code == 200
        assert wd.trial_rules == set() and "W08" not in wd.guardrails_for("x").rule_modes
        assert json.loads((tmp_path / "rule-pack.json").read_text())["trials"]["W08"]["status"] == "decided"
