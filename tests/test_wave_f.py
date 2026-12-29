"""Wave F (Round 3): R3-01 coverage map and simple home."""

import json
from pathlib import Path

import pytest

from haltdog import api as api_mod
from haltdog import doctor, selfcheck, wire
from helpers import running_app

pytestmark = pytest.mark.anyio

BASE = "http://127.0.0.1:8787"
STATIC = Path(__file__).resolve().parents[1] / "src" / "haltdog" / "dashboard" / "static"


def _home(tmp_path, folders):
    home = tmp_path / "home"
    for f in folders:
        (home / f).mkdir(parents=True, exist_ok=True)
    return home


# ---------------------------------------------------------------------------------------------- R3-01
def test_r301_three_columns_with_a_fix_for_each_gap(tmp_path):
    home, data = _home(tmp_path, [".claude", ".cursor", ".codex", ".copilot"]), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(["claude-code", "cursor", "copilot"])
    cov = selfcheck.coverage(data, home, seen=["support-bot", "Claude Code"])
    cols = cov["columns"]
    assert [c["tool"] for c in cols["through_proxy"]] == ["Claude Code", "support-bot"]
    assert [c["tool"] for c in cols["commands_only"]] == ["Cursor", "Copilot CLI"]
    gaps = {c["tool"]: c for c in cols["not_protected"]}
    assert set(gaps) == {"Codex CLI", "Cursor", "Copilot CLI"}
    assert gaps["Codex CLI"]["action"] == "connect" and "setup" in gaps["Codex CLI"]["fix"]
    assert "Composer" in gaps["Cursor"]["what"] and "Claude Code or Codex" in gaps["Cursor"]["fix"]
    assert gaps["Cursor"]["action"] is None  # nothing to connect: it cannot be routed
    assert not cov["ok"] and cov["summary"] == "2 through Haltdog, 2 commands only, 3 not protected"


def test_r301_a_broken_connection_moves_to_not_protected(tmp_path):
    home, data = _home(tmp_path, [".claude"]), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(["claude-code"])
    s = json.loads((home / ".claude" / "settings.json").read_text())
    s["env"].pop("ANTHROPIC_BASE_URL")
    (home / ".claude" / "settings.json").write_text(json.dumps(s))
    cols = selfcheck.coverage(data, home)["columns"]
    assert cols["through_proxy"] == [] and cols["not_protected"][0]["action"] == "reconnect"


def test_r301_nothing_installed_is_an_empty_map(tmp_path):
    cov = selfcheck.coverage(tmp_path / "data", _home(tmp_path, []))
    assert cov["ok"] and not any(cov["columns"].values())


def test_r301_doctor_prints_the_coverage_map(tmp_path):
    home, data = _home(tmp_path, [".claude", ".cursor"]), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(["claude-code", "cursor"])

    class S:
        data_dir = data

    checks = {c.name: c for c in doctor._coverage(S(), {"HOME": str(home)})}  # noqa: SLF001
    assert "Claude Code" in checks["Through Haltdog"].detail
    assert "Cursor" in checks["Commands only"].detail
    gap = checks["Not protected: Cursor"]
    assert gap.status == doctor.INFO and "Composer" in gap.detail and gap.fix


async def test_r301_coverage_endpoint(tmp_path, monkeypatch):
    home = _home(tmp_path, [".claude", ".cursor"])
    async with running_app(tmp_path / "data") as (app, client):
        wire.Wiring(home, tmp_path / "data", BASE).run(["claude-code", "cursor"])
        app.state.wd.selfcheck_home = home
        app.state.wd.cost_today["bot-1"] = 0.5
        monkeypatch.setattr(api_mod, "is_this_computer", lambda host: True)
        r = (await client.get("/api/v1/coverage")).json()
        assert r["this_computer"] and {c["tool"] for c in r["columns"]["through_proxy"]} == {"Claude Code", "bot-1"}
        assert r["columns"]["commands_only"][0]["tool"] == "Cursor"
        monkeypatch.setattr(api_mod, "is_this_computer", lambda host: False)
        r = (await client.get("/api/v1/coverage")).json()
        assert not r["this_computer"] and r["columns"]["commands_only"] == []  # another computer's files are not read
        assert [c["tool"] for c in r["columns"]["through_proxy"]] == ["bot-1"]


def test_r301_setup_says_what_cursor_leaves_out():
    src = (Path(__file__).resolve().parents[1] / "src" / "haltdog" / "__main__.py").read_text()
    assert "Its own chat and \"\n                         \"Composer model traffic goes from Cursor's servers" in src or \
        "Composer model traffic goes from Cursor's servers" in src


def test_r301_the_simple_home_folds_advanced_parts_and_remembers():
    js = (STATIC / "app.js").read_text()
    assert 'localStorage.getItem("hd-home-advanced") === "1"' in js
    for href in ("/providers", "/reports", "/api/docs"):
        assert f'#side a[href="{href}"]' in js
    assert 'data-act="panic"' in js and "loadCoverage()" in js and 'api("/coverage")' in js
    assert ".cov-list" in (STATIC / "app.css").read_text()


# ---------------------------------------------------------------------------------------------- R3-03
import asyncio  # noqa: E402
import socket  # noqa: E402

import httpx  # noqa: E402

from haltdog import eventsink, hook  # noqa: E402
from haltdog.otel import OtlpExporter  # noqa: E402
from helpers import Upstream, anthropic_body, anthropic_json  # noqa: E402

_OK = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))


def _ev(**kw):
    base = {"disposition": "blocked", "rule_id": "X01", "reason": "credential_leak",
            "name": "Haltdog kept this request from the model: it contains an OpenAI key sk-proj-abcdefghijklmnop",
            "agent": "billing", "session": "s1", "project": "acme", "provider": "openai", "at": 1_766_620_800.5}
    return eventsink.make_event(**{**base, **kw})


def test_r303_an_event_holds_why_never_the_data():
    ev = _ev()
    assert ev["time"] == "2025-12-25T00:00:00.500Z" and ev["ts_ms"] == 1_766_620_800_500
    assert ev["disposition"] == "blocked" and ev["rule_id"] == "X01" and ev["severity"] == 8
    assert "abcdefghijklmnop" not in json.dumps(ev)  # the reason is masked again
    assert eventsink.severity(None, "budget_exhausted") == 4 and eventsink.severity("X04", "dangerous_tool_call") == 8
    assert eventsink.severity(None, "unknown_agent") == 6


def test_r303_cef_and_syslog_format():
    ev = _ev(name="a|b=c\nd", rule_id="X13", reason="dangerous_tool_call", agent="ops=1")
    line = eventsink.cef(ev)
    head = line.split("|")
    assert head[:5] == ["CEF:0", "Haltdog", "haltdog", ev["version"], "X13"]
    assert "a\\|b=c d" in line  # a pipe in the name is escaped, a new line is a space
    assert "suser=ops\\=1" in line and "act=blocked" in line and "reason=dangerous_tool_call" in line
    assert line.endswith("msg=a|b\\=c d")  # extension values escape =, not pipes (new lines were made spaces)
    assert "cs4Label" not in line  # no tool: no label either
    assert "msg=x\\ny" in eventsink.cef({**ev, "name": "x\ny"})
    assert "|8|rt=" in line  # severity, then the extensions
    raw = eventsink.syslog_line(ev, hostname="mac.local").decode()
    assert raw.startswith("<107>Dec 25 00:00:00 mac haltdog: CEF:0|")  # facility 13 (log audit), severity err
    early = eventsink.syslog_line(_ev(at=1_767_225_600), hostname="h").decode()  # 1 January: day padded by a space
    assert early.startswith("<107>Jan  1 00:00:00 h ")


def test_r303_jsonl_file_per_utc_day(tmp_path):
    sink = eventsink.EventSink(tmp_path)
    sink.emit(_ev())
    sink.emit(_ev(at=1_766_707_200, disposition="cut"))  # the next UTC day
    a, b = tmp_path / "events" / "security-20251225.jsonl", tmp_path / "events" / "security-20251226.jsonl"
    assert json.loads(a.read_text())["rule_id"] == "X01" and json.loads(b.read_text())["disposition"] == "cut"
    assert a.stat().st_mode & 0o777 == 0o600 and sink.stats["written"] == 2


def test_a_plan_is_known_right_after_the_computer_started(tmp_path, monkeypatch):
    """The clock counts from the start: for the first minute the add-on's plan was read as free."""
    monkeypatch.setattr(eventsink.time, "monotonic", lambda: 12.0)
    assert eventsink.EventSink(tmp_path, otlp=True, plan=lambda: "pro").allowed("otlp")


def test_r303_plans_offline_and_add_on_status(tmp_path):
    class Addon:
        def __init__(self, st):
            self.st = st

        def status(self):
            return self.st

    assert eventsink.plan_from_addons([]) == "free"
    assert eventsink.plan_from_addons([Addon({"licensed": False, "plan": "Team"})]) == "free"
    assert eventsink.plan_from_addons([Addon({"licensed": True, "plan": "Pro"})]) == "pro"
    env = {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318"}
    free = eventsink.EventSink(tmp_path, otlp=True, syslog="siem:514", env=env)
    assert not free.allowed("otlp") and not free.allowed("syslog")
    pro = eventsink.EventSink(tmp_path, otlp=True, syslog="siem:514", env=env, plan=lambda: "pro")
    assert pro.otlp_url == "http://collector:4318/v1/logs" and pro.allowed("otlp") and not pro.allowed("syslog")
    team = eventsink.EventSink(tmp_path, otlp=True, syslog="siem:514", env=env, plan=lambda: "team",
                               offline=lambda: True)
    assert not team.allowed("otlp") and not team.allowed("syslog")  # offline mode: the file only
    st = team.status()
    assert st["sinks"]["syslog"] == "siem:514/udp" and st["needs"] == {"otlp": "pro", "syslog": "team"}
    assert eventsink.parse_syslog("[::1]:6514") == ("::1", 6514) and eventsink.parse_syslog("siem") == ("siem", 514)
    assert eventsink.parse_syslog("siem:x") is None


async def test_r303_otlp_logs_are_sent_with_pro(tmp_path):
    got = []

    def collector(req):
        got.append((str(req.url), json.loads(req.content), req.headers.get("x-key")))
        return httpx.Response(200)

    env = {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318", "OTEL_EXPORTER_OTLP_HEADERS": "x-key=k1"}
    sink = eventsink.EventSink(tmp_path, file=False, otlp=True, env=env, plan=lambda: "pro",
                               client=httpx.AsyncClient(transport=httpx.MockTransport(collector)))
    sink.emit(_ev())
    await sink.flush()
    url, body, key = got[0]
    assert url == "http://collector:4318/v1/logs" and key == "k1"
    rec = body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    attrs = {a["key"]: list(a["value"].values())[0] for a in rec["attributes"]}
    assert rec["severityText"] == "ERROR" and attrs["haltdog.rule_id"] == "X01"
    assert attrs["haltdog.disposition"] == "blocked" and attrs["haltdog.reason"] == "credential_leak"
    assert rec["traceId"] and sink.stats["sent_otlp"] == 1 and not (tmp_path / "events").exists()


async def test_r303_cef_over_udp_and_tcp(tmp_path):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(5)
    sink = eventsink.EventSink(tmp_path, file=False, syslog=f"127.0.0.1:{udp.getsockname()[1]}", plan=lambda: "team")
    sink.emit(_ev())
    await sink.flush()
    assert b"CEF:0|Haltdog|haltdog|" in udp.recv(65535) and sink.stats["sent_syslog"] == 1
    udp.close()

    lines = []

    async def on_conn(reader, writer):
        lines.append(await reader.readline())
        writer.close()

    server = await asyncio.start_server(on_conn, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    tcp = eventsink.EventSink(tmp_path, file=False, syslog=f"127.0.0.1:{port}", syslog_protocol="tcp",
                              plan=lambda: "team")
    tcp.emit(_ev(disposition="denied"))
    await tcp.flush()
    for _ in range(50):
        if lines:
            break
        await asyncio.sleep(0.05)
    server.close()
    assert lines and b"act=denied" in lines[0] and lines[0].endswith(b"\n")


def _hdr(agent="bookkeeper"):
    return {"x-api-key": "k", "authorization": "Bearer k", "x-haltdog-agent": agent}


async def test_r303_a_refused_call_is_an_event_and_an_error_span(tmp_path):
    async with running_app(tmp_path, _OK, security_events=True) as (app, client):
        wd = app.state.wd
        wd.otel = OtlpExporter("http://127.0.0.1:4318/v1/traces", {}, client=httpx.AsyncClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(200))))
        assert (await client.post("/api/v1/panic", json={"on": True})).status_code == 200
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body())
        assert r.status_code == 403
        rows = [json.loads(x) for x in next((tmp_path / "events").glob("security-*.jsonl")).read_text().splitlines()]
        assert rows[-1]["disposition"] == "blocked" and rows[-1]["reason"] == "all_paused"
        assert rows[-1]["agent"] == "bookkeeper" and rows[-1]["source"] == "proxy"
        span = wd.otel.buffer[-1]
        attrs = {a["key"]: list(a["value"].values())[0] for a in span["attributes"]}
        assert span["status"]["code"] == 2 and attrs["haltdog.disposition"] == "blocked"
        assert attrs["haltdog.reason"] == "all_paused" and str(attrs["http.response.status_code"]) == "403"
        st = (await client.get("/api/v1/events/status")).json()
        assert st["on"] and st["written"] >= 1 and st["sinks"]["otlp"] is None


async def test_r303_events_are_off_by_default(tmp_path):
    async with running_app(tmp_path, _OK) as (app, client):
        assert app.state.wd.events is None
        assert (await client.get("/api/v1/events/status")).json()["on"] is False
        assert not (tmp_path / "events" / "hook.on").exists()


async def test_r303_a_cut_stream_is_an_event_and_an_error_span(tmp_path):
    from test_audit_round2 import _slow_stream

    started = asyncio.Event()
    up = Upstream(lambda r: httpx.Response(200, content=_slow_stream(started),
                                           headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up, mode="enforce", security_events=True) as (app, client):
        wd = app.state.wd
        wd.otel = OtlpExporter("http://127.0.0.1:4318/v1/traces", {}, client=httpx.AsyncClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(200))))
        hdr = {**_hdr("writer"), "x-haltdog-session": "long-1"}
        call = asyncio.create_task(client.post("/anthropic/v1/messages", headers=hdr,
                                               json=anthropic_body(stream=True)))
        await asyncio.wait_for(started.wait(), 5)
        await wd.pause_session("long-1", "dashboard")
        r = await asyncio.wait_for(call, 5)
        assert "cut this answer off" in r.text
        await wd.drain()
        rows = [json.loads(x) for x in next((tmp_path / "events").glob("security-*.jsonl")).read_text().splitlines()]
        cut = [e for e in rows if e["disposition"] == "cut"]
        assert len(cut) == 1 and cut[0]["source"] == "stream" and cut[0]["reason"] == "task_paused"
        spans = [s for s in wd.otel.buffer
                 if any(a["key"] == "haltdog.disposition" and a["value"].get("stringValue") == "cut"
                        for a in s["attributes"])]
        assert spans and spans[0]["status"]["code"] == 2


async def test_r303_hook_denials_reach_the_events_file(tmp_path, monkeypatch):
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    event = {"session_id": "cc-1", "hook_event_name": "PreToolUse", "tool_name": "Bash",
             "tool_input": {"command": "rm -rf ~/"}}
    assert hook.decide(dict(event))["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert not (tmp_path / hook.SHADOW_FILE).exists()  # security events off: nothing recorded
    async with running_app(tmp_path, _OK, security_events=True) as (app, client):
        assert (tmp_path / "events" / "hook.on").is_file()
        hook.decide(dict(event))
        hook.decide({**event, "session_id": hook.TEST_SESSION})  # the test signal is never recorded
        assert await app.state.wd.ingest_hook_shadow() == 1
        rows = [json.loads(x) for x in next((tmp_path / "events").glob("security-*.jsonl")).read_text().splitlines()]
        assert rows[-1]["disposition"] == "denied" and rows[-1]["source"] == "hook"
        assert rows[-1]["agent"] == "Claude Code" and rows[-1]["tool"] == "Bash" and rows[-1]["rule_id"]
    async with running_app(tmp_path, _OK) as (app, client):
        assert not (tmp_path / "events" / "hook.on").exists()  # turned off again: the hook stops reporting


# ---------------------------------------------------------------------------------------------- R3-02
from haltdog import entitlements  # noqa: E402
from haltdog.report import card, share  # noqa: E402


def test_r302_every_card_size_says_npx_haltdog():
    sig = {"rule_id": "W04", "label": "stuck_in_loop", "disposition": "paused", "summary": "same call 3 times",
           "created_ms": 1_766_620_800_000}
    for size in card.SIZES:
        for svg in (card.summary_card_svg([], [], 7, size=size), card.incident_card_svg(sig, {}, None, size=size)):
            assert ">npx haltdog</tspan> · haltdog.com</text>" in svg, size


def test_r302_post_text_is_de_identified():
    week = share.week_post({"stops": 3, "saved_usd": 412.5, "loops": 2, "dangerous": 1})
    assert week.startswith("Haltdog stopped 3 runaway AI agent tasks this week and saved an estimated US$412")
    assert "(2 loops, 1 dangerous action caught)" in week and week.endswith("Try it: npx haltdog")
    assert share.week_post(None).startswith("My AI agents ran this week") and "npx haltdog" in share.week_post({})
    sig = {"disposition": "blocked", "summary": "acme-billing ran rm -rf /srv/acme for client Contoso",
           "session_id": "acme-42", "actor_id": "acme-billing", "project": "contoso"}
    text = share.incident_post(sig, "Dangerous command", 0.42)
    assert text == ("Haltdog caught an AI agent: Dangerous command. It blocked the action before it ran in 0.4 ms. "
                    "Sleep-safe kill switch for AI agents. Try it: npx haltdog")
    for word in ("acme", "Contoso", "contoso", "/srv", "rm -rf"):
        assert word not in text


@pytest.mark.parametrize("lang", ["zh-Hant", "zh-Hans"])
def test_cards_and_posts_in_chinese(lang):
    """A person with the dashboard in Chinese got an English card to post on Xiaohongshu."""
    import re

    from haltdog.report import words
    from haltdog.rules.engine import RULES

    english = re.compile(r"^[^\u4e00-\u9fff]*[a-z]{3,} [a-z]{3,}[^\u4e00-\u9fff]*$")  # a line with no Chinese in it
    for rule, about in RULES.items():
        for label in card.LABEL_HEADLINES:
            sig = {"rule_id": rule, "label": label, "disposition": "paused", "created_ms": 1_766_620_800_000,
                   "summary": "acme ran rm -rf /srv/acme"}
            for size in card.SIZES:
                svg = card.incident_card_svg(sig, {"cost_usd": 3.2, "steps": 40}, {"latency_ms": 0.42}, size=size, lang=lang)
                shown = re.findall(r">([^<>]+)</text>", svg)
                assert "acme" not in svg and ">npx haltdog</tspan>" in svg
                assert not [t for t in shown if english.search(t)], shown
                for line in shown:
                    assert line[0] not in "，。、；：？！）" and line[-1] not in "（「", line
        post = share.incident_post({"disposition": "blocked", "summary": "acme"}, about["name"], 0.42, lang)
        assert not re.search(r"[a-z]{3,} [a-z]{3,}", post.replace("npx haltdog", "")) and "acme" not in post, post
    for size in card.SIZES:
        svg = card.summary_card_svg([{"day": "2026-12-28", "cost_usd": 1}, {"day": "2027-01-03", "cost_usd": 2}], [], 7, size, lang)
        assert "2026 年 12 月 28 – 2027 年 1 月 3 日" not in svg and "2026 年 12 月 28 日 – 2027 年 1 月 3 日" in svg
        assert not [t for t in re.findall(r">([^<>]+)</text>", svg) if english.search(t)]
    week = share.week_post({"stops": 3, "saved_usd": 412.5, "loops": 2, "dangerous": 1}, lang=lang)
    assert "3" in week and "US$412" in week and week.endswith("npx haltdog")
    assert "AI" in share.week_post(None, 30, lang) and "30" in share.week_post(None, 30, lang)
    assert words.say("no such line", lang) == "no such line"


async def test_the_card_language_is_chosen_in_the_address(tmp_path):
    async with running_app(tmp_path, _OK) as (app, client):
        week = await client.get("/api/v1/reports/summary?days=7&lang=zh-Hant")
        assert "AI 代理" in week.json()["post_text"]
        assert "失控任務" in (await client.get("/api/v1/reports/summary.svg?lang=zh-Hant&size=tall")).text
        assert "runaway" in (await client.get("/api/v1/reports/summary.svg")).text  # as before when nothing is said
        assert (await client.get("/api/v1/reports/summary.svg?lang=fr")).status_code == 400


def test_r302_badge():
    svg = share.badge_svg(12, 340.0)
    assert svg.startswith("<svg") and "12 stops · US$340 saved (30 d)" in svg and "#2EA043" in svg
    assert "watching · 30 d" in share.badge_svg(0, 0) and 'role="img"' in svg


async def test_r302_share_endpoints_and_the_pro_hint(tmp_path, monkeypatch):
    async with running_app(tmp_path, _OK) as (app, client):
        wd = app.state.wd
        await wd.repo.upsert_actor("a1", "acme-billing")
        await wd.repo.upsert_session("s1", "a1", started_ms=1, last_ms=1)
        sid = await wd.repo.add_signal({"session_id": "s1", "actor_id": "a1", "rule_id": "W04",
                                        "label": "stuck_in_loop", "severity": "high", "source": "rule",
                                        "suspected": False, "summary": "acme-billing looped",
                                        "disposition": "paused", "created_ms": 1})
        week = (await client.get("/api/v1/reports/summary?days=7")).json()
        assert week["post_text"].endswith("npx haltdog") and week["pro_hint"]["reason"] == "share"
        post = (await client.get(f"/api/v1/reports/incident/{sid}/post")).json()
        assert "acme" not in post["text"] and "stopped the task" in post["text"]
        assert (await client.get("/api/v1/reports/incident/nope/post")).status_code == 404
        r = await client.get("/api/v1/reports/badge.svg")
        assert r.headers["content-type"].startswith("image/svg+xml") and b"haltdog" in r.content
        monkeypatch.setattr(entitlements, "current_plan", lambda: {"plan": "pro"})
        assert (await client.get("/api/v1/reports/summary")).json()["pro_hint"] is None  # never while Pro is on


def test_r302_dashboard_copy_post_text_and_the_14_day_rule():
    js = (STATIC / "app.js").read_text()
    assert "Copy post text" in js and "Share text<" not in js
    assert "const HINT_DAYS = 14;" in js and '"hd-hint-snooze-"' in js and "afterShare(shareHint)" in js
    assert "/reports/badge.svg" in js and '<div id="share-hint"></div>' in js
    assert js.count("hintBanner(") >= 3  # the Overview note and the one after a share are the same component


# ---------------------------------------------------------------------------------------------- R3-04
import io  # noqa: E402
import types  # noqa: E402
import zipfile  # noqa: E402

from haltdog import auditlog  # noqa: E402
from haltdog import policy as policy_mod  # noqa: E402
from haltdog.report import bundle  # noqa: E402


async def _with_records(app, client):
    await client.post("/api/v1/panic", json={"on": True})
    await client.post("/api/v1/panic", json={"on": False})
    await client.put("/api/v1/settings", json={"daily_budget_usd": 25})
    await app.state.wd.drain()


async def test_r304_bundle_from_the_dashboard_and_verified(tmp_path):
    async with running_app(tmp_path, _OK) as (app, client):
        await _with_records(app, client)
        r = await client.get("/api/v1/audit/export?format=bundle&days=30")
        assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
        assert "haltdog-evidence-" in r.headers["content-disposition"]
        data = r.content
        assert (await client.get("/api/v1/audit/export?format=bundle&project=acme")).status_code == 400
    z = zipfile.ZipFile(io.BytesIO(data))
    assert sorted(z.namelist()) == sorted([*bundle.FILES, "manifest.json"])
    manifest = json.loads(z.read("manifest.json"))
    assert set(manifest["files"]) == set(bundle.FILES) and manifest["hmac"] and manifest["chain_ok"]
    snap = json.loads(z.read("policy-snapshot.json"))
    assert snap["schema"] == policy_mod.SCHEMA and snap["settings"]["daily_budget_usd"] == 25
    assert "webhook_url" not in json.dumps(snap) and "telegram" not in json.dumps(snap)
    head = json.loads(z.read("audit-head.json"))
    rows = json.loads(z.read("audit.json"))["entries"]
    assert head["seq"] == rows[-1]["seq"] and head["hash"] == rows[-1]["hash"] and head["hmac"]
    assert "not a certification" in z.read("controls.md").decode()
    html = z.read("summary.html").decode()
    assert "Hash chain" in html and "global_pause" in html and "<script" not in html
    key = auditlog.audit_key(tmp_path)
    res = bundle.verify(data, key)
    assert res["ok"] and res["records"] == len(rows), res
    assert not bundle.verify(data, b"x" * 32)["ok"]  # another computer's key: not vouched for
    assert not bundle.verify(data, None)["ok"]


def _rezip(data, name, change):
    src = zipfile.ZipFile(io.BytesIO(data))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n in src.namelist():
            body = src.read(n)
            z.writestr(n, change(body) if n == name else body)
    return out.getvalue()


def test_r304_tampering_is_caught(tmp_path):
    key = b"k" * 32
    rows, prev = [], "0" * 64
    for i, ev in enumerate(["global_pause", "settings_changed", "rule_changed"], start=1):
        h = auditlog.chain_hash(prev, 1000 + i, "dashboard", ev, {"n": i})
        rows.append({"seq": i, "ts_ms": 1000 + i, "who": "dashboard", "event": ev, "detail": {"n": i},
                     "prev_hash": prev, "hash": h})
        prev = h
    snap = policy_mod.snapshot(types.SimpleNamespace(mode="enforce", daily_budget_usd=50))
    data = bundle.build(rows, snap, key, days=30, made_ms=1_766_620_800_000)
    assert bundle.verify(data, key)["ok"]
    changed = _rezip(data, "summary.html", lambda b: b.replace(b"Hash chain", b"Hash chian"))
    assert "summary.html was changed" in " ".join(bundle.verify(changed, key)["problems"])
    cut = _rezip(data, "audit.json", lambda b: json.dumps({**json.loads(b), "entries": json.loads(b)["entries"][:2]}).encode())
    probs = " ".join(bundle.verify(cut, key)["problems"])
    assert "audit.json was changed" in probs and "cut short" in probs
    added = io.BytesIO(data)
    with zipfile.ZipFile(added, "a") as z:
        z.writestr("extra.txt", "x")
    assert "extra.txt is in the ZIP but not in the manifest" in bundle.verify(added.getvalue(), key)["problems"]
    assert not bundle.verify(b"not a zip", key)["ok"]


def test_r304_cli_bundle_verify_and_head_file(tmp_path, monkeypatch, capsys):
    from haltdog.__main__ import main

    key = auditlog.audit_key(tmp_path, create=True)
    rows, prev = [], "0" * 64
    for i in (1, 2):
        h = auditlog.chain_hash(prev, i, "system", "settings_changed", {"i": i})
        rows.append({"seq": i, "ts_ms": i, "who": "system", "event": "settings_changed", "detail": {"i": i},
                     "prev_hash": prev, "hash": h})
        prev = h
    out = tmp_path / "b.zip"
    out.write_bytes(bundle.build(rows, {"fingerprint": "f"}, key, days=30))
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    with pytest.raises(SystemExit) as ex:
        main(["audit", "verify", str(out)])
    assert ex.value.code == 0 and "OK: evidence bundle intact, 2 audit records" in capsys.readouterr().out
    z = zipfile.ZipFile(out)
    (tmp_path / "audit.csv").write_bytes(z.read("audit.csv"))
    (tmp_path / "audit-head.json").write_bytes(z.read("audit-head.json"))
    with pytest.raises(SystemExit) as ex:
        main(["audit", "verify", "--head", str(tmp_path / "audit-head.json"), str(tmp_path / "audit.csv")])
    assert ex.value.code == 0 and "signed audit-head.json" in capsys.readouterr().out
    forged = json.loads(z.read("audit-head.json"))
    forged["seq"] = 2
    forged["records"] = 9
    (tmp_path / "audit-head.json").write_text(json.dumps(forged))
    with pytest.raises(SystemExit) as ex:
        main(["audit", "verify", "--head", str(tmp_path / "audit-head.json"), str(tmp_path / "audit.csv")])
    assert ex.value.code == 1 and "changed after it was signed" in capsys.readouterr().out


async def test_r304_cli_makes_a_bundle_from_the_database(tmp_path, monkeypatch, capsys):
    async with running_app(tmp_path, _OK) as (app, client):
        await _with_records(app, client)
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    out = tmp_path / "ev.zip"
    rc = await asyncio.to_thread(auditlog.main, types.SimpleNamespace(audit_cmd="bundle", days=30, out=str(out)))
    assert rc == 0 and "Wrote" in capsys.readouterr().out
    res = bundle.verify(out.read_bytes(), auditlog.audit_key(tmp_path))
    assert res["ok"] and res["records"] >= 3
    snap = json.loads(zipfile.ZipFile(out).read("policy-snapshot.json"))
    assert snap["settings"]["daily_budget_usd"] == 25  # the dashboard's change, read from the database


def test_r304_dashboard_button():
    js = (STATIC / "app.js").read_text()
    assert "/api/v1/audit/export?format=bundle&days=30" in js and "Evidence bundle · 30 days" in js


# ---------------------------------------------------------------------------------------------- R3-05
def _snap(**settings):
    base = {"mode": "enforce", "daily_budget_usd": 50, "loop_repeat": 3, "guarded_tools": ["deploy_prod"],
            "allowed_domains": [], "allowed_agents": [], "fail_open": True, "offline": False}
    return policy_mod.snapshot(types.SimpleNamespace(**{**base, **settings}))


def test_r305_diff_says_loosened_or_tightened():
    a = _snap()
    b = _snap(daily_budget_usd=0, loop_repeat=2, guarded_tools=["deploy_prod", "send_email"],
              allowed_domains=["api.acme.com"], allowed_agents=["billing"], mode="shadow")
    b["rules"]["X09"] = {**b["rules"]["X09"], "enabled": False}
    b["rules"]["L01"] = {**b["rules"]["L01"], "mode": "shadow"}
    b["agents"] = {"billing": {"daily_budget_usd": 5}}
    got = {c["path"]: c["direction"] for c in policy_mod.diff(a, b)}
    assert got["settings.daily_budget_usd"] == "loosened"  # 0 is no budget at all
    assert got["settings.loop_repeat"] == "tightened"
    assert got["settings.guarded_tools"] == "tightened" and got["settings.allowed_domains"] == "loosened"
    assert got["settings.allowed_agents"] == "tightened"  # an empty list let every name through
    assert got["settings.mode"] == "loosened" and got["rules.X09"] == "loosened" and got["rules.L01"] == "loosened"
    assert got["agents.billing.daily_budget_usd"] == "changed"
    assert policy_mod.diff(a, _snap()) == [] and a["fingerprint"] == _snap()["fingerprint"]
    assert {c["path"]: c["direction"] for c in policy_mod.diff(b, a)}["settings.daily_budget_usd"] == "tightened"
    text = policy_mod.diff_text(policy_mod.diff(a, b))
    assert "- loosened  settings.daily_budget_usd: 50 -> 0" in text and "loosened," in text.splitlines()[-1]


def test_r305_timeline_from_the_audit_log():
    rows = [{"seq": 1, "ts_ms": 1, "who": "dashboard", "event": "settings_changed", "detail": {"daily_budget_usd": 50}},
            {"seq": 2, "ts_ms": 2, "who": "dashboard", "event": "global_pause", "detail": {}},
            {"seq": 3, "ts_ms": 3, "who": "dashboard", "event": "settings_changed",
             "detail": {"daily_budget_usd": 80, "webhook_url": "https://x"}},
            {"seq": 4, "ts_ms": 4, "who": "api", "event": "rule_changed",
             "detail": {"rule": "X01", "enabled": False, "mode": "inherit"}},
            {"seq": 5, "ts_ms": 5, "who": "dashboard", "event": "settings_changed", "detail": {"daily_budget_usd": 20}}]
    t = policy_mod.timeline(rows)
    assert [i["seq"] for i in t] == [5, 4, 3, 1]  # newest first, pauses are not policy
    assert t[0]["direction"] == "tightened" and t[0]["changes"][0]["from"] == 80
    assert t[1]["direction"] == "loosened" and t[1]["changes"][0]["path"] == "rules.X01"
    assert t[2]["direction"] == "loosened" and all(c["path"] != "settings.webhook_url" for c in t[2]["changes"])
    assert t[3]["direction"] == "changed"  # the first value seen: nothing to compare with


async def test_r305_api_and_page(tmp_path):
    async with running_app(tmp_path, _OK) as (app, client):
        await client.put("/api/v1/settings", json={"daily_budget_usd": 25})
        await client.put("/api/v1/settings", json={"daily_budget_usd": 40})
        await app.state.wd.drain()
        now = (await client.get("/api/v1/policy")).json()
        assert now["schema"] == policy_mod.SCHEMA and now["settings"]["daily_budget_usd"] == 40
        assert "telegram_bot_token" not in json.dumps(now)
        t = (await client.get("/api/v1/policy/timeline")).json()
        assert t["items"][0]["direction"] == "loosened" and t["items"][0]["changes"][0]["from"] == 25
        assert t["loosened"] == 1 and t["fingerprint"] == now["fingerprint"]
        page = await client.get("/policy")
        assert page.status_code == 200 and "Policy history" in page.text
    js = (STATIC / "app.js").read_text()
    assert "PAGES.policy = async" in js and 'api("/policy/timeline")' in js and '#side a[href="/policy"]' in js


def test_r305_cli_export_and_diff(tmp_path, monkeypatch, capsys):
    from haltdog.__main__ import main

    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    out = tmp_path / "p.json"
    with pytest.raises(SystemExit) as ex:
        main(["policy", "export", "--out", str(out)])
    assert ex.value.code == 0
    a = json.loads(out.read_text())
    assert a["schema"] == policy_mod.SCHEMA and a["rules"]["X01"]["enabled"] is True
    b = json.loads(out.read_text())
    b["settings"]["daily_budget_usd"] = 0
    (tmp_path / "b.json").write_text(json.dumps(b))
    capsys.readouterr()
    with pytest.raises(SystemExit) as ex:
        main(["policy", "diff", str(out), str(tmp_path / "b.json"), "--fail-on-loosened"])
    assert ex.value.code == 1 and "loosened  settings.daily_budget_usd" in capsys.readouterr().out
    with pytest.raises(SystemExit) as ex:
        main(["policy", "diff", str(tmp_path / "b.json"), str(out), "--json"])
    assert ex.value.code == 0 and json.loads(capsys.readouterr().out)[0]["direction"] == "tightened"
    (tmp_path / "bad.json").write_text("{}")
    with pytest.raises(SystemExit) as ex:
        main(["policy", "diff", str(out), str(tmp_path / "bad.json")])
    assert ex.value.code == 2
