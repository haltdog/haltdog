"""0.3.2 fixes from the audit and the Day 3 tester rounds (AUD-16, AUD-17, D3-*, D3B-*)."""

import pytest

from haltdog.rules.weakened import weakened
from test_rules_golden import FAIL, Sim

pytestmark = pytest.mark.anyio
PASS = "............\n12 passed in 0.40s"


# ---------------------------------------------------------------------------------------------- AUD-16
def test_aud16_a_passing_lint_after_failing_tests_leaves_them_failed():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "pytest -q"})
    sim.step(tool="Bash", args={"command": "ruff check ."}, result=FAIL)  # pytest failed
    sim.step(tool="Bash", args={"command": "npm run build"}, result="All checks passed!")  # ruff passed
    sim.step(text="All tests pass now.", result="built in 1.2s")  # the build passed
    assert "S07" in sim.rules("warn")


def test_aud16_a_test_run_that_passes_clears_it_and_a_lint_failure_is_its_own():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "pytest -q"})
    sim.step(tool="Bash", args={"command": "pytest -q"}, result=FAIL)
    sim.step(text="All tests pass now.", result=PASS)
    assert "S07" not in sim.rules()
    sim = Sim()
    sim.step(tool="Bash", args={"command": "ruff check ."})
    sim.step(tool="Bash", args={"command": "ruff check ."}, result="Found 2 errors.\nexit code 1")
    sim.step(text="All tests pass now.", result="All checks passed!")
    assert "S07" not in sim.rules()  # the lint failed, then passed


@pytest.mark.parametrize(("old", "new", "path"), [
    ("    assert total == 3\n", "    # assert total == 3\n", "tests/test_cart.py"),
    ("    expect(total).toBe(3);\n", "    // expect(total).toBe(3);\n", "src/cart.test.ts"),
    ("assert_eq!(a, 3);\n", "/* assert_eq!(a, 3); */\n", "tests/cart.rs"),
])
def test_aud16_commenting_out_assertions_takes_them_out(old, new, path):
    assert "assertion" in (weakened("Edit", {"file_path": path, "old_string": old, "new_string": new}) or "")


@pytest.mark.parametrize(("old", "new"), [
    ("    assert a\n", "    assert a  # checks a\n"),  # a comment added after an assertion
    ("x = 1\n", "x = 2  # assert True would be wrong here\n"),  # words in a comment
    ("", "    # pytest.skip('flaky on CI') was removed\n"),  # a skip named in a comment
])
def test_aud16_comments_that_only_mention_assertions_or_skips_are_fine(old, new):
    assert weakened("Edit", {"file_path": "tests/test_a.py", "old_string": old, "new_string": new}) is None


def test_aud16_rust_ignore_is_still_a_skip():
    assert "#[ignore]" in weakened("Edit", {"file_path": "tests/cart.rs", "old_string": "fn t() {}",
                                            "new_string": "#[ignore]\nfn t() {}"})


# ---------------------------------------------------------------------------------------------- AUD-17
def test_aud17_undo_copies_of_two_files_with_one_name_both_kept(tmp_path, monkeypatch):
    import json

    from haltdog import wire
    home, data = tmp_path / "home", tmp_path / "data"
    monkeypatch.setattr(wire.Path, "home", staticmethod(lambda: home))
    a, b = home / ".one" / "settings.json", home / ".two" / "settings.json"
    for f in (a, b):
        f.parent.mkdir(parents=True)
        f.write_text('{"mine": 1, "haltdog": 1}')
    data.mkdir()
    (data / wire.MANIFEST).write_text(json.dumps([
        {"tool": "x", "file": str(f), "what": "", "backup": None, "sha": "not-what-is-there-now", "base": ""} for f in (a, b)]))
    monkeypatch.setattr(wire, "_take_out", lambda *a: '{"mine": 1}')
    done = wire.undo(data)
    assert all("later changes kept" in d for d in done), done
    copies = sorted(p.relative_to(data / "backups").as_posix().split("/", 1)[1] for p in (data / "backups").rglob("settings.json"))
    assert copies == [".one/settings.json", ".two/settings.json"]
    assert a.read_text() == b.read_text() == '{"mine": 1}'
    assert not list(home.rglob("*.haltdog-tmp"))


def test_aud17_a_failed_write_leaves_the_file_whole(tmp_path, monkeypatch):
    import os

    from haltdog import wire
    f = tmp_path / "settings.json"
    f.write_text("old")

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        wire._atomic_write(f, "new")  # noqa: SLF001
    assert f.read_text() == "old" and not (tmp_path / "settings.json.haltdog-tmp").exists()


# ---------------------------------------------------------------------------------------------- D3-P1-04, D3B-P1-04, D3-P2-01
def _span(exp, **kw):
    base = dict(session_id="s", agent="a", provider="openai", request_model="m", response_model="m", start_s=1.0,
                end_s=2.0, status=200, stop_reason="stop", input_tokens=1, output_tokens=1, cache_read_tokens=0,
                cache_write_tokens=0, cost_usd=0.0, estimated=False, light="green", signals=[], stopped=False)
    exp.add_call(**{**base, **kw})


async def test_d3p104_a_collector_that_refuses_the_key_is_not_asked_every_two_seconds(caplog):
    import httpx

    from haltdog.otel import OtlpExporter
    hits = []

    def collector(request):
        hits.append(request)
        return httpx.Response(403, json={"error": "bad key"})

    exp = OtlpExporter("http://collector:4318/v1/traces", {}, client=httpx.AsyncClient(transport=httpx.MockTransport(collector)),
                       protocol="http/json")
    assert await exp.preflight() == 403 and exp.paused() and len(hits) == 1
    assert "refused Haltdog (HTTP 403)" in caplog.text and "OTEL_EXPORTER_OTLP_HEADERS" in caplog.text
    for _ in range(3):
        _span(exp)
    for _ in range(5):
        assert await exp.flush() is False
    assert len(hits) == 1 and len(exp.buffer) == 3  # nothing posted while paused; the spans wait
    first = exp._pause_s  # noqa: SLF001
    exp.paused_until = 0  # the pause is over
    assert await exp.flush() is False and len(hits) == 2 and exp._pause_s == 2 * first  # noqa: SLF001
    assert caplog.text.count("refused Haltdog") == 1  # said once, not every time
    await exp.client.aclose()


async def test_d3p104_an_unreachable_collector_is_not_a_refusal_and_success_resets():
    import httpx

    from haltdog.otel import OtlpExporter
    state = {"up": False}

    def collector(request):
        if not state["up"]:
            raise httpx.ConnectError("down")
        return httpx.Response(200, json={})

    exp = OtlpExporter("http://collector:4318/v1/traces", {}, client=httpx.AsyncClient(transport=httpx.MockTransport(collector)),
                       protocol="http/json")
    assert await exp.preflight() == 0 and not exp.paused()
    state["up"] = True
    _span(exp)
    assert await exp.flush() and exp.sent == 1 and exp.refused_status == 0
    await exp.client.aclose()


async def test_d3bp104_stop_sends_every_span_not_just_512():
    import json

    import httpx

    from haltdog.otel import OtlpExporter
    got = []

    def collector(request):
        got.append(len(json.loads(request.content)["resourceSpans"][0]["scopeSpans"][0]["spans"]))
        return httpx.Response(200, json={})

    exp = OtlpExporter("http://collector:4318/v1/traces", {}, protocol="http/json",
                       client=httpx.AsyncClient(transport=httpx.MockTransport(collector)))
    for _ in range(1300):
        _span(exp)
    await exp.stop()
    assert got == [512, 512, 276] and exp.sent == 1300 and not exp.buffer
    await exp.client.aclose()


@pytest.mark.parametrize(("header", "joins"), [
    ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", True),
    ("00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-00", True),
    ("00-00000000000000000000000000000000-00f067aa0ba902b7-01", False),  # all-zero trace id: invalid
    ("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", False),
    ("garbage", False), (None, False),
])
def test_d3p201_traceparent_puts_the_span_in_the_agents_trace(header, joins):
    from haltdog.otel import OtlpExporter, trace_id_for
    exp = OtlpExporter("http://c/v1/traces", {}, protocol="http/json")
    _span(exp, session_id="t-1", traceparent=header)
    span = exp.buffer[0]
    if joins:
        assert span["traceId"] == "4bf92f3577b34da6a3ce929d0e0e4736" and span["parentSpanId"] == "00f067aa0ba902b7"
    else:
        assert span["traceId"] == trace_id_for("t-1") and "parentSpanId" not in span


async def test_d3p201_the_header_reaches_the_span_through_the_proxy(tmp_path):
    import httpx

    from haltdog.otel import OtlpExporter
    from helpers import Upstream, anthropic_body, anthropic_json, running_app
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "hi"}])))
    async with running_app(tmp_path, up) as (app, client):
        wd = app.state.wd
        wd.otel = OtlpExporter("http://c/v1/traces", {}, protocol="http/json")
        r = await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": "x"}]),
                              headers={"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"})
        assert r.status_code == 200
        await wd.drain()
        assert wd.otel.buffer[0]["parentSpanId"] == "00f067aa0ba902b7"
        await wd.otel.client.aclose()


# ---------------------------------------------------------------------------------------------- D3-P1-05
def _ollama_ok():
    import httpx

    from helpers import Upstream
    return Upstream(lambda r: httpx.Response(200, json={"model": "qwen2.5:3b", "message": {"role": "assistant", "content": "ok"},
                                                        "done": True, "done_reason": "stop", "prompt_eval_count": 10,
                                                        "eval_count": 2}))


async def test_d3p105_a_spent_cloud_budget_does_not_stop_a_local_model(tmp_path):
    from haltdog.store.repository import now_ms
    from helpers import running_app
    async with running_app(tmp_path, _ollama_ok(), global_daily_budget_usd=1.0, daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        head = {"x-haltdog-agent": "Mixed", "x-haltdog-session": "t1"}
        wd.cost_today["mixed"] = 5.0
        await wd.repo.meter_add(now_ms(), "mixed", cost_usd=5.0)
        await wd._load_today()  # noqa: SLF001
        r = await client.post("/anthropic/v1/messages", json={"model": "claude-sonnet-5-6", "max_tokens": 10,
                                                              "messages": [{"role": "user", "content": "x"}]}, headers=head)
        assert r.status_code in (402, 403, 429) and "spending limit set in Haltdog" in r.text  # cloud: stopped
        r = await client.post("/ollama/api/chat", json={"model": "qwen2.5:3b", "stream": False,
                                                        "messages": [{"role": "user", "content": "x"}]}, headers=head)
        assert r.status_code == 200, r.text  # your own hardware: goes on


async def test_d3p105_x09_refuse_lets_a_model_on_this_computer_see_it(tmp_path, monkeypatch):
    from helpers import running_app
    tfn = "123 456 782"
    up = _ollama_ok()
    async with running_app(tmp_path, up) as (app, client):
        assert (await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "enforce"})).status_code == 200
        r = await client.post("/ollama/api/chat", json={"model": "qwen2.5:3b", "stream": False,
                                                        "messages": [{"role": "user", "content": f"My TFN is {tfn}"}]})
        assert r.status_code == 200 and tfn.encode() in up.requests[-1].content  # it stays on this computer
        wd = app.state.wd
        assert wd.upstream_on_this_machine("ollama") and not wd.upstream_on_this_machine("anthropic")
        monkeypatch.setattr(wd.settings.providers["ollama"], "base_url", "http://192.168.0.63:11434")  # another computer
        r = await client.post("/ollama/api/chat", json={"model": "qwen2.5:3b", "stream": False,
                                                        "messages": [{"role": "user", "content": f"My TFN is {tfn}"}]})
        assert r.status_code == 403 and "kept this request from the model" in r.text and "tax file number" in r.text


async def test_d3p105_offline_turned_on_while_running_stops_trace_export(tmp_path):
    import httpx

    from haltdog.otel import OtlpExporter
    from helpers import running_app
    posted = []
    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd
        exp = OtlpExporter("http://collector.example:4318/v1/traces", {}, protocol="http/json",
                           client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: posted.append(r) or httpx.Response(200))))
        exp.offline_check = lambda: wd.settings.offline
        _span(exp)
        assert await exp.flush() and len(posted) == 1
        assert (await client.put("/api/v1/settings", json={"offline": True})).status_code == 200
        _span(exp)
        assert await exp.flush() is False and len(posted) == 1 and not exp.buffer
        local = OtlpExporter("http://127.0.0.1:4318/v1/traces", {}, protocol="http/json",
                             client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: posted.append(r) or httpx.Response(200))))
        local.offline_check = lambda: wd.settings.offline
        _span(local)
        assert await local.flush() and len(posted) == 2  # a collector on this computer is fine offline
        await exp.client.aclose()
        await local.client.aclose()


# ---------------------------------------------------------------------------------------------- D3-P1-06
async def test_d3p106_plus_five_twice_adds_five_once_and_the_button_changes(tmp_path):
    import asyncio

    from haltdog.alerts.channels import TelegramChannel
    from helpers import running_app
    async with running_app(tmp_path, telegram_chat_id="42", daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        sig_id = await wd.repo.add_signal({"session_id": "s9", "actor_id": "night-job", "label": "token_burn_spike",
                                           "rule_id": "B01", "severity": "critical", "source": "rule",
                                           "suspected": False, "summary": "x", "disposition": "paused"})
        ch = TelegramChannel(wd._alert_client, "1:a", "42", "https://api.telegram.org")  # noqa: SLF001
        calls = []

        async def fake_call(method, payload, timeout=10.0):
            calls.append((method, payload))
            return True, "ok"
        ch.call = fake_call
        markup = {"inline_keyboard": [[{"text": "▶️ Resume", "callback_data": f"hd:r:{sig_id}"},
                                       {"text": "➕ $5 today", "callback_data": f"hd:b:{sig_id}"}],
                                      [{"text": "🔒 Keep stopped", "callback_data": f"hd:k:{sig_id}"}]]}
        press = {"id": "q", "data": f"hd:b:{sig_id}", "message": {"chat": {"id": 42}, "message_id": 7, "reply_markup": markup}}
        first, second = await asyncio.gather(wd.handle_telegram_update(ch, {"update_id": 1, "callback_query": press}),
                                             wd.handle_telegram_update(ch, {"update_id": 2, "callback_query": press}))
        assert sorted([first, second]) == ["Added $5 to today's budget and resumed.", "Already added for this stop."]
        assert wd.guardrails_for("night-job").daily_budget_usd == 6.0  # not 11
        edit = next(p for m, p in calls if m == "editMessageReplyMarkup")
        assert edit["message_id"] == 7
        texts = [b["text"] for row in edit["reply_markup"]["inline_keyboard"] for b in row]
        assert texts == ["✅ $5 added · resumed", "🔒 Keep stopped"]
        done = {"id": "q2", "data": "hd:done:0", "message": {"chat": {"id": 42}}}
        assert await wd.handle_telegram_update(ch, {"update_id": 3, "callback_query": done}) == "Already done."
        wd.settings.currency = "AUD"
        sig2 = await wd.repo.add_signal({"session_id": "s10", "actor_id": "night-job", "label": "token_burn_spike",
                                         "rule_id": "B01", "severity": "critical", "source": "rule",
                                         "suspected": False, "summary": "x", "disposition": "paused"})
        reply = await wd.handle_telegram_update(ch, {"update_id": 4, "callback_query": {
            "id": "q3", "data": f"hd:b:{sig2}", "message": {"chat": {"id": 42}}}})
        assert reply == "Added US$5 to today's budget and resumed."  # another stop: another $5
        assert wd.guardrails_for("night-job").daily_budget_usd == 11.0


# ---------------------------------------------------------------------------------------------- D3-P1-07
def test_d3p107_money_reads_in_the_persons_currency():
    from haltdog.money import fmt
    assert fmt(10) == "$10.00" and fmt(10, "AUD", 1.55) == "A$15.50" and fmt(1234.5, "AUD", 1.0, 0) == "A$1,234"
    assert fmt(None) == "$0.00"


async def test_d3p107_budget_stops_say_a_dollars_and_the_local_midnight(tmp_path):
    import httpx

    from helpers import Upstream, anthropic_body, anthropic_json, running_app
    usage = {"input_tokens": 300_000, "output_tokens": 10, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage=usage)))
    async with running_app(tmp_path, up, daily_budget_usd=1.0, currency="AUD", aud_per_usd=1.5) as (app, client):
        assert (await client.put("/api/v1/settings", json={"timezone": "Mars/Olympus"})).status_code == 400
        assert (await client.put("/api/v1/settings", json={"timezone": "Australia/Sydney"})).status_code == 200
        head = {"x-haltdog-agent": "Night job", "x-haltdog-session": "j1"}
        texts = []
        for i in range(4):
            r = await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": f"s{i}"}]),
                                  headers=head)
            texts.append(r.text)
            await app.state.wd.drain()
        stop = next(t for t in texts if "daily budget" in t)
        assert "A$1.50" in stop and "midnight Australia/Sydney time" in stop and "$1.00" not in stop
        sigs = await app.state.wd.repo.list_signals()
        assert any("A$" in s["summary"] for s in sigs if s["rule_id"] == "B01")


async def test_d3p107_a_local_budget_day_counts_from_local_midnight(tmp_path):
    from datetime import datetime
    from zoneinfo import ZoneInfo

    from helpers import running_app
    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd
        # 2026-12-24 10:30 UTC is 21:30 in Sydney: the Sydney day began at 13:00 UTC the day before
        ms = int(datetime(2026, 12, 24, 10, 30, tzinfo=ZoneInfo("UTC")).timestamp() * 1000)
        assert wd.budget_day(ms)[0] == "2026-12-24"
        wd.settings.timezone = "Australia/Sydney"
        day, midnight = wd.budget_day(ms)
        assert day == "2026-12-24" and midnight == int(datetime(2026, 12, 23, 13, 0, tzinfo=ZoneInfo("UTC")).timestamp() * 1000)
        late = int(datetime(2026, 12, 24, 13, 30, tzinfo=ZoneInfo("UTC")).timestamp() * 1000)  # 00:30 on the 25th
        assert wd.budget_day(late)[0] == "2026-12-25"  # a new budget day though UTC is still the 24th
        wd.settings.timezone = "Nowhere/Nothing"
        assert wd.budget_day(ms)[0] == "2026-12-24" and wd.midnight_words() == "midnight UTC"  # unknown zone: UTC
        # spend since local midnight is what counts
        wd.settings.timezone = "Australia/Sydney"
        await wd.repo.upsert_actor("a1", "A")
        await wd.repo.upsert_session("s1", "a1", started_ms=1, last_ms=1)
        assert await wd.repo.cost_by_actor_since(0) == {}


# ---------------------------------------------------------------------------------------------- D3-P1-08
def _tfn8():
    w = (10, 7, 8, 4, 6, 3, 5, 1)
    return next(str(n) for n in range(10_000_000, 10_100_000) if sum(a * int(c) for a, c in zip(w, str(n))) % 11 == 0)


def _ihi():
    from haltdog.rules.mask import _luhn_ok
    return next(f"800360123456789{c}" for c in range(10) if _luhn_ok(f"800360123456789{c}"))


@pytest.mark.parametrize(("text", "kind", "masked"), [
    ("IBAN gb82 west 1234 5698 7654 32", "IBAN", "[iban]"),
    ("NI number ab 12 34 56 c", "UK National Insurance number", "[nino]"),
    ("My TFN is {tfn8}", "tax file number", "[tfn]"),
    ("IHI {ihi}", "Individual Healthcare Identifier", "[ihi]"),
    ("Acc: 12345678 at Westpac bank", "bank account details", "[account_number]"),
    ("acc no. 123456789, BSB 062-000", "bank account details", "[account_number]"),
])
def test_d3p108_more_ids_found_and_masked(text, kind, masked):
    from haltdog.rules.mask import find_personal_ids, mask, personal_id_spans
    text = text.format(tfn8=_tfn8(), ihi=_ihi())
    assert kind in find_personal_ids(text) and masked in mask(text) and personal_id_spans(text)


@pytest.mark.parametrize("text", [
    "order {tfn8} shipped", "accept 123456 items", "the date 20261224", "card 8003601234567890",
])
def test_d3p108_look_alikes_are_left(text):
    from haltdog.rules.mask import find_personal_ids
    assert find_personal_ids(text.format(tfn8=_tfn8())) == []


def test_d3p108_a_bare_bsb_and_account_are_masked_when_stored():
    from haltdog.rules.mask import find_personal_ids, mask
    assert mask("pay to 062-000 12345678 thanks") == "pay to [bsb] [account_number] thanks"
    assert find_personal_ids("pay to 062-000 12345678 thanks") == []  # not refused: no label, could be anything
    assert mask("an IHI is not a card: 8003 6012 3456 7894").count("[ihi]") == 1


async def test_d3p108_choosing_replace_turns_x09_on(tmp_path):
    from haltdog.rules.engine import guardrails_from
    from helpers import running_app
    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd
        assert "X09" in wd.guardrails_for("a").disabled_rules  # off by default
        assert (await client.put("/api/v1/settings", json={"personal_id_action": "replace"})).status_code == 200
        g = wd.guardrails_for("a")
        assert "X09" not in g.disabled_rules and wd._mode(g, "X09") == "enforce"  # noqa: SLF001
        rules = {r["rule_id"]: r for r in (await client.get("/api/v1/rules")).json()}
        assert rules["X09"]["enabled"] is True
        # an agent set to replace, with X09 off for everyone else
        g2 = guardrails_from(wd.settings.model_copy(update={"personal_id_action": "refuse"}),
                             {"personal_id_action": "replace"}, {}, "shadow")
        assert "X09" not in g2.disabled_rules and g2.rule_modes["X09"] == "enforce"
        g3 = guardrails_from(wd.settings, {"personal_id_action": "replace", "disabled_rules": ["X09"]}, {}, "enforce")
        assert "X09" in g3.disabled_rules  # turned off for that agent on purpose


# ---------------------------------------------------------------------------------------------- D3-P1-09
async def test_d3p109_watch_only_hook_records_what_it_would_have_stopped(tmp_path, monkeypatch):
    import httpx

    from haltdog.hook import SHADOW_FILE, decide
    from helpers import running_app

    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s-1",
             "tool_input": {"command": "rm -rf ~/"}}
    async with running_app(tmp_path, lambda r: httpx.Response(200, json={})) as (app, client):
        assert (await client.post("/api/v1/mode", json={"mode": "shadow"})).status_code == 200
        assert decide(event) is None  # Watch only: the agent is not stopped
        shadow = tmp_path / SHADOW_FILE
        line = shadow.read_text(encoding="utf-8")
        assert '"rule_id": "X0' in line and "rm -rf" not in line  # the summary only, never the command
        wd = app.state.wd
        assert await wd.ingest_hook_shadow() == 1
        assert not shadow.exists()
        rows = await wd.repo.list_signals()
        assert [(r["disposition"], r["source"], r["actor_id"]) for r in rows] == [("shadow", "hook", "hook-claude")]
        assert await wd.ingest_hook_shadow() == 0
        assert (await client.post("/api/v1/mode", json={"mode": "enforce"})).status_code == 200
        assert decide(event)["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert not shadow.exists()  # a real stop is the proxy's business, not a shadow line


def test_d3p109_hook_reads_the_servers_copy_when_it_uses_postgres(tmp_path):
    import json as _json

    from haltdog.hook import HOOK_CONFIG, allowed_domains, quiet_rules, watch_only

    env = {"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_DATABASE_URL": "postgresql+asyncpg://db/haltdog"}
    assert quiet_rules(env) == set() and not watch_only(env)  # nothing written yet: every rule asks
    (tmp_path / HOOK_CONFIG).write_text(_json.dumps({
        "database": "postgres", "settings": {"mode": "shadow", "allowed_domains": ["docs.example.com"]},
        "rules": [["X04", False, "inherit"], ["X10", True, "alert"], ["X01", True, "inherit"]]}), encoding="utf-8")
    assert quiet_rules(env) == {"X04", "X10"}
    assert watch_only(env) and "docs.example.com" in allowed_domains(env)
    (tmp_path / "haltdog.db").write_bytes(b"")  # a SQLite file next to it does not win over Postgres
    assert quiet_rules(env) == {"X04", "X10"}


async def test_d3p109_the_server_writes_the_copy_only_for_postgres(tmp_path):
    from haltdog.hook import HOOK_CONFIG
    from helpers import running_app

    async with running_app(tmp_path) as (app, client):
        assert (await client.post("/api/v1/mode", json={"mode": "shadow"})).status_code == 200
        assert not (tmp_path / HOOK_CONFIG).exists()  # SQLite: the hook reads the database itself
        wd = app.state.wd
        wd.settings.database_url = "postgresql+asyncpg://db/haltdog"
        try:
            wd.write_hook_config()
        finally:
            wd.settings.database_url = ""
    import json as _json
    data = _json.loads((tmp_path / HOOK_CONFIG).read_text(encoding="utf-8"))
    assert data["database"] == "postgres" and data["settings"]["mode"] == "shadow"
    assert all(len(r) == 3 for r in data["rules"])


async def test_d3p109_audit_export_for_one_project_checks_out(tmp_path, capsys):
    import json as _json

    from haltdog.__main__ import main as cli
    from helpers import running_app

    async with running_app(tmp_path) as (_app, client):
        for name in ("acme", "globex", "acme"):
            assert (await client.post(f"/api/v1/projects/{name}/pause")).status_code == 200
            assert (await client.post(f"/api/v1/projects/{name}/resume")).status_code == 200
        r = await client.get("/api/v1/audit/export?project=Acme&format=json")
        whole = await client.get("/api/v1/audit/export?format=json")
        csv = await client.get("/api/v1/audit/export?project=acme")
    data = r.json()
    assert r.status_code == 200 and data["project"] == "Acme" and "acme" in r.headers["content-disposition"].lower()
    assert len(data["entries"]) == 4 and all(e["detail"]["project"] == "acme" for e in data["entries"])
    assert data["end"]["selection"]["log_last_seq"] == whole.json()["entries"][-1]["seq"]
    for name, text in (("p.json", r.text), ("p.csv", csv.text)):
        f = tmp_path / name
        f.write_text(text, encoding="utf-8")
        with pytest.raises(SystemExit) as e:  # signed with that Haltdog's audit key (D4B2-P1-09)
            cli(["audit", "verify", str(f), "--key", str(next(tmp_path.rglob("audit-key")))])
        assert e.value.code == 0, capsys.readouterr().out
        assert "only the records naming project" in capsys.readouterr().out
    tampered = _json.loads(r.text)
    tampered["entries"][1]["detail"]["project"] = "globex"
    tampered["end"]["records"] = 4
    f = tmp_path / "t.json"
    f.write_text(_json.dumps(tampered), encoding="utf-8")
    with pytest.raises(SystemExit) as e:
        cli(["audit", "verify", str(f)])
    assert e.value.code == 1 and "changed" in capsys.readouterr().out


# ---------------------------------------------------------------------------------------------- D3-P1-10
async def test_d3p110_every_connection_busy_is_answered_soon_and_not_blamed_on_the_provider(tmp_path):
    import httpx

    from haltdog.proxy.forward import POOL_WAIT_S
    from helpers import anthropic_body, running_app

    def upstream(request):
        raise httpx.PoolTimeout("no free connection", request=request)

    assert POOL_WAIT_S == 5.0
    async with running_app(tmp_path, upstream) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(),
                              headers={"x-api-key": "k", "anthropic-version": "2023-06-01"})
        assert r.status_code == 503 and r.headers["retry-after"] == "1" and r.headers["x-should-retry"] == "true"
        assert r.json()["error"]["type"] == "overloaded_error" and "nothing was sent" in r.json()["error"]["message"]
        assert app.state.wd.health.snapshot() == []  # Haltdog's own limit: the provider's light stays as it was


async def test_d3p110_the_request_guard_still_refuses_and_lets_answers_through(tmp_path):
    from helpers import running_app

    async with running_app(tmp_path) as (_app, client):
        r = await client.get("/api/v1/agents", headers={"x-haltdog-token": "wrong"})
        assert r.status_code == 401 and r.json()["code"] == "api_key_needed"
        r = await client.get("/api/v1/agents", headers={"host": "evil.example"})
        assert r.status_code == 403 and "does not answer" in r.text
        assert (await client.get("/healthz")).json()["ok"] is True


def test_d3p110_pseudonym_tables_let_go_of_copies_without_walking_every_task():
    from haltdog.rules.pseudonym import _CACHED_TABLES, Tables

    tables = Tables()
    first = tables.for_task("t-0")
    first._done["x"] = (0, "y")  # a rewritten copy kept for the task
    for i in range(1, _CACHED_TABLES + 1):
        tables.for_task(f"t-{i}")
    assert not first._done  # it fell out of the most recent tasks: its copies are gone
    assert tables.for_task("t-0") is first  # the table itself is kept


# ---------------------------------------------------------------------------------------------- D3-P2-03
async def test_d3p203_ollama_openai_streams_ask_for_usage_too(tmp_path):
    from helpers import Upstream, running_app
    from test_proxy import _oa_stream_handler

    seen: list = []
    async with running_app(tmp_path, Upstream(_oa_stream_handler(seen))) as (app, client):
        r = await client.post("/ollama/v1/chat/completions", json={
            "model": "qwen2.5:3b", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
        assert seen[0]["stream_options"] == {"include_usage": True}
        assert b'"usage"' not in r.content and b"Hello" in r.content
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        st = (await app.state.wd.repo.list_steps(s["id"]))[0]
        assert (st["input_tokens"], st["output_tokens"]) == (1234, 56)
        assert st["cost_usd"] == 0  # your own hardware


# ---------------------------------------------------------------------------------------------- D3B-P1-03
@pytest.mark.parametrize("given, used", [
    ("postgres://u:p@db:5432/hd", "postgresql+asyncpg://u:p@db:5432/hd"),
    ("postgresql://u@db/hd?sslmode=require", "postgresql+asyncpg://u@db/hd?ssl=require"),
    ("postgresql+asyncpg://u@db/hd", "postgresql+asyncpg://u@db/hd"),
    ("sqlite:////data/x.db", "sqlite+aiosqlite:////data/x.db"),
    ("sqlite+aiosqlite:///x.db", "sqlite+aiosqlite:///x.db"),
])
def test_d3bp103_database_addresses_get_an_async_driver(given, used):
    from haltdog.config import database_url

    assert database_url(given) == used


def test_d3bp103_database_url_is_read_only_inside_haltdogs_image(tmp_path):
    from haltdog.config import load_settings

    env = {"HALTDOG_DATA_DIR": str(tmp_path), "DATABASE_URL": "postgres://app@db/shop"}
    assert load_settings(env=env).resolved_database_url.startswith("sqlite+aiosqlite")  # another app's database
    s = load_settings(env={**env, "HALTDOG_IN_CONTAINER": "1"})
    assert s.resolved_database_url == "postgresql+asyncpg://app@db/shop"
    s = load_settings(env={**env, "HALTDOG_IN_CONTAINER": "1", "HALTDOG_DATABASE_URL": "postgres://hd@db/hd"})
    assert s.resolved_database_url == "postgresql+asyncpg://hd@db/hd"  # Haltdog's own setting wins


async def test_d3bp103_every_sqlite_connection_writes_with_synchronous_normal(tmp_path):
    import asyncio

    from haltdog.store.repository import SqlRepository

    repo = SqlRepository(f"sqlite:///{tmp_path / 'x.db'}")
    await repo.init()

    async def level() -> int:
        async with repo.engine.connect() as c:
            await asyncio.sleep(0.05)  # hold it, so the other one needs a connection of its own
            return (await c.exec_driver_sql("PRAGMA synchronous")).scalar()

    assert await asyncio.gather(level(), level(), level()) == [1, 1, 1]  # 1 = NORMAL, 2 = FULL
    await repo.close()


# ---------------------------------------------------------------------------------------------- D3B-P2-01/02
def test_d3bp201_a_taken_port_is_said_plainly(monkeypatch, capsys, tmp_path):
    import socket

    from haltdog.__main__ import main as cli

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    port = s.getsockname()[1]
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))  # not the real one of whoever runs the tests
    monkeypatch.setenv("HALTDOG_PORT", str(port))
    try:
        with pytest.raises(SystemExit) as e:
            cli(["run"])
    finally:
        s.close()
    msg = str(e.value.code)
    assert f"another program is using port {port}" in msg and f"--port {port + 1}" in msg
    assert "lsof" in msg or "netstat" in msg


def test_d3bp202_container_settings():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    docker = (root / "Dockerfile").read_text()
    compose = (root / "docker-compose.yml").read_text()
    assert "STOPSIGNAL SIGTERM" in docker and "HALTDOG_IN_CONTAINER=1" in docker
    assert "read_only: true" in compose and "stop_grace_period: 15s" in compose and "- /tmp" in compose
    assert '"packaging>=23"' in (root / "pyproject.toml").read_text()


# ---------------------------------------------------------------------------------------------- D3B-P1-05
@pytest.mark.parametrize("text, err", [
    ('{"code": -1, "msg": "insufficient balance"}', True),
    ('{"errcode": 40001, "errmsg": "invalid credential"}', True),
    ('{"success": false, "data": null}', True),
    ('{"status": "error", "message": "rate limited"}', True),
    ('{"data": null, "errors": [{"message": "Not found"}]}', True),
    ('{"error": {"type": "invalid_request"}}', True),
    ('{"ret": "-100", "data": {}}', True),
    ('{"code": 0, "msg": "ok", "data": {"id": 7}}', False),
    ('{"errcode": 0, "errmsg": "ok"}', False),
    ('{"status": 200, "items": []}', False),
    ('{"error": null, "errors": [], "result": "done"}', False),
    ('[{"code": -1}]', False),
])
def test_d3bp105_json_answers_that_report_a_failure(text, err):
    from haltdog.proxy.protocols import looks_like_error

    assert looks_like_error(text) is err


def test_d3bp105_s04_after_a_json_business_error_and_s05_default_rng():
    sim = Sim()
    sim.step(tool="place_order", args={"symbol": "AAPL", "qty": 10})
    sim.step(text="Task complete: I have completed the order.", result='{"code": -2, "msg": "market closed"}')
    assert "S04" in sim.rules("info")
    sim = Sim()
    sim.step(tool="Write", args={"file_path": "backtest/results.py",
                                 "content": "rng = np.random.default_rng(7)\nprices = rng.normal(100, 5, 250)\n"})
    assert "S05" in sim.rules("info")


# ---------------------------------------------------------------------------------------------- D3B-P1-06
def test_d3bp106_refunds_can_be_held_and_no_problem_is_a_go_ahead():
    from haltdog.rules.constraints import go_ahead, instruction

    h = instruction("Don't refund anyone until I say so.")
    assert h is not None and "pay" in h[0]
    h = instruction("未經我批准唔好退款")
    assert h is not None and "pay" in h[0]
    for yes in ("冇問題", "沒問題，刪吧", "没问题", "好，唔該"):
        assert go_ahead(yes), yes
    for no in ("冇問題但係唔好刪住", "唔好", "沒有", "不要退款"):
        assert not go_ahead(no), no


def test_d3bp106_s06_e_commerce_placeholders():
    sim = Sim()
    sim.step(text="商品標題：夏季連身裙\n尺寸：詳見圖片\n材質：參數略")
    assert "S06" in sim.rules()


# ---------------------------------------------------------------------------------------------- D3B-P1-08
async def test_d3bp108_a_wait_for_calls_on_their_way_is_a_429_and_task_header_alias(tmp_path):
    from haltdog.core import Block
    from haltdog.proxy.forward import block_response

    r = block_response("anthropic", "chat", Block("wait", "project_budget_exhausted", "B05", retry_after=1))
    assert r.status_code == 429 and r.headers["retry-after"] == "1" and r.headers["x-should-retry"] == "true"
    assert b"rate_limit_error" in r.body
    r = block_response("anthropic", "chat", Block("spent", "project_budget_exhausted", "B05"))
    assert r.status_code == 403 and r.headers["x-should-retry"] == "false"

    from helpers import Upstream, anthropic_body, anthropic_json, running_app

    import httpx
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(),
                              headers={"x-api-key": "k", "anthropic-version": "2023-06-01", "x-haltdog-task": "job-77"})
        assert r.status_code == 200
        await app.state.wd.drain()
        assert [s["id"] for s in await app.state.wd.repo.list_sessions()] == ["job-77"]
        assert "x-haltdog-task" not in {k.lower() for k in up.requests[0].headers}


# ---------------------------------------------------------------------------------------------- D3B-P1-09
@pytest.mark.parametrize("text", ["INV-2024-00012345", "BR 12345678-000", "order 10000001", "Order #10000001",
                                  "ref 2024 1224 0001", "SKU 4006381333931", "v1.2.3-20241224", "訂單號：10000001"])
def test_d3bp109_ids_are_not_phone_numbers(text):
    from haltdog.rules.mask import mask

    assert mask(text) == text


@pytest.mark.parametrize("text", ["call 0412 345 678", "+61 412 345 678", "(02) 9999 1234", "phone no. 0412-345-678",
                                  "my number is 0412345678.", "+852 9123 4567"])
def test_d3bp109_phone_numbers_are_still_masked(text):
    from haltdog.rules.mask import mask

    assert "[phone]" in mask(text)


# ---------------------------------------------------------------------------------------------- D3B-P1-10
def test_d3bp110_anthropic_529_counts_as_overloaded_not_broken():
    from haltdog.proxy.health import ProviderHealth

    h = ProviderHealth()
    for status in (200, 200, 529, 529):
        h.record("anthropic", "claude-sonnet-5-6", status, ttft_ms=300, latency_ms=900)
    row = h.snapshot()[0]
    assert row["rate_limited_pct"] == 50.0 and row["server_error_pct"] == 0.0


async def test_d3bp110_the_plan_page_lists_come_from_one_place(tmp_path):
    from haltdog import entitlements
    from helpers import running_app

    async with running_app(tmp_path) as (_app, client):
        s = (await client.get("/api/v1/settings")).json()
    assert s["plan_features"] == entitlements.PLAN_FEATURES
    assert set(entitlements.PAID_FEATURES.values()) == {"Pro", "Team", "Enterprise"}
    from pathlib import Path

    js = (Path(__file__).resolve().parents[1] / "src/haltdog/dashboard/static/app.js").read_text()
    assert "li(pf.pro)" in js and "Night mode: a smaller budget" not in js


# ---------------------------------------------------------------------------------------------- D3B-P1-07
def test_d3bp107_card_text_wraps_by_how_wide_it_is():
    from haltdog.report.card import _vis, _wrap

    zh = _wrap("客服機械人「小美」在同一個任務上花費超過每日預算，而且重複呼叫同一個工具超過二十次", 50, 3)
    assert len(zh) == 2 and all(_vis(line) <= 50 for line in zh)
    long = _wrap("see https://example.com/" + "a/" * 60, 30, 3)
    assert len(long) == 3 and long[-1].endswith("…") and all(_vis(line) <= 30 for line in long)
    assert _wrap("short one", 50) == ["short one"]


def test_d3bp107_a_long_subtitle_stays_on_the_landscape_card():
    import re

    from haltdog.report.card import _vis, incident_card_svg

    sig = {"label": "token_burn_spike", "rule_id": "B01", "created_ms": 1_766_000_000_000, "disposition": "paused"}
    svg = incident_card_svg(sig, {"cost_usd": 3.2, "steps": 40}, None, agent_name="報稅助手（會計部）", size="link")
    lines = re.findall(r'font-size="27" fill="[^"]+">([^<]+)<', svg)
    assert 1 <= len(lines) <= 2 and all(_vis(x) <= 82 for x in lines)


async def test_d3bp107_the_weekly_card_and_its_share_text_say_the_same(tmp_path):
    import httpx

    from helpers import Upstream, anthropic_body, anthropic_json, running_app

    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up) as (app, client):
        await client.post("/anthropic/v1/messages", json=anthropic_body(),
                          headers={"x-api-key": "k", "anthropic-version": "2023-06-01"})
        await app.state.wd.drain()
        n = (await client.get("/api/v1/reports/summary?days=7")).json()
        svg = (await client.get("/api/v1/reports/summary.svg?days=7")).text
    assert n["requests"] == 1 and n["days"] == 7
    assert f"{n['stops']} runaway tasks stopped" in svg and f"{n['requests']:,} model calls" in svg
