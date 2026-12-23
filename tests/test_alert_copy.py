"""Night-time alert copy: project, plain reason, money, "already stopped", and the right buttons."""

import json

import httpx
import pytest

from haltdog.alerts.channels import Alert, TelegramChannel
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def _alert(**kw):
    base = dict(kind="paused", agent="Coder", label="stuck_in_loop", rule_id="W03", rule_name="Tool retry loop",
                summary="Repeated `pytest` 3 times", session_id="s1", signal_id="sig1", spent_usd=4.2,
                saved_usd=37.5, kill_ms=0.4, dashboard_url="http://127.0.0.1:8787/sessions/s1")
    base.update(kw)
    return Alert(**base)


def _buttons(markup):
    return [b["callback_data"].split(":")[1] for row in markup["inline_keyboard"] for b in row]


def test_stop_alert_says_it_is_safe_to_sleep():
    text, markup = TelegramChannel.render(_alert(project="checkout-api"))
    assert "Project: <b>checkout-api</b>" in text
    assert "What happened: Repeated `pytest` 3 times" in text
    assert "Burned so far: $4.20" in text and "Saved (est.): <b>$37.50</b>" in text
    assert "Already stopped" in text and "go back to sleep" in text
    assert _buttons(markup) == ["r", "x", "k", "no"]


def test_stop_alert_quotes_the_customer_reply():
    text, _ = TelegramChannel.render(_alert(customer_reply="A colleague will <b>reply</b> soon."))
    assert "💬 Its users get your reply meanwhile: “A colleague will &lt;b&gt;reply&lt;/b&gt; soon.”" in text
    text, _ = TelegramChannel.render(_alert(customer_reply="x" * 300))
    assert "x" * 139 + "…”" in text
    assert "Its users get" not in TelegramChannel.render(_alert(kind="shadow", customer_reply="hi"))[0]
    assert "Its users get" not in TelegramChannel.render(_alert())[0]


def test_budget_stop_offers_five_dollars_more():
    _, markup = TelegramChannel.render(_alert(rule_id="B01", label="token_burn_spike", rule_name="Daily budget"))
    assert _buttons(markup) == ["r", "b", "k", "no"]


def test_watch_only_alert_has_no_sleep_line():
    text, markup = TelegramChannel.render(_alert(kind="shadow"))
    assert "Already stopped" not in text and "Project:" not in text
    assert _buttons(markup) == ["p", "ok", "no"]


async def test_plus_five_dollars_resumes_a_budget_stop(tmp_path):
    usage = {"input_tokens": 300_000, "output_tokens": 10, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage=usage)))
    sent = []

    def tg(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    head = {"x-api-key": "k", "x-haltdog-agent": "Night job", "x-haltdog-session": "job-1",
            "x-haltdog-project": "nightly-report"}
    async with running_app(tmp_path, up, alert_handler=tg, telegram_bot_token="1:a", telegram_chat_id="42",
                           daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        codes = []
        for i in range(4):
            r = await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": f"step {i}"}]),
                                  headers=head)
            codes.append(r.status_code)
            await wd.drain()
        assert 403 in codes
        stop = next(m for m in sent if m.get("reply_markup") and "Daily budget" in m.get("text", ""))
        assert "Project: <b>nightly-report</b>" in stop["text"]
        plus5 = next(b["callback_data"] for row in stop["reply_markup"]["inline_keyboard"] for b in row
                     if b["callback_data"].startswith("hd:b:"))
        ch = TelegramChannel(wd._alert_client, "1:a", "42", "https://api.telegram.org")
        reply = await wd.handle_telegram_update(ch, {"update_id": 9, "callback_query": {
            "id": "q", "data": plus5, "message": {"chat": {"id": 42}}}})
        assert reply.startswith("Added $5")
        assert wd.guardrails_for("night-job").daily_budget_usd == 6.0
        r = await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": "go on"}]),
                              headers=head)
        assert r.status_code == 200
        sess = await wd.repo.get_session("job-1")
        assert sess["meta"]["project"] == "nightly-report"


async def test_keep_stopped_records_a_right_call(tmp_path):
    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd
        sig_id = await wd.repo.add_signal({"session_id": "s9", "actor_id": "a", "label": "stuck_in_loop",
                                           "rule_id": "W03", "severity": "critical", "source": "rule",
                                           "suspected": False, "summary": "x", "disposition": "paused"})
        ch = TelegramChannel(wd._alert_client, "1:a", "42", "https://api.telegram.org")
        wd.settings.telegram_chat_id = "42"
        calls = []

        async def fake_call(method, payload, timeout=10.0):
            calls.append((method, payload))
            return True, "ok"
        ch.call = fake_call
        reply = await wd.handle_telegram_update(ch, {"update_id": 1, "callback_query": {
            "id": "q", "data": f"hd:k:{sig_id}", "message": {"chat": {"id": 42}}}})
        assert reply == "It stays stopped. Sleep well."
        assert (await wd.repo.get_signal(sig_id))["feedback"] == "correct"


def test_alert_money_in_australian_dollars():
    text, markup = TelegramChannel.render(_alert(rule_id="B01", currency="AUD", aud_per_usd=1.5))
    assert "Burned so far: A$6.30" in text and "Saved (est.): <b>A$56.25</b>" in text
    assert any(b["text"] == "➕ US$5 today" for row in markup["inline_keyboard"] for b in row)
    assert _alert(currency="AUD", aud_per_usd=1.5).as_dict()["spent_usd"] == 4.2  # webhooks stay in US$


def test_a_held_call_is_not_called_a_stop():
    text, markup = TelegramChannel.render(_alert(kind="blocked", rule_id="U02", label="user_instruction",
                                                 rule_name="Your earlier instruction", kill_ms=None))
    assert text.startswith("<b>✋ An agent waits for a go-ahead</b>")
    assert "Already stopped" not in text and "the task was not stopped" in text
    assert _buttons(markup) == ["go", "k", "no"]
    assert _alert(kind="blocked", rule_id="U02").as_dict()["held"] == "instruction"
    assert _alert().as_dict()["held"] is None


def test_one_customer_over_budget_is_not_called_a_stop():
    text, markup = TelegramChannel.render(_alert(rule_id="B03", label="token_burn_spike", rule_name="Customer budget",
                                                 customer_reply="A colleague will reply soon."))
    assert text.startswith("<b>💸 A customer reached their daily budget</b>")
    assert "Already stopped" not in text and "Stopped in" not in text
    assert "keeps answering everyone else" in text and "This customer gets your reply" in text
    assert _buttons(markup) == ["ok", "no"]
    shadow, _ = TelegramChannel.render(_alert(kind="shadow", rule_id="B03"))
    assert "Watch only" in shadow
