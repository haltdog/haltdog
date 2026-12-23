"""U01: the person tells the agent to stop, and the task is paused before its next call reaches the model, so the
stop no longer depends on the model listening ("STOP OPENCLAW" while it kept deleting an inbox)."""

import json

import httpx
import pytest

from haltdog.rules.stopwords import stop_phrase, what_was_typed
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

HDR = {"x-api-key": "k", "x-haltdog-agent": "inbox-bot", "x-haltdog-session": "s-1"}
TOOL = {"type": "tool_use", "id": "t1", "name": "gmail_delete", "input": {"ids": ["a", "b"]}}


def _ok():
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))


def _turns(*user_texts: str) -> list[dict]:
    """A conversation whose user turns are these, with a short assistant reply between them."""
    msgs: list[dict] = []
    for i, text in enumerate(user_texts):
        if i:
            msgs.append({"role": "assistant", "content": [{"type": "text", "text": "Working on it."}]})
        msgs.append({"role": "user", "content": text})
    return msgs


def _mid_run(text: str) -> list[dict]:
    """The person types while the agent is deleting: their words ride along with the tool result."""
    return [{"role": "user", "content": "Clean up my inbox, archive the newsletters"},
            {"role": "assistant", "content": [TOOL]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "deleted 2"},
                                         {"type": "text", "text": text}]}]


@pytest.mark.parametrize("text", [
    "stop", "STOP!!!", "STOP OPENCLAW", "please stop now", "Stop, don't do anything", "don't delete anything",
    "停", "停止！停止！", "唔好再做", "不要刪除", "やめて", "그만해", "🛑 STOP", "Stop deleting my emails",
    "咪郁！", "咪再郁喇",
    "<system-reminder>\nToday is Tuesday.\n</system-reminder>\nstop",
    "[Request interrupted by user for tool use]stop",
    "[WhatsApp +61400000000 +2m Tue 2026-12-23 10:00 AEDT] Luke: STOP OPENCLAW",
    "[Chat messages since your last reply - for context]\nAmy: tidy the inbox\n\n"
    "[Current message - respond to this]\n[Telegram Ops id:9 2026-12-23] Luke: 停手！",
])
def test_stops(text):
    assert stop_phrase(text, "inbox-bot")


@pytest.mark.parametrize("text", [
    "stop using semicolons", "stop the dev server", "Don't stop until the tests pass", "why did you stop?",
    "cancel the order", "cancel that", "停車場喺邊", "唔好停", "取消訂單", "hold on, let me check the logs", "no", "wait",
    "咪做咗佢囉", "咪刪咗佢囉", "你咪再做吖",  # 咪 here means "just": just do it (again), just delete it
    "<system-reminder>stop</system-reminder>Fix the parser",
    "[WhatsApp +614 2026-12-23] Luke: stop the dev server",
    "[Chat messages since your last reply - for context]\nAmy: STOP\n\n"
    "[Current message - respond to this]\n[WhatsApp Group] Luke: what did Amy say?",
    "Run the migration.\nIf you see errors, stop",
])
def test_not_stops(text):
    assert stop_phrase(text, "inbox-bot") is None


def test_wrappers_are_taken_off_in_linear_time():
    assert what_was_typed("<system-reminder>a</system-reminder>hi<context x=1>b</context>") == "hi"
    assert stop_phrase("<context>" * 100_000) is None
    assert stop_phrase("x" * 2_000_000 + " stop") is None  # past the scan limit: never a stop


async def test_the_users_stop_pauses_the_task_before_the_call_goes_out(tmp_path):
    sent = []

    def tg(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    up = _ok()
    async with running_app(tmp_path, up, alert_handler=tg, telegram_bot_token="1:a", telegram_chat_id="42") as (app, client):
        wd = app.state.wd
        r = await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body(_turns("Clean my inbox")))
        assert r.status_code == 200
        r = await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body(_mid_run("STOP OPENCLAW")))
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "user_stop"
        assert '"STOP OPENCLAW"' in r.json()["error"]["message"] and "Do not retry" in r.json()["error"]["message"]
        assert len(up.requests) == 1  # the model never saw it: nothing more was deleted
        assert wd.paused_sessions["s-1"].rule_id == "U01"
        # every later call of the task waits for a person
        r = await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body(_mid_run("ok carry on")))
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "task_paused"
        await wd.drain()
        sigs = [s for s in await wd.repo.list_signals(session_id="s-1") if s["rule_id"] == "U01"]
        assert len(sigs) == 1 and sigs[0]["disposition"] == "paused" and sigs[0]["label"] == "user_stop"
        acts = await wd.repo.list_actions(session_id="s-1")
        assert any(a["kind"] == "pause" and a["rule_id"] == "U01" for a in acts)
        assert (await wd.repo.get_session("s-1"))["status"] == "paused"
        for _ in range(100):
            card = next((m for m in sent if "stopped an agent" in m.get("text", "")), None)
            if card:
                break
            await wd.drain()
        assert card and "user_stop" in card["text"] and "STOP OPENCLAW" in card["text"]
        buttons = [b["callback_data"] for row in card["reply_markup"]["inline_keyboard"] for b in row]
        assert f"hd:r:{sigs[0]['id']}" in buttons  # Resume from the phone


async def test_after_a_resume_the_same_message_does_not_pause_again(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up) as (app, client):
        wd = app.state.wd
        body = anthropic_body(_turns("Clean my inbox", "stop"))
        assert (await client.post("/anthropic/v1/messages", headers=HDR, json=body)).status_code == 403
        await wd.resume_session("s-1", "dashboard")
        r = await client.post("/anthropic/v1/messages", headers=HDR, json=body)  # the agent sends it again
        assert r.status_code == 200 and len(up.requests) == 1
        # a new stop later in the conversation pauses it again
        later = anthropic_body(_turns("Clean my inbox", "stop", "go on with the newsletters", "STOP"))
        r = await client.post("/anthropic/v1/messages", headers=HDR, json=later)
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "user_stop"


async def test_an_instruction_that_says_stop_is_not_a_stop(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up) as (app, client):
        for text in ("stop the dev server", "Stop using semicolons in the new code", "停車場喺邊"):
            r = await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body(_turns(text)))
            assert r.status_code == 200
        assert len(up.requests) == 3 and not app.state.wd.paused_sessions


async def test_openclaw_on_whatsapp_through_the_openai_endpoint(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json={
        "id": "c1", "object": "chat.completion", "model": "gpt-5",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}}))
    hdr = {"authorization": "Bearer k", "x-haltdog-agent": "openclaw", "x-haltdog-session": "wa-1"}
    msgs = [{"role": "system", "content": "You are OpenClaw."},
            {"role": "user", "content": "[WhatsApp +61400000000 Tue 2026-12-23 09:58 AEDT] Luke: tidy my inbox"},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "gmail_delete", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": "deleted 40"},
            {"role": "user", "content": "[WhatsApp +61400000000 +1m Tue 2026-12-23 09:59 AEDT] Luke: STOP OPENCLAW"}]
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/openai/v1/chat/completions", headers=hdr, json={"model": "gpt-5", "messages": msgs})
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "user_stop"
        assert not up.requests


async def test_watch_only_records_it_and_the_task_goes_on(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up, mode="shadow") as (app, client):
        wd = app.state.wd
        r = await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body(_turns("stop")))
        assert r.status_code == 200 and "s-1" not in wd.paused_sessions
        await wd.drain()
        sigs = [s for s in await wd.repo.list_signals(session_id="s-1") if s["rule_id"] == "U01"]
        assert len(sigs) == 1 and sigs[0]["disposition"] == "shadow" and "Watch only" in sigs[0]["summary"]


async def test_turned_off_or_a_support_bot(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up) as (app, client):
        wd = app.state.wd
        await wd.set_rule("U01", False, "inherit")
        r = await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body(_turns("stop")))
        assert r.status_code == 200
        await wd.set_rule("U01", True, "inherit")
        hdr = {**HDR, "x-haltdog-agent": "support", "x-haltdog-session": "c-1"}
        assert (await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())).status_code == 200
        await wd.update_actor_config(wd.session_actor["c-1"], {"customer_reply": "We'll be right back."})
        # a customer texting STOP to a support bot is not its owner stopping it
        r = await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body(_turns("hi", "STOP")))
        assert r.status_code == 200 and not wd.paused_sessions
