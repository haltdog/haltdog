"""0.2 batch 1③: an alert nobody answers while the task keeps going pauses the task (default 30 minutes), so a
person who is asleep comes back to a stopped task instead of a bill. Any answer cancels it."""

import json

import httpx
import pytest

from haltdog.core import Unanswered
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

HDR = {"x-api-key": "k", "x-haltdog-agent": "night-job", "x-haltdog-session": "n-1"}
TG = {"telegram_bot_token": "1:a", "telegram_chat_id": "42"}


def _ok():
    n = iter(range(10_000))
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": (
        f"Batch {next(n)} done: wrote the summary table for region {r.content[-40:]!r}.")}])))


_calls = iter(range(10_000))


async def _call(client):
    """One more call of the task; each one different, so only the rule under test speaks."""
    i = next(_calls)
    return await client.post("/anthropic/v1/messages", headers=HDR,
                             json=anthropic_body([{"role": "user", "content": f"Summarise region {i} of the sales data"}]))


def _tg(sent):
    def handler(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})
    return handler


async def _alerted(app, client, n=3):
    """The step cap set to Alert only: the third call raises an alert and the task carries on."""
    wd = app.state.wd
    await wd.set_rule("B04", True, "alert")
    for _ in range(n):
        assert (await _call(client)).status_code == 200
    await wd.drain()
    return wd


def _later(wd, minutes=31):
    wd.unanswered["n-1"].since -= minutes * 60


async def test_nobody_answers_and_it_keeps_going_so_it_is_paused(tmp_path):
    sent = []
    async with running_app(tmp_path, _ok(), alert_handler=_tg(sent), max_steps_per_session=2, **TG) as (app, client):
        wd = await _alerted(app, client)
        waiting = wd.unanswered["n-1"]
        assert isinstance(waiting, Unanswered) and waiting.rule_id == "B04"
        warn = next(m for m in sent if "needs a look" in m.get("text", ""))
        assert "If nobody answers within 30 minutes" in warn["text"]
        # still within the time: it keeps going
        assert (await _call(client)).status_code == 200
        _later(wd)
        r = await _call(client)
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "task_paused"
        assert "nobody answered its alert within 30 minutes" in r.json()["error"]["message"]
        assert "n-1" not in wd.unanswered and wd.paused_sessions["n-1"].signal_id == waiting.signal_id
        await wd.drain()
        assert (await wd.repo.get_session("n-1"))["status"] == "paused"
        assert any(a["kind"] == "pause" and a["by"] == "rule" for a in await wd.repo.list_actions(session_id="n-1"))
        for _ in range(100):
            card = next((m for m in sent if "stopped an agent" in m.get("text", "")), None)
            if card:
                break
            await wd.drain()
        buttons = [b["callback_data"] for row in card["reply_markup"]["inline_keyboard"] for b in row]
        assert f"hd:r:{waiting.signal_id}" in buttons


async def test_any_answer_cancels_it(tmp_path):
    async with running_app(tmp_path, _ok(), alert_handler=_tg([]), max_steps_per_session=2, **TG) as (app, client):
        wd = await _alerted(app, client)
        await wd.feedback(wd.unanswered["n-1"].signal_id, "incorrect", "telegram")  # "False alarm"
        assert "n-1" not in wd.unanswered
        r = await _call(client)
        assert r.status_code == 200  # the person answered; nothing waits for them


async def test_resuming_the_agent_counts_as_an_answer_and_clears_its_failures(tmp_path):
    async with running_app(tmp_path, _ok(), alert_handler=_tg([]), max_steps_per_session=2, **TG) as (app, client):
        wd = await _alerted(app, client)
        actor = wd.session_actor["n-1"]
        wd.engine.failures[(actor, "")] = __import__("collections").deque([(0.0, "k", "x")])
        await wd.pause_actor(actor, "dashboard")
        await wd.resume_actor(actor, "dashboard")
        assert "n-1" not in wd.unanswered and (actor, "") not in wd.engine.failures


@pytest.mark.parametrize("settings", [{"alert_timeout_min": 0, **TG}, {}])
async def test_off_or_nobody_to_tell(tmp_path, settings):
    async with running_app(tmp_path, _ok(), alert_handler=_tg([]), max_steps_per_session=2, **settings) as (app, client):
        wd = await _alerted(app, client)
        assert not wd.unanswered  # 0 = never; and without Telegram or a webhook nobody could have answered


async def test_watch_only_never_pauses(tmp_path):
    async with running_app(tmp_path, _ok(), alert_handler=_tg([]), max_steps_per_session=2, **TG) as (app, client):
        wd = await _alerted(app, client)
        await wd.set_rule("B04", True, "shadow")
        _later(wd)
        r = await _call(client)
        assert r.status_code == 200 and "n-1" not in wd.paused_sessions


async def test_the_setting_is_checked_and_saved(tmp_path):
    async with running_app(tmp_path, _ok()) as (app, client):
        assert (await client.get("/api/v1/settings")).json()["alert_timeout_min"] == 30
        r = await client.put("/api/v1/settings", json={"alert_timeout_min": 5000}, headers={"origin": "http://hd"})
        assert r.status_code == 400
        r = await client.put("/api/v1/settings", json={"alert_timeout_min": 10}, headers={"origin": "http://hd"})
        assert r.status_code == 200 and app.state.wd.settings.alert_timeout_min == 10
