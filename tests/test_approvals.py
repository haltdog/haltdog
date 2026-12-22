"""Hold a dangerous tool call for a person: Allow once / Deny, timeout = not run, single-use answers (#16)."""

import asyncio
import json

import httpx
import pytest

from haltdog.alerts.channels import TelegramChannel
from haltdog.proxy import forward
from helpers import Upstream, anthropic_body, anthropic_json, running_app
from test_killswitch import HEAD, dangerous_stream

pytestmark = pytest.mark.anyio


def _stream_upstream():
    return Upstream(lambda r: httpx.Response(200, content=dangerous_stream(), headers={"content-type": "text/event-stream"}))


async def _first_pending(client, tries=200):
    for _ in range(tries):
        pending = (await client.get("/api/v1/approvals")).json()["pending"]
        if pending:
            return pending[0]
        await asyncio.sleep(0.01)
    raise AssertionError("nothing was held for a person")


async def test_allow_once_delivers_the_held_call_and_keeps_the_task_running(tmp_path, monkeypatch):
    monkeypatch.setattr(forward, "KEEPALIVE_S", 0.05)
    async with running_app(tmp_path, _stream_upstream(), approval_wait_s=5) as (app, client):
        call = asyncio.create_task(client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD))
        held = await _first_pending(client)
        assert held["tool"] == "Bash" and "rm -rf" in held["preview"] and held["session_id"] == "task-1"
        await asyncio.sleep(0.15)  # a few keep-alive pings go out while it waits
        r = await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": True})
        assert r.status_code == 200
        again = await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": False})
        assert again.status_code == 409  # single use: the first answer wins
        body = (await call).text
        assert '"rm -rf' in body.replace("\\", "") and "event: error" not in body
        assert "event: ping" in body
        await app.state.wd.drain()
        sigs = await app.state.wd.repo.list_signals(session_id="task-1")
        assert [s["disposition"] for s in sigs if s["rule_id"] == "X04"] == ["approved"]
        nxt = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEAD)
        assert nxt.status_code == 200  # not stopped
        audit = (await client.get("/api/v1/audit")).json()["entries"]
        assert any(e["event"] == "approval_allow" and e["who"] == "dashboard" for e in audit)


async def test_nobody_answering_means_it_is_not_run(tmp_path, monkeypatch):
    monkeypatch.setattr(forward, "KEEPALIVE_S", 0.2)
    async with running_app(tmp_path, _stream_upstream(), approval_wait_s=1) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD)
        assert "rm -rf" not in r.text and "Nobody allowed it within 1 seconds" in r.text
        assert (await client.get("/api/v1/approvals")).json()["pending"] == []
        nxt = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEAD)
        assert nxt.status_code == 403  # the task stays stopped, as without approvals


async def test_deny_from_telegram_and_non_stream_path(tmp_path):
    sent = []

    def tg(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    body = anthropic_json([{"type": "tool_use", "id": "t1", "name": "execute_sql", "input": {"sql": "DROP TABLE users;"}}],
                          stop="tool_use")
    up = Upstream(lambda r: httpx.Response(200, json=body))
    async with running_app(tmp_path, up, alert_handler=tg, telegram_bot_token="1:a", telegram_chat_id="42",
                           approval_wait_s=5) as (app, client):
        wd = app.state.wd
        call = asyncio.create_task(client.post("/anthropic/v1/messages", json=anthropic_body(), headers=HEAD))
        await _first_pending(client)
        for _ in range(200):
            card = next((m for m in sent if "needs your OK" in m.get("text", "")), None)
            if card:
                break
            await asyncio.sleep(0.01)
        assert card and "Wants to run:" in card["text"] and "DROP TABLE" in card["text"]
        buttons = [b["callback_data"] for row in card["reply_markup"]["inline_keyboard"] for b in row]
        assert [b.split(":")[1] for b in buttons] == ["al", "dn"]
        ch = TelegramChannel(wd._alert_client, "1:a", "42", "https://api.telegram.org")
        reply = await wd.handle_telegram_update(ch, {"update_id": 3, "callback_query": {
            "id": "q", "data": buttons[1], "message": {"chat": {"id": 42}}}})
        assert reply == "Denied. It was not run."
        r = await call
        assert r.status_code == 403 and "A person said no" in r.json()["error"]["message"]
        late = await wd.handle_telegram_update(ch, {"update_id": 4, "callback_query": {
            "id": "q2", "data": buttons[0], "message": {"chat": {"id": 42}}}})
        assert late.startswith("Too late")


async def test_off_by_default_blocks_at_once(tmp_path):
    async with running_app(tmp_path, _stream_upstream()) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD)
        assert "rm -rf" not in r.text and "event: error" in r.text
        assert (await client.get("/api/v1/approvals")).json() == {"enabled": False, "wait_s": 0, "pending": []}
