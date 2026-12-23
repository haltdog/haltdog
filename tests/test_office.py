"""The agent office: each agent's desk on the machine it runs on, whether it is really working, and machines that
show up on their own (a Mac mini set up last night) without anyone having to register them."""

import json

import httpx
import pytest

from haltdog.app import create_app
from haltdog.config import load_settings
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def _reply(text="Updated the report with the new numbers."):
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": text}])))


def _hdr(agent, sid, **extra):
    return {"x-api-key": "k", "x-haltdog-agent": agent, "x-haltdog-session": sid, **extra}


async def _from(app, client_ip, headers, body):
    """A call from another machine on the network."""
    transport = httpx.ASGITransport(app=app, client=(client_ip, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://hd") as c:
        return await c.post("/anthropic/v1/messages", headers=headers, json=body)


async def test_desks_on_machines_with_what_each_agent_is_doing(tmp_path):
    sent = []

    def tg(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    async with running_app(tmp_path, _reply(), alert_handler=tg, telegram_bot_token="1:a",
                           telegram_chat_id="42") as (app, client):
        wd = app.state.wd
        r = await client.post("/anthropic/v1/messages", headers=_hdr("writer", "w-1"), json=anthropic_body())
        assert r.status_code == 200
        r = await _from(app, "192.168.0.63", _hdr("openclaw", "o-1"), anthropic_body())
        assert r.status_code == 200
        await wd.drain()
        d = (await client.get("/api/v1/office")).json()
        desks = {x["agent"]: x for x in d["desks"]}
        assert desks["writer"]["machine"] == "local" and desks["openclaw"]["machine"] == "192.168.0.63"
        assert desks["writer"]["status"] == "working" and desks["writer"]["calls_10m"] == 1
        machines = {m["key"]: m for m in d["machines"]}
        assert machines["local"]["local"] and machines["192.168.0.63"]["status"] == "new"
        # the person is told about the new machine; it kept working meanwhile
        for _ in range(50):
            if any("new machine" in m.get("text", "") for m in sent):
                break
            await wd.drain()
        note = next(m for m in sent if "new machine" in m.get("text", ""))
        assert "192.168.0.63" in note["text"] and "openclaw" in note["text"]
        assert (await wd.repo.get_actor("openclaw"))["machine"] == "192.168.0.63"


async def test_named_machine_and_status_of_each_desk(tmp_path):
    async with running_app(tmp_path, _reply()) as (app, client):
        wd = app.state.wd
        hdr = _hdr("night-job", "n-1", **{"x-haltdog-machine": "Mac mini (office)"})
        assert (await _from(app, "192.168.0.70", hdr, anthropic_body())).status_code == 200
        assert (await client.post("/anthropic/v1/messages", headers=_hdr("idle-bot", "i-1"),
                                  json=anthropic_body())).status_code == 200
        wd.session_last["i-1"] -= 900  # quiet for 15 minutes
        await wd.pause_session("n-1", "dashboard", "checking")
        d = (await client.get("/api/v1/office")).json()
        desks = {x["agent"]: x for x in d["desks"]}
        assert desks["night-job"]["machine"] == "mac-mini-office"
        assert desks["night-job"]["status"] == "paused" and "checking" in desks["night-job"]["status_text"]
        assert desks["idle-bot"]["status"] == "idle"
        assert [x["agent"] for x in d["desks"]] == ["night-job", "idle-bot"]  # who needs a look first
        assert {m["name"] for m in d["machines"]} >= {"Mac mini (office)"}
        assert d["counts"]["paused"] == 1 and d["counts"]["idle"] == 1


async def test_block_a_machine_and_allow_it_again(tmp_path):
    up = _reply()
    async with running_app(tmp_path, up) as (app, client):
        hdr = _hdr("stranger", "s-1")
        assert (await _from(app, "10.0.0.9", hdr, anthropic_body())).status_code == 200
        r = await client.put("/api/v1/machines/10.0.0.9", json={"status": "blocked"})
        assert r.status_code == 200
        r = await _from(app, "10.0.0.9", hdr, anthropic_body())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "machine_blocked"
        assert len(up.requests) == 1
        # this computer's agents are not affected, and this computer cannot be blocked
        assert (await client.post("/anthropic/v1/messages", headers=_hdr("writer", "w-1"),
                                  json=anthropic_body())).status_code == 200
        assert (await client.put("/api/v1/machines/local", json={"status": "blocked"})).status_code == 400
        assert (await client.put("/api/v1/machines/10.0.0.9", json={"status": "known", "name": "Lab PC"})).status_code == 200
        assert (await _from(app, "10.0.0.9", hdr, anthropic_body())).status_code == 200
        assert app.state.wd.machines["10.0.0.9"]["name"] == "Lab PC"


async def test_machines_are_remembered_after_a_restart(tmp_path):
    async with running_app(tmp_path, _reply()) as (app, client):
        await _from(app, "192.168.0.63", _hdr("openclaw", "o-1"), anthropic_body())
        await app.state.wd.drain()
        await client.put("/api/v1/machines/192.168.0.63", json={"status": "blocked"})
    settings = load_settings(env={}, data_dir=tmp_path, telegram_poll=False)
    app = create_app(settings, upstream_transport=httpx.MockTransport(_reply()))
    async with app.router.lifespan_context(app):
        wd = app.state.wd
        assert wd.machines["192.168.0.63"]["status"] == "blocked"
        assert wd.actor_machine["openclaw"] == "192.168.0.63"


async def test_agents_are_recognised_by_their_client(tmp_path):
    async with running_app(tmp_path, _reply()) as (app, client):
        wd = app.state.wd
        for ua, sid in (("openclaw/2026.12.12", "a"), ("codex_cli_rs/0.80.0", "b")):
            await client.post("/anthropic/v1/messages", headers={"x-api-key": "k", "user-agent": ua,
                                                                 "x-haltdog-session": sid}, json=anthropic_body())
        await wd.drain()
        tools = {a["name"]: a["tool"] for a in await wd.repo.list_actors()}
        assert tools == {"OpenClaw": "openclaw", "Codex CLI": "codex"}


async def test_office_page_renders(tmp_path):
    async with running_app(tmp_path, _reply()) as (app, client):
        r = await client.get("/office")
        assert r.status_code == 200 and "Agent office" in r.text
