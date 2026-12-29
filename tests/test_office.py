"""The agent office: each agent's desk on the machine it runs on, whether it is really working, and machines that
show up on their own (a Mac mini set up last night) without anyone having to register them."""

import json
import time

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


def _here(monkeypatch, *procs, env=None):
    from haltdog import running
    now = 1_000 * int(__import__("time").time())
    monkeypatch.setattr(running, "processes", lambda: [running.Proc(i + 1, 0, exe, exe, now - age * 1000)
                                                       for i, (exe, age) in enumerate(procs)])
    monkeypatch.setattr(running, "_environment", lambda pid: env or "")


CLAUDE, CODEX, GROK = "/usr/local/bin/claude", "/usr/local/bin/codex", "/Applications/Grok Bot.app/Contents/MacOS/Grok Bot"


async def test_a_running_agent_is_never_called_idle_when_nothing_of_it_is_seen(tmp_path, monkeypatch):
    """A user's office, 2026-12-29: Claude Code worked all day in the Claude app, past the proxy, and read "Idle, 3 days"."""
    import time
    _here(monkeypatch, (CLAUDE, 7200), (GROK, 7200), env="\0ANTHROPIC_BASE_URL=https://api.anthropic.com\0")
    async with running_app(tmp_path, _reply()) as (app, client):
        wd = app.state.wd
        ua = {"x-api-key": "k", "user-agent": "claude-cli/2.1.0 (external, cli)", "x-haltdog-session": "c-1"}
        assert (await client.post("/anthropic/v1/messages", headers=ua, json=anthropic_body())).status_code == 200
        await wd.drain()

        async def desks():
            wd.finder._here = (0.0, {})
            got = (await client.get("/api/v1/office")).json()
            return {x["agent"]: x for x in got["desks"]}, got

        got, _ = await desks()
        assert got["Claude Code"]["status"] == "working" and got["Claude Code"]["past"]
        assert got["Grok Bot"]["status"] == "outside"
        wd.session_last["c-1"] -= 3 * 3600  # its last call here came before the program started
        real = wd.repo.list_actors

        async def older():
            return [{**a, "last_seen_ms": a["last_seen_ms"] - 3 * 3_600_000} for a in await real()]
        monkeypatch.setattr(wd.repo, "list_actors", older)
        got, whole = await desks()
        assert got["Claude Code"]["status"] == "unseen" and "since it started, 2 h ago" in got["Claude Code"]["status_text"]
        assert len(got) == len(whole["desks"]) == 2 and whole["counts"]["unseen"] == 1
        folder = tmp_path / "hook-seen"
        folder.mkdir(exist_ok=True)
        (folder / "claude.json").write_text(json.dumps({"ms": int(time.time() * 1000), "session": "s", "name": "Bash"}))
        got, whole = await desks()
        assert got["Claude Code"]["status"] == "working" and "checks its commands" in got["Claude Code"]["status_text"]
        assert len(whole["desks"]) == 2
        (folder / "claude.json").write_text(json.dumps({"ms": int(time.time() * 1000) - 1_800_000, "session": "s", "name": "Bash"}))
        got, _ = await desks()
        assert got["Claude Code"]["status"] == "idle" and got["Claude Code"]["status_text"] == "Last command checked 30 min ago"
        cover = (await client.get("/api/v1/coverage")).json()
        assert cover["this_computer"]


async def test_a_program_just_opened_and_one_not_connected(tmp_path, monkeypatch):
    async def none():
        return []
    _here(monkeypatch, (CODEX, 9000))
    async with running_app(tmp_path, _reply()) as (app, client):
        d = (await client.get("/api/v1/office")).json()["desks"]
        assert [(x["agent"], x["status"], x.get("connect")) for x in d] == [("Codex CLI", "outside", True)]
        from haltdog import selfcheck
        monkeypatch.setattr(selfcheck, "_manifest", lambda _: {"Codex CLI": {}})
        assert (await client.get("/api/v1/office")).json()["desks"][0]["status"] == "unseen"
        # it can be paused before any call of it has come through: the hook refuses its commands then
        (x,) = (await client.get("/api/v1/office")).json()["desks"]
        assert x["agent_id"] == "hook-codex"
        assert (await client.post("/api/v1/agents/hook-codex/pause", json={})).status_code == 200
        (x,) = (await client.get("/api/v1/office")).json()["desks"]
        assert x["status"] == "paused" and x["agent_paused"] and x["machine"] == "local"
        assert (await client.post("/api/v1/agents/hook-codex/resume", json={})).status_code == 200
        assert len((await client.get("/api/v1/office")).json()["desks"]) == 1
        monkeypatch.setattr(app.state.wd.repo, "list_actors", none)
        _here(monkeypatch, (CODEX, 20))
        app.state.wd.finder._here = (0.0, {})
        assert (await client.get("/api/v1/office")).json()["desks"][0]["status"] == "idle"


async def test_every_work_computer_has_a_room_that_says_how_it_is(tmp_path):
    import time
    async with running_app(tmp_path, _reply()) as (app, client):
        wd, now = app.state.wd, int(time.time() * 1000)
        for ip, name in (("192.168.0.23", "old-mac"), ("192.168.0.24", "sleeper"), ("192.168.0.25", "quiet-one")):
            await wd.helpers.welcome(ip, name)
            wd.join_machine(ip, name, [])
            wd.machines[ip]["status"] = "known"  # a person allowed it, or pressed "I know it": its room went away
        rows = {r["name"]: r for r in wd.helpers.rows.values()}
        rows["sleeper"]["at_ms"], rows["quiet-one"]["at_ms"] = now - 3_600_000, now
        base = {"mac": "", "kind": "computer", "system": "Windows", "last_seen_ms": now, "looked_ms": now, "first_seen_ms": now}
        wd.finder.rows = {"a": {**base, "ip": "192.168.0.63", "name": "acer"}, "b": {**base, "ip": "192.168.0.23", "name": "OLDMAC"},
                          "c": {**base, "ip": "192.168.0.1", "name": "router", "kind": "router"}}
        got = {m["name"]: m["state"] for m in (await client.get("/api/v1/office")).json()["machines"]}
        assert got == {"old-mac": "silent", "sleeper": "quiet", "quiet-one": "none", "acer": "off", "This computer": ""}
        rows["quiet-one"].update(tools=[{"name": "Claude Code", "count": 2}], agents=2, connected=["Claude Code"],
                                 since={"Claude Code": now - 7_200_000}, at_ms=now - 480_000, checked={"Claude Code": now - 500_000}, direct={})
        d = (await client.get("/api/v1/office")).json()
        (desk,) = [x for x in d["desks"] if x["machine"] == "192.168.0.25"]
        assert desk["status"] == "working" and desk["running"] == 2
        # Pause there reaches that computer's hook and no other's
        assert (await client.post(f"/api/v1/agents/{desk['agent_id']}/pause", json={})).status_code == 200
        assert wd.hook_pause([wd.machines["192.168.0.25"]])["tools"].keys() == {"claude"}
        assert not wd.hook_pause()["tools"] and not wd.hook_pause([wd.machines["192.168.0.24"]])["tools"]
        d = (await client.get("/api/v1/office")).json()
        assert [(x["agent"], x["status"]) for x in d["desks"]] == [("Claude Code", "paused")]


@pytest.mark.anyio
async def test_after_panic_an_agent_seen_by_its_hook_only_is_paused_where_that_reaches(tmp_path, monkeypatch):
    """The office called it working while its commands were refused; where a pause does not reach, it does not say paused."""
    from haltdog import helper, hook

    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    async with running_app(tmp_path) as (app, client):
        wd, now = app.state.wd, int(time.time() * 1000)
        hook.decide({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s", "tool_input": {"command": "ls"}})
        for n, ip in (("new", "10.0.0.2"), ("older", "10.0.0.3")):  # both reported in the same millisecond
            wd.machines[n] = {"key": n, "name": n, "ip": ip, "status": "known", "local": False, "first_seen_ms": now, "last_seen_ms": now}
            wd.helpers.rows[n] = {"hash": helper._hash(n), "ip": ip, "name": n, "agents": 1, "connected": ["CodeBuddy"], "at_ms": now,
                                  "tools": [{"name": "CodeBuddy", "count": 1}], "checked": {"CodeBuddy": now}, "version": "1"}
        wd.helpers.asked["new"] = time.time()

        async def states():
            d = (await client.get("/api/v1/office")).json()["desks"]
            return {(x["agent"], x["machine"]): x["status"] for x in d}
        at = [("Claude Code", "local"), ("CodeBuddy", "new"), ("CodeBuddy", "older")]
        assert await states() == dict.fromkeys(at, "working")
        await client.post("/api/v1/panic", json={"on": True})
        assert await states() == dict(zip(at, ("paused", "paused", "working"), strict=True))
        await client.post("/api/v1/panic", json={"on": False})
        assert await states() == dict.fromkeys(at, "working")
