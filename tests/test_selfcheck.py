"""Haltdog checks itself: the guard still refuses what it must, and the agents `haltdog setup` connected still go
through it. A hook naming a Haltdog program that moved is fixed by itself; an address someone took out is
reported once and can be connected again from the dashboard."""

import json
from pathlib import Path

import httpx
import pytest

from haltdog import selfcheck, wire
from helpers import running_app

pytestmark = pytest.mark.anyio
BASE = "http://127.0.0.1:8787"
ALL = ["claude-code", "codex", "openclaw", "cursor", "copilot"]


def _home(tmp_path):
    home = tmp_path / "home"
    for d in (".claude", ".codex", ".openclaw", ".cursor", ".copilot"):
        (home / d).mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"allow": ["Bash(ls:*)"]}}))
    return home


def _wire(home, data, base=BASE):
    wire.Wiring(home, data, base).run(ALL)


def _items(report):
    return {i.name: i for i in report.items}


def test_the_guard_still_refuses_what_it_must():
    item = selfcheck.guard()
    assert item.ok and "refused 4" in item.detail


def test_the_guard_check_fails_loudly(monkeypatch):
    from haltdog.rules import danger

    monkeypatch.setattr(danger, "check_tool_call", lambda name, args, **kw: [])
    item = selfcheck.guard()
    assert not item.ok and "rm -rf ~/" in item.detail


def test_every_connected_agent_is_checked(tmp_path):
    home, data = _home(tmp_path), tmp_path / "data"
    assert [i.name for i in selfcheck.run(data, home).items] == ["Dangerous commands"]  # nothing set up yet
    _wire(home, data)
    report = selfcheck.run(data, home)
    assert report.ok and [i.name for i in report.items] == ["Dangerous commands", "Claude Code", "Codex CLI",
                                                             "OpenClaw", "Cursor", "Copilot CLI"]


@pytest.mark.parametrize("tool,break_it,words", [
    ("Claude Code", lambda h: _edit_json(h / ".claude/settings.json", lambda d: d["env"].pop("ANTHROPIC_BASE_URL")),
     "address was taken out"),
    ("Claude Code", lambda h: _edit_json(h / ".claude/settings.json",
                                         lambda d: d["env"].update(ANTHROPIC_BASE_URL="https://api.anthropic.com")),
     "now calls https://api.anthropic.com"),
    ("Claude Code", lambda h: _edit_json(h / ".claude/settings.json", lambda d: d["hooks"].pop("PreToolUse")),
     "hook was taken out"),
    ("Codex CLI", lambda h: (h / ".codex/config.toml").write_text('model = "gpt-5"\n'), "address was taken out"),
    ("OpenClaw", lambda h: (h / ".openclaw/.env").write_text("OPENAI_BASE_URL=https://api.openai.com/v1\n"),
     "ANTHROPIC_BASE_URL no longer points"),
    ("Cursor", lambda h: (h / ".cursor/hooks.json").write_text('{"version": 1, "hooks": {}}'), "hook was taken out"),
    ("Copilot CLI", lambda h: (h / ".copilot/hooks/haltdog.json").unlink(), "settings file is gone"),
])
def test_what_stopped_working_is_named_and_can_be_connected_again(tmp_path, tool, break_it, words):
    home, data = _home(tmp_path), tmp_path / "data"
    _wire(home, data)
    break_it(home)
    report = selfcheck.run(data, home)
    item = _items(report)[tool]
    assert not report.ok and not item.ok and words in item.detail and item.fix == "reconnect"
    assert all(i.ok for i in report.items if i.name != tool)
    assert selfcheck.reconnect(data, tool, home) == []
    assert _items(selfcheck.run(data, home))[tool].ok
    if tool == "Claude Code":  # the person's own settings stay
        assert json.loads((home / ".claude/settings.json").read_text())["permissions"] == {"allow": ["Bash(ls:*)"]}


def _edit_json(path, change):
    d = json.loads(path.read_text())
    change(d)
    path.write_text(json.dumps(d))


def test_a_hook_that_names_a_moved_program_is_fixed_by_itself(tmp_path):
    home, data = _home(tmp_path), tmp_path / "data"
    _wire(home, data)
    settings = home / ".claude/settings.json"
    gone = "/nowhere/uv/tools/haltdog/bin/haltdog hook"
    _edit_json(settings, lambda d: d["hooks"]["PreToolUse"][0]["hooks"][0].update(command=gone))
    report = selfcheck.run(data, home, fix=False)
    assert "no longer there" in _items(report)["Claude Code"].detail
    report = selfcheck.run(data, home)
    item = _items(report)["Claude Code"]
    assert item.ok and "moved" in item.fixed
    assert json.loads(settings.read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == wire.hook_command()
    # undo still takes everything out, the person's own setting stays
    wire.undo(data)
    after = json.loads(settings.read_text())
    assert "hooks" not in after and "ANTHROPIC_BASE_URL" not in json.dumps(after)
    assert after["permissions"] == {"allow": ["Bash(ls:*)"]}


def test_a_tool_setup_did_not_connect_cannot_be_reconnected(tmp_path):
    home = _home(tmp_path)
    assert "run `haltdog setup`" in selfcheck.reconnect(tmp_path / "data", "Claude Code", home)[0]
    assert "run `haltdog setup`" in selfcheck.reconnect(tmp_path / "data", "Notepad", home)[0]
    assert "ANTHROPIC_BASE_URL" not in (home / ".claude/settings.json").read_text()


async def test_through_the_dashboard_with_one_alert(tmp_path):
    sent = []

    def hook(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200)

    home = _home(tmp_path)
    async with running_app(tmp_path / "hd", alert_handler=hook, webhook_url="https://hooks.example/x") as (app, client):
        wd = app.state.wd
        wd.selfcheck_home = home
        _wire(home, Path(wd.settings.data_dir))
        r = await client.post("/api/v1/selfcheck")
        assert r.status_code == 200 and r.json()["ok"] is True and len(r.json()["items"]) == 6
        (home / ".codex/config.toml").write_text('model = "gpt-5"\n')
        r = await client.post("/api/v1/selfcheck")
        assert r.json()["ok"] is False
        await wd.drain()
        alerts = [a for a in sent if a["event"] == "selfcheck.problem"]
        assert len(alerts) == 1 and "Codex CLI" in alerts[0]["summary"]
        await client.post("/api/v1/selfcheck")  # still broken: no second alert
        await wd.drain()
        assert len([a for a in sent if a["event"] == "selfcheck.problem"]) == 1
        assert (await client.get("/api/v1/selfcheck")).json()["ok"] is False
        assert (await client.get("/api/v1/overview")).json()["selfcheck_problems"] == ["Codex CLI"]
        bad = await client.post("/api/v1/selfcheck/reconnect", json={"tool": "Notepad"})
        assert bad.status_code == 400
        r = await client.post("/api/v1/selfcheck/reconnect", json={"tool": "Codex CLI"})
        assert r.status_code == 200 and r.json()["ok"] is True
        assert BASE in (home / ".codex/config.toml").read_text() and 'model = "gpt-5"' in (home / ".codex/config.toml").read_text()
        assert (await client.get("/api/v1/overview")).json()["selfcheck_problems"] == []
        events = [e["event"] for e in (await client.get("/api/v1/audit")).json()["entries"]]
        assert "selfcheck_problem" in events and "agent_reconnected" in events
    async with running_app(tmp_path / "hd", alert_handler=hook, webhook_url="https://hooks.example/x") as (app, client):
        app.state.wd.selfcheck_home = home
        (home / ".codex/config.toml").write_text("")
        await client.post("/api/v1/selfcheck")  # broke again after it was fixed: a new alert
        await app.state.wd.drain()
        assert len([a for a in sent if a["event"] == "selfcheck.problem"]) == 2


def test_connect_again_uses_the_address_setup_wrote_last(tmp_path):
    home, data = _home(tmp_path), tmp_path / "data"
    _wire(home, data, "http://127.0.0.1:8787")
    _wire(home, data, "http://127.0.0.1:18787")  # set up again on another port: "18787" sorts before "8787"
    (home / ".codex/config.toml").write_text('model = "gpt-5"\n')
    assert selfcheck.reconnect(data, "Codex CLI", home) == []
    text = (home / ".codex/config.toml").read_text()
    assert "127.0.0.1:18787" in text and "127.0.0.1:8787/" not in text
