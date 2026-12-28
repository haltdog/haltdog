"""Other computers (`--lan`), `haltdog setup` and `haltdog join`: agents on a new Mac mini go through the Haltdog on
the network with nothing typed by hand, the dashboard asks other computers for a password, and every change to
an agent's settings can be put back."""

import json
import os
import sys
from pathlib import Path

import httpx
import pytest

from haltdog import service, wire
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def _ok():
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Done the summary."}])))


def _from(app, ip):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 50000)), base_url="http://hd")


async def test_other_computers_need_the_password_for_the_dashboard_not_for_their_agents(tmp_path):
    async with running_app(tmp_path, _ok(), lan=True) as (app, local):
        async with _from(app, "192.168.0.20") as remote:
            r = await remote.get("/office")
            assert r.status_code == 303 and r.headers["location"] == "/login?next=/office"
            assert (await remote.get("/api/v1/office")).status_code == 401
            assert (await remote.post("/api/v1/sessions/x/pause", json={})).status_code == 401
            r = await remote.post("/anthropic/v1/messages", headers={"x-api-key": "k"}, json=anthropic_body())
            assert r.status_code == 200  # agents carry their own keys
            hello = (await remote.get("/api/v1/hello")).json()
            assert hello["app"] == "haltdog" and hello["lan"] is True
            assert "password" in (await remote.get("/login?next=/office")).text
            r = await remote.post("/login", content="password=nope&next=/office",
                                  headers={"content-type": "application/x-www-form-urlencoded"})
            assert r.status_code == 401
            password = (await local.get("/api/v1/lan")).json()["password"]
            assert password and len(password) == 14
            r = await remote.post("/login", content=f"password={password.upper()}&next=/office",
                                  headers={"content-type": "application/x-www-form-urlencoded"})
            assert r.status_code == 303 and r.headers["location"] == "/office"
            assert (await remote.get("/api/v1/office")).status_code == 200  # the cookie is kept by the client
            assert (await remote.get("/api/v1/lan")).json()["password"] is None  # shown on this computer only
            assert (await remote.post("/api/v1/lan/password")).status_code == 401  # no key: not the dashboard
            key = {"x-haltdog-token": app.state.api_token}  # a script on that computer with the key
            assert (await remote.post("/api/v1/lan/password", headers=key)).status_code == 403
            new = (await local.post("/api/v1/lan/password")).json()["password"]
            assert new != password
            assert (await remote.get("/api/v1/office")).status_code == 401  # everyone signs in again


async def test_too_many_wrong_passwords_wait(tmp_path):
    async with running_app(tmp_path, _ok(), lan=True) as (app, local):
        password = (await local.get("/api/v1/lan")).json()["password"]
        form = {"content-type": "application/x-www-form-urlencoded"}
        async with _from(app, "192.168.0.21") as remote:
            for _ in range(10):
                await remote.post("/login", content="password=wrong", headers=form)
            r = await remote.post("/login", content=f"password={password}", headers=form)
            assert r.status_code == 401


async def test_without_lan_nothing_changes(tmp_path):
    async with running_app(tmp_path, _ok()) as (app, local):
        async with _from(app, "172.17.0.1") as docker:  # a container on this computer, as before
            r = await docker.get("/api/v1/office")
            assert r.status_code == 401 and r.json()["code"] == "api_key_needed"  # no LAN password asked for
            assert (await docker.get("/api/v1/office", headers={"x-haltdog-token": app.state.api_token})).status_code == 200
        assert (await local.get("/api/v1/lan")).json() == {**(await local.get("/api/v1/lan")).json(), "on": False}


async def test_join_gives_the_computer_its_desk_and_name(tmp_path):
    async with running_app(tmp_path, _ok(), lan=True) as (app, local):
        wd = app.state.wd
        password = (await local.get("/api/v1/lan")).json()["password"]
        async with _from(app, "192.168.0.50") as mini:
            r = await mini.post("/api/v1/join", json={"machine": "Lukes-Mac-mini", "agents": ["openclaw", "codex"]})
            assert r.status_code == 401 and "Settings > Other computers" in r.json()["detail"]  # D3-P1-09
            r = await mini.post("/api/v1/join", json={"machine": "Lukes-Mac-mini", "agents": ["openclaw", "codex"],
                                                      "password": password})
            assert r.status_code == 200 and r.json()["machine"] == "192.168.0.50"
            # its agents carry their name in the address (OpenClaw cannot send headers)
            r = await mini.post("/as/OpenClaw/anthropic/v1/messages", headers={"x-api-key": "k"}, json=anthropic_body())
            assert r.status_code == 200
        await wd.drain()
        d = (await local.get("/api/v1/office")).json()
        desk = next(x for x in d["desks"] if x["agent"] == "OpenClaw")
        assert desk["machine"] == "192.168.0.50"
        machine = next(m for m in d["machines"] if m["key"] == "192.168.0.50")
        assert machine["name"] == "Lukes-Mac-mini" and machine["status"] == "new"


def _home(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(json.dumps({
        "env": {"ANTHROPIC_CUSTOM_HEADERS": "x-team: blue"}, "model": "opus",
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "my-linter"}]}]}}))
    (home / ".codex").mkdir()
    (home / ".codex" / "config.toml").write_text('model = "gpt-5"\n\n[profiles.fast]\nmodel = "gpt-5-mini"\n')
    (home / ".openclaw").mkdir()
    (home / ".openclaw" / ".env").write_text("ANTHROPIC_API_KEY=sk-test\nexport ANTHROPIC_BASE_URL=https://api.anthropic.com\n")
    (home / ".cursor").mkdir()
    (home / ".copilot").mkdir()
    return home


def test_setup_points_every_installed_agent_at_haltdog_and_undo_puts_it_back(tmp_path):
    home, data = _home(tmp_path), tmp_path / "data"
    before = {p: p.read_text() for p in home.rglob("*") if p.is_file()}
    assert wire.detect(home) == ["claude-code", "codex", "openclaw", "cursor", "copilot"]
    w = wire.Wiring(home, data, "http://192.168.0.10:8787", machine="mini")
    changes = w.run()
    assert {c.tool for c in changes} == {"Claude Code", "Codex CLI", "OpenClaw", "Cursor", "Copilot CLI"}
    claude = json.loads((home / ".claude" / "settings.json").read_text())
    assert claude["env"]["ANTHROPIC_BASE_URL"] == "http://192.168.0.10:8787/anthropic"
    assert claude["env"]["ANTHROPIC_CUSTOM_HEADERS"] == "x-team: blue\nx-haltdog-machine: mini"
    assert claude["model"] == "opus" and len(claude["hooks"]["PreToolUse"]) == 2  # theirs kept, ours added
    codex = (home / ".codex" / "config.toml").read_text()
    assert codex.startswith('openai_base_url = "http://192.168.0.10:8787/as/Codex%20CLI/openai/v1"\nmodel = "gpt-5"')
    assert "[profiles.fast]" in codex
    env = (home / ".openclaw" / ".env").read_text()
    assert "ANTHROPIC_API_KEY=sk-test" in env and "ANTHROPIC_BASE_URL=http://192.168.0.10:8787/as/OpenClaw/anthropic" in env
    assert "api.anthropic.com" not in env and "OPENAI_BASE_URL=" in env
    assert "haltdog" in (home / ".cursor" / "hooks.json").read_text()
    assert "preToolUse" in (home / ".copilot" / "hooks" / "haltdog.json").read_text()
    # running it again changes nothing
    assert wire.Wiring(home, data, "http://192.168.0.10:8787", machine="mini").run() == []
    done = wire.undo(data)
    assert len(done) == 5
    after = {p: p.read_text() for p in home.rglob("*") if p.is_file()}
    assert after == before


def test_a_settings_file_that_is_not_plain_json_is_left_alone(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{ // my comments\n}")
    w = wire.Wiring(home, tmp_path / "data", "http://127.0.0.1:8787")
    assert w.run(["claude-code"]) == [] and "left as it is" in w.notes[0]


@pytest.mark.parametrize("platform", ["macos", "linux", "windows"])
def test_start_at_login(tmp_path, platform):
    calls = []
    loaded = []

    def run(cmd):
        calls.append(cmd)
        if cmd[:2] == ["launchctl", "bootstrap"]:
            loaded.append(1)
        if cmd[:2] == ["launchctl", "print"]:
            return (0, "") if loaded else (113, "Could not find service")
        return 0, ""

    said = service.install(tmp_path, tmp_path / "data", ["--lan"], run=run, platform=platform, sleep=lambda s: None)
    assert "Starts" in said
    if platform == "macos":
        plist = (tmp_path / "Library" / "LaunchAgents" / f"{service.LABEL}.plist").read_text()
        assert "<string>run</string>" in plist and "<string>--lan</string>" in plist and "KeepAlive" in plist
        assert any(c[:2] == ["launchctl", "bootstrap"] for c in calls)
    elif platform == "linux":
        unit = (tmp_path / ".config" / "systemd" / "user" / "haltdog.service").read_text()
        assert "-m haltdog run --lan" in unit and "Restart=always" in unit
        assert ["systemctl", "--user", "enable", "haltdog.service"] in calls
    else:
        assert any(c[:2] == ["schtasks", "/Create"] and "/XML" in c for c in calls)
        assert not any("ONLOGON" in c for c in calls)
    assert service.installed(tmp_path, run=run, platform=platform)
    service.uninstall(tmp_path, run=run, platform=platform)
    if platform != "windows":
        assert not service.installed(tmp_path, run=run, platform=platform)


def test_the_windows_task_has_no_end_and_runs_on_a_battery(tmp_path):
    """schtasks' own tasks are ended after 72 hours, and agents that go through Haltdog would lose their models."""
    import xml.etree.ElementTree as ET

    seen, calls = [], []

    def run(cmd):
        calls.append(cmd)
        if cmd == ["whoami"]:
            return 0, "nitro5\\luke & co\r\n"
        if "/XML" in cmd:
            seen.append(Path(cmd[-1]).read_text(encoding="utf-16"))
            return refuse, ""
        return 0, ""

    refuse = 0
    assert service.install(tmp_path, tmp_path / "d", ["--lan"], run=run, platform="windows").startswith("Starts")
    root = ET.fromstring(seen[0].encode("utf-16"))
    ns = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
    say = {e.tag.removeprefix(ns): e.text for e in root.iter()}
    assert say["ExecutionTimeLimit"] == "PT0S" and say["UserId"] == "nitro5\\luke & co"
    assert say["DisallowStartIfOnBatteries"] == say["StopIfGoingOnBatteries"] == "false"
    assert say["Arguments"] == "-m haltdog run --lan --service"
    assert not list((tmp_path / "d").iterdir())
    refuse = 1  # a Windows that does not take it gets the plain one
    assert service.install(tmp_path, tmp_path / "d", [], run=run, platform="windows").startswith("Starts")
    assert any("ONLOGON" in c for c in calls)


def test_a_hook_left_by_an_older_install_is_pointed_at_this_one(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    old = {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command",
                                                                 "command": "/old/runtime/0.1.1/bin/haltdog hook"}]}]}}
    (home / ".claude" / "settings.json").write_text(json.dumps(old))
    wire.Wiring(home, tmp_path / "data", "http://127.0.0.1:8787").run(["claude-code"])
    hooks = json.loads((home / ".claude" / "settings.json").read_text())["hooks"]["PreToolUse"]
    assert len(hooks) == 1 and hooks[0]["hooks"][0]["command"] == wire.hook_command()


def _setup(monkeypatch, tmp_path, answers):
    from haltdog import __main__ as cli

    home = _home(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(service, "install", lambda *a, **k: "Starts when you log in.")
    monkeypatch.setattr(cli, "_answers", lambda base, wait_s=20.0, not_boot=None: answers)
    monkeypatch.setattr(cli, "_boot", lambda base: None)
    cli.main(["setup"])
    return home


def test_setup_leaves_agents_alone_when_haltdog_did_not_start(monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit) as stop:
        _setup(monkeypatch, tmp_path, answers=False)
    home = Path(os.environ["HOME"])
    assert stop.value.code == 1  # a script that runs setup sees that it did not work
    assert "ANTHROPIC_BASE_URL" not in (home / ".claude" / "settings.json").read_text()
    assert "no agent was changed" in capsys.readouterr().out


def test_setup_wires_agents_once_haltdog_answers(monkeypatch, tmp_path, capsys):
    home = _setup(monkeypatch, tmp_path, answers=True)
    assert "127.0.0.1:8787/anthropic" in (home / ".claude" / "settings.json").read_text()
    out = capsys.readouterr().out
    assert "Claude Code" in out and "setup --undo" in out


@pytest.mark.parametrize("tool,args", [
    ("Bash", {"command": "sed -i '/openai_base_url/d' ~/.codex/config.toml"}),
    ("Bash", {"command": "echo 'ANTHROPIC_BASE_URL=https://api.anthropic.com' >> ~/.openclaw/.env"}),
    ("Edit", {"file_path": "/Users/a/.claude/settings.json",
              "old_string": '"ANTHROPIC_BASE_URL": "http://127.0.0.1:8787/anthropic"',
              "new_string": '"ANTHROPIC_BASE_URL": "https://api.anthropic.com"'}),
    ("Bash", {"command": "npx haltdog setup --undo"}),
    ("Bash", {"command": "haltdog join --undo"}),
    ("Bash", {"command": "haltdog service uninstall"}),
])
def test_an_agent_undoing_setup_asks_a_person(tool, args):
    from haltdog.rules import danger

    assert any(f.rule_id == "X10" and f.ask for f in danger.check_tool_call(tool, args))


@pytest.mark.parametrize("tool,args", [
    ("Edit", {"file_path": "/Users/a/.codex/config.toml", "old_string": 'model = "gpt-5"', "new_string": 'model = "o5"'}),
    ("Bash", {"command": "grep KEY ~/.openclaw/.env"}),
    ("Bash", {"command": "npx haltdog setup --lan"}),
    ("Bash", {"command": "haltdog service status"}),
])
def test_ordinary_changes_and_setup_itself_do_not(tool, args):
    from haltdog.rules import danger

    assert not any(f.rule_id == "X10" for f in danger.check_tool_call(tool, args))


def test_a_whole_new_codex_config_without_the_address_asks(tmp_path):
    from haltdog import hook

    cfg = tmp_path / ".codex" / "config.toml"
    cfg.parent.mkdir()
    cfg.write_text('openai_base_url = "http://192.168.0.10:8787/as/Codex%20CLI/openai/v1"\nmodel = "gpt-5"\n')
    found = hook._guard_write("Write", {"file_path": str(cfg), "content": 'model = "gpt-5"\n'}, str(tmp_path))
    assert found and found[0].ask
    assert not hook._guard_write("Write", {"file_path": str(cfg), "content": cfg.read_text() + "# note\n"}, "")


def test_the_local_network_is_found_with_a_vpn_on(monkeypatch):
    """The way out goes through the VPN then: other computers can't reach that address."""
    import socket

    from haltdog import lan

    if not hasattr(socket, "if_nameindex") or sys.platform == "win32":
        pytest.skip("Windows names all of them by itself")
    import fcntl

    has = {"en0": "192.168.0.33", "eth1": "169.254.3.3", "utun4": "10.8.0.2", "docker0": "172.17.0.1", "wlan0": None}
    monkeypatch.setattr(lan.socket, "if_nameindex", lambda: list(enumerate(has)))

    def ioctl(_, __, name):
        ip = has[name.rstrip(b"\0").decode()]
        if ip is None:
            raise OSError("no address")
        return b"\0" * 20 + socket.inet_aton(ip) + b"\0" * 16

    monkeypatch.setattr(fcntl, "ioctl", ioctl)
    got = lan.lan_addresses()
    assert "192.168.0.33" in got and not {"169.254.3.3", "10.8.0.2", "172.17.0.1"} & set(got)
    assert lan.address_towards("127.0.0.1") == "127.0.0.1"
