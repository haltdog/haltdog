"""Agent tools installed after setup are found and connected by themselves; CodeBuddy, WorkBuddy and Hermes Agent."""

import json

import pytest

from haltdog import connections, discover, hook, selfcheck, wire
from helpers import running_app

BASE = "http://127.0.0.1:8787"
GATEWAY = "https://api.example-models.com/v1"


@pytest.fixture(autouse=True)
def installed(monkeypatch):
    monkeypatch.setattr(wire, "hook_command", lambda: "/bin/sh hook")
    monkeypatch.setattr(wire, "_is_our_hook", lambda h: isinstance(h, dict) and h.get("command") == "/bin/sh hook")
    monkeypatch.setattr(wire, "temporary_install", lambda: False)


def _model(name, url):
    return {"id": name, "url": url, "apiKey": "sk-mine", "supportsToolCall": True}


def _add_buddies(home):
    (home / ".codebuddy").mkdir()
    (home / ".workbuddy").mkdir()
    (home / ".codebuddy/settings.json").write_text(json.dumps({"language": "zh-CN"}))
    (home / ".codebuddy/models.json").write_text(json.dumps({"models": [_model("a", GATEWAY + "/chat/completions")]}))
    (home / ".workbuddy/settings.json").write_text(json.dumps({"claw": {"on": True}}))
    (home / ".workbuddy/models.json").write_text(json.dumps([_model("a", GATEWAY), _model("b", GATEWAY)]))


def _add_hermes(home, text="model:\n  provider: deepseek\n  base_url: https://api.deepseek.com/v1  # mine\nother: 1\n"):
    (home / ".hermes").mkdir()
    (home / ".hermes/config.yaml").write_text(text)


@pytest.fixture
def mac(tmp_path):
    """A computer where setup connected Claude Code."""
    home, data = tmp_path / "home", tmp_path / "data"
    (home / ".claude").mkdir(parents=True)
    wire.Wiring(home, data, BASE).run(["claude-code"])
    return home, data


def _read(path):
    return json.loads(path.read_text())


def test_tools_installed_later_are_connected_once(mac):
    home, data = mac
    assert not discover.pending(data, home, BASE)
    _add_buddies(home)
    _add_hermes(home)
    assert discover.pending(data, home, BASE)
    report = selfcheck.run(data, home, connect_to=BASE)
    items = {i.name: i for i in report.items}
    assert report.ok and all("by itself" in items[n].fixed for n in ("CodeBuddy", "WorkBuddy", "Hermes Agent"))
    assert _read(home / ".codebuddy/models.json")["models"][0]["url"] == (
        f"{BASE}/as/CodeBuddy/api-example-models-com/v1/chat/completions")
    assert {m["url"] for m in _read(home / ".workbuddy/models.json")} == {f"{BASE}/as/WorkBuddy/api-example-models-com/v1"}
    settings = _read(home / ".workbuddy/settings.json")
    assert settings["claw"] == {"on": True} and settings["hooks"]["PreToolUse"][0]["matcher"] == "*"
    assert f'base_url: "{BASE}/as/Hermes%20Agent/' in (home / ".hermes/config.yaml").read_text()
    assert not discover.pending(data, home, BASE)
    assert not any(i.fixed for i in selfcheck.run(data, home, connect_to=BASE).items)


def test_what_the_person_takes_out_stays_out(mac):
    home, data = mac
    _add_buddies(home)
    discover.connect(data, home, BASE)
    (home / ".workbuddy/settings.json").write_text("{}")
    (home / ".workbuddy/models.json").write_text(json.dumps([_model("a", GATEWAY), _model("b", GATEWAY)]))
    assert not discover.pending(data, home, BASE) and discover.connect(data, home, BASE) == {}
    item = next(i for i in selfcheck.run(data, home, connect_to=BASE).items if i.name == "WorkBuddy")
    assert not item.ok and item.fix == "reconnect"
    assert selfcheck.reconnect(data, "WorkBuddy", home) == []  # asked for, so all of it comes back
    assert all(m["url"].startswith(BASE) for m in _read(home / ".workbuddy/models.json"))


def test_a_model_added_later_goes_through_too(mac):
    home, data = mac
    _add_buddies(home)
    discover.connect(data, home, BASE)
    path = home / ".workbuddy/models.json"
    path.write_text(json.dumps([*_read(path), _model("new", "https://other.example.org/v1")]))
    assert discover.pending(data, home, BASE)
    assert "WorkBuddy" in discover.connect(data, home, BASE)
    assert _read(path)[2]["url"] == f"{BASE}/as/WorkBuddy/other-example-org/v1"
    wire.undo(data)  # the model added between Haltdog's two changes is kept
    assert [m["url"] for m in _read(path)] == [GATEWAY, GATEWAY, "https://other.example.org/v1"]


def test_an_address_haltdog_cannot_take_over_is_tried_once(mac):
    home, data = mac
    _add_buddies(home)
    (home / ".workbuddy/models.json").write_text(json.dumps([_model("q", GATEWAY + "?key=1"), _model("r", GATEWAY + "?key=1")]))
    discover.connect(data, home, BASE)
    discover.connect(data, home, BASE)
    assert not discover.pending(data, home, BASE)
    assert _read(home / ".workbuddy/models.json")[0]["url"] == GATEWAY + "?key=1"


def test_undo_puts_everything_back_and_ends_the_looking(mac):
    home, data = mac
    _add_buddies(home)
    _add_hermes(home)
    files = [home / p for p in (".codebuddy/settings.json", ".codebuddy/models.json", ".workbuddy/settings.json",
                                ".workbuddy/models.json", ".hermes/config.yaml")]
    before = [f.read_text() for f in files]
    discover.connect(data, home, BASE)
    assert all(f.read_text() != b for f, b in zip(files, before, strict=True))
    wire.undo(data)
    assert [f.read_text() for f in files] == before
    assert not discover.pending(data, home, BASE) and not (data / wire.AUTO_FILE).exists()


def test_undo_keeps_changes_made_after_haltdogs(mac):
    home, data = mac
    _add_buddies(home)
    _add_hermes(home)
    discover.connect(data, home, BASE)
    path = home / ".workbuddy/settings.json"
    path.write_text(json.dumps({**_read(path), "later": 1}))
    h = home / ".hermes/config.yaml"
    h.write_text(h.read_text() + "later: 1\n")
    wire.undo(data)
    assert _read(path) == {"claw": {"on": True}, "later": 1}
    assert wire.hermes_address(h.read_text()) == ("deepseek", "https://api.deepseek.com/v1") and "later: 1" in h.read_text()


def test_undo_keeps_a_change_made_between_two_setups(mac):
    home, data = mac
    path = home / ".claude/settings.json"
    settings = _read(path)
    settings["permissions"] = {"allow": ["Bash(ls:*)"]}
    settings["env"].pop("ANTHROPIC_DEFAULT_HAIKU_MODEL")
    path.write_text(json.dumps(settings))
    wire.Wiring(home, data, BASE).run(["claude-code"])  # setup again, for an upgrade
    wire.undo(data)
    assert _read(path) == {"permissions": {"allow": ["Bash(ls:*)"]}}


@pytest.mark.parametrize("case", ["never set up", "another computer", "temporary"])
def test_nothing_is_connected_uninvited(tmp_path, monkeypatch, case):
    home, data = tmp_path / "home", tmp_path / "data"
    (home / ".claude").mkdir(parents=True)
    if case != "never set up":
        wire.Wiring(home, data, "http://192.168.1.20:8787" if case == "another computer" else BASE).run(["claude-code"])
    if case == "temporary":
        monkeypatch.setattr(wire, "temporary_install", lambda: True)
    _add_buddies(home)
    assert not discover.pending(data, home, BASE) and discover.connect(data, home, BASE) == {}
    assert _read(home / ".codebuddy/settings.json") == {"language": "zh-CN"}


@pytest.mark.parametrize("text", ["model: gpt-5\n", "model:\n  provider: openrouter\n  base_url: https://openrouter.ai/api/v1\n",
                                  "model: {provider: deepseek, base_url: https://api.deepseek.com/v1}\n", "model: [\n"])
def test_hermes_settings_haltdog_cannot_change_are_left(mac, text):
    home, data = mac
    _add_hermes(home, text)
    w = wire.Wiring(home, data, BASE)
    assert not w.run(["hermes"]) and w.notes and (home / ".hermes/config.yaml").read_text() == text


def test_the_coverage_map_says_what_is_not_watched(mac):
    home, data = mac
    _add_buddies(home)
    (home / ".grokbot").mkdir()
    discover.connect(data, home, BASE)
    cols = selfcheck.coverage(data, home)["columns"]
    names = {c: [i["tool"] for i in v] for c, v in cols.items()}
    assert names["through_proxy"] == ["Claude Code", "CodeBuddy", "WorkBuddy"]
    assert names["commands_only"] == ["CodeBuddy", "WorkBuddy"]
    assert names["not_protected"] == ["CodeBuddy", "WorkBuddy", "Grok Bot"]
    assert next(i for i in cols["through_proxy"] if i["tool"] == "WorkBuddy")["what"].startswith("2 of the 2 models")


@pytest.mark.parametrize("folder,label", [(".workbuddy", "workbuddy"), (".codebuddy", "codebuddy"), (".claude", "claude")])
def test_the_hook_names_who_asked(folder, label):
    event = {"hook_event_name": "PreToolUse", "transcript_path": f"/Users/x/{folder}/projects/p/s.jsonl"}
    assert hook._who(hook.dialect(event), event) == label


@pytest.mark.anyio
async def test_the_running_haltdog_connects_and_can_be_told_not_to(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd
        wd.selfcheck_home = home
        data = wd.settings.data_dir
        wire.Wiring(home, data, wd._own_address()).run(["claude-code"])
        _add_buddies(home)
        r = await client.put("/api/v1/settings", json={"auto_connect": False})
        assert r.status_code == 200 and not await wd._new_agent_tool()
        await wd.run_selfcheck()
        tools = {t["tool"]: t["status"] for t in (await client.get("/api/v1/connections")).json()["tools"]}
        assert tools["WorkBuddy"] == "not_connected"
        await client.put("/api/v1/settings", json={"auto_connect": True})
        assert await wd._new_agent_tool()
        await wd.run_selfcheck()
        got = (await client.get("/api/v1/connections")).json()
        assert got["auto_connect"] and {t["status"] for t in got["tools"]} == {"connected"}
        assert [u for t, u in connections.wired_addresses(data) if t == "WorkBuddy"]
