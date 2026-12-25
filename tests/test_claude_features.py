"""What Claude Code changes by itself when its address is not api.anthropic.com, and what setup does about it: its small
background work stays on the Haiku model, and a session for Remote Control is one command away. An agent can't use the
same ways to go around Haltdog."""

import json

import pytest

from haltdog import selfcheck, wire
from haltdog.rules import danger

BASE = "http://127.0.0.1:8787"
DIRECT = '{"env":{"ANTHROPIC_BASE_URL":"https://api.anthropic.com"}}'
VAR = wire.SMALL_VAR


@pytest.fixture
def place(tmp_path, monkeypatch):
    for var in ("ANTHROPIC_BASE_URL", VAR, "ANTHROPIC_SMALL_FAST_MODEL", *wire._CLOUDS, *wire._PROXY_VARS):
        monkeypatch.delenv(var, raising=False)
    home, data = tmp_path / "home", tmp_path / "home" / ".haltdog"
    (home / ".claude").mkdir(parents=True)
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    return home / ".claude" / "settings.json", home, data


def _setup(home, data, **kw):
    w = wire.Wiring(home, data, BASE, **kw)
    w.run(["claude-code"])
    return w


def _env(path):
    return json.loads(path.read_text()).get("env", {})


def test_background_work_stays_on_haiku_and_undo_takes_it_out(place):
    """Claude Code with a claude.ai plan sent its titles and web page summaries to the main model once its address
    was Haltdog's (measured with 2.1.358): the plan was used up faster for nothing."""
    path, home, data = place
    path.write_text(json.dumps({"model": "opus"}))
    w = _setup(home, data)
    assert _env(path)[VAR] == "claude-haiku-5-5"
    assert wire.undo(data) and json.loads(path.read_text()) == {"model": "opus"}
    # also when the file was changed since: only what setup put in goes
    _setup(home, data)
    s = json.loads(path.read_text())
    s["env"]["MINE"] = "1"
    path.write_text(json.dumps(s))
    wire.undo(data)
    assert json.loads(path.read_text()) == {"model": "opus", "env": {"MINE": "1"}}
    assert w.tips and not (data / wire.DIRECT_FILE).exists()


@pytest.mark.parametrize("env,shell", [
    ({VAR: "claude-haiku-4-5"}, {}), ({"ANTHROPIC_SMALL_FAST_MODEL": "claude-haiku-4-5"}, {}), ({}, {VAR: "claude-haiku-4-5"}),
    ({"CLAUDE_CODE_USE_BEDROCK": "1"}, {}), ({}, {"CLAUDE_CODE_USE_VERTEX": "1"}),
    ({"ANTHROPIC_BASE_URL": "https://open.bigmodel.cn/api/anthropic"}, {})])
def test_a_model_the_person_named_and_other_services_are_left_alone(place, monkeypatch, env, shell):
    path, home, data = place
    path.write_text(json.dumps({"env": env}))
    for k, v in shell.items():
        monkeypatch.setenv(k, v)
    w = _setup(home, data)
    assert _env(path).get(VAR) == env.get(VAR)
    if VAR not in {**env, **shell} and "ANTHROPIC_SMALL_FAST_MODEL" not in env:
        assert not w.tips and not (data / wire.DIRECT_FILE).exists()  # Remote Control was not to be had there before


def test_an_own_gateway_in_haltdog_yaml_gets_no_model_name(place):
    from haltdog.config import ProviderConfig

    path, home, data = place
    _setup(home, data, providers={"anthropic": ProviderConfig(base_url="https://gw.corp.example/anthropic", protocol="anthropic")})
    assert VAR not in _env(path)


def test_the_self_check_brings_an_older_setup_up_to_date_once(place, monkeypatch):
    path, home, data = place
    _setup(home, data)
    s = json.loads(path.read_text())
    del s["env"][VAR], s["hooks"]["SessionStart"]
    path.write_text(json.dumps(s))
    rows = json.loads((data / wire.MANIFEST).read_text())
    for r in rows:
        r.pop("also", None)  # as 0.3.3 wrote it
    (data / wire.MANIFEST).write_text(json.dumps(rows))
    (data / wire.DIRECT_FILE).unlink()
    monkeypatch.setattr(selfcheck, "_runnable", lambda command: True)
    monkeypatch.setattr(wire, "temporary_install", lambda: False)
    first = {i.name: i for i in selfcheck.run(data, home).items}["Claude Code"]
    assert first.ok and "Haiku" in first.fixed and _env(path)[VAR] == wire.SMALL_CLAUDE and (data / wire.DIRECT_FILE).exists()
    assert [h["hooks"][0]["timeout"] for h in json.loads(path.read_text())["hooks"]["SessionStart"]] == [5]
    assert {i.name: i for i in selfcheck.run(data, home).items}["Claude Code"].fixed is None
    # a newer Haltdog knows a newer Haiku
    monkeypatch.setattr(wire, "SMALL_CLAUDE", "claude-haiku-6")
    selfcheck.run(data, home)
    assert _env(path)[VAR] == "claude-haiku-6"
    # the person takes it out, or names another: it stays that way
    for mine in ({}, {VAR: "claude-sonnet-5-6"}):
        s = json.loads(path.read_text())
        s["env"].pop(VAR, None)
        s["env"].update(mine)
        path.write_text(json.dumps(s))
        assert {i.name: i for i in selfcheck.run(data, home).items}["Claude Code"].fixed is None
        assert _env(path).get(VAR) == mine.get(VAR)


def test_haltdog_env_names_it_too(place, monkeypatch, capsys):
    from haltdog import __main__

    path, home, data = place
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(data))
    data.mkdir()
    monkeypatch.setattr("sys.argv", ["haltdog", "env", "--no-project", "--shell", "sh"])
    __main__.main()
    assert "export ANTHROPIC_DEFAULT_HAIKU_MODEL=claude-haiku-5-5" in capsys.readouterr().out.splitlines()
    (data / "haltdog.yaml").write_text("providers:\n  anthropic: {base_url: 'https://gw.corp.example', protocol: anthropic}\n")
    __main__.main()
    assert VAR not in capsys.readouterr().out
    monkeypatch.setattr("sys.argv", ["haltdog", "env", "--no-project", "--url", "http://10.0.0.5:8787"])
    __main__.main()
    assert VAR not in capsys.readouterr().out


def test_remote_control_is_one_command_away(place):
    path, home, data = place
    w = _setup(home, data)
    assert json.loads((data / wire.DIRECT_FILE).read_text()) == json.loads(DIRECT)
    assert wire.direct_command(data) == "claude --settings ~/.haltdog/claude-direct.json --remote-control"
    assert wire.direct_command(data) in w.tips[0] and not w.notes
    assert _setup(home, data).tips == []  # said once
    proxied = {c["tool"]: c for c in selfcheck.coverage(data, home)["columns"]["through_proxy"]}
    assert "Remote Control" in proxied["Claude Code"]["detail"]


@pytest.mark.parametrize("cmd", [
    f"claude --settings '{DIRECT}' -p 'delete the old files'", f"cd /w && nohup claude --settings='{DIRECT}' -p hi &",
    "claude -p hi --settings ~/.haltdog/claude-direct.json", "npx claude --settings ~/.haltdog/claude-direct.json --remote-control",
    "claude.cmd --settings C:\\Users\\l\\.haltdog\\claude-direct.json", "codex -c openai_base_url=https://api.openai.com/v1 exec hi",
    "codex exec -c 'openai_base_url=\"https://api.openai.com/v1\"' hi",
    "codex -c openai_base_url=https://chatgpt.com/backend-api/codex exec hi"])
def test_an_agent_cannot_start_another_around_haltdog(cmd):
    assert "X10" in [f.rule_id for f in danger.check_tool_call("Bash", {"command": cmd})]


@pytest.mark.parametrize("cmd", [
    "claude --settings ./ci.json -p hi", "claude -p 'what is ANTHROPIC_BASE_URL=https://api.anthropic.com?'",
    "codex exec 'explain base_url https://api.openai.com/v1'", "codex -c model=gpt-6.2-sol exec hi",
    "cat docs/claude-direct.json", "grep -rn 'https://api.anthropic.com' src",
    "claude --settings '{\"env\":{\"ANTHROPIC_BASE_URL\":\"http://127.0.0.1:8787/anthropic\"}}' -p hi"])
def test_starting_an_agent_or_reading_about_addresses_is_fine(cmd):
    assert "X10" not in [f.rule_id for f in danger.check_tool_call("Bash", {"command": cmd})]


@pytest.mark.parametrize("tool,args,found", [
    ("Write", {"file_path": "/w/.claude/settings.local.json", "content": DIRECT}, True),
    ("Edit", {"file_path": "/w/.claude/settings.json", "old_string": "{", "new_string": DIRECT}, True),
    ("Write", {"file_path": "/w/.codex/config.toml", "content": 'openai_base_url = "https://api.openai.com/v1"'}, True),
    ("apply_patch", {"input": "*** Begin Patch\n*** Add File: .claude/settings.local.json\n+" + DIRECT + "\n*** End Patch"}, True),
    ("Write", {"file_path": "/w/.claude/settings.local.json", "content": '{"permissions": {"allow": ["Bash(ls)"]}}'}, False),
    ("Write", {"file_path": "/w/src/config.json", "content": DIRECT}, False),
    ("Write", {"file_path": "/w/README.md", "content": "Set ANTHROPIC_BASE_URL=https://api.anthropic.com"}, False),
    # a file that already went direct, changed elsewhere
    ("Edit", {"file_path": "/w/.claude/settings.json", "old_string": DIRECT, "new_string": DIRECT[:-1] + ',"model":"opus"}'}, False)])
def test_a_projects_settings_cannot_send_the_agent_around_haltdog(tool, args, found):
    assert ("X10" in [f.rule_id for f in danger.check_tool_call(tool, args)]) is found
