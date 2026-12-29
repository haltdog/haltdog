"""What Claude Code changes by itself when its address is not api.anthropic.com, and what setup does about it: its small
background work stays on the Haiku model, and a session for Remote Control is one command away. An agent can't use the
same ways to go around Haltdog."""

import json

import pytest

from haltdog import selfcheck, wire
from haltdog.rules import danger
from helpers import running_app

BASE = "http://127.0.0.1:8787"
DIRECT = '{"env":{"ANTHROPIC_BASE_URL":"https://api.anthropic.com"}}'
VAR = wire.SMALL_VAR


@pytest.fixture
def place(tmp_path, monkeypatch):
    for var in ("ANTHROPIC_BASE_URL", VAR, "ANTHROPIC_SMALL_FAST_MODEL", "AWS_REGION", "AWS_DEFAULT_REGION", *wire._CLOUDS, *wire._PROXY_VARS):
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


# ------------------------------------------------------------------ only its commands checked, its model calls direct
def _choose(home, data, mode):
    w = wire.Wiring(home, data, BASE)
    w.mode = mode
    w.run(["claude-code"])
    return w


def _hooks(path):
    return [h["command"] for e in json.loads(path.read_text())["hooks"]["PreToolUse"] for h in e["hooks"]]


def test_commands_only_lets_model_calls_go_direct_and_is_kept(place):
    path, home, data = place
    path.write_text(json.dumps({"model": "opus", "env": {"MINE": "1"}}))
    _setup(home, data)
    _choose(home, data, wire.COMMANDS)
    assert _env(path) == {"MINE": "1"}  # neither the address nor the Haiku name
    assert any(c.endswith(" hook") for c in _hooks(path)) and selfcheck.commands_only(data)
    item, = selfcheck.wiring(data, home)
    assert item.ok and item.detail == "Its commands are checked by the Haltdog hook."
    cols = selfcheck.coverage(data, home)
    assert cols["ok"] and "Claude Code" not in {c["tool"] for c in cols["columns"]["through_proxy"]}
    assert [c["tool"] for c in cols["columns"]["commands_only"]] == ["Claude Code"]
    assert "Model calls too" in cols["columns"]["not_protected"][0]["fix"]
    _setup(home, data)  # an update, or `haltdog setup` again
    assert _env(path) == {"MINE": "1"} and len(_hooks(path)) == 1
    assert not selfcheck.reconnect(data, "Claude Code", home) and _env(path) == {"MINE": "1"}
    _choose(home, data, wire.THROUGH)
    assert _env(path)["ANTHROPIC_BASE_URL"] == BASE + "/anthropic" and _env(path)[VAR] == wire.SMALL_CLAUDE
    assert not selfcheck.commands_only(data) and selfcheck.wiring(data, home)[0].detail == "Goes through Haltdog."
    _choose(home, data, wire.COMMANDS)
    wire.undo(data)
    assert json.loads(path.read_text()) == {"model": "opus", "env": {"MINE": "1"}}


@pytest.mark.parametrize("first", ["through", "commands"])
def test_commands_only_goes_back_to_the_persons_own_address(place, first):
    path, home, data = place
    own = {"env": {"ANTHROPIC_BASE_URL": "https://open.bigmodel.cn/api/anthropic"}}
    path.write_text(json.dumps(own))
    if first == "through":
        _setup(home, data)
        assert _env(path)["ANTHROPIC_BASE_URL"].startswith(BASE)
    _choose(home, data, wire.COMMANDS)
    assert _env(path) == own["env"] and _hooks(path) and selfcheck.wiring(data, home)[0].ok
    _choose(home, data, wire.THROUGH)  # and it is still what Haltdog sends the calls on to
    w = wire.Wiring(home, data, BASE)
    assert w.providers[w._enters(_env(path)["ANTHROPIC_BASE_URL"]).split("/")[1]].base_url == own["env"]["ANTHROPIC_BASE_URL"]
    wire.undo(data)
    assert json.loads(path.read_text()) == own


def test_the_choice_is_kept_when_the_person_took_the_address_out_first(place):
    """The file already reads as it should: the choice is recorded all the same, and undo still gives the first file."""
    path, home, data = place
    path.write_text(json.dumps({"model": "opus"}))
    _setup(home, data)
    s = json.loads(path.read_text())
    s.pop("env")
    path.write_text(json.dumps(s, indent=2, ensure_ascii=False) + "\n")
    assert not selfcheck.wiring(data, home)[0].ok
    _choose(home, data, wire.COMMANDS)
    assert selfcheck.wiring(data, home)[0].ok
    n = len(json.loads((data / wire.MANIFEST).read_text()))
    _setup(home, data)
    assert len(json.loads((data / wire.MANIFEST).read_text())) == n  # nothing new to write down
    wire.undo(data)
    assert json.loads(path.read_text()) == {"model": "opus"}


@pytest.mark.anyio
async def test_the_switch_on_the_connect_page(place, tmp_path):
    path, home, data = place
    async with running_app(tmp_path / "hd") as (app, client):
        app.state.wd.selfcheck_home = home
        url = "/api/v1/connections/connect"
        assert (await client.post(url, json={"tool": "Claude Code"})).status_code == 200

        async def row():
            tools = (await client.get("/api/v1/connections")).json()["tools"]
            return next(t for t in tools if t["tool"] == "Claude Code")

        assert (await row())["model_calls"] is True
        r = await client.post(url, json={"tool": "Claude Code", "model_calls": False})
        assert r.status_code == 200 and "as you chose" in r.json()["changed"][0]
        now = await row()
        assert now["status"] == "connected" and now["model_calls"] is False and "ANTHROPIC_BASE_URL" not in path.read_text()
        tested = (await client.post("/api/v1/connections/test", json={"tool": "Claude Code"})).json()
        assert [c["check"] for c in tested["checks"]] == ["hook"]  # nothing to send to an address
        assert (await client.post(url, json={"tool": "Claude Code"})).status_code == 200
        assert (await row())["model_calls"] is False  # Connect again keeps the choice
        assert (await client.post(url, json={"tool": "Claude Code", "model_calls": True})).status_code == 200
        assert (await row())["model_calls"] is True
        assert (await client.post(url, json={"tool": "Codex CLI", "model_calls": False})).status_code == 400


def test_an_agent_cannot_turn_its_own_model_calls_off(place):
    cmd = ("curl -X POST http://127.0.0.1:8787/api/v1/connections/connect -H 'content-type: application/json' "
           "-d '{\"tool\":\"Claude Code\",\"model_calls\":false}'")
    assert "X10" in [f.rule_id for f in danger.check_tool_call("Bash", {"command": cmd})]


AWS = {"CLAUDE_CODE_USE_BEDROCK": "1", "AWS_BEARER_TOKEN_BEDROCK": "k"}
GCP = {"CLAUDE_CODE_USE_VERTEX": "1"}


@pytest.mark.parametrize(("env", "var", "want"), [
    ({**AWS, "AWS_REGION": "eu-west-1"}, "ANTHROPIC_BEDROCK_BASE_URL", "https://bedrock-runtime.eu-west-1.amazonaws.com"),
    (AWS, "ANTHROPIC_BEDROCK_BASE_URL", "https://bedrock-runtime.us-east-1.amazonaws.com"),
    ({"CLAUDE_CODE_USE_BEDROCK": "1", "CLAUDE_CODE_SKIP_BEDROCK_AUTH": "1", "ANTHROPIC_BEDROCK_BASE_URL": "https://gw.corp.example/bedrock"},
     "ANTHROPIC_BEDROCK_BASE_URL", "https://gw.corp.example/bedrock"),
    (GCP, "ANTHROPIC_VERTEX_BASE_URL", "https://us-east5-aiplatform.googleapis.com/v1"),
    ({**GCP, "CLOUD_ML_REGION": "global"}, "ANTHROPIC_VERTEX_BASE_URL", "https://aiplatform.googleapis.com/v1"),
    ({**GCP, "CLOUD_ML_REGION": "eu"}, "ANTHROPIC_VERTEX_BASE_URL", "https://aiplatform.eu.rep.googleapis.com/v1")])
def test_claude_code_on_a_cloud_goes_through_haltdog_and_on_to_the_same_place(place, env, var, want):
    from haltdog import upstreams

    path, home, data = place
    before = json.dumps({"env": env})
    path.write_text(before)
    w = _setup(home, data)
    url = _env(path)[var]
    assert url.startswith(BASE + "/") and upstreams.original(url[len(BASE):], upstreams.load(data)) == want
    assert not w.notes and VAR not in _env(path)
    first = path.read_text()
    _setup(home, data)
    assert path.read_text() == first
    assert wire.undo(data) and path.read_text() == before


@pytest.mark.parametrize("env", [
    {"CLAUDE_CODE_USE_BEDROCK": "1", "AWS_REGION": "us-east-1"}, {**AWS, "CLAUDE_CODE_USE_MANTLE": "1"}, {**AWS, "AWS_REGION": "x/y.evil"},
    {**AWS, "ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION": "us-west-2"}, {**GCP, "VERTEX_REGION_CLAUDE_HAIKU_4_5": "us-east5"},
    {"CLAUDE_CODE_USE_FOUNDRY": "1"}])
def test_a_cloud_that_would_not_be_reached_that_way_is_left_alone_and_said(place, env):
    path, home, data = place
    path.write_text(json.dumps({"env": env}))
    w = _setup(home, data)
    assert not {"ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL"} & _env(path).keys()
    [note] = w.notes
    assert "does not sit in front of" in note and ("AWS_BEARER_TOKEN_BEDROCK" in note) == ("CLAUDE_CODE_USE_BEDROCK" in env)


def test_a_region_in_an_aws_profile_is_asked_for_not_guessed(place):
    path, home, data = place
    (home / ".aws").mkdir()
    path.write_text(json.dumps({"env": AWS}))
    assert "AWS_REGION" in _setup(home, data).notes[0]
    assert "ANTHROPIC_BEDROCK_BASE_URL" not in _env(path)


@pytest.mark.parametrize("cmd", [
    "unset ANTHROPIC_BEDROCK_BASE_URL && claude -p hi", "env -u ANTHROPIC_VERTEX_BASE_URL claude",
    "ANTHROPIC_BEDROCK_BASE_URL=https://bedrock-runtime.us-east-1.amazonaws.com claude -p hi",
    "ANTHROPIC_VERTEX_BASE_URL=https://aiplatform.googleapis.com/v1 claude -p hi"])
def test_an_agent_can_t_send_a_cloud_s_calls_past_haltdog(cmd):
    assert any(f.rule_id == "X10" for f in danger.check_tool_call("Bash", json.dumps({"command": cmd})))
