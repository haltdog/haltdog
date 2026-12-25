"""Claude Code says why its calls fail when the Haltdog they go to isn't running."""

from __future__ import annotations

import io
import json

from haltdog import hook, wire


def test_a_haltdog_that_does_not_answer_is_said_at_the_start_of_a_session():
    env = {"ANTHROPIC_BASE_URL": "http://127.0.0.1:8787/anthropic"}
    out = hook.session_start({"hook_event_name": "SessionStart"}, env=env, check=lambda url: False)
    msg = out["systemMessage"]
    assert "isn't answering at http://127.0.0.1:8787" in msg and "service install" in msg and "setup --undo" in msg
    assert hook.session_start({}, env=env, check=lambda url: True) is None  # running: nothing said


def test_another_computer_and_direct_calls():
    lan = {"ANTHROPIC_BASE_URL": "http://192.168.0.33:8787/as/Claude%20Code/anthropic"}
    msg = hook.session_start({}, env=lan, check=lambda url: False)["systemMessage"]
    assert "computer at 192.168.0.33" in msg and "join --undo" in msg
    for env in ({}, {"ANTHROPIC_BASE_URL": "https://api.anthropic.com"}):
        assert hook.session_start({}, env=env, check=lambda url: False) is None


def test_the_hook_answers_session_start_without_checking_any_tool(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:1/anthropic")  # nothing listens on port 1
    out = io.StringIO()
    code = hook.main(io.StringIO(json.dumps({"hook_event_name": "SessionStart", "source": "startup"})), out)
    assert code == 0 and "isn't answering" in json.loads(out.getvalue())["systemMessage"]


def test_setup_adds_the_session_start_hook_once_and_undo_takes_it_out(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    settings = home / ".claude" / "settings.json"
    mine = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo hi"}]}]}}
    settings.write_text(json.dumps(mine))
    for _ in range(2):
        wire.Wiring(home, tmp_path / "data", "http://127.0.0.1:8787").run(["claude-code"])
    starts = json.loads(settings.read_text())["hooks"]["SessionStart"]
    ours = [h for e in starts for h in e["hooks"] if h["command"].endswith(" hook")]
    assert len(ours) == 1 and ours[0]["timeout"] == 5
    wire.undo(tmp_path / "data")
    assert json.loads(settings.read_text())["hooks"]["SessionStart"] == mine["hooks"]["SessionStart"]
