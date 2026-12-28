"""Gemini CLI, Qwen Code and Codex: their hooks' formats, and the first two connected by setup when they are signed in
with an account and their model calls can't be sent through Haltdog. Tried with the real Gemini CLI 0.74.1 and Qwen
Code 0.33.1 and a stand-in model."""

import io
import json
import sys

import pytest

from haltdog import adapt, connections, discover, hook, selfcheck, wire

BASE = "http://127.0.0.1:8787"
GEMINI = {"hook_event_name": "BeforeTool", "tool_name": "run_shell_command", "cwd": "/tmp", "session_id": "s"}
CODEX = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "turn_id": "1", "model": "gpt", "session_id": "s"}


def _call(event, command):
    return hook.decide({**event, "tool_input": {"command": command}})


def test_gemini_cli_reads_a_decision_and_a_reason():
    out = _call(GEMINI, "rm -rf ~/")
    assert out["decision"] == "deny" and "Recursive delete" in out["reason"] and set(out) == {"decision", "reason"}
    assert _call(GEMINI, "ls -la") is None
    assert hook.decide({**GEMINI, "hook_event_name": "AfterTool", "tool_input": {"command": "rm -rf ~/"}}) is None


@pytest.mark.parametrize("event,name", [(GEMINI, "Gemini CLI"), (CODEX, "Codex")])
def test_a_tool_whose_hook_cannot_ask_blocks_what_needs_a_person(event, name):
    out = _call(event, "cat ~/.aws/credentials")
    out = out.get("hookSpecificOutput", {"permissionDecision": out.get("decision"), "permissionDecisionReason": out.get("reason")})
    assert out["permissionDecision"] == "deny"
    assert f"{name} cannot ask for approval in a hook" in out["permissionDecisionReason"]
    assert "Allow it only if you meant it" not in out["permissionDecisionReason"]


def test_claude_code_is_still_asked():
    out = _call({"hook_event_name": "PreToolUse", "tool_name": "Bash"}, "cat ~/.aws/credentials")
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"


@pytest.mark.parametrize("encoding", ["cp950", "cp1252", "ascii", "utf-8"])
@pytest.mark.parametrize("folder", ["桌面", "café", "🐕", "x"])
@pytest.mark.parametrize("sent", ["utf-8", "utf-8-sig", "utf-16"])
def test_the_event_is_read_whatever_the_computers_code_page(encoding, folder, sent):
    """On Windows Python reads stdin in the old code page; one letter outside it made the whole event unreadable, and an
    unreadable event passes."""
    event = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": f"cd ~/{folder}; rm -rf ~/"}},
                       ensure_ascii=False)
    out = io.StringIO()
    assert hook.main(io.TextIOWrapper(io.BytesIO(event.encode(sent)), encoding=encoding), out) == 0
    assert json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.fixture
def home(tmp_path, monkeypatch):
    program = tmp_path / "bin" / "haltdog"
    program.parent.mkdir()
    program.write_text(f"#!/bin/sh\nexec {sys.executable} -m haltdog \"$@\"\n")
    program.chmod(0o755)
    monkeypatch.setattr(wire, "hook_command", lambda: f"{program} hook")
    monkeypatch.setattr(wire, "is_this_install", lambda argv: argv[:1] == [str(program)])
    monkeypatch.setattr(wire, "temporary_install", lambda: False)
    return tmp_path


def _tool(home, folder, settings):
    path = home / folder / "settings.json"
    path.parent.mkdir()
    path.write_text(json.dumps(settings, indent=2) + "\n")
    return path


def test_setup_checks_their_commands_and_undo_puts_the_files_back(home):
    data = home / "data"
    gemini = _tool(home, ".gemini", {"security": {"auth": {"selectedType": "oauth-personal"}}, "hooks": {"BeforeTool": [{"hooks": [{"type": "command", "command": "mine"}]}]}})
    qwen = _tool(home, ".qwen", {"model": {"name": "m"}})
    before = gemini.read_text(), qwen.read_text()
    changes = wire.Wiring(home, data, BASE).run()
    assert [c.tool for c in changes] == ["Gemini CLI", "Qwen Code"]
    ours = json.loads(gemini.read_text())["hooks"]["BeforeTool"]
    assert ours[0]["hooks"][0]["command"] == "mine" and ours[1]["hooks"][0]["timeout"] == 10_000  # milliseconds there
    assert json.loads(qwen.read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] == 10  # seconds there
    assert wire.Wiring(home, data, BASE).run() == []  # once
    assert connections.verify(data, home, ["Gemini CLI", "Qwen Code"]) == {}  # the test signal runs both hooks
    cov = selfcheck.coverage(data, home)["columns"]
    assert [c["tool"] for c in cov["commands_only"]] == ["Gemini CLI", "Qwen Code"]
    assert [(c["tool"], c["what"]) for c in cov["not_protected"]] == [("Gemini CLI", "Gemini CLI's model calls"), ("Qwen Code", "Qwen Code's model calls")]
    wire.undo(data)
    assert (gemini.read_text(), qwen.read_text()) == before


def test_the_persons_later_changes_stay_when_it_is_undone(home):
    data = home / "data"
    qwen = _tool(home, ".qwen", {"modelProviders": {"openai": [{"id": "q", "baseUrl": "https://dashscope.aliyuncs.com/compatible-mode/v1"}]}})
    wire.Wiring(home, data, BASE).run()
    assert adapt.Adapter(data, home, BASE, model=lambda: None).connect("Qwen Code")["state"] == "waiting"
    now = json.loads(qwen.read_text())
    assert now["modelProviders"]["openai"][0]["baseUrl"].startswith(BASE) and "PreToolUse" in now["hooks"]
    cov = selfcheck.coverage(data, home)["columns"]
    assert [c["tool"] for c in cov["through_proxy"]] == ["Qwen Code"] == [c["tool"] for c in cov["commands_only"]]
    assert cov["not_protected"] == []
    now["mine"] = 1
    qwen.write_text(json.dumps(now))
    wire.undo(data)
    assert json.loads(qwen.read_text()) == {"modelProviders": {"openai": [{"id": "q", "baseUrl": "https://dashscope.aliyuncs.com/compatible-mode/v1"}]}, "mine": 1}


def test_when_its_calls_fail_the_address_goes_and_the_hook_stays(home):
    data = home / "data"
    qwen = _tool(home, ".qwen", {"modelProviders": {"openai": [{"id": "q", "baseUrl": "https://dashscope.aliyuncs.com/compatible-mode/v1"}]}})
    wire.Wiring(home, data, BASE).run()
    adapt.Adapter(data, home, BASE, model=lambda: None).connect("Qwen Code")
    assert adapt.put_back(data, "Qwen Code", "failed")
    now = json.loads(qwen.read_text())
    assert now["modelProviders"]["openai"][0]["baseUrl"].startswith("https://dashscope") and "PreToolUse" in now["hooks"]
    assert all(i.ok for i in selfcheck.wiring(data, home, fix=False))


def test_a_folder_another_program_made_is_left_alone(home):
    (home / ".gemini" / "antigravity").mkdir(parents=True)
    assert wire.detect(home) == [] and wire.Wiring(home, home / "data", BASE).run() == []


def test_one_installed_after_setup_is_found(home):
    (home / ".claude").mkdir()
    data = home / "data"
    wire.Wiring(home, data, BASE).run(["claude-code"])
    _tool(home, ".gemini", {})
    assert "connected it by itself" in discover.connect(data, home, BASE)["Gemini CLI"]
