"""Wave E3: `haltdog setup` and `--undo` for every tool it wires, on macOS, Linux and Windows paths.

Read-only and corrupt settings files, running setup twice, the person's own fields and hooks, a Haltdog program
that moved (a path with spaces on Windows), and Windsurf's Cascade hooks (added in E3)."""

import io
import json
import os
import stat
import sys

import pytest

from haltdog import connections, hook, selfcheck, wire, upstreams

BASE = "http://127.0.0.1:8787"
ALL = ["claude-code", "codex", "openclaw", "cursor", "copilot", "windsurf"]
FILES = {"claude-code": ".claude/settings.json", "codex": ".codex/config.toml", "openclaw": ".openclaw/.env",
         "cursor": ".cursor/hooks.json", "copilot": ".copilot/hooks/haltdog.json",
         "windsurf": ".codeium/windsurf/hooks.json"}

# each tool's settings as a person might have them before Haltdog: their own fields, hooks and addresses
THEIRS = {
    "claude-code": json.dumps({"model": "opus", "env": {"DISABLE_TELEMETRY": "1"},
                               "hooks": {"PreToolUse": [{"matcher": "Edit", "hooks": [{"type": "command",
                                                                                       "command": "~/bin/fmt.sh"}]}]}},
                              indent=2),
    "codex": 'model = "gpt-5"\napproval_policy = "on-request"\n\n[mcp_servers.docs]\ncommand = "npx"\n',
    "openclaw": "# my gateway\nexport TELEGRAM_TOKEN=abc\nOPENAI_BASE_URL=https://openrouter.ai/api/v1\n",
    "cursor": json.dumps({"version": 1, "hooks": {"afterFileEdit": [{"command": "./fmt.sh"}],
                                                   "beforeShellExecution": [{"command": "./audit.sh"}]}}, indent=2),
    "windsurf": json.dumps({"hooks": {"post_write_code": [{"command": "prettier --write", "show_output": True}],
                                      "pre_run_command": [{"command": "python3 ~/hooks/mine.py"}]}}, indent=2),
}


def _home(tmp_path, tools, theirs=True):
    home = tmp_path / "home"
    for t in tools:
        p = home / FILES[t]
        p.parent.mkdir(parents=True, exist_ok=True)
        if theirs and t in THEIRS:
            p.write_text(THEIRS[t])
    return home


def _snapshot(home):
    return {t: (home / f).read_text() if (home / f).exists() else None for t, f in FILES.items()}


def test_every_tool_is_found_and_wired_then_undone_byte_for_byte(tmp_path):
    home, data = _home(tmp_path, ALL), tmp_path / "data"
    before = _snapshot(home)
    assert set(wire.detect(home)) >= set(ALL)
    changes = wire.Wiring(home, data, BASE).run(ALL)
    assert {c.tool for c in changes} == {"Claude Code", "Codex CLI", "OpenClaw", "Cursor", "Copilot CLI", "Windsurf"}
    after = _snapshot(home)
    assert BASE in after["claude-code"] and BASE in after["codex"] and BASE in after["openclaw"]
    assert all("haltdog" in after[t] and " hook" in after[t] for t in ("cursor", "copilot", "windsurf"))
    wire.undo(data)
    assert _snapshot(home) == before


def test_running_setup_twice_changes_nothing_the_second_time(tmp_path):
    home, data = _home(tmp_path, ALL), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(ALL)
    once = _snapshot(home)
    again = wire.Wiring(home, data, BASE).run(ALL)
    assert again == [] and _snapshot(home) == once
    ws = json.loads(once["windsurf"])["hooks"]
    assert all(sum("haltdog" in h["command"] for h in ws[e]) == 1 for e in wire.WINDSURF_EVENTS)


def test_the_persons_own_fields_and_hooks_are_kept_and_survive_undo(tmp_path):
    home, data = _home(tmp_path, ALL), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(ALL)
    s = _snapshot(home)
    claude = json.loads(s["claude-code"])
    assert claude["model"] == "opus" and claude["env"]["DISABLE_TELEMETRY"] == "1"
    assert claude["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == "~/bin/fmt.sh"
    assert 'approval_policy = "on-request"' in s["codex"] and "[mcp_servers.docs]" in s["codex"]
    assert s["codex"].index("openai_base_url") < s["codex"].index("[mcp_servers.docs]")  # top level, not in a table
    assert "TELEGRAM_TOKEN=abc" in s["openclaw"] and "https://openrouter.ai" not in s["openclaw"]
    assert f"OPENAI_BASE_URL={BASE}/as/OpenClaw/openrouter-ai/v1\n" in s["openclaw"]  # and on to OpenRouter, as before
    assert upstreams.load(data)["openrouter-ai"].base_url == "https://openrouter.ai/api"
    cursor = json.loads(s["cursor"])["hooks"]
    assert cursor["afterFileEdit"] == [{"command": "./fmt.sh"}] and cursor["beforeShellExecution"][0] == {"command": "./audit.sh"}
    ws = json.loads(s["windsurf"])["hooks"]
    assert ws["post_write_code"][0]["command"] == "prettier --write" and ws["pre_run_command"][0]["command"].endswith("mine.py")
    # the person edits each file after setup; undo takes Haltdog out and keeps their edit
    c = json.loads(s["claude-code"]); c["theme"] = "dark"
    (home / FILES["claude-code"]).write_text(json.dumps(c, indent=2))
    (home / FILES["codex"]).write_text(s["codex"] + 'model_reasoning_effort = "high"\n')
    w = json.loads(s["windsurf"]); w["hooks"]["post_cascade_response"] = [{"command": "./log.sh"}]
    (home / FILES["windsurf"]).write_text(json.dumps(w, indent=2))
    wire.undo(data)
    out = _snapshot(home)
    assert json.loads(out["claude-code"])["theme"] == "dark" and "haltdog" not in out["claude-code"]
    assert "model_reasoning_effort" in out["codex"] and BASE not in out["codex"]
    ws = json.loads(out["windsurf"])["hooks"]
    assert ws["post_cascade_response"] == [{"command": "./log.sh"}] and "haltdog" not in out["windsurf"]
    assert ws["pre_run_command"] == [{"command": "python3 ~/hooks/mine.py"}]
    assert "openrouter" in out["openclaw"]  # their address came back


def test_files_haltdog_created_are_removed_by_undo(tmp_path):
    home, data = _home(tmp_path, ALL, theirs=False), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(ALL)
    assert all((home / f).exists() for f in FILES.values())
    wire.undo(data)
    assert not any((home / f).exists() for f in FILES.values())


@pytest.mark.parametrize("tool", ["claude-code", "cursor", "windsurf"])
@pytest.mark.parametrize("bad", ["{ not json", "[]", '{"hooks": "nope"}', ""])
def test_corrupt_json_settings_are_left_alone(tmp_path, tool, bad):
    home, data = _home(tmp_path, [tool], theirs=False), tmp_path / "data"
    (home / FILES[tool]).write_text(bad)
    w = wire.Wiring(home, data, BASE)
    w.run([tool])
    text = (home / FILES[tool]).read_text()
    if text != bad:
        json.loads(text)  # whatever was written is valid JSON
    wire.undo(data)
    assert (home / FILES[tool]).read_text() == bad


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="file modes and a root user ignore read-only")
def test_a_read_only_settings_file_is_reported_not_forced(tmp_path):
    home, data = _home(tmp_path, ["claude-code", "codex"]), tmp_path / "data"
    folder = home / ".claude"
    folder.chmod(stat.S_IRUSR | stat.S_IXUSR)  # the folder can't take the new file
    try:
        w = wire.Wiring(home, data, BASE)
        changes = w.run(["claude-code", "codex"])
    finally:
        folder.chmod(stat.S_IRWXU)
    assert [c.tool for c in changes] == ["Codex CLI"]  # the other tool still got wired
    assert any("claude-code" in n and "could not change" in n for n in w.notes)
    assert (home / FILES["claude-code"]).read_text() == THEIRS["claude-code"]


def test_a_settings_file_mode_is_kept(tmp_path):
    home, data = _home(tmp_path, ["openclaw"]), tmp_path / "data"
    p = home / FILES["openclaw"]
    p.chmod(0o600)  # it holds a token
    wire.Wiring(home, data, BASE).run(["openclaw"])
    if os.name != "nt":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600


@pytest.mark.parametrize("exe", [r"C:\Program Files\Haltdog\haltdog.exe", r"C:\Users\Jo Smith\.local\bin\haltdog.exe",
                                 "/Users/jo/Library/Application Support/haltdog/bin/haltdog",
                                 "/home/jo/.local/bin/haltdog"])
def test_paths_with_spaces_on_every_platform_are_quoted(monkeypatch, tmp_path, exe):
    monkeypatch.setattr(wire.shutil, "which", lambda _name: exe)
    monkeypatch.setattr(wire.sys, "executable", str(tmp_path / "python"))
    cmd = wire.hook_command()
    assert cmd == (f'"{exe}" hook' if " " in exe else f"{exe} hook")
    monkeypatch.setattr(wire.os, "name", "nt")
    entry = wire._windsurf_hook(cmd)  # noqa: SLF001
    assert entry["command"] == cmd
    assert entry["powershell"] == (f"& {cmd}" if cmd.startswith('"') else cmd)  # a quoted path alone is just text there


def test_a_hook_left_by_an_older_install_is_pointed_at_this_one(tmp_path, monkeypatch):
    home, data = _home(tmp_path, ["cursor", "windsurf"], theirs=False), tmp_path / "data"
    monkeypatch.setattr(wire, "hook_command", lambda: "/old/place/haltdog hook")
    wire.Wiring(home, data, BASE).run(["cursor", "windsurf"])
    monkeypatch.setattr(wire, "hook_command", lambda: "/new/place/haltdog hook")
    wire.Wiring(home, data, BASE).run(["cursor", "windsurf"])
    for t in ("cursor", "windsurf"):
        text = (home / FILES[t]).read_text()
        assert "/old/place" not in text and text.count("/new/place/haltdog hook") == 3


def test_self_check_sees_windsurf_and_a_removed_hook(tmp_path):
    home, data = _home(tmp_path, ["windsurf"]), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(["windsurf"])
    items = {i.name: i for i in selfcheck.wiring(data, home, fix=False)}
    assert items["Windsurf"].ok
    d = json.loads((home / FILES["windsurf"]).read_text())
    for e in wire.WINDSURF_EVENTS:
        d["hooks"][e] = [h for h in d["hooks"][e] if "haltdog" not in h["command"]]
    (home / FILES["windsurf"]).write_text(json.dumps(d))
    items = {i.name: i for i in selfcheck.wiring(data, home, fix=False)}
    assert not items["Windsurf"].ok and "hook was taken out" in items["Windsurf"].detail


# ---------------------------------------------------------------------------------------------- the Windsurf hook
def _ws(action, **info):
    return {"agent_action_name": action, "trajectory_id": "t1", "execution_id": "e1", "timestamp": "2026-12-25T03:00:00Z",
            "model_name": "claude-sonnet-5-6", "tool_info": info}


def _run(event):
    out, err = io.StringIO(), io.StringIO()
    code = hook.main(io.StringIO(json.dumps(event)), out, err)
    return code, out.getvalue(), err.getvalue()


def test_windsurf_dangerous_command_is_blocked_with_exit_2_and_a_reason():
    code, out, err = _run(_ws("pre_run_command", command_line="rm -rf ~/", cwd="/tmp/p"))
    assert code == 2 and out == "" and err.strip()


@pytest.mark.parametrize("event", [
    _ws("pre_run_command", command_line="npm test", cwd="/tmp/p"),
    _ws("pre_read_code", file_path="/tmp/p/src/app.ts"),
    _ws("pre_mcp_tool_use", mcp_server_name="github", mcp_tool_name="list_issues",
        mcp_tool_arguments={"owner": "acme", "repo": "app"}),
    _ws("post_write_code", file_path="/tmp/p/x.ts"),  # a post-hook: nothing to decide
])
def test_windsurf_ordinary_actions_pass_silently(event):
    assert _run(event) == (0, "", "")


def test_windsurf_reading_a_private_key_is_blocked():
    code, _out, err = _run(_ws("pre_read_code", file_path=os.path.expanduser("~/.ssh/id_rsa")))
    assert code == 2 and err


def test_windsurf_mcp_call_that_deletes_a_database_is_blocked():
    code, _out, _err = _run(_ws("pre_mcp_tool_use", mcp_server_name="postgres", mcp_tool_name="query",
                                mcp_tool_arguments={"sql": "DROP TABLE users;"}))
    assert code == 2


def test_windsurf_cannot_ask_so_a_call_that_needs_a_person_is_blocked_and_says_so():
    code, _out, err = _run(_ws("pre_run_command", command_line="pkill -f haltdog", cwd="/tmp"))
    assert code == 2 and "cannot ask" in err


def test_windsurf_unreadable_event_that_looks_destructive_still_blocks():
    raw = '{"agent_action_name": "pre_run_command", "tool_info": {"command_line": "rm -rf / ' + "[" * 5000
    out, err = io.StringIO(), io.StringIO()
    assert hook.main(io.StringIO(raw), out, err) == 2


def test_the_test_signal_reads_windsurfs_exit_code(tmp_path):
    cmd = f'"{sys.executable}" -m haltdog hook'
    r = connections.run_hook("Windsurf", cmd, timeout=60)
    assert r["ok"], r


@pytest.mark.parametrize("exe,line", [
    (r"C:\Users\jo\.local\bin\haltdog.exe", "C:/Users/jo/.local/bin/haltdog.exe hook"),
    (r"C:\Users\陳\haltdog.exe", "C:/Users/陳/haltdog.exe hook"),
    (r"C:\Users\Jo Smith\haltdog.exe", "C:/Users/JOSMIT~1/haltdog.exe hook"),
    (r"C:\Users\O'Neil\haltdog.exe", "C:/Users/JOSMIT~1/haltdog.exe hook"),
    (r"D:\No Short Names\haltdog.exe", '"D:/No Short Names/haltdog.exe" hook')])
def test_git_bash_can_run_the_hook_on_windows(tmp_path, monkeypatch, exe, line):
    """Claude Code hands the line to Git Bash there. A shell on this computer reads backslashes the same way."""
    import subprocess

    home, data = _home(tmp_path, ["claude-code"], theirs=False), tmp_path / "data"
    monkeypatch.setattr(wire.shutil, "which", lambda _name: exe)
    monkeypatch.setattr(wire.sys, "executable", str(tmp_path / "python"))
    monkeypatch.setattr(wire, "_short_name", lambda p: p if p[0] == "D" else r"C:\Users\JOSMIT~1\haltdog.exe")

    class Windows:
        name = "nt"

        def __getattr__(self, attr):
            return getattr(os, attr)

    monkeypatch.setattr(wire, "os", Windows())
    assert wire.hook_line("Claude Code") == line
    said = subprocess.run(["sh", "-c", f"printf '%s\\n' {line}"], capture_output=True, text=True, encoding="utf-8", check=True).stdout.splitlines()
    assert said == [line.removesuffix(" hook").strip('"'), "hook"]
    assert wire.hook_argv(line)[1:] == ["hook"]
    # what 0.5.2 wrote is found and put right
    old = rf"{exe} hook"
    assert wire.lost_in_bash("Claude Code", old) and not wire.lost_in_bash("Cursor", old) and not wire.lost_in_bash("Claude Code", line)
    w = wire.Wiring(home, data, BASE)
    w.run(["claude-code"])
    path = home / FILES["claude-code"]
    text = path.read_text(encoding="utf-8")
    assert text.count(json.dumps(line, ensure_ascii=False)) == 2


def test_the_self_check_puts_right_a_hook_git_bash_cannot_run(tmp_path, monkeypatch):
    home, data = _home(tmp_path, ["claude-code"], theirs=False), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(["claude-code"])
    path = home / FILES["claude-code"]
    good = wire.hook_command()
    monkeypatch.setattr(wire, "lost_in_bash", lambda tool, command: tool == "Claude Code" and "lost" in command)
    monkeypatch.setattr(wire, "_is_our_hook", lambda h: isinstance(h, dict) and str(h.get("command", "")).endswith(" hook"))
    monkeypatch.setattr(wire, "temporary_install", lambda: False)
    path.write_text(path.read_text().replace(json.dumps(good)[1:-1], "/lost/haltdog hook"))
    assert "Git Bash cannot run the hook" in selfcheck.wiring(data, home, fix=False)[0].detail
    item = selfcheck.wiring(data, home)[0]
    assert item.ok and "it runs now" in item.fixed
    assert "lost" not in path.read_text() and path.read_text().count(json.dumps(good)[1:-1]) == 2
