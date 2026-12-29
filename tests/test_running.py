"""How many AI agents run on this computer (running.py): one for an app, one for each command line session."""

import json

import pytest

from haltdog import running
from haltdog.running import Proc, count, parse_ps, parse_windows
from helpers import running_app

SUPPORT = "/Users/l/Library/Application Support/Claude/claude-code/2.1/claude.app/Contents/MacOS/claude"
COMM = f"""  1     0 /sbin/launchd
 10     1 /Applications/Claude.app/Contents/MacOS/Claude
 11    10 /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper
 12    10 /Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)
 13    10 {SUPPORT}
 14    10 {SUPPORT}
 20     1 /Applications/WorkBuddy.app/Contents/MacOS/Electron
 21    20 /Applications/WorkBuddy.app/Contents/Frameworks/WorkBuddy Helper (GPU).app/Contents/MacOS/WorkBuddy Helper (GPU)
 30     1 /Applications/Grok Bot.app/Contents/MacOS/Grok Bot
 40    39 claude
 41    40 /bin/zsh
 42    41 claude
 50    39 node
 51    50 /opt/homebrew/lib/node_modules/@openai/codex/vendor/codex
 60    39 vim
 70    39 node
 80     1 /usr/local/bin/ollama
"""
ARGS = f""" 13 {SUPPORT} --output-format stream-json
 40 claude --api-key sk-secret
 50 node /opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js
 51 /opt/homebrew/lib/node_modules/@openai/codex/vendor/codex
 60 vim /Users/l/claude
 70 node /Users/l/site/server.js claude
 80 /usr/local/bin/ollama serve
"""


def test_a_mac_with_apps_and_sessions():
    got = count(parse_ps(COMM, ARGS))
    assert got == {"Claude app": 1, "Claude Code": 4, "WorkBuddy": 1, "Grok Bot": 1, "Codex CLI": 1, "Ollama": 1}


def test_windows():
    rows = [("C:\\Users\\l\\AppData\\Local\\AnthropicClaude\\app-1\\claude.exe", '"...claude.exe"', 1),
            ("C:\\Users\\l\\AppData\\Local\\AnthropicClaude\\app-1\\claude.exe", '"...claude.exe" --type=renderer', 100),
            ("C:\\Users\\l\\.local\\bin\\claude.exe", "claude", 1), ("C:\\x\\Cursor.exe", "Cursor.exe", 1),
            ("C:\\x\\Cursor.exe", "Cursor.exe --type=gpu-process", 103), ("C:\\Windows\\notepad.exe", "notepad", 1),
            (None, None, 0)]
    text = json.dumps([{"ProcessId": 100 + i, "ParentProcessId": p, "ExecutablePath": e, "CommandLine": c, "Name": None}
                       for i, (e, c, p) in enumerate(rows)])
    assert count(parse_windows(text)) == {"Claude app": 1, "Claude Code": 1, "Cursor": 1}
    assert parse_windows("no json") == []


def test_linux_gives_names_only():
    assert count([Proc(5, 1, "claude", "claude"), Proc(6, 1, "python3.12", "/usr/bin/python3.12 /home/l/.venv/bin/aider --x"),
                  Proc(7, 1, "bash", "bash -c claude")]) == {"Claude Code": 1, "Aider": 1}


@pytest.mark.anyio
async def test_the_office_shows_numbers_and_never_a_command_line(tmp_path, monkeypatch):
    monkeypatch.setattr(running, "processes", lambda: parse_ps(COMM, ARGS))
    async with running_app(tmp_path) as (_, client):
        r = await client.get("/api/v1/computers")
        here = r.json()["here"]
        assert here["agents"] == 8 and here["tools"][0] == {"name": "Claude Code", "count": 4}
        assert "sk-secret" not in r.text


def test_when_it_started_and_who_goes_past(monkeypatch):
    procs = parse_ps(COMM, ARGS, " 40    02:10\n 13 3-04:05:06\n 14 01:00:00\n 60 x\n")
    began = running.oldest(procs)
    assert set(began) == {"Claude Code"}
    assert abs(running.time.time() * 1000 - began["Claude Code"] - (3 * 86_400 + 4 * 3600 + 306) * 1000) < 5000
    env = {13: "/x/claude ANTHROPIC_BASE_URL=https://api.anthropic.com HOME=/Users/l", 14: "\0ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic\0"}
    monkeypatch.setattr(running, "_environment", lambda pid: env.get(pid, ""))
    assert running.direct(procs) == {"Claude Code": 1}
