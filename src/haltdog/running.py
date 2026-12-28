"""Which AI agents run on this computer now, and how many: read from the process list, nothing is started or changed.

An app counts once, however many helper processes it has (Electron starts one for each window and more); a command line
agent counts once for each session. What was typed after a command can hold a key, so it is only looked at here: names
and numbers leave this file, never a command line."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import PureWindowsPath
from typing import Any, NamedTuple


class Proc(NamedTuple):
    pid: int
    parent: int
    exe: str  # the program's path, or its name where the system gives no more
    args: str


# macOS app bundle or Windows/Linux program -> what a person calls it
APPS = {"Claude": "Claude app", "ChatGPT": "ChatGPT app", "Cursor": "Cursor", "Windsurf": "Windsurf",
        "WorkBuddy": "WorkBuddy", "CodeBuddy": "CodeBuddy", "Grok Bot": "Grok Bot", "Perplexity": "Perplexity",
        "Goose": "Goose", "AingDesk": "AingDesk", "Enconvo": "Enconvo", "LM Studio": "LM Studio"}
COMMANDS = {"claude": "Claude Code", "codex": "Codex CLI", "openclaw": "OpenClaw", "openclaw-gateway": "OpenClaw",
            "cursor-agent": "Cursor CLI", "copilot": "Copilot CLI", "codebuddy": "CodeBuddy CLI", "gemini": "Gemini CLI",
            "qwen": "Qwen Code", "opencode": "OpenCode", "goose": "Goose CLI", "aider": "Aider", "hermes": "Hermes Agent",
            "cagent": "Docker Agent (cagent)", "ollama": "Ollama"}
MODEL_SERVERS = {"Ollama", "LM Studio"}  # they serve models; the agents are the others
# run by an interpreter: the package in the script's path says which
_SCRIPTS = (("@anthropic-ai/claude-code/", "Claude Code"), ("@openai/codex/", "Codex CLI"), ("/openclaw/", "OpenClaw"),
            ("@google/gemini-cli/", "Gemini CLI"), ("@qwen-code/qwen-code/", "Qwen Code"), ("/opencode-ai/", "OpenCode"),
            ("@github/copilot/", "Copilot CLI"), ("@tencent-ai/codebuddy-code/", "CodeBuddy CLI"))
_INTERPRETER = re.compile(r"^(node|bun|deno|python[\d.]*|uv|pipx)$", re.I)
_BUNDLE = re.compile(r"/([^/]+)\.app/Contents/MacOS/[^/]+$")


def _base(path: str) -> str:
    name = PureWindowsPath(path).name  # understands / and \ both
    return name[:-4] if name.lower().endswith(".exe") else name


def name_of(p: Proc) -> str:
    """The agent this process is, or "" (another program, or a helper of an app)."""
    if re.search(r"(^|\s)--type=", p.args):
        return ""  # an Electron app's renderer, GPU or utility process
    bundle = _BUNDLE.search(p.exe)
    if bundle and bundle[1] in APPS:
        return APPS[bundle[1]]
    base = _base(p.exe)
    if "\\" in p.exe:
        low = p.exe.lower()
        if base.lower() == "claude" and ("\\anthropicclaude\\" in low or "\\windowsapps\\" in low):
            return APPS["Claude"]
        app = next((a for a in APPS if a.lower() == base.lower() and a != "Claude"), None)
        if app and app.lower() not in COMMANDS:
            return APPS[app]
    first = _base(p.args.split(" ", 1)[0]) if p.args else ""
    if _INTERPRETER.match(base):
        words = p.args.replace("\\", "/").split()
        script = next((w for w in words[1:4] if not w.startswith("-")), "")
        for part, name in _SCRIPTS:
            if part in script:
                return name
        return COMMANDS.get(_base(script), "") if "/" in script else COMMANDS.get(first, "")
    if bundle and base != "claude":  # the Claude app keeps the claude it runs in a bundle of its own
        return ""
    return COMMANDS.get(base.lower() if "\\" in p.exe else base) or COMMANDS.get(first, "")


def count(procs: list[Proc]) -> dict[str, int]:
    named = {p.pid: name_of(p) for p in procs}
    apps = set(APPS.values())
    out: dict[str, int] = {}
    for p in procs:
        name = named[p.pid]
        if not name or named.get(p.parent) == name:  # the launcher and the program it starts are one
            continue
        out[name] = 1 if name in apps or name in MODEL_SERVERS else out.get(name, 0) + 1
    return out


def _out(cmd: list[str]) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout.decode("utf-8", "replace")


def parse_ps(comm: str, args: str) -> list[Proc]:
    """Two listings, because a program's path can hold spaces: `pid ppid comm` and `pid args`."""
    typed = {}
    for line in args.splitlines():
        pid, _, rest = line.strip().partition(" ")
        if pid.isdigit():
            typed[int(pid)] = rest.strip()
    out = []
    for line in comm.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            out.append(Proc(int(parts[0]), int(parts[1]), parts[2].strip(), typed.get(int(parts[0]), "")))
    return out


def parse_windows(text: str) -> list[Proc]:
    try:
        rows = json.loads(text)
    except ValueError:
        return []
    rows = rows if isinstance(rows, list) else [rows]
    return [Proc(int(r.get("ProcessId") or 0), int(r.get("ParentProcessId") or 0),
                 str(r.get("ExecutablePath") or r.get("Name") or ""), str(r.get("CommandLine") or ""))
            for r in rows if isinstance(r, dict)]


def processes() -> list[Proc]:
    if os.name == "nt":
        return parse_windows(_out(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                                   "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-CimInstance Win32_Process | Select-Object "
                                   "ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress"]))
    return parse_ps(_out(["ps", "-axo", "pid=,ppid=,comm="]), _out(["ps", "-axo", "pid=,args="]))


def running() -> dict[str, Any]:
    """{"agents": how many, "tools": [{"name", "count"}]}, the most first."""
    found = count(processes())
    tools = [{"name": n, "count": c} for n, c in sorted(found.items(), key=lambda x: (-x[1], x[0]))]
    return {"agents": sum(t["count"] for t in tools if t["name"] not in MODEL_SERVERS), "tools": tools}
