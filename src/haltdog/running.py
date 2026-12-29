"""Which AI agents run on this computer now, and how many: read from the process list, nothing is started or changed.

An app counts once, however many helper processes it has (Electron starts one for each window and more); a command line
agent counts once for each session. What was typed after a command can hold a key, so it is only looked at here: names
and numbers leave this file, never a command line."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path, PureWindowsPath
from typing import Any, NamedTuple


class Proc(NamedTuple):
    pid: int
    parent: int
    exe: str  # the program's path, or its name where the system gives no more
    args: str
    since_ms: int = 0  # when it started; 0: not known


# macOS app bundle or Windows/Linux program -> what a person calls it
APPS = {"Claude": "Claude app", "ChatGPT": "ChatGPT app", "Cursor": "Cursor", "Windsurf": "Windsurf",
        "WorkBuddy": "WorkBuddy", "CodeBuddy": "CodeBuddy", "CodeBuddy CN": "CodeBuddy", "Grok Bot": "Grok Bot",
        "Perplexity": "Perplexity", "Goose": "Goose", "AingDesk": "AingDesk", "Enconvo": "Enconvo", "LM Studio": "LM Studio"}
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


def oldest(procs: list[Proc]) -> dict[str, int]:
    """When the longest-running one of each agent started. Nothing heard from an agent since then is worth a word."""
    out: dict[str, int] = {}
    for p in procs:
        name = name_of(p) if p.since_ms else ""
        if name:
            out[name] = min(out.get(name, p.since_ms), p.since_ms)
    return out


def direct(procs: list[Proc]) -> dict[str, int]:
    """Claude Code sessions whose own environment sends their model calls straight to Anthropic: that wins over the
    address setup wrote in its settings. The Claude desktop app starts every session this way."""
    named = {p.pid: name_of(p) for p in procs}
    n = 0
    for p in [p for p in procs if named[p.pid] == "Claude Code" and named.get(p.parent) != "Claude Code"][:40]:
        env = _environment(p.pid)
        n += bool(re.search(r"(?:^|[\s\0])ANTHROPIC_BASE_URL=https://api\.anthropic\.com/?(?=[\s\0]|$)", env))
    return {"Claude Code": n} if n else {}


def _out(cmd: list[str], encoding: str = "utf-8") -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout.decode(encoding, "replace")


def _age(etime: str) -> int | None:
    """Seconds in ps's [[dd-]hh:]mm:ss."""
    m = re.fullmatch(r"(?:(?:(\d+)-)?(\d+):)?(\d+):(\d+)", etime.strip())
    return None if m is None else int(m[1] or 0) * 86_400 + int(m[2] or 0) * 3600 + int(m[3]) * 60 + int(m[4])


def parse_ps(comm: str, args: str, etime: str = "") -> list[Proc]:
    """Three listings, because a program's path can hold spaces: `pid ppid comm`, `pid args` and `pid etime`."""
    now, started = int(time.time() * 1000), {}
    for line in etime.splitlines():
        pid, _, rest = line.strip().partition(" ")
        age = _age(rest)
        if pid.isdigit() and age is not None:
            started[int(pid)] = now - age * 1000
    typed = {}
    for line in args.splitlines():
        pid, _, rest = line.strip().partition(" ")
        if pid.isdigit():
            typed[int(pid)] = rest.strip()
    out = []
    for line in comm.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            out.append(Proc(int(parts[0]), int(parts[1]), parts[2].strip(), typed.get(int(parts[0]), ""),
                            started.get(int(parts[0]), 0)))
    return out


def parse_windows(text: str) -> list[Proc]:
    try:
        rows = json.loads(text)
    except ValueError:
        return []
    rows = rows if isinstance(rows, list) else [rows]
    return [Proc(int(r.get("ProcessId") or 0), int(r.get("ParentProcessId") or 0),
                 str(r.get("ExecutablePath") or r.get("Name") or ""), str(r.get("CommandLine") or ""), int(r.get("Started") or 0))
            for r in rows if isinstance(r, dict)]


def processes() -> list[Proc]:
    if os.name == "nt":
        return parse_windows(_out(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                                   "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-CimInstance Win32_Process | Select-Object "
                                   "ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,@{n='Started';e={"
                                   "([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds()}} | ConvertTo-Json -Compress"]))
    return parse_ps(_out(["ps", "-axo", "pid=,ppid=,comm="]), _out(["ps", "-axo", "pid=,args="]),
                    _out(["ps", "-axo", "pid=,etime="]))


def running() -> dict[str, Any]:
    """{"agents": how many, "tools": [{"name", "count"}], the most first, "since": {name: when it started, ms},
    "direct": {name: how many send their model calls past Haltdog}}."""
    procs = processes()
    found = count(procs)
    tools = [{"name": n, "count": c} for n, c in sorted(found.items(), key=lambda x: (-x[1], x[0]))]
    return {"agents": sum(t["count"] for t in tools if t["name"] not in MODEL_SERVERS), "tools": tools, "since": oldest(procs), "direct": direct(procs),
            "boxes": boxes()}


# ---------------------------------------------------------------- where agents that run now keep their settings
def folders(variables: list[str]) -> dict[str, set[str]]:
    """The folders that ``variables`` (CLAUDE_CONFIG_DIR and the like) name for the agents running now. Their other
    variables hold keys: only these are taken out, nothing is kept."""
    out: dict[str, set[str]] = {}
    wanted = [p for p in processes() if name_of(p)][:200]
    for p in wanted:
        for var, value in _named(_environment(p.pid), variables).items():
            out.setdefault(var, set()).add(value)
    return out


def _named(env: str, variables: list[str]) -> dict[str, str]:
    """``env``: NAME=value pieces with a NUL (Linux) or a space (macOS) between them."""
    out = {}
    for var in variables:
        stop = r"\0" if "\0" in env else r"\s[A-Za-z_]\w*="
        m = re.search(rf"(?:^|[\s\0]){var}=(/.*?)(?={stop}|$)", env, re.S)
        if m and len(m[1]) < 1000:
            out[var] = m[1].strip()
    return out


def _environment(pid: int) -> str:
    if sys.platform.startswith("linux"):
        with contextlib.suppress(OSError):
            return Path(f"/proc/{pid}/environ").read_text(encoding="utf-8", errors="replace") + "\0"
        return ""
    return _out(["ps", "eww", "-o", "command=", "-p", str(pid)]) if sys.platform == "darwin" else ""


# ---------------------------------------------------------------- containers and WSL: listed, never entered
_AI_IMAGE = re.compile(r"openclaw|claude|codex|ollama|open-webui|hermes|n8n|dify|langflow|flowise|autogen|crewai|cagent|"
                       r"openhands|agent|vllm|litellm|haltdog", re.I)


def boxes() -> list[dict[str, Any]]:
    """AI containers that run in Docker here, and the Linux systems in WSL. Read from their own lists: nothing is
    started in one, no file in it is opened, and setup changes nothing there."""
    out: list[dict[str, Any]] = []
    docker = shutil.which("docker") or next((p for p in ("/usr/local/bin/docker", "/opt/homebrew/bin/docker",
                                                         str(Path.home() / ".docker/bin/docker")) if Path(p).exists()), "")
    if docker:
        for line in _out([docker, "ps", "--no-trunc", "--format", "{{.Names}}\t{{.Image}}"]).splitlines():
            name, _, image = line.partition("\t")
            if _AI_IMAGE.search(image) or _AI_IMAGE.search(name):
                out.append({"kind": "docker", "name": name[:80], "image": image.split("@")[0][:120], "running": True})
    if os.name == "nt":
        out += parse_wsl(_out(["wsl.exe", "-l", "-v"], "utf-16-le"))
    return out[:50]


def parse_wsl(text: str) -> list[dict[str, Any]]:
    out = []
    for line in text.replace("\ufeff", "").splitlines()[1:]:
        parts = line.replace("*", " ").split()
        if len(parts) >= 3 and parts[-1].isdigit() and not parts[0].startswith("docker-desktop"):
            out.append({"kind": "wsl", "name": " ".join(parts[:-2])[:80], "image": "", "running": parts[-2] == "Running"})
    return out
