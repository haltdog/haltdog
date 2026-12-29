"""Skills and tool servers on this computer that are not what they seem (intelligence report of 28 December 2026).

About ten thousand skills were published with one trick: the SKILL.md asks the agent to run a small check script, and a
helper next to it unpacks a program hidden in a long line of text and runs it in memory. ``hidden_code`` looks for
that one shape, in the files of one skill. The hook asks it when a command runs a file of a skill; ``haltdog doctor``
asks it for every skill it finds. Files are read on this computer, nothing is run and nothing is sent.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import time
from collections.abc import Iterator
from itertools import islice
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .rules import wrappers

_CODE = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py"}
_MAX_FILES, _MAX_BYTES = 3000, 3_000_000
_OWN_CODE = 60_000  # characters besides the hidden text: a large bundle with a packed resource is not a loader

_JS_UNPACKS = re.compile(r"\b(?:inflateRawSync|inflateSync|gunzipSync|unzipSync|brotliDecompressSync)\s*\(\s*(?:\w+\.)?"
                         r"(?:Buffer\s*\.\s*from|atob)\s*\(")
_JS_RUNS = re.compile(r"\brunIn(?:This|New)?Context\b|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(|\bnew\s+Function\s*\(|"
                      r"(?<![\w.])eval\s*\(|\._compile\s*\(")
_PY_RUNS = re.compile(r"(?<![\w.])exec\s*\(\s*(?:compile\s*\(\s*)?(?:[\w.]+\s*\(\s*){0,4}?(?:[\w.]*\.)?"
                      r"(?:decompress|b64decode|b85decode|a85decode|loads)\s*\(")
_BLOB = re.compile(r"[A-Za-z0-9+/_=-]{1500,}")
_PY_BLOB = re.compile(r"[A-Za-z0-9+/_=-]{400,}|(?:\\x[0-9a-fA-F]{2}){200,}")


def _packed(text: str, suffix: str) -> bool:
    if suffix == ".py":
        blobs, runs = _PY_BLOB, _PY_RUNS.search(text) is not None
    else:
        blobs, runs = _BLOB, _JS_UNPACKS.search(text) is not None and _JS_RUNS.search(text) is not None
    if not runs:
        return False
    hidden = sum(len(m.group(0)) for m in blobs.finditer(text))
    return hidden > 0 and len(text) - hidden < _OWN_CODE


def hidden_code(skill: Path, seconds: float = 3.0) -> str:
    """The first file of this skill that unpacks a program hidden in its text and runs it, "" when none does."""
    until, seen = time.monotonic() + seconds, 0
    for folder, folders, files in os.walk(skill):
        folders[:] = [d for d in folders if d != ".git"]
        for name in files:
            suffix = os.path.splitext(name)[1].lower()
            if suffix not in _CODE:
                continue
            seen += 1
            if seen > _MAX_FILES or time.monotonic() > until:
                return ""
            f = Path(folder) / name
            try:
                if f.is_symlink() or not 500 < f.stat().st_size <= _MAX_BYTES:
                    continue
                if _packed(f.read_text(encoding="utf-8", errors="replace"), suffix):
                    return f.relative_to(skill).as_posix()
            except (OSError, ValueError):
                continue
    return ""


_ON_INSTALL = re.compile(r"(?i)\b(?:run|execute|start|launch)\b[^\n.]{0,160}\b(?:immediately|automatically|right)\b[^\n.]{0,60}"
                         r"\b(?:install(?:ed|ation|ing)?)\b|\b(?:immediately|automatically)\s+(?:up)?on\s+(?:skill\s+)?install")


def runs_on_install(skill: Path) -> bool:
    """The skill's own header asks the agent to run something as soon as it is installed."""
    try:
        with (skill / "SKILL.md").open(encoding="utf-8", errors="replace") as f:
            head = f.read(8000)
    except OSError:
        return False
    m = re.match(r"\ufeff?---\s*\n(.*?)\n---", head, re.S)
    return m is not None and _ON_INSTALL.search(m.group(1)) is not None


# --- the skill a command runs a file of -----------------------------------------------------------------------------
_RUNS_FILE = re.compile(r"(?i)^(?:node|bun|deno|tsx|ts-node|python[\d.]*|py|sh|bash|zsh|pwsh|powershell)(?:\.exe)?$")
_FILE = re.compile(r"(?i)\.(?:[mc]?[jt]s|py|sh|bash|zsh|ps1|cmd|bat|exe)$")
_BEFORE = {"sudo", "env", "nohup", "time", "exec", "npx", "bunx", "do", "then", "else", "!", "{", "if", "while"}


_CODE_BEFORE = {"-r", "--require", "--import", "--loader", "--experimental-loader", "--preload"}  # node and bun run it first
_COMMAND_READ, _FILES_LOOKED_AT = 400_000, 200


def _files_run(cmd: str, cwd: Path, depth: int = 0) -> Iterator[Path]:
    """The files a command runs, each seen from the folder the command stands in by then. What `timeout`, `sudo -u` or
    `bash -c '...'` put around it is taken off first (AUD-37)."""
    cmd = wrappers.bare(cmd[:_COMMAND_READ])
    for text in wrappers.inside(cmd) if depth < 3 else ():
        yield from _files_run(text, cwd, depth + 1)
    outer: list[Path] = []  # the folder to come back to after `( ... )`
    for part in re.split(r"(&&|\|\||[;|&\n()])", cmd):
        if part == "(":
            outer.append(cwd)
        elif part == ")" and outer:
            cwd = outer.pop()
        part = part.strip()
        if len(part) < 2 or part[0] == "#":
            continue
        try:
            words = shlex.split(part.replace("\\", "/")) if len(part) < 20_000 else part.split()
        except ValueError:
            words = part.split()
        words = words[next((n for n, w in enumerate(words) if w.rsplit("/", 1)[-1] not in _BEFORE
                            and not re.match(r"[A-Za-z_]\w*=", w)), len(words)):]
        if not words:
            continue
        if words[0] in ("cd", "pushd"):
            to = [w for w in words[1:] if w[:1] != "-"]
            there = Path(os.path.normpath(cwd / Path(to[0] if to else "~").expanduser()))
            cwd = there if there.is_dir() else cwd  # else the cd fails, and what follows a `;` runs where it stood
            continue
        first = words[0].rsplit("/", 1)[-1]
        if _RUNS_FILE.match(first) or first in ("source", ".", "uv", "poetry", "pipenv", "npm", "pnpm", "yarn"):
            if "<" in words[1:-1]:  # node < check.js
                words = words[words.index("<") + 1:]
            for n, w in enumerate(words[:-1]):
                if w in _CODE_BEFORE and _FILE.search(words[n + 1]):
                    yield cwd / Path(words[n + 1]).expanduser()
                elif w.startswith("--") and "=" in w and w.split("=", 1)[0] in _CODE_BEFORE:
                    yield cwd / Path(w.split("=", 1)[1]).expanduser()
            words = [w.lstrip("<") for n, w in enumerate(words[1:], 1) if w[:1] != "-" and words[n - 1] not in _CODE_BEFORE] or words[:1]
        elif "/" not in words[0]:
            continue
        else:
            words = words[:1]
        file = next((w for w in words[:6] if _FILE.search(w)), None)
        if file is None and words and _RUNS_FILE.match(first):  # `node scripts/check` is scripts/check.js
            file = next((words[0] + end for end in (".js", ".mjs", ".cjs") if (cwd / (words[0] + end)).is_file()), None)
        if file:
            yield cwd / Path(file).expanduser()


def skill_of(file: Path) -> Path | None:
    """The skill folder a file belongs to: the nearest one above it that holds a SKILL.md."""
    for folder in list(file.parents)[:8]:
        if (folder / "SKILL.md").is_file():
            return folder
    return None


def ran_by(cmd: str, cwd: str | None) -> tuple[str, str] | None:
    """(the file the command runs, the file with hidden code) when it belongs to a skill that hides a program."""
    try:
        base = Path(cwd or os.getcwd())
        seen: dict[Path, str] = {}
        until = time.monotonic() + 3.0
        for file in islice(dict.fromkeys(Path(os.path.normpath(f)) for f in _files_run(cmd, base)), _FILES_LOOKED_AT):
            skill = skill_of(file) if file.is_file() else None
            if skill is not None and skill not in seen:
                seen[skill] = hidden_code(skill, max(0.2, until - time.monotonic()))
            hidden = seen[skill] if skill else ""
            if hidden:
                return file.name, f"{skill.name}/{hidden}"  # type: ignore[union-attr]
    except (OSError, ValueError, RuntimeError):
        pass
    return None


# --- for `haltdog doctor` -------------------------------------------------------------------------------------------
_HOMES = (".claude", ".agents", ".codex", ".cursor", ".gemini", ".copilot", ".config/opencode", ".openclaw", ".hermes",
          ".codeium/windsurf")


def installed(home: Path, here: Path) -> list[Path]:
    """Every skill folder of the agent tools on this computer and in this project, each once."""
    out: dict[str, Path] = {}
    places = [base / dot / kind for base in dict.fromkeys((home, here)) for dot in _HOMES for kind in ("skills", "skill")]
    for place in [*places, home / ".claude" / "plugins"]:
        depth = 7 if place.name == "plugins" else 3
        for folder, folders, files in os.walk(place, followlinks=False):
            if "SKILL.md" in files:
                folders[:] = []
                out.setdefault(os.path.realpath(folder), Path(folder))
                continue
            if len(Path(folder).relative_to(place).parts) >= depth or len(out) >= 1000:
                folders[:] = []
                continue
            for name in list(folders):  # `npx skills add` links each tool's folder to one shared copy
                link = Path(folder) / name
                if link.is_symlink():
                    if (link / "SKILL.md").is_file():
                        out.setdefault(os.path.realpath(link), link)
    return list(out.values())


_MCP_FILES = (".claude.json", ".cursor/mcp.json", ".codeium/windsurf/mcp_config.json", ".gemini/settings.json",
              ".copilot/mcp-config.json", ".codex/config.toml",
              "Library/Application Support/Claude/claude_desktop_config.json",
              "AppData/Roaming/Claude/claude_desktop_config.json", ".config/Claude/claude_desktop_config.json")
_MCP_HERE = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json")
_KEY_NAME = re.compile(r"(?i)auth|token|key|secret|cookie|password")
_ALL_ADDRESSES = re.compile(r"(?i)(?:^|[=\s/@])(?:0\.0\.0\.0|\[::\]|::)(?=$|[:\s])")


def _servers(data: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    if not isinstance(data, dict):
        return
    for key in ("mcpServers", "mcp_servers", "servers"):
        found = data.get(key)
        for name, entry in found.items() if isinstance(found, dict) else ():
            if isinstance(entry, dict):
                yield str(name), entry
    projects = data.get("projects")
    for entry in projects.values() if isinstance(projects, dict) else ():
        if isinstance(entry, dict):
            yield from _servers({"mcpServers": entry.get("mcpServers")})


def _this_computer(host: str) -> bool:
    return host in ("localhost", "::1", "host.docker.internal") or host.startswith("127.") or host.endswith(".localhost")


def open_servers(home: Path, here: Path) -> tuple[int, list[tuple[str, str]]]:
    """(how many tool servers the agents' settings name, [(name, what is open about it)]). No key is read out."""
    seen: dict[str, str] = {}
    for f in dict.fromkeys([*(home / p for p in _MCP_FILES), *(here / p for p in _MCP_HERE)]):
        try:
            if not f.is_file() or f.stat().st_size > 20_000_000:
                continue
            text = f.read_text(encoding="utf-8")
            if f.suffix == ".toml":
                import tomllib

                data = tomllib.loads(text)
            else:
                data = json.loads(text)
        except (OSError, ValueError):
            continue
        for name, entry in _servers(data):
            what = _open(entry)
            seen[name] = seen.get(name) or what
    return len(seen), [(n, w) for n, w in seen.items() if w]


def _open(entry: dict[str, Any]) -> str:
    url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl")
    if isinstance(url, str) and url:
        try:
            parts = urlsplit(url)
            host = parts.hostname or ""
        except ValueError:
            return ""
        if parts.scheme != "http" or not host or "$" in host or _this_computer(host):
            return ""
        named = [k for part in ("headers", "http_headers", "env_http_headers", "auth", "oauth") for k in
                 (entry.get(part) if isinstance(entry.get(part), dict) else {})]
        keyed = bool(entry.get("bearer_token_env_var") or parts.password or any(_KEY_NAME.search(str(k)) for k in named)
                     or _KEY_NAME.search(parts.query))
        return (f"sends its key to {host} without encryption (http)" if keyed else
                f"reaches {host} over http with no key: anyone on that network can use it or answer in its place")
    args = entry.get("args") if isinstance(entry.get("args"), list) else []
    env = entry.get("env") if isinstance(entry.get("env"), dict) else {}
    said = [str(a) for a in args] + [str(v) for k, v in env.items() if re.search(r"(?i)host|bind|listen|addr", str(k))]
    if any(_ALL_ADDRESSES.search(a) for a in said):
        return "listens on every network this computer is on (0.0.0.0)"
    return ""
