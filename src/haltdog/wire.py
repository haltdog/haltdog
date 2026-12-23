"""Point the AI agents installed on this computer at Haltdog, so nobody has to edit their settings by hand.

Each change is small, made only when the tool is installed, and written down (with a copy of the file it
changed) so `haltdog setup --undo` puts everything back:

* Claude Code: ``~/.claude/settings.json``: ``env.ANTHROPIC_BASE_URL`` and the ``haltdog hook`` PreToolUse hook.
* Codex CLI: ``~/.codex/config.toml``: ``openai_base_url``.
* OpenClaw: ``~/.openclaw/.env``: ``ANTHROPIC_BASE_URL`` and ``OPENAI_BASE_URL`` (its gateway reads them at start).
* Cursor: ``~/.cursor/hooks.json``: the hook for shell commands and MCP calls.
* GitHub Copilot CLI: ``~/.copilot/hooks/haltdog.json``: the hook.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import brand

MANIFEST = "wired.json"


@dataclass
class Change:
    tool: str
    file: str
    what: str
    backup: str | None  # a copy of the file before the change; None when the file is new


def hook_command() -> str:
    """How a tool on this computer runs `haltdog hook`: this install's own command, else the one on PATH, else
    this Python."""
    here = Path(sys.executable).parent / (f"{brand.SLUG}.exe" if os.name == "nt" else brand.SLUG)
    exe = str(here) if here.is_file() else shutil.which(brand.SLUG)
    if exe:
        return f'"{exe}" hook' if " " in exe else f"{exe} hook"
    py = sys.executable
    return (f'"{py}"' if " " in py else py) + f" -m {brand.SLUG} hook"


def detect(home: Path) -> list[str]:
    """The agent tools installed for this user."""
    found = []
    for tool, folder in (("claude-code", ".claude"), ("codex", ".codex"), ("openclaw", ".openclaw"),
                         ("cursor", ".cursor"), ("copilot", ".copilot")):
        if (home / folder).is_dir():
            found.append(tool)
    if (home / ".ollama").is_dir() or shutil.which("ollama"):
        found.append("ollama")
    return found


class Wiring:
    def __init__(self, home: Path, data_dir: Path, base_url: str, *, machine: str = "") -> None:
        self.home = home
        self.data_dir = data_dir
        self.base = base_url.rstrip("/")
        self.machine = machine
        self.stamp = time.strftime("%Y%m%d-%H%M%S")
        self.changes: list[Change] = []
        self.notes: list[str] = []

    # ------------------------------------------------------------------ helpers
    def _backup(self, path: Path) -> str | None:
        if not path.exists():
            return None
        dest = self.data_dir / "backups" / self.stamp / path.relative_to(self.home)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)
        return str(dest)

    def _write(self, tool: str, path: Path, text: str, what: str) -> None:
        old = path.read_text(encoding="utf-8") if path.exists() else None
        if old == text:
            return
        backup = self._backup(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".haltdog-tmp")
        tmp.write_text(text, encoding="utf-8")
        if path.exists():
            shutil.copymode(path, tmp)
        os.replace(tmp, path)
        self.changes.append(Change(tool, str(path), what, backup))

    def _json(self, path: Path) -> dict[str, Any] | None:
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.notes.append(f"{path} is not plain JSON, so it was left as it is.")
            return None
        return data if isinstance(data, dict) else None

    def url(self, route: str, agent: str | None = None) -> str:
        """The address an agent uses; tools that cannot send a header carry their name in it."""
        return f"{self.base}/as/{quote(agent, safe='')}{route}" if agent else f"{self.base}{route}"

    # ------------------------------------------------------------------ tools
    def claude_code(self) -> None:
        path = self.home / ".claude" / "settings.json"
        data = self._json(path)
        if data is None:
            return
        env = data.setdefault("env", {}) if isinstance(data.get("env", {}), dict) else None
        if env is None:
            self.notes.append(f"{path}: 'env' is not a mapping, so it was left as it is.")
            return
        env["ANTHROPIC_BASE_URL"] = self.url("/anthropic")
        if self.machine:
            lines = [ln for ln in str(env.get("ANTHROPIC_CUSTOM_HEADERS") or "").splitlines()
                     if ln.strip() and not ln.lower().startswith(f"{brand.HEADER_PREFIX}machine:")]
            env["ANTHROPIC_CUSTOM_HEADERS"] = "\n".join([*lines, f"{brand.HEADER_PREFIX}machine: {self.machine}"])
        hooks = data.setdefault("hooks", {})
        pre = hooks.setdefault("PreToolUse", []) if isinstance(hooks, dict) else None
        if isinstance(pre, list) and not _refresh_hooks(pre, hook_command()):
            pre.append({"matcher": "*", "hooks": [{"type": "command", "command": hook_command(), "timeout": 10}]})
        self._write("Claude Code", path, json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                    f"calls go through {self.base}; dangerous commands are checked before they run")

    def codex(self) -> None:
        path = self.home / ".codex" / "config.toml"
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        line = f'openai_base_url = "{self.url("/openai/v1", "Codex CLI")}"'
        top_end = re.search(r"^\s*\[", text, re.M)
        head, rest = (text[:top_end.start()], text[top_end.start():]) if top_end else (text, "")
        if re.search(r"^\s*openai_base_url\s*=", head, re.M):
            head = re.sub(r"^\s*openai_base_url\s*=.*$", line, head, count=1, flags=re.M)
        else:
            head = line + "\n" + head
        self._write("Codex CLI", path, head + rest, f"calls go through {self.base}")

    def openclaw(self) -> None:
        path = self.home / ".openclaw" / ".env"
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        for var, route in (("ANTHROPIC_BASE_URL", "/anthropic"), ("OPENAI_BASE_URL", "/openai/v1")):
            value = f"{var}={self.url(route, 'OpenClaw')}"
            if re.search(rf"^\s*(?:export\s+)?{var}\s*=", text, re.M):
                text = re.sub(rf"^\s*(?:export\s+)?{var}\s*=.*$", value, text, count=1, flags=re.M)
            else:
                text = (text if not text or text.endswith("\n") else text + "\n") + value + "\n"
        self._write("OpenClaw", path, text, f"calls go through {self.base} the next time its gateway starts")

    def cursor(self) -> None:
        path = self.home / ".cursor" / "hooks.json"
        data = self._json(path)
        if data is None:
            return
        data.setdefault("version", 1)
        hooks = data.setdefault("hooks", {})
        if not isinstance(hooks, dict):
            return
        for event in ("beforeShellExecution", "beforeMCPExecution"):
            entries = hooks.setdefault(event, [])
            if isinstance(entries, list) and not _refresh_hooks([{"hooks": entries}], hook_command()):
                entries.append({"command": hook_command(), "timeout": 10})
        self._write("Cursor", path, json.dumps(data, indent=2) + "\n", "shell commands and MCP calls are checked")

    def copilot(self) -> None:
        path = self.home / ".copilot" / "hooks" / "haltdog.json"
        data = {"version": 1, "hooks": {"preToolUse": [{"type": "command", "command": hook_command(), "timeoutSec": 10}]}}
        self._write("Copilot CLI", path, json.dumps(data, indent=2) + "\n", "tool calls are checked")

    # ------------------------------------------------------------------ all of them
    def run(self, tools: list[str] | None = None) -> list[Change]:
        tools = detect(self.home) if tools is None else tools
        steps = {"claude-code": self.claude_code, "codex": self.codex, "openclaw": self.openclaw,
                 "cursor": self.cursor, "copilot": self.copilot}
        for tool in tools:
            step = steps.get(tool)
            if step is None:
                continue
            try:
                step()
            except OSError as exc:
                self.notes.append(f"{tool}: could not change its settings ({exc}).")
        if "ollama" in tools:
            self.notes.append("Ollama: apps that use it reach it through "
                              f"{self.base}/ollama once they point there (Ollama itself is left as it is).")
        self._save()
        return self.changes

    def _save(self) -> None:
        if not self.changes:
            return
        path = self.data_dir / MANIFEST
        try:
            old = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            old = []
        old = old if isinstance(old, list) else []
        self.data_dir.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(old + [c.__dict__ for c in self.changes], indent=2), encoding="utf-8")


def _refresh_hooks(entries: list[Any], command: str) -> bool:
    """True when Haltdog's hook is already there; one left by an older install is pointed at this one."""
    found = False
    for entry in entries:
        for h in (entry.get("hooks") or []) if isinstance(entry, dict) else []:
            cmd = str(h.get("command", "")) if isinstance(h, dict) else ""
            if brand.SLUG in cmd and cmd.rstrip().endswith(" hook"):
                h["command"] = command
                found = True
    return found


_TEMPORARY = ("/uv/archive-v", "\\uv\\cache\\", "/.cache/uv/", "/pipx/.cache/", "\\pipx\\.cache\\", "/_npx/")


def temporary_install() -> bool:
    """Running from a copy that uvx, `pipx run` or npx may clear later: hooks pointing here would stop working."""
    where = str(Path(sys.executable))
    return any(mark in where for mark in _TEMPORARY)


def undo(data_dir: Path) -> list[str]:
    """Put every file `setup` or `join` changed back the way it was (the first copy wins), newest first."""
    path = data_dir / MANIFEST
    try:
        changes = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    done: list[str] = []
    seen: set[str] = set()
    for c in changes:  # oldest first: the first copy of a file is how it was before Haltdog
        f = c.get("file")
        if not f or f in seen:
            continue
        seen.add(f)
        target = Path(f)
        try:
            if c.get("backup"):
                shutil.copy2(c["backup"], target)
                done.append(f"{c.get('tool')}: {target} restored")
            elif target.exists():
                target.unlink()
                done.append(f"{c.get('tool')}: {target} removed")
        except OSError as exc:
            done.append(f"{c.get('tool')}: could not restore {target} ({exc})")
    path.unlink(missing_ok=True)
    return done


def shell_quote(text: str) -> str:
    return shlex.quote(text)
