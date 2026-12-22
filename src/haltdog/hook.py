"""``haltdog hook``: the dangerous-action guard as a Claude Code ``PreToolUse`` hook.

It reads the hook's JSON on stdin and, when a tool call matches a dangerous pattern (recursive
delete of a home or root folder, DROP TABLE, force push, pipe-to-shell, secret exfiltration,
money movement), answers with a ``deny`` decision and the reason. It runs the same checks as the
proxy, locally, in a few milliseconds, and needs no running server, so it also protects tools
whose calls never pass through the proxy (a subscription login, a local MCP server).

Register it in ``~/.claude/settings.json`` (or a project's ``.claude/settings.json``)::

    {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
        {"type": "command", "command": "haltdog hook", "timeout": 10}]}]}}

Tools you list in ``guarded_tools`` (``HALTDOG_GUARDED_TOOLS``, ``haltdog.yaml`` or the dashboard's
Settings, read from the local SQLite database) get an ``ask`` decision instead: Claude Code asks you
before each call, for example ``mcp__vercel__*`` or ``mcp__gmail__send_*``.

Fail-open: on any internal error it prints nothing and exits 0, so Claude Code carries on with
its normal permission checks; the one exception is a call that still looks destructive to a crude
fallback scan, which is denied. It reads all of stdin, so padding a command cannot push it past
the check. It never sends anything anywhere.
"""

from __future__ import annotations

import fnmatch
import json
import os
import sqlite3
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, TextIO

from . import brand
from .rules import danger


def decide(event: dict[str, Any], guarded: Iterable[str] = ()) -> dict[str, Any] | None:
    """The hook's JSON answer for one event, or None to stay out of the way.

    ``guarded`` holds lower-case tool-name patterns that always need a person (see ``guarded_patterns``).
    """
    if event.get("hook_event_name", "PreToolUse") != "PreToolUse":
        return None
    name = str(event.get("tool_name") or "")
    args = event.get("tool_input")
    if not name or args is None:
        return None
    findings = danger.check_tool_call(name, args)
    if findings:
        return _deny(findings[0].summary)
    low = name.lower()
    if any(fnmatch.fnmatchcase(low, pattern) for pattern in guarded):
        return _ask(name)
    return None


def guarded_patterns(env: Mapping[str, str] | None = None) -> list[str]:
    """The global ``guarded_tools`` list, read the way the server reads it, without starting it.

    Environment variable over ``haltdog.yaml``; a list saved in the dashboard (local SQLite database)
    replaces both, as it does in the server. Anything unreadable is skipped: this list only ever adds
    questions, so missing it never blocks a call. Per-agent lists apply in the proxy only.
    """
    env = os.environ if env is None else env
    prefix = brand.ENV_PREFIX
    data_dir = Path(env.get(f"{prefix}DATA_DIR") or Path.home() / ".haltdog").expanduser()
    found: list[str] | None = None
    cfg = Path(env.get(f"{prefix}CONFIG") or data_dir / "haltdog.yaml").expanduser()
    try:
        text = cfg.read_text(encoding="utf-8") if cfg.is_file() else ""
        if "guarded_tools" in text:
            import yaml  # only when the file mentions the setting: keeps the hook fast

            loaded = yaml.safe_load(text)
            if isinstance(loaded, dict) and "guarded_tools" in loaded:
                found = _as_list(loaded["guarded_tools"])
    except Exception:
        pass
    if f"{prefix}GUARDED_TOOLS" in env:
        found = _as_list(env[f"{prefix}GUARDED_TOOLS"])
    db = data_dir / "haltdog.db"
    if not env.get(f"{prefix}DATABASE_URL") and db.is_file():
        try:
            con = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True, timeout=0.5)
            try:
                row = con.execute("SELECT value FROM settings WHERE key = 'guarded_tools'").fetchone()
            finally:
                con.close()
            if row and row[0] is not None:
                found = _as_list(json.loads(row[0]))
        except Exception:
            pass
    return sorted({p.lower() for p in found or [] if p.strip("*? ")})


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, list):
        return []
    return [str(v).strip() for v in value if str(v).strip()]


def _ask(name: str) -> dict[str, Any]:
    reason = (f"{brand.NAME}: `{name}` is on your list of tools that always need a person. "
              f"Allow it only if you meant it.")
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                   "permissionDecisionReason": reason}}


def _deny(summary: str) -> dict[str, Any]:
    reason = (f"{brand.NAME} blocked this before it ran: {summary}. Nothing was run. "
              f"Do not retry it or try another way to do the same thing; tell the user what you wanted to do "
              f"and let them run it themselves if it is really intended.")
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def main(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    raw = ""
    try:
        raw = stdin.read()
        event = json.loads(raw or "{}")
        answer = decide(event, guarded_patterns()) if isinstance(event, dict) else None
    except Exception:  # fail open, unless the raw call plainly looks destructive
        answer = _deny("it could not be fully checked and looks destructive") \
            if raw and danger.looks_destructive(raw) else None
    if answer:
        stdout.write(json.dumps(answer))
        stdout.flush()
    return 0
