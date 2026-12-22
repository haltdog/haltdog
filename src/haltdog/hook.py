"""``haltdog hook``: the dangerous-action guard as a Claude Code ``PreToolUse`` hook.

It reads the hook's JSON on stdin and, when a tool call matches a dangerous pattern (recursive
delete of a home or root folder, DROP TABLE, force push, pipe-to-shell, secret exfiltration,
money movement), answers with a ``deny`` decision and the reason. It runs the same checks as the
proxy, locally, in a few milliseconds, and needs no running server, so it also protects tools
whose calls never pass through the proxy (a subscription login, a local MCP server).

Register it in ``~/.claude/settings.json`` (or a project's ``.claude/settings.json``)::

    {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
        {"type": "command", "command": "haltdog hook", "timeout": 10}]}]}}

Fail-open: on any internal error it prints nothing and exits 0, so Claude Code carries on with
its normal permission checks. It never sends anything anywhere.
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import brand
from .rules import danger

MAX_INPUT = 5_000_000  # bytes of hook JSON read from stdin


def decide(event: dict[str, Any]) -> dict[str, Any] | None:
    """The hook's JSON answer for one event, or None to stay out of the way."""
    if event.get("hook_event_name", "PreToolUse") != "PreToolUse":
        return None
    name = str(event.get("tool_name") or "")
    args = event.get("tool_input")
    if not name or args is None:
        return None
    findings = danger.check_tool_call(name, args)
    if not findings:
        return None
    f = findings[0]
    reason = (f"{brand.NAME} blocked this before it ran: {f.summary}. Nothing was run. "
              f"Do not retry it or try another way to do the same thing; tell the user what you wanted to do "
              f"and let them run it themselves if it is really intended.")
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def main(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    try:
        event = json.loads(stdin.read(MAX_INPUT) or "{}")
        answer = decide(event) if isinstance(event, dict) else None
    except Exception:  # fail open: never break the agent because of the guard
        return 0
    if answer:
        stdout.write(json.dumps(answer))
        stdout.flush()
    return 0
