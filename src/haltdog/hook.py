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
its normal permission checks; the one exception is a call that still looks destructive to a crude
fallback scan, which is denied. It reads all of stdin, so padding a command cannot push it past
the check. It never sends anything anywhere.
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import brand
from .rules import danger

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
    return _deny(findings[0].summary)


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
        answer = decide(event) if isinstance(event, dict) else None
    except Exception:  # fail open, unless the raw call plainly looks destructive
        answer = _deny("it could not be fully checked and looks destructive") \
            if raw and danger.looks_destructive(raw) else None
    if answer:
        stdout.write(json.dumps(answer))
        stdout.flush()
    return 0
