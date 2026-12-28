"""What each task is doing at this moment, for the agent office: the model is thinking, or the agent is running the
tool the model asked for (editing a file, running tests, searching the web), or it has given its answer.

Kept in memory only, never written down. Texts are masked, and with record level 0 they name the kind of work alone.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from .rules.fingerprints import command_of, is_code_edit, is_verify, is_wait, verify_kind
from .rules.mask import mask

KINDS = ("thinking", "editing", "reading", "testing", "running", "searching", "browsing", "messaging", "delegating",
         "planning", "waiting", "tool", "answered", "stopped", "failed")
_PLAIN = {"thinking": "Thinking", "editing": "Editing a file", "reading": "Reading a file", "testing": "Running tests",
          "running": "Running a command", "searching": "Searching", "browsing": "Reading a web page",
          "messaging": "Writing a message", "delegating": "Handing work to another agent", "planning": "Planning",
          "waiting": "Waiting for something to finish", "tool": "Using a tool", "answered": "Gave its answer",
          "stopped": "Haltdog stopped its last step", "failed": "Its last call to the model failed"}
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
# the first kind one of whose words is in the tool's name; order matters ("web_search" is a search, "send_file" a message)
_BY_NAME = (
    ("planning", {"todo", "todowrite", "plan", "think", "thinking"}),
    ("delegating", {"task", "agent", "delegate", "handoff", "transfer", "subagent", "coworker", "spawn"}),
    ("searching", {"search", "grep", "glob", "find", "lookup", "query", "websearch"}),
    ("messaging", {"send", "message", "email", "mail", "slack", "reply", "post", "comment", "notify", "tweet"}),
    ("browsing", {"browser", "browse", "fetch", "webfetch", "navigate", "url", "http", "crawl", "scrape", "web"}),
    ("reading", {"read", "view", "open", "cat", "ls", "list", "get", "load"}),
)
_READ_CMD = re.compile(r"^\s*(?:cat|less|head|tail|ls|tree|wc|sed -n|git (?:status|log|diff|show))\b")
_SEARCH_CMD = re.compile(r"^\s*(?:grep|rg|ag|find|fd|git grep)\b")
_WEB_CMD = re.compile(r"^\s*(?:curl|wget)\b")
_PATH_KEYS = ("file_path", "path", "filename", "file", "notebook_path", "target_file", "uri", "relative_path", "filepath",
              "filePath")
_SEARCH_KEYS = ("pattern", "query", "q", "search", "search_term")
_HOST = re.compile(r"https?://(?:[^/@\s]*@)?([A-Za-z0-9.-]{1,80})")
_SHOWN = 60
_CALL_MAX_S = 3600  # a call nobody closed (its connection vanished) is not thinking for ever


def _words(name: str) -> set[str]:
    base = name.rsplit("__", 1)[-1]  # an MCP tool: mcp__server__tool
    return {w.lower() for w in _WORDS.findall(base)} | {base.lower()}


def _first(args: Any, keys: tuple[str, ...]) -> str:
    if isinstance(args, dict):
        for k in keys:
            if isinstance(args.get(k), str) and args[k].strip():
                return args[k].strip()
    return ""


def _short(text: str) -> str:
    text = " ".join(mask(text[:2000], limit=400).split())
    return text if len(text) <= _SHOWN else text[: _SHOWN - 1].rstrip() + "…"


def describe(name: str, args: Any, *, detail: bool = True) -> tuple[str, str]:
    """(kind, what a person reads) for one tool call."""
    name = name or ""
    cmd = command_of(name, args) if isinstance(args, (dict, str)) else ""
    words = _words(name)
    is_shell = bool(cmd) and not _first(args, _SEARCH_KEYS)
    if is_wait(name, args):
        kind = "waiting"
    elif is_code_edit(name, args):
        kind = "editing"
    elif is_verify(name, args):
        kind = "testing"
    elif is_shell:
        kind = "reading" if _READ_CMD.search(cmd) else "searching" if _SEARCH_CMD.search(cmd) \
            else "browsing" if _WEB_CMD.search(cmd) else "running"
    else:
        kind = next((k for k, known in _BY_NAME if words & known), "tool")
    if not detail:
        return kind, _PLAIN[kind]
    path = _first(args, _PATH_KEYS)
    file = _short(re.split(r"[\\/]", path.rstrip("\\/"))[-1]) if path else ""
    host = _HOST.search(cmd or _first(args, ("url", "uri", "link")))
    if kind == "editing" and file:
        return kind, f"Editing {file}"
    if kind == "reading" and file:
        return kind, f"Reading {file}"
    if kind == "browsing" and host:
        return kind, f"Reading {_short(host.group(1))}"
    if kind == "testing" and cmd:
        return kind, f"{'Running tests' if verify_kind(name, args) == 'test' else 'Checking'}: {_short(cmd)}"
    if kind == "searching" and not is_shell and _first(args, _SEARCH_KEYS):
        return kind, f"Searching for {_short(_first(args, _SEARCH_KEYS))}"
    if is_shell and kind in ("running", "reading", "searching"):
        return kind, f"Running {_short(cmd)}"
    if kind == "tool" and name:
        return kind, f"Using {_short(name.rsplit('__', 1)[-1])}"
    return kind, _PLAIN[kind]


@dataclass
class Doing:
    kind: str = ""  # what the last finished call led to; "" before the first
    text: str = ""
    since: float = 0.0
    calls: dict[int, float] = field(default_factory=dict)  # calls with the model now: id -> when it was sent


class Activities:
    """What every task is doing. Each method is cheap and safe to call for a task that is not known yet."""

    def __init__(self) -> None:
        self.tasks: dict[str, Doing] = {}
        self.actor: dict[str, str] = {}  # task -> agent, known here before its first call is written down

    def sent(self, sid: str, actor_id: str, call: int) -> None:
        d = self.tasks.setdefault(sid, Doing())
        d.calls[call] = time.time()
        self.actor[sid] = actor_id

    def over(self, sid: str, call: int) -> bool:
        """The call ended. True when this task was waiting for it."""
        d = self.tasks.get(sid)
        return d is not None and d.calls.pop(call, None) is not None

    def did(self, sid: str, kind: str, text: str = "") -> None:
        d = self.tasks.setdefault(sid, Doing())
        d.kind, d.text, d.since = kind, text or _PLAIN[kind], time.time()

    def with_model(self, sid: str) -> bool:
        d = self.tasks.get(sid)
        if d is None:
            return False
        if d.calls:
            cutoff = time.time() - _CALL_MAX_S
            d.calls = {k: t for k, t in d.calls.items() if t > cutoff}
        return bool(d.calls)

    def forget(self, sid: str) -> None:
        if not self.with_model(sid):
            self.tasks.pop(sid, None)
            self.actor.pop(sid, None)

    def view(self, sid: str) -> dict[str, Any] | None:
        thinking = self.with_model(sid)
        d = self.tasks.get(sid)
        if d is None or not (thinking or d.kind):
            return None
        if thinking:
            return {"kind": "thinking", "text": _PLAIN["thinking"], "since_ms": int(min(d.calls.values()) * 1000)}
        return {"kind": d.kind, "text": d.text, "since_ms": int(d.since * 1000)}
