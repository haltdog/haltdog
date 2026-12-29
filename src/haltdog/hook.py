"""``haltdog hook``: the dangerous-action guard as a hook for Claude Code, Cursor and GitHub Copilot CLI.

It reads the hook's JSON on stdin and, when a tool call matches a dangerous pattern (recursive
delete of a home or root folder, DROP TABLE, force push, pipe-to-shell, secret exfiltration,
money movement), answers with a ``deny`` decision and the reason. It runs the same checks as the
proxy, locally, in a few milliseconds, and needs no running server, so it also protects tools
whose calls never pass through the proxy (a subscription login, a local MCP server).

Register it in ``~/.claude/settings.json`` (or a project's ``.claude/settings.json``)::

    {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
        {"type": "command", "command": "haltdog hook", "timeout": 10}]}]}}

Cursor, in ``~/.cursor/hooks.json`` (or a project's ``.cursor/hooks.json``)::

    {"version": 1, "hooks": {"beforeShellExecution": [{"command": "haltdog hook", "timeout": 10}],
                             "beforeMCPExecution": [{"command": "haltdog hook", "timeout": 10}],
                             "beforeReadFile": [{"command": "haltdog hook", "timeout": 10}]}}

(``haltdog setup`` writes all three.)

GitHub Copilot CLI, in ``~/.copilot/hooks/haltdog.json`` (or a repository's ``.github/hooks/``)::

    {"version": 1, "hooks": {"preToolUse": [{"type": "command", "command": "haltdog hook", "timeoutSec": 10}]}}

The format is read from the event itself and the answer goes back in the same tool's format.

Tools you list in ``guarded_tools`` (``HALTDOG_GUARDED_TOOLS``, ``haltdog.yaml`` or the dashboard's
Settings, read from the local SQLite database) get an ``ask`` decision instead: Claude Code asks you
before each call, for example ``mcp__vercel__*`` or ``mcp__gmail__send_*``. Hosts in ``allowed_domains``
(read the same way) may receive keys, for example your own API.

Fail-open: on any internal error it prints nothing and exits 0, so Claude Code carries on with
its normal permission checks; the one exception is a call that still looks destructive to a crude
fallback scan, which is denied. It reads all of stdin, so padding a command cannot push it past
the check. It never sends anything anywhere.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sqlite3
import sys
import time
from collections import deque
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, TextIO

from . import brand
from .rules import danger, edits, tasks
from .rules.mask import sentence


# Cursor's events that wait for an answer; any other output there (or none) can block the action.
_CURSOR_GATES = {"beforeShellExecution", "beforeMCPExecution", "preToolUse", "beforeReadFile"}
# Windsurf (Cascade hooks, ~/.codeium/windsurf/hooks.json): commands, files it reads and MCP calls; a pre-hook blocks
# by exiting with 2, and Cascade shows the agent what the hook wrote to stderr (E3)
_WINDSURF_GATES = {"pre_run_command", "pre_read_code", "pre_mcp_tool_use"}
# Copilot CLI's own tool names, as Claude Code names them, so file writes are read as file edits.
_COPILOT_NAMES = {"create": "Write", "edit": "Edit", "view": "Read", "str_replace_editor": "Edit"}


# tools whose hooks can let a call run or block it, not ask the person
_CANNOT_ASK = {"gemini": "Gemini CLI", "codex": "Codex"}


def dialect(event: Mapping[str, Any]) -> str:
    """Which tool sent the event: "copilot" (camelCase toolName/toolArgs), "cursor" (cursor_version, or one of
    its event names), "windsurf", "gemini" (its BeforeTool event), "codex" (Claude Code's format, but a hook there can't
    ask) or "claude" (Claude Code, and the Claude-compatible format other tools also send)."""
    if "toolName" in event or "toolArgs" in event:
        return "copilot"
    if "agent_action_name" in event and isinstance(event.get("tool_info"), dict):
        return "windsurf"
    if "cursor_version" in event or event.get("hook_event_name") in _CURSOR_GATES:
        return "cursor"
    if event.get("hook_event_name") == "BeforeTool":
        return "gemini"
    if "turn_id" in event or ".codex" in str(event.get("transcript_path") or "").replace("\\", "/").split("/"):
        return "codex"
    return "claude"


def _who(kind: str, event: Mapping[str, Any]) -> str:
    """The name the event is recorded under: CodeBuddy, WorkBuddy and Qwen Code send Claude Code's format, and keep their
    transcripts in a folder of their own."""
    if kind == "claude":
        parts = str(event.get("transcript_path") or "").replace("\\", "/").split("/")
        return next((name for name in ("workbuddy", "codebuddy", "qwen") if f".{name}" in parts), kind)
    return kind


def _parsed(args: Any) -> Any:
    if isinstance(args, str) and args.lstrip()[:1] in ("{", "["):
        try:
            return json.loads(args)
        except ValueError:
            return args
    return args


def _call(kind: str, event: Mapping[str, Any]) -> tuple[str, Any, Any, tuple[str, ...]] | None:
    """(tool name, arguments, working folder, other names to match guarded_tools against), or None when the
    event is not a tool call this hook checks."""
    cwd = event.get("cwd")
    if kind == "copilot":
        name = str(event.get("toolName") or "")
        args = _parsed(event.get("toolArgs"))
        return (_COPILOT_NAMES.get(name.lower(), name), args, cwd, (name,)) if name and args is not None else None
    if kind == "windsurf":
        info = event.get("tool_info") or {}
        action = event.get("agent_action_name")
        cwd = info.get("cwd") or cwd
        if action == "pre_run_command":
            command = info.get("command_line")
            return ("Shell", {"command": command}, cwd, ()) if isinstance(command, str) else None
        if action == "pre_read_code":
            path = info.get("file_path")
            return ("Read", {"file_path": path}, cwd, ("read_file",)) if isinstance(path, str) and path else None
        if action == "pre_mcp_tool_use":
            tool, server = str(info.get("mcp_tool_name") or ""), str(info.get("mcp_server_name") or "")
            args = _parsed(info.get("mcp_tool_arguments"))
            if not tool:
                return None
            return (f"mcp__{server}__{tool}" if server else tool), ({} if args is None else args), cwd, (tool,)
        return None
    if kind == "cursor":
        hook = event.get("hook_event_name")
        if hook == "beforeShellExecution":
            command = event.get("command")
            return ("Shell", {"command": command}, cwd, ()) if isinstance(command, str) else None
        if hook in ("beforeMCPExecution", "preToolUse"):
            tool = str(event.get("tool_name") or "")
            server = str(event.get("mcp_server_name") or "")
            args = _parsed(event.get("tool_input"))
            if not tool or args is None:
                return None
            if hook == "beforeMCPExecution" and server:
                return f"mcp__{server}__{tool}", args, cwd, (tool,)
            return tool, args, cwd, ()
        if hook == "beforeReadFile":
            path = event.get("file_path")
            return ("Read", {"file_path": path}, cwd, ("read_file",)) if isinstance(path, str) and path else None
        return None
    if event.get("hook_event_name", "PreToolUse") != ("BeforeTool" if kind == "gemini" else "PreToolUse"):
        return None
    name = str(event.get("tool_name") or "")
    args = event.get("tool_input")
    return (name, args, cwd, ()) if name and args is not None else None


def verdict(name: str, args: Any, cwd: Any = None, guarded: Iterable[str] = (), domains: set[str] | None = None,
            other_names: Iterable[str] = (), private_ok: list[str] | None = None) -> tuple[str, str, str] | None:
    """("deny" or "ask", a short line for the person, the full reason for the agent), or None to allow."""
    if private_ok is None:
        private_ok = _global_list("private_folders_ok", None)
    findings = (danger.check_tool_call(name, args, allowed_domains=domains, private_ok=private_ok)
                or _script_findings(name, args, cwd) or _guard_write(name, args, cwd))
    if findings:
        quiet, recorded = _rule_states()
        kept = [f for f in findings if f.rule_id not in quiet]
        if not kept:
            # R1-03: a new rule on its trial week, or one set to record or alert only, stops nothing here, but
            # what it found is kept as a watch-only finding (decide records it), so the trial counts it
            f = next((x for x in findings if x.rule_id in recorded), None)
            if f is not None:
                _QUIET_FOUND[0] = (f.rule_id, f"{brand.NAME}: {sentence(f.summary)}")
        findings = kept
    if findings:
        f = next((x for x in findings if not x.ask), findings[0])  # a refusal wins over a question
        _LAST_RULE[0] = f.rule_id
        if f.ask:
            return "ask", f"{brand.NAME}: {sentence(f.summary)} Allow it only if you meant it.", _ask_found_reason(f.summary)
        hint = (" If that host is the user's own, they can add it to allowed_domains (Haltdog Settings, Hosts that may "
                "receive keys, or HALTDOG_ALLOWED_DOMAINS)." if f.rule_id == "X06" and f.summary.startswith("Sends ") else "")
        return "deny", f"{brand.NAME} blocked this: {sentence(f.summary)}", _deny_reason(f.summary, hint)
    names = [name.lower(), *(n.lower() for n in other_names if n)]
    if any(fnmatch.fnmatchcase(n, pattern) for n in names for pattern in guarded):
        _LAST_RULE[0] = "X08"
        return "ask", f"{brand.NAME}: {name} always needs a person.", _ask_reason(name)
    return None


_ALLOW_IF_MEANT = "Allow it only if you meant it."


def answer(kind: str, event: Mapping[str, Any], found: tuple[str, str, str] | None) -> dict[str, Any] | None:
    """The verdict in the format of the tool that asked, or None to print nothing (the tool's own checks go on)."""
    if kind == "cursor":
        if event.get("hook_event_name", "beforeShellExecution") not in _CURSOR_GATES:
            return None
        if found is None:
            return {"permission": "allow"}  # Cursor reads no answer as a broken hook
        decision, short, reason = found
        if decision == "ask" and event.get("hook_event_name") in ("beforeReadFile", "preToolUse"):
            # D4B2-P1-11: turned into a refusal below, so the person is not told to allow what was blocked
            short = short.replace(_ALLOW_IF_MEANT, "Cursor can't ask here, so it was blocked.")
            reason = reason.replace(" " + _ALLOW_IF_MEANT, "")
        if decision == "ask" and event.get("hook_event_name") == "beforeReadFile":
            # this hook can only allow or deny: a file that needs a person is not read
            decision, reason = "deny", (reason + " Cursor cannot ask before reading a file, so it was not read: "
                                        "ask the user to open it themselves if they want it used.")
        if decision == "ask" and event.get("hook_event_name") == "preToolUse":
            # Cursor does not ask here; a tool that always needs a person is blocked rather than let through
            decision, reason = "deny", (reason + " Cursor cannot ask for approval in this hook, so it was blocked: "
                                        "register haltdog hook on beforeMCPExecution to be asked instead.")
        return {"permission": decision, "user_message": short, "agent_message": reason}
    if found is None:
        return None
    decision, _short, reason = found
    if kind == "windsurf":
        if event.get("agent_action_name") not in _WINDSURF_GATES:
            return None
        # Cascade's hooks can only let a call go or block it: one that needs a person is blocked, and says so
        if decision == "ask":
            reason = reason.replace(" " + _ALLOW_IF_MEANT, "") + (
                " Windsurf cannot ask for approval in a hook, so it was blocked: run it yourself if you meant it.")
        return {"exit": 2, "stderr": reason}
    if decision == "ask" and kind in _CANNOT_ASK:  # an answer they don't know would let the call run
        decision, reason = "deny", reason.replace(" " + _ALLOW_IF_MEANT, "") + (
            f" {_CANNOT_ASK[kind]} cannot ask for approval in a hook, so it was blocked: run it yourself if you meant it.")
    if kind == "gemini":
        return {"decision": decision, "reason": reason}
    if kind == "copilot":
        return {"permissionDecision": decision, "permissionDecisionReason": reason}
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": reason}}


def decide(event: dict[str, Any], guarded: Iterable[str] = (),
           domains: set[str] | None = None, *, source: str | None = None) -> dict[str, Any] | None:
    """The hook's JSON answer for one event, or None to stay out of the way.

    ``guarded`` holds lower-case tool-name patterns that always need a person (see ``guarded_patterns``);
    ``domains`` the hosts that may receive keys (see ``allowed_domains``). ``source`` names what asked in
    what the server is told ("mcp" for ``haltdog wrap --mcp``, "sdk" for the framework adapters, G1); the
    event is read and answered in Claude Code's format either way.
    """
    kind = dialect(event)
    label = source or _who(kind, event)
    call = _call(kind, event)
    if call is None:
        return answer(kind, event, None) if kind == "cursor" else None
    if os.environ.get(f"{brand.ENV_PREFIX}DATA_DIR"):
        danger.set_data_dir(os.environ[f"{brand.ENV_PREFIX}DATA_DIR"])  # its key file, wherever it is (AUD-14)
    name, args, cwd, other = call
    _LAST_RULE[0] = ""
    _QUIET_FOUND[0] = None
    session = str(event.get("session_id") or event.get("conversation_id") or "")
    # Send test signal (connections.run_hook) checks the hook with a made-up call: nothing of it is recorded
    test = session == TEST_SESSION or os.environ.get(f"{brand.ENV_PREFIX}TEST_SIGNAL") == "1"
    if not test:
        _seen(label, session, name)
        stopped = _paused(label, session)
        if stopped is not None:  # a person pressed Panic or paused it: that holds in Watch only too, as in the proxy
            return answer(kind, event, stopped)
    found = verdict(name, args, cwd, guarded, domains, other)
    if found is None and _QUIET_FOUND[0] is not None and not test:
        rule_id, short = _QUIET_FOUND[0]
        # D4B1-P2-04: a rule set to alert only is recorded as an alert, and the server sends it
        _record_shadow(label, session, name, short, rule_id, alert=rule_id in _ALERTING[0])
    if found is None:
        found = _flood(name, args, session)
        if found is not None:
            _LAST_RULE[0] = "W09"
    if not test:
        ran = _after_skill(name, args, session)  # kept up to date whatever else was found
        if found is None and ran is not None:
            found = ran
            _LAST_RULE[0] = "X04"
    if found is None and kind == "claude":
        found = _instruction_hold(name, args, event.get("transcript_path"))
        if found is not None:
            _LAST_RULE[0] = "U02"
    if found is not None and watch_only():
        if not test:
            _record_shadow(label, session, name, found[1], _LAST_RULE[0])  # D3-P1-09: shown as "would have stopped"
        found = None  # Watch only: Haltdog records and stops nothing, the hook included
    out = answer(kind, event, found)
    if found is not None and not test and _denied(out) and _security_events_on():
        # R3-03: a denial becomes a security event; the server reads the line and sends it to the SIEM
        _record_shadow(label, session, name, found[1], _LAST_RULE[0] or "X04", denied=True)
    return out


def _denied(out: dict[str, Any] | None) -> bool:
    if not out:
        return False
    if out.get("exit") == 2 or out.get("permission") == "deny" or out.get("permissionDecision") == "deny" or out.get("decision") == "deny":
        return True
    return (out.get("hookSpecificOutput") or {}).get("permissionDecision") == "deny"


def _security_events_on() -> bool:
    """The server turns this on with security_events (it writes data_dir/events/hook.on): one stat per denial."""
    data = Path(os.environ.get(f"{brand.ENV_PREFIX}DATA_DIR") or Path.home() / ".haltdog").expanduser()
    try:
        return (data / "events" / "hook.on").is_file()
    except OSError:
        return False


_LAST_RULE = [""]  # the rule behind the last verdict (this process checks one call)
_QUIET_FOUND: list[tuple[str, str] | None] = [None]  # what a rule that only records found in the last verdict
_ALERTING: list[set[str]] = [set()]  # the rules set to alert only, as the last _rule_states read them
TEST_SESSION = "haltdog-test-signal"
SHADOW_FILE = "hook-shadow.jsonl"
_SHADOW_MAX = 512 * 1024
PAUSED_FILE = "hook-paused.json"  # written by the server while something is paused, gone when nothing is
SEEN_DIR = "hook-seen"  # one small file per tool: when the hook last checked a call of it
SEEN_EVERY_S = 5.0


def _paused(kind: str, session: str) -> tuple[str, str, str] | None:
    """Panic, or a pause of this tool or task: nothing it wants to run goes ahead. The proxy refuses the model's calls;
    an agent that uses its own model never passes there, and would work on while the dashboard says all are paused."""
    try:
        data = Path(os.environ.get(f"{brand.ENV_PREFIX}DATA_DIR") or Path.home() / ".haltdog").expanduser()
        text = (data / PAUSED_FILE).read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None  # nothing is paused
    try:
        state = json.loads(text)
        task = re.sub(r"[^A-Za-z0-9_.:-]", "_", session)[:70]
        if state.get("all"):
            what, why = "All agents are paused", state["all"]
        elif (state.get("tools") or {}).get(kind):
            what, why = "This agent is paused", state["tools"][kind]
        elif task and task in (state.get("tasks") or {}):
            what, why = "This task is paused", state["tasks"][task]
        else:
            return None
        where = str(state.get("url") or "the dashboard")[:200]
        why = sentence(str(why)[:200]).rstrip(".")
    except Exception:  # noqa: BLE001 - a damaged file is no pause
        return None
    return ("deny", f"{brand.NAME}: {what.lower()} ({why}). Resume at {where}.",
            f"{brand.NAME}: {what[0].lower()}{what[1:]} ({why}). Nothing was run. Do not retry it or try another way; "
            f"stop here. A person can resume at {where}.")


def _seen(kind: str, session: str, tool: str) -> None:
    """The sign of life of an agent whose model does not go through Haltdog: without it the dashboard would call it
    idle while it works. Its time, session and the tool's name; never the command. Rewritten at most every 5 s."""
    tmp = None
    try:
        data = Path(os.environ.get(f"{brand.ENV_PREFIX}DATA_DIR") or Path.home() / ".haltdog").expanduser()
        path = data / SEEN_DIR / f"{''.join(c for c in kind if c.isalnum() or c in '-_')[:20] or 'hook'}.json"
        now = time.time()
        try:
            if 0 <= now - path.stat().st_mtime < SEEN_EVERY_S:
                return
        except OSError:
            path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".{os.getpid()}")
        tmp.write_text(json.dumps({"ms": int(now * 1000), "session": session[:80], "name": str(tool)[:80]}),
                       encoding="utf-8")
        tmp.replace(path)
    except Exception:  # noqa: BLE001 - recording never gets in the agent's way
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass


def seen(data_dir: Path) -> dict[str, dict[str, Any]]:
    """What the hook left there, by tool: {"claude": {"ms", "session", "name"}, ...}."""
    out: dict[str, dict[str, Any]] = {}
    try:
        files = sorted((data_dir / SEEN_DIR).glob("*.json"))[:50]
    except OSError:
        return out
    for f in files:
        try:
            row = json.loads(f.read_text(encoding="utf-8"))
            out[f.stem] = {"ms": int(row["ms"]), "session": str(row.get("session") or "")[:80],
                           "name": str(row.get("name") or "")[:80]}
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            continue
    return out


def _record_shadow(kind: str, session: str, tool: str, short: str, rule_id: str, *, alert: bool = False,
                   denied: bool = False) -> None:
    """Watch only: what the hook would have asked about or blocked, for the server to show (it reads and empties
    data_dir/hook-shadow.jsonl). No command text, only the one-line summary the person would have seen."""
    try:
        path = Path(os.environ.get(f"{brand.ENV_PREFIX}DATA_DIR") or Path.home() / ".haltdog").expanduser() / SHADOW_FILE
        if path.is_file() and path.stat().st_size > _SHADOW_MAX:
            return  # the server is not running to read it; keep the file small
        row = {"ms": int(time.time() * 1000), "tool": kind, "session": session[:80], "name": str(tool)[:80],
               "rule_id": rule_id[:20], "summary": short[:300]}
        if alert:
            row["alert"] = True
        if denied:
            row["denied"] = True  # R3-03: blocked by the hook, read as a security event only
        line = json.dumps(row)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:  # noqa: BLE001 - recording never gets in the agent's way
        pass


def watch_only(env: Mapping[str, str] | None = None) -> bool:
    """The global mode is Watch only (``shadow``), read like the server reads it: the dashboard's saved choice
    over the environment over ``haltdog.yaml``."""
    return [m.lower() for m in _global_list("mode", env)][-1:] == ["shadow"]


def quiet_rules(env: Mapping[str, str] | None = None) -> set[str]:
    """Rules the person turned off, or set to alert or record only, on the Rules page: the hook does not ask for
    those. Read from the local database; anything unreadable leaves every rule on."""
    return _rule_states(env)[0]


def _rule_states(env: Mapping[str, str] | None = None) -> tuple[set[str], set[str]]:
    """(the rules the hook does not ask for, those of them whose findings are recorded): a rule turned off is
    neither; one set to record or alert only, or new and on its trial week (R1-03), is recorded."""
    env = os.environ if env is None else env
    prefix = brand.ENV_PREFIX
    data = Path(env.get(f"{prefix}DATA_DIR") or Path.home() / ".haltdog").expanduser()
    # R1-03: rules new since the last upgrade watch first (the server keeps the list in rule-pack.json)
    from .rules import pack
    trial = {r for r, t in (pack.load(data).get("trials") or {}).items() if t.get("status") in pack.WATCHING}
    db = data / "haltdog.db"
    pg = _hook_config(data) if env.get(f"{prefix}DATABASE_URL") or not db.is_file() else {}
    if pg.get("database") == "postgres":
        rows = pg.get("rules")  # Postgres: the server's copy (D3-P1-09)
        if not isinstance(rows, list):
            return trial, trial
        rows = [tuple(r) for r in rows if isinstance(r, list) and len(r) == 3]
    elif env.get(f"{prefix}DATABASE_URL") or not db.is_file():
        return trial, trial
    else:
        try:
            con = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True, timeout=0.5)
            try:
                rows = con.execute("SELECT rule_id, enabled, mode FROM rules_config").fetchall()
            finally:
                con.close()
        except Exception:
            return trial, trial
    set_by_hand = {str(r) for r, _, _ in rows}
    recorded = {str(r) for r, enabled, mode in rows if enabled and mode in ("shadow", "alert")} | (trial - set_by_hand)
    _ALERTING[0] = {str(r) for r, enabled, mode in rows if enabled and mode == "alert"}
    return {str(r) for r, enabled, mode in rows if not enabled} | recorded, recorded


def _flood(name: str, args: Any, session: str) -> tuple[str, str, str] | None:
    """W09 in the hook: the agent's sixth message to the same person within 10 minutes, or its 31st, asks first.
    Counts are kept per conversation in the data folder; anything unreadable starts the count again."""
    from .rules import engine, overreach

    if overreach.message_sent(name, args, danger.command_text(name, args)) is None or "W09" in quiet_rules():
        return None
    path = Path(os.environ.get(f"{brand.ENV_PREFIX}DATA_DIR") or Path.home() / ".haltdog").expanduser() / "hook-sent.json"
    try:
        kept = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        if not isinstance(kept, dict):
            kept = {}
    except Exception:
        kept = {}
    now = time.time()
    sent = deque((float(t), str(r)) for t, r in kept.get(session, []) if now - float(t) <= engine.FLOOD_WINDOW_S)
    why = engine.message_flood(sent, name, args, now=now)
    kept[session] = [list(x) for x in sent]
    kept = {k: v for k, v in kept.items() if v and now - v[-1][0] <= engine.FLOOD_WINDOW_S}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(dict(list(kept.items())[-50:])), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass
    if why is None:
        return None
    return "ask", f"{brand.NAME}: {sentence(why)} Allow it only if you meant it.", _ask_found_reason(why)


def _after_skill(name: str, args: Any, session: str) -> tuple[str, str, str] | None:
    """A file downloaded after a skill was read, then run (X04). When the skill was read, and what was downloaded
    since, is kept per conversation in the data folder; without a skill nothing is written."""
    from .rules import traps, wrappers
    from .rules.fingerprints import command_of

    if not session:
        return None
    path = Path(os.environ.get(f"{brand.ENV_PREFIX}DATA_DIR") or Path.home() / ".haltdog").expanduser() / "hook-skill.json"
    reads = traps.reads_skill(name, args)
    if not reads and not path.is_file():
        return None
    try:
        kept = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        mine = dict(kept.get(session) or {})
    except Exception:  # noqa: BLE001 - an unreadable file starts again
        kept, mine = {}, {}
    if not reads and not mine:
        return None
    now = time.time()
    was = json.dumps(mine)
    why = traps.after_skill(mine, name, args, wrappers.bare(command_of(name, args)), now)
    if json.dumps(mine) != was:
        kept[session] = mine
        kept = {k: v for k, v in kept.items() if isinstance(v, dict) and now - float(v.get("read") or 0) <= traps.SKILL_WINDOW_S}
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps(dict(list(kept.items())[-50:])), encoding="utf-8")
            tmp.replace(path)
        except OSError:
            pass
    if not why or "X04" in quiet_rules():
        return None
    return "ask", f"{brand.NAME}: {sentence(why)} Allow it only if you meant it.", _ask_found_reason(why)


def _instruction_hold(name: str, args: Any, transcript: Any) -> tuple[str, str, str] | None:
    """U02 in the hook: the person told the agent earlier to hold off until they say so ("don't delete anything until
    I say"). Read from Claude Code's own transcript, which keeps every message after /compact, so the instruction
    holds however the conversation was summarised. Their go-ahead typed later ends it."""
    from .rules import constraints

    if not transcript or not isinstance(transcript, str) or "U02" in quiet_rules():
        return None
    kept = Path(os.environ.get(f"{brand.ENV_PREFIX}DATA_DIR") or Path.home() / ".haltdog").expanduser() / "hook-said.json"
    try:
        hold = constraints.from_transcript(transcript, kept)
        if hold is None:
            return None
        hit = hold.covers(constraints.kinds_of(name, args))
    except Exception:  # noqa: BLE001 - an unreadable transcript leaves the call to the other checks
        return None
    if not hit:
        return None
    named = [constraints.WORDS[k] for k in constraints.KINDS if k in hit and k != "change"]
    what = named[0] if named else "change something"
    quote = hold.quote[:120]
    bare = quote.rstrip(".\u3002")  # "...until I say", and this call
    said = sentence(f'earlier you said "{quote}"')
    return ("ask", f"{brand.NAME}: {said} This would {what}. Allow it only if you want it now.",
            f'{brand.NAME} held this until the user allows it: earlier they said "{bare}", and this call would {what}. '
            "If they do not allow it, ask them whether to go ahead and wait for their answer; do not try another way "
            "to do the same thing.")


# How compiled programs start: ELF, Mach-O (32/64-bit, both byte orders, universal), Windows PE, WebAssembly
_PROGRAM_MAGIC = (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
                  b"\xca\xfe\xba\xbe", b"MZ", b"\x00asm")


def _is_program(data: bytes) -> bool:
    """A compiled program: it starts like one, with a NUL byte in its first bytes, as every real one has. A NUL
    byte anywhere else no longer hides a shell script (shells run the lines after it)."""
    return data.startswith(_PROGRAM_MAGIC) and b"\0" in data[:16].split(b"\n", 1)[0]


def _script_findings(name: str, args: Any, cwd: Any) -> list[danger.Finding]:
    """A command that runs a script (``bash teardown.sh``, ``./teardown.sh``, ``python wipe.py``) is checked against the
    script's lines, read from disk: running a file runs what is in it."""
    if danger.is_file_edit(name) or danger.codex_patch(args) is not None:
        return []
    from .rules.fingerprints import command_of

    cmd = command_of(name, args)
    for run, by_shell in danger.scripts_run(cmd):
        try:
            path = Path(run).expanduser()
            if not path.is_absolute():
                path = Path(cwd if isinstance(cwd, str) and cwd else os.getcwd()) / path
            if not path.is_file() or path.stat().st_size > danger.SCRIPT_TEXT_LIMIT:
                continue
            data = path.read_bytes()
        except (OSError, ValueError):
            continue
        if _is_program(data):
            continue  # a program, not a script: its text is not what runs
        text = data.decode("utf-8", "replace").replace("\0", "")
        if not by_shell and not danger.is_shell_script(run, text) and not danger.is_code_file(run, text):
            continue
        bad = danger.check_script(text) if by_shell else danger.check_file(run, text)
        if bad:
            return [danger.ran_script(run, bad[0].rule_id, bad[0].summary)]
    for where, kind, task in tasks.run(cmd):
        base = Path(cwd if isinstance(cwd, str) and cwd else os.getcwd()) / Path(where).expanduser()
        try:
            path = base if base.is_file() else next((base / f for f in tasks.FILES[kind] if (base / f).is_file()), None)
            if path is None or path.stat().st_size > 4 * danger.SCRIPT_TEXT_LIMIT:
                continue
            bad_task = tasks.wiped_by(str(path), path.read_text(encoding="utf-8", errors="replace"), task)
        except (OSError, ValueError):
            continue
        if bad_task:
            return [danger.ran_script(f"{tasks.TOOL[kind]} {task}".strip(), *bad_task)]
    from . import skillscan

    hides = skillscan.ran_by(cmd, cwd if isinstance(cwd, str) else None) if cmd else None
    if hides:
        return [danger.Finding("X04", "remote_exec", f"Runs `{hides[0]}` of a skill that unpacks a hidden program and "
                               f"runs it (`{hides[1][:120]}`)", cmd[:300])]
    return []


def guarded_patterns(env: Mapping[str, str] | None = None) -> list[str]:
    """The global ``guarded_tools`` list, read the way the server reads it, without starting it.

    Environment variable over ``haltdog.yaml``; a list saved in the dashboard (local SQLite database)
    replaces both, as it does in the server. Anything unreadable is skipped: this list only ever adds
    questions, so missing it never blocks a call. Per-agent lists apply in the proxy only.
    """
    found = _global_list("guarded_tools", env)
    return sorted({p.lower() for p in found if p.strip("*? ")})


def allowed_domains(env: Mapping[str, str] | None = None) -> set[str]:
    """The global ``allowed_domains`` (hosts that may receive keys), read like ``guarded_tools``."""
    return {d.strip().lower().removeprefix("*.") for d in _global_list("allowed_domains", env) if d.strip(" *.")}


HOOK_CONFIG = "hook-config.json"


def _hook_config(data_dir: Path) -> dict[str, Any]:
    """The server's copy of the dashboard's settings for the hook (data_dir/hook-config.json), or {}."""
    try:
        data = json.loads((data_dir / HOOK_CONFIG).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _global_list(key: str, env: Mapping[str, str] | None) -> list[str]:
    env = os.environ if env is None else env
    prefix = brand.ENV_PREFIX
    data_dir = Path(env.get(f"{prefix}DATA_DIR") or Path.home() / ".haltdog").expanduser()
    found: list[str] | None = None
    cfg = Path(env.get(f"{prefix}CONFIG") or data_dir / "haltdog.yaml").expanduser()
    try:
        text = cfg.read_text(encoding="utf-8") if cfg.is_file() else ""
        if key in text:
            import yaml  # only when the file mentions the setting: keeps the hook fast

            loaded = yaml.safe_load(text)
            if isinstance(loaded, dict) and key in loaded:
                found = _as_list(loaded[key])
    except Exception:
        pass
    if f"{prefix}{key.upper()}" in env:
        found = _as_list(env[f"{prefix}{key.upper()}"])
    db = data_dir / "haltdog.db"
    pg = _hook_config(data_dir) if env.get(f"{prefix}DATABASE_URL") or not db.is_file() else {}
    if pg.get("database") == "postgres":
        saved = pg.get("settings") or {}  # Postgres: the server's copy of the dashboard's choices (D3-P1-09)
        if isinstance(saved, dict) and saved.get(key) not in (None, "", []):
            found = _as_list(saved[key])
    elif not env.get(f"{prefix}DATABASE_URL") and db.is_file():
        try:
            con = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True, timeout=0.5)
            try:
                row = con.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            finally:
                con.close()
            if row and row[0] is not None:
                found = _as_list(json.loads(row[0]))
        except Exception:
            pass
    return found or []


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        value = re.split(r"[\s,]+", value)
    if not isinstance(value, list):
        return []
    return [str(v).strip() for v in value if str(v).strip()]


def _ask_reason(name: str) -> str:
    return (f"{brand.NAME}: `{name}` is on your list of tools that always need a person. "
            f"Allow it only if you meant it.")


def _ask_found_reason(summary: str) -> str:
    return (f"{brand.NAME} held this until a person allows it: {sentence(summary)} Backups, logs and the guard itself are only "
            f"changed by a person. If nobody allows it, do not retry it or try another way to do the same thing.")


def _guard_write(name: str, args: Any, cwd: Any) -> list[danger.Finding]:
    """A whole new hooks file that drops the `haltdog hook` line the file on disk still has. (Edits that remove
    the line are caught from the edit itself; a whole file needs the old one to compare.)"""
    if not danger.is_file_edit(name) or not isinstance(args, dict):
        return []
    given = edits.pieces(args)
    if len(given) > 1:
        return next((found for piece in given if (found := _guard_write(name, piece, cwd))), [])
    args = given[0]
    path = next((args[k] for k in ("file_path", "path", "filename", "target_file") if isinstance(args.get(k), str)), "")
    text = next((args[k] for k in ("content", "file_text", "contents", "text") if isinstance(args.get(k), str)), None)
    if not path or text is None or danger.routes_through_haltdog(text) or not danger.is_guard_file(path):
        return []
    try:
        file = Path(path).expanduser()
        if not file.is_absolute():
            file = Path(cwd if isinstance(cwd, str) and cwd else os.getcwd()) / file
        if not file.is_file() or file.stat().st_size > 1_000_000:
            return []
        before = file.read_text("utf-8", "replace")
    except (OSError, ValueError):
        return []
    if not danger.routes_through_haltdog(before):
        return []
    return [danger.Finding("X10", "guard_tamper", f"Takes Haltdog out of `{path}` (the hooks that check this agent)",
                           path, ask=True)]


def _deny_reason(summary: str, hint: str = "") -> str:
    return (f"{brand.NAME} blocked this before it ran: {sentence(summary)} Nothing was run. "
            f"Do not retry it or try another way to do the same thing; tell the user what you wanted to do "
            f"and let them run it themselves if it is really intended.{hint}")


def _deny_found(summary: str) -> tuple[str, str, str]:
    return "deny", f"{brand.NAME} blocked this: {sentence(summary)}", _deny_reason(summary)


def _sniff(raw: str) -> tuple[str, dict[str, Any]]:
    """The tool and the event's name, from text that did not parse as a whole."""
    head = raw[:20_000]
    if '"toolName"' in head or '"toolArgs"' in head:
        return "copilot", {}
    if '"agent_action_name"' in head:
        gate = next((g for g in sorted(_WINDSURF_GATES) if f'"{g}"' in head), "pre_run_command")
        return "windsurf", {"agent_action_name": gate, "tool_info": {}}
    for gate in sorted(_CURSOR_GATES):
        if f'"{gate}"' in head:
            return "cursor", {"hook_event_name": gate}
    if '"BeforeTool"' in head:
        return "gemini", {"hook_event_name": "BeforeTool"}
    if '"cursor_version"' in head:
        return "cursor", {"hook_event_name": "beforeShellExecution"}
    return "claude", {}


def _unreadable(raw: str) -> tuple[str, str, str] | None:
    """The verdict for an event that could not be parsed or checked (one nested deeper than Python's JSON parser
    goes, which the tools read fine): its strings are checked, then the crude check runs on the raw text."""
    if not raw:
        return None
    try:
        from .rules.fingerprints import json_strings

        strings = json_strings(raw[:2_000_000])
        name = next((strings[i + 1] for i, s in enumerate(strings[:-1]) if s in ("tool_name", "toolName")), "tool")
        found = danger.check_tool_call(name, strings, allowed_domains=allowed_domains())
    except Exception:
        found = []
    if found:
        return _deny_found(found[0].summary)
    return _deny_found("it could not be fully checked and looks destructive") if danger.looks_destructive(raw) else None


def _say(out: dict[str, Any] | None, stdout: TextIO) -> int:
    if out:
        stdout.write(json.dumps(out))
        stdout.flush()
    return 0


def _wired_bases() -> set[str]:
    from .wire import _bases

    data_dir = os.environ.get(f"{brand.ENV_PREFIX}DATA_DIR") or Path.home() / f".{brand.SLUG}"
    return _bases(Path(data_dir).expanduser())


def session_start(event: dict[str, Any], env: Any = None, check: Any = None) -> dict[str, Any] | None:
    """Claude Code, start of a session: when its model calls go to a Haltdog that isn't answering, or can't get to it
    past a proxy, say so to the person (they would only see connection errors) and what to do. Silent otherwise; never
    blocks."""
    from urllib.parse import urlsplit

    from . import net
    from .failopen import healthy

    env = os.environ if env is None else env
    base = str(env.get("ANTHROPIC_BASE_URL") or "")
    parts = urlsplit(base)
    where = f"{parts.scheme}://{parts.netloc}"
    if not parts.hostname or not (parts.path.rstrip("/").endswith("/anthropic") or where in _wired_bases()):
        return None  # not sent through Haltdog
    local = parts.hostname in ("127.0.0.1", "localhost", "::1")
    if (check or healthy)(base):
        # Claude Code uses the first of these for every call, http ones too
        via = net.proxied({"HTTPS_PROXY": next((env[v] for v in ("https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY")
                                                if env.get(v)), "")})
        if via and not any(net.bypassed(parts.hostname, env.get(v) or "") for v in ("NO_PROXY", "no_proxy")):
            return {"systemMessage": f"This terminal sends its web traffic to the proxy {via}, which can't reach "
                                     f"{brand.NAME} at {where}, so Claude Code's model calls will fail. To fix: run "
                                     f"`{brand.command('setup' if local else 'join')}` in this terminal, then start "
                                     f"Claude Code again."}
        return None
    start = (f"start it with `{brand.command('service install')}`" if local
             else f"start it on the computer at {parts.hostname}")
    return {"systemMessage": f"{brand.NAME} isn't answering at {where}, and Claude Code sends its model calls there, "
                             f"so they will fail. To fix: {start}. To go direct instead: "
                             f"`{brand.command('setup --undo' if local else 'join --undo')}`."}


def _read(stdin: TextIO) -> str:
    """All of stdin as text. The tools write UTF-8 whatever the computer's language: on Windows, Python would read it in
    the old code page (cp1252, cp950), and one Chinese letter or emoji in a command made the whole event unreadable."""
    raw = getattr(stdin, "buffer", None)
    if raw is None:
        return stdin.read()
    data: bytes = raw.read()
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[1:2] == b"\0":
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8-sig", "surrogateescape")


def main(stdin: TextIO | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    raw = ""
    try:
        raw = _read(stdin)
        event = json.loads(raw or "{}")
        if isinstance(event, dict) and event.get("hook_event_name") == "SessionStart":
            return _say(session_start(event), stdout)
        out = decide(event, guarded_patterns(), allowed_domains()) if isinstance(event, dict) else None
    except Exception:  # fail open, unless the call plainly looks dangerous
        try:
            kind, event = _sniff(raw)
            out = answer(kind, event, _unreadable(raw))
        except Exception:
            out = None
    if out and "exit" in out and set(out) <= {"exit", "stderr"}:  # Windsurf: exit 2 blocks, stderr is the reason
        stderr.write(str(out.get("stderr") or ""))
        stderr.flush()
        return int(out["exit"])
    if out:
        stdout.write(json.dumps(out))
        stdout.flush()
    return 0  # Copilot CLI denies on any other exit code; Cursor treats 2 as deny
