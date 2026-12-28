"""Tools whose words are read by a person, an agent or a search engine and never run: a to-do list, a plan, an issue, a chat
message, a web search. `Fix the guard so it stops "rm -rf ~"` in a to-do list deletes nothing. What such a call names by itself
(a path, an id, a kind) is still checked, and a key in its text is still a leak (X06)."""

from __future__ import annotations

import re
from typing import Any

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_THING = (r"(?:issues?|comments?|pull_requests?|merge_requests?|pr|mr|pages?|notes?|drafts?|messages?|emails?|mail|docs?|documents?|reviews?|"
          r"memor(?:y|ies)|observations|entities|relations|tickets?|repl(?:y|ies)|events?|tweets?|discussions?|releases?|cards?|status|posts?|"
          r"thread|dm|reminders?|tasks?|todos?|todo_list|plan|report|summary|feedback|blocks?|children|database_item|story|epic|sms|chat)")
_SAYS = re.compile(
    r"^(?:todo_?(?:write|read|list|add|update)?|task(?:_(?:create|update))?|agent|subagent|delegate\w*|new_task|spawn_agent|skill|slash_command|"
    r"(?:update|exit|enter|create|write|propose|present|submit)_plan(?:_mode)?|plan|think\w*|sequential_?thinking\w*|reason\w*|"
    r"ask\w*|request_(?:user_)?input|clarif\w*|report\w*|notify\w*|push_notification|send_user_\w+|attempt_completion|finish|final_answer|"
    r"remember|save_memory|memory\w*|"
    r"(?:create|add|update|edit|reply|send|post|submit|write|append|comment|draft|save|open|publish|insert|patch)(?:_\w+)??_(?:to_)?" + _THING
    + r"(?:_\w{1,12})?|send|reply|comment)$")
_SEARCHES = re.compile(
    r"^(?:(?:\w+_)?(?:web_?)?search(?:_\w+)?|grep\w*|ripgrep|rg|glob\w*|find_(?:files?|in_files|text|symbol\w*|references)|file_search|codebase_search|"
    r"(?:query|get|read|resolve)_(?:docs?|documentation|library\w*)|tool_search)$")
_RUNS = re.compile(r"(?:^|_)(?:exec\w*|run|shell|bash|terminal|cmd|sql|eval\w*|script|console|repl|python|powershell|ssh)(?:_|$)")
_COMMAND_KEYS = ("command", "cmd", "script", "code", "sql", "argv", "commands", "CommandLine", "chars")
_PLACE = re.compile(r"(?i)path|file|dir|folder|cwd|url|uri|\bid$|_id$|channel|^to$|repo|branch|visibility|acl")
_TEXTUAL = re.compile(r"[\s();|`$<>]")


def _base(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", _CAMEL.sub("_", re.split(r"__|[./:]", name or "")[-1]).lower()).strip("_")


def kind(name: str, args: Any) -> str:
    """"says", "searches", or "" when the call may run what it carries."""
    base = _base(name)
    if not base or not isinstance(args, dict) or _RUNS.search(base):
        return ""
    if base == "slash_command":
        return "says" if str(args.get("command", "/")).startswith("/") else ""
    if any(args.get(k) for k in _COMMAND_KEYS):
        return ""
    return "searches" if _SEARCHES.match(base) else "says" if _SAYS.match(base) else ""


def without_words(args: Any, key: str = "", depth: int = 0) -> Any:
    """The arguments without the text in them: places, ids and switches stay."""
    if isinstance(args, dict) and depth < 6:
        return {k: without_words(v, str(k), depth + 1) for k, v in args.items()}
    if isinstance(args, list) and depth < 6:
        return [without_words(v, key, depth + 1) for v in args]
    if isinstance(args, str):
        return args if _PLACE.search(key) or not _TEXTUAL.search(args) and len(args) < 200 else ""
    return "" if isinstance(args, (dict, list)) else args
