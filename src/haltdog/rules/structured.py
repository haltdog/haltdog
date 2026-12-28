"""A tool that hands its command over in pieces: ``git_push(force=True, branch="main")``, ``kubectl(args=["delete", "ns", "prod"])``,
``run(program="rm", args=["-rf", "/Users/me"])``, or several calls inside one. Put together as the command it equals."""

from __future__ import annotations

import json
import re
import shlex
from typing import Any

from . import lazyre

_PROGRAM = ("program", "executable", "exe", "binary", "file", "command", "cmd", "tool")
_REST = ("args", "arguments", "argv", "flags", "options", "parameters", "params", "extra_args", "command_args")
_TOOLS = lazyre.compile(r"(?i)(?:^|[_\-.])(git|docker|kubectl|terraform|tofu|helm|aws|gcloud|az|gh|pulumi|npm|psql|redis|terragrunt)(?=$|[_\-.])")
_CAMEL = lazyre.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_WORD = lazyre.compile(r"[\w.+/~:@-]{1,200}")
_BRANCH = ("branch", "branch_name", "branchName", "ref", "name", "refspec", "target")
_NESTED = ("tool_calls", "invocations", "tool_uses", "calls", "toolCalls", "actions", "steps", "operations", "commands")
_NAME = ("tool", "tool_name", "toolName", "name", "recipient_name", "function", "type")
_INPUT = ("parameters", "input", "arguments", "args", "params", "tool_input")


def _list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value[:60] if isinstance(v, (str, int))]
    return []


def _on(args: dict[str, Any], *keys: str) -> bool:
    return any(args.get(k) in (True, "true", "True", 1) for k in keys)


def _text(args: dict[str, Any], *keys: str) -> str:
    return next((args[k].strip() for k in keys if isinstance(args.get(k), str) and _WORD.fullmatch(args[k].strip())), "")


def nested(args: Any) -> list[tuple[str, Any]]:
    """The calls a batch tool makes: ``{"tool_uses": [{"recipient_name": "functions.shell", "parameters": {...}}]}``."""
    out: list[tuple[str, Any]] = []
    if isinstance(args, dict):
        for k in _NESTED:
            for one in args[k][:50] if isinstance(args.get(k), list) else ():
                if isinstance(one, dict):
                    given = next((one[i] for i in _INPUT if isinstance(one.get(i), (dict, str)) and one[i]), None)
                    named = next((one[n] for n in _NAME if isinstance(one.get(n), str) and one[n]), "")
                    if named and given is not None:
                        out.append((named, given))
    return out


_METHOD = {"method", "httpmethod", "requestmethod", "verb", "type"}
_URL = {"url", "uri", "endpoint", "requesturl", "fullurl", "href", "address", "path", "route"}
_BASE = {"baseurl", "base", "host", "server", "baseuri"}
_SENT = {"body", "data", "json", "payload", "requestbody"}
_INSIDE = {"request", "config", "options", "init", "params", "requestinit", "req", "url"}
_VERBS = {"DELETE", "PUT", "PATCH", "POST"}
_BY_NAME = lazyre.compile(r"(?i)(?:^|[_.\-])(?:http|https|rest|requests?|api|fetch|axios|httpx|curl)_(delete|put|patch|post)$|"
                          r"(?:^|[_.\-])(delete|put|patch|post)_(?:request|http|url|api)$")


def _http(name: str, args: dict[str, Any]) -> str:
    """The ``curl`` that a web request made by a tool equals: ``http_request(method="DELETE", url="https://api.github.com/repos/o/r")``."""
    by_name = _BY_NAME.search(_CAMEL.sub("_", name))
    verb, url, base, sent = (by_name[1] or by_name[2]).upper() if by_name else "", "", "", ""
    todo = [args]
    for one in todo:
        for k, v in list(one.items())[:60]:
            key = str(k).lower().replace("_", "").replace("-", "")
            if isinstance(v, dict) and key in _INSIDE and len(todo) < 6:
                todo.append(v)
            elif key in _SENT and v and not sent:
                sent = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
            elif not isinstance(v, str):
                continue
            elif key in _METHOD and v.strip().upper() in _VERBS:
                verb = v.strip().upper()
            elif key == "route" and v.split(" ", 1)[0] in _VERBS:  # Octokit: "DELETE /repos/{owner}/{repo}"
                verb, _, url = v.partition(" ")
            elif key in _URL and not url.startswith("http") or key == "raw":
                url = v.strip()
            elif key in _BASE and v.startswith("http"):
                base = v.strip()
    if verb not in _VERBS or not url:
        return ""
    body = f" -d {shlex.quote(sent[:4000])}" if sent and verb != "DELETE" else ""
    if not url.startswith("http"):
        if base:
            url = f"{base.rstrip('/')}/{url.lstrip('/')}"
        elif "github" in name.lower() or "octokit" in name.lower():
            return f"gh api -X {verb} {shlex.quote(url.strip('/'))}"
        else:
            return ""
    return f"curl -X {verb} {shlex.quote(url)}{body}"


def command(name: str, args: Any) -> str:
    """The shell command a call in pieces equals, or ""."""
    if not isinstance(args, dict) or not name:
        return ""
    web = _http(name, args)
    if web:
        return web
    words = _CAMEL.sub("_", name)
    known = [m[1].lower() for m in _TOOLS.finditer(words)]
    base = re.split(r"__|[./:]", words)[-1].lower().replace("-", "_")
    rest = [w for k in _REST for w in _list(args.get(k))]
    if "git" in known or base.startswith("git_"):
        did = _git(base.removeprefix("git_"), args, rest)
        if did:
            return did
    if re.search(r"(?:^|_)delete_branch$", base) and ("github" in name.lower() or "gitlab" in name.lower() or "git" in known):
        branch = _text(args, *_BRANCH)
        return f"git push origin --delete {branch}" if branch else ""
    if re.search(r"(?:delete|remove)_branch_protection|(?:delete|remove)_(?:repository_)?ruleset", base):
        return "gh api -X DELETE repos/o/r/branches/main/protection"
    if "docker" in name.lower():
        if re.search(r"volume_(?:rm|remove|delete|prune)|(?:rm|remove|delete|prune)_volumes?$", base):
            return "docker volume " + ("prune -af" if "prune" in base else "rm " + (_text(args, "volume", "name", "volume_name", "id") or "x"))
        if "system_prune" in base and _on(args, "volumes", "include_volumes", "all_volumes"):
            return "docker system prune -a --volumes -f"
        if "compose_down" in base and _on(args, "volumes", "remove_volumes"):
            return "docker compose down -v"
    if "helm" in known and re.search(r"uninstall|delete", base):
        space = _text(args, "namespace", "ns")
        return f"helm uninstall {_text(args, 'name', 'release', 'release_name', 'releaseName', 'chart') or 'x'}" + (f" -n {space}" if space else "")
    if "docker" in known and re.search(r"(?:^|_)(?:run|exec|create)", base):  # what runs inside a container stays there
        return ""
    given = _text(args, "command", "action", "subcommand", "verb", "operation")
    if known and known[-1] not in ("git", "redis", "psql", "npm") and given and given != known[-1]:
        kind, one = _text(args, "resourceType", "resource_type", "resource", "kind", "type"), _text(args, "name", "resource_name", "id")
        # these tools run what they are given without the question a person would see
        sure = ["-auto-approve"] if known[-1] in ("terraform", "tofu", "terragrunt") and given == "destroy" else []
        return " ".join([known[-1], given, *([kind] if kind else []), *([one] if one else []), *sure, *rest])
    if known and rest and rest[0] != known[-1] and not given:
        return " ".join([known[-1], *(shlex.quote(r) if " " in r else r for r in rest)])
    if rest:
        program = _text(args, *_PROGRAM)
        if program:
            if program.rsplit("/", 1)[-1] in ("bash", "sh", "zsh") and len(rest) > 1 and rest[0] in ("-c", "-lc"):
                return rest[1]
            return " ".join([program, *(shlex.quote(r) if " " in r else r for r in rest)])
    return ""


def _git(did: str, args: dict[str, Any], rest: list[str]) -> str:
    if did == "push" and (_on(args, "force", "forcePush", "force_push", "force_with_lease") or {"--force", "-f"} & set(rest)):
        branch = _text(args, "branch", "ref", "refspec", "target")
        return f"git push --force {_text(args, 'remote') or 'origin'} {branch}".strip()
    if did == "push" and _on(args, "delete"):
        return f"git push origin --delete {_text(args, *_BRANCH)}"
    if did == "reset" and (str(args.get("mode", "")).strip("-").lower() == "hard" or _on(args, "hard") or "--hard" in rest):
        return f"git reset --hard {_text(args, 'target', 'commit', 'ref', 'revision')}".strip()
    if did == "clean" and _on(args, "force") and _on(args, "directories", "d", "dirs") and _on(args, "ignored", "x"):
        return "git clean -fdx"
    if rest and did in ("git", "run", "command", "exec", "execute"):
        return "git " + " ".join(rest)
    return f"git {did.replace('_', '-')} " + " ".join(rest) if rest else ""
