"""What `make clean`, `just clean` and `npm run clean` run: the lines stand in a Makefile, a justfile or package.json.

A line there that wipes a whole folder is as final as typed in the terminal, and more easily overlooked. Only the task
that is run is read, with the ones it runs first; nothing is guessed about a variable that is not set in the file."""

from __future__ import annotations

import json
import posixpath
import re
import shlex

from . import lazyre

FILES = {"make": ("Makefile", "makefile", "GNUmakefile"), "just": ("justfile", "Justfile", ".justfile"), "node": ("package.json",)}
TOOL = {"make": "make", "just": "just", "node": "npm run"}  # how it is told
_MAKERS = {"make": "make", "gmake": "make", "just": "just", "npm": "node", "pnpm": "node", "yarn": "node", "bun": "node"}
_HINT = lazyre.compile(r"(?<![\w./-])(?:g?make|just|npm|pnpm|yarn|bun)(?![\w./-])")
_NPM_RUN = {"run", "run-script", "rum", "urn"}
_NPM_OWN = {"test": "test", "t": "test", "tst": "test", "start": "start", "stop": "stop", "restart": "restart"}
_FILE = lazyre.compile(r"(?:^|/)(?:(?:GNUm|M|m)akefile|\.?[Jj]ustfile|package\.json|[\w.-]+\.(?:mk|just))$")
_RULE = lazyre.compile(r"^([\w./%$(){}@ '\"=*+-]{1,200}?)\s*::?(?!=)\s*([^=\n;]*)(?:;\s*(.*))?$")
_SET = lazyre.compile(r"^(?:export\s+|override\s+)*([A-Za-z_][\w.-]*)\s*(?::{0,3}|\?|\+)=\s*(.*?)\s*$")
_USE = lazyre.compile(r"\$\(([\w.-]+)\)|\$\{([\w.-]+)\}|\{\{\s*([\w-]+)\s*\}\}")


_DELETES = lazyre.compile(r"(?i)\b(?:rm|rmdir|rd|del|find|shred|srm|mkfs\w*|dd|wipefs|unlink|rimraf|rsync|chmod|chown|format|diskutil|Remove-Item|"
                          r"trash|git\s+clean|python\d?|node|perl|ruby|sudo)\b")


def is_task_file(path: str) -> bool:
    return _FILE.search((path or "").replace("\\", "/")) is not None


def run(cmd: str) -> list[tuple[str, str, str]]:
    """(folder or file, which kind, task or "" for the first one) for each task a command runs."""
    if not cmd or _HINT.search(cmd) is None or len(cmd) > 20_000:
        return []
    out: list[tuple[str, str, str]] = []
    cwd = ""
    for part in re.split(r"&&|\|\||[;|&\n]", cmd):
        try:
            words = shlex.split(part)
        except ValueError:
            words = part.split()
        while words and (words[0] in ("sudo", "time", "env", "exec") or re.fullmatch(r"\w+=\S*", words[0])):
            words = words[1:]
        if not words:
            continue
        if words[0] == "cd" and len(words) == 2:
            cwd = posixpath.join(cwd, words[1])
            continue
        kind = _MAKERS.get(posixpath.basename(words[0]))
        if kind is None:
            continue
        where, tasks, i, dry = cwd, [], 1, False
        while i < len(words):
            w = words[i]
            if w in ("-C", "--directory", "-f", "--file", "--makefile", "--justfile", "-d", "--working-directory", "--prefix",
                     "--cwd", "--dir") and i + 1 < len(words):
                where = posixpath.join(where, words[i + 1])
                i += 1
            elif w in ("-n", "--dry-run", "--just-print", "--recon", "--list", "-l", "--summary", "--show"):
                dry = True
            elif w == "--":
                break
            elif not w.startswith("-") and "=" not in w:
                tasks.append(w)
            i += 1
        if dry:
            continue
        if kind == "node":
            if not tasks:
                continue
            tool = posixpath.basename(words[0])
            if tasks[0] in _NPM_RUN:
                tasks = tasks[1:2]
            elif tasks[0] in _NPM_OWN and tool != "bun":
                tasks = [_NPM_OWN[tasks[0]]]
            elif tool in ("yarn", "pnpm", "bun"):
                tasks = tasks[:1]
            else:
                continue
        out += [(where, kind, t) for t in (tasks[:8] or [""])]
    return out[:8]


def _expand(line: str, names: dict[str, str]) -> str:
    for _ in range(4):
        new = _USE.sub(lambda m: names.get(m[1] or m[2] or m[3], m[0]), line)
        if new == line or len(new) > 20_000:
            break
        line = new
    return line.replace("$(HOME)", "$HOME").replace("$(CURDIR)", ".").replace("$$", "$")


def lines(text: str, just: bool = False) -> dict[str, tuple[list[str], list[str]]]:
    """task -> (the lines it runs, the tasks it runs first). The first task also stands under ""."""
    text = text[:400_000]
    out: dict[str, tuple[list[str], list[str]]] = {}
    if text.lstrip()[:1] == "{":
        try:
            scripts = json.loads(text).get("scripts")
        except (ValueError, AttributeError, RecursionError):
            return {}
        for name, line in (scripts.items() if isinstance(scripts, dict) else ()):
            if isinstance(line, str):
                more = [n for n in (f"pre{name}", f"post{name}") if isinstance(scripts.get(n), str)]
                more += [m[1] for m in re.finditer(r"\b(?:npm|pnpm|yarn|bun)\s+run\s+([\w:.-]+)", line)]
                out[str(name)] = ([line], more)
        return out
    names: dict[str, str] = {}
    now: list[str] = []
    for raw in re.sub(r"\\\r?\n[\t ]*", " ", text).splitlines():
        if raw[:1] in ("\t", " ") and raw.strip():
            for t in now:
                out[t][0].append(raw.strip().lstrip("@-+"))
            continue
        line = raw.split(" #", 1)[0].rstrip()
        if not line or line.startswith("#"):
            continue
        s = _SET.match(line)
        if s:
            names[s[1]] = s[2].strip("'\"") if just else s[2]
            continue
        r = _RULE.match(line)
        if not r:
            now = []
            continue
        heads = r[1].split()
        if just:  # `clean dir='build':` takes an argument
            heads = heads[:1]
        now = [h for h in heads if not h.startswith(".")]
        for t in now:
            had = out.setdefault(t, ([], []))
            had[1].extend(r[2].split())
            if r[3]:
                had[0].append(r[3])
            out.setdefault("", ([], [t]))
    return {t: ([_expand(x, names) for x in ls], [_expand(x, names) for x in first]) for t, (ls, first) in out.items()}


def wipes(path: str, text: str) -> dict[str, tuple[str, str]]:
    """task -> (rule, what it does) for the tasks of a file that wipe a whole folder of the person's or the system's."""
    from .danger import check_script

    found = lines(text, just="justfile" in path.lower() or path.endswith(".just"))
    out = {}
    lines_seen: dict[str, bool] = {}  # tasks share most of their lines: each is looked at once
    for task, (own, _) in list(found.items())[:400]:
        for line in own:
            if line not in lines_seen and len(lines_seen) < 300:
                lines_seen[line] = _DELETES.search(line) is not None and any(
                    f.category == "destructive_fs" and not f.ask for f in check_script(line))
    if not any(lines_seen.values()):
        return {}
    for task in list(found)[:400]:
        said = "\n".join(x for x in script(found, task).splitlines() if lines_seen.get(x))
        bad = next((f for f in check_script(said) if f.category == "destructive_fs" and not f.ask), None) if said else None
        if bad:
            out[task] = (bad.rule_id, bad.summary)
    return out


def wiped_by(path: str, text: str, task: str) -> tuple[str, str] | None:
    from .danger import check_script

    said = script(lines(text, just="justfile" in path.lower() or path.endswith(".just")), task)
    bad = next((f for f in check_script(said) if f.category == "destructive_fs" and not f.ask), None) if said else None
    return (bad.rule_id, bad.summary) if bad else None


def script(all_lines: dict[str, tuple[list[str], list[str]]], task: str) -> str:
    """Everything one task runs, the tasks it needs first."""
    done: list[str] = []
    todo, seen = [task], set()
    while todo and len(seen) < 60:
        t = todo.pop()
        if t in seen or t not in all_lines:
            continue
        seen.add(t)
        done += all_lines[t][0]
        todo += all_lines[t][1]
    return "\n".join(done)
