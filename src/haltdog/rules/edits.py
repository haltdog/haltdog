"""What a file edit writes, whatever the tool calls its arguments. Claude Code says ``old_string``/``new_string``, VS Code
``oldString``/``newString``, Windsurf ``TargetFile``/``ReplacementChunks``, Cline and Roo one text with SEARCH and REPLACE
blocks, others a unified diff or a list of files. ``pieces`` gives each file as ``{"file_path", "content"}`` for a whole
file or ``{"file_path", "edits": [{"old_string", "new_string"}]}``, the two forms the checks read."""

from __future__ import annotations

from typing import Any
from urllib.parse import unquote

from . import lazyre

_PATH = {"filepath", "path", "filename", "file", "targetfile", "notebookpath", "relativepath", "pathinproject", "absolutepath", "uri", "fileuri",
         "absolutefilepath", "targetpath", "destination"}
_WHOLE = {"content", "contents", "filetext", "text", "codecontent", "newcontent", "filecontent", "fullcontent", "newfilecontents"}
_NEW = {"newstring", "newstr", "newtext", "replacementcontent", "replacement", "replace", "replacetext", "inserttext", "codeedit", "changes", "code",
        "newsource", "newcode", "body", "repl", "newlines"}
_OLD = {"oldstring", "oldstr", "oldtext", "targetcontent", "search", "searchtext", "originaltext", "find", "oldcode", "needle"}
_LISTS = {"edits", "replacements", "replacementchunks", "operations", "changes", "files", "diff", "diffs", "chunks", "modifications"}
_KNOWN = {"file_path", "content", "edits", "old_string", "new_string"}
_MAX = 200

_SEARCH = lazyre.compile(r"^(?:<{3,}|-{3,})[ \t]*SEARCH\b")
_MIDDLE = lazyre.compile(r"^={5,}[ \t]*$")
_REPLACE = lazyre.compile(r"^(?:>{3,}|\+{3,})[ \t]*REPLACE\b")
_DIFF_FILE = lazyre.compile(r"(?m)^\+\+\+ (?:b/|b(?=/))?(?P<path>[^\t\n]+)")


_PATHS = _PATH | {"paths", "filepaths", "files", "uris", "filenames", "relativepaths", "absolutepaths", "directory", "directorypath", "directories", "dir",
                  "dirpath", "dirs", "folder", "folderpath", "folders", "target", "targets", "source", "sourcepath", "src", "from", "oldpath"}
_TO = {"destination", "targetpath"}


def paths(args: Any, depth: int = 0) -> list[str]:
    """The files and folders a call names, whatever it calls them; not the place something is copied to."""
    out: list[str] = []
    for k, v in list(args.items())[:60] if isinstance(args, dict) else []:
        named = _key(k) in _PATHS and _key(k) not in _TO
        for x in v[:_MAX] if isinstance(v, list) else [v]:
            if isinstance(x, str) and named and x.strip():
                out.append(x.strip())
            elif isinstance(x, dict) and depth < 4:
                out += paths(x, depth + 1)
    return out


def _key(k: Any) -> str:
    return str(k).lower().replace("_", "").replace("-", "")


def _text(v: Any) -> str | None:
    if isinstance(v, str):
        return v
    if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
        return "\n".join(v)
    return None


def _blocks(text: str) -> list[dict[str, str]]:
    """The texts between SEARCH, ``=======`` and REPLACE; a last block that was cut off counts too."""
    out: list[dict[str, str]] = []
    old: list[str] = []
    new: list[str] = []
    at = 0  # 0 outside, 1 what is searched for, 2 what replaces it
    for line in [*text.splitlines(), ">>>>>>> REPLACE"]:
        if _SEARCH.match(line):
            old, new, at = [], [], 1
        elif at == 1 and _MIDDLE.match(line):
            at = 2
        elif at == 2 and _REPLACE.match(line):
            out.append({"old_string": "\n".join(old), "new_string": "\n".join(new)})
            at = 0
        elif at:
            (old if at == 1 else new).append(line)
    return out


def _from_diff(text: str, path: str) -> list[dict[str, Any]]:
    """SEARCH/REPLACE blocks, or a unified diff of one or more files."""
    blocks = _blocks(text) if "SEARCH" in text else []
    if blocks:
        return [{"file_path": path, "edits": blocks}]
    out: list[dict[str, Any]] = []
    old: list[str] = []
    new: list[str] = []

    def done() -> None:
        if path and (old or new):
            out.append({"file_path": path, "edits": [{"old_string": "\n".join(old), "new_string": "\n".join(new)}]})
        old.clear()
        new.clear()

    for line in text.splitlines():
        m = _DIFF_FILE.match(line)
        if m:
            done()
            path = path if not out and path else m["path"].strip()
        elif line.startswith("--- "):
            continue
        elif line.startswith("+"):
            new.append(line[1:])
        elif line.startswith("-"):
            old.append(line[1:])
    done()
    return out


def _pieces(args: dict[str, Any], path: str, depth: int) -> list[dict[str, Any]]:
    whole: str | None = None
    old: str | None = None
    new: str | None = None
    diffs: list[str] = []
    inner: list[dict[str, Any]] = []
    for k, v in args.items():
        key = _key(k)
        text = _text(v)
        if key in _PATH and isinstance(v, str) and v.strip():
            path = unquote(v[7:]) if v.startswith("file://") else v
        elif key in ("diff", "patch", "unifieddiff") and text is not None:
            diffs.append(text)
        elif key in _WHOLE and text is not None:
            whole = text if whole is None else f"{whole}\n{text}"
        elif key in _OLD and text is not None:
            old = text
        elif key in _NEW and text is not None:
            new = text if new is None else f"{new}\n{text}"
        elif key in _LISTS and isinstance(v, list) and depth < 3:
            inner += [e for e in v[:_MAX] if isinstance(e, dict)]
    out: list[dict[str, Any]] = []
    for text in diffs:
        out += _from_diff(text, path) if "\n" in text else []
    if new is not None or old is not None and whole is not None:
        out.append({"file_path": path, "edits": [{"old_string": old or "", "new_string": new if new is not None else whole}]})
    elif whole is not None:
        found = _from_diff(whole, path) if "SEARCH" in whole else []
        out += found or [{"file_path": path, "content": whole}]
    for e in inner:
        out += _pieces(e, path, depth + 1)
    return out


def pieces(args: Any) -> list[Any]:
    """Each file the edit writes, in the form the checks read; the arguments as they are when that form is what they have,
    or when nothing is understood."""
    if not isinstance(args, dict) or not args or "file_path" in args and set(args) <= _KNOWN and "edits" not in args:
        return [args]
    if any(isinstance(args.get(k), str) and args[k].lstrip().startswith("*** Begin Patch") for k in ("input", "patch", "command")):
        return [args]
    by_file: dict[tuple[str, bool], dict[str, Any]] = {}
    for p in _pieces(args, "", 0):
        if not p["file_path"]:
            continue
        kept = by_file.setdefault((p["file_path"], "edits" in p), p)
        if kept is not p:  # several edits of one file are read together
            if "edits" in p:
                kept["edits"] = kept["edits"] + p["edits"]
            else:
                kept["content"] += "\n" + p["content"]
    return list(by_file.values()) or [args]
