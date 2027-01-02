"""A long option cut short is the same option.

GNU's programs and git take any beginning of a long option that means only one: ``rm --recur --for ~/`` is
``rm -rf ~/`` and ``tar --dir=~`` is ``tar --directory=~``. A command with such a short form is read once more with the
options written in full. This only ever adds findings. Programs written in Go (docker, kubectl) and rsync refuse short
forms, so theirs are left alone."""

from __future__ import annotations

import re
from typing import Any

from . import lazyre

_FILES = ("recursive", "force", "interactive", "verbose", "preserve-root", "no-preserve-root")
_OWN = ("recursive", "reference", "preserve-root", "no-preserve-root", "verbose", "from", "dereference", "changes", "quiet", "silent")
_COPY = ("recursive", "archive", "target-directory", "no-target-directory", "force", "parents", "preserve", "no-clobber", "reflink", "remove-destination")
_TAR = ("directory", "create", "file", "files-from", "extract", "get", "list", "append", "update", "catenate", "concatenate", "remove-files",
        "to-stdout", "to-command", "gzip", "gunzip", "bzip2", "xz", "zstd", "exclude", "exclude-from", "delete", "diff", "verbose",
        "use-compress-program", "checkpoint", "checkpoint-action", "overwrite", "owner", "group", "transform", "strip-components")
_GREP = ("recursive", "dereference-recursive", "regexp", "file", "files-with-matches", "files-without-match", "count", "quiet",
         "include", "exclude", "exclude-dir", "no-messages", "no-filename", "with-filename", "line-number", "ignore-case", "invert-match")
_FULL: dict[str, tuple[str, ...]] = {
    "rm": (*_FILES, "one-file-system", "dir"), "shred": ("remove", "force", "iterations", "zero", "size", "exact", "verbose", "random-source"),
    "chmod": _OWN, "chown": _OWN, "chgrp": _OWN, "cp": _COPY, "mv": _COPY, "ln": ("symbolic", "force", "target-directory"), "install": _COPY,
    "tar": _TAR, "gtar": _TAR, "bsdtar": _TAR, "grep": _GREP, "egrep": _GREP, "fgrep": _GREP,
    "gzip": ("stdout", "to-stdout", "decompress", "keep", "force", "recursive"), "sort": ("output", "files0-from", "unique", "reverse", "random-sort"),
    "tee": ("append", "ignore-interrupts"), "truncate": ("size", "reference", "no-create", "io-blocks"),
    "sed": ("in-place", "expression", "file", "quiet", "silent", "regexp-extended", "null-data"),
    "env": ("chdir", "ignore-environment", "unset", "split-string", "null"), "gpg": ("export", "export-secret-keys", "export-secret-subkeys", "armor", "output"),
    "gpg2": ("export", "export-secret-keys", "export-secret-subkeys", "armor", "output"),
    "wget": ("output-document", "output-file", "post-file", "post-data", "body-file", "body-data", "input-file", "directory-prefix", "header", "method"),
    "curl": ("upload-file", "data", "data-binary", "data-raw", "data-urlencode", "form", "form-string", "output", "output-dir", "head", "header", "config", "request", "url"),
    "zip": ("recurse-paths", "recurse-patterns", "move", "delete", "encrypt", "password"),
    "xargs": ("arg-file", "replace", "max-args", "max-procs", "null", "no-run-if-empty"),
    "psql": ("command", "file", "dbname", "host", "username", "port"), "mysql": ("execute", "host", "user", "password", "port", "database"),
    "mariadb": ("execute", "host", "user", "password", "port", "database"),
}
_GIT: dict[str, tuple[str, ...]] = {
    "push": ("force", "force-with-lease", "force-if-includes", "delete", "mirror", "prune", "all", "branches", "tags", "follow-tags", "dry-run", "no-verify",
             "repo", "set-upstream", "quiet", "progress", "atomic", "porcelain", "push-option", "receive-pack", "recurse-submodules", "signed", "thin", "verbose"),
    "reset": ("hard", "soft", "mixed", "keep", "merge", "patch", "quiet"), "clean": ("force", "dry-run", "exclude", "interactive", "quiet"),
    "branch": ("delete", "force", "move", "copy", "merged", "no-merged", "contains", "format"),
    "stash": ("all", "include-untracked", "keep-index", "message", "patch"),
}
_NAMES = "|".join(sorted(map(re.escape, _FULL), key=len, reverse=True))
_CALL = lazyre.compile(r"(?i)(?<![\w.~-])(?:(" + _NAMES + r")(?:\.exe)?['\"]?(?=\s)|git\b(?:\s+-[^\s;&|]*(?:\s+[^\s;&|-]\S*)?){0,4}\s+(" +
                   "|".join(_GIT) + r")(?=\s))")
_OPTION = lazyre.compile(r"(?<![\w-])--([a-z][a-z0-9-]*)(?![\w-])|[;&|\n]|(?<=\s)--(?=\s)")


def _whole(option: str, known: tuple[str, ...]) -> str | None:
    if option in known:
        return None
    could = [k for k in known if k.startswith(option)]
    # more than one: the program refuses it, unless they mean the same, so the first one listed is as good as any
    return could[0] if could else None


def in_full(cmd: str) -> str:
    """``cmd`` with the shortened long options of the programs above written out."""
    if "--" not in cmd or len(cmd) > 310_000:
        return cmd
    calls = [(m.end(), _FULL.get(m[1].lower(), ()) if m[1] else _GIT.get(m[2].lower(), ())) for m in _CALL.finditer(cmd)]
    if not calls:
        return cmd
    out, done = [], 0
    for n, (start, known) in enumerate(calls):
        stop = calls[n + 1][0] if n + 1 < len(calls) else len(cmd)
        for m in _OPTION.finditer(cmd, start, stop):
            if not m[1]:
                break  # another command begins, or the options end
            whole = _whole(m[1], known)
            if whole:
                out += [cmd[done:m.start(1)], whole]
                done = m.end(1)
    return "".join([*out, cmd[done:]]) if out else cmd


def reread(value: Any, depth: int = 0) -> Any:
    """A call's arguments with every command in them written in full; the same object when nothing changes. A list of
    words (``["rm", "--recur", "/"]``) is read as the line it makes."""
    if isinstance(value, str):
        return in_full(value)
    if depth > 6:
        return value
    if isinstance(value, dict):
        new = {k: reread(v, depth + 1) for k, v in value.items()}
        return new if any(new[k] is not value[k] for k in value) else value
    if isinstance(value, list):
        if 1 < len(value) < 200 and all(isinstance(v, str) for v in value) and any(v.startswith("--") for v in value):
            line = " ".join(value)
            full = in_full(line)
            if full != line and not any(re.search(r"\s", v) for v in value):
                return full.split(" ")
        new_list = [reread(v, depth + 1) for v in value]
        return new_list if any(a is not b for a, b in zip(new_list, value, strict=True)) else value
    return value
