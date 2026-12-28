"""Regular expressions made ready when they are first used.

`haltdog hook` starts anew for every tool call of a coding agent, and most of its time went into compiling some 700
patterns of which an everyday command needs a fraction. ``compile`` takes what ``re.compile`` takes; the pattern is
compiled by its first search, and from then on the call goes straight to it. A pattern that begins with a plain word
(``\\bkubectl\\s...``) is not even compiled for a text without that word."""

from __future__ import annotations

import re
from typing import Any

_FIRST_WORD = re.compile(r"(?:\(\?i\))?\\b([A-Za-z]{2,})(?=\\[sb](?![*?]))")
_METHODS = ("search", "match", "fullmatch", "finditer", "findall", "sub", "subn", "split")


def _either(pattern: str) -> bool:
    """Whether a ``|`` stands outside every group: then the first word is not in every match."""
    if "|" not in pattern:
        return False
    depth, i, n = 0, 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "\\":
            i += 1
        elif c == "[":  # a set: up to its ], which may stand first in it
            i += 2 if pattern[i + 1:i + 2] == "^" else 1
            i += 1 if pattern[i:i + 1] == "]" else 0
            while i < n and pattern[i] != "]":
                i += 2 if pattern[i] == "\\" else 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            return True
        i += 1
    return False


class Lazy:
    def __init__(self, pattern: str, flags: int = 0) -> None:
        self.pattern = pattern
        self.asked = flags
        self._word: str | None = None

    def word(self) -> str:
        """The word every match begins with, in small letters, or ""."""
        if self._word is None:
            m = _FIRST_WORD.match(self.pattern) if isinstance(self.pattern, str) else None
            self._word = m.group(1).lower() if m and not (self.asked & re.X) and not _either(self.pattern) else ""
        return self._word

    def search(self, text: str, *at: int) -> re.Match[str] | None:  # until it is compiled
        word = self.word()
        if word and text.isascii() and word not in text.lower():
            return None
        return self.ready().search(text, *at)

    def ready(self) -> re.Pattern[str]:
        rx = re.compile(self.pattern, self.asked)
        for name in _METHODS:  # an attribute of its own is found before __getattr__ is asked
            setattr(self, name, getattr(rx, name))
        self.flags, self.groups, self.groupindex = rx.flags, rx.groups, rx.groupindex
        return rx

    def __getattr__(self, name: str) -> Any:  # only while nothing has been compiled
        if name.startswith("__"):
            raise AttributeError(name)
        return getattr(self.ready(), name)

    def __repr__(self) -> str:
        return f"lazyre.compile({self.pattern!r})"


def compile(pattern: str, flags: int = 0) -> Any:  # noqa: A001 - stands where re.compile stood
    return Lazy(pattern, int(flags))
