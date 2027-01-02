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


def _same_case(text: str) -> str:
    """Small letters, as a pattern that minds no capitals reads them: `\u0130` and `\u0131` are an i to it, `\u017f` is an s."""
    return text.lower() if text.isascii() else text.replace("\u0130", "i").lower().replace("\u0131", "i").replace("\u017f", "s")


_LONG = 20_000  # characters
_last: tuple[str, str] = ("", "")  # the text asked about last, and what it came to: a dozen patterns go through the same one


def _small(text: str) -> str:
    global _last
    was, small = _last  # (read at once, so that two threads can't mix theirs)
    if was is not text:
        small = _same_case(text)
        _last = (text, small) if len(text) <= _LONG else ("", "")
    return small


class Holding:
    """A pattern of which every match holds one of ``words``: a text with none of them is not gone through at all."""

    def __init__(self, rx: Any, words: tuple[str, ...]) -> None:
        self.rx, self.words, self.pattern = rx, words, rx.pattern
        self.any_case = bool((rx.asked if isinstance(rx, Lazy) else rx.flags) & re.I) or rx.pattern.startswith("(?i)")

    def _in(self, text: str, at: tuple[int, ...] = ()) -> bool:
        if at and len(text) > _LONG:
            return True  # a place in a long text: going through all of it each time would take far longer than the place itself
        if self.any_case:
            text = _small(text)
        for word in self.words:
            if word in text:
                return True
        return False

    def search(self, text: str, *at: int) -> re.Match[str] | None:
        return self.rx.search(text, *at) if self._in(text, at) else None  # type: ignore[no-any-return]

    def finditer(self, text: str, *at: int) -> Any:
        return self.rx.finditer(text, *at) if self._in(text, at) else iter(())

    def sub(self, new: Any, text: str, count: int = 0) -> str:
        return self.rx.sub(new, text, count) if self._in(text) else text  # type: ignore[no-any-return]

    def __getattr__(self, name: str) -> Any:  # what else a pattern can do, it does itself
        if name.startswith("__") or name == "rx":
            raise AttributeError(name)
        return getattr(self.rx, name)


def holding(rx: Any, words: tuple[str, ...]) -> Any:
    return Holding(rx, words) if words else rx
