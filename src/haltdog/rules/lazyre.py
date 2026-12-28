"""Regular expressions made ready when they are first used.

`haltdog hook` starts anew for every tool call of a coding agent, and most of its time went into compiling some 700
patterns of which an everyday command needs a fraction. ``compile`` takes what ``re.compile`` takes; the pattern is
compiled by its first search, and from then on the call goes straight to it."""

from __future__ import annotations

import re
from typing import Any

_METHODS = ("search", "match", "fullmatch", "finditer", "findall", "sub", "subn", "split")


class Lazy:
    def __init__(self, pattern: str, flags: int = 0) -> None:
        self.pattern = pattern
        self.asked = flags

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
