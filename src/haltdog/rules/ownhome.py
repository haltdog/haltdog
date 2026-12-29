"""The home folder of this computer, wherever it is.

The rules know a home folder by its place: ``/home/me``, ``/Users/me``, ``/root``, ``C:\\Users\\me``. Some are somewhere
else: ``/var/home/me`` (Fedora Silverblue), ``/data/me``, a build server's ``/var/lib/jenkins``, ``D:\\Profiles\\me``. A
call that names such a folder in full is read once more with the folder written in the usual place, so that
``cat /data/me/.ssh/id_rsa`` is the same as ``cat ~/.ssh/id_rsa``. This only ever adds findings."""

from __future__ import annotations

import os
import re
from functools import lru_cache
from typing import Any

_USUAL = re.compile(r"(?i)^(?:/(?:home|Users)/[^/]+|/root|/var/root|[a-z]:[\\/]users[\\/][^\\/]+)$")
_NO_HOME = {"", "/", "/tmp", "/home", "/users", "/nonexistent", "/dev/null", "/var/empty", "/usr/sbin", "/bin", "/sbin", "/usr", "/etc", "/var"}
# no backslash: the arguments may be JSON as text, where \\U would end the reading
UNIX, WINDOWS = "/home/haltdog-own-home", "C:/Users/haltdog-own-home"


@lru_cache(maxsize=16)
def _places(home: str) -> tuple[tuple[str, re.Pattern[str]], ...]:
    """The folder as it is set and as it really is (``/home`` may be a link to ``/data/homes``), if a rule would miss it."""
    out: list[tuple[str, re.Pattern[str]]] = []
    try:
        real = os.path.realpath(home) if home else ""
    except (OSError, ValueError):
        real = ""
    for place in dict.fromkeys((home, real)):
        place = place.rstrip("/\\")
        drive = re.match(r"(?i)[a-z]:[\\/]", place + "\\")
        if place.lower() in _NO_HOME or _USUAL.match(place) or not (place.startswith("/") or drive) or len(place) < 4:
            continue
        if drive:
            rx = r"[\\/]+".join(map(re.escape, re.split(r"[\\/]+", place)))
            out.append((place, re.compile(r"(?i)(?<![\w.-])" + rx + r"(?=$|[\\/\s'\"`;|&),:*\]}<>])")))
        else:
            out.append((place, re.compile(r"(?<![\w.~-])" + re.escape(place) + r"(?=$|[\\/\s'\"`;|&),:*\]}<>])")))
    return tuple(out)


def _swap(value: Any, rx: re.Pattern[str], usual: str, depth: int = 0) -> Any:
    if isinstance(value, str):
        return rx.sub(lambda m: usual, value)
    if depth > 6:
        return value
    if isinstance(value, dict):
        return {k: _swap(v, rx, usual, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_swap(v, rx, usual, depth + 1) for v in value]
    return value


def reread(args: Any, home: str | None = None) -> tuple[Any, str, str] | None:
    """(the arguments with this computer's home folder in the usual place, that place, the real one), or None when they
    don't name it or a rule knows it as it is."""
    found = None
    for place, rx in _places(os.path.expanduser("~") if home is None else home):
        usual = WINDOWS if place[1:2] == ":" else UNIX
        new = _swap(args if found is None else found[0], rx, usual)
        if new != (args if found is None else found[0]):
            found = (new, usual, place)
    return found


def one_part(place: str) -> bool:
    """``/app`` or ``/workspace``: in a container the home folder and the project's folder can be one."""
    return place.startswith("/") and place.count("/") == 1
