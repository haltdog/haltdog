"""Split a byte stream into Server-Sent-Event blocks without changing a byte."""

from __future__ import annotations

import json
import re
from typing import Any

_LINE_END = re.compile(r"\r\n|\n|\r")  # the only line ends of an event stream; U+2028 or a form feed is text
_SEPARATORS = (b"\r\n\r\n", b"\n\n", b"\r\r", b"\n\r\n")
_LOOSE = json.JSONDecoder(strict=False)
_GAP = " \t\r\n,\ufeff\x1e\x00"  # what may stand around JSON: blanks, a byte order mark, the record sign of json-seq


class Unparsed(str):
    """Event data that is JSON nested deeper than Python's parser goes. A JavaScript client reads it, so the
    proxy checks its strings (see forward._deep_call)."""


class WithMore(dict):
    """An object with more JSON behind it (``{...}{...}``), which ``more`` holds: a client that reads the first one goes by
    this, one that reads the last by that, so what stands in ``more`` is checked too."""

    more = ""


def read_loosely(text: str) -> Any:
    """JSON as a lenient client reads it (AUD-43): a byte order mark in front is skipped, control characters may stand in
    strings, and what follows it is left out, unless it is JSON again (``WithMore``). None when it can't be read."""
    text = text.strip(_GAP)
    if text[:1] not in ("{", "["):
        return None
    try:
        data, end = _LOOSE.raw_decode(text)
    except ValueError:
        return None
    rest = text[end:].lstrip(_GAP)
    if rest[:1] in ("{", "[") and isinstance(data, dict):
        data = WithMore(data)
        data.more = rest
    return data


def parse_data(text: str) -> Any:
    """An event's data: its JSON, ``Unparsed`` when it should be JSON and no parser here can read it, else the text."""
    try:
        return json.loads(text)
    except RecursionError:
        return Unparsed(text)
    except ValueError:
        try:
            data = read_loosely(text)
        except RecursionError:
            data = None
        if data is None:
            return Unparsed(text) if text.strip(_GAP)[:1] in ("{", "[") else text
        return data


class SSEFramer:
    def __init__(self) -> None:
        self._buf = bytearray()
        self._scanned = 0  # bytes already searched for a separator (a big event arriving in small chunks stays linear)

    def feed(self, chunk: bytes) -> list[bytes]:
        self._buf += chunk
        out: list[bytes] = []
        while True:
            start = max(0, self._scanned - 3)  # a separator may straddle the previous chunk boundary
            best = -1
            sep_len = 0
            for sep in _SEPARATORS:
                i = self._buf.find(sep, start)
                if i != -1 and (best == -1 or i < best):
                    best, sep_len = i, len(sep)
            if best == -1:
                self._scanned = len(self._buf)
                return out
            out.append(bytes(self._buf[: best + sep_len]))
            del self._buf[: best + sep_len]
            self._scanned = 0

    @property
    def pending(self) -> int:
        """Bytes of an event still waiting for its end."""
        return len(self._buf)

    def flush(self) -> bytes:
        rest, self._buf, self._scanned = bytes(self._buf), bytearray(), 0
        return rest


def parse_block(raw: bytes) -> tuple[str | None, Any]:
    """Return (event name, parsed JSON data or raw string or None)."""
    event = None
    data_lines: list[str] = []
    for line in _LINE_END.split(raw.decode("utf-8", "replace").removeprefix("\ufeff")):  # a mark at the stream's start
        if line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if not data_lines:
        return event, None
    data = "\n".join(data_lines)
    if data.strip() == "[DONE]":
        return event, "[DONE]"
    return event, parse_data(data)
