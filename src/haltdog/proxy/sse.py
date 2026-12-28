"""Split a byte stream into Server-Sent-Event blocks without changing a byte."""

from __future__ import annotations

import json
import re
from typing import Any

_LINE_END = re.compile(r"\r\n|\n|\r")  # the only line ends of an event stream; U+2028 or a form feed is text
_SEPARATORS = (b"\r\n\r\n", b"\n\n", b"\r\r")


class Unparsed(str):
    """Event data that is JSON nested deeper than Python's parser goes. A JavaScript client reads it, so the
    proxy checks its strings (see forward._deep_call)."""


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
    for line in _LINE_END.split(raw.decode("utf-8", "replace")):
        if line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if not data_lines:
        return event, None
    data = "\n".join(data_lines)
    if data == "[DONE]":
        return event, "[DONE]"
    try:
        return event, json.loads(data)
    except RecursionError:
        return event, Unparsed(data)
    except ValueError:
        return event, data
