"""Split a byte stream into Server-Sent-Event blocks without changing a byte."""

from __future__ import annotations

import json
from typing import Any

_SEPARATORS = (b"\r\n\r\n", b"\n\n", b"\r\r")


class SSEFramer:
    def __init__(self) -> None:
        self._buf = b""

    def feed(self, chunk: bytes) -> list[bytes]:
        self._buf += chunk
        out: list[bytes] = []
        while True:
            best = -1
            sep_len = 0
            for sep in _SEPARATORS:
                i = self._buf.find(sep)
                if i != -1 and (best == -1 or i < best):
                    best, sep_len = i, len(sep)
            if best == -1:
                return out
            out.append(self._buf[: best + sep_len])
            self._buf = self._buf[best + sep_len:]

    def flush(self) -> bytes:
        rest, self._buf = self._buf, b""
        return rest


def parse_block(raw: bytes) -> tuple[str | None, Any]:
    """Return (event name, parsed JSON data or raw string or None)."""
    event = None
    data_lines: list[str] = []
    for line in raw.decode("utf-8", "replace").splitlines():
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
    except ValueError:
        return event, data
