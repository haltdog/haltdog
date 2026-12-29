"""Put personal identifiers back into answers (X09 "replace"): server-sent events, NDJSON lines and whole bodies.

A frame that cannot hold a placeholder passes through byte for byte; a frame that changed is sent re-encoded.
"""

from __future__ import annotations

import json
from typing import Any, AsyncIterator

from ..rules.pseudonym import Pseudonyms, StreamRestorer
from .sse import SSEFramer, Unparsed, WithMore, parse_block


def sse_frame(event: str | None, data: Any) -> bytes:
    text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    lines = "".join(f"data: {line}\n" for line in text.split("\n"))
    return ((f"event: {event}\n" if event else "") + lines + "\n").encode("utf-8")


async def restore_sse(table: Pseudonyms, protocol: str, frames: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    restorer = StreamRestorer(table, protocol)
    async for raw in frames:
        if not table.to_value or (not restorer.carry and not table.may_hold(raw)):
            yield raw
            continue
        event, data = parse_block(raw)
        if isinstance(data, (dict, list)) and not isinstance(data, (Unparsed, WithMore)):
            for ev, new in restorer.restore_event(event, data):
                yield sse_frame(ev, new)
            continue
        if data == "[DONE]" or data is None:
            for ev, new in restorer.flush():
                yield sse_frame(ev, new)
            yield raw
            continue
        yield table.restore_text(raw.decode("utf-8", "replace")).encode("utf-8")  # text, or JSON too deep to parse
    for ev, new in restorer.flush():
        yield sse_frame(ev, new)


async def restore_ndjson(table: Pseudonyms, protocol: str, lines: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    restorer = StreamRestorer(table, protocol)
    async for raw in lines:
        if not table.to_value or (not restorer.carry and not table.may_hold(raw)):
            yield raw
            continue
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            yield table.restore_text(raw.decode("utf-8", "replace")).encode("utf-8")
            continue
        for _, new in restorer.restore_event(None, data):
            yield json.dumps(new, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    for _, new in restorer.flush():
        yield json.dumps(new, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
