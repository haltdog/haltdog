"""Put personal identifiers back into answers (X09 "replace"): server-sent events, NDJSON lines and whole bodies.

A frame that cannot hold a placeholder passes through byte for byte; a frame that changed is sent re-encoded.
"""

from __future__ import annotations

import json
from typing import Any, AsyncIterator

from ..rules.pseudonym import Pseudonyms, StreamRestorer
from .sse import SSEFramer, Unparsed, parse_block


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
        if isinstance(data, (dict, list)) and not isinstance(data, Unparsed):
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


async def restore_raw(table: Pseudonyms, protocol: str, chunks: AsyncIterator[bytes], ctype: str) -> AsyncIterator[bytes]:
    """An answer passed on without Haltdog's checks (the gate failed open): framed here, then restored."""
    if "text/event-stream" in ctype:
        async def frames() -> AsyncIterator[bytes]:
            framer = SSEFramer()
            async for chunk in chunks:
                for frame in framer.feed(chunk):
                    yield frame
            rest = framer.flush()
            if rest:
                yield rest

        async for out in restore_sse(table, protocol, frames()):
            yield out
    elif "ndjson" in ctype:
        async def lines() -> AsyncIterator[bytes]:
            buf = b""
            async for chunk in chunks:
                buf += chunk
                *done, buf = buf.split(b"\n")
                for line in done:
                    yield line + b"\n"
            if buf:
                yield buf

        async for out in restore_ndjson(table, protocol, lines()):
            yield out
    else:
        body = b"".join([chunk async for chunk in chunks])
        yield table.restore_body(body)
