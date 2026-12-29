"""Amazon Bedrock's own forms: ``converse``, ``converse-stream`` and ``invoke-with-response-stream``.

Its streams are not server-sent events but Amazon's binary frames (``application/vnd.amazon.eventstream``): lengths, a
checksum, named headers, a payload, a checksum. Inside ``invoke-with-response-stream`` each payload holds one of Claude's
own stream events in base64; ``converse`` has a form of its own for every model.

Everything here turns those forms into Claude's, which the rest of the proxy reads, and turns what Haltdog itself says
(a refusal, a customer reply) back into Amazon's. What the provider and the agent send is passed on byte for byte.
"""

from __future__ import annotations

import base64
import json
import re
import struct
import zlib
from typing import Any, AsyncIterator
from urllib.parse import quote, unquote

from ..rules.pseudonym import Pseudonyms, StreamRestorer
from .sse import SSEFramer, parse_block, parse_data

CONTENT_TYPE = "application/vnd.amazon.eventstream"
STOPPED = "validationException"  # the error in a stream that every AWS SDK raises and none tries again
_CALL = re.compile(r"(?:^|/)model/(.+)/(invoke|invoke-with-response-stream|converse|converse-stream)/?$", re.I)
_VERSION = re.compile(rb'"anthropic_version"\s*:\s*"bedrock-')
_ERRORS = {400: "ValidationException", 413: "ValidationException",
           429: "ThrottlingException", 503: "ServiceUnavailableException", 504: "ModelTimeoutException"}


# ------------------------------------------------------------------------------------------------ the address
def call(path: str) -> tuple[str, str] | None:
    """(model, operation) of a call to Bedrock's runtime, or None. The model may be a name, a region's profile
    (``us.anthropic.claude-...``) or an ARN with a slash in it, encoded or not."""
    m = _CALL.search(path)
    return (unquote(m[1]), m[2].lower()) if m else None


def model_name(model: str) -> str:
    """The model as the price table and the dashboard name it: without the ARN, the region and Claude's vendor."""
    name = model.rsplit("/", 1)[-1]
    return re.sub(r"^(?:[\w-]+\.)?anthropic\.|-v\d+:\d+$", "", name) if "anthropic." in name.lower() else name


def is_claude(model: str, body: bytes = b"") -> bool:
    """Does ``invoke`` speak Claude's Messages API here? The name says it, or (a profile of the customer's own has
    a random name) the version field that only Claude's requests carry."""
    return "anthropic" in model.lower() or _VERSION.search(body) is not None


def upstream_path(path: str) -> str:
    """The path as Amazon needs it: the web server decoded it, and an ARN's slash must go out encoded again."""
    m = _CALL.search(path)
    return path if m is None else path[: m.start(1)] + quote(unquote(m[1]), safe="") + path[m.end(1):]


def base_for(base_url: str, path: str) -> str:
    """Amazon lists models and profiles at another host than it runs them; Claude Code asks for both at one address."""
    if re.match(r"/*(?:inference-profiles|foundation-models)(?:/|$)", path):
        return re.sub(r"^(https://bedrock)-runtime(\.[\w-]+\.amazonaws\.com)", r"\1\2", base_url)
    return base_url


# ------------------------------------------------------------------------------------------------ frames
def is_frame(data: bytes) -> bool:
    """Whether these bytes begin with a frame: its head carries its own checksum."""
    return len(data) >= 16 and struct.unpack_from(">I", data, 8)[0] == zlib.crc32(data[:8])


class Framer:
    """Splits the byte stream into frames without changing a byte (the same calls as SSEFramer)."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._size = 0  # of the frame being received, once its head is here
        self.broken = False  # no frame starts here: the rest goes on as it is; no AWS client can read it either

    def feed(self, chunk: bytes) -> list[bytes]:
        self._buf += chunk
        out: list[bytes] = []
        while not self.broken:
            if not self._size:
                if len(self._buf) < 12:
                    return out
                total, headers, crc = struct.unpack_from(">III", self._buf)
                if crc != zlib.crc32(self._buf[:8]) or total < headers + 16:
                    self.broken = True
                    break
                self._size = total
            if len(self._buf) < self._size:
                return out
            out.append(bytes(self._buf[: self._size]))
            del self._buf[: self._size]
            self._size = 0
        rest = self.flush()
        return [*out, rest] if rest else out

    @property
    def pending(self) -> int:
        """Bytes of the frame still being received, counting those its head announces."""
        return max(self._size, len(self._buf))

    def flush(self) -> bytes:
        rest, self._buf, self._size = bytes(self._buf), bytearray(), 0
        return rest


_FIXED = {0: 0, 1: 0, 2: 1, 3: 2, 4: 4, 5: 8, 8: 8, 9: 16}  # how long a header's value is, by its type


def split(raw: bytes) -> tuple[dict[str, str], bytes, bytes]:
    """(its text headers, the bytes of all headers, the payload) of one whole frame; ValueError when it is none."""
    if len(raw) < 16:
        raise ValueError("not a frame")
    total, size, _ = struct.unpack_from(">III", raw)
    if total != len(raw) or size > total - 16:
        raise ValueError("not a frame")
    head, out, i = raw[12:12 + size], {}, 0
    try:
        while i < size:
            n = head[i]
            name = head[i + 1:i + 1 + n].decode("utf-8")
            i += 1 + n
            kind = head[i]
            i += 1
            if kind in _FIXED:
                i += _FIXED[kind]
                continue
            n = struct.unpack_from(">H", head, i)[0]
            if kind == 7:
                out[name] = head[i + 2:i + 2 + n].decode("utf-8")
            i += 2 + n
    except (IndexError, struct.error, UnicodeDecodeError) as exc:
        raise ValueError("not a frame") from exc
    return out, head, raw[12 + size:-4]


def _frame(headers: bytes, payload: bytes) -> bytes:
    head = struct.pack(">II", len(headers) + len(payload) + 16, len(headers))
    body = head + struct.pack(">I", zlib.crc32(head)) + headers + payload
    return body + struct.pack(">I", zlib.crc32(body))


def _headers(**names: str) -> bytes:
    out = b""
    for name, value in names.items():
        key, text = (":" + name.replace("_", "-")).encode(), value.encode()
        out += bytes([len(key)]) + key + b"\x07" + struct.pack(">H", len(text)) + text
    return out


def _json(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace")


def event_frame(event: str, data: Any) -> bytes:
    return _frame(_headers(event_type=event, content_type="application/json", message_type="event"), _json(data))


def chunk_frame(data: Any) -> bytes:
    """One of Claude's stream events, as ``invoke-with-response-stream`` carries it."""
    text = data.encode("utf-8", "replace") if isinstance(data, str) else _json(data)
    return event_frame("chunk", {"bytes": base64.b64encode(text).decode("ascii")})


def error_frame(message: str, name: str = STOPPED) -> bytes:
    return _frame(_headers(exception_type=name, content_type="application/json", message_type="exception"),
                  _json({"message": message}))


def _native(raw: bytes) -> tuple[str, Any]:
    """(event name, its JSON as Amazon sent it) of a frame; for a ``chunk`` the text of Claude's event inside."""
    headers, _, payload = split(raw)
    if headers.get(":message-type") in ("exception", "error"):
        return "!" + (headers.get(":exception-type") or headers.get(":error-code") or "error"), payload
    event = headers.get(":event-type", "")
    if event != "chunk":
        return event, payload
    inner = json.loads(payload)
    return event, base64.b64decode(inner["bytes"]) if isinstance(inner.get("bytes"), str) else b""


def text_of(raw: bytes) -> str:
    """What a frame says, for the crude check of one that could not be read."""
    try:
        _, data = _native(raw)
    except Exception:  # noqa: BLE001
        data = raw
    return data.decode("utf-8", "replace")


def parse_frame(raw: bytes) -> tuple[str | None, Any]:
    """Like sse.parse_block: (event name, data), both as Claude's Messages API has them."""
    try:
        event, payload = _native(raw)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None, None  # not a frame, or an empty one: nothing in it a client would act on
    if event.startswith("!"):
        return "error", {"type": "error", "error": {"type": event[1:], "message": payload.decode("utf-8", "replace")}}
    text = payload.decode("utf-8", "replace")
    data = parse_data(text) if text else None
    if isinstance(data, str):
        return None, data
    if event == "chunk":
        return (data.get("type") if isinstance(data, dict) else None), data
    data = event_as_claude(event, data)
    return data.get("type"), data


# ------------------------------------------------------------------------------------------------ Converse read as Claude's
def _of(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _tool_type(use: dict[str, Any]) -> str:
    return "server_tool_use" if use.get("type") == "server_tool_use" else "tool_use"  # Amazon runs the first itself


def _block(b: dict[str, Any]) -> dict[str, Any]:
    if "text" in b:
        return {"type": "text", "text": b["text"]}
    if isinstance(use := b.get("toolUse"), dict):
        return {"type": _tool_type(use), "id": use.get("toolUseId"), "name": use.get("name"), "input": use.get("input")}
    if isinstance(res := b.get("toolResult"), dict):
        parts = [{"type": "text", "text": c["text"]} if "text" in c else
                 {"type": "text", "text": json.dumps(c["json"], ensure_ascii=False, default=str)} if "json" in c else
                 _block(c) for c in _list(res.get("content"))]
        return {"type": "tool_result", "tool_use_id": res.get("toolUseId"), "content": parts,
                "is_error": res.get("status") == "error"}
    if isinstance(doc := b.get("document"), dict):
        source = _of(doc.get("source"))
        texts = [source.get("text"), *(c.get("text") for c in _list(source.get("content")))]
        return {"type": "document", "text": "\n".join(t for t in texts if isinstance(t, str))}
    if isinstance(found := b.get("searchResult"), dict) or isinstance(found := b.get("citationsContent"), dict):
        return {"type": "text", "text": "\n".join(c["text"] for c in _list(found.get("content"))
                                                  if isinstance(c.get("text"), str))}
    return {"type": next(iter(b), "")}  # an image, a cache point, reasoning: nothing to read


def request_as_claude(data: dict[str, Any], model: str, stream: bool) -> dict[str, Any]:
    out: dict[str, Any] = {
        "model": model, "stream": stream, "system": [_block(b) for b in _list(data.get("system"))],
        "tools": [t for t in _list(_of(data.get("toolConfig")).get("tools")) if "cachePoint" not in t],
        "messages": [{"role": m.get("role"), "content": [_block(b) for b in _list(m.get("content"))]}
                     for m in _list(data.get("messages"))],
        "max_tokens": _of(data.get("inferenceConfig")).get("maxTokens")}
    if isinstance(data.get("requestMetadata"), dict):
        out["metadata"] = data["requestMetadata"]
    return out


def _usage(u: dict[str, Any]) -> dict[str, Any]:
    if not u:
        return {}
    long = sum(d["inputTokens"] for d in _list(u.get("cacheDetails"))
               if d.get("ttl") == "1h" and isinstance(d.get("inputTokens"), int))
    return {"input_tokens": u.get("inputTokens"), "output_tokens": u.get("outputTokens"),
            "cache_read_input_tokens": u.get("cacheReadInputTokens"),
            "cache_creation_input_tokens": u.get("cacheWriteInputTokens"),
            "cache_creation": {"ephemeral_1h_input_tokens": long}}


def body_as_claude(data: Any) -> Any:
    if not isinstance(data, dict):
        return data
    message = _of(_of(data.get("output")).get("message"))
    return {"type": "message", "role": "assistant", "content": [_block(b) for b in _list(message.get("content"))],
            "stop_reason": data.get("stopReason"), "usage": _usage(_of(data.get("usage")))}


def event_as_claude(event: str, data: Any) -> dict[str, Any]:
    data = _of(data)
    at = data.get("contentBlockIndex", 0)
    if event == "messageStart":
        return {"type": "message_start", "message": {"role": data.get("role")}}
    if event == "contentBlockStart":
        use = _of(data.get("start")).get("toolUse")
        block = {"type": _tool_type(use), "id": use.get("toolUseId"), "name": use.get("name"), "input": {}} \
            if isinstance(use, dict) else {"type": "other"}
        return {"type": "content_block_start", "index": at, "content_block": block}
    if event == "contentBlockDelta":
        delta = _of(data.get("delta"))
        if isinstance(delta.get("toolUse"), dict):
            new = {"type": "input_json_delta", "partial_json": delta["toolUse"].get("input")}
        elif "text" in delta:
            new = {"type": "text_delta", "text": delta["text"]}
        else:
            new = {"type": "thinking_delta" if "reasoningContent" in delta else "other"}
        return {"type": "content_block_delta", "index": at, "delta": new}
    if event == "contentBlockStop":
        return {"type": "content_block_stop", "index": at}
    if event == "messageStop":
        return {"type": "message_delta", "delta": {"stop_reason": data.get("stopReason")}}
    if event == "metadata":
        return {"type": "message_delta", "delta": {}, "usage": _usage(_of(data.get("usage")))}
    return {"type": event or "other"}


# ------------------------------------------------------------------------------------------------ what Haltdog says itself
def claude_as_body(data: dict[str, Any]) -> dict[str, Any]:
    """A whole answer in Claude's form (a customer reply), as ``converse`` gives it."""
    usage = _of(data.get("usage"))
    i, o = usage.get("input_tokens", 0), usage.get("output_tokens", 0)
    return {"output": {"message": {"role": "assistant", "content": [
                {"text": b["text"]} for b in _list(data.get("content")) if b.get("type") == "text"]}},
            "stopReason": data.get("stop_reason") or "end_turn",
            "usage": {"inputTokens": i, "outputTokens": o, "totalTokens": i + o}, "metrics": {"latencyMs": 0}}


def _claude_as_event(data: dict[str, Any]) -> bytes:
    kind, at = data.get("type"), data.get("index", 0)
    if kind == "message_start":
        return event_frame("messageStart", {"role": "assistant"})
    if kind == "content_block_delta":
        return event_frame("contentBlockDelta", {"delta": {"text": _of(data.get("delta")).get("text", "")},
                                                 "contentBlockIndex": at})
    if kind == "content_block_stop":
        return event_frame("contentBlockStop", {"contentBlockIndex": at})
    if kind == "message_delta":
        return event_frame("messageStop", {"stopReason": _of(data.get("delta")).get("stop_reason") or "end_turn"})
    if kind == "message_stop":
        return event_frame("metadata", {"usage": {"inputTokens": 0, "outputTokens": 0, "totalTokens": 0},
                                        "metrics": {"latencyMs": 0}})
    return b""  # the start of a text block and a ping: Converse has neither


def from_sse(events: bytes, converse: bool) -> bytes:
    """Claude's server-sent events that Haltdog wrote itself, in the frames this call's client reads."""
    framer = SSEFramer()
    out = b""
    for raw in [*framer.feed(events), framer.flush()]:
        _, data = parse_block(raw) if raw else (None, None)
        if not isinstance(data, dict):
            continue
        if data.get("type") == "error":
            out += error_frame(str(_of(data.get("error")).get("message") or ""))
        else:
            out += _claude_as_event(data) if converse else chunk_frame(data)
    return out


def error_body(payload: Any, status: int) -> tuple[dict[str, Any], int, str]:
    """(body, status, the name AWS SDKs raise it by) for an error of Haltdog's: Amazon's own ones have a ``message``."""
    data = dict(payload) if isinstance(payload, dict) else {}
    data["message"] = str(_of(data.get("error")).get("message") or data.get("message") or "")
    # 403 means "your AWS sign-in is no good" there: Claude Code then says so, and may run the person's sign-in command
    status = {403: 400, 529: 503}.get(status, status)
    return data, status, _ERRORS.get(status, "InternalServerException")


async def restore_frames(table: Pseudonyms, chunks: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    """restore.restore_sse for Amazon's frames."""
    restorer = StreamRestorer(table, "bedrock")
    framer = Framer()

    def one(raw: bytes) -> bytes:
        if not table.to_value:
            return raw
        try:
            event, payload = _native(raw)
            if not restorer.carry and not table.may_hold(payload):
                return raw
            if event.startswith("!"):
                return _frame(split(raw)[1], table.restore_body(payload))
            data = json.loads(payload)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return raw
        name = data.get("type") if event == "chunk" and isinstance(data, dict) else event
        return b"".join(put(event == "chunk", ev, new) for ev, new in restorer.restore_event(name, data))

    def put(chunk: bool, event: str | None, data: Any) -> bytes:
        return chunk_frame(data) if chunk else event_frame(event or "", data)

    async for piece in chunks:  # what Haltdog adds may be several frames at once
        for raw in framer.feed(piece):
            yield one(raw)
    if rest := framer.flush():
        yield rest
    for event, data in restorer.flush():
        yield put("contentBlockIndex" not in data, event, data)
