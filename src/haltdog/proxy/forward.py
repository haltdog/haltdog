"""Transparent forwarding.

* Request bytes go upstream unchanged (only hop-by-hop headers and our own ``x-haltdog-*``
  headers are dropped; ``accept-encoding`` is set to ``identity`` so usage can be read). Two
  exceptions: OpenAI-style streams for providers in ``stream_usage_providers`` get
  ``stream_options.include_usage`` so token counts are exact (the extra usage chunk is then
  hidden from a client that did not ask for it), and a compressed body goes on uncompressed.
* A call to ``openai`` signed in with a ChatGPT plan goes to ``chatgpt``, where OpenAI takes it.
* Response bytes come back unchanged and unbuffered. SSE is passed through event by event
  (Ollama's NDJSON line by line);
  the only thing ever held back is a tool-call block, for the few milliseconds it takes to
  check it is not dangerous.
* Fail-open: if anything inside the watchdog breaks, the request is forwarded anyway.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import math
import re
import time
from typing import Any, AsyncIterator
from urllib.parse import unquote, urlsplit

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from .. import brand, net
from ..config import ProviderConfig
from ..core import Block, CallContext, Watchdog
from ..rules import danger
from ..rules.fingerprints import json_strings
from . import bedrock
from .protocols import (
    RESPONSES_CALLS,
    RequestInfo,
    ResponseAccumulator,
    ToolCall,
    Usage,
    at_google,
    _dict,
    _dicts,
    block_payload,
    effective_protocol,
    not_read,
    parse_request,
    sse_error_event,
)
from .breaker import RETRYABLE, retry_after, with_model
from .encoding import TooLarge, decoded
from .reach import reached
from .reply import customer_reply
from .restore import restore_ndjson, restore_sse
from .sse import SSEFramer, Unparsed, WithMore, parse_block, parse_data, read_loosely

log = logging.getLogger("haltdog.proxy")

HOP_BY_HOP = {
    "host", "content-length", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "trailers", "transfer-encoding", "upgrade", "accept-encoding",
}
RESPONSE_DROP = {"connection", "keep-alive", "transfer-encoding", "content-length", "proxy-connection"}
OVERHEAD_HEADER = brand.HEADER_PREFIX + "overhead-ms"  # time Haltdog itself added to this call
FALLBACK_HEADER = brand.HEADER_PREFIX + "fallback-model"  # H2: the model that answered instead
POOL_WAIT_S = 5.0  # D3-P1-10: the longest a call waits for a free connection to the provider
STOP_POLL_S = 0.2  # while an answer streams in, a pause a person makes cuts it within this many seconds
KEEPALIVE_S = 5.0  # while a tool call is held (still being written, or waiting for a person), send a sign of life this often


def _request_headers(request: Request) -> dict[str, str]:
    out = {}
    for k, v in request.headers.items():
        lk = k.lower()
        if lk in HOP_BY_HOP or lk.startswith(brand.HEADER_PREFIX):
            continue
        out[k] = v
    out["accept-encoding"] = "identity"
    return out


def chatgpt_sign_in(headers: Any) -> bool:
    """The call is signed in with a ChatGPT plan (Codex's "Sign in with ChatGPT"), not an OpenAI API key."""
    if headers.get("chatgpt-account-id"):
        return True
    token = str(headers.get("authorization") or "").partition(" ")[2].strip()
    if not token.startswith("eyJ") or token.count(".") != 2:
        return False  # an API key starts with sk-
    part = token.split(".")[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except ValueError:
        return False
    return isinstance(claims, dict) and any(k.startswith("https://api.openai.com/") for k in claims)


CREDENTIAL_HEADERS = ("x-api-key", "authorization", "x-goog-api-key", "api-key")


def _credentials(request: Request) -> list[str]:
    """Every key the client sent, in a header or (Gemini) in the address."""
    out = []
    for name in CREDENTIAL_HEADERS:
        for value in request.headers.getlist(name):
            scheme, _, rest = value.strip().partition(" ")
            out.append(rest.strip() if name == "authorization" and rest and scheme.isalpha() else value.strip())
    out += [unquote(p[4:]) for p in request.url.query.split("&") if p.startswith("key=")]
    return [c for c in out if c]


def _take_over(request: Request, use: Any, protocol: str) -> None:
    """Put the add-on's provider key, project and agent in the place of what the client sent."""
    drop: set[bytes] = set()
    add: list[tuple[bytes, bytes]] = []
    if use.provider_key:
        key = use.provider_key.encode()
        drop |= {n.encode() for n in CREDENTIAL_HEADERS}
        add.append({"anthropic": (b"x-api-key", key), "gemini": (b"x-goog-api-key", key)}.get(
            protocol, (b"authorization", b"Bearer " + key)))
        query = "&".join(p for p in request.url.query.split("&") if p and not p.startswith("key="))
        request.scope["query_string"] = query.encode()
    for name, value in (("project", use.project), ("agent", use.agent)):
        if value:
            header = f"{brand.HEADER_PREFIX}{name}".encode()
            drop.add(header)
            add.append((header, value[:100].encode("utf-8", "replace")))
    request.scope["headers"] = [(k, v) for k, v in request.scope["headers"] if k.lower() not in drop] + add
    for kept in ("_headers", "_url"):  # Starlette keeps what it already read
        request.__dict__.pop(kept, None)


def _move_query_key(query: str, headers: dict[str, str]) -> str:
    keep = []
    for part in query.split("&"):
        name, _, value = part.partition("=")
        if name == "key" and value:
            if not any(k.lower() == "x-goog-api-key" for k in headers):
                headers["x-goog-api-key"] = unquote(value)
            continue
        keep.append(part)
    return "&".join(keep)


async def _iter_decoded(resp: httpx.Response) -> AsyncIterator[bytes]:
    """A whole (not streamed) answer in pieces, with any content-encoding undone, as ``aread`` gives it."""
    if resp.is_stream_consumed:
        if resp.content:
            yield resp.content
        return
    async for chunk in resp.aiter_bytes():
        yield chunk


async def _once(data: bytes) -> AsyncIterator[bytes]:
    yield data


async def _iter_raw(resp: httpx.Response) -> AsyncIterator[bytes]:
    if resp.is_stream_consumed:  # some transports hand back an already-read body
        if resp.content:
            yield resp.content
        return
    async for chunk in resp.aiter_raw():
        yield chunk


class _Stopped(Exception):
    def __init__(self, block: Block) -> None:
        super().__init__(block.code)
        self.block = block


class _Watched:
    """The upstream's chunks, looking for a stop a person made while the answer streams in (D3-P1-01): between
    chunks, and every STOP_POLL_S while the provider sends nothing (a model thinking for a minute).

    D4B1-P1-03: each chunk is read in the stream's own task, with a timer, not a new task per chunk (thousands of
    chunks in hundreds of streams at once). When the timer finds a stop, it cuts the read by cancelling that task,
    and the cancel is turned back into the stop."""

    def __init__(self, chunks: AsyncIterator[bytes], wd: Watchdog, ctx: CallContext) -> None:
        self.chunks = chunks
        self.wd = wd
        self.ctx = ctx
        # D4B1-P1-01: the stops as the call was sent, not as the first byte came: a pause while the provider thinks
        # before answering is a person's stop too
        self.before = ctx.stops_before if ctx.stops_before is not None else wd.stop_marks(ctx)
        self._cut: Block | None = None

    def rebase(self) -> None:
        """The guard just ran on this answer and let it go on: a stop it made and lifted is not a person's."""
        self.before = self.wd.stop_marks(self.ctx)

    def _tick(self, task: asyncio.Task[Any], loop: asyncio.AbstractEventLoop) -> None:
        if self._handle is None:
            return
        block = self.wd.stopped_mid_answer(self.ctx, self.before)
        if block is not None:
            self._cut = block
            self._handle = None
            task.cancel()
        else:
            self._handle = loop.call_later(STOP_POLL_S, self._tick, task, loop)

    async def next(self) -> bytes:
        task = asyncio.current_task()
        loop = asyncio.get_running_loop()
        self._cut = None
        self._handle: asyncio.TimerHandle | None = None
        if task is not None:
            self._handle = loop.call_later(STOP_POLL_S, self._tick, task, loop)
        try:
            chunk = await anext(self.chunks)  # raises StopAsyncIteration at the end
        except asyncio.CancelledError:
            cut, self._cut = self._cut, None
            if cut is None or task is None or task.uncancel() > 0:
                raise  # the client hung up (or something else cancelled it too): not our stop
            raise _Stopped(cut) from None
        finally:
            if self._handle is not None:
                self._handle.cancel()
                self._handle = None
        block = self.wd.stopped_mid_answer(self.ctx, self.before)
        if block is not None:
            raise _Stopped(block)
        return chunk

    async def close(self) -> None:
        """Nothing runs on its own between reads any more; kept so callers need not change."""
        return None


class _SignOfLife:
    """Agents give up on an answer that sends nothing for a while and ask for all of it again (Claude Code and Codex:
    after 5 minutes). A tool call is held until it is whole, and a long file takes a model longer than that to write,
    so meanwhile the client gets something that is not part of the answer."""

    def __init__(self, ctx: CallContext) -> None:
        self.gemini = ctx.protocol == "gemini"
        self.converse = ctx.protocol == "bedrock"
        self.hold: _ToolHold | None = None  # Converse has no event for "still at work": see _inside
        self.inside: Any = None  # the index of the tool call whose beginning the client was shown meanwhile
        self.anthropic = ctx.protocol == "anthropic"
        self.responses = ctx.protocol == "openai" and ctx.request.kind == "responses"
        self.at = time.monotonic()  # when the client was last sent anything
        self._state: dict[str, Any] | None = None  # Responses: the provider's own event that says it is at work
        self._number: Any = None

    def passed(self, data: Any) -> None:
        """An event of the answer went to the client."""
        self.at = time.monotonic()
        if self.responses and isinstance(data, dict):
            if data.get("type") in ("response.created", "response.in_progress"):
                self._state = data
            self._number = data.get("sequence_number", self._number)

    def due(self) -> bytes:
        """What to send now; empty when the client heard from us less than KEEPALIVE_S ago."""
        return self.now() if time.monotonic() - self.at >= KEEPALIVE_S else b""

    def now(self) -> bytes:
        self.at = time.monotonic()
        if self.converse:
            return self._inside()
        if self.anthropic:
            return b'event: ping\ndata: {"type": "ping"}\n\n'
        if self.gemini:
            return b""  # Google's Python SDK takes a comment line for an answer it cannot read
        if self._state is None:
            return b": waiting\n\n"
        # Codex only counts events, not comment lines: OpenAI's "in progress" again, with the number the client is at
        event = {**self._state, "type": "response.in_progress"}
        if self._number is not None:
            event["sequence_number"] = self._number
        return b"event: response.in_progress\ndata: " + json.dumps(event).encode() + b"\n\n"

    def _inside(self) -> bytes:
        """Converse: that a tool call has begun, then empty pieces of its input. Its end, without which no client
        runs it, comes only once it is checked. AWS SDKs give up after a minute without a byte."""
        hold, start = self.hold, b""
        if hold is None or not hold.active:
            return b""
        if self.inside is None:
            data = bedrock.parse_frame(hold.held[0])[1] if hold.held else None
            if not isinstance(data, dict) or data.get("type") != "content_block_start":
                return b""
            self.inside, start = data.get("index", 0), hold.held.pop(0)
        return start + bedrock.event_frame("contentBlockDelta", {"delta": {"toolUse": {"input": ""}},
                                                                 "contentBlockIndex": self.inside})


def _response_headers(resp: httpx.Response) -> dict[str, str]:
    return {k: v for k, v in resp.headers.items() if k.lower() not in RESPONSE_DROP}


def _with_stream_usage(body: bytes) -> bytes | None:
    """Return the body with ``stream_options.include_usage = true`` added, or None to leave it alone."""
    try:
        data = json.loads(body)
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("stream") is not True:
        return None
    opts = data.get("stream_options")
    if opts is None:
        opts = {}
    if not isinstance(opts, dict) or "include_usage" in opts:
        return None  # the client chose; respect it either way
    data["stream_options"] = {**opts, "include_usage": True}
    try:
        return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError:  # half an emoji escaped in the body: keep it escaped, as the client sent it
        return json.dumps(data, separators=(",", ":")).encode("ascii")


def _is_openai_itself(base_url: str) -> bool:
    return "api.openai.com" in (base_url or "") or ".openai.azure.com" in (base_url or "")


def _capped(value: Any, cap: int) -> int:
    """The smaller of the cap and what the client asked for (D4B1-P1-08): a cap never raises a lower limit."""
    return min(cap, value) if isinstance(value, int) and not isinstance(value, bool) and value > 0 else cap


def _with_output_cap(body: bytes, protocol: str, kind: str, cap: int, base_url: str = "") -> bytes | None:
    """Return the body asking for at most ``cap`` output tokens, or None to leave it alone."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or cap <= 0:
        return None
    if protocol in ("anthropic", "bedrock"):
        whole = data
        if protocol == "bedrock":  # Converse: the limit stands in inferenceConfig, Claude's thinking beside it
            config = data["inferenceConfig"] if isinstance(data.get("inferenceConfig"), dict) else {}
            extra = _dict(data.get("additionalModelRequestFields"))
            key = "thinking" if "thinking" in extra else "reasoning_config"
            data = {"max_tokens": config.get("maxTokens"), "thinking": extra.get(key)}
        data["max_tokens"] = _capped(data.get("max_tokens"), cap)
        thinking = data.get("thinking")
        if isinstance(thinking, dict) and isinstance(thinking.get("budget_tokens"), int):
            # thinking must stay under max_tokens, and at least 1,024 tokens
            data["max_tokens"] = max(data["max_tokens"], 1024 + 256)
            thinking["budget_tokens"] = max(1024, min(thinking["budget_tokens"], data["max_tokens"] - 256))
        if protocol == "bedrock":
            data, whole = whole, data
            data["inferenceConfig"] = {**config, "maxTokens": whole["max_tokens"]}
    elif protocol == "openai" and kind == "responses":
        data["max_output_tokens"] = _capped(data.get("max_output_tokens"), cap)
    elif protocol == "openai":
        # OpenAI's reasoning models take only max_completion_tokens; DeepSeek, OpenRouter, Groq and other services
        # that speak OpenAI's format read max_tokens and ignore the other, which left the call uncapped (D4B1-P1-08).
        # Every limit the client set is lowered too, never raised.
        keys = [k for k in ("max_tokens", "max_completion_tokens") if k in data]
        if not keys:
            keys = ["max_completion_tokens" if _is_openai_itself(base_url) else "max_tokens"]
        for key in keys:
            data[key] = _capped(data.get(key), cap)
    elif protocol == "gemini":
        gen = data.get("generationConfig")
        if not isinstance(gen, dict):
            gen = data["generationConfig"] = {}
        gen["maxOutputTokens"] = _capped(gen.get("maxOutputTokens"), cap)
    elif protocol == "ollama":
        opts = data.get("options")
        if not isinstance(opts, dict):
            opts = data["options"] = {}
        opts["num_predict"] = _capped(opts.get("num_predict"), cap)
    else:
        return None
    try:
        return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(data, separators=(",", ":")).encode("ascii")


def _is_usage_only_chunk(data: Any) -> bool:
    return isinstance(data, dict) and not data.get("choices") and bool(data.get("usage"))


def block_response(ctx_protocol: str, kind: str, block: Block) -> JSONResponse:
    if block.retry_after:  # D3B-P1-08: the calls on their way finish soon; SDKs wait and send it again by themselves
        payload = block_payload(ctx_protocol, kind, block.message, block.code)
        if ctx_protocol == "anthropic":
            payload["error"]["type"] = "rate_limit_error"
        elif ctx_protocol == "gemini":
            payload["error"].update({"code": 429, "status": "RESOURCE_EXHAUSTED"})
        return JSONResponse(payload, status_code=429,
                            headers={"x-should-retry": "true", "x-haltdog-blocked": block.code,
                                     "retry-after": str(block.retry_after)})
    return JSONResponse(
        block_payload(ctx_protocol, kind, block.message, block.code),
        status_code=403,
        headers={"x-should-retry": "false", "x-haltdog-blocked": block.code, "retry-after": "86400"},
    )


def _client_wants_usage(body: bytes) -> bool:
    try:
        opts = json.loads(body).get("stream_options")
    except (ValueError, AttributeError):
        return False
    return isinstance(opts, dict) and bool(opts.get("include_usage"))


def stopped_response(ctx: CallContext, block: Block, body: bytes = b"", query: str = "") -> Response:
    """The agent's customer reply as a normal assistant message when it has one; otherwise the error. A wait for
    calls still on their way is never answered with it: the call goes through a moment later."""
    text = ctx.guard.customer_reply
    if text and not block.retry_after:
        info = ctx.request
        try:
            speaks = "anthropic" if info.frames else ctx.protocol
            usage_chunk = info.stream and not ctx.hide_usage_chunk and _client_wants_usage(body)
            built = customer_reply(speaks, info.kind, info.model, text, stream=info.stream,
                                   gemini_sse="alt=sse" in query.lower(), usage_chunk=usage_chunk)
        except Exception:  # noqa: BLE001 - the stop must hold: a broken reply falls back to the error
            log.exception("customer reply failed; sending the stop as an error")
            built = None
        if built is not None:
            content, media = built
            if info.frames:
                content, media = bedrock.from_sse(content, ctx.protocol == "bedrock"), bedrock.CONTENT_TYPE
            return Response(content, status_code=200, media_type=media,
                            headers={"x-should-retry": "false", brand.HEADER_PREFIX + "blocked": block.code,
                                     brand.HEADER_PREFIX + "reply": "customer"})
    return block_response(ctx.protocol, ctx.request.kind, block)


def _cut_event(ctx: CallContext, acc: ResponseAccumulator, block: Block, sent: bool) -> bytes:
    """What the client gets when a stream is stopped part way (D4B1-P2-02): the agent's customer reply, as a
    whole answer did already, so a support bot's customer reads it instead of an error. Before anything was passed
    on, the reply is the whole answer; after, it ends the answer already showing (Anthropic, OpenAI chat). Where it
    cannot be added cleanly, or there is no reply, the error."""
    text = ctx.guard.customer_reply
    speaks = _speaks(ctx)
    if text and not block.retry_after:
        try:
            if not sent:
                built = customer_reply(speaks, ctx.request.kind, ctx.request.model, text, stream=True,
                                       gemini_sse=True)
                if built is not None:
                    return built[0]
            else:
                tail = _reply_tail(ctx, acc, text)
                if tail is not None:
                    return tail
        except Exception:  # noqa: BLE001 - the stop must hold: a broken reply falls back to the error
            log.exception("customer reply failed in a stream; sending the stop as an error")
    return sse_error_event(speaks, ctx.request.kind, block.message, block.code)


def _speaks(ctx: CallContext) -> str:
    """The protocol a stream's events are read and written in: Bedrock's Converse as Claude's (bedrock.py)."""
    return "anthropic" if ctx.protocol == "bedrock" else ctx.protocol


def _reply_tail(ctx: CallContext, acc: ResponseAccumulator, text: str) -> bytes | None:
    text = "\n\n" + text.strip()[:2000]
    ev = lambda name, data: (f"event: {name}\n" if name else "") + "data: " + json.dumps(  # noqa: E731
        data, ensure_ascii=False, separators=(",", ":")) + "\n\n"
    if _speaks(ctx) == "anthropic" and ctx.request.kind == "chat":
        open_blocks = dict(acc._blocks)  # noqa: SLF001 - the blocks the client has open
        if any(b.get("type") != "text" for b in open_blocks.values()) or len(open_blocks) > 1:
            return None  # a tool call held back or half shown: an error is clearer than a patched answer
        out = []
        if open_blocks:
            idx = next(iter(open_blocks))
        else:
            idx = acc.next_block
            out.append(ev("content_block_start", {"type": "content_block_start", "index": idx,
                                                  "content_block": {"type": "text", "text": ""}}))
        out += [ev("content_block_delta", {"type": "content_block_delta", "index": idx,
                                           "delta": {"type": "text_delta", "text": text}}),
                ev("content_block_stop", {"type": "content_block_stop", "index": idx}),
                ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn",
                                                                        "stop_sequence": None},
                                     "usage": {"output_tokens": 0}}),
                ev("message_stop", {"type": "message_stop"})]
        return "".join(out).encode()
    if ctx.protocol == "openai" and ctx.request.kind == "chat" and not acc._oa_calls:  # noqa: SLF001
        base = {"id": "chatcmpl-haltdog", "object": "chat.completion.chunk", "created": int(time.time()),
                "model": ctx.request.model or "haltdog"}
        return (ev(None, {**base, "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": None}]})
                + ev(None, {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
                + "data: [DONE]\n\n").encode()
    return None


# asking which models or which version there is: a client does it before every start, and it spends and reveals nothing
# the whole path: "/v1/files/abc/" ends in a slash and is no question about models (AUD-42)
_READ_AGAIN = re.compile(r"/(responses|messages|chat/completions)(?:/[\w.:-]{1,200})?$")
_LOOK_UP = re.compile(r"(?:/inference|/api)?(?:/v\d\w{0,8})?(?:/openai)?(?:/models(?:/[^/]+){0,2})?/?|/api/(?:tags|version|ps)/?")


def _several(acc: ResponseAccumulator, text: bytes) -> list[ToolCall]:
    """An answer that is not one JSON object, though a client may read it: SSE events or JSON lines sent as one plain
    body (a wrong content type, or compressed although identity was asked for), Amazon's frames sent compressed, two
    objects in a row, or text only another parser takes. Its tokens are counted in ``acc`` as in a stream; the calls
    that a stream would not show are returned."""
    extra: list[ToolCall] = []

    def event(name: str | None, data: Any) -> None:
        if isinstance(data, Unparsed):
            extra.append(_deep_call(data))
        elif data not in (None, "[DONE]"):
            acc.on_event(name, data)
            if isinstance(data, WithMore):
                extra.append(_deep_call(data.more))

    head = text.lstrip(b"\xef\xbb\xbf \t\r\n")[:16]
    if bedrock.is_frame(text):
        framer: Any = bedrock.Framer()
        for raw in [*framer.feed(text), framer.flush()]:
            if raw:
                event(*bedrock.parse_frame(raw))
    elif head.startswith((b"data:", b"event:", b"id:", b"retry:", b":")):
        framer = SSEFramer()
        for raw in [*framer.feed(text), framer.flush()]:
            event(*parse_block(raw))
    else:
        rest, seen = text.decode("utf-8", "replace"), 0
        while rest and seen < 100_000:
            try:
                data = read_loosely(rest)
            except RecursionError:
                data = None
            if data is None:
                break
            seen += 1
            acc.on_event(None, data)
            whole = ResponseAccumulator(acc.protocol, acc.kind)  # each object may be an answer of its own
            whole.on_body(data)
            extra += whole.tool_calls
            rest = data.more if isinstance(data, WithMore) else ""
        if rest.lstrip("\ufeff \t\r\n")[:1] in ("{", "["):
            extra.append(_deep_call(rest))
    acc.finish()  # OpenAI chat streams only finalise their tool calls at the end
    known = {(c.name, c.args) for c in acc.tool_calls}
    return [c for c in extra if (c.name, c.args) not in known]


def _deep_call(text: str | bytes) -> ToolCall:
    """A body, event or line nested deeper than Python's JSON parser goes (a JavaScript agent reads it): its
    strings, as one call the guard can read, so a command next to the deep part is still checked."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return ToolCall(name="unreadable_tool_call", args=json.dumps(json_strings(text[:5_000_000])))


def _gemini_calls(data: dict[str, Any]) -> list[dict[str, Any]]:
    parts = [p for c in _dicts(data.get("candidates")) for p in _dicts(_dict(c.get("content")).get("parts"))]
    return [fc for p in parts if isinstance(fc := p.get("functionCall") or p.get("function_call"), dict)]


MAX_EVENT_BYTES = 32 * 1024 * 1024  # one stream event, held tool call or line: more cannot be checked in memory
_TOO_BIG = (f"{brand.NAME} stopped this answer: one piece of it was over 32 MB, too big to check. "
            f"Do not retry; stop and tell the user.")


class _TooBig(Exception):
    pass


class _ToolHold:
    """Holds back SSE events that belong to a tool call until the call is complete and checked."""

    def __init__(self, protocol: str, kind: str) -> None:
        self.protocol = protocol
        self.kind = kind
        self.held: list[bytes] = []
        self.active = False
        self._anthropic_index: int | None = None
        self.start = 0  # how many tool calls were complete when the hold began

    def wants_hold(self, event: str | None, data: Any) -> bool:
        if not isinstance(data, dict):
            return self.active
        if self.protocol == "anthropic":
            if data.get("type") == "content_block_start" and _dict(data.get("content_block")).get("type") == "tool_use":
                self.active = True
                self._anthropic_index = data.get("index")
        elif self.protocol == "openai" and self.kind == "responses":
            if data.get("type") == "response.output_item.added" and _dict(data.get("item")).get("type") in RESPONSES_CALLS:
                self.active = True
        elif self.protocol == "openai":
            for ch in _dicts(data.get("choices")):
                delta = _dict(ch.get("delta") or ch.get("message"))
                if delta.get("tool_calls") or delta.get("function_call"):
                    self.active = True
        elif self.protocol == "gemini":
            if any("partialArgs" in fc or fc.get("willContinue") for fc in _gemini_calls(data)):
                self.active = True  # Gemini 3 streams a call's arguments in pieces: hold them until it ends
        return self.active

    def releases(self, event: str | None, data: Any) -> bool:
        """True when the held tool call(s) are complete."""
        if not self.active:
            return False
        if data == "[DONE]":
            return True
        if not isinstance(data, dict):
            return False
        if self.protocol == "anthropic":
            return data.get("type") == "content_block_stop" and data.get("index") == self._anthropic_index
        if self.protocol == "openai" and self.kind == "responses":
            return data.get("type") == "response.output_item.done"
        if self.protocol == "gemini":
            return any(not fc.get("willContinue") for fc in _gemini_calls(data)) or any(
                c.get("finishReason") for c in _dicts(data.get("candidates")))
        if self.protocol == "openai":
            if any(ch.get("finish_reason") for ch in _dicts(data.get("choices"))):
                return True
            return bool(data.get("usage")) and not data.get("choices")
        return False


class Forwarder:
    def __init__(self, watchdog: Watchdog, client: httpx.AsyncClient, extra_clients: dict[str, httpx.AsyncClient] | None = None) -> None:
        self.wd = watchdog
        self.client = client
        self.extra_clients = extra_clients or {}

    async def _refuse(self, ctx: CallContext, block: Block, body: bytes, query: str) -> Response:
        self.wd.release_hold(ctx)  # a refused call spends nothing
        self.wd.record_block(ctx, block)
        await self.wd.slow_repeat(ctx)
        return stopped_response(ctx, block, body, query)

    def _check_key(self, request: Request, provider_name: str, protocol: str) -> Block | None:
        """An add-on's own keys (``wd.key_checks``). Not part of failing open: a key only the add-on knows is worth
        nothing to the provider, and must not be sent there."""
        sent = _credentials(request)
        for check in self.wd.key_checks:
            try:
                use = check(provider_name, sent)
                if use is None:
                    continue
                if not use.refuse:
                    _take_over(request, use, protocol)
                    return None
            except Exception:  # noqa: BLE001
                log.exception("a key check failed; the call is not sent")
                return Block(f"{brand.NAME} could not check this call's key, so it was not sent.", "key_not_checked")
            return Block(use.refuse, "key_refused")
        return None

    async def handle(self, request: Request, provider_name: str, provider: ProviderConfig, path: str) -> Response:
        out = await self._handle(request, provider_name, provider, path)
        if isinstance(out, JSONResponse) and bedrock.call(path) is not None:
            # an answer of ours, not the provider's: AWS SDKs look for the error's name in a header
            body, status, name = bedrock.error_body(json.loads(out.body), out.status_code)
            headers = {k: v for k, v in out.headers.items() if k not in ("content-length", "content-type")}
            return JSONResponse(body, status_code=status, headers={**headers, "x-amzn-errortype": name})
        if isinstance(out, JSONResponse) and out.status_code == 403 and at_google(path):
            out.status_code = 400  # like bedrock.error_body: 403 would send the person to sign in at Google again
        return out

    async def _handle(self, request: Request, provider_name: str, provider: ProviderConfig, path: str) -> Response:
        t_start = time.perf_counter()
        body = await request.body()
        if self.wd.key_checks:
            speaks = effective_protocol(provider.protocol, path, body)
            refused = self._check_key(request, provider_name, speaks)
            if refused is not None:
                return block_response(speaks, "chat", refused)
        if (provider_name == "openai" and "chatgpt" in self.wd.settings.providers
                and urlsplit(provider.base_url).hostname == "api.openai.com" and chatgpt_sign_in(request.headers)):
            provider_name, provider = "chatgpt", self.wd.settings.providers["chatgpt"]
            path = path.removeprefix("v1/")
        encoding = request.headers.get("content-encoding", "")
        plain: bytes | None = None
        if encoding and body:
            try:
                plain = (decoded(body, encoding) if len(body) < 256_000
                         else await asyncio.to_thread(decoded, body, encoding))
            except TooLarge:
                return JSONResponse(block_payload(effective_protocol(provider.protocol, path), "chat",
                                                  f"{brand.NAME} did not send this call: unpacked it is too large to "
                                                  f"check.", "request_too_large"), status_code=413)
            if plain is not None:
                body = plain
        query = request.url.query
        protocol = effective_protocol(provider.protocol, path, body)
        ctx: CallContext | None = None
        info: RequestInfo | None = None
        read_again: CallContext | None = None  # a call that fetches an answer written before
        kind = "chat"
        try:
            info = parse_request(provider.protocol, "/" + path, query, body)
            kind = info.kind
            # AUD-32: whatever the method, a call with a body can carry a prompt, so it is checked like a POST. One
            # without a body reads (GET) or changes something at the provider (DELETE): nothing to check but a pause.
            sends = request.method == "POST" or bool(body)
            changes = request.method not in ("GET", "HEAD", "OPTIONS")
            address = request.scope.get("haltdog.address")  # names in the address that a header of the tool replaced
            if address and self.wd.anything_paused():
                named = self.wd.known_by_name(provider_name, protocol, info, {**request.headers, **address},
                                              client=request.client.host if request.client else "")
                block = self.wd.paused_now(named)
                if block:
                    return await self._refuse(named, block, body, query)
            # reading (a file, a batch's results) waits for a pause too; a client may still ask which models there are
            reads = request.method in ("GET", "HEAD", "OPTIONS") and self.wd.anything_paused() and not _LOOK_UP.fullmatch("/" + path.lstrip("/"))
            if not sends and (changes or reads):
                other = self.wd.prepare(provider_name, protocol, info, request.headers,
                                        client=request.client.host if request.client else "")
                block = self.wd.pause_block(other) if changes else self.wd.paused_now(other)
                if block:
                    return await self._refuse(other, block, body, query)
            if request.method == "GET" and not body and (again := _READ_AGAIN.search("/" + path.strip("/"))):
                info.kind = kind = "responses" if again.group(1) == "responses" else "chat"
                read_again = self.wd.prepare(provider_name, protocol, info, request.headers,
                                             client=request.client.host if request.client else "")
            if info.kind == "other" and sends:
                # Embeddings, images, audio, batches, legacy completions: paid like chat, so a pause, a spent
                # budget and the personal-ID guard hold here too. They are passed through unrecorded.
                other = self.wd.prepare(provider_name, protocol, info, request.headers,
                                        client=request.client.host if request.client else "")
                other.raw_body = body
                block = await self.wd.gate_other(other)
                if not_read(path, body):
                    self.wd.note_not_read(other)
                if block:
                    return await self._refuse(other, block, body, query)
                if other.pseudo is not None:
                    body, block = await self.wd.pseudonymise(other, body)
                    if block:
                        return await self._refuse(other, block, body, query)
            if info.kind != "other" and sends:
                ctx = self.wd.prepare(provider_name, protocol, info, request.headers,
                                      client=request.client.host if request.client else "")
                ctx.raw_body = body
                if (protocol == "openai" and info.kind == "chat"
                        and provider_name in self.wd.settings.stream_usage_providers):
                    patched = _with_stream_usage(body)
                    if patched is not None:
                        body, ctx.hide_usage_chunk = patched, True
                block = await self.wd.gate(ctx)
                ctx.gate_ms = (time.perf_counter() - t_start) * 1000
                self.wd.stats["gate_ms_total"] += ctx.gate_ms
                if block:
                    return await self._refuse(ctx, block, body, query)
                if ctx.cap_output:  # the last call of a budget writes only what is left pays for (AUD-13)
                    capped = _with_output_cap(body, protocol, info.kind, ctx.cap_output, provider.base_url)
                    if capped is not None:
                        body = capped
                        log.info("capped a call of %s at %d output tokens: what is left of its budget",
                                 ctx.actor_name, ctx.cap_output)
                if ctx.pseudo is not None:  # X09 replace: placeholders go out, never the identifiers
                    body, block = await self.wd.pseudonymise(ctx, body)
                    if block:
                        return await self._refuse(ctx, block, body, query)
        except Exception as exc:
            self.wd.failed_open(exc)
            log.exception("watchdog pre-check failed; forwarding anyway (fail-open)")
            known: CallContext | None = ctx  # whose call it is, also when that is all there is to know (AUD-52)
            try:  # a pause still holds: failing open must not restart a stopped agent
                if known is None:
                    known = self.wd.known_by_name(provider_name, protocol, info, request.headers,
                                                  client=request.client.host if request.client else "")
                    known.raw_body = body
                sends_or_changes = bool(body) or request.method not in ("GET", "HEAD", "OPTIONS")
                stop = self.wd.pause_block(known) if sends_or_changes else self.wd.paused_now(known)
            except Exception:  # noqa: BLE001
                log.exception("the pauses could not be checked")
                stop = None
                if self.wd.anything_paused():
                    return JSONResponse(block_payload(protocol, kind, f"{brand.NAME} has something paused and can't tell whether this "
                                                      f"call belongs to it, so it was not sent.", "watchdog_unavailable"),
                                        status_code=503, headers={"x-should-retry": "true"})
            if stop is not None:
                return await self._refuse(known, stop, body, query) if known is not None else block_response(protocol, kind, stop)
            # The personal-ID guard is fail-closed: it still runs (it needs no database) before anything is sent,
            # also when the gate failed before it knew the call (D3-P0-02).
            if ctx is not None:
                strict = await self.wd.personal_data_check(ctx)
            else:
                strict = await self.wd.personal_data_check_raw(
                    {k: v for k, v in request.headers.items() if plain is None or k != "content-encoding"}, body)
            if strict is None and ctx is not None and ctx.pseudo is not None:
                body, strict = await self.wd.pseudonymise(ctx, body)
            if strict and ctx is None:
                if strict.code == "watchdog_unavailable":
                    return JSONResponse(block_payload(protocol, kind, strict.message, strict.code), status_code=503,
                                        headers={"x-should-retry": "true"})
                return block_response(protocol, kind, strict)
            if strict:
                return await self._refuse(ctx, strict, body, query)
            if not self.wd.settings.fail_open:
                return JSONResponse(block_payload(protocol, kind, f"{brand.NAME} is unavailable and fail-open is off.",
                                                  "watchdog_unavailable"), status_code=503,
                                    headers={"x-should-retry": "true"})
            # the answer is still read when it is known whose call this is: a dangerous tool call in it is stopped,
            # and the call is on the record
            if ctx is None and info is not None and info.kind != "other" and known is not None:
                ctx = known

        # H2: a provider failing this model again and again gets a short pause; calls are answered at once
        bkey: tuple[str, str] | None = None
        fell_back: str | None = None
        if ctx is not None and kind != "other" and self.wd.settings.upstream_breaker is True:
            bkey = (provider_name, ctx.request.model or "")
            wait = self.wd.breaker.wait(bkey)
            if wait:
                swapped = self._fallback(provider_name, protocol, body, bkey[1])
                if swapped is None:
                    return self._paused(ctx, protocol, kind, wait, bkey)
                body, bkey, fell_back = swapped
                ctx.request.model = fell_back

        url = bedrock.base_for(provider.base_url, path).rstrip("/") + "/" + bedrock.upstream_path(path.lstrip("/"))
        headers = _request_headers(request)
        if plain is not None:  # sent on as it was read
            headers = {k: v for k, v in headers.items() if k.lower() != "content-encoding"}
        if query and provider.protocol == "gemini":
            # A Gemini key in the query string would sit in every URL logged along the way; send it as the
            # x-goog-api-key header instead, which Google accepts the same.
            query = _move_query_key(query, headers)
        if query:
            url += "?" + query
        client = self.extra_clients.get(provider_name, self.client)
        for attempt in (0, 1):  # a second time only on the fallback model (H2)
            upstream_req = client.build_request(request.method, url, headers=headers, content=body,
                                                extensions={"trace": reached},
                                                timeout=httpx.Timeout(self.wd.settings.upstream_timeout_s, connect=15.0,
                                                                      pool=POOL_WAIT_S))
            try:
                if ctx is None:
                    resp = await client.send(upstream_req, stream=True)
                else:
                    self.wd.call_sent(ctx)
                    resp = await self._send_watched(client, upstream_req, ctx)
            except _Stopped as stop:  # paused while the provider had not answered yet (D4B1-P1-01)
                latency = (time.perf_counter() - t_start) * 1000
                self.wd.evaluate(ctx, ResponseAccumulator(protocol, kind), status=200, latency_ms=latency,
                                 ttft_ms=None, stream=False, blocked_stream=True)
                return stopped_response(ctx, stop.block, body, query)
            except httpx.PoolTimeout as exc:  # D3-P1-10: every connection is in use; say so soon instead of hanging
                return self._upstream_error(ctx, protocol, kind, t_start, 503, "busy", exc)
            except httpx.TimeoutException as exc:
                self._breaker_record(bkey, 0, None)
                return self._upstream_error(ctx, protocol, kind, t_start, 504, "timeout", exc, url)
            except httpx.HTTPError as exc:
                self._breaker_record(bkey, 0, None)
                return self._upstream_error(ctx, protocol, kind, t_start, 502, "connect", exc, url)
            except BaseException:  # the agent hung up while the model was thinking
                if ctx is not None:
                    self.wd.call_over(ctx)
                raise
            if bkey is None:
                break
            self._breaker_record(bkey, resp.status_code, resp.headers.get("retry-after"))
            if attempt == 0 and fell_back is None and resp.status_code in RETRYABLE:
                swapped = self._fallback(provider_name, protocol, body, bkey[1])
                if swapped is not None:  # nothing was sent back yet: ask the fallback model instead
                    await resp.aclose()
                    self.wd.health.record(provider_name, bkey[1] or None, resp.status_code)
                    log.info("%s answered %s with %d; sending the call to %s instead", provider_name,
                             bkey[1] or "the model", resp.status_code, swapped[2])
                    body, bkey, fell_back = swapped
                    ctx.request.model = fell_back
                    continue
            break
        if (resp.status_code == 403 and ctx is not None and bedrock.call(path) is not None
                and request.headers.get("authorization", "").startswith("AWS4-HMAC-SHA256")):
            self.wd.note_signed(ctx)
        if read_again is not None:
            return await self._answer_again(read_again, resp, t_start)
        out = await self._answer(ctx, resp, t_start)
        if fell_back:
            out.headers[FALLBACK_HEADER] = fell_back
        return out

    async def _answer_again(self, ctx: CallContext, resp: httpx.Response, t_start: float) -> Response:
        """An answer fetched later (`GET /v1/responses/{id}`, how a client follows a background answer): the agent runs the
        tool calls in it as it does those of any answer, so they are checked. It is no new call: nothing is counted."""
        try:
            raw = b"".join([part async for part in _iter_decoded(resp)])
        finally:
            await resp.aclose()
        acc = ResponseAccumulator(ctx.protocol, ctx.request.kind)
        calls: list[ToolCall] = []
        try:
            data = json.loads(raw) if raw else None
            acc.on_body(data)
        except RecursionError:
            calls = [_deep_call(raw)]
        except ValueError:
            calls = _several(acc, raw)
        except Exception:  # noqa: BLE001
            log.debug("could not read the response body", exc_info=True)
        calls = [*acc.tool_calls, *calls]
        if resp.status_code < 400 and calls:
            block = self.wd.guard_tool_calls(ctx, calls)
            if self._wants_person(block):
                block = await self._ask_person(ctx, calls, block)
            if block is not None:
                latency = (time.perf_counter() - t_start) * 1000
                acc.usage = Usage(reported=True)
                self.wd.evaluate(ctx, acc, status=resp.status_code, latency_ms=latency, ttft_ms=latency, stream=False,
                                 blocked_stream=True)
                return stopped_response(ctx, block)
        headers = _response_headers(resp)
        headers.pop("content-encoding", None)  # the body is sent decoded
        return Response(content=raw, status_code=resp.status_code, headers=headers)

    async def _answer(self, ctx: CallContext | None, resp: httpx.Response, t_start: float) -> Response:
        """The provider's answer, passed on as it comes (streams) or read whole and checked."""
        ctype = resp.headers.get("content-type", "")
        encoding = resp.headers.get("content-encoding", "identity").lower()
        if ctx is None:
            return StreamingResponse(self._raw(resp), status_code=resp.status_code, headers=_response_headers(resp))
        if ctx.protocol == "ollama" and "ndjson" in ctype and encoding in ("identity", ""):
            headers = _response_headers(resp)
            headers[OVERHEAD_HEADER] = f"{ctx.gate_ms:.2f}"
            lines = self._ndjson(ctx, resp, t_start)
            if ctx.pseudo is not None:
                lines = restore_ndjson(ctx.pseudo, ctx.protocol, lines)
            return StreamingResponse(lines, status_code=resp.status_code, headers=headers)
        if ctype.startswith(bedrock.CONTENT_TYPE) and encoding in ("identity", ""):
            headers = _response_headers(resp)
            headers[OVERHEAD_HEADER] = f"{ctx.gate_ms:.2f}"
            frames = self._sse(ctx, resp, t_start, aws=True)
            if ctx.pseudo is not None:
                frames = bedrock.restore_frames(ctx.pseudo, frames)
            return StreamingResponse(frames, status_code=resp.status_code, headers=headers)
        if "text/event-stream" in ctype and encoding in ("identity", ""):
            headers = _response_headers(resp)
            headers[OVERHEAD_HEADER] = f"{ctx.gate_ms:.2f}"  # checks before the stream; per-event work is not counted
            frames = self._sse(ctx, resp, t_start)
            if ctx.pseudo is not None:
                frames = restore_sse(ctx.pseudo, ctx.protocol, frames)
            return StreamingResponse(frames, status_code=resp.status_code, headers=headers)
        return await self._buffered(ctx, resp, t_start, encoding)

    # ------------------------------------------------------------------ helpers
    def _breaker_record(self, key: tuple[str, str] | None, status: int, after: str | None) -> None:
        if key is None:
            return
        failures = self.wd.settings.breaker_failures
        opened = self.wd.breaker.record(key, status, after=retry_after(after),
                                        failures=failures if isinstance(failures, int) and failures > 0 else 5)
        if opened:
            log.warning("%s failed %s %s time(s) in a row (last %d): holding its calls for a moment", key[0],
                        key[1] or "a model", self.wd.breaker._circuits[key].fails, status)

    def _fallback(self, provider_name: str, protocol: str, body: bytes,
                  model: str) -> tuple[bytes, tuple[str, str], str] | None:
        """(body, breaker key, model) for the fallback model set for ``model``, when it may be asked now."""
        table = self.wd.settings.fallback_models
        to = table.get(model) if model and isinstance(table, dict) else None
        if not isinstance(to, str) or not to or to == model or protocol not in ("anthropic", "openai"):
            return None
        key = (provider_name, to)
        if self.wd.breaker.wait(key):
            return None
        new = with_model(body, to)
        if new is None:
            return None
        self.wd.breaker.fallbacks += 1
        return new, key, to

    def _paused(self, ctx: CallContext, protocol: str, kind: str, wait: float, key: tuple[str, str]) -> Response:
        """A call to a provider that is paused (H2): answered at once, as the provider answers when overloaded.
        Nothing was sent, so nothing is spent and the agent is not counted as stopped."""
        self.wd.release_hold(ctx)
        self.wd.breaker.fast_failed += 1
        secs = max(1, math.ceil(wait))
        msg = (f"{brand.NAME} is holding calls to {key[1] or key[0]} for {secs} s because the provider failed "
               f"several times in a row. Nothing was sent; try again after {secs} s.")
        payload = block_payload(protocol, kind, msg, "provider_paused")
        status = 503
        if protocol == "anthropic" and isinstance(payload.get("error"), dict):
            payload["error"]["type"] = "overloaded_error"
            status = 529
        return JSONResponse(payload, status_code=status, headers={"retry-after": str(secs), "x-should-retry": "true"})

    async def _send_watched(self, client: httpx.AsyncClient, req: httpx.Request, ctx: CallContext) -> httpx.Response:
        """Send, and look for a person's stop every STOP_POLL_S until the provider answers (D4B1-P1-01): a model
        that thinks for a minute before its first byte, or a whole answer sent at once, is cut within moments."""
        ctx.stops_before = self.wd.stop_marks(ctx)
        task = asyncio.ensure_future(client.send(req, stream=True))
        try:
            while True:
                done, _ = await asyncio.wait({task}, timeout=STOP_POLL_S)
                if done:
                    resp = task.result()
                    block = self.wd.stopped_mid_answer(ctx, ctx.stops_before)
                    if block is not None:
                        await resp.aclose()
                        raise _Stopped(block)
                    return resp
                block = self.wd.stopped_mid_answer(ctx, ctx.stops_before)
                if block is not None:
                    raise _Stopped(block)
        finally:
            if not task.done():
                task.cancel()
                try:
                    await task
                except BaseException:  # noqa: BLE001 - the request was cut on purpose
                    pass

    async def _raw(self, resp: httpx.Response) -> AsyncIterator[bytes]:
        try:
            async for chunk in _iter_raw(resp):
                yield chunk
        finally:
            await resp.aclose()

    def _upstream_error(self, ctx: CallContext | None, protocol: str, kind: str, t_start: float, status: int,
                        error_kind: str, exc: Exception, url: str = "") -> Response:
        latency = (time.perf_counter() - t_start) * 1000
        if ctx is not None:
            self.wd.mark_evaluating(ctx.session_id)
            self.wd.evaluate(ctx, ResponseAccumulator(protocol, kind), status=status, latency_ms=latency,
                             ttft_ms=None, stream=False, error_kind=error_kind)
        if error_kind == "busy":
            msg = (f"{brand.NAME} has every connection to the provider in use right now; "
                   f"nothing was sent, try again in a moment.")
            payload = block_payload(protocol, kind, msg, "upstream_busy")
            if protocol == "anthropic":
                payload["error"]["type"] = "overloaded_error"
            return JSONResponse(payload, status_code=status, headers={"retry-after": "1", "x-should-retry": "true"})
        why = net.explain(exc, url)
        log.warning("could not reach the provider: %s (%s)", why, type(exc).__name__)
        msg = f"{brand.NAME} could not reach the AI provider: {why}{'' if why.endswith('?') else '.'}"
        payload = block_payload(protocol, kind, msg, "upstream_unreachable")
        if protocol == "anthropic":
            payload["error"]["type"] = "api_error"
        return JSONResponse(payload, status_code=status)

    async def _buffered(self, ctx: CallContext, resp: httpx.Response, t_start: float, encoding: str) -> Response:
        # Read in pieces, looking for a person's stop like a stream (AUD-23): a model writing a long answer for a
        # minute is cut within STOP_POLL_S of a pause, and the provider stops writing when the connection closes.
        watched = _Watched(_iter_decoded(resp), self.wd, ctx)
        parts: list[bytes] = []
        cut: Block | None = None
        try:
            while True:
                try:
                    parts.append(await watched.next())
                except StopAsyncIteration:
                    break
        except _Stopped as stop:
            cut = stop.block
        except asyncio.CancelledError:
            self.wd.count_unread(ctx)  # the client hung up: the provider still writes the answer and charges for it
            self.wd.call_over(ctx)
            raise
        except BaseException:
            self.wd.release_hold(ctx)  # the provider failed: nothing to count
            self.wd.call_over(ctx)
            raise
        finally:
            await watched.close()
            await resp.aclose()
        raw = b"".join(parts)
        t_end = time.perf_counter()
        latency = (t_end - t_start) * 1000
        acc = ResponseAccumulator(ctx.protocol, ctx.request.kind)
        if cut is not None:
            self.wd.evaluate(ctx, acc, status=resp.status_code, latency_ms=latency, ttft_ms=latency, stream=False,
                             blocked_stream=True)
            return stopped_response(ctx, cut)
        self.wd.mark_evaluating(ctx.session_id)
        extra: list[ToolCall] = []
        try:  # httpx has already undone any content-encoding
            try:
                data = json.loads(raw) if raw else None
            except RecursionError:
                extra = [_deep_call(raw)]
            except ValueError:
                try:
                    data = read_loosely(raw.decode("utf-8", "replace"))
                except RecursionError:
                    data = None
                if data is None or isinstance(data, WithMore):
                    extra = _several(acc, raw)
                else:
                    acc.on_body(data)
            else:
                acc.on_body(data)
        except Exception:
            log.debug("could not read the response body", exc_info=True)
        block = None
        calls = [*acc.tool_calls, *extra]
        if resp.status_code < 400 and calls:
            try:
                block = self.wd.guard_tool_calls(ctx, calls)
            except Exception:
                log.exception("tool guard failed; failing open")
            if self._wants_person(block):
                block = await self._ask_person(ctx, calls, block)
        self.wd.evaluate(ctx, acc, status=resp.status_code, latency_ms=latency, ttft_ms=latency, stream=False,
                         blocked_stream=block is not None)
        if block is not None:
            return stopped_response(ctx, block)
        headers = _response_headers(resp)
        headers.pop("content-encoding", None)  # the body is sent decoded (an upstream that ignored identity)
        if ctx.pseudo is not None and bedrock.is_frame(raw):  # each frame carries its own length and checksum
            raw = b"".join([part async for part in bedrock.restore_frames(ctx.pseudo, _once(raw))])
        elif ctx.pseudo is not None:
            raw = ctx.pseudo.restore_body(raw)
        headers[OVERHEAD_HEADER] = f"{ctx.gate_ms + (time.perf_counter() - t_end) * 1000:.2f}"
        return Response(content=raw, status_code=resp.status_code, headers=headers)

    async def _sse(self, ctx: CallContext, resp: httpx.Response, t_start: float, aws: bool = False) -> AsyncIterator[bytes]:
        """``aws``: the events come in Amazon's binary frames, and what is said here goes out in them."""
        acc = ResponseAccumulator(ctx.protocol, ctx.request.kind)
        speaks = _speaks(ctx)
        converse = ctx.protocol == "bedrock"
        framer = bedrock.Framer() if aws else SSEFramer()
        parse, readable = (bedrock.parse_frame, bedrock.text_of) if aws else (
            parse_block, lambda raw: raw.decode("utf-8", "replace"))
        hold = _ToolHold(speaks, ctx.request.kind)
        ttft: float | None = None
        blocked = False
        sent = False  # any of the provider's answer passed on to the client yet
        guard_on = True
        status = resp.status_code
        held_bytes = 0
        life = _SignOfLife(ctx)
        life.hold = hold

        def out(events: bytes) -> bytes:
            return bedrock.from_sse(events, converse) if aws and not (converse and events[:1] == b"\0") else events

        def error(message: str, code: str) -> bytes:
            return out(sse_error_event(speaks, ctx.request.kind, message, code))

        def cut(block: Block) -> bytes:
            if life.inside is not None:  # a tool call half shown: only an error keeps the client from running it
                return error(block.message, block.code)
            return out(_cut_event(ctx, acc, block, sent))

        watched = _Watched(_iter_raw(resp), self.wd, ctx)
        try:
            ended = False
            while not ended:
                try:
                    frames = framer.feed(await watched.next())
                    if framer.pending > MAX_EVENT_BYTES:
                        blocked = True
                        yield error(_TOO_BIG, "stream_too_big")
                        return
                except StopAsyncIteration:
                    ended = True
                    rest = framer.flush()  # a last event with no blank line after it: clients still act on it
                    frames = [rest] if rest else []
                except _Stopped as stop:
                    blocked = True  # a tool call held for checking is dropped with the rest
                    yield cut(stop.block)
                    return
                for raw in frames:
                    try:
                        event, data = parse(raw)
                        if data is None and raw.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] in (b"{", b"["):
                            data = whole = parse_data(raw.decode("utf-8", "replace"))  # a whole answer that only calls itself a stream
                        else:
                            whole = None
                        unread = data if isinstance(data, Unparsed) else data.more if isinstance(data, WithMore) else ""
                        if unread and guard_on and status < 400:
                            block = self.wd.guard_tool_calls(ctx, [_deep_call(unread)])
                            if block is not None:
                                blocked = True
                                yield cut(block)
                                return
                        before = len(acc.tool_calls)
                        if whole is not None:
                            acc.on_body(whole)
                        elif data not in (None, "[DONE]"):
                            acc.on_event(event, data)
                        if ttft is None and acc.content_started:
                            ttft = (time.perf_counter() - t_start) * 1000
                        if data == "[DONE]" or acc.stop_reason:
                            # the client may fire its next request as soon as it sees this event:
                            # make that request wait (≤ rule_timeout_ms) for this step's verdict
                            self.wd.mark_evaluating(ctx.session_id)
                        if ctx.hide_usage_chunk and _is_usage_only_chunk(data):
                            continue  # metered above; the client never asked for this chunk
                        if hold.active and isinstance(data, dict) and data.get("type") == "ping":
                            life.passed(data)
                            yield raw  # the provider's own sign of life, not a part of the call
                            continue
                        if guard_on and status < 400 and (hold.active or hold.wants_hold(event, data)):
                            if not hold.held:
                                hold.start = before
                                held_bytes = 0
                            hold.held.append(raw)
                            held_bytes += len(raw)
                            if held_bytes > MAX_EVENT_BYTES:  # a tool call too big to hold and check
                                blocked = True
                                yield error(_TOO_BIG, "stream_too_big")
                                return
                            if not hold.releases(event, data):
                                beat = life.due()
                                if beat:
                                    sent = sent or converse  # there it is the beginning of the call itself
                                    yield out(beat)
                                continue
                            calls = self._completed_calls(acc, hold.start, data)
                            block = self.wd.guard_tool_calls(ctx, calls) if calls else None
                            if self._wants_person(block):
                                answer: list[Block | None] = []
                                async for ping in self._hold_for_person(ctx, calls, block, answer, life):
                                    sent = sent or converse
                                    yield out(ping)
                                block = answer[0]
                            if block is not None:
                                blocked = True
                                yield cut(block)
                                return
                            watched.rebase()
                            for held in hold.held:
                                sent = True
                                yield held
                            hold.held.clear()
                            hold.active = False
                            life.inside = None
                            life.passed(data)
                            continue
                        if isinstance(data, dict) and guard_on and status < 400:
                            # a call completed by an event no hold expected: Gemini sends each call whole; some
                            # Responses-compatible servers skip output_item.added or send calls only in
                            # response.completed (the OpenAI Agents SDK runs those)
                            calls = acc.tool_calls[before:]
                            if calls:
                                block = self.wd.guard_tool_calls(ctx, calls)
                                if self._wants_person(block):
                                    answer = []
                                    async for ping in self._hold_for_person(ctx, calls, block, answer, life):
                                        yield out(ping)
                                    block = answer[0]
                                if block is not None:
                                    blocked = True
                                    yield cut(block)
                                    return
                                watched.rebase()
                    except Exception:
                        # fail open for this event only (D3-P1-01): one event the guard cannot read no longer
                        # switches it off for the rest of the answer, where a later tool call would go unchecked
                        self.wd.stats["fail_open"] += 1
                        log.exception("stream guard failed on one event; checking it the crude way")
                        if not hold.held and danger.looks_destructive(readable(raw)):
                            blocked = True
                            yield error(f"{brand.NAME} could not fully check a tool call that looks destructive, so it "
                                        f"was not run. Do not retry it; stop and tell the user.", "dangerous_tool_call")
                            return
                        if hold.held and hold.held[-1] is not raw:
                            hold.held.append(raw)  # the event that failed still goes to the client, after the held ones
                        if hold.held and danger.looks_destructive("".join(map(readable, hold.held))):
                            blocked = True
                            yield error(f"{brand.NAME} could not fully check a tool call that looks destructive, so it "
                                        f"was not run. Do not retry it; stop and tell the user.", "dangerous_tool_call")
                            return
                        if hold.held:
                            for held in hold.held:
                                sent = True
                                yield held
                            hold.held.clear()
                            hold.active = False
                            life.inside = None
                            continue
                        data = None
                    sent = True
                    life.passed(data)
                    yield raw
            if hold.held and guard_on and status < 400:
                # the stream ended inside a tool call (no closing event): check what arrived before passing it on
                acc.finish()
                calls = acc.tool_calls[hold.start:]
                block = self.wd.guard_tool_calls(ctx, calls) if calls else None
                if block is None and not calls and danger.looks_destructive(
                        "".join(map(readable, hold.held))):  # pieces no parser could put together
                    block = Block(f"{brand.NAME} could not fully check a tool call that looks destructive, so it "
                                  f"was not run. Do not retry it; stop and tell the user.", "dangerous_tool_call", "X04")
                if block is not None:
                    blocked = True
                    yield cut(block)
                    return
            for held in hold.held:
                sent = True
                yield held
        finally:
            latency = (time.perf_counter() - t_start) * 1000
            self.wd.mark_evaluating(ctx.session_id)
            try:
                await watched.close()
                await resp.aclose()  # raises again when the client hung up: the evaluation still runs
            finally:
                self.wd.evaluate(ctx, acc, status=status, latency_ms=latency, ttft_ms=ttft, stream=True,
                                 blocked_stream=blocked)

    async def _ndjson(self, ctx: CallContext, resp: httpx.Response, t_start: float) -> AsyncIterator[bytes]:
        """Ollama native streams: one JSON object per line. A tool call arrives whole in one line."""
        acc = ResponseAccumulator(ctx.protocol, ctx.request.kind)
        buf = b""
        ttft: float | None = None
        blocked = False
        guard_on = True
        status = resp.status_code

        def split(chunk: bytes, final: bool = False) -> list[bytes]:
            nonlocal buf
            buf += chunk
            if final:
                rest, buf = buf, b""
                return [rest] if rest else []
            *complete, buf = buf.split(b"\n")
            if len(buf) > MAX_EVENT_BYTES:
                raise _TooBig
            return [c + b"\n" for c in complete]

        async def check(line: bytes) -> bytes | None:
            """Meter one line; return an error line to send instead if it holds a blocked tool call."""
            nonlocal ttft, blocked, guard_on
            data = parse_data(line.decode("utf-8", "replace"))
            unread = data if isinstance(data, Unparsed) else data.more if isinstance(data, WithMore) else ""
            calls = [_deep_call(unread)] if unread else []
            if isinstance(data, str) and not calls:
                return None  # blank or not JSON: pass it through untouched
            try:
                before = len(acc.tool_calls)
                acc.on_event(None, data)
                if ttft is None and acc.content_started:
                    ttft = (time.perf_counter() - t_start) * 1000
                if isinstance(data, dict) and data.get("done"):
                    self.wd.mark_evaluating(ctx.session_id)
                calls += acc.tool_calls[before:]
                if guard_on and status < 400 and calls:
                    block = self.wd.guard_tool_calls(ctx, calls)
                    if self._wants_person(block):
                        block = await self._ask_person(ctx, calls, block)  # NDJSON has no keep-alive line
                    if block is not None:
                        blocked = True
                        payload = block_payload(ctx.protocol, ctx.request.kind, block.message, block.code)
                        return (json.dumps(payload) + "\n").encode()
                    watched.rebase()
            except Exception:
                # this line only (D3-P1-01): the guard stays on for the lines after it
                self.wd.stats["fail_open"] += 1
                log.exception("stream guard failed on one line; checking it the crude way")
                if danger.looks_destructive(line.decode("utf-8", "replace")):
                    blocked = True
                    payload = block_payload(ctx.protocol, ctx.request.kind,
                                            f"{brand.NAME} could not fully check a tool call that looks destructive, "
                                            f"so it was not run. Do not retry it; stop and tell the user.",
                                            "dangerous_tool_call")
                    return (json.dumps(payload) + "\n").encode()
            return None

        watched = _Watched(_iter_raw(resp), self.wd, ctx)
        try:
            while True:
                try:
                    chunk = await watched.next()
                except StopAsyncIteration:
                    break
                except _Stopped as stop:
                    blocked = True
                    payload = block_payload(ctx.protocol, ctx.request.kind, stop.block.message, stop.block.code)
                    yield (json.dumps(payload) + "\n").encode()
                    return
                try:
                    lines = split(chunk)
                except _TooBig:
                    blocked = True
                    payload = block_payload(ctx.protocol, ctx.request.kind, _TOO_BIG, "stream_too_big")
                    yield (json.dumps(payload) + "\n").encode()
                    return
                for line in lines:
                    stop = await check(line)
                    yield stop or line
                    if stop:
                        return
            for line in split(b"", final=True):
                stop = await check(line)
                yield stop or line
        finally:
            latency = (time.perf_counter() - t_start) * 1000
            self.wd.mark_evaluating(ctx.session_id)
            try:
                await watched.close()
                await resp.aclose()  # raises again when the client hung up: the evaluation still runs
            finally:
                self.wd.evaluate(ctx, acc, status=status, latency_ms=latency, ttft_ms=ttft, stream=True,
                                 blocked_stream=blocked)

    # ------------------------------------------------------------------ hold a dangerous call for a person
    def _wants_person(self, block: Block | None) -> bool:
        return block is not None and block.code == "dangerous_tool_call" and self.wd.approvals_on()

    async def _ask_person(self, ctx: CallContext, calls: list[ToolCall], block: Block) -> Block | None:
        try:
            return await self.wd.wait_for_approval(ctx, calls, block)
        except asyncio.CancelledError:
            raise
        except Exception:  # fail closed: no answer means it is not run
            log.exception("approval failed; the call stays blocked")
            return block

    async def _hold_for_person(self, ctx: CallContext, calls: list[ToolCall], block: Block,
                               answer: list[Block | None], life: _SignOfLife) -> AsyncIterator[bytes]:
        """Wait for Allow once / Deny while keeping the stream alive; puts the outcome in ``answer``."""
        task = asyncio.ensure_future(self._ask_person(ctx, calls, block))
        try:
            while True:
                done, _ = await asyncio.wait({task}, timeout=KEEPALIVE_S)
                if done:
                    break
                beat = life.now()
                if beat:
                    yield beat
            answer.append(task.result())
        finally:
            if not task.done():
                task.cancel()
            if not answer:
                answer.append(block)

    @staticmethod
    def _completed_calls(acc: ResponseAccumulator, before: int, data: Any) -> list[ToolCall]:
        """Tool calls completed by this event. OpenAI streams only finalise calls at finish."""
        if acc.protocol == "openai" and acc.kind == "chat" and acc._oa_calls:
            return [ToolCall(name=c.get("name") or "", args=c.get("args") or "", id=c.get("id"))
                    for _, c in sorted(acc._oa_calls.items())]
        return acc.tool_calls[before:]
