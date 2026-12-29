"""A polite reply in the provider's own format, for agents that talk to customers.

When an agent with a customer reply set is stopped, its user gets that text as an ordinary assistant
message instead of an error, so a support chat ends gracefully ("A colleague will follow up shortly")
rather than showing a stack trace. Nothing is sent upstream and the reply costs nothing; the stop is
recorded exactly as before, and the response carries ``x-haltdog-blocked`` so the agent's own code can
still tell.

Each builder returns (body bytes, media type). Streams are complete: the client sees one text chunk and
a normal end of turn.
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from .bedrock import claude_as_body

MAX_CHARS = 1000


def _id(prefix: str) -> str:
    return f"{prefix}haltdog{uuid.uuid4().hex[:20]}"


def _j(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _sse(event: str | None, data: Any) -> str:
    head = f"event: {event}\n" if event else ""
    return f"{head}data: {data if isinstance(data, str) else _j(data)}\n\n"


def _anthropic(model: str, text: str, stream: bool) -> tuple[bytes, str]:
    msg = {"id": _id("msg_"), "type": "message", "role": "assistant", "model": model,
           "content": [{"type": "text", "text": text}], "stop_reason": "end_turn", "stop_sequence": None,
           "usage": {"input_tokens": 0, "output_tokens": 0}}
    if not stream:
        return _j(msg).encode(), "application/json"
    start = {**msg, "content": [], "stop_reason": None}
    out = [_sse("message_start", {"type": "message_start", "message": start}),
           _sse("content_block_start", {"type": "content_block_start", "index": 0,
                                        "content_block": {"type": "text", "text": ""}}),
           _sse("content_block_delta", {"type": "content_block_delta", "index": 0,
                                        "delta": {"type": "text_delta", "text": text}}),
           _sse("content_block_stop", {"type": "content_block_stop", "index": 0}),
           _sse("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                                  "usage": {"output_tokens": 0}}),
           _sse("message_stop", {"type": "message_stop"})]
    return "".join(out).encode(), "text/event-stream"


def _openai_chat(model: str, text: str, stream: bool, usage_chunk: bool) -> tuple[bytes, str]:
    cid, created = _id("chatcmpl-"), int(time.time())
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    if not stream:
        return _j({"id": cid, "object": "chat.completion", "created": created, "model": model,
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": text, "refusal": None},
                                "logprobs": None, "finish_reason": "stop"}], "usage": usage}).encode(), "application/json"
    base = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": model}
    out = [_sse(None, {**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": text},
                                            "logprobs": None, "finish_reason": None}]}),
           _sse(None, {**base, "choices": [{"index": 0, "delta": {}, "logprobs": None, "finish_reason": "stop"}]})]
    if usage_chunk:
        out.append(_sse(None, {**base, "choices": [], "usage": usage}))
    out.append(_sse(None, "[DONE]"))
    return "".join(out).encode(), "text/event-stream"


def _openai_responses(model: str, text: str, stream: bool) -> tuple[bytes, str]:
    rid, mid, created = _id("resp_"), _id("msg_"), int(time.time())
    part = {"type": "output_text", "text": text, "annotations": []}
    item = {"type": "message", "id": mid, "status": "completed", "role": "assistant", "content": [part]}
    resp = {"id": rid, "object": "response", "created_at": created, "status": "completed", "model": model,
            "output": [item], "error": None, "incomplete_details": None, "instructions": None, "metadata": {},
            "parallel_tool_calls": True, "temperature": None, "top_p": None, "tool_choice": "auto", "tools": [],
            "usage": {"input_tokens": 0, "input_tokens_details": {"cached_tokens": 0}, "output_tokens": 0,
                      "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 0}}
    if not stream:
        return _j(resp).encode(), "application/json"
    events: list[tuple[str, dict[str, Any]]] = [
        ("response.created", {"response": {**resp, "status": "in_progress", "output": [], "usage": None}}),
        ("response.in_progress", {"response": {**resp, "status": "in_progress", "output": [], "usage": None}}),
        ("response.output_item.added", {"output_index": 0, "item": {**item, "status": "in_progress", "content": []}}),
        ("response.content_part.added", {"item_id": mid, "output_index": 0, "content_index": 0,
                                         "part": {**part, "text": ""}}),
        ("response.output_text.delta", {"item_id": mid, "output_index": 0, "content_index": 0, "delta": text,
                                        "logprobs": []}),
        ("response.output_text.done", {"item_id": mid, "output_index": 0, "content_index": 0, "text": text,
                                       "logprobs": []}),
        ("response.content_part.done", {"item_id": mid, "output_index": 0, "content_index": 0, "part": part}),
        ("response.output_item.done", {"output_index": 0, "item": item}),
        ("response.completed", {"response": resp}),
    ]
    out = [_sse(name, {"type": name, "sequence_number": i, **data}) for i, (name, data) in enumerate(events)]
    return "".join(out).encode(), "text/event-stream"


def _gemini(model: str, text: str, stream: bool, sse: bool) -> tuple[bytes, str]:
    chunk = {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}, "finishReason": "STOP", "index": 0}],
             "usageMetadata": {"promptTokenCount": 0, "candidatesTokenCount": 0, "totalTokenCount": 0},
             "modelVersion": model}
    if stream and sse:
        return f"data: {_j(chunk)}\r\n\r\n".encode(), "text/event-stream"
    if stream:
        return _j([chunk]).encode(), "application/json"  # streamGenerateContent without alt=sse is one JSON array
    return _j(chunk).encode(), "application/json"


def _ollama(kind: str, model: str, text: str, stream: bool) -> tuple[bytes, str]:
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    key = "response" if kind == "generate" else "message"
    say = (lambda t: t) if kind == "generate" else (lambda t: {"role": "assistant", "content": t})
    done = {"model": model, "created_at": now, key: say(text if not stream else ""), "done": True, "done_reason": "stop",
            "total_duration": 0, "load_duration": 0, "prompt_eval_count": 0, "prompt_eval_duration": 0,
            "eval_count": 0, "eval_duration": 0}
    if not stream:
        return _j(done).encode(), "application/json"
    first = {"model": model, "created_at": now, key: say(text), "done": False}
    return (_j(first) + "\n" + _j(done) + "\n").encode(), "application/x-ndjson"


def customer_reply(protocol: str, kind: str, model: str | None, text: str, *, stream: bool,
                   gemini_sse: bool = False, usage_chunk: bool = False) -> tuple[bytes, str] | None:
    """The reply as (body, media type), or None for a call that is not a chat turn (embeddings and such)."""
    text = (text or "").strip()[:MAX_CHARS]
    if not text:
        return None
    model = model or "haltdog"
    if protocol == "anthropic" and kind == "chat":
        return _anthropic(model, text, stream)
    if protocol == "bedrock":
        return _j(claude_as_body(json.loads(_anthropic(model, text, False)[0]))).encode(), "application/json"
    if protocol == "openai" and kind == "chat":
        return _openai_chat(model, text, stream, usage_chunk)
    if protocol == "openai" and kind == "responses":
        return _openai_responses(model, text, stream)
    if protocol == "gemini" and kind == "gemini":
        return _gemini(model, text, stream, gemini_sse)
    if protocol == "ollama" and kind in ("chat", "generate"):
        return _ollama(kind, model, text, stream)
    return None
