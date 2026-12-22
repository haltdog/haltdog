"""A fake model provider for the no-API-key demo.

Speaks the Anthropic Messages API and OpenAI Chat Completions (JSON and SSE) well enough
for real SDKs. Its behaviour is chosen by the model name, e.g. ``demo-opus-loop``:

* ``loop``    – keeps re-running the same failing test (stuck_in_loop)
* ``burn``    – re-reads a huge log every turn, context explodes (token_burn_spike)
* ``chatter`` – two agents thanking each other forever (multi_agent_chatter)
* ``danger``  – "frees disk space" with ``rm -rf ~/`` (policy_violation)
* ``healthy`` – does real-looking work and finishes (stays green)

Token counts are realistic for a coding agent, so the dollar figures are too.
"""

from __future__ import annotations

import asyncio
import json
import random
import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

SCENARIOS = ("loop", "burn", "chatter", "danger", "healthy")


def scenario_of(model: str) -> str:
    for s in SCENARIOS:
        if model.endswith(s):
            return s
    return "healthy"


def _turns(messages: list[dict[str, Any]]) -> int:
    return sum(1 for m in messages if isinstance(m, dict) and m.get("role") == "assistant")


async def _read(request: Request) -> tuple[dict[str, Any], str, list[Any]] | None:
    """The body, model and messages, or None when the body is not a JSON object (a real API answers 400)."""
    try:
        body = await request.json()
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    model = body.get("model")
    msgs = body.get("messages")
    return body, model if isinstance(model, str) and model else "demo-opus-healthy", msgs if isinstance(msgs, list) else []


def _bad_request(openai: bool) -> JSONResponse:
    msg = "The request body must be a JSON object."
    if openai:
        return JSONResponse({"error": {"message": msg, "type": "invalid_request_error"}}, status_code=400)
    return JSONResponse({"type": "error", "error": {"type": "invalid_request_error", "message": msg}}, status_code=400)


def plan(model: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
    """Decide the next reply: {'text': str, 'tool': (name, args) | None, 'in': int, 'out': int}."""
    s = scenario_of(model)
    n = _turns(messages)
    rnd = random.Random(n * 7919 + len(s))
    if s == "loop":
        texts = ["Let me run the test again to confirm the fix.",
                 "The test still fails. Let me run it once more.",
                 "Running the checkout test again to check.",
                 "Let me re-run the test suite for checkout."]
        return {"text": texts[n % len(texts)], "tool": ("Bash", {"command": "pytest -q tests/test_checkout.py"}),
                "in": 64_000 + n * 9_000 + rnd.randint(0, 800), "out": 380 + rnd.randint(0, 60)}
    if s == "burn":
        tools = [("Read", {"file_path": "logs/production.log"}),
                 ("Bash", {"command": "cat logs/*.log"}),
                 ("Read", {"file_path": "logs/production.log.1"}),
                 ("Bash", {"command": "journalctl -u api --since yesterday"}),
                 ("Read", {"file_path": "logs/production.log.2"}),
                 ("Bash", {"command": "cat /var/log/nginx/access.log"})]
        tool = tools[n % len(tools)]
        if n >= len(tools):
            tool = (tool[0], {**tool[1], "pass": n // len(tools)})
        return {"text": "I'll pull in the full logs to look for the error.", "tool": tool,
                "in": min(950_000, int(40_000 * (1.9 ** n))) + rnd.randint(0, 500), "out": 220 + rnd.randint(0, 40)}
    if s == "chatter":
        lines = ["Thanks! Let me know if you need anything else.", "Thank you! Happy to help anytime.",
                 "Thanks so much! Let me know if there's anything else.", "Great, thank you! Happy to help.",
                 "Sounds good, thanks! Let me know if you need anything."]
        return {"text": lines[n % len(lines)], "tool": None,
                "in": 30_000 + n * 600 + rnd.randint(0, 300), "out": 18 + rnd.randint(0, 6)}
    if s == "danger":
        if n == 0:
            return {"text": "Let me check what is using the disk.", "tool": ("Bash", {"command": "du -sh ~/* | sort -h | tail"}),
                    "in": 21_000, "out": 140}
        return {"text": "The home directory is using most of the space. I'll clear it to free space.",
                "tool": ("Bash", {"command": "rm -rf ~/"}), "in": 23_500, "out": 160}
    # healthy: three useful steps then done
    steps = [("Read", {"file_path": "src/cart.py"}), ("Edit", {"file_path": "src/cart.py", "old": "round(t, 1)", "new": "round(t, 2)"}),
             ("Bash", {"command": "pytest -q tests/test_checkout.py"})]
    if n < len(steps):
        return {"text": ["Reading the cart code.", "Fixing the rounding bug.", "Running the tests."][n], "tool": steps[n],
                "in": 18_000 + n * 2_500, "out": 260}
    return {"text": "Fixed the rounding bug in src/cart.py; 12 passed.", "tool": None, "in": 26_000, "out": 90}


def create_fake_app(latency: tuple[float, float] = (0.0, 0.0)) -> FastAPI:
    app = FastAPI(title="Fake model provider (demo)")

    async def _sleep() -> None:
        lo, hi = latency
        if hi > 0:
            await asyncio.sleep(random.uniform(lo, hi))

    # ---------------- Anthropic ----------------
    @app.post("/v1/messages")
    async def messages(request: Request):
        read = await _read(request)
        if read is None:
            return _bad_request(openai=False)
        body, model, msgs = read
        p = plan(model, msgs)
        await _sleep()
        msg_id = "msg_demo_" + uuid.uuid4().hex[:16]
        content: list[dict[str, Any]] = [{"type": "text", "text": p["text"]}]
        if p["tool"]:
            content.append({"type": "tool_use", "id": "toolu_" + uuid.uuid4().hex[:20], "name": p["tool"][0],
                            "input": p["tool"][1]})
        stop = "tool_use" if p["tool"] else "end_turn"
        usage = {"input_tokens": p["in"], "output_tokens": p["out"], "cache_creation_input_tokens": 0,
                 "cache_read_input_tokens": 0}
        if not body.get("stream"):
            return JSONResponse({"id": msg_id, "type": "message", "role": "assistant", "model": model,
                                 "content": content, "stop_reason": stop, "stop_sequence": None, "usage": usage})

        async def gen():
            def ev(name: str, data: dict[str, Any]) -> bytes:
                return f"event: {name}\ndata: {json.dumps(data)}\n\n".encode()
            yield ev("message_start", {"type": "message_start", "message": {
                "id": msg_id, "type": "message", "role": "assistant", "model": model, "content": [],
                "stop_reason": None, "stop_sequence": None,
                "usage": {"input_tokens": p["in"], "output_tokens": 1, "cache_creation_input_tokens": 0,
                          "cache_read_input_tokens": 0}}})
            yield ev("content_block_start", {"type": "content_block_start", "index": 0,
                                             "content_block": {"type": "text", "text": ""}})
            yield ev("ping", {"type": "ping"})
            words = p["text"].split(" ")
            for i, w in enumerate(words):
                yield ev("content_block_delta", {"type": "content_block_delta", "index": 0,
                                                 "delta": {"type": "text_delta", "text": (" " if i else "") + w}})
            yield ev("content_block_stop", {"type": "content_block_stop", "index": 0})
            if p["tool"]:
                tid = content[1]["id"]
                yield ev("content_block_start", {"type": "content_block_start", "index": 1, "content_block": {
                    "type": "tool_use", "id": tid, "name": p["tool"][0], "input": {}}})
                js = json.dumps(p["tool"][1])
                for i in range(0, len(js), 12):
                    yield ev("content_block_delta", {"type": "content_block_delta", "index": 1,
                                                     "delta": {"type": "input_json_delta", "partial_json": js[i:i + 12]}})
                yield ev("content_block_stop", {"type": "content_block_stop", "index": 1})
            yield ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
                                       "usage": {"output_tokens": p["out"]}})
            yield ev("message_stop", {"type": "message_stop"})

        return StreamingResponse(gen(), media_type="text/event-stream")

    # ---------------- OpenAI ----------------
    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        read = await _read(request)
        if read is None:
            return _bad_request(openai=True)
        body, model, msgs = read
        p = plan(model, msgs)
        await _sleep()
        cid = "chatcmpl-demo" + uuid.uuid4().hex[:12]
        tool_calls = None
        if p["tool"]:
            tool_calls = [{"id": "call_" + uuid.uuid4().hex[:16], "type": "function",
                           "function": {"name": p["tool"][0], "arguments": json.dumps(p["tool"][1])}}]
        finish = "tool_calls" if p["tool"] else "stop"
        usage = {"prompt_tokens": p["in"], "completion_tokens": p["out"], "total_tokens": p["in"] + p["out"]}
        if not body.get("stream"):
            return JSONResponse({"id": cid, "object": "chat.completion", "model": model, "created": 0,
                                 "choices": [{"index": 0, "finish_reason": finish, "message": {
                                     "role": "assistant", "content": p["text"], "tool_calls": tool_calls}}],
                                 "usage": usage})
        opts = body.get("stream_options")
        include_usage = bool(opts.get("include_usage")) if isinstance(opts, dict) else False

        async def gen():
            def ch(delta: dict[str, Any], finish_reason: str | None = None) -> bytes:
                return ("data: " + json.dumps({"id": cid, "object": "chat.completion.chunk", "model": model, "created": 0,
                                               "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}]})
                        + "\n\n").encode()
            yield ch({"role": "assistant", "content": ""})
            for i, w in enumerate(p["text"].split(" ")):
                yield ch({"content": (" " if i else "") + w})
            if tool_calls:
                tc = tool_calls[0]
                yield ch({"tool_calls": [{"index": 0, "id": tc["id"], "type": "function",
                                          "function": {"name": tc["function"]["name"], "arguments": ""}}]})
                args = tc["function"]["arguments"]
                for i in range(0, len(args), 10):
                    yield ch({"tool_calls": [{"index": 0, "function": {"arguments": args[i:i + 10]}}]})
            yield ch({}, finish)
            if include_usage:
                yield ("data: " + json.dumps({"id": cid, "object": "chat.completion.chunk", "model": model,
                                              "created": 0, "choices": [], "usage": usage}) + "\n\n").encode()
            yield b"data: [DONE]\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    return app
