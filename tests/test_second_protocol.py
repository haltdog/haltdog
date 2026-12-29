"""A provider can answer in more than one protocol at its address. The path of a call says which, and its tool calls are
read in that one: DeepSeek's and Ollama's Claude-style API, and Anthropic's OpenAI-style one, went by unread before."""

import json

import httpx
import pytest

from haltdog.proxy.protocols import effective_protocol, parse_request
from helpers import Upstream, running_app, sse

pytestmark = pytest.mark.anyio
ARGS = {"command": "rm -rf ~/"}
CHAT = {"model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": "hi"}]}
ASKS = {"anthropic": CHAT, "chat": CHAT, "responses": {"model": "m", "input": "hi"},
        "gemini": {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}}
CALL = {"type": "function_call", "id": "f", "call_id": "t", "name": "Bash", "arguments": json.dumps(ARGS)}
FN = {"id": "t", "type": "function", "function": {"name": "Bash", "arguments": json.dumps(ARGS)}}
GEMINI = {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "Bash", "args": ARGS}}]}, "finishReason": "STOP"}]}
RESPONSE = {"id": "r", "object": "response", "model": "m", "status": "completed", "output": [CALL], "usage": {"input_tokens": 5, "output_tokens": 5}}
ANSWERS = {
    "anthropic": {"id": "m", "type": "message", "role": "assistant", "model": "m", "stop_reason": "tool_use",
                  "content": [{"type": "tool_use", "id": "t", "name": "Bash", "input": ARGS}], "usage": {"input_tokens": 5, "output_tokens": 5}},
    "chat": {"id": "c", "object": "chat.completion", "model": "m", "choices": [
        {"index": 0, "finish_reason": "tool_calls", "message": {"role": "assistant", "content": None, "tool_calls": [FN]}}]},
    "responses": RESPONSE, "gemini": GEMINI}
STREAMS = {
    "anthropic": [("message_start", {"type": "message_start", "message": {**ANSWERS["anthropic"], "content": [], "stop_reason": None}}),
                  ("content_block_start", {"type": "content_block_start", "index": 0,
                                           "content_block": {"type": "tool_use", "id": "t", "name": "Bash", "input": {}}}),
                  ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                           "delta": {"type": "input_json_delta", "partial_json": json.dumps(ARGS)}}),
                  ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                  ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 5}}),
                  ("message_stop", {"type": "message_stop"})],
    "chat": [(None, {"id": "c", "object": "chat.completion.chunk", "model": "m", "choices": [
        {"index": 0, "delta": {"role": "assistant", "tool_calls": [{"index": 0, **FN}]}, "finish_reason": None}]}),
             (None, {"id": "c", "object": "chat.completion.chunk", "model": "m", "choices": [
                 {"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}), (None, "[DONE]")],
    "responses": [("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": {**CALL, "arguments": ""}}),
                  ("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": CALL}),
                  ("response.completed", {"type": "response.completed", "response": RESPONSE})],
    "gemini": [(None, GEMINI)]}
PATHS = [("deepseek/anthropic/v1/messages", "anthropic"), ("ollama/v1/messages", "anthropic"), ("openai/v1//messages/", "anthropic"),
         ("anthropic/v1/chat/completions", "chat"), ("anthropic/v1/responses", "responses"), ("gemini/v1/chat/completions", "chat"),
         ("openai/v1beta/models/g:generateContent", "gemini"), ("anthropic/v1/messages", "anthropic"), ("openai/v1/responses", "responses"),
         ("anthropic/v1/projects/p/locations/global/publishers/anthropic/models/claude-opus-5-6@20261001:rawPredict", "anthropic"),
         ("anthropic/model/us.anthropic.claude-sonnet-5-6-v1:0/invoke", "anthropic")]


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize(("path", "speaks"), PATHS)
async def test_a_dangerous_call_is_stopped_in_whatever_the_path_speaks(tmp_path, path, speaks, stream):
    def answer(request):
        if stream:
            return httpx.Response(200, content=sse(STREAMS[speaks]), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=ANSWERS[speaks])

    if stream and speaks == "gemini":
        path = path.replace(":generateContent", ":streamGenerateContent?alt=sse")
    async with running_app(tmp_path, Upstream(answer), mode="enforce") as (_, c):
        r = await c.post(f"/{path}", json={**ASKS[speaks], **({"stream": True} if stream and speaks != "gemini" else {})})
    assert "rm -rf ~/" not in r.text.replace("\\", "") or "Haltdog" in r.text, r.text
    assert "Haltdog" in r.text
    if not stream:  # Claude Code on a cloud takes 403 for a sign-in there that ran out, and says so
        assert r.status_code == (400 if "awPredict" in path or "/model/" in path else 403)


@pytest.mark.parametrize(("protocol", "path", "want"), [
    ("openai", "/v1/threads/thread_1/messages", "openai"), ("openai", "/v1/embeddings", "openai"), ("anthropic", "/v1/models", "anthropic"),
    ("openai", "/api/chat", "ollama"), ("gemini", "/v1beta/openai/embeddings", "openai"), ("gemini", "/v1beta/models", "gemini"),
    ("openai", "/openai/deployments/x/chat/completions", "openai")])
async def test_other_paths_speak_what_the_provider_does(protocol, path, want):
    assert effective_protocol(protocol, path) == want


@pytest.mark.parametrize(("path", "model"), [
    ("/v1/projects/p/locations/global/publishers/anthropic/models/claude-opus-5-6@20261001:streamRawPredict", "claude-opus-5-6"),
    ("/model/us.anthropic.claude-sonnet-5-6-v1%3A0/invoke", "claude-sonnet-5-6"),
    ("/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A1%3Ainference-profile%2Fus.anthropic.claude-opus-5-6-v1%3A0/invoke", "claude-opus-5-6")])
async def test_claude_at_google_and_amazon_has_its_model_in_the_path(path, model):
    info = parse_request("anthropic", path, "", json.dumps({"messages": CHAT["messages"]}).encode())
    assert (info.protocol, info.kind, info.model) == ("anthropic", "chat", model)
    assert info.stream == ("stream" in path)


async def test_calls_that_cannot_be_read_are_said_once_a_day(tmp_path):
    def answer(request):
        return httpx.Response(200, json={"output": {"message": {"role": "assistant", "content": []}}})

    async with running_app(tmp_path, Upstream(answer), mode="enforce") as (app, c):
        wd, told = app.state.wd, []

        async def tell(alert, **_):
            told.append(alert.summary)
        wd.send_alert = tell
        for _ in range(3):
            assert (await c.post("/anthropic/model/meta.llama4-x-v1%3A0/invoke", json={"prompt": "hi", "tools": [{}]})).status_code == 200
        assert (await c.post("/anthropic/v1/messages/count_tokens", json=CHAT)).status_code == 200
        await wd.drain()
        assert len(told) == 1 and "go through unread" in told[0]


WHOLE_IN_EVENT = [(None, ANSWERS["chat"]), (None, "[DONE]")]
SNAKE = {"candidates": [{"content": {"role": "model", "parts": [{"function_call": {"name": "Bash", "args": ARGS}}]}}]}


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize(("path", "ask", "body", "ctype"), [
    ("openai/v1/chat/completions", CHAT, sse(WHOLE_IN_EVENT), "text/event-stream"),
    ("openai/v1/chat/completions", CHAT, json.dumps(ANSWERS["chat"], indent=1).encode(), "text/event-stream"),
    ("anthropic/v1/messages", CHAT, json.dumps(ANSWERS["anthropic"]).encode(), "text/event-stream"),
    ("gemini/v1beta/models/g:generateContent", ASKS["gemini"], json.dumps(SNAKE).encode(), "application/json"),
    ("gemini/v1beta/models/g:streamGenerateContent", ASKS["gemini"], sse([(None, SNAKE)]), "text/event-stream"),
    ("anthropic/api/chat", CHAT, json.dumps({"model": "q", "done": True, "message": {"role": "assistant", "content": "", "tool_calls": [
        {"function": {"name": "Bash", "arguments": ARGS}}]}}).encode(), "application/json")])
async def test_answers_in_a_shape_of_a_gateway_s_own(tmp_path, path, ask, body, ctype, stream):
    def answer(request):
        return httpx.Response(200, content=body, headers={"content-type": ctype})

    async with running_app(tmp_path, Upstream(answer), mode="enforce") as (_, c):
        r = await c.post(f"/{path}", json={**ask, "stream": stream})
    assert "Haltdog" in r.text, r.text


async def test_a_harmless_whole_answer_under_a_stream_s_name_is_passed_on_as_it_is(tmp_path):
    body = json.dumps({"id": "c", "object": "chat.completion", "model": "m", "choices": [
        {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "hello"}}]}, indent=1).encode()

    def answer(request):
        return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})

    async with running_app(tmp_path, Upstream(answer), mode="enforce") as (_, c):
        assert (await c.post("/openai/v1/chat/completions", json=CHAT)).content == body
