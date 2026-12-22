"""Gemini's tool calls are checked however the answer comes: JSON, SSE, or the JSON array that
streamGenerateContent sends without alt=sse (that one used to pass unchecked and unmetered)."""

import json

import httpx
import pytest

from helpers import Upstream, running_app, sse

pytestmark = pytest.mark.anyio

FC = {"candidates": [{"content": {"parts": [{"text": "Cleaning up."}, {"functionCall": {"name": "run_shell", "args": {"command": "rm -rf ~/"}}}], "role": "model"}, "finishReason": "STOP"}],
      "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 9}, "modelVersion": "gemini-3-pro"}
REQ = {"contents": [{"role": "user", "parts": [{"text": "free space"}]}]}


async def test_gemini_json_tool_call_is_blocked(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=FC))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/gemini/v1beta/models/gemini-3-pro:generateContent", json=REQ, headers={"x-goog-api-key": "k"})
        assert "rm -rf" not in r.text


async def test_gemini_sse_tool_call_is_blocked(tmp_path):
    raw = sse([(None, {"candidates": [{"content": {"parts": [{"text": "Clean"}], "role": "model"}}]}), (None, FC)])
    up = Upstream(lambda r: httpx.Response(200, content=raw, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/gemini/v1beta/models/gemini-3-pro:streamGenerateContent?alt=sse", json=REQ, headers={"x-goog-api-key": "k"})
        assert "rm -rf" not in r.text


async def test_gemini_json_array_stream_is_checked_and_metered(tmp_path):
    raw = ("[" + json.dumps({"candidates": [{"content": {"parts": [{"text": "Clean"}], "role": "model"}}]}) + ",\r\n" + json.dumps(FC) + "]").encode()
    up = Upstream(lambda r: httpx.Response(200, content=raw, headers={"content-type": "application/json"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/gemini/v1beta/models/gemini-3-pro:streamGenerateContent", json=REQ, headers={"x-goog-api-key": "k"})
        assert r.status_code == 403 and "rm -rf" not in r.text
        await app.state.wd.drain()
        s = (await app.state.wd.repo.list_sessions())[0]
        st = (await app.state.wd.repo.list_steps(s["id"]))[0]
        assert st["input_tokens"] == 50 and st["output_tokens"] == 9  # metered from the last chunk


def _chunk(fc=None, finish=None, text=None):
    parts = ([{"text": text}] if text else []) + ([{"functionCall": fc}] if fc is not None else [])
    cand = {"content": {"role": "model", "parts": parts}, **({"finishReason": finish} if finish else {})}
    return (None, {"candidates": [cand], "modelVersion": "gemini-3-pro"})


def _streamed_args(command, end=True):
    """Gemini 3 with streamFunctionCallArguments: the command string arrives in three pieces."""
    events = [_chunk(text="Cleaning up."),
              _chunk({"name": "run_shell", "willContinue": True}),
              _chunk({"partialArgs": [{"jsonPath": "$.command", "stringValue": command[:3], "willContinue": True}], "willContinue": True}),
              _chunk({"partialArgs": [{"jsonPath": "$.command", "stringValue": command[3:6], "willContinue": True}], "willContinue": True}),
              _chunk({"partialArgs": [{"jsonPath": "$.command", "stringValue": command[6:]}], "willContinue": True})]
    if end:
        events += [_chunk({}), _chunk(finish="STOP")]
    return sse(events)


@pytest.mark.parametrize("end", [True, False], ids=["closed", "cut_off"])
async def test_gemini_streamed_arguments_are_checked_whole(tmp_path, end):
    up = Upstream(lambda r: httpx.Response(200, content=_streamed_args("rm -rf ~/", end), headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/gemini/v1beta/models/gemini-3-pro:streamGenerateContent?alt=sse", json=REQ, headers={"x-goog-api-key": "k"})
        assert "Cleaning up." in r.text and "rm -" not in r.text and "dangerous tool call" in r.text


async def test_gemini_streamed_safe_arguments_pass_unchanged(tmp_path):
    raw = _streamed_args("ls -la ./build")
    up = Upstream(lambda r: httpx.Response(200, content=raw, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/gemini/v1beta/models/gemini-3-pro:streamGenerateContent?alt=sse", json=REQ, headers={"x-goog-api-key": "k"})
        assert r.content == raw
