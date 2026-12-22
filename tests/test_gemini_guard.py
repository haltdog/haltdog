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
