"""Keys in headers, query strings and prompts never reach the disk or the logs (patch list #15)."""

import logging

import httpx
import pytest

from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

HEADER_KEY = "sk-ant-api03-HEADERSECRET0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
QUERY_KEY = "AIzaSyQUERYSECRET0123456789abcdefghijkl"
PROMPT_KEY = "sk-proj-PROMPTSECRET0123456789abcdefghijklmnopqrstuvwxyzAB"
BEARER = "Bearer sk-BEARERSECRET0123456789abcdefghijklmnopqrstuv"


async def test_no_secret_reaches_the_data_folder_or_logs(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    reply = anthropic_json([{"type": "text", "text": f"I will use the key {PROMPT_KEY} as asked."}])
    gem = {"candidates": [{"content": {"parts": [{"text": "ok"}], "role": "model"}, "finishReason": "STOP"}],
           "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 1}}

    def handler(r: httpx.Request) -> httpx.Response:
        if b"boom" in r.content:
            raise httpx.ConnectError(f"cannot connect {r.url}")
        if "generateContent" in str(r.url):
            return httpx.Response(200, json=gem)
        return httpx.Response(200, json=reply)

    async with running_app(tmp_path, Upstream(handler), record_level=2) as (app, client):
        body = anthropic_body([{"role": "user", "content": f"Deploy with this key: {PROMPT_KEY}"}])
        r = await client.post("/anthropic/v1/messages", json=body,
                              headers={"x-api-key": HEADER_KEY, "authorization": BEARER, "x-haltdog-session": "s1"})
        assert r.status_code == 200
        r = await client.post(f"/gemini/v1beta/models/gemini-3-pro:generateContent?key={QUERY_KEY}",
                              json={"contents": [{"role": "user", "parts": [{"text": "hi"}]}]})
        assert r.status_code == 200
        r = await client.post(f"/gemini/v1beta/models/gemini-3-pro:generateContent?key={QUERY_KEY}",
                              json={"contents": [{"role": "user", "parts": [{"text": "boom"}]}]})
        assert r.status_code == 502 and QUERY_KEY not in r.text
        await app.state.wd.drain()
        await app.state.wd.repo.close()  # flush the WAL into the database file
    stored = b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
    assert stored, "nothing was written"
    logs = caplog.text
    for secret in (HEADER_KEY, QUERY_KEY, PROMPT_KEY, BEARER.split()[1]):
        assert secret.encode() not in stored, secret[:12]
        assert secret not in logs, secret[:12]
