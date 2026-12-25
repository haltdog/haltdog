"""Codex signed in with a ChatGPT plan. OpenAI takes those calls at chatgpt.com/backend-api/codex and refuses that
sign-in at api.openai.com, where Haltdog used to send them, so Codex lost its models after `haltdog setup`. Its request
bodies are zstd, which Haltdog could not read, and it tries a WebSocket first."""

import base64
import gzip
import json
import zlib

import httpx
import pytest
from helpers import Upstream, running_app, sse

from haltdog.proxy import encoding, forward

pytestmark = pytest.mark.anyio

ANSWER = sse([("response.created", {"type": "response.created", "response": {"id": "r1"}}),
              ("response.completed", {"type": "response.completed", "response": {
                  "id": "r1", "model": "gpt-6.3", "usage": {"input_tokens": 1200, "output_tokens": 9}}})])
BODY = {"model": "gpt-6.3", "stream": True, "input": [{"role": "user", "content": "fix the build"}]}
PLAN = {"authorization": "Bearer eyJhbGciOiJub25lIn0.e30.c2ln", "chatgpt-account-id": "acct"}


def _zstd(data: bytes) -> bytes:
    try:
        from compression import zstd
    except ImportError:
        import zstandard as zstd
    return zstd.compress(data)


def _jwt(claims: dict) -> str:
    part = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"eyJhbGciOiJub25lIn0.{part}.c2ln"


def _upstream():
    return Upstream(lambda r: httpx.Response(200, content=ANSWER, headers={"content-type": "text/event-stream"}))


async def test_a_chatgpt_plan_call_goes_where_openai_takes_it(tmp_path):
    up = _upstream()
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/as/Codex%20CLI/openai/v1/responses", content=_zstd(json.dumps(BODY).encode()),
                              headers={**PLAN, "content-encoding": "zstd", "content-type": "application/json",
                                       "originator": "codex_exec"})
        assert r.status_code == 200 and b"response.completed" in r.content
        await client.get("/as/Codex%20CLI/openai/v1/models?client_version=1", headers=PLAN)
        call, models = up.requests
        assert str(call.url) == "https://chatgpt.com/backend-api/codex/responses"
        assert str(models.url) == "https://chatgpt.com/backend-api/codex/models?client_version=1"
        assert call.headers["chatgpt-account-id"] == "acct" and call.headers["authorization"] == PLAN["authorization"]
        assert json.loads(call.content) == BODY and "content-encoding" not in call.headers  # read, so it was checked
        assert call.headers["content-length"] == str(len(call.content))

        await app.state.wd.drain()
        (agent,) = (await client.get("/api/v1/agents")).json()
        assert agent["name"] == "Codex CLI" and agent["billing"] == "subscription"
        assert agent["today"]["requests"] == 1 and agent["today"]["cost_usd"] > 0


@pytest.mark.parametrize("headers, plan", [
    ({"chatgpt-account-id": "acct"}, True),
    ({"authorization": "Bearer " + _jwt({"https://api.openai.com/auth": {"chatgpt_plan_type": "plus"}})}, True),
    ({"authorization": "Bearer sk-proj-made-up"}, False),
    ({"authorization": "Bearer " + _jwt({"iss": "https://login.corp.example"})}, False),
    ({"authorization": "Bearer eyJ.not-json.x"}, False),
    ({}, False),
])
async def test_which_sign_in_is_a_chatgpt_plan(headers, plan):
    assert forward.chatgpt_sign_in(headers) is plan


async def test_an_api_key_and_a_gateway_go_where_they_did(tmp_path):
    up = _upstream()
    async with running_app(tmp_path, up) as (app, client):
        await client.post("/openai/v1/responses", json=BODY, headers={"authorization": "Bearer sk-made-up"})
        openai = app.state.settings.providers["openai"]
        app.state.settings.providers["openai"] = openai.model_copy(update={"base_url": "https://gw.corp.example"})
        await client.post("/openai/v1/responses", json=BODY, headers=PLAN)
        assert [str(q.url) for q in up.requests] == ["https://api.openai.com/v1/responses",
                                                     "https://gw.corp.example/v1/responses"]


async def test_a_websocket_is_turned_down_at_once(tmp_path):
    """Codex uses HTTP straight away after a 426; any other answer makes it try again and again."""
    up = _upstream()
    async with running_app(tmp_path, up) as (_app, client):
        r = await client.get("/openai/v1/responses", headers={**PLAN, "connection": "upgrade", "upgrade": "websocket"})
        assert r.status_code == 426 and up.requests == []


@pytest.mark.parametrize("name, pack", [("gzip", gzip.compress), ("deflate", zlib.compress), ("zstd", _zstd)])
async def test_a_compressed_request_is_read(name, pack):
    data = json.dumps(BODY).encode()
    assert encoding.decoded(pack(data), name) == data and encoding.decoded(pack(data), name.upper()) == data
    assert encoding.decoded(pack(pack(data)), f"{name}, {name}") == data
    with pytest.raises(encoding.TooLarge):
        encoding.decoded(pack(b"a" * 5000), name, limit=4000)
    assert encoding.decoded(pack(b"a" * 4000), name, limit=4000) == b"a" * 4000
    assert encoding.decoded(b"plainly not that", name) is None and encoding.decoded(pack(data)[:-9], name) in (None, b"")


async def test_a_body_too_large_unpacked_is_not_sent_and_an_unknown_one_goes_on_as_it_is(tmp_path, monkeypatch):
    up = _upstream()
    monkeypatch.setattr(forward, "decoded", lambda data, enc: encoding.decoded(data, enc, limit=1000))
    async with running_app(tmp_path, up) as (_app, client):
        big = await client.post("/openai/v1/responses", content=_zstd(b"a" * 5000), headers={"content-encoding": "zstd"})
        assert big.status_code == 413 and "too large to check" in big.text and up.requests == []
        await client.post("/openai/v1/responses", content=b"\x0b\x02\x80", headers={"content-encoding": "br"})
        assert up.requests[0].content == b"\x0b\x02\x80" and up.requests[0].headers["content-encoding"] == "br"
