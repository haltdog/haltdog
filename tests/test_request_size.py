"""What anyone on the network can send to Haltdog's own addresses is small, and never comes back in the answer."""

import json

import httpx
import pytest

from haltdog import app as app_module
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio
OPEN = ["/api/v1/join", "/api/v1/machines/report", "/api/v1/machines/prove", "/api/v1/machines/paused"]


@pytest.mark.parametrize("path", OPEN)
async def test_an_open_address_takes_a_small_request_only(tmp_path, path):
    async with running_app(tmp_path) as (_, client):
        big = b'{"key": "' + b"a" * app_module.OPEN_BODY + b'"}'
        r = await client.post(path, content=big, headers={"content-type": "application/json"})
        assert r.status_code == 413 and len(r.content) < 200

        async def pieces():
            for _ in range(40):
                yield b" " * 4096

        r = await client.post(path, content=pieces(), headers={"content-type": "application/json"})
        assert r.status_code in (400, 413) and len(r.content) < 200


async def test_a_refused_request_does_not_come_back(tmp_path):
    async with running_app(tmp_path) as (_, client):
        r = await client.post("/api/v1/join", json={"password": "correct horse battery", "agents": "x"})
        assert r.status_code == 422 and "horse" not in r.text
        assert r.json()["detail"][0]["loc"] and r.json()["detail"][0]["msg"]


async def test_an_agents_long_conversation_still_goes_through(tmp_path):
    seen = []

    def reply(request: httpx.Request) -> httpx.Response:
        seen.append(len(request.content))
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}]))

    async with running_app(tmp_path, Upstream(reply)) as (_, client):
        body = anthropic_body([{"role": "user", "content": "a word " * 700_000}])
        assert (await client.post("/anthropic/v1/messages", json=body)).status_code == 200
        assert seen[0] > app_module.OPEN_BODY * 50


async def test_a_length_that_is_no_number_is_no_error(tmp_path):
    async with running_app(tmp_path) as (_, client):
        r = await client.post("/api/v1/join", content=json.dumps({"machine": "x"}),
                              headers={b"content-type": b"application/json", b"content-length": "²".encode("latin-1")})
        assert r.status_code < 500
