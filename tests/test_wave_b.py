"""Day 4 test batch 1, Wave B (2026-12-25): each finding as a test that failed before its fix."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from helpers import Upstream, anthropic_body, running_app, sse

pytestmark = pytest.mark.anyio


# ---------------------------------------------------------------------------------------------- D4B1-P1-03
async def test_p103_a_long_stream_does_not_start_a_task_per_chunk(tmp_path):
    n = 2000
    events = [("message_start", {"type": "message_start", "message": {
        "model": "claude-sonnet-5-6", "usage": {"input_tokens": 10, "output_tokens": 1}}})]
    events += [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                        "delta": {"type": "text_delta", "text": "x"}})] * n
    events += [("message_stop", {"type": "message_stop"})]
    body = sse(events)

    async def chunks():
        for i in range(0, len(body), 64):  # 64-byte pieces, as a slow network gives them
            yield body[i:i + 64]

    up = Upstream(lambda r: httpx.Response(200, content=chunks(), headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        loop = asyncio.get_running_loop()
        made = []
        old = loop.get_task_factory()

        def factory(lp, coro, **kw):
            made.append(coro)
            return asyncio.Task(coro, loop=lp, **kw)
        loop.set_task_factory(factory)
        try:
            r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers={
                "x-api-key": "k", "x-haltdog-agent": "streamer", "x-haltdog-session": "p103"})
        finally:
            loop.set_task_factory(old)
        assert r.status_code == 200 and r.text.count("text_delta") == n
        assert len(body) // 64 > 1000
        assert len(made) < 50, len(made)  # was one per piece


def test_p103_hundreds_of_connections_to_the_provider():
    from haltdog import app as app_module

    assert app_module.UPSTREAM_CONNECTIONS >= 500

