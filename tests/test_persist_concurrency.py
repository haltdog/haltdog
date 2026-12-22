"""Parallel calls in one task (Claude Code sub-agents share a session id) must not lose each other's totals."""

import asyncio
import json

import httpx
import pytest

from haltdog.store.repository import day_of
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


async def test_parallel_steps_in_one_session_are_all_counted(tmp_path):
    def reply(request: httpx.Request) -> httpx.Response:
        q = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(200, json=anthropic_json(
            [{"type": "text", "text": f"Answer about {q}: " + " ".join(q.split()[::-1]) * 3}],
            usage={"input_tokens": 1000, "output_tokens": 100, "cache_creation_input_tokens": 0,
                   "cache_read_input_tokens": 0}))

    async with running_app(tmp_path, Upstream(reply)) as (app, client):
        head = {"x-haltdog-session": "shared-1", "x-haltdog-agent": "Coder"}
        topics = [f"module {i} alpha{i} beta{i * 7} gamma{i * 13}" for i in range(24)]
        rs = await asyncio.gather(*(client.post("/anthropic/v1/messages",
                                                json=anthropic_body([{"role": "user", "content": t}]), headers=head)
                                    for t in topics))
        assert all(r.status_code == 200 for r in rs)
        await app.state.wd.drain()
        s = await app.state.wd.repo.get_session("shared-1")
        steps = await app.state.wd.repo.list_steps("shared-1")
        assert len(steps) == 24
        assert s["steps"] == 24
        assert sorted(st["seq"] for st in steps) == list(range(1, 25))  # numbered in write order, never repeated
        assert s["input_tokens"] == 24 * 1000 and s["output_tokens"] == 24 * 100
        assert abs(s["cost_usd"] - sum(st["cost_usd"] for st in steps)) < 1e-9
        m = await app.state.wd.repo.meter_for(day_of(s["started_ms"]))
        assert m["requests"] == 24 and m["input_tokens"] == 24 * 1000
