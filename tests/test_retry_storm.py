"""An agent that ignores "do not retry" and resends a refused call in a loop (Day 2 review): the answers get
slower, and the record keeps the first few refusals of each minute plus one line for the rest, so a loop of
thousands of calls fills neither the database nor the write queue."""

import time

import httpx
import pytest

from haltdog.core import day_of, now_ms
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

HDR = {"x-api-key": "k", "x-haltdog-agent": "looper", "x-haltdog-session": "loop-1"}


def _ok():
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))


async def test_a_retry_loop_is_slowed_and_summed_up(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce", retry_slowdown_s=0.2) as (app, client):
        wd = app.state.wd
        assert (await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body())).status_code == 200
        await wd.pause_session("loop-1", "dashboard", "looping")
        took = []
        for _ in range(12):
            t0 = time.perf_counter()
            r = await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body())
            took.append(time.perf_counter() - t0)
            assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "task_paused"
        assert len(up.requests) == 1
        assert max(took[:3]) < 0.15 and min(took[3:]) >= 0.19  # 0.5 s, 1 s ... capped at the setting
        await wd.drain()
        rejects = [a for a in await wd.repo.list_actions(session_id="loop-1") if a["kind"] == "reject"]
        assert len(rejects) == 5  # the rest of the minute waits for one line
        wd._list_retries("loop-1")
        await wd.drain()
        rejects = [a for a in await wd.repo.list_actions(session_id="loop-1") if a["kind"] == "reject"]
        assert len(rejects) == 6 and any(a["reason"].startswith("7 more refused calls") for a in rejects)
        assert (await wd.repo.meter_for(day_of(now_ms()), "looper"))["blocked"] == 12
        assert wd.stats["refusals_not_listed"] == 7


async def test_the_minute_line_is_written_on_shutdown_and_when_the_next_minute_starts(tmp_path, monkeypatch):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body())
        await wd.pause_session("loop-1", "dashboard")
        for _ in range(8):
            await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body())
        assert "loop-1" in wd._retry_lines
        wd.refusals["loop-1"][0] -= 61  # a minute later
        r = await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body())
        assert r.headers["x-haltdog-blocked"] == "task_paused" and "loop-1" not in wd._retry_lines
        await wd.drain()
        reasons = [a["reason"] for a in await wd.repo.list_actions(session_id="loop-1") if a["kind"] == "reject"]
        assert len(reasons) == 7 and sum(x.startswith("3 more refused calls") for x in reasons) == 1
        for _ in range(6):
            await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body())
        assert wd._retry_lines["loop-1"][1][2] == 2  # 7 this minute: 5 listed
        repo_reads = []
        orig = wd._persist_retries

        async def spy(ctx, block, count):
            repo_reads.append(count)
            await orig(ctx, block, count)
        monkeypatch.setattr(wd, "_persist_retries", spy)
    assert repo_reads == [2]  # stop() wrote the last line before closing the database


async def test_a_customer_reply_is_never_slowed(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce", retry_slowdown_s=5) as (app, client):
        wd = app.state.wd
        await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body())
        await client.put("/api/v1/agents/looper/config", json={"customer_reply": "We will get back to you shortly."})
        await wd.pause_session("loop-1", "dashboard")
        t0 = time.perf_counter()
        for _ in range(6):
            r = await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body())
            assert r.status_code == 200 and r.headers["x-haltdog-reply"] == "customer"
        assert time.perf_counter() - t0 < 2
