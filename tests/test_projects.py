"""Blast radius (#20): one client's project running away stops that project only, not the agent's other work."""

import httpx
import pytest

from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

USAGE = {"input_tokens": 100_000, "output_tokens": 10, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}


def _head(project, session):
    return {"x-api-key": "k", "x-haltdog-agent": "Agency coder", "x-haltdog-project": project,
            "x-haltdog-session": session}


async def _call(client, project, session, i):
    return await client.post("/anthropic/v1/messages", headers=_head(project, session),
                             json=anthropic_body([{"role": "user", "content": f"{project} step {i}"}]))


async def test_project_budget_stops_only_that_project(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage=USAGE)))
    async with running_app(tmp_path, up, project_daily_budget_usd=1.0, daily_budget_usd=50.0) as (app, client):
        wd = app.state.wd
        codes = []
        for i in range(6):
            codes.append((await _call(client, "client-a", f"a{i}", i)).status_code)
            await wd.drain()
        assert codes[0] == 200 and codes[-1] == 403
        blocked = await _call(client, "client-a", "a-new", 9)
        assert "project 'client-a' reached its daily budget" in blocked.json()["error"]["message"]
        assert (await _call(client, "client-b", "b1", 1)).status_code == 200  # the other client keeps going
        projects = {p["name"]: p for p in (await client.get("/api/v1/projects")).json()}
        assert projects["client-a"]["cost_today_usd"] >= 1.0 and projects["client-b"]["cost_today_usd"] < 1.0
        sigs = await wd.repo.list_signals()
        assert any(s["rule_id"] == "B05" for s in sigs)
        # a person raises this one project's budget: it runs again
        assert (await client.put("/api/v1/projects/client-a", json={"daily_budget_usd": 100})).status_code == 200
        assert (await _call(client, "client-a", "a-later", 10)).status_code == 200


async def test_repeated_stops_pause_the_project_not_the_agent(tmp_path):
    loop = anthropic_json([{"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": "pytest -q"}}],
                          stop="tool_use")
    up = Upstream(lambda r: httpx.Response(200, json=loop))
    async with running_app(tmp_path, up) as (app, client):
        wd = app.state.wd
        for s in range(3):  # three looping tasks in client-a, each stopped by the loop rules
            for i in range(8):
                body = anthropic_body([{"role": "user", "content": "run tests"},
                                       {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": "pytest -q"}}]},
                                       {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "1 failed, 3 passed"}]}] * (i + 1))
                r = await client.post("/anthropic/v1/messages", json=body, headers=_head("client-a", f"loop{s}"))
                await wd.drain()
                if r.status_code == 403:
                    break
        assert "client-a" in wd.paused_projects
        assert "agency-coder" not in wd.paused_actors
        r = await _call(client, "client-a", "fresh", 1)
        assert r.status_code == 403 and "paused project 'client-a'" in r.json()["error"]["message"]
        up.handler = lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}]))
        assert (await _call(client, "client-b", "b1", 1)).status_code == 200
        assert (await client.post("/api/v1/projects/client-a/resume")).status_code == 200
        assert (await _call(client, "client-a", "fresh2", 2)).status_code == 200


async def test_project_pause_and_spend_survive_a_restart(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage=USAGE)))
    async with running_app(tmp_path, up) as (app, client):
        await _call(client, "client-a", "a1", 1)
        await app.state.wd.drain()
        await client.post("/api/v1/projects/client-a/pause")
        spent = app.state.wd.cost_today_project["client-a"]
    async with running_app(tmp_path, up) as (app, client):
        assert "client-a" in app.state.wd.paused_projects
        assert abs(app.state.wd.cost_today_project["client-a"] - spent) < 1e-9
        assert (await _call(client, "client-a", "a2", 2)).status_code == 403
