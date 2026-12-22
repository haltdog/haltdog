"""Guarded tools (patch #16/#19): tools named by the owner always need a person, whatever their arguments.

Money-moving tools are already caught by X04; this is for the owner's own risky tools (deploy_prod,
send_email, post_*). They are blocked (or held for Allow once when approvals are on), per tool
name with wildcards, globally or per agent; other tools and plain replies are untouched."""

import asyncio

import httpx
import pytest

from haltdog.config import load_settings
from haltdog.proxy.protocols import ToolCall
from haltdog.rules.engine import RuleEngine, guardrails_from
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def _tool(name, args):
    return anthropic_json([{"type": "tool_use", "id": "t1", "name": name, "input": args}], stop="tool_use")


def _guard(tmp_path, tools, agent=None):
    s = load_settings(env={}, data_dir=tmp_path, guarded_tools=tools)
    return guardrails_from(s, agent, {}, "enforce")


def test_patterns_match_names_case_insensitively(tmp_path):
    g = _guard(tmp_path, ["deploy_prod", "Send_*"], {"guarded_tools": ["wipe_?ache"]})
    eng = RuleEngine()

    def hit(name):
        return [d.rule_id for d in eng.check_tool_calls([ToolCall(name=name, args='{"qty": 1}')], g)]
    assert hit("deploy_prod") == ["X08"] and hit("DEPLOY_PROD") == ["X08"]
    assert hit("send_email") == ["X08"] and hit("wipe_cache") == ["X08"]
    assert hit("deploy_prod_preview") == [] and hit("get_status") == []
    g.disabled_rules.add("X08")
    assert hit("deploy_prod") == []
    assert _guard(tmp_path, []).guarded_tools == set()
    assert g.version() != _guard(tmp_path, []).version()  # part of the audited policy


async def test_guarded_tool_is_blocked_then_allowed_once(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=_tool("deploy_prod", {"service": "checkout", "version": "2.4.1"})))
    hdr = {"x-api-key": "k", "x-haltdog-agent": "release-bot", "x-haltdog-session": "t-1"}
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())
        assert r.status_code == 200  # nothing guarded yet
        r = await client.put("/api/v1/settings", json={"guarded_tools": "deploy_prod, send_*"})
        assert r.status_code == 200 and r.json()["guarded_tools"] == ["deploy_prod", "send_*"]
        r = await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())
        assert r.status_code == 403 and "deploy_prod" in r.json()["error"]["message"]
        assert r.headers["x-haltdog-blocked"] == "dangerous_tool_call"

    # with approvals on, the call is held and a person can let it through once
    async with running_app(tmp_path / "b", up, approval_wait_s=5, guarded_tools=["deploy_prod"]) as (app, client):
        call = asyncio.create_task(client.post("/anthropic/v1/messages", headers={**hdr, "x-haltdog-session": "t-2"},
                                               json=anthropic_body()))
        for _ in range(300):
            pending = (await client.get("/api/v1/approvals")).json()["pending"]
            if pending:
                break
            await asyncio.sleep(0.01)
        assert pending and pending[0]["tool"] == "deploy_prod" and "checkout" in pending[0]["preview"]
        await client.post(f"/api/v1/approvals/{pending[0]['id']}", json={"allow": True})
        r = await call
        assert r.status_code == 200 and r.json()["content"][0]["name"] == "deploy_prod"


async def test_per_agent_guarded_tools_and_validation(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=_tool("send_email", {"to": "c@example.org", "subject": "Hi"})))
    async with running_app(tmp_path, up) as (app, client):
        await app.state.wd.repo.upsert_actor("support-bot", "support-bot")
        r = await client.put("/api/v1/agents/support-bot/config", json={"guarded_tools": ["send_*"]})
        assert r.status_code == 200 and r.json()["config"]["guarded_tools"] == ["send_*"]
        r = await client.post("/anthropic/v1/messages", headers={"x-api-key": "k", "x-haltdog-agent": "support-bot"},
                              json=anthropic_body())
        assert r.status_code == 403
        r = await client.post("/anthropic/v1/messages", headers={"x-api-key": "k", "x-haltdog-agent": "other-bot"},
                              json=anthropic_body())
        assert r.status_code == 200  # another agent is not affected
        for bad in (["*"], ["rm -rf /"], "x" * 101, {"a": 1}):
            r = await client.put("/api/v1/settings", json={"guarded_tools": bad})
            assert r.status_code == 400, bad
