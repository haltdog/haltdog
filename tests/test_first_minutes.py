"""The first five minutes (growth round 1, R1-04): a new user can see which agent tools go through Haltdog and send
each a test signal that calls no AI provider; a budget stop says first that it is Haltdog's limit, not a card or
billing problem."""

import json
from pathlib import Path

import httpx
import pytest

from haltdog import connections, wire
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio
BASE = "http://127.0.0.1:8787"


def _home(tmp_path):
    home = tmp_path / "home"
    for d in (".claude", ".cursor", ".codex"):
        (home / d).mkdir(parents=True)
    return home


async def test_a_test_signal_is_answered_by_haltdog_and_never_reaches_the_provider(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/haltdog-test-signal", json={"tool": "Claude Code"},
                              headers={"x-haltdog-test": "signal", "x-haltdog-agent": "Claude Code"})
        assert r.status_code == 200 and r.headers["x-haltdog-test"] == "ok"
        assert "Nothing was sent to the provider" in r.json()["message"]
        r = await client.post("/as/Codex/openai/v1/haltdog-test-signal", headers={"x-haltdog-test": "signal"})
        assert r.status_code == 200 and r.headers["x-haltdog-test"] == "ok"
        assert not up.requests  # no call upstream, nothing spent
        assert set(app.state.wd.test_signals) == {"Claude Code", "Codex"}
        assert (await client.get("/api/v1/overview")).json()["today"]["requests"] == 0
        # without the header it is an ordinary call
        assert (await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": "hi"}]),
                                  headers={"x-api-key": "k"})).status_code == 200
        assert len(up.requests) == 1


async def test_the_dashboard_lists_each_tool_and_tests_its_address_and_hook(tmp_path, monkeypatch):
    home = _home(tmp_path)
    async with running_app(tmp_path / "hd") as (app, client):
        wd = app.state.wd
        wd.selfcheck_home = home
        wire.Wiring(home, Path(wd.settings.data_dir), BASE).run(["claude-code", "cursor"])
        r = (await client.get("/api/v1/connections")).json()
        got = {t["tool"]: t for t in r["tools"]}
        assert r["this_computer"] is True
        assert got["Claude Code"]["status"] == "connected" and got["Cursor"]["status"] == "connected"
        assert got["Codex CLI"]["status"] == "not_connected" and not got["Codex CLI"]["can_test"]

        real = httpx.AsyncClient  # the address in Claude Code's settings reaches this app
        monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.ASGITransport(app=app), **kw))
        r = await client.post("/api/v1/connections/test", json={"tool": "Claude Code"})
        res = r.json()
        assert r.status_code == 200 and res["ok"] is True, res
        kinds = {c["check"]: c for c in res["checks"]}
        assert kinds["address"]["url"] == f"{BASE}/anthropic" and "Nothing was sent" in kinds["address"]["detail"]
        assert "refused a made-up `rm -rf ~/`" in kinds["hook"]["detail"]
        assert wd.test_signals.get("Claude Code")
        r = await client.post("/api/v1/connections/test", json={"tool": "Cursor"})
        assert r.json()["ok"] is True and [c["check"] for c in r.json()["checks"]] == ["hook"]
        listed = {t["tool"]: t for t in (await client.get("/api/v1/connections")).json()["tools"]}
        assert listed["Cursor"]["last_test"]["ok"] is True
        r = await client.post("/api/v1/connections/test", json={"tool": "Codex CLI"})
        assert r.json()["ok"] is False and "not connected by `haltdog setup`" in r.json()["detail"]


def test_a_hook_that_lets_rm_through_or_is_gone_fails_the_test(tmp_path):
    ok = connections.run_hook("Claude Code", wire.hook_command())
    assert ok["ok"] is True, ok
    gone = connections.run_hook("Cursor", "/nowhere/bin/haltdog hook")
    assert gone["ok"] is False and "not there" in gone["detail"]
    allows = connections.run_hook("Claude Code", "true")  # prints nothing: Claude Code would run the command
    assert allows["ok"] is False and "did not refuse" in allows["detail"]


async def test_a_dead_address_fails_the_test_with_what_to_check():
    res = await connections.send_signal("http://127.0.0.1:9/anthropic", "Claude Code", timeout=1.0)
    assert res["ok"] is False and "Nothing answered" in res["detail"]


async def test_a_budget_stop_says_first_it_is_haltdog_not_a_card_problem(tmp_path):
    usage = {"input_tokens": 1000, "output_tokens": 20_000}
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage=usage)))
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=0.2) as (app, client):
        for i in range(4):
            r = await client.post("/anthropic/v1/messages", json=anthropic_body(
                [{"role": "user", "content": f"write report {i}"}], max_tokens=1024),
                headers={"x-api-key": "k", "x-haltdog-agent": "writer", "x-haltdog-session": f"s{i}"})
            await app.state.wd.drain()
            if r.status_code == 403:
                break
        assert r.status_code == 403
        msg = r.json()["error"]["message"]
        assert msg.startswith("Haltdog stopped this call (a spending limit set in Haltdog, not a card or billing "
                              "problem with your provider)"), msg
        assert "daily budget" in msg
