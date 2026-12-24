"""Day 4 test batch 1, Wave A (2026-12-25): each finding as a test that failed before its fix."""

from __future__ import annotations

import httpx
import pytest

from helpers import Upstream, anthropic_json, running_app

pytestmark = pytest.mark.anyio

FORGED = {"x-haltdog-token": "", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate", "sec-fetch-site": "none",
          "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15"}


def _up():
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))


def _own(sid):
    return {"x-haltdog-token": "", "sec-fetch-site": "same-origin", "cookie": f"hd_session={sid}"}


# ---------------------------------------------------------------------------------------------- D4B1-P0-01
async def test_p001_a_script_dressed_as_a_browser_gets_a_view_only_session(tmp_path):
    async with running_app(tmp_path, _up(), mode="enforce") as (app, client):
        sid = (await client.get("/", headers=FORGED)).cookies.get("hd_session")
        assert sid
        own = _own(sid)
        assert (await client.get("/api/v1/settings", headers=own)).status_code == 200  # it may look
        for method, path, body in [("POST", "/api/v1/mode", {"mode": "shadow"}),
                                   ("PUT", "/api/v1/settings", {"daily_budget_usd": 9999}),
                                   ("POST", "/api/v1/panic", {"on": False})]:
            r = await client.request(method, path, json=body, headers=own)
            assert r.status_code == 401 and r.json()["code"] == "unlock_needed", (path, r.status_code)
        assert app.state.wd.settings.mode == "enforce"
        # a wrong key does not unlock it
        assert (await client.post("/api/v1/session/unlock", json={"key": "guess"}, headers=own)).status_code == 403
        assert (await client.post("/api/v1/mode", json={"mode": "shadow"}, headers=own)).status_code == 401


async def test_p001_haltdog_opens_a_one_time_link_that_unlocks_the_browser(tmp_path):
    async with running_app(tmp_path, _up(), mode="enforce") as (app, client):
        # only a program with the key may make the link
        bare = {"x-haltdog-token": ""}
        assert (await client.post("/api/v1/unlock-link", headers=bare)).status_code == 401
        sid = (await client.get("/", headers=FORGED)).cookies.get("hd_session")
        assert (await client.post("/api/v1/unlock-link", headers=_own(sid))).status_code == 401
        url = (await client.post("/api/v1/unlock-link")).json()["url"]  # the helper sends the key, as haltdog open
        path = url.split("://", 1)[1].split("/", 1)[1]
        r = await client.get("/" + path, headers={"x-haltdog-token": ""})
        assert r.status_code == 303 and "hd_session" in r.cookies
        unlocked = r.cookies.get("hd_session")
        assert (await client.post("/api/v1/mode", json={"mode": "shadow"}, headers=_own(unlocked))).status_code == 200
        # once only
        assert (await client.get("/" + path, headers={"x-haltdog-token": ""})).status_code == 403
        assert (await client.get("/api/v1/session", headers=_own(unlocked))).json()["scope"] == "write"


async def test_p001_an_unlocked_browser_stays_unlocked_after_a_restart(tmp_path):
    async with running_app(tmp_path, _up()) as (app, client):
        url = (await client.post("/api/v1/unlock-link")).json()["url"]
        r = await client.get("/" + url.split("://", 1)[1].split("/", 1)[1], headers={"x-haltdog-token": ""})
        sid = r.cookies.get("hd_session")
    assert sid not in (tmp_path / "sessions.json").read_text()  # kept hashed
    async with running_app(tmp_path, _up()) as (app, client):
        assert (await client.post("/api/v1/mode", json={"mode": "shadow"}, headers=_own(sid))).status_code == 200


# ---------------------------------------------------------------------------------------------- D4B1-P0-02
async def test_p002_a_browser_on_another_computer_never_gets_a_session(tmp_path, monkeypatch):
    from haltdog.dashboard import routes

    async with running_app(tmp_path, _up(), lan=True) as (app, client):
        monkeypatch.setattr(routes, "is_this_computer", lambda host: False)
        page = await client.get("/", headers=FORGED)
        assert "hd_session" not in page.cookies


# ---------------------------------------------------------------------------------------------- D4B1-P1-05
async def test_p105_a_link_from_an_alert_offers_one_click_into_the_dashboard(tmp_path):
    async with running_app(tmp_path, _up()) as (app, client):
        page = await client.get("/sessions/abc", headers={**FORGED, "sec-fetch-site": "cross-site"})
        assert page.status_code == 200 and "hd_session" not in page.cookies
        assert 'href="/sessions/abc"' in page.text and "Open the Haltdog dashboard" in page.text


# ---------------------------------------------------------------------------------------------- D4B1-P1-12
async def test_p112_the_as_address_works_under_any_host_name(tmp_path):
    from helpers import anthropic_body

    up = _up()
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/as/OpenClaw/anthropic/v1/messages", json=anthropic_body(),
                              headers={"host": "haltdog.docker.internal:8787", "x-api-key": "k",
                                       "origin": "http://some-tool.example"})
        assert r.status_code == 200, r.text[:200]
        assert len(up.requests) == 1


# ---------------------------------------------------------------------------------------------- D4B1-P1-01
@pytest.mark.parametrize("stream", [False, True])
async def test_p101_a_pause_while_the_model_thinks_before_its_first_byte_holds(tmp_path, stream):
    import asyncio

    from helpers import anthropic_body, sse

    sent = asyncio.Event()

    async def thinks(request):
        sent.set()
        await asyncio.sleep(3)  # nothing for 3 s, not even headers
        if stream:
            return httpx.Response(200, content=sse([("message_stop", {"type": "message_stop"})]),
                                  headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "done"}]))

    async with running_app(tmp_path, Upstream(thinks), mode="enforce") as (app, client):
        wd = app.state.wd
        call = asyncio.create_task(client.post("/anthropic/v1/messages", json=anthropic_body(stream=stream), headers={
            "x-api-key": "k", "x-haltdog-agent": "thinker", "x-haltdog-session": "p101"}))
        await asyncio.wait_for(sent.wait(), 5)
        t0 = asyncio.get_running_loop().time()
        await wd.pause_session("p101", "dashboard")
        r = await asyncio.wait_for(call, 5)
        took = asyncio.get_running_loop().time() - t0
        assert r.status_code >= 400 and "done" not in r.text and "cut this answer off" in r.text, r.text[:300]
        assert took < 1.5, took
        assert not wd.holds
