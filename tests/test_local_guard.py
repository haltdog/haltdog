"""The dashboard API has no login, so web pages must not reach it: DNS rebinding and cross-site requests."""

import httpx
import pytest

from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


async def test_cross_site_post_is_refused_but_the_dashboard_itself_works(tmp_path):
    async with running_app(tmp_path) as (app, client):
        r = await client.post("/api/v1/panic", json={"on": True}, headers={"origin": "https://evil.example"})
        assert r.status_code == 403 and app.state.wd.global_pause is None
        r = await client.post("/api/v1/panic", json={"on": True}, headers={"origin": "null"})
        assert r.status_code == 403
        r = await client.post("/api/v1/panic", json={"on": True}, headers={"origin": "http://hd"})
        assert r.status_code == 200 and app.state.wd.global_pause is not None  # same origin: the dashboard
        r = await client.post("/api/v1/panic", json={"on": False})  # curl, scripts: no Origin header
        assert r.status_code == 200


@pytest.mark.parametrize("host,ok", [("127.0.0.1:8787", True), ("localhost:8787", True), ("[::1]:8787", True),
                                     ("192.168.0.63:8787", True), ("nas.local:8787", True), ("haltdog", True),
                                     ("evil.example:8787", False), ("127.0.0.1.nip.io:8787", False)])
async def test_dns_rebinding_names_are_refused(tmp_path, host, ok):
    async with running_app(tmp_path) as (app, client):
        r = await client.get("/api/v1/sessions", headers={"host": host})
        assert (r.status_code != 403) is ok
        page = await client.get("/", headers={"host": host})
        assert (page.status_code == 200) is ok


async def test_public_url_host_is_allowed_and_proxy_traffic_is_never_affected(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, public_url="https://haltdog.example.com") as (app, client):
        assert (await client.get("/", headers={"host": "haltdog.example.com"})).status_code == 200
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(),
                              headers={"host": "host.docker.internal:8787", "x-api-key": "k",
                                       "origin": "https://some-ui.example"})
        assert r.status_code == 200
