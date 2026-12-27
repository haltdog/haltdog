"""Add-ons (Haltdog Pro is one): an installed package adds alert channels, routes and background jobs. Haltdog
stays whole without it, and a broken one never stops Haltdog from starting."""

import types

import httpx
import pytest
from fastapi import APIRouter

from haltdog import addons
from haltdog.alerts.channels import Alert
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def _ok():
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Done."}])))


class _EP:
    def __init__(self, name, obj):
        self.name, self._obj = name, obj

    def load(self):
        if isinstance(self._obj, Exception):
            raise self._obj
        return self._obj


def _alert(**kw):
    return Alert(kind="paused", agent="Writer", label="stuck_in_loop", rule_id="W01", rule_name="Loop",
                 summary="Same call 8 times", session_id="s1", signal_id=None, spent_usd=1.2, saved_usd=3.4,
                 kill_ms=12.0, dashboard_url="http://127.0.0.1:8787/sessions/s1", **kw)


class _Slack:
    name = "slack"

    def __init__(self, sent, fail=False):
        self.sent, self.fail = sent, fail

    async def send(self, alert):
        if self.fail:
            raise RuntimeError("network down")
        self.sent.append(alert.summary)
        return True, "200"


def _pro(sent, events, *, fail_send=False):
    def setup(ctx):
        r = APIRouter()

        @r.get("/api/v1/addons/pro/ping")
        async def ping():
            return {"pong": True}

        ctx.app.include_router(r)
        ctx.add_channel(lambda wd: _Slack(sent, fail_send))
        ctx.add_channel(lambda wd: None)  # set up later: no channel yet

        async def start(wd):
            events.append(("start", wd.settings.port))

        async def stop(wd):
            events.append(("stop", None))

        ctx.on_start(start)
        ctx.on_stop(stop)

    return types.SimpleNamespace(name="Haltdog Pro", version="0.2.0", setup=setup,
                                 status=lambda: {"licensed": True, "plan": "Pro", "features": ["slack"]})


async def test_an_add_on_adds_routes_channels_and_jobs(tmp_path, monkeypatch):
    sent, events = [], []
    monkeypatch.setattr(addons, "_entry_points", lambda: [_EP("pro", _pro(sent, events))])
    async with running_app(tmp_path, _ok()) as (app, client):
        assert events == [("start", app.state.wd.settings.port)]
        assert (await client.get("/api/v1/addons/pro/ping")).json() == {"pong": True}
        listed = (await client.get("/api/v1/addons")).json()
        assert listed == [{"name": "Haltdog Pro", "version": "0.2.0", "ok": True, "licensed": True, "plan": "Pro",
                           "features": ["slack"]}]
        results = await app.state.wd.send_alert(_alert())
        assert results == [("slack", True, "200")] and sent == ["Same call 8 times"]
        assert (await client.post("/anthropic/v1/messages", headers={"x-api-key": "k"}, json=anthropic_body())).status_code == 200
    assert events[-1] == ("stop", None)


async def test_a_broken_add_on_never_stops_haltdog(tmp_path, monkeypatch):
    def setup(ctx):
        ctx.add_channel(lambda wd: _Slack([]))
        raise ValueError("license file unreadable")

    broken = types.SimpleNamespace(name="Haltdog Pro", version="0.2.0", setup=setup)
    monkeypatch.setattr(addons, "_entry_points", lambda: [_EP("pro", broken), _EP("other", ImportError("no module"))])
    async with running_app(tmp_path, _ok()) as (app, client):
        listed = (await client.get("/api/v1/addons")).json()
        assert [a["ok"] for a in listed] == [False, False]
        assert "license file unreadable" in listed[0]["error"] and "no module" in listed[1]["error"]
        assert app.state.wd.channels() == []  # nothing half-registered
        assert (await client.post("/anthropic/v1/messages", headers={"x-api-key": "k"}, json=anthropic_body())).status_code == 200


async def test_a_failing_channel_does_not_stop_the_others(tmp_path, monkeypatch):
    sent, events = [], []
    monkeypatch.setattr(addons, "_entry_points", lambda: [_EP("pro", _pro(sent, events, fail_send=True))])
    seen = []

    def hook(request):
        seen.append(request.url.path)
        return httpx.Response(200, json={"ok": True})

    async with running_app(tmp_path, _ok(), alert_handler=hook, webhook_url="https://hooks.example/x") as (app, _):
        results = await app.state.wd.send_alert(_alert())
        assert ("slack", False, "failed: RuntimeError") in results
        assert any(name == "webhook" and ok for name, ok, _ in results) and seen == ["/x"]


async def test_add_ons_can_be_turned_off(monkeypatch):
    monkeypatch.setattr(addons, "_entry_points", lambda: [_EP("pro", _pro([], []))])
    ctx = addons.AddonContext(None, None)
    assert addons.load(ctx, env={"HALTDOG_ADDONS": "off"}) == []


async def test_an_add_on_page_gets_a_place_in_the_sidebar(tmp_path, monkeypatch):
    def setup(ctx):
        ctx.add_page("pro-alerts", "Team alerts", icon="bell")
        ctx.add_script("/pro/static/pro.js")

    pro = types.SimpleNamespace(name="Haltdog Pro", version="0.2.0", setup=setup)
    monkeypatch.setattr(addons, "_entry_points", lambda: [_EP("pro", pro)])
    async with running_app(tmp_path, _ok()) as (app, client):
        page = (await client.get("/pro-alerts")).text
        assert '<script src="/pro/static/pro.js"></script>' in page
        assert page.index('src="/pro/static/pro.js"') < page.index('src="/static/app.js')
        assert 'href="/pro-alerts"' in page and "Team alerts" in page
        assert page.index('href="/pro-alerts"') < page.index('href="/plan"')
        other = (await client.get("/settings")).text
        assert 'href="/pro-alerts"' in other and "pro.js" in other


@pytest.mark.parametrize("key", ["settings", "anthropic", "api", "Bad Name", "x"])
async def test_an_add_on_cannot_take_haltdogs_own_addresses(tmp_path, monkeypatch, key):
    def setup(ctx):
        ctx.add_script("/pro/static/pro.js")
        ctx.add_page(key, "Mine")

    pro = types.SimpleNamespace(name="Haltdog Pro", version="0.2.0", setup=setup)
    monkeypatch.setattr(addons, "_entry_points", lambda: [_EP("pro", pro)])
    async with running_app(tmp_path, _ok()) as (app, client):
        assert (await client.get("/api/v1/addons")).json()[0]["ok"] is False
        assert "pro.js" not in (await client.get("/settings")).text  # nothing half-registered


async def test_a_channel_can_skip_kinds_of_alert(tmp_path, monkeypatch):
    sent = []

    class Picky(_Slack):
        def wants(self, alert):
            return alert.kind == "blocked"

    def setup(ctx):
        ctx.add_channel(lambda wd: Picky(sent))

    monkeypatch.setattr(addons, "_entry_points",
                        lambda: [_EP("pro", types.SimpleNamespace(name="P", version="1", setup=setup))])
    async with running_app(tmp_path, _ok()) as (app, client):
        assert await app.state.wd.send_alert(_alert()) == [] and sent == []
        blocked = _alert()
        blocked.kind = "blocked"
        assert await app.state.wd.send_alert(blocked) == [("slack", True, "200")]


async def test_pro_may_have_the_pro_page(tmp_path, monkeypatch):
    def setup(ctx):
        ctx.add_page("pro", "Pro", icon="zap")

    monkeypatch.setattr(addons, "_entry_points",
                        lambda: [_EP("pro", types.SimpleNamespace(name="Haltdog Pro", version="1", setup=setup))])
    async with running_app(tmp_path, _ok()) as (app, client):
        assert 'href="/pro"' in (await client.get("/pro")).text


async def test_an_add_on_can_tighten_limits_for_a_while(tmp_path):
    """Pro's night mode: an adjuster lowers an agent's budget and the alert timeout; a broken one changes nothing."""
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=10.0, alert_timeout_min=30) as (app, client):
        wd = app.state.wd
        night = {"on": False}

        def tighten(agent, g):
            if night["on"]:
                g.daily_budget_usd = 0.01

        def broken(agent, g):
            raise RuntimeError("add-on bug")

        wd.guard_adjusters += [broken, tighten]
        wd.timeout_adjusters.append(lambda m: min(m, 5) if night["on"] else m)
        hdr = {"x-api-key": "k", "x-haltdog-agent": "nightly"}
        assert wd.guardrails_for("nightly").daily_budget_usd == 10.0 and wd.alert_timeout_min() == 30
        night["on"] = True
        assert wd.guardrails_for("nightly").daily_budget_usd == 0.01 and wd.alert_timeout_min() == 5
        assert (await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())).status_code == 200
        wd.cost_today["nightly"] = 0.02
        r = await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "budget_exhausted"
        night["on"] = False
        assert (await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())).status_code == 200


async def test_an_add_on_cannot_loosen_limits(tmp_path):
    """A budget of 0 means none, and a timeout of 0 means never: an adjuster setting either, or raising one, is held
    to the configured limit (a 0 budget becomes the least one, so the agent stops)."""
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=10.0, alert_timeout_min=30) as (app, client):
        wd = app.state.wd
        want = {"budget": 0.0, "timeout": 0}

        def adjust(agent, g):
            g.daily_budget_usd = want["budget"]

        wd.guard_adjusters.append(adjust)
        wd.timeout_adjusters.append(lambda m: want["timeout"])
        assert 0 < wd.guardrails_for("cron").daily_budget_usd < 0.01 and wd.alert_timeout_min() == 30
        wd.cost_today["cron"] = 5.0
        r = await client.post("/anthropic/v1/messages", headers={"x-api-key": "k", "x-haltdog-agent": "cron"},
                              json=anthropic_body())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "budget_exhausted"
        want.update(budget=50.0, timeout=90)
        assert wd.guardrails_for("cron").daily_budget_usd == 10.0 and wd.alert_timeout_min() == 30
        want.update(budget=4.0, timeout=5)
        assert wd.guardrails_for("cron").daily_budget_usd == 4.0 and wd.alert_timeout_min() == 5


async def test_an_add_on_can_open_one_address_of_its_own_to_other_computers(tmp_path, monkeypatch):
    """The browser extension's heartbeat: it has neither the API key nor a sign-in, and the add-on checks its code."""
    def setup(ctx):
        r = APIRouter()

        @r.post("/api/v1/addons/pro/browser/heartbeat")
        async def beat():
            return {"beat": True}

        @r.get("/api/v1/addons/pro/browser/heartbeat")
        @r.post("/api/v1/addons/pro/other")
        async def closed():
            return {"closed": False}

        ctx.app.include_router(r)
        ctx.add_open_path("/api/v1/addons/pro/browser/heartbeat")

    monkeypatch.setattr(addons, "_entry_points",
                        lambda: [_EP("pro", types.SimpleNamespace(name="P", version="1", setup=setup))])
    async with running_app(tmp_path, _ok(), lan=True) as (app, _):
        for ip in ("192.168.0.50", "127.0.0.1"):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 5000)),
                                         base_url="http://192.168.0.33:8787") as c:
                beat = "/api/v1/addons/pro/browser/heartbeat"
                assert (await c.post(beat)).json() == {"beat": True}
                assert (await c.post(beat, headers={"origin": "chrome-extension://abcdefgh"})).status_code == 200
                assert (await c.post(beat, headers={"origin": "https://evil.example"})).status_code == 403
                assert (await c.post(beat, headers={"host": "evil.example"})).status_code == 403  # DNS rebinding
                assert (await c.get(beat)).status_code == 401
                assert (await c.post("/api/v1/addons/pro/other")).status_code == 401
                other = await c.post("/api/v1/pause-all", headers={"origin": "chrome-extension://abcdefgh"})
                assert other.status_code == 403


@pytest.mark.parametrize("path", ["/api/v1/settings", "/api/v1/addons", "/api/v1/addons/pro", "/pro/x/y",
                                  "/api/v1/addons/../settings", "/api/v1/addons/pro/../../settings"])
def test_an_add_on_opens_nothing_of_haltdogs_own(path, monkeypatch):
    def setup(ctx):
        ctx.open_paths.append("/api/v1/addons/pro/ok/first")
        ctx.add_open_path(path)

    monkeypatch.setattr(addons, "_entry_points",
                        lambda: [_EP("pro", types.SimpleNamespace(name="P", version="1", setup=setup))])
    ctx = addons.AddonContext(None, None)
    (item,) = addons.load(ctx, env={})
    assert "only its own addresses" in item.error and ctx.open_paths == []
