"""What an add-on can put in the call's way: keys of its own, budgets several projects share, a second person."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from helpers import Upstream, anthropic_body, anthropic_json, running_app
from test_approvals import HEAD, _first_pending, _stream_upstream

from haltdog.addons import KeyUse, SharedBudget
from haltdog.alerts.channels import Alert, TelegramChannel

pytestmark = pytest.mark.anyio
OURS = "team_key_1234567890"
REAL = "sk-real-provider-key"


def _ok(**usage):
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}],
                                                                     usage or None)))


def _keys(provider, sent):
    if OURS not in sent:
        return None
    return KeyUse(provider_key=REAL, project="acme", agent="Billing bot")


async def test_a_key_of_the_add_ons_becomes_the_providers_and_names_the_caller(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up) as (app, client):
        app.state.wd.key_checks.append(_keys)
        lies = {"x-haltdog-project": "other", "x-haltdog-agent": "Someone else"}
        for path, body, sent, got in (
            ("/anthropic/v1/messages", anthropic_body(), {"x-api-key": OURS}, "x-api-key"),
            ("/anthropic/v1/messages", anthropic_body(), {"authorization": f"Bearer {OURS}"}, "x-api-key"),
            ("/as/Liar/openai/v1/chat/completions", {"model": "gpt-5.1", "messages": [{"role": "user", "content": "x"}]},
             {"authorization": f"Bearer {OURS}"}, "authorization"),
            (f"/gemini/v1beta/models/gemini-3-pro:generateContent?key={OURS}&alt=json", {"contents": []}, {},
             "x-goog-api-key"),
        ):
            await client.post(path, json=body, headers={**sent, **lies})
            out = up.requests[-1]
            assert out.headers[got].endswith(REAL), path
            assert OURS not in str(out.url) + str(out.headers), path  # the add-on's key never leaves
        assert up.requests[-1].url.query == b"alt=json"
        await app.state.wd.drain()
        assert set(app.state.wd.cost_today_project) == {"acme"}  # whatever the client said
        assert "Billing bot" in app.state.wd.actor_names.values()
        assert "Someone else" not in app.state.wd.actor_names.values()
        # any other key goes on as before
        await client.post("/anthropic/v1/messages", json=anthropic_body(), headers={"x-api-key": "sk-ant-own"})
        assert up.requests[-1].headers["x-api-key"] == "sk-ant-own"


async def test_a_refused_key_or_a_broken_check_sends_nothing(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up) as (app, client):
        checks = app.state.wd.key_checks
        checks.append(lambda p, sent: KeyUse(refuse="This key was withdrawn.") if OURS in sent else None)
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers={"x-api-key": OURS})
        assert r.status_code == 403 and "withdrawn" in r.text and r.headers["x-haltdog-blocked"] == "key_refused"
        checks[:] = [lambda p, sent: 1 / 0]
        for path in ("/anthropic/v1/messages", "/anthropic/v1/models"):
            r = await client.request("POST" if "messages" in path else "GET", path, headers={"x-api-key": OURS})
            assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "key_not_checked"
        assert not up.requests


async def test_projects_share_a_budget_and_calls_on_their_way_count(tmp_path):
    spent = {"usd": 0.0}
    up = _ok(input_tokens=10, output_tokens=10)

    async def slow(request):
        up.requests.append(request)
        await asyncio.sleep(0.2)
        return up.handler(request)

    async with running_app(tmp_path, slow, mode="enforce", daily_budget_usd=0) as (app, client):
        wd = app.state.wd
        wd.shared_budgets.append(lambda ctx: [SharedBudget("client/acme", "client Acme", spent["usd"], 1.0)]
                                 if (ctx.project or "").startswith("acme") else [])
        heard = []
        wd.spend_listeners.append(lambda ctx, usd: heard.append((ctx.project, usd)))

        async def call(project, n=0):
            return await client.post("/anthropic/v1/messages", json=anthropic_body(max_tokens=20_000),
                                     headers={"x-api-key": "k", "x-haltdog-project": project,
                                              "x-haltdog-agent": f"a{n}"})

        assert (await call("acme-web")).status_code == 200
        await wd.drain()
        assert heard and heard[0][0] == "acme-web" and heard[0][1] > 0
        spent["usd"] = 0.95  # near the end: two projects at once can't both have what is left
        both = await asyncio.gather(*(call(p, i) for i, p in enumerate(["acme-web", "acme-app", "acme-web"])))
        assert sorted(r.status_code for r in both)[0] == 200 and 429 in {r.status_code for r in both}
        assert not wd.holds
        spent["usd"] = 1.0
        r = await call("acme-app")
        assert r.status_code == 403 and "client Acme" in r.text
        assert r.headers["x-haltdog-blocked"] == "shared_budget_exhausted"
        assert (await call("globex", 8)).status_code == 200  # others go on
        wd.shared_budgets[:] = [lambda ctx: 1 / 0]
        assert (await call("acme-app", 7)).status_code == 200  # an add-on's bug doesn't stop calls


async def test_one_persons_allow_once_is_not_enough_when_an_add_on_says_so(tmp_path):
    async with running_app(tmp_path, _stream_upstream(), approval_wait_s=5) as (app, client):
        agreed = []
        app.state.wd.approval_checks.append(lambda a: "" if len(agreed) > 1 else "Two people have to agree.")
        call = asyncio.create_task(client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD))
        held = await _first_pending(client)
        assert held["wants"] == "Two people have to agree."
        r = await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": True})
        assert r.status_code == 409 and "Two people" in r.text
        assert app.state.wd.decide_approval(held["id"], True, "telegram") in ("wants", "unseen")
        agreed += ["ann", "bob"]
        assert (await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": True})).status_code == 200
        assert "rm -rf" in (await call).text


async def test_an_approval_check_that_breaks_leaves_only_deny(tmp_path):
    async with running_app(tmp_path, _stream_upstream(), approval_wait_s=5) as (app, client):
        app.state.wd.approval_checks.append(lambda a: 1 / 0)
        call = asyncio.create_task(client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers=HEAD))
        held = await _first_pending(client)
        assert (await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": True})).status_code == 409
        assert (await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": False})).status_code == 200
        assert "A person said no" in (await call).text


def test_the_phone_card_offers_no_allow_when_more_people_are_needed():
    alert = Alert(kind="approval", agent="a", label="policy_violation", rule_id="X04", rule_name="x", summary="pay",
                  session_id="s", signal_id=None, spent_usd=0, saved_usd=0, kill_ms=None, dashboard_url="",
                  approval_id="id1", approval_wants="Two people have to agree.", expires_s=60)
    text, buttons = TelegramChannel.render(alert)
    assert "Two people have to agree." in text and "60 seconds" in text
    assert [b["callback_data"] for row in buttons["inline_keyboard"] for b in row] == ["hd:dn:id1"]
