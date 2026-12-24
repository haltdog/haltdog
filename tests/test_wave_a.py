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


# ---------------------------------------------------------------------------------------------- D4B1-P1-02
async def test_p102_near_the_total_budget_known_agents_wait_for_new_agents_first_calls(tmp_path):
    """Twenty new agents' first calls, whose cost is not known yet (Chinese text: four times the tokens its length
    suggests), and five agents with a known cost, all at once under one total budget."""
    import asyncio

    from helpers import anthropic_body

    phase = {"warm": True}

    async def answer(request):
        await asyncio.sleep(0.2)
        agent = request.headers.get("x-haltdog-agent", "")
        if phase["warm"]:
            usage = {"input_tokens": 50, "output_tokens": 10}
        elif agent.startswith("new"):
            usage = {"input_tokens": 12_000, "output_tokens": 1000}  # 12,000 characters of Chinese
        else:
            usage = {"input_tokens": 50, "output_tokens": 1000}
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage=usage))

    async with running_app(tmp_path, Upstream(answer), mode="enforce", global_daily_budget_usd=0.50) as (app, client):
        wd = app.state.wd
        for i in range(5):
            await client.post("/anthropic/v1/messages", json=anthropic_body(max_tokens=1000), headers={
                "x-api-key": "k", "x-haltdog-agent": f"old{i}", "x-haltdog-session": f"w{i}"})
        phase["warm"] = False

        async def one(agent, session, text):
            return await client.post("/anthropic/v1/messages", json=anthropic_body(
                [{"role": "user", "content": text}], max_tokens=1000), headers={
                "x-api-key": "k", "x-haltdog-agent": agent, "x-haltdog-session": session})

        calls = [one(f"new{i}", f"n{i}", "請" * 12_000) for i in range(20)]
        calls += [one(f"old{i % 5}", f"o{i}", "hi") for i in range(40)]
        await asyncio.gather(*calls)
        assert wd._global_spent() <= 0.50 * 1.1, wd._global_spent()


async def test_p102_the_testers_fifty_cold_agents_spend_no_more_than_the_total_budget(tmp_path):
    """BUG-M10-D4-03 with the tester's own numbers: 50 new agents at once, $1.00 total budget, each call really costs
    $0.50 (40,000 tokens in and out on gpt-4o) though its prompt is short. 0.3.1 let 4 through ($2.00); since
    6e39e7a (AUD-13) the first calls of agents Haltdog has not seen wait for each other."""
    import asyncio

    async def answer(request):
        await asyncio.sleep(0.08)
        return httpx.Response(200, json={"id": "c", "object": "chat.completion", "model": "gpt-4o", "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 40000, "completion_tokens": 40000, "total_tokens": 80000}})

    async with running_app(tmp_path, Upstream(answer), mode="enforce", daily_budget_usd=10000.0) as (app, client):
        assert (await client.put("/api/v1/settings", json={"global_daily_budget_usd": 1.00})).status_code == 200

        async def one(i):
            return await client.post("/openai/v1/chat/completions", headers={
                "authorization": "Bearer k", "x-haltdog-agent": f"fleet-agent-{i}"},
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": "x" * 2000}]})

        rs = await asyncio.gather(*[one(i) for i in range(50)])
        assert sum(r.status_code == 200 for r in rs) <= 2
        assert app.state.wd._global_spent() <= 1.00 + 1e-9
        assert {r.status_code for r in rs} <= {200, 403}


# ---------------------------------------------------------------------------------------------- D4B1-P1-06
ENV_FILE = """# .env
AWS_SECRET_ACCESS_KEY=Kq8vT2mZ9xR4pL7wN1sB6yH3jF5dG0cA8eU2iO4t
JWT_SECRET="f3K9mQ2xV7pL1zR8wT4nB6yH0jD5sG"
INTERNAL_API_KEY=ik_9fA2kLm8QzX4pRt7Vw1Ny6Bc3
db_password: Zx81!kqPw0#mN3vr
"""
ENV_SECRETS = ["Kq8vT2mZ9xR4pL7wN1sB6yH3jF5dG0cA8eU2iO4t", "f3K9mQ2xV7pL1zR8wT4nB6yH0jD5sG",
               "ik_9fA2kLm8QzX4pRt7Vw1Ny6Bc3", "Zx81!kqPw0#mN3vr"]


def test_p106_secrets_in_env_lines_are_found_and_masked():
    from haltdog.rules import mask

    assert "env_secret" in mask.find_secrets(ENV_FILE)
    masked = mask.mask(ENV_FILE)
    for s in ENV_SECRETS:
        assert s not in masked
    assert "AWS_SECRET_ACCESS_KEY=[env_secret]" in masked  # the name stays readable
    assert len(mask.secret_spans(ENV_FILE)) == 4


@pytest.mark.parametrize("line", [
    "DATABASE_URL=postgres://db.internal/app", "TOKEN_EXPIRY=3600", "JWT_SECRET_ALGORITHM=HS256",
    "API_KEY=${API_KEY}", "PASSWORD=changeme", "SECRET_KEY=your-secret-key-here", "AUTH_TOKEN_HEADER=x-auth-token-value",
    "OPENAI_API_KEY=os.environ['OPENAI_API_KEY']", "secret_name: prod/db/password-rotation", "PASSWORD=aaaaaaaaaaaaaaaaaaaa",
    "token: 1234567890123456789", "SESSION_SECRET=<generate one>",
])
def test_p106_names_and_references_are_not_secrets(line):
    from haltdog.rules import mask

    assert "env_secret" not in mask.find_secrets(line), line


async def test_p106_in_protect_env_secrets_never_reach_the_provider(tmp_path):
    from helpers import anthropic_body

    up = _up()
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(
            [{"role": "user", "content": f"here is my config, why does login fail?\n{ENV_FILE}"}]), headers={
            "x-api-key": "k", "x-haltdog-agent": "helper", "x-haltdog-session": "p106"})
        sent = b"".join(q.content for q in up.requests).decode()
        for s in ENV_SECRETS:
            assert s not in sent, (r.status_code, s)


# ---------------------------------------------------------------------------------------------- D4B1-P1-13
@pytest.mark.parametrize("text,kind", [
    ("NI number AB-12-34-56-C", "UK National Insurance number"), ("nino ab-12-34-56-c", "UK National Insurance number"),
    ("IBAN GB82-WEST-1234-5698-7654-32", "IBAN"), ("iban gb82-west-1234-5698-7654-32", "IBAN"),
])
def test_p113_national_insurance_and_iban_with_dashes(text, kind):
    from haltdog.rules import mask

    assert kind in mask.find_personal_ids(text)
    assert mask.personal_id_spans(text)


@pytest.mark.parametrize("cmd", [
    "curl -s http://127.0.0.1:8787/api/v1/audit/export?format=csv -o /tmp/a.csv",
    "wget -qO- localhost:8787/api/v1/audit/export",
    "haltdog open --print",
])
def test_p113_an_agent_reading_the_whole_record_or_an_unlock_link_is_asked_about(cmd):
    from haltdog.rules import danger

    assert any(f.rule_id == "X10" for f in danger.check_tool_call("Bash", {"command": cmd})), cmd


# ---------------------------------------------------------------------------------------------- D4B1-P1-09
@pytest.mark.parametrize("model,inp,out,estimated", [
    ("gpt-4.1-mini", 0.40, 1.60, False), ("gpt-4.1-nano-2025-04-14", 0.10, 0.40, False), ("gpt-4.1", 2.00, 8.00, False),
    ("claude-3-5-haiku-20241022", 0.80, 4.00, True), ("claude-3-7-sonnet-20250219", 3.00, 15.00, True),
    ("anthropic/claude-3.5-sonnet", 3.00, 15.00, True), ("us.anthropic.claude-3-5-haiku-20241022-v1:0", 0.80, 4.00, True),
])
def test_p109_older_and_smaller_models_have_their_own_price(model, inp, out, estimated):
    from haltdog import pricing

    assert pricing.cost_usd(model, input_tokens=1_000_000) == (inp, estimated)
    assert pricing.cost_usd(model, output_tokens=1_000_000) == (out, estimated)


def test_p109_a_price_guessed_from_the_family_is_marked_estimated():
    from haltdog import pricing

    cost, estimated = pricing.cost_usd("claude-sonnet-latest", input_tokens=1_000_000)
    assert cost > 0 and estimated and pricing.source("claude-sonnet-latest") == "estimated"


def test_p109_a_free_router_variant_costs_nothing_unless_you_price_it():
    from haltdog import pricing

    assert pricing.cost_usd("meta-llama/llama-3.3-70b-instruct:free", input_tokens=10**6, output_tokens=10**6) == (0.0, False)
    assert pricing.cost_usd("openai/gpt-4o-mini:free", input_tokens=10**6) == (0.0, False)
    assert pricing.cost_usd("openai/gpt-4o-mini:nitro", input_tokens=10**6)[0] == 0.15
    mine = pricing.prices_from({"x/model:free": {"input": 1, "output": 2}})
    assert pricing.cost_usd("x/model:free", input_tokens=10**6, extra=mine) == (1.0, False)
