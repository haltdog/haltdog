"""B03: a support bot's customers each get a daily budget. One customer who burns through it (a prompt-abuse loop,
a scripted attacker) is refused, with the bot's customer reply; the bot keeps answering everyone else, and it is
never paused for it."""

import httpx
import pytest

from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio
REPLY = "Thanks for waiting! A colleague will reply to you here shortly."


def _ok():
    usage = {"input_tokens": 200_000, "output_tokens": 20_000}  # about $0.90 a call on claude-sonnet-4-5 prices
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Happy to help."}],
                                                                       usage=usage)))


def _body(user, text="Where is my order?"):
    return anthropic_body([{"role": "user", "content": text}], metadata={"user_id": user})


HDR = {"x-api-key": "k", "x-haltdog-agent": "support"}


async def _setup(client, **cfg):
    assert (await client.post("/anthropic/v1/messages", headers=HDR, json=_body("warmup"))).status_code == 200
    r = await client.put("/api/v1/agents/support/config", json={"customer_reply": REPLY, **cfg})
    assert r.status_code == 200, r.text


async def test_one_customer_reaches_their_budget_and_others_carry_on(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce", daily_budget_usd=0) as (app, client):
        wd = app.state.wd
        await _setup(client, customer_daily_budget_usd=2)
        codes = []
        for i in range(6):
            r = await client.post("/anthropic/v1/messages", headers=HDR, json=_body("cust_abuser", f"try {i}"))
            codes.append(r.status_code)
            if r.status_code == 200 and REPLY in r.text:
                break
        assert REPLY in r.text  # the customer gets the bot's reply, not an error
        spent = wd.cost_today_customer
        assert any(v >= 2 for v in spent.values()) and all("cust_abuser" not in k[1] for k in spent)  # hashed
        r = await client.post("/anthropic/v1/messages", headers=HDR, json=_body("cust_other"))
        assert r.status_code == 200 and "Happy to help" in r.text
        assert "support" not in wd.paused_actors and not wd.paused_sessions
        await wd.drain()
        sigs = [s for s in await wd.repo.list_signals() if s["rule_id"] == "B03"]
        assert len(sigs) == 1 and "only that customer" in sigs[0]["summary"]
        # three refusals in an hour do not pause the bot either
        for _ in range(3):
            await client.post("/anthropic/v1/messages", headers=HDR, json=_body("cust_abuser"))
        assert "support" not in wd.paused_actors
        assert (await client.post("/anthropic/v1/messages", headers=HDR, json=_body("cust_third"))).status_code == 200


async def _own_budget(client, usd):
    """A budget set on the agent itself (no customer reply): it holds whatever kind of agent this is."""
    assert (await client.post("/anthropic/v1/messages", headers=HDR, json=_body("warmup"))).status_code == 200
    assert (await client.put("/api/v1/agents/support/config", json={"customer_daily_budget_usd": usd})).status_code == 200


async def test_without_a_reply_the_agent_gets_a_plain_refusal(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce", daily_budget_usd=0) as (app, client):
        await _own_budget(client, 1)
        for _ in range(3):
            r = await client.post("/anthropic/v1/messages", headers=HDR, json=_body("cust_1"))
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "customer_budget_exhausted"
        assert "other customers" in r.json()["error"]["message"]
        r = await client.post("/anthropic/v1/messages", headers={**HDR, "x-haltdog-user": "cust_2"},
                              json=anthropic_body())
        assert r.status_code == 200


async def test_watch_only_and_calls_with_no_customer(tmp_path):
    async with running_app(tmp_path, _ok(), mode="shadow", daily_budget_usd=0) as (app, client):
        await _own_budget(client, 1)
        for _ in range(4):
            assert (await client.post("/anthropic/v1/messages", headers=HDR, json=_body("cust_1"))).status_code == 200
        await app.state.wd.drain()
        sigs = [s for s in await app.state.wd.repo.list_signals() if s["rule_id"] == "B03"]
        assert [s["disposition"] for s in sigs] == ["shadow"]
    async with running_app(tmp_path / "b", _ok(), mode="enforce", daily_budget_usd=0, customer_daily_budget_usd=1) as (app, client):
        for i in range(4):  # an agent that does not say who it talks to is not held by this rule
            body = anthropic_body([{"role": "user", "content": f"question {i}"}])
            assert (await client.post("/anthropic/v1/messages", headers=HDR, json=body)).status_code == 200
        assert app.state.wd.cost_today_customer == {}


async def test_openai_user_counts_and_a_shared_cache_key_does_not(tmp_path):
    usage = {"prompt_tokens": 200_000, "completion_tokens": 20_000, "total_tokens": 220_000}
    up = Upstream(lambda r: httpx.Response(200, json={
        "id": "c1", "object": "chat.completion", "model": "gpt-5", "usage": usage,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "Happy to help."}, "finish_reason": "stop"}]}))
    hdr = {"authorization": "Bearer k", "x-haltdog-agent": "support"}

    def body(i, **who):
        return {"model": "gpt-5", "messages": [{"role": "user", "content": f"Where is order {i}?"}], **who}

    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=0) as (app, client):
        assert (await client.post("/openai/v1/chat/completions", headers=hdr, json=body(0))).status_code == 200
        await client.put("/api/v1/agents/support/config", json={"customer_daily_budget_usd": 0.5})
        # one app-wide prompt_cache_key for every customer: not a customer, so nobody is held by it
        for i in range(4):
            r = await client.post("/openai/v1/chat/completions", headers=hdr, json=body(i, prompt_cache_key="faq-v1"))
            assert r.status_code == 200
        assert app.state.wd.cost_today_customer == {}
        codes = [(await client.post("/openai/v1/chat/completions", headers=hdr,
                                    json=body(i, user="cust_9", prompt_cache_key="faq-v1"))).status_code
                 for i in range(4)]
        assert codes[0] == 200 and codes[-1] == 403
        r = await client.post("/openai/v1/chat/completions", headers=hdr, json=body(9, safety_identifier="cust_10"))
        assert r.status_code == 200


async def test_the_dashboard_shows_and_checks_it(tmp_path):
    async with running_app(tmp_path, _ok(), daily_budget_usd=0) as (app, client):
        await _setup(client, customer_daily_budget_usd=3.5)
        await app.state.wd.drain()
        row = next(a for a in (await client.get("/api/v1/agents")).json() if a["id"] == "support")
        assert row["effective"]["customer_daily_budget_usd"] == 3.5
        bad = await client.put("/api/v1/agents/support/config", json={"customer_daily_budget_usd": -1})
        assert bad.status_code == 400
        rules = {r["rule_id"]: r for r in (await client.get("/api/v1/rules")).json()}
        assert rules["B03"]["name"] == "Customer budget"


async def test_the_setting_for_every_agent_is_for_support_bots(tmp_path):
    """Claude Code sends metadata.user_id too; a global per-customer budget must not cap a coding agent's sessions."""
    async with running_app(tmp_path, _ok(), mode="enforce", daily_budget_usd=0, customer_daily_budget_usd=1) as (app, client):
        coder = {"x-api-key": "k", "x-haltdog-agent": "coder"}
        for i in range(4):
            r = await client.post("/anthropic/v1/messages", headers=coder, json=_body("user_abc_session_1", f"fix {i}"))
            assert r.status_code == 200
        await _setup(client)  # the support bot has a customer reply: the global budget is its
        for i in range(4):
            r = await client.post("/anthropic/v1/messages", headers=HDR, json=_body("cust_1", f"q {i}"))
        assert REPLY in r.text
        await app.state.wd.drain()
        row = next(a for a in (await client.get("/api/v1/agents")).json() if a["id"] == "coder")
        assert row["effective"]["customer_daily_budget_usd"] == 0


async def test_embeddings_and_images_hold_to_it_too(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce", daily_budget_usd=0) as (app, client):
        await _own_budget(client, 1)
        for i in range(3):
            await client.post("/anthropic/v1/messages", headers=HDR, json=_body("cust_e", f"q {i}"))
        r = await client.post("/openai/v1/embeddings", headers={**HDR, "authorization": "Bearer k"},
                              json={"model": "text-embedding-3-small", "input": "hello", "user": "cust_e"})
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "customer_budget_exhausted"
        r = await client.post("/openai/v1/embeddings", headers={**HDR, "authorization": "Bearer k"},
                              json={"model": "text-embedding-3-small", "input": "hello", "user": "cust_f"})
        assert r.status_code == 200
