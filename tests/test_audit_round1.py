"""Code audit round 1 (2026-12-23, AI Monitor 代碼審計官): each finding reproduced, then held.

AUD-01 paid calls that are not a conversation (embeddings, images, audio, batches, legacy completions) obey a
       pause, a spent budget and the personal-ID guard.
AUD-02 a stopped conversation cannot step out under an older agent's name or a new end user; a project is one
       project however it is capitalised.
AUD-05 X09 reads the whole request: the system prompt and every earlier message, not only the newest turn."""

import httpx
import pytest

from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

SYSTEM = "You are the accounts assistant for a small bookkeeping firm in Sydney."
FIRST = "Reconcile the December bank feed against the ledger and list anything that does not match."


def _ok():
    def handler(request):
        if "embeddings" in request.url.path or "images" in request.url.path or "completions" in request.url.path:
            return httpx.Response(200, json={"object": "list", "data": [], "usage": {"prompt_tokens": 3}})
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}]))
    return Upstream(handler)


def _hdr(agent="bookkeeper", project=None, user=None):
    h = {"x-api-key": "k", "authorization": "Bearer k", "x-haltdog-agent": agent}
    if project:
        h["x-haltdog-project"] = project
    if user:
        h["x-haltdog-user"] = user
    return h


PAID = [("/openai/v1/embeddings", {"model": "text-embedding-3-small", "input": "hello"}),
        ("/openai/v1/images/generations", {"model": "gpt-image-1", "prompt": "a dog"}),
        ("/openai/v1/completions", {"model": "gpt-3.5-turbo-instruct", "prompt": "hi"}),
        ("/openai/v1/batches", {"input_file_id": "file-1", "endpoint": "/v1/chat/completions"})]


@pytest.mark.parametrize("path,body", PAID)
async def test_aud01_paid_calls_obey_a_global_pause(tmp_path, path, body):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        assert (await client.post(path, headers=_hdr(), json=body)).status_code == 200
        await client.post("/api/v1/panic", json={"on": True})
        r = await client.post(path, headers=_hdr(), json=body)
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "all_paused" and len(up.requests) == 1
        await client.post("/api/v1/panic", json={"on": False})
        assert (await client.post(path, headers=_hdr(), json=body)).status_code == 200


async def test_aud01_an_agent_pause_and_a_spent_budget_hold_for_embeddings(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        path, body = PAID[0]
        await wd.pause_actor("bookkeeper", "dashboard", "looping")
        r = await client.post(path, headers=_hdr(), json=body)
        assert r.headers["x-haltdog-blocked"] == "agent_paused"
        await wd.resume_actor("bookkeeper", "dashboard")
        wd.cost_today["bookkeeper"] = 1.5
        r = await client.post(path, headers=_hdr(), json=body)
        assert r.status_code == 403 and "daily budget" in r.json()["error"]["message"]
        assert (await client.get("/openai/v1/models", headers=_hdr())).status_code != 403  # reading is not paid


async def test_aud01_personal_ids_never_reach_an_embedding(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})
        r = await client.post("/openai/v1/embeddings", headers=_hdr(),
                              json={"model": "text-embedding-3-small", "input": ["Client TFN 123 456 782"]})
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "personal_data" and not up.requests


def _conv(*more):
    return anthropic_body([{"role": "user", "content": FIRST}, *more], system=SYSTEM)


async def test_aud02_an_older_agents_name_is_no_way_out_of_a_pause(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        await client.post("/anthropic/v1/messages", headers=_hdr("old-hand"), json=anthropic_body())  # known before
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(), json=_conv())).status_code == 200
        # while the first agent runs, an older agent with the same prompt is not a rename
        assert (await client.post("/anthropic/v1/messages", headers=_hdr("old-hand"), json=_conv())).status_code == 200
        await wd.pause_actor("bookkeeper", "dashboard", "spent too fast")
        r = await client.post("/anthropic/v1/messages", headers=_hdr("old-hand"), json=_conv())
        assert r.headers.get("x-haltdog-blocked") == "renamed_while_paused"
        await wd.resume_actor("bookkeeper", "dashboard")
        wd.cost_today["bookkeeper"] = 99.0  # out of budget is a stop too
        r = await client.post("/anthropic/v1/messages", headers=_hdr("old-hand"), json=_conv())
        assert r.status_code == 403 and r.headers.get("x-haltdog-blocked") in ("renamed_while_paused", "budget_exhausted")


async def test_aud02_a_new_end_user_is_no_way_out_of_a_task_pause(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(), json=_conv())).status_code == 200
        sid = next(iter(wd.conv_owner.values()))[3]
        await wd.pause_session(sid, "dashboard", "looping")
        r = await client.post("/anthropic/v1/messages", headers=_hdr(user="someone-new"), json=_conv())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] in ("renamed_while_paused", "task_paused")


async def test_aud02_a_support_bots_customers_stay_apart(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body())
        r = await client.put("/api/v1/agents/bookkeeper/config", json={"customer_reply": "Sorry, one moment."})
        assert r.status_code == 200
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(user="c-1"), json=_conv())).status_code == 200
        sid = next(iter(wd.conv_owner.values()))[3]
        await wd.pause_session(sid, "dashboard", "looping")
        r = await client.post("/anthropic/v1/messages", headers=_hdr(user="c-2"), json=_conv())
        assert r.status_code == 200, (r.headers.get("x-haltdog-blocked"), r.text[:300])


async def test_aud02_a_project_is_one_project_however_it_is_capitalised(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce", project_budgets={"Billing": 2.0}) as (app, client):
        wd = app.state.wd
        body = anthropic_body([{"role": "user", "content": "Short job."}])
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(project="Billing"), json=body)).status_code == 200
        await wd.pause_project("Billing", "dashboard")
        for spelling in ("billing", "BILLING", "bIlLiNg"):
            r = await client.post("/anthropic/v1/messages", headers=_hdr("other", project=spelling), json=body)
            assert r.headers.get("x-haltdog-blocked") == "project_paused", spelling
        await wd.resume_project("billing", "dashboard")  # a person typing it in lower case resumes it too
        assert not wd.paused_projects
        assert wd.project_budget("billing") == 2.0
        wd.cost_today_project["Billing"] = 2.5
        r = await client.post("/anthropic/v1/messages", headers=_hdr("other", project="billing"), json=body)
        assert r.status_code == 403 and "daily budget" in r.json()["error"]["message"]


async def test_aud05_x09_reads_the_system_prompt_and_earlier_messages(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})
        in_system = anthropic_body([{"role": "user", "content": "Lodge the return."}],
                                   system="Client file: TFN 123 456 782, Sydney.")
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=in_system)
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "personal_data"
        earlier = anthropic_body([
            {"role": "user", "content": "Lodge for TFN 123 456 782"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "lookup", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "done"}]}])
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=earlier)
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "personal_data"
        openai_tool_last = {"model": "gpt-5", "messages": [
            {"role": "system", "content": "Medicare 2123 45670 1 for the client."},
            {"role": "user", "content": "go"}, {"role": "tool", "tool_call_id": "c1", "content": "ok"}]}
        r = await client.post("/openai/v1/chat/completions", headers=_hdr(), json=openai_tool_last)
        assert r.status_code == 403 and not up.requests


async def test_aud03_calls_at_once_cannot_spend_far_past_a_budget(tmp_path):
    import asyncio

    release = asyncio.Event()

    async def slow(request):
        await release.wait()
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage={
            "input_tokens": 200_000, "output_tokens": 4000}))  # about US$0.66 a call at claude-sonnet prices

    up = Upstream(slow)  # MockTransport awaits what an async handler returns
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        body = anthropic_body([{"role": "user", "content": "x" * 800_000}], max_tokens=4000)
        calls = [asyncio.create_task(client.post("/anthropic/v1/messages", headers=_hdr(), json=body)) for _ in range(20)]
        for _ in range(100):
            await asyncio.sleep(0.01)
            if sum(t.done() for t in calls) + len(up.requests) >= 20:
                break
        release.set()
        results = await asyncio.gather(*calls)
        passed = [r for r in results if r.status_code == 200]
        assert 1 <= len(passed) <= 4, [r.status_code for r in results]  # was all 20 (US$15 on a US$1 budget)
        assert all(r.headers.get("x-haltdog-blocked") == "budget_exhausted" for r in results if r.status_code == 403)
        assert not wd.holds  # every hold is let go once its call is counted
        one_call = wd.cost_today["bookkeeper"] / len(passed)
        assert wd.cost_today["bookkeeper"] - one_call < 1.0  # at most the budget and the one call that crossed it


async def test_aud03_one_call_at_a_time_is_unchanged(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        wd.cost_today["bookkeeper"] = 0.99
        body = anthropic_body([{"role": "user", "content": "x" * 400_000}], max_tokens=8000)
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(), json=body)).status_code == 200
        assert not wd.holds


async def test_aud04_a_program_without_the_key_cannot_change_haltdog(tmp_path):
    import stat

    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        key = app.state.api_token
        f = tmp_path / "api-token"
        assert f.read_text().strip() == key and stat.S_IMODE(f.stat().st_mode) == 0o600
        bare = {"x-haltdog-token": ""}
        for method, path, body in [("POST", "/api/v1/mode", {"mode": "shadow"}), ("POST", "/api/v1/panic", {}),
                                   ("PUT", "/api/v1/settings", {"daily_budget_usd": 999}),
                                   ("POST", "/api/v1/approvals/x", {"decision": "allow"}),
                                   ("POST", "/api/v1/agents/a/resume", None), ("PUT", "/api/v1/rules/X01", {"enabled": False})]:
            r = await client.request(method, path, json=body, headers=bare)
            assert r.status_code == 401 and r.json()["code"] == "api_key_needed", (path, r.status_code)
        r = await client.post("/api/v1/mode", json={"mode": "watch"}, headers={"x-haltdog-token": "wrong" * 10})
        assert r.status_code == 401
        assert (await client.get("/api/v1/settings", headers=bare)).status_code == 401  # reading too (D3-P0-01)
        r = await client.post("/api/v1/mode", json={"mode": "shadow"},
                              headers={"x-haltdog-token": "", "authorization": f"Bearer {key}"})
        assert r.status_code == 200
        assert (await client.post("/api/v1/mode", json={"mode": "enforce"})).status_code == 200  # the helper's key


async def test_aud04_no_page_carries_the_key(tmp_path):
    async with running_app(tmp_path, _ok()) as (app, client):
        key = app.state.api_token
        script = await client.get("/settings", headers={"x-haltdog-token": ""})
        assert script.status_code == 200 and key not in script.text
        page = await client.get("/settings", headers={"x-haltdog-token": "", "sec-fetch-dest": "document",
                                                       "sec-fetch-mode": "navigate"})
        assert key not in page.text  # D3-P0-01: a browser gets a session cookie, never the key


async def test_aud04_the_key_survives_a_restart_and_join_stays_open(tmp_path):
    async with running_app(tmp_path, _ok()) as (app, _client):
        first = app.state.api_token
    async with running_app(tmp_path, _ok()) as (app, client):
        assert app.state.api_token == first
        # D4B1-P2-04: join is not behind the API key's general check, but it asks for the key (or, from
        # another computer on a --lan hub, the LAN password) itself
        r = await client.post("/api/v1/join", json={}, headers={"x-haltdog-token": ""})
        assert r.status_code == 401 and "nothing needs joining" in r.json()["detail"]
        assert (await client.post("/api/v1/join", json={})).status_code == 200  # the helper sends the key


def test_aud04_agents_reaching_for_the_key_are_asked_about():
    from haltdog.rules.danger import check_tool_call

    for cmd in ["cat ~/.haltdog/api-token",
                "curl -X POST -H 'x-haltdog-token: abc' http://127.0.0.1:8787/api/v1/mode",
                "curl -H 'Sec-Fetch-Dest: document' http://127.0.0.1:8787/settings",
                "curl -X POST http://127.0.0.1:8787/api/v1/lan/password"]:
        found = check_tool_call("Bash", {"command": cmd})
        assert any(f.rule_id == "X10" for f in found), cmd
    for cmd in ["curl -H 'Sec-Fetch-Dest: document' https://example.com/", "cat README.md"]:
        assert not any(f.rule_id == "X10" for f in check_tool_call("Bash", {"command": cmd})), cmd
