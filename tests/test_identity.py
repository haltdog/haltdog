"""Who is calling (x-haltdog-agent, -project, -session) is the agent's own word. Day 2 review (M06, M16): an
agent, or something injected into it, could rename itself to step out of a pause or to get a fresh budget.

- Invisible characters do not make a new name ("billing\\u200b" is "billing").
- A conversation keeps the stops of the agent, project and task it started under, when it carries on
  under a name made up after it started.
- A person can list the agents and projects that may call at all (off unless set)."""

import httpx
import pytest

from haltdog.core import clean_name, slug
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

SYSTEM = "You are the accounts assistant for a small bookkeeping firm in Sydney."
FIRST = "Reconcile the December bank feed against the ledger and list anything that does not match."


def _ok():
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))


def _hdr(agent="bookkeeper", project=None, session=None):
    h = {"x-api-key": "k", "x-haltdog-agent": agent.encode()}  # as an agent sends it: UTF-8 bytes
    if project:
        h["x-haltdog-project"] = project.encode()
    if session:
        h["x-haltdog-session"] = session
    return h


def _conv(*more):
    return anthropic_body([{"role": "user", "content": FIRST}, *more], system=SYSTEM)


def test_names_are_read_as_a_person_reads_them():
    assert clean_name("billing\u200b") == "billing" and clean_name("bill\u202eing") == "billing"
    assert clean_name("  Sales\tbot \n") == "Sales bot" and clean_name("\x00\x07") == ""
    assert slug("Billing\u200b") == slug("billing") == "billing"
    assert slug("會計助手") == "會計助手" and slug("客服") != slug("會計助手")  # not every CJK name is "agent"
    assert slug("Ｃｏｄｅｒ") == "coder" and slug("!!!") == "agent"
    assert clean_name("會計".encode().decode("latin-1")) == "會計"  # how the server hands over UTF-8 header bytes


async def test_a_paused_agent_cannot_carry_on_under_a_new_name(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        wd = app.state.wd
        await client.post("/anthropic/v1/messages", headers=_hdr("old-hand"), json=anthropic_body())  # known before
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(), json=_conv())).status_code == 200
        await wd.pause_actor("bookkeeper", "dashboard", "spent too fast")
        r = await client.post("/anthropic/v1/messages", headers=_hdr("bookkeeper\u200b"), json=_conv())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "agent_paused"
        calls = len(up.requests)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("bookkeeper-2"), json=_conv(
            {"role": "assistant", "content": "Working on it."}, {"role": "user", "content": "go on"}))
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "renamed_while_paused"
        assert "bookkeeper" in r.json()["error"]["message"] and len(up.requests) == calls
        # an agent that existed before the conversation started is no way out while its first agent is paused
        # (audit AUD-02: taking an older agent's name lifted the pause)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("old-hand"), json=_conv())
        assert r.headers.get("x-haltdog-blocked") == "renamed_while_paused"
        r = await client.post("/anthropic/v1/messages", headers=_hdr("會計"), json=_conv())
        assert r.headers.get("x-haltdog-blocked") == "renamed_while_paused"
        # other conversations of the new name are fine
        r = await client.post("/anthropic/v1/messages", headers=_hdr("bookkeeper-2"), json=anthropic_body(
            [{"role": "user", "content": "A different job: draft the January newsletter for our clients."}]))
        assert r.status_code == 200


async def test_dropping_or_changing_the_project_does_not_lift_its_pause(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(project="client-a"), json=_conv())).status_code == 200
        await wd.pause_project("client-a", "dashboard")
        for project in (None, "client-z"):
            r = await client.post("/anthropic/v1/messages", headers=_hdr(project=project), json=_conv())
            assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "renamed_while_paused", project
            assert "project 'client-a'" in r.json()["error"]["message"]


async def test_a_stopped_task_restarted_under_a_new_task_id_stays_stopped(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(session="run-1"), json=_conv())).status_code == 200
        await wd.pause_session("run-1", "dashboard", "looping")
        r = await client.post("/anthropic/v1/messages", headers=_hdr(session="run-2"), json=_conv())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "renamed_while_paused"
        await wd.resume_session("run-1", "dashboard")
        r = await client.post("/anthropic/v1/messages", headers=_hdr(session="run-2"), json=_conv())
        assert r.status_code == 200


async def test_a_new_name_does_not_reset_a_spent_budget(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(), json=_conv())).status_code == 200
        wd.cost_today["bookkeeper"] = 10_000.0  # far past any daily budget
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=_conv())
        assert r.headers["x-haltdog-blocked"] == "budget_exhausted"
        r = await client.post("/anthropic/v1/messages", headers=_hdr("fresh-name"), json=_conv())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "budget_exhausted"
        assert "does not reset a budget" in r.json()["error"]["message"]


async def test_short_openers_are_not_tied_together(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        await client.post("/anthropic/v1/messages", headers=_hdr("a"), json=anthropic_body())  # "hi"
        await wd.pause_actor("a", "dashboard")
        r = await client.post("/anthropic/v1/messages", headers=_hdr("b"), json=anthropic_body())
        assert r.status_code == 200


async def test_only_the_agents_and_projects_a_person_listed(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        r = await client.put("/api/v1/settings", json={"allowed_agents": "bookkeeper, sales-*",
                                                       "allowed_projects": ["client-*"]})
        assert r.status_code == 200, r.text
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(project="client-a"),
                                  json=anthropic_body())).status_code == 200
        assert (await client.post("/anthropic/v1/messages", headers=_hdr("Sales-EU", project="client-b"),
                                  json=anthropic_body())).status_code == 200
        r = await client.post("/anthropic/v1/messages", headers=_hdr("intruder", project="client-a"), json=anthropic_body())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "unknown_agent"
        assert "Agents that may call" in r.json()["error"]["message"]
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "unknown_project"
        r = await client.post("/anthropic/v1/messages", headers=_hdr(project="internal"), json=anthropic_body())
        assert r.headers["x-haltdog-blocked"] == "unknown_project"
        for bad in ({"allowed_agents": ["*"]}, {"allowed_projects": ["a\x00b"]}, {"allowed_agents": 5}):
            assert (await client.put("/api/v1/settings", json=bad)).status_code == 400, bad
        assert (await client.put("/api/v1/settings", json={"allowed_agents": [], "allowed_projects": ""})).status_code == 200
        r = await client.post("/anthropic/v1/messages", headers=_hdr("intruder"), json=anthropic_body())
        assert r.status_code == 200  # empty lists: every name may call again


async def test_the_lists_hold_when_the_rest_of_the_gate_fails(tmp_path, monkeypatch):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        wd = app.state.wd
        await client.put("/api/v1/settings", json={"allowed_agents": ["bookkeeper"]})

        async def broken_gate(ctx):
            raise RuntimeError("database down")
        monkeypatch.setattr(wd, "gate", broken_gate)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("intruder"), json=anthropic_body())
        assert r.status_code == 403 and up.requests == []


# ---------------------------------------------------------------------------------- S2-1 (AI Monitor 管家, 0.5.3)
_INVOICES = "You are a helpful accounting assistant for ACME Corp handling daily invoices."
_JOB = "Please process invoice #1001 for the Q4 audit."


def _any_ok():
    def answer(request):
        if request.url.path.endswith("/messages"):
            return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}]))
        return httpx.Response(200, json={
            "id": "c1", "object": "chat.completion", "model": "gpt-5.5", "usage": {"prompt_tokens": 5, "completion_tokens": 1},
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "ok"}}]})
    return Upstream(answer)


def _as(api: str, system: str | None) -> tuple[str, dict]:
    said = [{"role": "user", "content": _JOB}]
    if api == "anthropic":
        return "/anthropic/v1/messages", {"model": "claude-sonnet-5-6", "max_tokens": 64, "messages": said,
                                          **({"system": system} if system else {})}
    if api == "responses":
        return "/openai/v1/responses", {"model": "gpt-5.5", "input": said, **({"instructions": system} if system else {})}
    return "/openai/v1/chat/completions", {
        "model": "gpt-5.5", "messages": ([{"role": "system", "content": system}] if system else []) + said}


@pytest.mark.parametrize("system", [_INVOICES, "You are a helpful  accounting assistant\nfor ACME Corp handling daily invoices.", None])
@pytest.mark.parametrize("first,then", [("chat", "anthropic"), ("anthropic", "chat"), ("chat", "responses"),
                                        ("anthropic", "responses"), ("chat", "chat")])
async def test_another_api_and_a_new_name_do_not_lift_a_pause(tmp_path, first, then, system):
    up = _any_ok()
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        path, body = _as(first, _INVOICES)
        assert (await client.post(path, headers=_hdr("agent-c"), json=body)).status_code == 200
        await app.state.wd.pause_actor("agent-c", "qa", "paused")
        calls = len(up.requests)
        path, body = _as(then, system)
        r = await client.post(path, headers=_hdr("agent-renamed"), json=body)
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "renamed_while_paused"
        assert len(up.requests) == calls
        await app.state.wd.resume_actor("agent-c", "qa")
        assert (await client.post(path, headers=_hdr("agent-renamed"), json=body)).status_code == 200


async def test_the_same_question_to_other_agents_is_not_a_rename(tmp_path):
    async with running_app(tmp_path, _any_ok(), mode="enforce") as (app, client):
        path, plain = _as("chat", None)
        await client.post(path, headers=_hdr("helper"), json={"model": "gpt-5.5", "messages": [{"role": "user", "content": "hi"}]})
        assert (await client.post(path, headers=_hdr("agent-c"), json=_as("chat", _INVOICES)[1])).status_code == 200
        await app.state.wd.pause_actor("agent-c", "qa", "paused")
        # a specialist with a prompt of its own, given the same question
        other = _as("chat", "You are the tax specialist. Check the GST on what you are given.")[1]
        assert (await client.post(path, headers=_hdr("tax"), json=other)).status_code == 200
        # a known agent without a prompt can't be told from the stopped one under another name (AUD-50): it waits
        assert (await client.post(path, headers=_hdr("helper"), json=plain)).status_code == 403
        await app.state.wd.resume_actor("agent-c", "qa")
        assert (await client.post(path, headers=_hdr("helper"), json=plain)).status_code == 200
