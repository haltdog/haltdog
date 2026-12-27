"""What each agent is doing now, for the agent office: thinking, the tool it is running, or its answer."""

import asyncio
import time

import httpx
import pytest

from haltdog.activity import Activities, describe
from haltdog.office import task_status
from helpers import Upstream, anthropic_body, anthropic_json, running_app

HDR = {"x-api-key": "k", "x-haltdog-agent": "coder", "x-haltdog-session": "s-1"}


@pytest.mark.parametrize("name,args,kind,text", [
    ("Edit", {"file_path": "/home/ana/shop/cart.py", "new_string": "x"}, "editing", "Editing cart.py"),
    ("Write", {"file_path": "C:\\work\\notes.md", "content": "x"}, "editing", "Editing notes.md"),
    ("Read", {"file_path": "/etc/app/config.yaml"}, "reading", "Reading config.yaml"),
    ("Bash", {"command": "npm test"}, "testing", "Running tests: npm test"),
    ("Bash", {"command": "ruff check ."}, "testing", "Checking: ruff check ."),
    ("Bash", {"command": "docker compose up -d"}, "running", "Running docker compose up -d"),
    ("Bash", {"command": "curl https://ana:pw@example.com/a?b=c"}, "browsing", "Reading example.com"),
    ("Bash", {"command": "sleep 30"}, "waiting", "Waiting for something to finish"),
    ("Grep", {"pattern": "total("}, "searching", "Searching for total("),
    ("web_search", {"query": "flight prices"}, "searching", "Searching for flight prices"),
    ("WebFetch", {"url": "https://docs.python.org/3/"}, "browsing", "Reading docs.python.org"),
    ("mcp__slack__send_message", {"text": "hi"}, "messaging", "Writing a message"),
    ("Task", {"prompt": "look into it"}, "delegating", "Handing work to another agent"),
    ("TodoWrite", {"todos": []}, "planning", "Planning"),
    ("mcp__crm__lodge", {"id": 4}, "tool", "Using lodge"),
    ("", None, "tool", "Using a tool"),
    ("Edit", ["odd"], "editing", "Editing a file"),
])
def test_a_tool_call_in_plain_words(name, args, kind, text):
    assert describe(name, args) == (kind, text)


def test_texts_are_short_masked_and_silent_at_record_level_0():
    key = "sk-" + "ant-api03-" + "Ab3" * 30
    kind, text = describe("Bash", {"command": f"deploy --key {key}"})
    assert kind == "running" and key not in text and "Ab3Ab3" not in text
    assert len(describe("Bash", {"command": "echo " + "word " * 500})[1]) < 80
    assert describe("Edit", {"file_path": "/x/salaries.csv"}, detail=False) == ("editing", "Editing a file")
    assert describe("Bash", {"command": "make salaries"}, detail=False)[1] in ("Running a command", "Running tests")


def test_a_call_that_was_never_closed_stops_counting():
    a = Activities()
    a.sent("s", "bot", 1)
    assert a.view("s")["kind"] == "thinking"
    a.tasks["s"].calls[1] -= 4000
    assert not a.with_model("s") and a.view("s") is None
    a.forget("s")
    assert not a.tasks and not a.actor


@pytest.mark.anyio
async def test_thinking_then_the_tool_then_the_answer(tmp_path):
    gate = asyncio.Event()
    replies = [[{"type": "tool_use", "id": "t1", "name": "Edit", "input": {"file_path": "src/cart.py"}}],
               [{"type": "text", "text": "Done, all fixed."}]]

    class Slow(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            await gate.wait()
            return httpx.Response(200, json=anthropic_json(replies.pop(0)))

    async with running_app(tmp_path) as (app, client):
        app.state.forwarder.client = httpx.AsyncClient(transport=Slow())
        events = app.state.wd.subscribe()

        async def desk():
            desks = (await client.get("/api/v1/office")).json()["desks"]
            return next((d for d in desks if d["agent_id"] == "coder"), None)

        call = asyncio.ensure_future(client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body()))
        for _ in range(100):
            await asyncio.sleep(0.01)
            if await desk():
                break
        d = await desk()  # its first call has not come back: it has a desk and is at work already
        assert d["status"] == "working" and d["doing"]["kind"] == "thinking"
        gate.set()
        assert (await call).status_code == 200
        assert (await desk())["doing"]["text"] == "Editing cart.py"
        await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body())
        assert (await desk())["doing"]["kind"] == "answered"
        kinds = []
        while not events.empty():
            ev = events.get_nowait()
            if ev["type"] == "activity":
                assert ev["session_id"] == "s-1" and ev["actor_id"] == "coder"
                kinds.append(ev["doing"]["kind"])
        assert kinds == ["thinking", "editing", "thinking", "answered"]


@pytest.mark.anyio
async def test_a_refused_step_a_failed_call_and_a_long_answer(tmp_path):
    body = [{"type": "tool_use", "id": "t1", "name": "execute_sql", "input": {"query": "DROP DATABASE prod;"}}]
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json(body)))
    async with running_app(tmp_path, up) as (app, client):
        act = app.state.wd.activity
        await client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body())
        assert act.view("s-1")["kind"] == "stopped" and "prod" not in act.view("s-1")["text"]
        up.handler = lambda r: httpx.Response(500, json={"error": {"message": "down"}})
        await client.post("/anthropic/v1/messages", headers={**HDR, "x-haltdog-session": "s-2"}, json=anthropic_body())
        assert act.view("s-2")["kind"] == "failed"
        # ten minutes into one long answer: at work, not idle
        app.state.wd.session_last["s-2"] -= 600
        act.sent("s-2", "coder", 7)
        assert task_status(app.state.wd, "s-2", "coder", time.time())[0] != "idle"


@pytest.mark.anyio
async def test_an_agent_that_hangs_up_is_not_thinking_any_more(tmp_path):
    class Never(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            await asyncio.Event().wait()

    async with running_app(tmp_path) as (app, client):
        app.state.forwarder.client = httpx.AsyncClient(transport=Never())
        call = asyncio.ensure_future(client.post("/anthropic/v1/messages", headers=HDR, json=anthropic_body()))
        for _ in range(100):
            await asyncio.sleep(0.01)
            if app.state.wd.activity.with_model("s-1"):
                break
        assert app.state.wd.activity.with_model("s-1")
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        assert not app.state.wd.activity.with_model("s-1")
