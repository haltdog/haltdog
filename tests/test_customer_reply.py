"""Customer reply (patch #14): a stopped support bot answers its user politely instead of with an error.

The reply must parse as a normal assistant message in every protocol and streaming form, nothing may be
sent upstream, and the stop must still be recorded and visible to the agent's own code."""

import json

import httpx
import pytest

from haltdog.proxy.protocols import ResponseAccumulator
from haltdog.proxy.reply import MAX_CHARS, customer_reply
from haltdog.proxy.sse import SSEFramer, parse_block
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

SORRY = "Thanks for waiting! A colleague will reply to you here shortly. 稍後會有同事跟進。"

CASES = [  # protocol, kind, stream, gemini_sse
    ("anthropic", "chat", False, False), ("anthropic", "chat", True, False),
    ("openai", "chat", False, False), ("openai", "chat", True, False),
    ("openai", "responses", False, False), ("openai", "responses", True, False),
    ("gemini", "gemini", False, False), ("gemini", "gemini", True, True), ("gemini", "gemini", True, False),
    ("ollama", "chat", False, False), ("ollama", "chat", True, False),
    ("ollama", "generate", False, False), ("ollama", "generate", True, False),
]


def _read_back(protocol, kind, body, media):
    acc = ResponseAccumulator(protocol, kind)
    if media == "text/event-stream":
        fr = SSEFramer()
        blocks = fr.feed(body) + ([fr.flush()] if fr.flush() else [])
        for b in blocks:
            event, data = parse_block(b)
            acc.on_event(event, data)
    elif media == "application/x-ndjson":
        for line in body.decode().splitlines():
            acc.on_body(json.loads(line))
    else:
        data = json.loads(body)
        for item in data if isinstance(data, list) else [data]:
            acc.on_body(item)
    acc.finish()
    return acc


@pytest.mark.parametrize("protocol,kind,stream,gsse", CASES)
def test_reply_reads_back_as_the_assistant_text(protocol, kind, stream, gsse):
    body, media = customer_reply(protocol, kind, "m-1", SORRY, stream=stream, gemini_sse=gsse)
    acc = _read_back(protocol, kind, body, media)
    assert acc.text == SORRY
    assert not acc.tool_calls and not acc.error
    assert acc.usage.input_tokens == 0
    assert acc.usage.output_tokens == 0 or not acc.usage.reported  # a stream without usage is estimated


def test_reply_edges():
    assert customer_reply("anthropic", "chat", "m", "   ", stream=False) is None
    assert customer_reply("openai", "other", "m", SORRY, stream=False) is None  # embeddings etc. keep the error
    body, _ = customer_reply("anthropic", "chat", None, "x" * (MAX_CHARS + 50), stream=False)
    data = json.loads(body)
    assert len(data["content"][0]["text"]) == MAX_CHARS and data["model"] == "haltdog"
    body, _ = customer_reply("openai", "chat", "m", SORRY, stream=True, usage_chunk=True)
    chunks = [json.loads(line[6:]) for line in body.decode().split("\n\n") if line.startswith("data: {")]
    assert chunks[-1]["choices"] == [] and chunks[-1]["usage"]["total_tokens"] == 0
    assert body.decode().rstrip().endswith("data: [DONE]")


async def _agent_id(app, client, name="support-bot"):
    await app.state.wd.drain()  # agents are stored by the background writer
    return next(a["id"] for a in (await client.get("/api/v1/agents")).json() if a["name"] == name)


@pytest.mark.parametrize("stream", [False, True])
async def test_stopped_support_bot_answers_politely(tmp_path, stream):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "hello"}])))
    hdr = {"x-api-key": "k", "x-haltdog-agent": "support-bot", "x-haltdog-session": "chat-1"}
    async with running_app(tmp_path, up) as (app, client):
        wd = app.state.wd
        r = await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())
        assert r.status_code == 200
        aid = await _agent_id(app, client)
        r = await client.put(f"/api/v1/agents/{aid}/config", json={"customer_reply": "  " + SORRY + "  "})
        assert r.status_code == 200 and r.json()["config"]["customer_reply"] == SORRY
        agents = (await client.get("/api/v1/agents")).json()
        assert agents[0]["effective"]["customer_reply"] == SORRY
        await wd.pause_session("chat-1", "dashboard")
        calls = len(up.requests)

        r = await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body(stream=stream))
        assert r.status_code == 200
        assert r.headers["x-haltdog-blocked"] and r.headers["x-haltdog-reply"] == "customer"
        assert r.headers["x-should-retry"] == "false"
        media = r.headers["content-type"].split(";")[0]
        assert media == ("text/event-stream" if stream else "application/json")
        assert _read_back("anthropic", "chat", r.content, media).text == SORRY
        assert len(up.requests) == calls  # nothing went upstream
        await wd.drain()
        acts = [a for a in await wd.repo.list_actions(since_ms=0, limit=50) if a["session_id"] == "chat-1"]
        assert any(a["kind"] == "reject" and "Customer reply sent" in a["reason"] for a in acts)  # still on record

        # another agent without a reply keeps the error
        r = await client.post("/anthropic/v1/messages", headers={**hdr, "x-haltdog-agent": "coder"},
                              json=anthropic_body())
        assert r.status_code == 403


async def test_reply_on_a_blocked_dangerous_tool_call(tmp_path):
    rm = anthropic_json([{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "rm -rf ~/"}}],
                        stop="tool_use")
    up = Upstream(lambda r: httpx.Response(200, json=rm))
    hdr = {"x-api-key": "k", "x-haltdog-agent": "support-bot"}
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())
        assert r.status_code == 403  # no reply set yet
        aid = await _agent_id(app, client)
        await client.put(f"/api/v1/agents/{aid}/config", json={"customer_reply": SORRY})
        r = await client.post("/anthropic/v1/messages", headers={**hdr, "x-haltdog-session": "c2"},
                              json=anthropic_body([{"role": "user", "content": "other"}]))
        assert r.status_code == 200 and r.json()["content"][0]["text"] == SORRY
        assert r.headers["x-haltdog-blocked"]


async def test_customer_reply_validation(tmp_path):
    async with running_app(tmp_path) as (app, client):
        await app.state.wd.repo.upsert_actor("a1", "bot")
        r = await client.put("/api/v1/agents/a1/config", json={"customer_reply": "x" * (MAX_CHARS + 1)})
        assert r.status_code == 400
        r = await client.put("/api/v1/agents/a1/config", json={"customer_reply": "   "})
        assert r.status_code == 200 and "customer_reply" not in r.json()["config"]


async def test_a_broken_reply_never_lets_the_call_through(tmp_path, monkeypatch):
    import haltdog.proxy.forward as fw

    def boom(*a, **k):
        raise RuntimeError("bug in a reply builder")
    monkeypatch.setattr(fw, "customer_reply", boom)
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "hello"}])))
    hdr = {"x-api-key": "k", "x-haltdog-agent": "support-bot", "x-haltdog-session": "chat-9"}
    async with running_app(tmp_path, up) as (app, client):
        await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())
        aid = await _agent_id(app, client)
        await client.put(f"/api/v1/agents/{aid}/config", json={"customer_reply": SORRY})
        await app.state.wd.pause_session("chat-9", "dashboard")
        calls = len(up.requests)
        r = await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())
        assert r.status_code == 403 and len(up.requests) == calls


async def test_unknown_agent_is_a_404_not_a_silent_ok(tmp_path):
    """A typo in a script must not look like it worked: the change would only live in memory."""
    async with running_app(tmp_path) as (app, client):
        for method, path, body in (("PUT", "config", {"customer_reply": "hi"}), ("POST", "pause", {}), ("POST", "resume", {})):
            r = await client.request(method, f"/api/v1/agents/no-such-bot/{path}", json=body)
            assert r.status_code == 404 and "has connected yet" in r.json()["detail"]
        assert "no-such-bot" not in app.state.wd.actor_cfg and "no-such-bot" not in app.state.wd.paused_actors
