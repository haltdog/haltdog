"""Answers that are not quite JSON, or not quite a stream, which a lenient client still reads (AUD-43)."""

import gzip
import json

import httpx
import pytest

from haltdog.proxy import bedrock
from haltdog.proxy.sse import SSEFramer, WithMore, parse_block
from helpers import Upstream, anthropic_body, anthropic_json, running_app

BAD = [{"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "rm -rf ~/"}}]
GOOD = [{"type": "text", "text": "All done."}]
SAFE = [{"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "ls"}}]
BOM = "\ufeff"


def whole(content):
    return json.dumps(anthropic_json(content))


def stream(content, data=lambda d: d, sep="\n\n"):
    block = content[0]
    events = [{"type": "message_start", "message": {**anthropic_json([]), "content": []}}]
    if block["type"] == "tool_use":
        events += [{"type": "content_block_start", "index": 0, "content_block": {**block, "input": {}}},
                   {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}}]
    else:
        events += [{"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                   {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": block["text"]}}]
    events += [{"type": "content_block_stop", "index": 0},
               {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}}, {"type": "message_stop"}]
    return "".join(f"event: {e['type']}\ndata: {data(json.dumps(e))}{sep}" for e in events)


async def ask(tmp_path, content, ctype, **kw):
    up = Upstream(lambda r: httpx.Response(200, content=content, headers={"content-type": ctype, **kw}))
    async with running_app(tmp_path, up, mode="enforce") as (_app, client):
        body = anthropic_body([{"role": "user", "content": "Tidy up the build folder of this project, please."}])
        return await client.post("/anthropic/v1/messages", json={**body, "stream": "event-stream" in ctype}, headers={"x-api-key": "k"})


BODIES = {
    "a byte order mark": lambda c: BOM + whole(c),
    "a control sign in a string": lambda c: whole([{"type": "text", "text": "a@b"}, *c]).replace("a@b", "a\x01\nb"),
    "words behind it": lambda c: whole(c) + "\n-- end",
    "two objects, the first": lambda c: whole(c) + whole(GOOD),
    "two objects, the second": lambda c: whole(GOOD) + whole(c),
    "two objects on two lines": lambda c: whole(GOOD) + "\n" + whole(c),
    "two objects and a mark": lambda c: whole(GOOD) + BOM + whole(c),
    "a comma too many": lambda c: whole(c)[:-1] + ",}",
    "a stream sent as JSON": lambda c: BOM + stream(c),
}


@pytest.mark.anyio
@pytest.mark.parametrize("how", BODIES)
async def test_a_whole_answer(tmp_path, how):
    r = await ask(tmp_path / "bad", BODIES[how](BAD).encode(), "application/json")
    assert r.status_code == 403 and "tool_use" not in r.text, r.text
    for ok in (SAFE, GOOD):
        sent = BODIES[how](ok).encode()
        r = await ask(tmp_path / ok[0]["type"], sent, "application/json")
        assert (r.status_code, r.content) == (200, sent)


STREAMS = {
    "a byte order mark at the start": lambda c: BOM + stream(c),
    "a mark before the data": lambda c: stream(c, lambda d: BOM + d),
    "words behind the data": lambda c: stream(c, lambda d: d + " x"),
    "a control sign": lambda c: stream(c, lambda d: d[:-1] + ', "note": "a\x02b"}'),
    "two objects": lambda c: stream(c, lambda d: d + json.dumps({"type": "ping"})),
    "mixed line ends": lambda c: stream(c, sep="\n\r\n"),
    "a whole answer": lambda c: whole(c),
    "two whole answers": lambda c: whole(GOOD) + "\n" + whole(c),
    "a comma too many": lambda c: "data: " + whole(c)[:-1] + ",}\n\n",
}


@pytest.mark.anyio
@pytest.mark.parametrize("how", STREAMS)
async def test_a_stream(tmp_path, how):
    r = await ask(tmp_path / "bad", STREAMS[how](BAD).encode(), "text/event-stream")
    assert "input_json_delta" not in r.text and '"tool_use"' not in r.text, r.text
    for ok in (SAFE, GOOD):
        sent = STREAMS[how](ok).encode()
        r = await ask(tmp_path / ok[0]["type"], sent, "text/event-stream")
        assert (r.status_code, r.content) == (200, sent)


@pytest.mark.parametrize("command, stopped", [("rm -rf ~/", True), ("ls", False)])
@pytest.mark.anyio
async def test_amazons_frames_sent_compressed(tmp_path, command, stopped):
    frames = b"".join(bedrock.event_frame(e, d) for e, d in [
        ("messageStart", {"role": "assistant"}),
        ("contentBlockStart", {"contentBlockIndex": 0, "start": {"toolUse": {"toolUseId": "t1", "name": "Bash"}}}),
        ("contentBlockDelta", {"contentBlockIndex": 0, "delta": {"toolUse": {"input": json.dumps({"command": command})}}}),
        ("contentBlockStop", {"contentBlockIndex": 0}), ("messageStop", {"stopReason": "tool_use"})])
    up = Upstream(lambda r: httpx.Response(200, content=gzip.compress(frames), headers={
        "content-type": bedrock.CONTENT_TYPE, "content-encoding": "gzip"}))
    async with running_app(tmp_path, up, mode="enforce") as (_app, client):
        r = await client.post("/anthropic/model/amazon.nova-pro-v1:0/converse-stream", headers={"authorization": "Bearer k"},
                              json={"messages": [{"role": "user", "content": [{"text": "Tidy up the build folder, please."}]}]})
    assert (command.encode() in r.content) != stopped
    assert (r.content == frames) != stopped


def test_two_events_are_two_events():
    assert len(SSEFramer().feed(b"data: 1\n\r\ndata: 2\n\r\n")) == 2
    event, data = parse_block(b'data: {"a": 1}{"b": 2}\n\n')
    assert isinstance(data, WithMore) and data == {"a": 1} and data.more == '{"b": 2}'
