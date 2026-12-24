"""X09 "replace" (patch #12, reversible pseudonymisation): with personal-ID protection on and "replace" chosen,
each tax file, Medicare, card, IBAN, HKID, UK NI or labelled bank number goes to the model as a placeholder
such as [TFN_1], and the real value is put back in the answer, also when a placeholder is cut between two
pieces of a stream. The table lives in memory only. Off unless a person chooses it; "refuse" stays the default."""

import json

import httpx
import pytest

from haltdog.rules.pseudonym import Pseudonyms, StreamRestorer, Tables
from helpers import Upstream, anthropic_body, anthropic_json, running_app, sse

pytestmark = pytest.mark.anyio

TFN = "123 456 782"
CARD = "4111 1111 1111 1111"


def test_identifiers_become_stable_placeholders_and_come_back():
    t = Pseudonyms()
    out = t.replace_text(f"TFN {TFN}, card {CARD}, again TFN 123456782.")
    assert out == "TFN [TFN_1], card [CARD_1], again TFN [TFN_1]."
    assert Pseudonyms().replace_text("order 123456782 shipped") == "order 123456782 shipped"  # no label: not a TFN
    assert t.restore_text("Lodged for [TFN_1]; charged [CARD_1]; [TFN_9] unknown") == \
        f"Lodged for {TFN}; charged {CARD}; [TFN_9] unknown"
    bank = t.replace_text("BSB: 062-000 account number 12345678 at the bank")
    assert bank == "BSB: [BSB_1] account number [ACCOUNT_1] at the bank"  # labels stay readable


def test_a_known_value_is_replaced_wherever_it_comes_back():
    """The agent sends back the answers and tool calls that carried the real value, often without a label."""
    t = Pseudonyms()
    t.replace_text(f"TFN {TFN}")
    body = {"messages": [
        {"role": "user", "content": f"Lodge for TFN {TFN}"},
        {"role": "assistant", "content": [{"type": "text", "text": "Lodged for 123456782."},
                                          {"type": "tool_use", "id": "t1", "name": "lodge",
                                           "input": {"tfn": "123-456-782", "ref": "A123456782B"}}]}]}
    new = t.rewrite_request(json.dumps(body).encode())
    assert b"782" not in new.replace(b"A123456782B", b"")  # a longer word that holds the digits is not the number
    msgs = json.loads(new)["messages"]
    assert msgs[1]["content"][0]["text"] == "Lodged for [TFN_1]."
    assert msgs[1]["content"][1]["input"] == {"tfn": "[TFN_1]", "ref": "A123456782B"}


def test_files_and_images_are_never_rewritten():
    t = Pseudonyms()
    blob = "iVBORw0KGgo" + "4111111111111111" * 40
    url = "data:image/png;base64," + blob
    body = json.dumps({"messages": [{"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": blob}}, {"type": "text", "text": f"TFN {TFN}"},
        {"type": "image_url", "image_url": {"url": url}}]}]})
    new = json.loads(t.rewrite_request(body.encode()))
    parts = new["messages"][0]["content"]
    assert parts[0]["source"]["data"] == blob and parts[1]["text"] == "TFN [TFN_1]"
    assert parts[2]["image_url"]["url"] == url


def test_tables_are_per_task_and_forgotten():
    tables = Tables(size=2)
    a = tables.for_task("a")
    a.replace_text(f"TFN {TFN}")
    assert tables.for_task("a") is a
    tables.for_task("b"), tables.for_task("c")
    assert tables.for_task("a") is not a  # pushed out by newer tasks


def _restored(t, events, protocol="anthropic"):
    r = StreamRestorer(t, protocol)
    out = []
    for ev, data in events:
        out += r.restore_event(ev, json.loads(json.dumps(data)))
    return out + r.flush()


def _anthropic_text(out):
    return "".join(d["delta"].get("text", "") for _, d in out if d.get("type") == "content_block_delta")


def test_a_placeholder_cut_between_stream_pieces_is_restored():
    t = Pseudonyms()
    t.replace_text(f"TFN {TFN}")
    pieces = ["Your TFN is [", "TF", "N_1", "] and ", "that is [all]."]
    events = [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                       "delta": {"type": "text_delta", "text": p}}) for p in pieces]
    events.append(("content_block_stop", {"type": "content_block_stop", "index": 0}))
    out = _restored(t, events)
    assert _anthropic_text(out) == f"Your TFN is {TFN} and that is [all]."
    assert out[-1][1]["type"] == "content_block_stop"


def test_text_held_at_the_end_of_a_block_is_sent_before_the_block_ends():
    t = Pseudonyms()
    t.replace_text(f"TFN {TFN}")
    events = [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                       "delta": {"type": "text_delta", "text": "see [TF"}}),
              ("content_block_stop", {"type": "content_block_stop", "index": 0})]
    out = _restored(t, events)
    assert _anthropic_text(out) == "see [TF"  # never completed: sent as it was, nothing lost
    assert [d["type"] for _, d in out] == ["content_block_delta", "content_block_delta", "content_block_stop"]


def test_openai_tool_arguments_get_the_real_value():
    t = Pseudonyms()
    t.replace_text(f"TFN {TFN}")
    chunk = lambda delta, finish=None: (None, {"id": "c1", "object": "chat.completion.chunk",  # noqa: E731
                                               "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    events = [chunk({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                                     "function": {"name": "lodge", "arguments": '{"tfn": "[TFN'}}]}),
              chunk({"tool_calls": [{"index": 0, "function": {"arguments": '_1]"}'}}]}),
              chunk({}, "tool_calls")]
    out = _restored(t, events, "openai")
    args = "".join(tc["function"]["arguments"] for _, d in out for c in d["choices"]
                   for tc in c["delta"].get("tool_calls", []))
    assert json.loads(args) == {"tfn": TFN}


def _hdr(session="t-1"):
    return {"x-api-key": "k", "x-haltdog-agent": "bookkeeper", "x-haltdog-session": session}


async def _replace_on(client):
    assert (await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "enforce"})).status_code == 200
    r = await client.put("/api/v1/agents/bookkeeper/config", json={"personal_id_action": "replace"})
    assert r.status_code == 200, r.text


async def test_the_model_sees_placeholders_and_the_agent_gets_real_values(tmp_path):
    def answer(request):
        assert TFN.encode() not in request.content
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Lodged the return for [TFN_1]."}]))

    up = Upstream(answer)
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body())  # the agent appears
        await _replace_on(client)
        r = await client.post("/anthropic/v1/messages", headers=_hdr(),
                              json=anthropic_body([{"role": "user", "content": f"Lodge for TFN {TFN}"}]))
        assert r.status_code == 200, r.text
        assert r.json()["content"][0]["text"] == f"Lodged the return for {TFN}."
        assert len(up.requests) == 2
        # the next turn carries the real value back in the history; the task goes on, the model still sees [TFN_1]
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body([
            {"role": "user", "content": f"Lodge for TFN {TFN}"},
            {"role": "assistant", "content": f"Lodged the return for {TFN}."},
            {"role": "user", "content": "Thanks. Which TFN did you use?"}]))
        assert r.status_code == 200, r.text
        assert TFN.encode() not in up.requests[-1].content and b"123456782" not in up.requests[-1].content
        await app.state.wd.drain()
        for f in tmp_path.rglob("*"):  # nothing on disk holds the number: the table lives in memory only
            if f.is_file():
                data = f.read_bytes()
                assert TFN.encode() not in data and b"123456782" not in data, f
        # invalid choice is refused
        bad = await client.put("/api/v1/agents/bookkeeper/config", json={"personal_id_action": "hide"})
        assert bad.status_code == 400


async def test_a_streamed_answer_is_restored(tmp_path):
    pieces = ["Card [CA", "RD_1] charged; TFN [", "TFN_1", "]."]

    def answer(request):
        sent = json.dumps(json.loads(request.content))
        assert CARD not in sent and TFN not in sent
        events = [("message_start", {"type": "message_start", "message": {
            "id": "m", "type": "message", "role": "assistant", "model": "claude-sonnet-5-6", "content": [],
            "usage": {"input_tokens": 5, "output_tokens": 0}}}),
            ("content_block_start", {"type": "content_block_start", "index": 0,
                                     "content_block": {"type": "text", "text": ""}})]
        events += [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                            "delta": {"type": "text_delta", "text": p}}) for p in pieces]
        events += [("content_block_stop", {"type": "content_block_stop", "index": 0}),
                   ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                      "usage": {"output_tokens": 9}}),
                   ("message_stop", {"type": "message_stop"})]
        return httpx.Response(200, content=sse(events), headers={"content-type": "text/event-stream"})

    up = Upstream(answer)
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body())
        up.handler = answer
        await _replace_on(client)
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body(
            [{"role": "user", "content": f"Charge card {CARD} and lodge TFN {TFN}"}], stream=True))
        text = ""
        for block in r.text.split("\n\n"):
            for line in block.splitlines():
                if line.startswith("data:"):
                    data = json.loads(line[5:])
                    if data.get("type") == "content_block_delta":
                        text += data["delta"]["text"]
        assert text == f"Card {CARD} charged; TFN {TFN}."


async def test_refuse_stays_the_default(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        assert (await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "enforce"})).status_code == 200
        r = await client.post("/anthropic/v1/messages", headers=_hdr(),
                              json=anthropic_body([{"role": "user", "content": f"TFN {TFN}"}]))
        assert "kept this request from the model" in r.text and len(up.requests) == 0


def _split(text, n=4):
    """The answer cut into pieces at awkward places, so placeholders straddle the cuts."""
    return [text[i:i + n] for i in range(0, len(text), n)]


ANSWER = "Lodged [TFN_1]; charged [CARD_1]."


def _openai_stream():
    chunks = [{"id": "c", "object": "chat.completion.chunk", "model": "gpt-5",
               "choices": [{"index": 0, "delta": {"content": p}, "finish_reason": None}]} for p in _split(ANSWER)]
    chunks.append({"id": "c", "object": "chat.completion.chunk", "model": "gpt-5",
                   "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
    return sse([(None, c) for c in chunks] + [(None, "[DONE]")]), "text/event-stream"


def _responses_stream():
    evs = [("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m", "output_index": 0,
                                           "content_index": 0, "delta": p}) for p in _split(ANSWER)]
    evs.append(("response.output_text.done", {"type": "response.output_text.done", "item_id": "m",
                                              "output_index": 0, "content_index": 0, "text": ANSWER}))
    evs.append(("response.completed", {"type": "response.completed", "response": {
        "id": "r", "status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": ANSWER}]}], "usage": {"input_tokens": 5, "output_tokens": 9}}}))
    return sse(evs), "text/event-stream"


def _gemini_stream():
    evs = [(None, {"candidates": [{"content": {"role": "model", "parts": [{"text": p}]}}]}) for p in _split(ANSWER)]
    evs.append((None, {"candidates": [{"content": {"role": "model", "parts": [{"text": ""}]}, "finishReason": "STOP"}],
                       "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 9}}))
    return sse(evs), "text/event-stream"


def _ollama_stream():
    lines = [{"model": "qwen", "message": {"role": "assistant", "content": p}, "done": False} for p in _split(ANSWER)]
    lines.append({"model": "qwen", "message": {"role": "assistant", "content": ""}, "done": True,
                  "prompt_eval_count": 5, "eval_count": 9})
    return "".join(json.dumps(x) + "\n" for x in lines).encode(), "application/x-ndjson"


STREAMS = [
    ("openai", "/openai/v1/chat/completions", "chat", {"model": "gpt-5", "stream": True, "messages": []}, _openai_stream),
    ("openai", "/openai/v1/responses", "responses", {"model": "gpt-5", "stream": True, "input": []}, _responses_stream),
    ("gemini", "/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse", "gemini", {"contents": []},
     _gemini_stream),
    ("ollama", "/ollama/api/chat", "chat", {"model": "qwen", "stream": True, "messages": []}, _ollama_stream),
]


def _with_text(protocol, kind, body, text):
    body = json.loads(json.dumps(body))
    if kind == "responses":
        body["input"] = [{"role": "user", "content": text}]
    elif protocol == "gemini":
        body["contents"] = [{"role": "user", "parts": [{"text": text}]}]
    else:
        body["messages"] = [{"role": "user", "content": text}]
    return body


@pytest.mark.parametrize("protocol,path,kind,body,stream", STREAMS, ids=[s[0] + "-" + s[2] for s in STREAMS])
async def test_every_protocol_streams_back_the_real_values(tmp_path, protocol, path, kind, body, stream):
    from test_customer_reply import _read_back

    def answer(request):
        assert TFN.encode() not in request.content and b"4111" not in request.content
        content, media = stream()
        return httpx.Response(200, content=content, headers={"content-type": media})

    up = Upstream(answer)
    hdr = {"authorization": "Bearer k", "x-goog-api-key": "k", "x-haltdog-agent": "bookkeeper",
           "x-haltdog-session": "s-" + protocol + kind}
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        r = await client.post(path, headers=hdr, json=_with_text(protocol, kind, body, "hello"))
        assert r.status_code == 200, r.text
        await _replace_on(client)
        r = await client.post(path, headers=hdr, json=_with_text(
            protocol, kind, body, f"Lodge TFN {TFN} and charge card {CARD}"))
        assert r.status_code == 200, r.text
        media = r.headers["content-type"].split(";")[0]
        acc = _read_back(protocol, kind, r.content, media)
        assert acc.text.endswith(f"Lodged {TFN}; charged {CARD}.")
        assert "[TFN_" not in r.text and "[CARD_" not in r.text


async def test_an_identifier_it_cannot_replace_is_refused(tmp_path):
    """Names in a body (JSON keys) are never rewritten: a number there is refused, as without "replace"."""
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body())
        await _replace_on(client)
        long_line = "TFN:123456782;" + "x" * 500  # long text without spaces is still text, not a file
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body(
            [{"role": "user", "content": [{"type": "text", "text": long_line}]}]))
        assert r.status_code == 200 and b"123456782" not in up.requests[-1].content
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body(
            [{"role": "user", "content": "see metadata"}], metadata={"TFN 123 456 782": "client"}))
        assert r.status_code == 403 and "could not replace" in r.json()["error"]["message"]
        assert len(up.requests) == 2
        assert app.state.wd.stats["personal_data_blocked"] == 1


async def test_a_number_whose_label_is_in_another_field_is_replaced_too(tmp_path):
    """Structured tool input keeps the label and the number apart; the model would still read them together."""
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body())
        await _replace_on(client)
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body([
            {"role": "user", "content": "file it"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "form",
                                               "input": {"field": "TFN", "value": "123456782"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "saved"}]}]))
        assert r.status_code == 200, r.text
        sent = json.loads(up.requests[-1].content)
        assert sent["messages"][1]["content"][0]["input"]["value"].startswith("[TFN_")


def test_long_strings_are_rewritten_once_while_the_table_stays_the_same():
    t = Pseudonyms()
    long_text = f"TFN {TFN}. " + "Ledger line. " * 40
    first = t.replace_text(long_text)
    assert t.replace_text(long_text) == first and len(t._done) == 1
    t.replace_text(f"card {CARD}")  # the table grew: the remembered text is checked again
    assert t.replace_text(long_text) == first


async def test_replaced_and_restored_even_when_the_rest_of_the_gate_fails(tmp_path, monkeypatch):
    def answer(request):
        assert TFN.encode() not in request.content
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Done for [TFN_1]."}]))

    up = Upstream(answer)
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body())
        await _replace_on(client)
        wd = app.state.wd

        async def broken_gate(ctx):
            raise RuntimeError("database down")
        monkeypatch.setattr(wd, "gate", broken_gate)
        r = await client.post("/anthropic/v1/messages", headers=_hdr(),
                              json=anthropic_body([{"role": "user", "content": f"TFN {TFN}"}]))
        assert r.status_code == 200 and r.json()["content"][0]["text"] == f"Done for {TFN}."
        assert wd.stats["fail_open"] == 1 and wd.stats["personal_data_replaced"] == 1
