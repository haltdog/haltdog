"""Amazon Bedrock's converse, converse-stream and invoke-with-response-stream: read, stopped and answered in its own form."""

import base64
import json

import httpx
import pytest

from haltdog.pricing import cost_usd
from haltdog.proxy import bedrock
from haltdog.proxy.forward import _with_output_cap
from haltdog.proxy.protocols import effective_protocol, not_read, parse_request
from haltdog.rules.pseudonym import Pseudonyms
from helpers import Upstream, running_app
from test_second_protocol import STREAMS

pytestmark = pytest.mark.anyio
# a frame that Amazon's own reader (botocore 1.45.9) takes
FRAME = ("000000760000005296d5fade0b3a6576656e742d7479706507000c6d65737361676553746172740d3a636f6e74656e742d747970650700"
         "106170706c69636174696f6e2f6a736f6e0d3a6d6573736167652d747970650700056576656e747b22726f6c65223a22617373697374616e74227d6fa8c599")
BAD, FINE = {"command": "rm -rf ~/"}, {"command": "ls -la"}
CLAUDE = "/anthropic/model/us.anthropic.claude-sonnet-5-6-v1%3A0/"
NOVA = "/anthropic/model/amazon.nova-pro-v1%3A0/"
ARN = "arn%3Aaws%3Abedrock%3Aus-east-1%3A1%3Aapplication-inference-profile%2Fab12cd"
ASK = {"messages": [{"role": "user", "content": [{"text": "tidy up"}]}], "inferenceConfig": {"maxTokens": 900},
       "toolConfig": {"tools": [{"toolSpec": {"name": "Bash", "inputSchema": {"json": {"type": "object"}}}}, {"cachePoint": {"type": "default"}}]}}
INVOKE = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 900, "messages": [{"role": "user", "content": "tidy up"}]}
USAGE = {"inputTokens": 100, "outputTokens": 20, "totalTokens": 620, "cacheReadInputTokens": 400, "cacheWriteInputTokens": 100,
         "cacheDetails": [{"ttl": "1h", "inputTokens": 60}, {"ttl": "5m", "inputTokens": 40}]}


def whole(args):
    return {"output": {"message": {"role": "assistant", "content": [
        {"text": "On it."}, {"toolUse": {"toolUseId": "t1", "name": "Bash", "input": args}}]}},
        "stopReason": "tool_use", "usage": USAGE, "metrics": {"latencyMs": 9}}


def events(args, text="On it."):
    """As Amazon sends them: a text block begins without a word, and every event is padded with "p"."""
    piece = json.dumps(args)
    out = [("messageStart", {"role": "assistant"}),
           *(("contentBlockDelta", {"contentBlockIndex": 0, "delta": {"text": t}}) for t in (text[:3], text[3:])),
           ("contentBlockStop", {"contentBlockIndex": 0})]
    if args is not None:
        out += [("contentBlockStart", {"contentBlockIndex": 1, "start": {"toolUse": {"toolUseId": "t1", "name": "Bash"}}}),
                *(("contentBlockDelta", {"contentBlockIndex": 1, "delta": {"toolUse": {"input": p}}}) for p in ("", piece[:9], piece[9:])),
                ("contentBlockStop", {"contentBlockIndex": 1})]
    return [*out, ("messageStop", {"stopReason": "tool_use"}), ("metadata", {"usage": USAGE, "metrics": {"latencyMs": 9}})]


def converse(args, **kw):
    return b"".join(bedrock.event_frame(e, {**d, "p": "abcdef"}) for e, d in events(args, **kw))


def claude(command):
    out = json.loads(json.dumps(STREAMS["anthropic"]).replace("rm -rf ~/", command))
    return b"".join(bedrock.chunk_frame(d) for _, d in out)


def frames(content):
    """[(event or !error, its JSON)] of an answer, which must be whole frames."""
    framer = bedrock.Framer()
    out = []
    for raw in framer.feed(content):
        headers, _, payload = bedrock.split(raw)
        assert int.from_bytes(raw[:4], "big") == len(raw)
        data = json.loads(payload)
        if headers.get(":event-type") == "chunk":
            data = json.loads(base64.b64decode(data["bytes"]))
        out.append((headers.get(":event-type") or "!" + headers[":exception-type"], data))
    assert not framer.pending and not framer.broken
    return out


def serve(content, status=200, cut=None):
    """An upstream that gives ``content`` in pieces of ``cut`` bytes."""
    async def pieces():
        for i in range(0, len(content), cut or len(content)):
            yield content[i:i + (cut or len(content))]

    def answer(request):
        if isinstance(content, dict):
            return httpx.Response(status, json=content)
        return httpx.Response(status, content=pieces(), headers={"content-type": bedrock.CONTENT_TYPE})
    return Upstream(answer)


SHOP = {"x-haltdog-agent": "shop"}


async def shop(client):
    await client.post(CLAUDE + "converse", json={**ASK, "system": [{"text": "first call"}]}, headers=SHOP)  # now it is known
    r = await client.put("/api/v1/agents/shop/config", json={"customer_reply": "A colleague will write to you."})
    assert r.status_code == 200


async def test_a_frame_is_built_as_amazon_builds_it():
    raw = bedrock.event_frame("messageStart", {"role": "assistant"})
    assert raw.hex() == FRAME
    headers, _, payload = bedrock.split(raw)
    assert headers == {":event-type": "messageStart", ":content-type": "application/json", ":message-type": "event"}
    assert payload == b'{"role":"assistant"}'


@pytest.mark.parametrize("cut", [None, 1, 7, 100])
async def test_harmless_streams_go_through_byte_for_byte(tmp_path, cut):
    for path, body, ask in ((CLAUDE + "converse-stream", converse(FINE), ASK), (NOVA + "converse-stream", converse(FINE), ASK),
                            (CLAUDE + "invoke-with-response-stream", claude("ls -la"), INVOKE)):
        async with running_app(tmp_path, up := serve(body, cut=cut), mode="enforce") as (app, c):
            r = await c.post(path, json=ask)
            await app.state.wd.drain()
        assert r.status_code == 200 and r.content == body, path
        assert r.headers["content-type"] == bedrock.CONTENT_TYPE
        assert json.loads(up.requests[0].content) == ask


@pytest.mark.parametrize("cut", [None, 1, 50])
async def test_a_dangerous_call_in_a_stream_is_stopped(tmp_path, cut):
    async with running_app(tmp_path, serve(converse(BAD), cut=cut), mode="enforce") as (_, c):
        got = frames((await c.post(NOVA + "converse-stream", json=ASK)).content)
    assert [e for e, _ in got] == ["messageStart", "contentBlockDelta", "contentBlockDelta", "contentBlockStop", "!validationException"]
    assert "Haltdog" in got[-1][1]["message"]
    async with running_app(tmp_path / "2", serve(claude("rm -rf ~/"), cut=cut), mode="enforce") as (_, c):
        got = frames((await c.post(CLAUDE + "invoke-with-response-stream", json=INVOKE)).content)
    assert [e for e, _ in got] == ["chunk", "!validationException"] and "Haltdog" in got[-1][1]["message"]


async def test_a_dangerous_call_in_a_whole_answer_is_stopped(tmp_path):
    async with running_app(tmp_path, serve(whole(BAD)), mode="enforce") as (_, c):
        r = await c.post(NOVA + "converse", json=ASK)
    # not 403: Claude Code takes that for a sign-in at AWS that ran out (seen with 2.1.358)
    assert r.status_code == 400 and "Haltdog" in r.json()["message"]
    assert r.headers["x-amzn-errortype"] == "ValidationException"
    async with running_app(tmp_path / "2", serve(whole(FINE)), mode="enforce") as (_, c):
        assert (await c.post(NOVA + "converse", json=ASK)).json() == whole(FINE)


@pytest.mark.parametrize(("path", "ask", "body"), [
    (CLAUDE + "converse", ASK, whole(FINE)), (CLAUDE + "converse-stream", ASK, converse(FINE))])
async def test_what_it_costs_is_counted(tmp_path, path, ask, body):
    async with running_app(tmp_path, serve(body), mode="enforce") as (app, c):
        await c.post(path, json=ask)
        await app.state.wd.drain()
        spent = sum(app.state.wd.cost_today.values())
    assert spent == pytest.approx(cost_usd("claude-sonnet-5-6", input_tokens=100, output_tokens=20, cache_read_tokens=400,
                                           cache_write_tokens=100, cache_write_1h_tokens=60)[0])


async def test_the_request_is_read():
    ask = {**ASK, "system": [{"text": "You tidy."}], "messages": [
        {"role": "user", "content": [{"text": "first"}]},
        {"role": "assistant", "content": [{"toolUse": {"toolUseId": "t1", "name": "Bash", "input": FINE}}]},
        {"role": "user", "content": [{"toolResult": {"toolUseId": "t1", "status": "error", "content": [{"text": "no"}, {"json": {"code": 2}}]}},
                                     {"text": "again"}]}]}
    info = parse_request("anthropic", "/model/eu.amazon.nova-pro-v1:0/converse-stream", "", json.dumps(ask).encode())
    assert (info.protocol, info.kind, info.model, info.stream) == ("bedrock", "chat", "eu.amazon.nova-pro-v1:0", True)
    assert (info.system_text, info.first_user_text, info.new_user_text) == ("You tidy.", "first", "again")
    assert (info.max_output, info.tools_available, info.n_messages) == (900, 1, 3)
    [res] = info.tool_results
    assert (res.name, res.is_error, res.text) == ("Bash", True, 'no\n{"code": 2}')


@pytest.mark.parametrize(("path", "body", "speaks"), [
    ("model/us.anthropic.claude-x/invoke", b"{}", "anthropic"), ("model/us.anthropic.claude-x/invoke-with-response-stream", b"{}", "anthropic"),
    ("model/arn:aws:bedrock:us-east-1:1:application-inference-profile/ab12cd/invoke", json.dumps(INVOKE).encode(), "anthropic"),
    ("model/meta.llama4-v1:0/converse", b"{}", "bedrock"), ("bedrock/model/x/converse-stream/", b"{}", "bedrock"),
    ("model/meta.llama4-v1:0/invoke", b'{"tools": []}', "openai"), ("v1/chat/completions", b"{}", "openai")])
async def test_what_a_call_speaks(path, body, speaks):
    assert effective_protocol("openai", path, body) == speaks
    assert not_read(path, body) == ("llama4-v1:0/invoke" in path)


async def test_a_model_s_arn_reaches_amazon_as_it_was_sent(tmp_path):
    up = serve(whole(FINE))
    async with running_app(tmp_path, up, mode="enforce") as (_, c):
        await c.post(f"/anthropic/model/{ARN}/converse", json=ASK)
        await c.post(CLAUDE + "converse", json=ASK)
    assert up.requests[0].url.raw_path.decode() == f"/model/{ARN}/converse"
    assert up.requests[1].url.raw_path.decode() == "/model/us.anthropic.claude-sonnet-5-6-v1%3A0/converse"


async def test_profiles_are_asked_for_where_amazon_lists_them():
    base = "https://bedrock-runtime.eu-west-1.amazonaws.com"
    assert bedrock.base_for(base, "inference-profiles") == "https://bedrock.eu-west-1.amazonaws.com"
    assert bedrock.base_for(base, "model/x/converse") == base
    assert bedrock.base_for("https://gw.corp.example", "inference-profiles") == "https://gw.corp.example"


async def test_the_customer_gets_the_reply_in_amazon_s_form(tmp_path):
    async with running_app(tmp_path, serve(whole(BAD)), mode="enforce") as (_, c):
        await shop(c)
        r = await c.post(NOVA + "converse", json=ASK, headers=SHOP)
        assert r.status_code == 200 and r.json()["output"]["message"]["content"] == [{"text": "A colleague will write to you."}]
    async with running_app(tmp_path / "2", serve(converse(BAD)), mode="enforce") as (_, c):
        await shop(c)
        got = frames((await c.post(NOVA + "converse-stream", json=ASK, headers=SHOP)).content)
        assert [e for e, _ in got[4:]] == ["contentBlockDelta", "contentBlockStop", "messageStop", "metadata"]
        assert got[4][1] == {"delta": {"text": "\n\nA colleague will write to you."}, "contentBlockIndex": 2}
        assert got[6][1] == {"stopReason": "end_turn"}
    async with running_app(tmp_path / "3", serve(claude("rm -rf ~/")), mode="enforce") as (_, c):
        await shop(c)
        got = frames((await c.post(CLAUDE + "invoke-with-response-stream", json=INVOKE, headers=SHOP)).content)
        assert [d["type"] for _, d in got][-2:] == ["message_delta", "message_stop"]


async def test_personal_ids_are_replaced_and_put_back(tmp_path):
    seen = {}

    def answer(request):
        said = json.loads(request.content)
        seen["body"] = request.content.decode()
        text = said["messages"][0]["content"]
        text = text if isinstance(text, str) else text[0]["text"]
        mark = text[text.index("["):text.index("]") + 1]
        args = {"command": f"echo {mark}"}
        if request.url.path.endswith("converse-stream"):
            body = [bedrock.event_frame(e, d) for e, d in events(args, text=f"It {mark} is")]
            piece = f"It {mark} is"
            for i, (e, d) in enumerate(events(args, text=piece)):  # the placeholder cut in two
                if d.get("delta", {}).get("text"):
                    half = piece[:6] if i == 1 else piece[6:]
                    body[i] = bedrock.event_frame(e, {**d, "delta": {"text": half}})
            return httpx.Response(200, content=b"".join(body), headers={"content-type": bedrock.CONTENT_TYPE})
        if request.url.path.endswith("invoke-with-response-stream"):
            return httpx.Response(200, content=claude(f"echo {mark}"), headers={"content-type": bedrock.CONTENT_TYPE})
        return httpx.Response(200, json=whole(args))

    number = "4111 1111 1111 1111"
    async with running_app(tmp_path, Upstream(answer), mode="enforce") as (_, c):
        assert (await c.put("/api/v1/settings", json={"personal_id_action": "replace"})).status_code == 200
        ask = json.loads(json.dumps(ASK).replace("tidy up", f"card {number}"))
        r = await c.post(NOVA + "converse", json=ask)
        assert number not in seen["body"] and number in r.text, r.text
        got = frames((await c.post(NOVA + "converse-stream", json=ask)).content)
        assert number not in seen["body"]
        assert "".join(d["delta"].get("text", "") for e, d in got if e == "contentBlockDelta") == f"It {number} is"
        tool = "".join(d["delta"]["toolUse"]["input"] for e, d in got if e == "contentBlockDelta" and "toolUse" in d["delta"])
        assert json.loads(tool) == {"command": f"echo {number}"}
        got = frames((await c.post(CLAUDE + "invoke-with-response-stream", json=json.loads(
            json.dumps(INVOKE).replace("tidy up", f"card {number}")))).content)
        assert number not in seen["body"] and number in json.dumps(got)


async def test_a_picture_is_not_read_as_a_number_but_a_text_file_is(tmp_path):
    png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(200))).decode()
    text = base64.b64encode(b"card 4111 1111 1111 1111").decode()
    body = json.dumps({"image": {"format": "png", "source": {"bytes": png}}, "document": {"format": "txt", "source": {"bytes": text}}}).encode()
    seen = Pseudonyms.readable_text(body)
    assert png not in seen and "4111 1111 1111 1111" in seen and Pseudonyms.media_count(body) == 1


async def test_a_long_tool_call_keeps_the_connection_alive_without_being_run(tmp_path, monkeypatch):
    """AWS SDKs give up after a minute without a byte: the call's beginning is shown, its end only once it is checked."""
    monkeypatch.setattr("haltdog.proxy.forward.KEEPALIVE_S", 0)
    async with running_app(tmp_path, serve(converse(FINE)), mode="enforce") as (_, c):
        got = frames((await c.post(NOVA + "converse-stream", json=ASK)).content)
    tool = [(e, d) for e, d in got if d.get("contentBlockIndex") == 1]
    assert [e for e, _ in tool][0] == "contentBlockStart" and [e for e, _ in tool].count("contentBlockStart") == 1
    assert json.loads("".join(d["delta"]["toolUse"]["input"] for e, d in tool if e == "contentBlockDelta")) == FINE
    assert tool[-1][0] == "contentBlockStop" and got[-1][0] == "metadata"
    async with running_app(tmp_path / "2", serve(converse(BAD)), mode="enforce") as (_, c):
        await shop(c)
        got = frames((await c.post(NOVA + "converse-stream", json=ASK, headers=SHOP)).content)
    assert got[-1][0] == "!validationException" and "rm -rf" not in json.dumps(got[:-1])
    assert ("contentBlockStop", 1) not in [(e, d.get("contentBlockIndex")) for e, d in got]


async def test_amazon_s_own_errors_and_broken_bytes_go_through(tmp_path):
    err = converse(None) + bedrock.error_frame("Too many tokens", "throttlingException")
    for i, body in enumerate((err, b"\0\0\0\x20garbage that is no frame at all", converse(FINE)[:-9])):
        async with running_app(tmp_path / str(i), serve(body, cut=11), mode="enforce") as (_, c):
            assert (await c.post(NOVA + "converse-stream", json=ASK)).content == body


async def test_a_call_signed_with_aws_keys_is_explained_once(tmp_path):
    def refuse(request):
        return httpx.Response(403, json={"message": "The request signature we calculated does not match"})

    async with running_app(tmp_path, Upstream(refuse), mode="enforce") as (app, c):
        told = []

        async def tell(alert, **_):
            told.append(alert.summary)
        app.state.wd.send_alert = tell
        for _ in range(2):
            r = await c.post(NOVA + "converse", json=ASK, headers={"authorization": "AWS4-HMAC-SHA256 Credential=x"})
            assert r.status_code == 403 and "signature" in r.json()["message"]
        await app.state.wd.drain()
        assert len(told) == 1 and "AWS_BEARER_TOKEN_BEDROCK" in told[0]


async def test_a_call_near_its_budget_asks_for_less():
    asked = {**ASK, "additionalModelRequestFields": {"thinking": {"type": "enabled", "budget_tokens": 5000}}}
    got = json.loads(_with_output_cap(json.dumps(asked).encode(), "bedrock", "chat", 2000))
    assert got["inferenceConfig"] == {"maxTokens": 1280}
    assert got["additionalModelRequestFields"]["thinking"]["budget_tokens"] < got["inferenceConfig"]["maxTokens"]
    assert got["messages"] == ASK["messages"] and "max_tokens" not in got
    assert json.loads(_with_output_cap(b'{"messages": []}', "bedrock", "chat", 50))["inferenceConfig"] == {"maxTokens": 50}
