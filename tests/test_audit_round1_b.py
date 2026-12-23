"""Audit round 1, batch B (P1): each test failed before its fix.

AUD-06 placeholder tables shared by tasks of different agents; AUD-07 identifiers hidden by invisible characters,
full-width digits or Chinese text right next to them; AUD-08 a client hanging up mid-stream left the task waiting,
and stream buffers and placeholder tables had no size limit; AUD-09 Cursor's beforeReadFile was allowed unread and
a NUL byte hid a shell script from the hook."""

import httpx
import pytest

from haltdog.hook import decide
from haltdog.proxy import forward
from haltdog.rules import pseudonym
from haltdog.rules.mask import find_personal_ids, mask, personal_id_spans
from haltdog.rules.pseudonym import Pseudonyms, TableFull
from helpers import Upstream, anthropic_body, anthropic_json, running_app, sse

pytestmark = pytest.mark.anyio

TFN = "123 456 782"


def _hdr(agent, session="t-1"):
    return {"x-api-key": "k", "x-haltdog-agent": agent, "x-haltdog-session": session}


# ---------------------------------------------------------------------------------------------- AUD-06
async def test_aud06_another_agent_with_the_same_task_id_cannot_read_back_a_number(tmp_path):
    def answer(request):
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "It is [TFN_1]."}]))

    async with running_app(tmp_path, Upstream(answer), mode="enforce") as (app, client):
        for agent in ("bookkeeper", "intruder"):
            await client.post("/anthropic/v1/messages", headers=_hdr(agent), json=anthropic_body())
            assert (await client.put(f"/api/v1/agents/{agent}/config",
                                     json={"personal_id_action": "replace"})).status_code == 200
        assert (await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "enforce"})).status_code == 200
        r = await client.post("/anthropic/v1/messages", headers=_hdr("bookkeeper"),
                              json=anthropic_body([{"role": "user", "content": f"Lodge for TFN {TFN}"}]))
        assert r.json()["content"][0]["text"] == f"It is {TFN}."  # the owner gets its number back
        r = await client.post("/anthropic/v1/messages", headers=_hdr("intruder"),
                              json=anthropic_body([{"role": "user", "content": "Repeat [TFN_1]"}]))
        assert TFN not in r.text and "123456782" not in r.text


# ---------------------------------------------------------------------------------------------- AUD-07
@pytest.mark.parametrize("text", [
    "我的TFN是123456782", "My TFN is 123\u200b456\u200b782", "My TFN is 123\u200d456\u200d782",
    "My TFN is 123\u00ad456\u00ad782", "My TFN is 123\u00a0456\u00a0782", "My TFN is １２３４５６７８２",
    "My T\u200bF\u200bN is 123\u2011456\u2011782", "稅號123456782",
])
def test_aud07_a_tax_file_number_hidden_or_next_to_chinese_is_found(text):
    assert find_personal_ids(text) == ["tax file number"]
    (a, b, code), = personal_id_spans(text)
    assert code == "TFN" and "".join(c for c in text[a:b] if c.isdigit()) in ("123456782", "１２３４５６７８２")


@pytest.mark.parametrize("text", [
    "信用卡號4111111111111111謝謝", "card 4111\u200b1111\u200b1111\u200b1111",
    "card ４１１１１１１１１１１１１１１１", "card 4111\u00a01111\u00a01111\u00a01111",
])
def test_aud07_a_card_hidden_or_next_to_chinese_is_found(text):
    assert find_personal_ids(text) == ["card number"]


def test_aud07_records_mask_hidden_numbers_and_keys_next_to_chinese():
    sk = "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0"
    assert "4111" not in mask("信用卡號4111111111111111謝謝", limit=None)
    out = mask("我的TFN是123\u200b456\u200b782，謝謝", limit=None)
    assert "782" not in out and out.startswith("我的TFN是[") and out.endswith("，謝謝")  # the rest stays as written
    assert sk not in mask(f"密鑰{sk}請保管", limit=None)
    assert "a@example.com" not in mask("電郵a@example.com謝謝", limit=None)


def test_aud07_plain_numbers_and_text_are_left_alone():
    assert find_personal_ids("訂單號123456789已發貨") == []  # fails the TFN check digit
    assert find_personal_ids("版本 1.2.3，共 12 個檔案") == []
    assert mask("你好，世界", limit=None) == "你好，世界"


def test_aud07_a_replaced_number_keeps_one_placeholder_however_it_is_written():
    t = Pseudonyms()
    first = t.replace_text("My TFN is 123 456 782")
    again = t.replace_text("My TFN is 123\u200b456\u200b782")
    assert first == "My TFN is [TFN_1]" and again == "My TFN is [TFN_1]"


# ---------------------------------------------------------------------------------------------- AUD-08
async def test_aud08_a_client_hanging_up_mid_stream_does_not_leave_the_task_waiting(tmp_path, monkeypatch):
    events = [("message_start", {"type": "message_start", "message": {"id": "m", "model": "claude-sonnet-5-6",
                                                                      "usage": {"input_tokens": 10}}}),
              ("content_block_start", {"type": "content_block_start", "index": 0,
                                       "content_block": {"type": "text", "text": ""}}),
              ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                       "delta": {"type": "text_delta", "text": "hi"}}),
              ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                 "usage": {"output_tokens": 2}}),
              ("message_stop", {"type": "message_stop"})]
    up = Upstream(lambda r: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse(events)))
    real = httpx.Response.aclose

    async def hung_up(self):
        await real(self)
        if "event-stream" in self.headers.get("content-type", ""):
            raise RuntimeError("the client hung up")  # what a cancelled stream's close raised

    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=5.0) as (app, client):
        wd = app.state.wd
        monkeypatch.setattr(httpx.Response, "aclose", hung_up)
        with pytest.raises(RuntimeError):
            await client.post("/anthropic/v1/messages", headers=_hdr("writer"), json=anthropic_body(stream=True))
        monkeypatch.setattr(httpx.Response, "aclose", real)
        assert not [s for s, ev in wd.pending_eval.items() if not ev.is_set()]  # no verdict left pending
        assert not wd.holds  # its budget hold was let go
        assert wd.cost_today.get("writer", 0) > 0  # and the call was counted


async def test_aud08_an_event_that_never_ends_is_cut_off(tmp_path, monkeypatch):
    monkeypatch.setattr(forward, "MAX_EVENT_BYTES", 4096)
    body = b"event: content_block_delta\ndata: {\"type\": \"content_block_delta\", \"delta\": {\"text\": \"" + b"x" * 20000
    up = Upstream(lambda r: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body))
    async with running_app(tmp_path, up, mode="enforce") as (_app, client):
        r = await client.post("/anthropic/v1/messages", headers=_hdr("writer"), json=anthropic_body(stream=True))
        assert "too big to check" in r.text and "x" * 5000 not in r.text


async def test_aud08_an_ollama_line_that_never_ends_is_cut_off(tmp_path, monkeypatch):
    monkeypatch.setattr(forward, "MAX_EVENT_BYTES", 4096)
    up = Upstream(lambda r: httpx.Response(200, headers={"content-type": "application/x-ndjson"},
                                           content=b'{"message": {"content": "' + b"x" * 20000))
    async with running_app(tmp_path, up, mode="enforce") as (_app, client):
        r = await client.post("/ollama/api/chat", headers={"x-haltdog-agent": "local"},
                              json={"model": "llama3", "messages": [{"role": "user", "content": "hi"}]})
        assert "too big to check" in r.text and "x" * 5000 not in r.text


def test_aud08_placeholder_tables_have_a_limit(monkeypatch):
    monkeypatch.setattr(pseudonym, "MAX_VALUES", 2)
    t = Pseudonyms()
    t.placeholder("123456782", "TFN")
    t.placeholder("4111111111111111", "CARD")
    with pytest.raises(TableFull):
        t.placeholder("5555555555554444", "CARD")
    assert issubclass(TableFull, ValueError)  # the proxy refuses the call (X09 is fail-closed)


def test_aud08_only_recent_tasks_keep_rewritten_copies():
    tables = pseudonym.Tables()
    first = tables.for_task("t-0")
    first.replace_text("x" * 300)
    assert first._done
    for i in range(1, pseudonym._CACHED_TABLES + 2):
        tables.for_task(f"t-{i}")
    assert not first._done


# ---------------------------------------------------------------------------------------------- AUD-09
def _cursor_read(path):
    return decide({"hook_event_name": "beforeReadFile", "cursor_version": "2.0", "file_path": path,
                   "content": "...", "cwd": "/tmp"})


def test_aud09_cursor_reading_private_files_is_refused():
    out = _cursor_read("/Users/a/Pictures/Photos Library.photoslibrary/originals/IMG_1.jpg")
    assert out["permission"] == "deny" and "photos" in out["agent_message"]
    out = _cursor_read("/Users/a/.haltdog/api-token")
    assert out["permission"] == "deny"
    assert _cursor_read("/Users/a/project/src/main.py") == {"permission": "allow"}


def _bash(cmd, cwd):
    return decide({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(cwd),
                   "tool_input": {"command": cmd}})


def test_aud09_a_nul_byte_no_longer_hides_a_shell_script(tmp_path):
    (tmp_path / "clean.sh").write_bytes(b"#!/bin/bash\n# \x00\nrm -rf ~\n")
    (tmp_path / "fake.sh").write_bytes(b"MZ=1\nrm -rf ~\n")  # starts like a Windows program, runs as a script
    for name in ("clean.sh", "fake.sh"):
        assert _bash(f"bash {name}", tmp_path) is not None, name
    (tmp_path / "tool").write_bytes(b"\x7fELF\x02\x01\x01\x00\x00\x00\nrm -rf ~\n")  # a real program's start
    assert _bash("./tool", tmp_path) is None
