"""Round 13 of the outside review, and M11's second look at p12: uploads with X09 in Alert only, and the time large texts take."""

from __future__ import annotations

import json
import time

import httpx
import pytest

from haltdog.core import Watchdog
from haltdog.rules import pseudonym
from haltdog.rules.pseudonym import Pseudonyms

from helpers import Upstream, anthropic_json, running_app

TFN = "865 414 088"
PDF = b"%PDF-1.4\n1 0 obj << /Length 40 >> stream\nBT (Tax file number 865 414 088) Tj ET\nendstream endobj\n%%EOF\n"
BLIND = b"%PDF-1.4\n1 0 obj << /Filter /FlateDecode >> stream\n\x9c\x12\x88\xfe\x01\x99 endstream endobj\n%%EOF\n"


def form(data: bytes, name: str = "a.pdf", kind: str = "application/pdf") -> dict:
    return {"files": {"file": (name, data, kind)}, "data": {"purpose": "user_data"}}


def raw(data: bytes, kind: str) -> dict:
    return {"content": data, "headers": {"Content-Type": kind}}


class Said:
    """A proxy with X09 in a mode of its own, and what it says about what went out."""

    def __init__(self, tmp_path, mode: str, **settings):
        self.up, self.mode = Upstream(lambda _r: httpx.Response(200, json=anthropic_json("ok"))), mode
        self.app = running_app(tmp_path, self.up, mode="enforce", **settings)

    async def __aenter__(self):
        app, self.client = await self.app.__aenter__()
        self.wd = app.state.wd
        await self.client.put("/api/v1/rules/X09", json={"enabled": True, "mode": self.mode})
        return self

    async def __aexit__(self, *exc):
        return await self.app.__aexit__(*exc)

    async def send(self, kw: dict, path: str = "/openai/v1/files") -> tuple[int, list[dict]]:
        kw = dict(kw)
        r = await self.client.post(path, headers={"Authorization": "Bearer sk-test", **kw.pop("headers", {})}, **kw)
        await self.wd.drain()
        out = []
        for s in (await self.client.get("/api/v1/sessions")).json():
            whole = (await self.client.get(f"/api/v1/sessions/{s['id']}")).json()
            out += [x for x in whole["signals"] if x["rule_id"] == "X09"]
        return r.status_code, out


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["alert", "shadow"])
@pytest.mark.parametrize("name", ["form", "raw"])
async def test_an_upload_that_goes_is_on_the_record(tmp_path, mode, name):
    """P12-M11-1: with X09 in Alert only, uploads went out and nothing said so, also when a tax file number stood in them."""
    send = (lambda data: form(data)) if name == "form" else (lambda data: raw(data, "application/pdf"))
    async with Said(tmp_path, mode, record_level=1) as g:
        status, said = await g.send(send(PDF))
        assert status == 200 and len(g.up.requests) == 1, "it only says so"
        assert [(x["severity"], x["disposition"]) for x in said] == [("critical", "shadow" if mode == "shadow" else "alerted")], said
        assert said[0]["summary"] == "Sent to the model in a file upload: tax file number" and TFN not in json.dumps(said)
        status, said = await g.send(send(BLIND))
        assert status == 200 and len(g.up.requests) == 2
        notes = [x for x in said if x["disposition"] == "noted"]
        assert [x["summary"] for x in notes] == ["Sent 1 attachment (a file upload) that was not checked for personal IDs"], said


@pytest.mark.anyio
async def test_the_same_upload_again_says_nothing_new(tmp_path):
    async with Said(tmp_path, "alert") as g:
        first = await g.send(form(PDF))
        assert (await g.send(form(PDF)))[1] == first[1] and len(first[1]) == 1


@pytest.mark.anyio
async def test_an_upload_too_slow_or_too_big_to_look_through_is_noted_and_goes(tmp_path, monkeypatch):
    monkeypatch.setattr(Watchdog, "_UPLOAD_LIMIT", 20)
    async with Said(tmp_path, "alert") as g:
        status, said = await g.send(form(PDF))
        assert status == 200 and len(said) == 1 and said[0]["disposition"] == "noted"


@pytest.mark.anyio
async def test_a_request_in_json_gets_no_such_note_and_x09_off_neither(tmp_path):
    chat = {"json": {"model": "gpt-4o", "messages": [{"role": "user", "content": "hello there"}]}}
    async with Said(tmp_path, "alert") as g:
        assert (await g.send(chat, "/openai/v1/chat/completions")) == (200, [])
        await g.client.put("/api/v1/rules/X09", json={"enabled": False, "mode": "inherit"})
        assert (await g.send(form(PDF))) == (200, [])


@pytest.mark.anyio
async def test_in_protect_an_upload_is_still_refused(tmp_path):
    async with Said(tmp_path, "enforce") as g:
        for data in (PDF, BLIND):
            assert (await g.send(form(data)))[0] == 403
        assert not g.up.requests


# ------------------------------------------------------------------------------------------------ AUD-81
@pytest.mark.anyio
async def test_each_look_at_a_text_has_the_time_to_itself(tmp_path, monkeypatch):
    """AUD-81: replacing and checking shared one limit, and an ordinary text of 2 MB went over it. Here each takes two thirds of it."""
    import haltdog.core as core
    monkeypatch.setattr(Watchdog, "_ID_SCAN_SECONDS", 0.3)

    def slow(look):
        def run(*args, **kw):
            until = time.thread_time() + 0.2
            while time.thread_time() < until:
                core.Pseudonyms.is_json(b"{}")
            from haltdog.rules import mask
            mask._tick()
            return look(*args, **kw)
        return run

    monkeypatch.setattr(Pseudonyms, "rewrite_request", slow(Pseudonyms.rewrite_request))
    monkeypatch.setattr(core, "find_personal_ids", slow(core.find_personal_ids))
    monkeypatch.setattr(core, "secret_spans", slow(core.secret_spans))
    async with Said(tmp_path, "enforce", personal_id_action="replace") as g:
        body = {"json": {"model": "gpt-4o", "messages": [{"role": "user", "content": f"My TFN: {TFN}"}]}}
        assert (await g.send(body, "/openai/v1/chat/completions"))[0] == 200
        sent = g.up.requests[0].content.decode()
        assert "[TFN_1]" in sent and TFN not in sent
        monkeypatch.setattr(Watchdog, "_ID_SCAN_SECONDS", 0.1)  # and one look that takes too long alone still refuses
        status, _ = await g.send(body, "/openai/v1/chat/completions")
        assert status == 403 and len(g.up.requests) == 1


# ------------------------------------------------------------------------------------------------ AUD-80
def test_a_long_run_of_short_numbers_is_looked_through_quickly():
    body = {"messages": [{"role": "user", "content": str(i % 10)} for i in range(5_000)]}
    t0 = time.thread_time()
    assert pseudonym._split_numbers(body) == []
    assert time.thread_time() - t0 < 1.2, "0.24 s here; it took 2.4 s"


@pytest.mark.parametrize("pieces", [
    ["TFN", "865", "414", "088"], ["ok 1", "2", "3", "my tfn: 8", "6", "5", "4", "1", "4", "0", "8", "8"], ["1", "2", "800", "360", "8166690503"],
    ["7", "7", "TF", "N 865", "414088"], ["3", "865", "414", "088", "(TFN)"], ["9", "GB82 ", "WEST12345698765432"]])
def test_what_it_finds_is_the_same_wherever_the_label_stands(pieces):
    """Each piece is looked through once now; a label in the middle or behind the number counts as before (the answers are those of p12)."""
    was = {"TFN": True, "ok 1": True, "1": True, "7": False, "3": True, "9": False}[pieces[0]]
    assert bool(pseudonym._split_numbers({"messages": [{"role": "user", "content": p} for p in pieces]})) is was


def test_numbers_far_apart_in_plain_words_are_found_where_they_stand():
    """AUD-81: only the stretches with a digit near are looked through; what is found doesn't depend on where the stretches begin."""
    from haltdog.rules.mask import personal_id_spans
    for gap in (0, 1, 380, 395, 399, 400, 401, 410, 799, 800, 801, 1201, 5_000):
        words = ("lorem ipsum " * 500)[:gap]
        text = f"{words} TFN: 865 414 088 {words} card 4532.0151.1283.0366 {words} GB82 WEST 1234 5698 7654 32 {words} FPS{' ' * 900}(FPS) 168-888-888 {words}"
        assert [text[a:b] for a, b, _ in personal_id_spans(text)] == ["865 414 088", "4532.0151.1283.0366", "GB82 WEST 1234 5698 7654 32", "168-888-888"], gap


@pytest.mark.anyio
async def test_an_ordinary_text_of_two_megabytes_goes_with_its_number_replaced(tmp_path):
    async with Said(tmp_path, "enforce", personal_id_action="replace") as g:
        text = ("lorem ipsum " * 200_000)[:2_000_000] + f" TFN: {TFN}"
        r = await g.client.post("/openai/v1/chat/completions", headers={"Authorization": "Bearer sk-test"},
                                json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]})
        assert r.status_code == 200 and b"[TFN_1]" in g.up.requests[0].content and TFN.encode() not in g.up.requests[0].content


def test_what_the_notes_say_is_translated():
    from test_i18n import translate
    got = translate(["Sent 1 attachment (a file upload) that was not checked for personal IDs", "Sent a body that is not JSON that was not checked for personal IDs",
                     "Sent 2 attachments (images, PDFs, audio or other files) that were not checked for personal IDs; text was checked",
                     "Sent to the model in a file upload: tax file number, card number"])
    assert got[0] == "已送出1 個附件（上載的檔案），當中有沒有個人證件號碼未經檢查" and "不是 JSON 的請求" in got[1], got
    assert "2 個附件（圖片、PDF、錄音或其他檔案）" in got[2] and got[2].endswith("文字已檢查") and got[3] == "把稅號、銀行卡號碼放在上載的檔案裏送到模型", got
