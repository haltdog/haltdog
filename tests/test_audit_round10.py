"""Round 10 of the audit (AUD-63 to 67): a file's address in capitals, characters nobody sees that were not on the list, `&amp` without
its semicolon, a key first sent in codes, text in two bytes with the zero first, and a card behind a code in too many codes."""

import base64
import json
import sys
import time
import unicodedata
import zlib

import httpx
import pytest

from haltdog.rules import mask as mask_mod
from haltdog.rules.mask import find_personal_ids, find_secrets, mask, readable
from haltdog.rules.pseudonym import Pseudonyms
from helpers import Upstream, anthropic_body, anthropic_json, running_app

TFN = "865414088"
KEY = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7xY9zA1bC3dE5"
PDF = b"%PDF-1.4\n4 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + zlib.compress(b"BT (TFN: 865414088) Tj ET") + b"\nendstream\n%%EOF"
B64 = base64.b64encode(PDF).decode()
ADDRESSES = {
    "image_url": lambda u: {"type": "image_url", "image_url": {"url": u}}, "input_image": lambda u: {"type": "input_image", "image_url": u},
    "file": lambda u: {"type": "input_file", "filename": "a", "file_data": u}, "text": lambda u: {"type": "text", "text": u}}


# ------------------------------------------------------------------------------------------------ AUD-63
@pytest.mark.parametrize("head", ["DATA:application/pdf;BASE64,", "Data:application/pdf;Base64,", "dAtA:IMAGE/PNG;name=A.PDF;bASE64,", "data:application/pdf;base64,"])
@pytest.mark.parametrize("part", ADDRESSES)
def test_an_address_in_capitals_is_a_file(part, head):
    # nothing else in it may say so: no "type": "base64", no key called data
    body = json.dumps({"input": [{"role": "user", "content": [ADDRESSES[part](head + B64)]}]}).encode()
    assert Pseudonyms.media_count(body) == 1


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refuse", "replace"])
async def test_no_file_goes_out_under_an_address_in_capitals(tmp_path, action):
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, personal_id_action=action) as (_app, client):
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})
        for path, body in (
            ("/openai/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": [ADDRESSES["image_url"](f"DATA:application/pdf;BASE64,{B64}")]}]}),
            ("/openai/v1/responses", {"model": "m", "input": [{"role": "user", "content": [ADDRESSES["input_image"](f"Data:image/png;Base64,{B64}")]}]}),
            ("/openai/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": f"DATA:application/pdf;BASE64,{B64}"}]})):
            r = await client.post(path, json=body, headers={"authorization": "Bearer k"})
            assert r.status_code == 403 and not up.requests, (path, r.text)
            assert "personal_id_media: warn" in r.text


# ------------------------------------------------------------------------------------------------ AUD-64
def test_every_character_unicode_does_not_show_is_dropped():
    """Checked against this Python's own table, so that a character a later Unicode adds fails here."""
    unseen = [c for c in map(chr, range(0x80, sys.maxunicode + 1)) if unicodedata.category(c) == "Cf"]
    assert len(unseen) > 150
    left = [f"U+{ord(c):04X}" for c in unseen if mask_mod.plain(f"8{c}6")[0] != "86"]
    assert left == []


@pytest.mark.parametrize("c", ["\u070f", "\u0600", "\u0605", "\u06dd", "\u0890", "\u08e2", "\U000110bd", "\U00013430", "\U0001bca0", "\U0001bca3", "\U0001d173",
                               "\ufff9", "\ufff0", "\U000e0fff", "\u2065"])
def test_a_character_nobody_sees_hides_nothing(c):
    for text in (f"TFN: %{c}3865414088", f"TFN: 865{c}414088", f"TFN: 865{c}414{c}088", f"TFN: &#{c}56;65414088", f"TFN: \\u{c}0038{TFN[1:]}"):
        assert find_personal_ids(text) == ["tax file number"], ascii(text)
        assert mask(text) == "TFN: [tfn]", ascii(mask(text))
        out = Pseudonyms().replace_text(text)
        assert out == "TFN: [TFN_1]", ascii(out)
    key = KEY[:4] + c + KEY[4:]
    assert find_secrets(key) and KEY[8:] not in mask(key)
    table = Pseudonyms()
    table.secrets = True
    assert table.replace_text(f"use {key} now") == "use [SECRET_1] now"


@pytest.mark.parametrize("amp", ["&amp", "&AMP", "&amp;", "&AMP;", "&ampamp", "&amp;amp", "&ampAMP;amp"])
def test_amp_without_its_semicolon(amp):
    for code in ("#56;65414088", "#5665414088", "#x38;65414088", "#56865414088", "percnt;3865414088"):
        text = f"TFN: {amp}{code}"
        assert find_personal_ids(text) == ["tax file number"], (text, readable(text))
        assert "5414" not in mask(text) and "5414" not in Pseudonyms().replace_text(text)
    key = f"{amp}#103;{KEY[1:]}"
    assert find_secrets(key) and KEY[8:] not in mask(key)


@pytest.mark.parametrize("text", [
    "https://a.example/?a=1&amp=2&amplitude=3&AMP=4", "R&amp;D, Q&ampA, AT&AMP;T &amp &AMP", "&amp#section-2 &amp#fff &amp;#abc", "\u0627\u0644\u0639\u062f\u062f \u0600\u0661\u0662\u0663",
    "\u0712\u070f\u0713 2026", "\U0001d11e\U0001d173 score"])
def test_ordinary_text_with_these_stays(text):
    assert not find_personal_ids(text) and not find_secrets(text) and mask(text) == text
    assert Pseudonyms().replace_text(text) == text


# ------------------------------------------------------------------------------------------------ AUD-65
CLEAR = "aB3dE5gH7jK9mN1pQ3sT5vW7xY9z"


@pytest.mark.parametrize("first", ["%61", "\\u0061", "&#97;", "&#x61;", "%\u200b61", "\\141"])
def test_a_key_first_sent_in_codes_is_known_in_clear(first):
    table = Pseudonyms()
    table.secrets = True
    assert table.replace_text(f"MY_SECRET_TOKEN={first}{CLEAR[1:]}") == "MY_SECRET_TOKEN=[SECRET_1]"
    out = table.replace_text(f"reuse: {CLEAR} and {CLEAR}")
    assert out == "reuse: [SECRET_2] and [SECRET_2]"
    assert table.restore_text(out) == f"reuse: {CLEAR} and {CLEAR}"  # each comes back as it was written
    assert table.restore_text("[SECRET_1]") == first + CLEAR[1:]
    assert table.replace_text(f"again {CLEAR}, {first}{CLEAR[1:]}") == "again [SECRET_2], [SECRET_1]"
    assert CLEAR[1:] not in table.replace_text(f"once more %61%42{CLEAR[2:]}")


# ------------------------------------------------------------------------------------------------ AUD-66
@pytest.mark.parametrize("codec", ["utf-16-be", "utf-16-le"])
@pytest.mark.parametrize("before", [b"", b"\xfe\xff", b"\xff\xfe", b"\x00", b"x", b"\x80\x81"])
def test_text_in_two_bytes_is_read_to_its_last_digit(codec, before):
    raw = base64.b64encode(before + f"TFN: {TFN}".encode(codec)).decode()
    body = json.dumps({"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": f"data:application/octet-stream;base64,{raw}"}}]}]}).encode()
    assert Pseudonyms.media_count(body) == 1
    assert find_personal_ids(Pseudonyms.readable_text(body, pieces=True)) == ["tax file number"]


@pytest.mark.anyio
async def test_warn_keeps_it_back_too(tmp_path):
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    raw = base64.b64encode(b"\xfe\xff" + f"TFN: {TFN}".encode("utf-16-be")).decode()
    async with running_app(tmp_path, up, personal_id_media="warn") as (_app, client):
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})
        r = await client.post("/anthropic/v1/messages", headers={"x-api-key": "k"}, json=anthropic_body([{"role": "user", "content": [
            {"type": "document", "source": {"type": "base64", "media_type": "application/octet-stream", "data": raw}}]}]))
        assert r.status_code == 403 and not up.requests


# ------------------------------------------------------------------------------------------------ AUD-67
def _nine(digit):
    s = f"%{ord(digit):x}"
    for i in range(8):
        s = s.replace("%", "&#x25;", 1) if i % 2 == 0 else s.replace("&", "%26", 1)
    return s


@pytest.mark.parametrize("text, left", [
    (f"Card: {_nine('4')}532 0151 1283 0366 thanks", "Card: [SECRET_1] thanks"), (f"Card: {_nine('4')}532-0151-1283-0366, thanks", "Card: [SECRET_1], thanks"),
    (f"Card: 4532 0151 1283 036{_nine('6')} thanks", "Card: [SECRET_1] thanks"), (f"Card: 4532 01{_nine('5')}1 1283 0366", "Card: [SECRET_1]"),
    (f"TFN: {_nine('8')}65 / 414 / 088.", "TFN: [SECRET_1]."), (f"TFN: 865 414 08{_nine('8')}\nnext line 12", "TFN: [SECRET_1]\nnext line 12")])
def test_the_whole_number_goes_with_a_code_that_cannot_be_read(text, left):
    table = Pseudonyms()
    assert table.replace_text(text) == left and table.restore_text(left) == text
    assert not find_personal_ids(left)
    assert "0151" not in mask(text) and "414" not in mask(text)


def test_all_of_it_stays_quick():
    for piece in (_nine("4") + " 12", "&amp", "&ampamp;", "8\u070f", "\U0001bca0", "&AMP#5", _nine("4") + "12 34 56 78 90 "):
        text = piece * (120_000 // len(piece))
        at = time.process_time()
        find_personal_ids(text)
        mask(text)
        assert time.process_time() - at < 1.5, ascii(piece[:12])
    at = time.process_time()
    Pseudonyms.media_count(b'{"a": "' + b"x" * 8_000_000 + b'"}')
    assert time.process_time() - at < 0.5
