"""Round 9 of the audit (AUD-58 to 62): files nobody can read, codes with something hidden in them, codes under other names, a
known number in a later message, and a computer without a network address."""

import base64
import json
import time

import httpx
import pytest

from haltdog import api as api_mod
from haltdog import network
from haltdog.rules import mask as mask_mod
from haltdog.rules.mask import find_personal_ids, find_secrets, mask, personal_id_spans, readable, secret_spans
from haltdog.rules.pseudonym import Pseudonyms
from helpers import Upstream, anthropic_body, anthropic_json, running_app

B = "\\"
Z = "\u200b"
TFN = "865414088"
KEY = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7xY9zA1bC3dE5"
NOISE = b"\x00\x01\x02\x80\xff\xfe" * 8
ID = b"TFN: 865 414 088"


def b64(data):
    return base64.b64encode(data).decode()


def layers(n, char="8"):
    """One character in ``n`` codes, percent and entity by turns, each around the first character of the one before."""
    for i in range(n):
        char = (f"%{ord(char[0]):02X}" if i % 2 == 0 else f"&#x{ord(char[0]):x};") + char[1:]
    return char


# ---------------------------------------------------------------------------------------------- AUD-59 and AUD-60: codes
HIDDEN = {  # the first character of what follows, written so that a model reads it and a pattern did not
    "invisible in percent": lambda c: f"%{Z}{ord(c):02x}", "invisible in the digits": lambda c: f"%{ord(c):02x}"[:2] + Z + f"{ord(c):02x}"[1:],
    "invisible in u": lambda c: f"{B}u{Z}{ord(c):04x}", "invisible in an entity": lambda c: f"&#{Z}{ord(c)};",
    "full-width percent": lambda c: f"\uff05{ord(c):02x}", "full-width all": lambda c: "".join(chr(ord(x) + 0xFEE0) for x in f"%{ord(c):02x}"),
    "full-width entity": lambda c: f"\uff06\uff03{ord(c)}\uff1b", "full-width backslash": lambda c: f"\uff3cu{ord(c):04x}",
    "small percent": lambda c: f"\ufe6a{ord(c):02x}", "small entity": lambda c: f"\ufe60\ufe5f{ord(c)}\ufe54",
    "invisible once decoded": lambda c: f"%25%E2%80%8B{ord(c):02x}", "full-width once decoded": lambda c: f"%EF%BC%85{ord(c):02x}",
    "U with eight": lambda c: f"{B}U{ord(c):08x}", "x in braces": lambda c: f"{B}x{{{ord(c):x}}}", "zeros in braces": lambda c: f"{B}u{{0000000{ord(c):x}}}",
    "eight backslashes": lambda c: B * 8 + f"u{ord(c):04x}", "percnt": lambda c: f"&percnt;{ord(c):02x}", "bsol": lambda c: f"&bsol;u{ord(c):04x}",
    "num": lambda c: f"&amp;&num;{ord(c)};".replace("&amp;", "&AMP;"), "15 zeros": lambda c: f"&#{'0' * 15}{ord(c)};", "60 zeros": lambda c: f"&#x{'0' * 60}{ord(c):x};",
    "six layers": lambda c: layers(6, c), "eight layers": lambda c: layers(8, c), "ZeroWidthSpace": lambda c: f"&ZeroWidthSpace;{c}", "shy": lambda c: f"&shy{c}"}


@pytest.mark.parametrize("way", HIDDEN)
def test_codes_with_something_hidden_in_them_are_read(way):
    way = HIDDEN[way]
    for number in (way("8") + TFN[1:], "865 41" + way("4") + " 088", "".join(way(c) for c in TFN)):
        text = f"TFN: {number} end"
        assert find_personal_ids(text) == ["tax file number"], (number, readable(text))
        assert mask(text) == "TFN: [tfn] end"
    for key in ("ghp_" + way("a") + KEY[5:], "".join(way(c) for c in KEY)):
        text = f"token {key} end"
        assert find_secrets(text) and KEY[8:] not in mask(text) and len(mask(text)) < 40, mask(text)


@pytest.mark.parametrize("text", [
    "TFN: 865&ZeroWidthSpace;414&ZeroWidthSpace;088", "TFN: 865&numsp;414&hairsp;088", "TFN: 865&horbar;414&horbar;088", "TFN: 865&nbsp414&nbsp088",
    "TFN: &#5665414088", "TFN: &#x3865414088", "TFN: &#00005665414088", "TFN: 865&#52&#49&#52088", "TFN: 865&#32414&#32088", "TFN: &#865414088",
    "TFN: 865\x01414\x01088", "TFN: " + "\x00".join(TFN), "TFN: 865\x7f414\x85088", "TFN: 865&#0;414&#0;088"])
def test_names_missing_semicolons_and_control_characters(text):
    assert find_personal_ids(text) == ["tax file number"], readable(text)
    assert "414" not in mask(text)


def test_an_address_behind_a_full_width_code_is_masked():
    assert mask("to bob\uff0540example.org now") == mask(f"to bob%{Z}40example.org now") == "to [email] now"


def test_a_key_split_by_control_characters_or_in_mathematical_letters():
    for text in (KEY[:9] + "\x01" + KEY[9:], "x\x00" + KEY, KEY[:-1] + "\U0001d41a"):
        assert find_secrets(text) and KEY[8:-1] not in mask(text), text


@pytest.mark.parametrize("n", [9, 10, 11, 14, 30])
def test_more_layers_than_it_reads_are_kept_back(n):
    text = f"TFN: {layers(n)}65414088 please"
    assert find_personal_ids(text) == [mask_mod.TOO_DEEP]
    assert mask(text) == "TFN: [secret] please"
    table = Pseudonyms()
    out = table.replace_text(text)
    assert out == "TFN: [SECRET_1] please" and table.restore_text(out) == text and not find_personal_ids(out)
    assert secret_spans(text) == [(a, b, "SECRET") for a, b, _ in personal_id_spans(text)]


@pytest.mark.parametrize("text", [
    "Tom &amp; Jerry &lt;3 &nbsp; R&amp;D &mdash; 100% &copy; 2026 &quot;hello&quot; &unknown; &NotEqualTilde;", "https://a.example/?a=1&copy=2&lang=en&not=3",
    r"C:\Users\alice\070_notes.txt \U0001F600 \x{1F600}", "%252525252525252525", "&amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;", "\x1b[1mbold\x1b[0m 12\x1b[2K 34",
    "&#8364;5 and &#20013;&#25991;", "price: 5&#8364 only", r"\\\\server\\share\\2026", "\u2460 step one \u00b2", "\U0001d400 is bold"])
def test_ordinary_text_stays_as_it_is(text):
    assert mask(text) == text and not find_personal_ids(text) and not find_secrets(text)
    table = Pseudonyms()
    table.secrets = True
    table.replace_text(f"TFN: {TFN}")
    assert table.replace_text(text) == text


def test_long_texts_full_of_codes_stay_quick():
    n = 120_000
    for piece in ("%38", B, B * 4 + "u0038", "&", "&amp;", "&abcdefghij", "&#" + "0" * n, "&#56", "&#5", f"%{Z}38", "\uff05\uff13\uff18", "a\x01", layers(14), "&percnt;25"):
        text = piece * (n // len(piece) + 1)
        at = time.process_time()
        find_personal_ids(text)
        assert time.process_time() - at < 1.5, piece[:12]


# ---------------------------------------------------------------------------------------- AUD-61: known in a later message
@pytest.mark.parametrize("later", ["&#92;07065414088", f"{B}07065414088", "&#5665414088", "&percnt;3865414088", f"8%{Z}365414088", "8\x006\x005414088", layers(6) + TFN[1:]])
def test_a_known_number_is_known_in_every_reading(later):
    table = Pseudonyms()
    assert table.replace_text("TFN: 865 414 088") == "TFN: [TFN_1]"
    assert table.replace_text(f"confirm {later} please") == "confirm [TFN_1] please"


def test_a_known_secret_is_known_in_codes():
    table = Pseudonyms()
    table.secrets = True
    value = "q7Rz2Lm9Xw4Tb6Vn8Kc3"
    first = table.replace_text(f"JWT_SECRET={value}")
    assert first == "JWT_SECRET=[SECRET_1]"
    for later in (value, "%71" + value[1:], value[:5] + Z + value[5:], f"{B}161" + value[1:]):
        assert table.replace_text(f"use {later} now") == "use [SECRET_1] now", later


# ------------------------------------------------------------------------------------------------ AUD-58: unreadable files
def _anthropic(mime, data, kind="document"):
    return {"type": kind, "source": {"type": "base64", "media_type": mime, "data": data}}


BLIND = {
    "pdf": _anthropic("application/pdf", b64(NOISE + ID)), "png": _anthropic("image/png", b64(NOISE + ID), "image"),
    "any": _anthropic("application/octet-stream", b64(NOISE + ID)), "text": _anthropic("text/plain", b64(NOISE + ID)),
    "text in two bytes": _anthropic("text/plain", b64(ID.decode().encode("utf-16-le"))), "no type": {"type": "document", "source": {"type": "base64", "data": b64(NOISE + ID)}},
    "svg with padding": _anthropic("image/svg+xml", b64(b"<svg>" + b"\x00\xff" * 40 + ID + b"</svg>"), "image"),
    "spaces in it": _anthropic("image/png", " ".join(b64(NOISE + ID)[i:i + 8] for i in range(0, 88, 8)), "image"),
    "stray signs in it": _anthropic("image/png", b64(NOISE + ID)[:40] + "!" + b64(NOISE + ID)[40:], "image"),
    "image url": {"type": "image_url", "image_url": {"url": "data:image/png;base64," + b64(NOISE + ID)}},
    "any url": {"type": "file", "file": {"file_data": "data:application/x-thing;name=a.bin;base64," + b64(NOISE + ID)}},
    "file without url": {"type": "file", "file": {"filename": "a.pdf", "file_data": b64(NOISE + ID)}},
    "url as text": {"type": "text", "text": "data:image/png;base64," + b64(NOISE + ID)},
    "gemini": {"inline_data": {"mime_type": "application/zip", "data": b64(NOISE + ID)}}, "gemini text": {"inlineData": {"mimeType": "text/plain", "data": b64(NOISE + ID)}},
    "resource": {"type": "resource", "resource": {"uri": "file:///a", "mimeType": "application/zip", "blob": b64(NOISE + ID)}},
    "other sound": {"type": "input_audio", "input_audio": {"format": "amr", "data": b64(NOISE + ID)}}, "ollama": {"images": [b64(NOISE + ID)]}}


@pytest.mark.parametrize("part", BLIND)
def test_a_file_nobody_can_read_counts_whatever_it_says_it_is(part):
    body = json.dumps({"messages": [{"role": "user", "content": [BLIND[part]]}]}).encode()
    assert Pseudonyms.media_count(body) == 1
    assert Pseudonyms.media_count(body.replace(b'"data"', b'"\\u0064ata"')) == 1
    assert not find_personal_ids(Pseudonyms.readable_text(body))
    assert find_personal_ids(Pseudonyms.readable_text(body, pieces=True)) == ["tax file number"]


@pytest.mark.parametrize("part", [
    {"type": "text", "text": "data: see base64, below"}, {"type": "tool_use", "input": {"images": ["nginx", "homepage", "team/app"]}},
    {"type": "tool_use", "input": {"mimeType": "text/plain", "data": "Meeting"}}, {"type": "tool_use", "input": {"mime_type": "application/json", "data": "customers"}},
    {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}, {"type": "file", "file": {"file_id": "file-Abc123Abc123Abc123"}},
    {"type": "image", "source": {"type": "url", "url": "https://example.com/Picture1.png"}}, _anthropic("text/plain", b64("稅務檔案 　　　　　 2026".encode())),
    _anthropic("text/csv", b64(b"a,b\r\n1,2\r\n\x1b[1mx")), _anthropic("image/svg+xml", b64(b"<svg><text>hello</text></svg>"), "image"),
    _anthropic("application/octet-stream", b64(b"just a note")), {"type": "tool_use", "input": {"data": "QWxhZGRpbjpvcGVuIHNlc2FtZQ", "encoding": "x"}}])
def test_what_is_no_file_or_can_be_read_does_not_count(part):
    body = json.dumps({"messages": [{"role": "user", "content": [part]}]}).encode()
    assert Pseudonyms.media_count(body) == 0
    assert json.loads(Pseudonyms().rewrite_request(body)) == json.loads(body)


@pytest.mark.anyio
@pytest.mark.parametrize("action,media", [("refuse", "refuse"), ("replace", "refuse"), ("refuse", "warn"), ("replace", "warn")])
async def test_no_way_out_in_a_file_nobody_can_read(tmp_path, action, media):
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, personal_id_action=action, personal_id_media=media) as (_app, client):
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})

        async def send(part, n):
            r = await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": [part, {"type": "text", "text": "sum it up"}]}]),
                                  headers={"x-api-key": "k", "x-haltdog-session": f"s{n}"})
            return r.status_code
        for n, name in enumerate(("pdf", "png", "any", "text", "text in two bytes", "svg with padding", "image url", "url as text")):
            assert await send(BLIND[name], n) == 403 and not up.requests, name
        clean = _anthropic("application/octet-stream", b64(NOISE * 9))
        assert await send(clean, "clean") == (403 if media == "refuse" else 200)
        svg = _anthropic("image/svg+xml", b64(b"<svg><text>" + ID + b"</text></svg>"), "image")
        assert await send(svg, "svg") == (403 if action == "refuse" else 200)
        assert not [q for q in up.requests if b64(ID)[8:16].encode() in q.content or ID in q.content]


@pytest.mark.anyio
async def test_replacing_for_a_model_here_sends_a_file_with_a_number_too(tmp_path):
    up = Upstream(lambda _r: httpx.Response(200, json={"message": {"role": "assistant", "content": "ok"}, "done": True}))
    async with running_app(tmp_path, up, personal_id_action="replace") as (_app, client):
        r = await client.post("/ollama/api/chat", json={"model": "llava", "stream": False, "messages": [
            {"role": "user", "content": "what is it?", "images": [b64(b"\x89PNG\r\n\x1a\n" + NOISE + ID)]}]})
        assert r.status_code == 200 and len(up.requests) == 1, r.text


# ------------------------------------------------------------------------------------------------ AUD-62: no network address
@pytest.mark.anyio
async def test_no_address_makes_no_invite(tmp_path, monkeypatch):
    async with running_app(tmp_path) as (app, client):
        made = []

        class Offers:
            def make(self, *a):
                made.append(a)
                return {"invite": "i1", "code": "123456"}
        app.state.lan, app.state.offers, wd = True, Offers(), app.state.wd
        wd.finder.rows["mac1"] = {"key": "mac1", "ip": "192.0.2.55", "name": "test-mac", "also": []}
        for mod in (api_mod, network):
            monkeypatch.setattr(mod, "address_towards", lambda _ip: "")
            monkeypatch.setattr(mod, "lan_addresses", lambda: [])
        audits = []
        monkeypatch.setattr(wd.repo, "audit", lambda *a, **k: audits.append(a))
        r = await client.post("/api/v1/computers/mac1/offer")
        assert r.status_code == 409 and "no address" in r.json()["detail"] and not made and not audits

        class Invites:
            def create(self, *a):
                made.append(a)
        await wd.finder._connect("mac1", dict(wd.finder.rows["mac1"]), Invites())
        assert not made and "no address" in wd.finder.connecting["mac1"]["why"]
