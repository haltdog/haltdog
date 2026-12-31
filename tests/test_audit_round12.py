"""Round 12 of the audit (AUD-72 to 79, P11-M11-1, M20): files pasted into the text, numbers and keys in more pieces, codes with more digits
in front, keys with a no-break space in them, a limit on the time a check takes, titles, and what a refusal says."""

import base64
import json
import time
import zlib

import httpx
import pytest

from haltdog.rules import mask as mask_mod
from haltdog.rules import pasted
from haltdog.rules.mask import TooSlow, find_personal_ids, find_secrets, mask, personal_id_spans, secret_spans, within
from haltdog.rules.pseudonym import Pseudonyms
from helpers import Upstream, anthropic_json, running_app

B = "\\"
TFN, CARD, MEDICARE = "865414088", "4532015112830366", "2123456701"
KEY = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7xY9zA1bC3dE5"
AWS = "AKIA" + "Q7R4T9ZX2MWN5LKP"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


PDF = b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n4 0 obj<</Length 44>>stream\nBT /F1 12 Tf (TFN: 865 414 088) Tj ET\nendstream endobj\n%%EOF\n"
FLATE = b"%PDF-1.5\n4 0 obj<</Filter/FlateDecode>>stream\n" + zlib.compress(b"BT (TFN: 865 414 088) Tj ET" * 4) + b"\nendstream endobj\n%%EOF\n"
PNG = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x02\0\0\0\x90wS\xde\0\0\0\x18tEXtComment\0TFN: 865 414 088" + bytes(range(60))
JPEG = b"\xff\xd8\xff\xfe\0\x15TFN: 865 414 088\xff\xd9"
WEBP = b"RIFF\x60\0\0\0WEBPVP8 " + bytes(range(90))
DOCX = b"PK\x03\x04\x14\0\0\0\x08\0" + bytes(range(100)) + b"word/document.xml"

FILES = {
    "pdf, data address": "data:application/pdf;base64," + b64(PDF), "png, data address": "data:image/png;base64," + b64(PNG),
    "capitals": "DATA:IMAGE/PNG;BASE64," + b64(PNG), "compressed pdf": "data:application/pdf;base64," + b64(FLATE), "jpeg": "data:image/jpeg;base64," + b64(JPEG),
    "octet-stream": "data:application/octet-stream;base64," + b64(PDF), "no type": "data:;base64," + b64(PDF), "a name": "data:application/pdf;name=a.pdf;base64," + b64(PDF),
    "bare pdf": b64(PDF), "bare png": b64(PNG), "bare jpeg": b64(JPEG * 3), "bare webp": b64(WEBP), "bare docx": b64(DOCX),
    "in lines": "\n".join(b64(PDF)[i:i + 76] for i in range(0, 400, 76)), "in lines, \\r\\n": "\r\n".join(b64(PNG)[i:i + 64] for i in range(0, 300, 64)),
    "for addresses": base64.urlsafe_b64encode(PDF + bytes(range(250, 256)) * 3).decode(), "in an address": "data%3Aapplication%2Fpdf%3Bbase64%2C" + b64(PDF).replace("+", "%2B").replace("/", "%2F").replace("=", "%3D"),
    "in codes": "data&#58;application/pdf&#59;base64&#44;" + b64(PDF), "hex": PDF.hex(), "picture tag": f'<img src="data:image/png;base64,{b64(PNG)}">', "markdown": f"![a](data:image/png;base64,{b64(PNG)})"}


def chat(*texts: str) -> dict:
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": t} for t in texts]}


class Gate:
    """A proxy with X09 on, and what reached the model."""

    def __init__(self, tmp_path, **settings):
        self.up = Upstream(lambda r: httpx.Response(200, json=anthropic_json("ok")))
        self.app = running_app(tmp_path, self.up, mode="enforce", **settings)

    async def __aenter__(self):
        self.wd, self.client = await self.app.__aenter__()
        self.wd = self.wd.state.wd
        await self.client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})
        return self

    async def __aexit__(self, *exc):
        return await self.app.__aexit__(*exc)

    async def send(self, body, path: str = "/openai/v1/chat/completions", **kw) -> tuple[int, str, str]:
        n = len(self.up.requests)
        head = {"Authorization": "Bearer sk-test", **kw.pop("headers", {})}
        r = await self.client.post(path, headers=head, **(kw or {"json": chat(body) if isinstance(body, str) else body}))
        return r.status_code, self.up.requests[-1].content.decode("latin-1") if len(self.up.requests) > n else "", r.text


# ------------------------------------------------------------------------------------------------ AUD-77 (P11-M11-1): files in the text
@pytest.mark.parametrize("name", FILES)
def test_a_file_pasted_into_the_text_is_seen(name):
    for text in (FILES[name], f"See attached: {FILES[name]} thanks", json.dumps({"file": FILES[name]})):
        found = pasted.files_in(text)
        assert len(found) == 1 and found[0].unread, text[:80]
        body = json.dumps(chat(text)).encode()
        assert Pseudonyms.media_count(body) == 1
    kept = pasted.strip(f"See attached: {FILES[name]} thanks")
    assert "[file]" in kept and FILES[name][40:80] not in kept


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refuse", "replace"])
async def test_a_file_pasted_into_the_text_is_refused(tmp_path, action):
    async with Gate(tmp_path, personal_id_action=action, record_level=1) as g:
        for name, text in FILES.items():
            for body in (f"See attached: {text}", text, chat("hello", text), {"model": "gpt-4o", "messages": [{"role": "user", "content": [{"type": "text", "text": text}]}]},
                         {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}, {"role": "tool", "tool_call_id": "c", "content": text}]}):
                status, sent, said = await g.send(body)
                assert (status, sent) == (403, ""), name
                assert "personal_id_media" in said and "attachment" in said or "tax file number" in said, name  # (some show their number in clear)
        await g.wd.drain()
        kept = json.dumps((await g.client.get("/api/v1/sessions")).json())
        assert not any(t[60:90] in kept for t in FILES.values() if len(t) > 90) and TFN not in kept


@pytest.mark.anyio
async def test_with_warn_a_pasted_file_goes_unless_a_number_can_be_read_in_it(tmp_path):
    async with Gate(tmp_path, personal_id_media="warn") as g:
        for name in ("compressed pdf", "bare webp", "bare docx"):
            assert (await g.send(f"See {FILES[name]}"))[0] == 200, name
        for name in ("pdf, data address", "bare pdf", "capitals", "jpeg", "in lines"):  # the number stands in it as plain text
            status, sent, said = await g.send(f"See {FILES[name]}")
            assert (status, sent) == (403, "") and "tax file number" in said, name


@pytest.mark.parametrize("text", [
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA...", "use data:image/jpeg;base64,/9j/4AAQSkZJRg\u2026 here", "data:image/png;base64,<your picture>", "data:image/png;base64,${b64}", "%PDF-1.4 is the start of a PDF, iVBORw0KGgo of a PNG",
    "data:text/plain;base64," + b64(b"hello there, this is a plain text and nothing else is in it"), "data:image/svg+xml;base64," + b64(b"<svg xmlns='http://www.w3.org/2000/svg'><path d='M0 0h24v24H0z'/></svg>"),
    "data:font/woff2;base64," + b64(b"wOF2" + bytes(range(200))), "//# sourceMappingURL=data:application/json;base64," + b64(b'{"version":3,"sources":["a.ts"],"mappings":"AAAA,SAAS"}'),
    "sha512-" + b64(bytes(range(64))), "eyJhbGciOiJIUzI1NiJ9." + b64(bytes(range(90))), "-----BEGIN CERTIFICATE-----\n" + b64(b"\x30\x82" + bytes(range(200))) + "\n-----END CERTIFICATE-----",
    "https://upload.example.org/wikipedia/commons/thumb/a/a7/Camponotus_flavomarginatus_ant.jpg/320px-Camponotus.jpg"])
def test_what_is_no_picture_or_page_goes(text):
    assert not any(f.unread for f in pasted.files_in(text)) and Pseudonyms.media_count(json.dumps(chat(text)).encode()) == 0


def test_a_text_in_a_data_address_is_read():
    body = json.dumps(chat("see data:text/plain;base64," + b64(b"my TFN: 865 414 088, please keep it"))).encode()
    assert Pseudonyms.media_count(body) == 0 and find_personal_ids(Pseudonyms.readable_text(body, pieces=True)) == ["tax file number"]


@pytest.mark.parametrize("piece", ["data:", "data:image/png;base64,", "iVBORw0KGgo", "JVBERi0", "%89PNG", "A" * 76 + "\n", "data:;", "data%3A", "25504446", "UklGR", "/9j/", "a;b,"])
def test_long_texts_of_such_pieces_stay_quick(piece):
    text = piece * (1_000_000 // len(piece))
    at = time.process_time()
    pasted.files_in(text)
    assert time.process_time() - at < 2.0


# ------------------------------------------------------------------------------------------------ AUD-75: codes with more digits in front
@pytest.mark.parametrize(("text", "kind"), [
    ("TFN: &#123456865414088", "TFN"), ("Card: &#1234564532015112830366", "CARD"), ("TFN: &#0865.414.088", "TFN"), ("TFN: &#0865\r414088", "TFN"), ("TFN: 1&#568865414088", "TFN"), ("TFN: %0865414088", "TFN"),
    ("Card: %04532015112830366", "CARD"), (f"&#0400002000010050{B}N{{DIGIT THREE}}", "CARD"), ("Medicare: &#5286342123456701", "MEDICARE"), ("Card: &#12453.201.5112830366 2026", "CARD"), ("TFN: &amp;#123456865-414-088", "TFN"), ("https://a.example/?n=Card%3A%20%2504532015112830366&l=en", "CARD")])
def test_a_number_behind_more_digits_is_found(text, kind):
    table = Pseudonyms()
    out = table.replace_text(text)
    assert find_personal_ids(text) and f"[{kind}_1]" in out and not find_personal_ids(out) and table.restore_text(out) == text
    assert not any(n in mask(text) for n in ("414088", "414.088", "830366", "456701"))


@pytest.mark.parametrize("n", [7, 8, 9, 40, 300])
def test_a_label_in_front_of_many_signs_counts(n):
    for text in (f"TFN {'&amp;' * n}{TFN}", f"TFN:{'&amp;' * n}{TFN}", f"TFN: {'&' * n}{TFN}", f"Card: {'&amp;' * n}{CARD}"):
        assert find_personal_ids(text) and "414088" not in mask(text) and "830366" not in Pseudonyms().replace_text(text)


@pytest.mark.parametrize("text", ["TFN &#1234567890123456", "Order &#123456865414088", "Card &#8217;s 12345678 and 2026", "TFN form%0A12345678", "tfn %0A%0A20270101 1200"])
def test_other_digits_behind_a_code_stay(text):
    assert find_personal_ids(text) == [] and Pseudonyms().replace_text(text) == text


# ------------------------------------------------------------------------------------------------ AUD-72, 73, 74, 79: in pieces
PIECES = [("TFN: 865 41", "4 088"), ("my TFN: 865", "   \n  414088"), ("TFN: 865\u200b", "\u200b 414 088"), ("Card: 4532 0151", "1283 0366"), ("Card: 4532 01", "51 1283", "0366"), ("TFN: &#56;65", "414088"), ("TFN: &", "#56;65414088"),
          ("Medicare: 2123 4", "5670 1"), ("TFN: 8", "6", "5", "4", "1", "4", "0", "8", "8"), ("TFN: %3", "8865414088")]


def shapes(*parts: str):
    text = [{"type": "text", "text": p} for p in parts]
    yield "messages", chat(*parts)
    yield "parts", {"model": "m", "messages": [{"role": "user", "content": text}]}
    yield "answers", {"model": "m", "messages": [{"role": "user" if i % 2 == 0 else "assistant", "content": p} for i, p in enumerate(parts)]}
    yield "document", {"model": "m", "messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": parts[0]}}, *text[1:]]}]}
    yield "tool calls", {"model": "m", "messages": [{"role": "assistant", "tool_calls": [{"id": str(i), "type": "function", "function": {"name": "say", "arguments": json.dumps({"t": p})}} for i, p in enumerate(parts)]}]}
    yield "tool use", {"model": "m", "messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": str(i), "name": "say", "input": {"t": p}} for i, p in enumerate(parts)]}]}


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refuse", "replace"])
async def test_a_number_in_pieces_is_kept_back(tmp_path, action):
    async with Gate(tmp_path, personal_id_action=action) as g:
        for parts in PIECES:
            for name, body in shapes(*parts):
                status, sent, _ = await g.send(body)
                assert (status, sent) == (403, ""), (name, parts)
        for parts in (("I have 865", "414 088 people live there"), ("TFN: 865", "Ok, what next? 414 is the area code"), ("Pick 1, 2 or 3", "2", "3", "1"), ("Your TFN has 9", "digits, 12 letters")):
            for name, body in shapes(*parts):
                assert (await g.send(body))[0] == 200, (name, parts)


@pytest.mark.anyio
async def test_a_key_in_two_pieces_is_replaced(tmp_path):
    """By default, without X09: credentials never leave in Protect."""
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json("ok")))
    async with running_app(tmp_path, up, mode="enforce") as (_, client):
        for key in (KEY, AWS, "sk-proj-" + KEY[4:]):
            for at in (2, 6, 14, len(key) - 6):
                for name, body in shapes(f"token {key[:at]}", key[at:]):
                    r = await client.post("/openai/v1/chat/completions", headers={"Authorization": "Bearer sk-test"}, json=body)
                    sent = up.requests[-1].content.decode() if r.status_code == 200 else ""
                    assert not (key[:at] in sent and key[at:] in sent) or at == 2, (name, at, sent)
                    assert key[at:] not in sent, (name, at, sent)
        body = chat("use ghp_ tokens", "They start with ghp_ and have 36 letters", "sk-learn is", "installed already, version 1.4.2")
        r = await client.post("/openai/v1/chat/completions", headers={"Authorization": "Bearer sk-test"}, json=body)
        assert r.status_code == 200 and json.loads(up.requests[-1].content)["messages"] == body["messages"]


# ------------------------------------------------------------------------------------------------ AUD-78 and P2 c: signs between the groups
@pytest.mark.parametrize("sep", [".", "\n", "\t", "\r\n", " . ", "_", "/", ":", "&nbsp;", "&#160;", "%20"])
def test_a_labelled_card_split_by_any_sign(sep):
    for text in (f"Card: 4532{sep}0151{sep}1283{sep}0366", f"card number 4532{sep}015112830366", f"Card: 453{sep}2015112830366"):
        if sep == "\n" and "453\n" in text:
            continue
        assert "card number" in find_personal_ids(text), ascii(text)
        assert "830366" not in mask(text) and "0366" not in Pseudonyms().replace_text(text)


@pytest.mark.parametrize("text", ["BSB; 062-000; account 12345678", "BSB (062-000) account 12345678", "BSB[062-000]", "BSB:\t062-000", "BSB\n062-000", "BSB: &#48;62-000", "BSB:&nbsp;&#48;62-000", "BSB: \u00a0&#48;62-000", "BSB&#58; &#48;&#54;&#50;-000"])
def test_a_bank_number_behind_other_signs(text):
    assert find_personal_ids(text) and "062-000" not in mask(text) and "62-000" not in Pseudonyms().replace_text(text)


@pytest.mark.parametrize("text", ["version 4.532.0151", "Card: 12.50", "192.168.10.20 card reader", "2026.12.31.4532 card", "card 4532 0151 1283 0367", "BSB branch 062", "BSB; see page 12"])
def test_what_looks_a_little_like_one_stays(text):
    assert find_personal_ids(text) == []


# ------------------------------------------------------------------------------------------------ keys with a no-break space in them
WIDE = ["\u00a0", "\u202f", "\u3000", "\u2009", "&nbsp;", "&#160;", "&#xA0;", "%C2%A0", "%E3%80%80", f"{B}u00a0", f"{B}xa0"]


@pytest.mark.parametrize("wide", WIDE, ids=ascii)
def test_a_key_with_a_wide_space_goes_up_to_its_end(wide):
    """M20: found before, but what stood behind the space went out."""
    for key in (KEY, AWS, "sk-proj-" + KEY[4:], "glpat-" + "aB3dE5gH7jK9mN1pQ3sT", "xoxb-" + "123456789012-aBcDeFgHiJkLmNoPqRsTuVwX"):
        for at in range(1, len(key)):
            text = f"token {key[:at]}{wide}{key[at:]} and more"
            table = Pseudonyms()
            table.secrets = True
            out = table.replace_text(text)
            assert out == "token [SECRET_1] and more" and table.restore_text(out) == text, ascii(text)
            assert find_secrets(text) and mask(text).startswith("token [") and mask(text).endswith("] and more")


@pytest.mark.parametrize("text", ["use sk-learn\u00a0and\u00a0pandas\u00a0for\u00a0regression models", "sk-learn&nbsp;1.4&nbsp;and&nbsp;pandas&nbsp;for&nbsp;statistics", "the prefix ghp_\u00a0is followed by thirty-six letters", "AKIA\u00a0is how such an id begins",
                                  "ghp_ aB3dE5gH7jK9 mN1p", "hf_\u3000\u4e2d\u6587\u8aaa\u660e", "token\u00a0ghp_ and\u00a0so\u00a0on\u00a0and\u00a0so\u00a0forth"])
def test_words_joined_by_wide_spaces_are_no_key(text):
    assert find_secrets(text) == [] and secret_spans(text) == []


def test_the_word_behind_a_key_stays():
    for word in ("and more", "is used by CI3", "I want", "thanks"):
        assert mask(f"{KEY}\u00a0{word}") == f"[github_token]\u00a0{word}"


# ------------------------------------------------------------------------------------------------ AUD-76: a limit on the time
def test_a_check_stops_when_its_time_is_up():
    text = "TFN: &#56123456789 " * 60_000
    at = time.process_time()
    with pytest.raises(TooSlow), within(0.2):
        personal_id_spans(text, len(text))
    assert time.process_time() - at < 1.5
    assert find_personal_ids("TFN: 865414088") == ["tax file number"]  # and there is no limit left behind


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refuse", "replace"])
async def test_what_takes_too_long_counts_as_unread(tmp_path, monkeypatch, action):
    from haltdog.core import Watchdog
    monkeypatch.setattr(Watchdog, "_ID_SCAN_SECONDS", 0.05)
    async with Gate(tmp_path, personal_id_action=action) as g:
        status, sent, said = await g.send("TFN: &#56123456789 " * 20_000)
        assert (status, sent) == (403, "") and "in time" in said
        assert (await g.send("hello"))[0] == 200


@pytest.mark.anyio
async def test_without_x09_such_a_text_goes_and_a_plain_key_in_it_does_not(tmp_path, monkeypatch):
    from haltdog.core import Watchdog
    monkeypatch.setattr(Watchdog, "_ID_SCAN_SECONDS", 0.05)
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json("ok")))
    async with running_app(tmp_path, up, mode="enforce") as (_, client):
        long = "TFN: &#56123456789 " * 20_000
        for text, status in ((long, 200), (f"{long} {KEY}", 403)):
            r = await client.post("/openai/v1/chat/completions", headers={"Authorization": "Bearer sk-test"}, json=chat(text))
            assert r.status_code == status


# ------------------------------------------------------------------------------------------------ P2 a: titles
@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refuse", "replace"])
async def test_titles_and_lists_show_no_number(tmp_path, action):
    texts = ["BSB; 062-000; account 12345678", "BSB (062-000)", "BSB[062-000] acc 12345678", "BSB:\t062-000", "BSB\n062-000", "BSB: &#48;62-000", "Card: 4532\n0151\n1283\n0366", "Card: 453.2015112830366", "TFN: &#123456865414088"]
    async with Gate(tmp_path, personal_id_action=action, record_level=1) as g:
        for i, text in enumerate(texts):
            await g.send(text, headers={"x-haltdog-session": f"s{i}"})
        await g.wd.drain()
        kept = json.dumps((await g.client.get("/api/v1/sessions")).json(), ensure_ascii=False)
        for row in (await g.client.get("/api/v1/sessions")).json():
            kept += (await g.client.get(f"/api/v1/sessions/{row['id']}")).text
        assert len(kept) > 200 and not any(n in kept for n in ("062-000", "62-000", "12345678", "830366", "0366", "414088")), kept


# ------------------------------------------------------------------------------------------------ P2 b: uploads and files sent by themselves
def upload(data: bytes, name: str, kind: str) -> dict:
    return {"files": {"file": (name, data, kind)}, "data": {"purpose": "assistants"}}


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refuse", "replace"])
async def test_an_upload_is_refused_with_its_reason_and_goes_with_warn(tmp_path, action):
    plain = PNG.replace(b"TFN: 865 414 088", b"a red ball here ")
    for media, status in (("refuse", 403), ("warn", 200)):
        (tmp_path / media).mkdir()
        async with Gate(tmp_path / media, personal_id_action=action, personal_id_media=media) as g:
            for kw in (upload(plain, "a.png", "image/png"), upload(FLATE, "a.pdf", "application/pdf"), {"content": plain, "headers": {"Content-Type": "image/png"}}):
                got, sent, said = await g.send(None, "/openai/v1/files", **kw)
                assert got == status, (media, said)
                if media == "refuse":
                    assert sent == "" and "attachment" in said and "personal_id_media" in said and "Settings > Privacy" in said
                else:
                    assert plain.decode("latin-1") in sent or FLATE.decode("latin-1") in sent
            for data in (PDF, b"my TFN: 865 414 088", "my TFN: 865 414 088".encode("utf-16"), b"note=TFN%3A+865+414+088"):  # what can be read in it is read
                got, sent, said = await g.send(None, "/openai/v1/files", **upload(data, "a.txt", "text/plain"))
                assert (got, sent) == (403, ""), (media, data)


# ------------------------------------------------------------------------------------------------ P3 d: a healthcare number, or an order's
@pytest.mark.parametrize("text", ["Reference 8003608833357361 for the shipment", "order no. 8003608833357361", "tracking: 8003608833357361", "invoice #8003608833357361"])
def test_the_number_of_an_order_is_no_healthcare_identifier(text):
    assert find_personal_ids(text) == [] and Pseudonyms().replace_text(text) == text  # (a record, which only a person reads, still hides it)


@pytest.mark.parametrize("text", ["8003608833357361", "IHI 8003608833357361", "8003 6088 3335 7361", "patient reference 8003608833357361", "Medicare, order 8003608833357361", "Reference 8003 6088 3335 7361"])
def test_a_healthcare_identifier_is_still_found(text):
    assert find_personal_ids(text) == ["Individual Healthcare Identifier"]


def test_random_ids_are_no_numbers():
    """Found by scripts/benchmark_redaction.py: one random id in 1,000 passed for an IBAN or a tax file number."""
    for text in ("de242b86-90d1-455d-805a-2ba26b665e42", "ef236471-4704-4ed3-b328-2cc63e6d914c", "ca680031-408f-42a2-b6ba-e4c99e980fae", "session 7d26e5e1-e6d5-4041-a704-566776b9f0ad closed", '{"id": "BC524332-122B-4FBB-B741-71F047DF309D"}'):
        assert find_personal_ids(text) == [] and personal_id_spans(text) == [], text
    assert find_personal_ids("de242b86-90d1-455d-805a-2ba26b665e42 TFN 865414088") == ["tax file number"]
    assert find_personal_ids("DE89 3704 0044 0532 0130 00") == ["IBAN"] and find_personal_ids("DE89-3704-0044-0532-0130-00") == ["IBAN"]


def test_the_benchmark_of_redaction():
    """scripts/benchmark_redaction.py on a small set: nothing readable left, nothing harmless flagged."""
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parent.parent / "scripts" / "benchmark_redaction.py"
    spec = importlib.util.spec_from_file_location("benchmark_redaction", path)
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    got = bench.run(bench.DEV_SEED, 300)
    assert (got["hidden"], got["put_back"], got["flagged"]) == (300, 300, 0), (got["left"], got["flagged_texts"])
    assert "| dev | 5 | 5 " in bench.markdown(bench.report(5)) and len(bench.rules_hash()) == 64
    assert bench.readable_in("865414088", "x &#56;65 414 088") and not bench.readable_in("865414088", "TFN: [TFN_1]")


def test_the_readings_are_not_shared_between_threads():
    """The time limit belongs to the call that set it."""
    import threading
    out = []
    with pytest.raises(TooSlow), within(0.0):
        t = threading.Thread(target=lambda: out.append(find_personal_ids("TFN: &#56865414088 " * 50)))
        t.start()
        t.join()
        for _ in range(1000):
            mask_mod._tick()
    assert out == [["tax file number"]]
