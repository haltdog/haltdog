"""Round 11 of the audit (AUD-68 to 71): line ends other than `\\n`, signs that look like a space, marks of every script, `&Amp`, zeros in
front of a number, and a number cut in two by the end of a message."""

import json
import sys
import time
import unicodedata

import httpx
import pytest

from haltdog.rules import marks
from haltdog.rules import mask as mask_mod
from haltdog.rules.mask import TOO_DEEP, find_personal_ids, find_secrets, mask, personal_id_spans, readable, secret_spans
from haltdog.rules.pseudonym import Pseudonyms
from helpers import Upstream, anthropic_json, running_app

TFN, CARD, MEDICARE = "865414088", "4532015112830366", "2123456701"
KEY = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7xY9zA1bC3dE5"
LINES = ["\r", "\u2028", "\u2029"]
BLANKS = ["\u2800", "\u303f", "\u2420", "\u2422", "\u2423", "\ufffc", "\U00013441", "\U00013442", "\U0001d159"]
MARKS = ["\u0301", "\u0483", "\u0488", "\u05b0", "\u064e", "\u0e31", "\u093c", "\u093e", "\u20dd", "\u302a", "\u3099", "\U0001e8d0", "\U00011001"]


def gone(text: str, *parts: str) -> None:
    """Found, replaced, put back and hidden."""
    table = Pseudonyms()
    table.secrets = True
    out = table.replace_text(text)
    hidden = mask(text)
    assert not any(p in o for p in parts for o in (out, hidden)), (ascii(out), ascii(hidden))
    assert table.restore_text(out) == text


# ------------------------------------------------------------------------------------------------ AUD-68, AUD-69
@pytest.mark.parametrize("sep", LINES + BLANKS + MARKS, ids=lambda c: f"U+{ord(c):04X}")
def test_a_number_or_a_key_split_by_what_nobody_sees_is_found(sep):
    for label, value, cuts in (("TFN: ", TFN, (3, 5)), ("Card: ", CARD, (4, 7, 11)), ("Medicare: ", MEDICARE, (4, 8))):
        for at in cuts:
            text = f"{label}{value[:at]}{sep}{value[at:]}"
            assert find_personal_ids(text), ascii(text)
            gone(text, value[at:])
    assert find_personal_ids(f"TFN: 865{sep}414{sep}088")
    for at in (3, 4, 9, 30):
        text = f"token {KEY[:at]}{sep}{KEY[at:]}"
        assert find_secrets(text) == ["github_token"], ascii(text)
        gone(text, KEY[at:])


def test_every_mark_of_unicode_is_known():
    """Compared with this Python's own table: a mark that a later Unicode adds fails here."""
    known = mask_mod._DROP
    left = [f"U+{c:04X}" for c in range(0x300, sys.maxunicode + 1) if unicodedata.category(chr(c))[0] == "M" and not known.match(chr(c))]
    assert left == [] and marks.MARKS.count("-") > 100
    assert [c for c in map(chr, range(0x300, sys.maxunicode + 1)) if unicodedata.category(c)[0] == "M" and not find_personal_ids(f"TFN: 865{c}414088")] == []


@pytest.mark.parametrize("text", ["\u092f\u0939 \u090f\u0915 \u0932\u0902\u092c\u093e \u0935\u093e\u0915\u094d\u092f \u0939\u0948 12", "\u0e19\u0e35\u0e48\u0e04\u0e37\u0e2d 865", "\u05e9\u05b8\u05c1\u05dc\u05d5\u05b9\u05dd", "\u0647\u0670\u0630\u064e\u0627",
                                  "Line one\r\nline two\r\n12\r\n34", "one\rtwo\rthree 12345\r67890", "Item\u2800\u2800\u2800Price 12", "12345\r\n67890 orders"])
def test_ordinary_writing_stays(text):
    assert find_personal_ids(text) == [] and find_secrets(text) == [] and Pseudonyms().replace_text(text) == text


def test_scripts_written_with_marks_stay_quick():
    for word in ("\u092e\u093e\u0924\u094d\u0930\u093e\u090f\u0901 ", "\u0e17\u0e35\u0e48\u0e22\u0e32\u0e27 ", "\u0637\u064e\u0648\u0650\u064a\u0644\u064c ", "\u9577\u7684\u4e2d\u6587\u3002"):
        text = word * (200_000 // len(word))
        at = time.process_time()
        assert find_personal_ids(text) == []
        assert time.process_time() - at < 1.0, ascii(word)


# ------------------------------------------------------------------------------------------------ AUD-71, and zeros in front
@pytest.mark.parametrize("amp", ["&Amp", "&aMp", "&amP", "&AMP", "&amp", "&aMp;", "&"])
@pytest.mark.parametrize("code", ["#56", "#568", "#0", "#00", "#x0", "#0\u200b", "#160", "#8217", "#x2019"])
def test_a_code_glued_to_a_number_or_a_key(amp, code):
    for label, value in (("TFN: ", TFN), ("Card: ", CARD), ("Medicare: ", MEDICARE)):
        text = f"{label}{amp}{code}{value}"
        assert find_personal_ids(text), ascii(text)
        gone(text, value)
    text = f"token {amp}{code}{KEY}"
    assert find_secrets(text) == ["github_token"], ascii(text)
    gone(text, KEY[8:])


@pytest.mark.parametrize("text", ["TFN: &#0865414088;", "TFN: %0865414088", "TFN: %26#0865414088", "TFN: &#0865 414 088", "tfn=&amp;amp;#00865414088&x=1", "TFN: %212345675", "&#568TFN: 865414088",
                                  "&#0Medicare: 2123456701", "TFN: &#08654%31%34088", "Card: &#04532 0151 %31283 0366"])
def test_zeros_and_codes_in_front_of_a_number(text):
    assert find_personal_ids(text), text
    gone(text, "865414088", "865 414 088", "212345675", "2123456701", "54%31", "0366")


@pytest.mark.parametrize("text", ["TFN: &#0865414089", "TFN form&#8217;s 12345678", "order &#0865414088", "Medicare%2020241231", "&#160;12345678", "&#8220;20013&#8221; tax file", "TFN %2020241231",
                                  "id=%0A865414088", "TFN: &#0123456789", "&#1234567890123456"])
def test_other_numbers_behind_a_code_stay(text):
    assert find_personal_ids(text) == [], text
    assert Pseudonyms().replace_text(text) == text


def test_a_word_that_ends_like_a_key_stays():
    for text in ("8" + KEY, "risk-" + "a" * 30, "xhf_" + "a" * 34, "caf%C3%A9_hf_" + "a" * 3):
        assert "github_token" not in find_secrets(text) and "huggingface_token" not in find_secrets(text), text


# ------------------------------------------------------------------------------------------------ AUD-70
def said(*contents, role="user"):
    return {"model": "m", "max_tokens": 9, "messages": [{"role": role if isinstance(c, (str, list)) else c[0], "content": c if isinstance(c, (str, list)) else c[1]} for c in contents]}


def part(text):
    return {"type": "text", "text": text}


SPLIT = {
    "two messages": said("TFN: 86541", "4088"), "an answer between": said("TFN: 86541", ("assistant", "ok"), "4088 and go on"),
    "two parts": said([part("TFN: 865"), part("414088")]), "three parts": said([part("my TFN is"), part("865"), part("414"), part("088.")]),
    "a card": said("card 4532 0151", "1283 0366"), "label behind": said("865414", "088 is my TFN"), "in codes": said("TFN: 865&#52;", "%314088"),
    "full width": said("TFN: \uff18\uff16\uff15", "\uff14\uff11\uff14088"), "a tool's result": said("TFN: 865", [{"type": "tool_result", "tool_use_id": "t", "content": [part("414088")]}]),
    "system": {**said("414088"), "system": "TFN: 865"}}


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refuse", "replace"])
async def test_a_number_cut_by_the_end_of_a_message_is_not_sent(tmp_path, action):
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, personal_id_action=action) as (_app, client):
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})
        for name, body in SPLIT.items():
            for path in ("/anthropic/v1/messages", "/openai/v1/chat/completions"):
                r = await client.post(path, json=body, headers={"authorization": "Bearer k", "x-api-key": "k"})
                assert r.status_code in (400, 403) and not up.requests, (name, path, r.text)
        r = await client.post("/openai/v1/responses", json={"model": "m", "input": [{"role": "user", "content": [{"type": "input_text", "text": "TFN: 865"}, {"type": "input_text", "text": "414088"}]}]},
                              headers={"authorization": "Bearer k"})
        assert r.status_code == 403 and not up.requests


@pytest.mark.parametrize("body", [
    said("give me 12345", "6789 more"), said("45320151", "12830366"), said("865", "414", "088"), said("TFN: 865414089", "12"), said("the TFN form has page 865", "414 pages, 088"),
    said("ACN 865", "414088 TFN later"), said("count: 4532", ("assistant", "0151"), "1283", ("assistant", "0366"))])
def test_short_answers_full_of_digits_stay(body):
    raw = json.dumps(body).encode()
    assert find_personal_ids(Pseudonyms.readable_text(raw, split=True)) == []
    assert Pseudonyms.readable_text(raw) == Pseudonyms.readable_text(raw, split=True)


def test_a_long_conversation_of_numbers_stays_quick():
    raw = json.dumps(said(*(f"TFN {i:05d}" if i % 2 else f"{i:04d}" for i in range(4000)))).encode()
    at = time.process_time()
    Pseudonyms.readable_text(raw, split=True)
    assert time.process_time() - at < 3.0


# ------------------------------------------------------------------------------------------------ speed
def test_a_text_full_of_glued_numbers_is_quick_and_not_let_through():
    text = "TFN: &#56865414089 " * 25_000  # a wrong check digit: nothing to find in the ways it is read
    at = time.process_time()
    assert TOO_DEEP in find_personal_ids(text)
    assert time.process_time() - at < 2.5
    assert personal_id_spans(text) == []  # and nothing to replace: with ``replace`` the call is refused
    few = "TFN: &#56865414088 " + "x " * 200_000
    assert find_personal_ids(few) == ["tax file number"]


@pytest.mark.parametrize("piece", ["\\", "&#0", "&#x0", "%0", "\\0", "1\r", "9\u2800", "a\u0483", "8\u0483", "&#568", "&Amp#56", "&#0865 ", "&#56&#56 "])
def test_long_texts_of_such_pieces_stay_quick(piece):
    text = piece * (120_000 // len(piece))
    at = time.process_time()
    find_personal_ids(text)
    secret_spans(text)
    assert time.process_time() - at < 2.0, piece


def test_the_readings_of_a_line_end():
    assert readable("a\rb")[0] == "a\nb" and readable("a\r\nb")[0] == "a\r\nb" and readable("a\u2028b\u2800c")[0] == "a\nb c"
    assert readable("a\rb\u2800c", mask_mod.LOOSE)[0] == "abc"


@pytest.mark.parametrize("c", ["\u2028", "\u2029", *BLANKS], ids=lambda c: f"U+{ord(c):04X}")
def test_such_a_sign_as_a_code_in_a_label_or_a_key(c):
    pair = c.encode("utf-16-be").hex()
    codes = ["".join(f"\\u{pair[i:i + 4]}" for i in range(0, len(pair), 4)), f"&#{ord(c)};", f"&#x{ord(c):x};", f"\\u{{{ord(c):x}}}", "".join(f"%{b:02X}" for b in c.encode())]
    for code in codes:
        for text in (f"M{code}edicare: {MEDICARE}", f"TFN: 865{code}414088"):
            assert find_personal_ids(text), text
        assert find_secrets(f"token {KEY[:9]}{code}{KEY[9:]}") == ["github_token"], code
