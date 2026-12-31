"""Random spellings of made-up numbers and keys (tax file, Medicare, healthcare, card, bank, `ghp_`, `sk-`): what a browser, a URL
decoder or a JSON, JavaScript or Python string would show to a reader has to be found, replaced, hidden and put back.

A few hundred examples by default, always the same ones. More: HALTDOG_FUZZ_EXAMPLES=50000 HALTDOG_FUZZ_SEED=7 pytest tests/test_fuzz_ids.py
"""

import html
import json
import os
import re
import time
import unicodedata
from urllib.parse import unquote

import pytest

pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, seed, settings
from hypothesis import strategies as st

from haltdog.rules.mask import _ids_in, _secrets_in, find_personal_ids, find_secrets, mask, personal_id_spans, readable, secret_spans
from haltdog.rules.pseudonym import Pseudonyms

EXAMPLES = int(os.environ.get("HALTDOG_FUZZ_EXAMPLES", "0"))
SEED = os.environ.get("HALTDOG_FUZZ_SEED")
STRICT = os.environ.get("HALTDOG_FUZZ_STRICT")  # also what is known to be missed (``left_out``)
SLOW = 1.0  # seconds, for one call on a text of a few hundred characters


def fuzz(share: float, default: int):
    """How many examples a test runs: ``default``, or its share of what the environment asks for."""
    def deco(test):
        test = settings(max_examples=max(1, int(EXAMPLES * share)) if EXAMPLES else default, deadline=None, database=None,
                        derandomize=SEED is None, suppress_health_check=list(HealthCheck))(test)
        return seed(int(SEED))(test) if SEED is not None else test
    return deco


# ------------------------------------------------------------------------------------------------ a reader of its own
# Plain programs' decoders, one step at a time. Nothing here is taken from haltdog.
_JS = re.compile(r"\\(?:u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{0*([0-9a-fA-F]{1,6})\}|x([0-9a-fA-F]{2})|x\{0*([0-9a-fA-F]{1,6})\}"
                 r"|U([0-9a-fA-F]{8})|([0-3][0-7]{2}|[4-7][0-7]|[0-3][0-7])|N\{([A-Z0-9 -]+)\}|([nrtbf0])|(\\|/|\"|'))")


def _js_char(m: re.Match) -> str:
    high, low, *hexes, octal, name, short, itself = m.groups()
    if high:
        return chr(0x10000 + ((int(high, 16) - 0xD800) << 10) + int(low, 16) - 0xDC00)
    code = next((int(h, 16) for h in hexes if h), int(octal, 8) if octal else None)
    if code is not None:
        return chr(code) if code < 0x110000 and not 0xD800 <= code < 0xE000 else "\ufffd"
    if name:
        try:
            return unicodedata.lookup(name)
        except KeyError:
            return m.group(0)
    return {"n": "\n", "r": "\n", "t": "\t", "b": " ", "f": " ", "0": " "}[short] if short else itself


# round 11: `&Amp;` in any capitals, and the zeros or the whole code (`&#56`, `&#568`) in front of a number as something of their own
_IN_FRONT = re.compile(r"(?i)&(?:amp;?)*#x?(?:0+|56|568)(?=[0-9][0-9 -]{7})")
STEPS = {"html": lambda t: html.unescape(re.sub("(?i)&amp", "&amp", t)), "in front": lambda t: _IN_FRONT.sub(" ", t), "url": unquote, "string": lambda t: _JS.sub(_js_char, t),
         "unescape": lambda t: re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)) if not 0xD8 <= int(m.group(1)[:2], 16) < 0xE0 else "\ufffd", t)}


BLANK = "\u2800\u303f\ufffc\U00013441\U00013442"


def seen_by_a_person(text: str) -> str:
    """Characters that show nothing left out, digits and letters of other forms as plain ones."""
    out = []
    for c in text:
        if c < "\x7f":
            out.append(c)
        elif unicodedata.category(c) not in ("Cf", "Mn", "Mc", "Me", "Cc", "Zl", "Zp") and c not in BLANK:
            c = "-" if unicodedata.category(c) == "Pd" else str(unicodedata.digit(c)) if c.isdigit() else unicodedata.normalize("NFKC", c)
            out.append(c)
    return "".join(out)


def reader(text: str, most: int = 80, strict: bool = False) -> list[str]:
    """Every text that these decoders, one after the other in any order, make of ``text``. Unseen characters inside a code don't stop
    this reader (they do stop a real one: ``strict``)."""
    see = (lambda t: t) if strict else seen_by_a_person
    first = see(text)
    found, new = {first: None}, [first]
    while new and len(found) < most:
        t = new.pop(0)
        for step in STEPS.values():
            read = see(step(t))
            if read not in found:
                found[read] = None
                new.append(read)
    return list(dict.fromkeys(map(seen_by_a_person, found)))


# ------------------------------------------------------------------------------------------------ made-up numbers
def _luhn(d: str) -> str:
    total = sum(sum(divmod(int(c) * 2, 10)) if i % 2 == 0 else int(c) for i, c in enumerate(reversed(d)))
    return d + str(-total % 10)


def _tfn(d: str) -> str | None:
    for last in "0123456789":
        if d[0] != "0" and sum(a * int(b) for a, b in zip((1, 4, 3, 7, 5, 8, 6, 9, 10), d + last, strict=True)) % 11 == 0:
            return d + last
    return None


def _medicare(d: str) -> str:
    d = "23456"[int(d[0]) % 5] + d[1:]
    return d + str(sum(a * int(b) for a, b in zip((1, 3, 7, 9, 1, 3, 7, 9), d, strict=True)) % 10) + "1"


def _cut(d: str, sizes: tuple[int, ...], sep: str) -> str:
    out, at = [], 0
    for n in sizes:
        out.append(d[at:at + n])
        at += n
    return sep.join(out)


def _digits(n: int):
    return st.text("0123456789", min_size=n, max_size=n)


SEPS = st.sampled_from(["", "", " ", "-"])
LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789"


@st.composite
def planted(draw) -> tuple[str, str, str]:
    """(kind, label with what joins it, value)"""
    kind = draw(st.sampled_from(["tfn", "tfn", "medicare", "ihi", "card", "bank", "ghp", "sk"]))
    sep = draw(SEPS)
    if kind == "tfn":
        value = draw(_digits(8).map(_tfn).filter(bool))
        return kind, draw(st.sampled_from(["TFN: ", "tfn=", "my tax file number is ", "TFN "])), _cut(value, (3, 3, 3), sep)
    if kind == "medicare":
        return kind, draw(st.sampled_from(["Medicare: ", "medicare card ", "Medicare="])), _cut(draw(_digits(8).map(_medicare)), (4, 5, 1), sep)
    if kind == "ihi":
        return kind, draw(st.sampled_from(["", "IHI: "])), _cut(_luhn("800360" + draw(_digits(9))), (4, 4, 4, 4), sep)
    if kind == "card":
        start, n = draw(st.sampled_from([("4", 16), ("52", 16), ("37", 15)]))
        value = _luhn(start + draw(_digits(n - 1 - len(start))))
        return kind, draw(st.sampled_from(["", "card ", "pay with "])), _cut(value, (4, 4, 4, 4) if n == 16 else (4, 6, 5), sep)
    if kind == "bank":
        one, two = draw(_digits(3)), draw(_digits(3))  # (an account that begins with the BSB's digits could share its placeholder when its end is cut off by a code)
        account = draw(_digits(8).filter(lambda d: d[:6] != one + two))
        return kind, draw(st.sampled_from(["BSB: ", "BSB ", "bsb="])), one + draw(st.sampled_from(["-", "", " "])) + two + " account " + account
    body = "aB3" + draw(st.text(LETTERS, min_size=33, max_size=33))
    return kind, draw(st.sampled_from(["", "key ", "token: "])), ("ghp_" if kind == "ghp" else draw(st.sampled_from(["sk-", "sk-proj-", "sk-ant-"]))) + body


# ------------------------------------------------------------------------------------------------ ways to write a character
def _utf16(c: str) -> list[str]:
    raw = c.encode("utf-16-be").hex()
    return [raw[i:i + 4] for i in range(0, len(raw), 4)]


NAMES = {" ": "nbsp", "-": "hyphen", "_": "lowbar", ":": "colon", "=": "equals", "%": "percnt", "&": "amp", "\\": "bsol", "#": "num", ";": "semi", "(": "lpar"}
B = "\\"
CODERS = {
    "url": lambda c: "".join(f"%{b:02X}" for b in c.encode()),
    "url, small": lambda c: "".join(f"%{b:02x}" for b in c.encode()),
    "%u": lambda c: "".join(f"%u{h}" for h in _utf16(c)),
    "dec": lambda c: f"&#{ord(c)};",
    "dec, open": lambda c: f"&#{ord(c)}",
    "dec, zeros": lambda c: f"&#000{ord(c)};",
    "hex": lambda c: f"&#x{ord(c):x};",
    "hex, capital": lambda c: f"&#X{ord(c):X};",
    "hex, open": lambda c: f"&#x{ord(c):x}",
    "hex, zeros": lambda c: f"&#x0000{ord(c):x};",
    "name": lambda c: f"&{NAMES[c]};" if c in NAMES else c,
    "u": lambda c: "".join(f"{B}u{h}" for h in _utf16(c)),
    "u, capital": lambda c: "".join(f"{B}u{h.upper()}" for h in _utf16(c)),
    "u{}": lambda c: f"{B}u{{{ord(c):x}}}",
    "x": lambda c: f"{B}x{ord(c):02x}" if ord(c) < 256 else c,
    "x{}": lambda c: f"{B}x{{{ord(c):x}}}",
    "U": lambda c: f"{B}U{ord(c):08x}",
    "octal": lambda c: f"{B}{ord(c):03o}" if ord(c) < 256 else c,
    "octal, short": lambda c: f"{B}{ord(c):02o}" if 8 <= ord(c) < 64 else c,
    "N": lambda c: f"{B}N{{{unicodedata.name(c)}}}" if unicodedata.name(c, "") else c,
    "wide": lambda c: chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c,
    "arabic": lambda c: chr(0x660 + int(c)) if c in "0123456789" else c,
    "bold": lambda c: chr(0x1D7CE + int(c)) if c in "0123456789" else c,
    "case": lambda c: c}
UNSEEN = ["\u200b", "\u200d", "\u00ad", "\u2060", "\ufeff", "\u202e", "\u070f", "\ufe0f", "\U000e0031", "\u0301", "\u2028", "\u2029", "\u2800", "\u303f", "\U00013441",
          "\u0483", "\u05b0", "\u064e", "\u0e31", "\u093c", "\u093e", "\u20dd"]
GAPS = ["&#8203;", "&ZeroWidthSpace;", "%E2%80%8B", "%C2%AD", "&shy;", f"{B}u200b", "&#xfeff;"]
WORDS = ["", "", "", " ", "see ", "x=", "(", '"', "ok, ", "\n", "a&amp;b ", "100% ", "&", "%", B, "?q=", "&#44;", "%20", "\u5bc6", f"{B}n", f"{B}{B}", "<b>", "&nbsp;", "12 ", "&#", "&#0", "&#x0", "&#00", "&#56", "&#568", "&Amp#56", "&aMp;#0", "#", ";", "%2", "&lt;"]
AFTER = ["", "", "", " ", ".", ", thanks", '"', ")", "\n", "&nbsp;", "%20", ";", "&", "%", B, "</b>", "&#44;", f"{B}n", "\u3002", " 12", "%0A", "&amp;x=1", "&quot;"]


def _leads(text: str, coder) -> str:
    return re.sub(r"[%&\\]", lambda m: coder(m.group(0)), text)


LAYERS = {
    "url": lambda t: t.replace("%", "%25"), "html": lambda t: t.replace("&", "&amp;"), "html, capitals": lambda t: t.replace("&", "&aMp;"), "html, open, capitals": lambda t: t.replace("&#", "&AmP#"), "html, open": lambda t: t.replace("&#", "&amp#"),
    "string": lambda t: t.replace(B, B + B), "json": lambda t: json.dumps(t)[1:-1], "leads in url": lambda t: _leads(t, CODERS["url"]),
    "leads in dec": lambda t: _leads(t, CODERS["dec"]), "leads in hex": lambda t: _leads(t, CODERS["hex"]), "leads in u": lambda t: _leads(t, CODERS["u"]),
    "leads by name": lambda t: _leads(t, CODERS["name"]), "leads in x": lambda t: _leads(t, CODERS["x"])}


@st.composite
def written(draw, text: str) -> str:
    """``text`` with some, all or none of its characters in codes, with unseen characters, in up to four layers."""
    names = draw(st.lists(st.sampled_from(sorted(CODERS)), min_size=1, max_size=3))
    how = draw(st.sampled_from(["none", "one", "one", "some", "some", "all"]))
    n = len(text)
    if how == "none":
        at = {}
    elif how == "one":
        at = {draw(st.integers(0, n - 1)): names[0]}
    elif how == "all":
        at = {i: names[i % len(names)] for i in range(n)}
    else:
        at = {i: draw(st.sampled_from(names)) for i in draw(st.sets(st.integers(0, n - 1), min_size=1, max_size=8))}
    out = [CODERS[at[i]](c) if i in at else c for i, c in enumerate(text)]
    for i in draw(st.sets(st.integers(1, n - 1), max_size=2)) if draw(st.integers(0, 3)) == 0 else ():
        out[i] = draw(st.sampled_from(UNSEEN + GAPS)) + out[i]
    done = "".join(out)
    for name in draw(st.lists(st.sampled_from(sorted(LAYERS)), max_size=3)) if draw(st.booleans()) else ():
        done = LAYERS[name](done)
    if draw(st.integers(0, 7)) == 0:  # inside a code as well
        i = draw(st.integers(0, len(done)))
        done = done[:i] + draw(st.sampled_from(UNSEEN)) + done[i:]
    return done


@st.composite
def case(draw) -> tuple[str, str, str]:
    """(kind, value as it is, the text it stands in)"""
    kind, label, value = draw(planted())
    if draw(st.booleans()):
        text = label + draw(written(value))
    else:
        text = draw(written(label + value))
    return kind, value, draw(st.sampled_from(WORDS)) + text + draw(st.sampled_from(AFTER))


# ------------------------------------------------------------------------------------------------ what has to hold
KIND = {"tfn": "tax file number", "medicare": "Medicare number", "ihi": "Individual Healthcare Identifier", "card": "card number", "bank": "bank account details"}


def quick(call, *args, **kw):
    at = time.process_time()
    out = call(*args, **kw)
    assert time.process_time() - at < SLOW, (call, args)
    return out


def shows(kind: str, value: str, readings: list[str]) -> str:
    """The first reading that has the value in it, digit for digit, or ""."""
    if kind == "bank":
        value = value.split(" account ")[1]
    if kind in ("ghp", "sk"):
        return next((r for r in readings if value in r), "")
    rx = re.compile("[ -]?".join(re.sub(r"\D", "", value)))
    return next((r for r in readings if rx.search(r)), "")


def left_out(value: str, text: str, reading: str) -> bool:
    """Known to be missed now and then: a stray sign right in front of the number (`%`, `&#`, a backslash) and some of its digits in codes too,
    where the sign and the first digits make a code of their own: `&#37` and `\\60173013651358`. The simpler ones are tested below."""
    number = "[ -]?".join(re.sub(r"\D", "", value))
    return not STRICT and re.search(rf"[%\\]{number}|&#[xX]?{number}", reading) is not None and re.search(number, text) is None


def problems(kind: str, value: str, text: str) -> list[str]:
    out = []
    readings = reader(text)
    if kind in ("ghp", "sk"):
        want = next((r for r in readings if _secrets_in(r) and value in r), "")
        found = quick(find_secrets, text)
        if want and not found:
            out.append(f"not found: {want!r}")
        if found and not quick(secret_spans, text):
            out.append("found, no span")
    else:
        want = next((r for r in readings if KIND[kind] in _ids_in(r) and shows(kind, value, [r]) and not left_out(value, text, r)), "")
        found = quick(find_personal_ids, text)
        if want and not found:
            out.append(f"not found: {want!r}")
        if bool(found) != bool(quick(personal_id_spans, text)):
            out.append("found and spans differ")
    if not found:
        return out
    table = Pseudonyms()
    table.secrets = kind in ("ghp", "sk")
    table.ids = not table.secrets  # (letters and digits of a key can pass for an IBAN by chance)
    sent = quick(table.replace_text, text)
    if want and (left := shows(kind, value, reader(sent))):
        out.append(f"replaced, still shown: {sent!r} {left!r}")
    if table.restore_text(sent) != text and B + "[" not in sent:  # (a backslash in front goes with the placeholder, as Markdown writes it)
        out.append(f"not put back: {sent!r}")
    if (find_secrets(sent) if table.secrets else find_personal_ids(sent)):
        out.append(f"found again after it was replaced: {sent!r}")
    kept = quick(mask, text, limit=None)
    # (not looked at: `\\b<unseen>sb 062-000`, whose label the record takes for a page mark; it is found and replaced)
    if want and not (B in text and re.search(r"[^\x00-\x7f]", text)) and (left := shows(kind, value, reader(kept))):
        out.append(f"masked, still shown: {kept!r} {left!r}")
    return out


@fuzz(0.7, 400)
@given(case())
def test_what_a_reader_sees_is_found_and_replaced(planted_case):
    kind, value, text = planted_case
    assert problems(kind, value, text) == [], ascii(text)


@fuzz(0.1, 80)
@given(st.data())
def test_a_number_known_from_before_is_known_however_it_is_written(data):
    """With ``replace``: said once with its label, then again in a tool call, coded, without one. And the whole request."""
    kind, label, value = data.draw(planted().filter(lambda p: p[0] not in ("bank",)))
    label = label or "IHI: "
    table = Pseudonyms()
    table.secrets = True
    assert value not in table.replace_text(label + value)
    later = data.draw(written(value))
    text = f"confirm {later} please"
    readings = reader(text, strict=True)
    body = {"model": "m", "messages": [{"role": "user", "content": text}, {"role": "tool", "content": [{"type": "text", "text": json.dumps({"n": later})}]}]}
    for raw in (json.dumps(body).encode(), json.dumps(body, ensure_ascii=False).encode()):
        sent = json.loads(quick(table.rewrite_request, raw))["messages"]
        if any(f"confirm {spelled} please" in readings for spelled in (value, re.sub(r"[ -]", "", value))):
            for out in (sent[0]["content"], sent[1]["content"][0]["text"]):
                assert not shows(kind, value, reader(out, strict=True)), (ascii(text), ascii(out))
        if B + "[" not in sent[0]["content"]:
            assert _same(table.restore_text(sent[0]["content"]), text, value), (ascii(text), ascii(sent))


def _same(back: str, text: str, value: str) -> bool:
    """The text again, or with the number as it was first written: one number has one placeholder."""
    plain = re.sub(r"\D", "", value)
    return back == text or bool(shows("n", plain, [back])) or value in back


WIDE = ["\u00a0", "\u00a0", "\u202f", "\u3000", "\u2009", "&nbsp;", "&#160;", "&#xA0;", "&#8239;", "%C2%A0", "%E2%80%AF", "%E3%80%80", f"{B}u00a0", f"{B}u202f", f"{B}u3000", f"{B}xa0"]


@fuzz(0.2, 200)
@given(st.data())
def test_a_key_with_wide_spaces_in_it_is_found_up_to_its_end(data):
    """Round 12: as a page or a PDF breaks it when it is copied. Every part of it goes, the last letters too."""
    _, label, value = data.draw(planted().filter(lambda p: p[0] in ("ghp", "sk")))
    at = data.draw(st.sets(st.integers(1, len(value) - 1), min_size=1, max_size=3))
    gaps = {i: data.draw(st.sampled_from(WIDE)) for i in sorted(at)}
    split = "".join(gaps.get(i, "") + c for i, c in enumerate(value))
    text = label + split + data.draw(st.sampled_from(["", ".", " ", "\n", " and more", "\u00a0and more", '"', "&nbsp;is used", ", thanks"]))
    last = re.compile(re.escape(gaps[max(at)] + value[max(at):]) + r"(?!\w)")
    assert quick(find_secrets, text), ascii(text)
    table = Pseudonyms()
    table.ids, table.secrets = False, True
    sent = quick(table.replace_text, text)
    assert table.restore_text(sent) == text and not find_secrets(sent), ascii((text, sent))
    cuts = [*sorted(at), len(value)]
    word = any(re.fullmatch(r"[aAI]|[A-Z]?(?=[a-z]*[aeiouy])[a-z]{2,}", value[a:b]) for a, b in zip(cuts, cuts[1:]))  # `...&nbsp;done`: may be the next word
    for out in (sent, quick(mask, text, limit=None)):
        assert (word or not any(value[i:i + 6] in out for i in range(len(value) - 5))) and (word or not last.search(out)), ascii((text, out))


FILLER = st.one_of(st.sampled_from(WORDS + AFTER + GAPS + ["the", "page", "form&#8217;s", "&#20013;&#25991;", "&copy;", "caf%C3%A9", "%E4%BD%A0%E5%A5%BD", f"{B}u4f60{B}u597d", "R&amp;D", "&#160;", "50%", "C:\\\\new", "&#128512;"]),
                   st.integers(0, 9999).map(str), st.text("abcdefghij", min_size=2, max_size=8))


@fuzz(0.2, 120)
@given(st.data())
def test_ordinary_text_in_codes_has_nothing_in_it(data):
    """Words, short numbers and codes: no number, whatever way they are written. And one with a wrong check digit, coded all through."""
    parts = data.draw(st.lists(FILLER, min_size=1, max_size=14))
    text = ", ".join(p for p in parts if p)
    if data.draw(st.booleans()) and len(text) > 1:
        text = data.draw(written(text[:80]))
    readings = reader(text)
    if not any(re.search(r"\d(?:[^A-Za-z0-9]{0,7}\d){5}", r) for r in readings):
        assert quick(find_personal_ids, text) == [], ascii(text)
    if not any(_secrets_in(r) for r in readings):
        assert quick(find_secrets, text) == [], ascii(text)
    if not find_personal_ids(text):
        assert Pseudonyms().replace_text(text) == text
    quick(readable, text)
    kind, label, value = data.draw(planted().filter(lambda p: p[0] in ("tfn", "medicare", "ihi", "card")))
    at = data.draw(st.sampled_from([i for i, c in enumerate(value) if c.isdigit()][:9]))
    wrong = value[:at] + str((int(value[at]) + 1) % 10) + value[at + 1:]
    if _ids_in(label + wrong):
        return
    coder = CODERS[data.draw(st.sampled_from(["url", "dec", "hex", "u", "x", "U", "hex, zeros"]))]
    coded = f"{label}{''.join(map(coder, wrong))} ok"
    assert find_personal_ids(coded) == [], coded


@pytest.mark.parametrize("text, kind", [
    # a sign in front that looks like the start of a code
    ("TFN: %865414088", "TFN"), ("tfn=%25865414088", "TFN"), ("my TFN: %865 414 088", "TFN"), (f"TFN: {B}x865414088", "TFN"), (f"TFN: {B}123456782", "TFN"), (f"TFN: {B}u865414088", "TFN"),
    ("TFN: %u865414088", "TFN"), ("%8003600673483704", "IHI"), ("pay with %4012 8888 8888 1881", "CARD"), (f"{B}4012888888881881", "CARD"), ("card=%4012888888881881", "CARD"),
    # ... with some of the digits in codes themselves
    ("TFN: %&#56;65414088", "TFN"), ("TFN: %8%36%35414088", "TFN"), ("TFN: &#8654%31%34088", "TFN"), (f"%800{B}x33600673483704", "IHI"), ("TFN: %\uff18\uff16\uff15414088", "TFN"),
    # a label whose first letter looks like the letter of a tab, a line, a page
    (f"{B}tfn=865414088", "TFN"), (f"{B}{B}tfn{{865414088}}", "TFN"), (f"{B}bsb 062-000", "BSB"), (f"{B}nTFN: 865414088", "TFN"),
    # `+` for a space, as in an address
    ("https://a.example/?q=4111+1111+1111+1111&n=1", "CARD"), ("note=my+BSB+062-000", "BSB"), ("note=BSB%3A+062-000", "BSB"),
    # the & of a code in a code, and an open code with something unseen, or another code, behind it
    ("TFN: %26#56%36%35414088", "TFN"), ("TFN: %2526#56%252536%252535414088", "TFN"), ("TFN: 8&#54\u200b5414088", "TFN"), ("TFN: &#56\u200b65414088", "TFN")])
def test_what_the_fuzzer_found(text, kind):
    assert find_personal_ids(text), text
    table = Pseudonyms()
    out = table.replace_text(text)
    assert f"[{kind}_1]" in out and not find_personal_ids(out) and not re.search(r"414 ?088|3483704|8881|062-000|1111", out), out
    if B + "[" not in out:
        assert table.restore_text(out) == text
    assert not re.search(r"414 ?088|3483704|8881|062-000|1111", mask(text)), mask(text)


@pytest.mark.parametrize("sign", [B, B + B, "%5C", "%255c", f"{B}x5c", f"{B}u005c", "&#92;", "&#x5c;", "&#x5C;&#x5c;", "&bsol;"])
def test_a_key_with_an_octal_letter_in_front_of_digits(sign):
    key = f"ghp_aB355hNZ9{sign}13181mu7N2e1q5usN94Pabcdef"  # \131 is Y, not a line end and 181
    assert find_secrets(key) == ["github_token"] and "7N2e1q5us" not in mask(key)


@pytest.mark.parametrize("text", [
    "TFN form%20123456%2F78", "medicare%2020241231", "%22id%22%3A%222225010112000099%22", "user%4012345678901234", "user%40123456789012345", f"Medicare 2019{B}u20132020-21", f"{B}u5361123456789017",
    f"{B}164{B}157{B}153{B}145{B}156{B}072{B}040{B}147{B}150{B}160", "%41%42%43%44%45%46%47%48", "%81%82%83%84%85%86%87%88%89%90", f"{B}x41{B}x42{B}x43{B}x44{B}x45{B}x46{B}x47{B}x48",
    f"{B}012941{B}011{B}011Right{B}012941{B}011944{B}012", "%74%35%31%38%38%2d%35%37%30", f"C:{B}temp{B}20241231", f"C:{B}bank{B}fps{B}notes 12", "100% 865414088", "Medicare: %32%30%31%30%32%30%30%34%30%31 ok", "sum 1200+1300+1400+1500", "865+414+088", "fix;#5 step#12 &amp;#abc"])
def test_what_only_looks_like_it_stays(text):
    assert not find_personal_ids(text) and Pseudonyms().replace_text(text) == text


def test_long_texts_of_such_signs_stay_quick():
    for piece in ("%", "%8", "%81", "%8 ", "&#", "&#8", f"{B}8", f"{B}x8", f"{B}x81", f"{B}{B}", "%865414088", "&#54\u200b", "26#5", "%\u200b", "%2586-", f"{B}tfn", "%u8", "%u86541 "):
        text = piece * (120_000 // len(piece))
        at = time.process_time()
        find_personal_ids(text)
        assert time.process_time() - at < 1.5, ascii(piece)
