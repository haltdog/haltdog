"""After round 9: a number run into an HTML code is read as it stands and as it decodes, and the refusal of a file that can't be
read says why and how to change it."""

import base64
import json
import random
import time

import httpx
import pytest

from haltdog.rules.mask import find_personal_ids, mask, personal_id_spans
from haltdog.rules.pseudonym import Pseudonyms
from helpers import Upstream, anthropic_body, anthropic_json, running_app

TFN = "865414088"
# what stands in front of the whole number, or in place of its first digit
GLUED = {
    "no semicolon": "&#56865414088", "no semicolon, first digit coded": "&#5665414088", "zeros": "&#00056865414088", "twice coded": "&amp;#56865414088",
    "three times coded": "&amp;amp;#x38865414088", "semicolon": "&#56;865414088", "semicolon, first digit coded": "&#56;65414088",
    "hex": "&#x38865414088", "hex, capital": "&#X38865414088", "hex, first digit coded": "&#x3865414088", "hex, semicolon": "&#x38;865414088",
    "hex, semicolon, first digit coded": "&#x38;65414088", "hex, zeros": "&#x00038865414088", "no character": "&#865414088", "no character, semicolon": "&#865414088;",
    "no character, hex": "&#x865414088", "no character, hex, semicolon": "&#x865414088;", "no character, glued, semicolon": "&#56865414088;",
    "no character, first digit coded": "&#5665414088;", "no character, hex, first digit coded": "&#x3865414088;", "spaces": "&#56 865 414 088", "spaces, semicolon": "&#56;865 414 088",
    "spaces inside": "&#865 414 088", "dashes, hex": "&#x865-414-088", "percent": "%38865414088", "u": "\\u0038865414088", "x": "\\x38865414088",
    "sign coded too": "%26%2356865414088", "named percent": "&percnt;38865414088"}


@pytest.mark.parametrize("name", GLUED)
def test_a_number_run_into_a_code_is_found_and_replaced(name):
    for text in (f"TFN: {GLUED[name]}", f"my tax file number is {GLUED[name]}, thanks"):
        assert find_personal_ids(text) == ["tax file number"], text
        assert "[tfn]" in mask(text) and "5414" not in mask(text), mask(text)
        table = Pseudonyms()
        out = table.replace_text(text)
        assert "[TFN_1]" in out and "5414" not in out and "414 088" not in out and not find_personal_ids(out), out
        assert table.restore_text(out) == text
        assert "5414" not in table.replace_text(f"confirm {GLUED[name]} please")  # and in a later message, without its label


def _tfn(rnd):
    while True:
        d = [rnd.randrange(1, 10), *(rnd.randrange(10) for _ in range(8))]
        if sum(a * b for a, b in zip(d, (1, 4, 3, 7, 5, 8, 6, 9, 10), strict=True)) % 11 == 0:
            return "".join(map(str, d))


def test_any_number_in_any_of_these_ways():
    rnd = random.Random(9)
    for _ in range(60):
        n, code = _tfn(rnd), str(rnd.randrange(10))
        c = ord(code)
        for text in (f"&#{c}{n}", f"&#x{c:x}{n}", f"&#{c};{n}", f"&#x{c:x};{n}", f"&#{n};", f"&#x{n};", f"&#{ord(n[0])}{n[1:]}", f"&#x{ord(n[0]):x}{n[1:]}"):
            assert find_personal_ids(f"TFN: {text}") == ["tax file number"], text


@pytest.mark.parametrize("text", [
    "&#8364;5 and &#20013;&#25991;&#23383;&#31526;", "TFN: see the form&#8217;s page 12&#44; or call 13&#32;28&#32;61", "&#x4e2d;&#x6587; &#x1F600; &#128512;", "5&#215;7&#61;35 &#169; 2026",
    "tax file number: &#91;to be added&#93;", "<td>&#160;12&#160;345&#160;678</td>", "https://a.example/?q=%31%32&n=%3123", "TFN: &#56;", "&#0; &#1114112; &#xffffff;", "tel &#43;61 2 9999 0000",
    "color &#35;865414 or #865414", "Order &#35;865414088", "50&#37;25 off", "TFN: pending, ref %2386541"])
def test_ordinary_html_stays_as_it_is(text):
    assert not find_personal_ids(text) and not personal_id_spans(text)
    table = Pseudonyms()
    assert table.replace_text(text) == text


def test_long_texts_full_of_glued_codes_stay_quick():
    for piece in ("&#56865414088", "&#568", "&#x38;8", "%388", "&#8", "&#5 ", "&#5-5", "&#56 "):
        text = piece * (120_000 // len(piece))
        at = time.process_time()
        find_personal_ids(text)
        assert time.process_time() - at < 1.5, piece


PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00\x01\xff" * 30).decode()


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refuse", "replace"])
async def test_the_refusal_says_why_and_how_to_change_it(tmp_path, action):
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, personal_id_action=action) as (_app, client):
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})

        async def send(content, n):
            return await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": content}]), headers={"x-api-key": "k", "x-haltdog-session": n})
        picture = [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": PNG}}, {"type": "text", "text": "what is it?"}]
        r = await send(picture, "a")
        said = json.loads(r.text)["error"]["message"]
        assert r.status_code == 403 and not up.requests
        for words in ("1 attachment", "Why: ", "X09", "PDF", "also a file without any", "Settings > Privacy", "personal_id_media: warn", "HALTDOG_PERSONAL_ID_MEDIA=warn", "goes out unseen"):
            assert words in said, (words, said)
        assert "mask it" not in said
        # and what it says works
        assert (await client.put("/api/v1/settings", json={"personal_id_media": "warn"})).status_code == 200
        assert (await send(picture, "b")).status_code == 200 and len(up.requests) == 1
        # a number is another matter: nothing about files there
        if action == "refuse":
            r = await send("TFN: &#56865414088", "c")
            assert r.status_code == 403 and "personal_id_media" not in r.text and "Remove or mask it" in r.text and len(up.requests) == 1
        else:
            assert (await send("TFN: &#56865414088", "c")).status_code == 200 and b"5414" not in up.requests[-1].content and b"[TFN_1]" in up.requests[-1].content


def test_far_apart_in_a_long_text_and_quick():
    filler = "Nothing to see here & more, 100% sure.\n" * 6000
    text = f"{filler}TFN: &#56865414088\n{filler}tfn &#x865414088;, and \u200bTFN %38865414088 {filler}"
    at = time.process_time()
    assert len(personal_id_spans(text, len(text))) == 3
    assert time.process_time() - at < 3
    out = Pseudonyms().replace_text(text)
    assert "5414" not in out and out.count("[TFN_1]") == 3 and out.replace("&#56[TFN_1]", "").count(filler[:-1]) == 3
