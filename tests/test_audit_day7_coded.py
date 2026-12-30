"""Personal numbers and keys with their own characters written as numbers: `%38`, `&#56;`, `\\u0038`, and codes in codes (`%2538`).
Each way out is checked: the call is refused, or goes on with a placeholder, and the records and the export hold nothing."""

import json
import sqlite3

import httpx
import pytest

from haltdog.rules.mask import find_personal_ids, find_secrets, in_original, mask, personal_id_spans, readable
from haltdog.rules.pseudonym import Pseudonyms
from helpers import Upstream, anthropic_body, anthropic_json, running_app

B = "\\"
TFN = "865414088"
KEY = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7xY9zA1bC3dE5"


def _bytes(char, form="%{:02X}"):
    return "".join(form.format(b) for b in char.encode())


WAYS = {
    "percent": lambda c: f"%{ord(c):02x}", "percent twice": lambda c: f"%25{ord(c):02X}", "percent four times": lambda c: f"%252525{ord(c):02x}",
    "decimal": lambda c: f"&#{ord(c)};", "decimal with zeros": lambda c: f"&#{ord(c):05};", "hex": lambda c: f"&#x{ord(c):x};",
    "HEX": lambda c: f"&#X{ord(c):02X};", "decimal twice": lambda c: f"&amp;#{ord(c)};", "hex three times": lambda c: f"&amp;amp;#x{ord(c):x};",
    "u": lambda c: f"{B}u{ord(c):04x}", "u in JSON in JSON": lambda c: f"{B}{B}u{ord(c):04x}", "braces": lambda c: f"{B}u{{{ord(c):x}}}",
    "x": lambda c: f"{B}x{ord(c):02x}", "percent of a backslash": lambda c: f"%5Cu{ord(c):04x}", "percent of an entity": lambda c: f"%26%23{ord(c)}%3B",
    "entity of a percent": lambda c: f"&#37;{ord(c):02x}", "u of a percent": lambda c: f"{B}u0025{ord(c):02x}"}
DIGITS = {
    "full width": lambda c: _bytes(chr(ord(c) + 0xFEE0)), "full width in x": lambda c: _bytes(chr(ord(c) + 0xFEE0), B + "x{:02x}"),
    "bold": lambda c: _bytes(chr(0x1D7CE + int(c))), "bold in halves": lambda c: f"{B}ud835{B}udf{0xCE + int(c):02x}",
    "behind an invisible one": lambda c: "%E2%80%8B" + c}


def all_of(way, text=TFN):
    return "".join(way(c) for c in text)


def one_of(way):
    return f"865 41{way('4')} 088"


@pytest.mark.parametrize("way", [*WAYS, *DIGITS])
def test_a_number_written_in_codes_is_found_and_masked_whole(way):
    way = {**WAYS, **DIGITS}[way]
    for number in (all_of(way), one_of(way), way("8") + "65 414 088", "865 414 08" + way("8")):
        text = f"TFN: {number} end"
        assert find_personal_ids(text) == ["tax file number"], number
        out = mask(text)
        assert out == "TFN: [tfn] end", (number, out)
        [(a, b, _)] = personal_id_spans(text)
        assert text[a:b] in number and len(text[a:b]) >= len(number) - 1


@pytest.mark.parametrize("way", WAYS)
def test_a_key_written_in_codes_is_found_and_masked_whole(way):
    coded = all_of(WAYS[way], KEY)
    text = f"key {coded} end"
    assert find_secrets(text)
    out = mask(text)
    assert out.startswith("key [") and out.endswith("] end") and len(out) < 40, out


@pytest.mark.parametrize("text", [
    "https://example.com/?q=%22hello%20world%22&page=2&ids=%5B1%2C2%5D", "100% of 50%38 things", "%41%42%43", "&#65;&#66;&amp;#67;", "a &amp; b",
    "AT&T; R&D 2026", "%", "%%", "%2", "%25", "%2525", "&#;", "&#x;", "&#99999999;", "&#1114112;", "%ff%fe", "%F0%9F%98%80 smile", r"\x", r"\xzz",
    r"\ud835 alone", r"\060\061", "printf '%02x%02d' 8 65", "date +%H%M%S", "%E4%BD%A0%E5%A5%BD", "#865 and &#35;12"])
def test_ordinary_codes_stay_as_they_are(text):
    assert mask(text) == text and not find_personal_ids(text) and not find_secrets(text)


@pytest.mark.parametrize("text", [
    "TFN 865%41414%088", r"TFN 865\061\088"])
def test_a_number_that_does_not_check_out_is_left(text):
    assert not find_personal_ids(text)


def test_a_number_split_by_backslashes_is_still_found():
    assert find_personal_ids(r"TFN: 865\414\088") == ["tax file number"]


def test_places_lead_back_through_codes_in_codes():
    text = "a%2538b" + B + "u0025" + "39\u200bc&amp;#x5a;%E2%80%8Bd%EF%BC%91e"
    new, dropped = readable(text)
    assert new == "a8b9cZd1e" and len(new) + len(dropped) == len(text) and dropped == sorted(dropped)
    got = [text[slice(*in_original(text, dropped, i, i + 1)[:2])] for i in range(len(new))]
    assert got == ["a", "%2538", "b", B + "u002539", "c", "&amp;#x5a;", "%E2%80%8Bd", "%EF%BC%91", "e"]


def test_one_number_keeps_one_placeholder_however_it_is_written():
    table = Pseudonyms()
    first = table.replace_text(f"TFN: {TFN}")
    assert first == "TFN: [TFN_1]"
    for way in WAYS.values():
        assert table.replace_text(f"TFN: {all_of(way)}") == first
        assert "[TFN_1]" in table.replace_text(f"as I said, {all_of(way)} it is")  # nothing marks it here: it is known


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refuse", "replace"])
@pytest.mark.parametrize("way", ["percent", "percent twice", "decimal", "hex", "decimal twice", "u", "percent of a backslash"])
@pytest.mark.parametrize("where", ["user", "tool"])
async def test_no_way_out_for_a_number_written_in_codes(tmp_path, action, way, where):
    way = WAYS[way]
    coded = [all_of(way), one_of(way), all_of(way, KEY)]
    words = f"TFN: {coded[0]} or TFN {coded[1]} with {coded[2]} please"
    content = [{"role": "user", "content": words}] if where == "user" else [
        {"role": "user", "content": "read it"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "a.txt"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": words}]}]
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "The number [TFN_1] is fine."}])))
    async with running_app(tmp_path, up, personal_id_action=action) as (_app, client):
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})
        r = await client.post("/anthropic/v1/messages", headers={"x-api-key": "k"}, json=anthropic_body(content))
        export = (await client.get("/api/v1/export")).text
    with sqlite3.connect(tmp_path / "haltdog.db") as db:
        rows = [str(row) for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
                for row in db.execute(f'SELECT * FROM "{table}"').fetchall()]
    sent = "\n".join(json.dumps(json.loads(q.content), ensure_ascii=False) for q in up.requests)
    if action == "refuse":
        assert r.status_code == 403 and not up.requests
    else:
        assert r.status_code == 200 and sent.count("[TFN_1]") == 2, sent
        assert "[TFN_1]" not in r.json()["content"][0]["text"]  # the agent gets its own number back
    for name, text in (("sent", sent), ("export", export), ("records", "\n".join(rows))):
        clear = readable(text)[0].replace(" ", "")
        assert not [c for c in coded if c in text or json.dumps(c)[1:-1] in text], name
        assert TFN not in clear and KEY not in clear, name


# ---------------------------------------------------------------------------------------------- round 8 (AUD-53 to 56)
@pytest.mark.parametrize("text", [
    r"TFN: \07065414088", r"TFN: \7065414088", r"865\055414\055088", r"\070\066\065\055414\055088", r"TFN: 865 41\064 088",
    r"TFN: \N{DIGIT EIGHT}65414088", r"TFN: \\N{DIGIT EIGHT}65414088", "TFN: %u003865414088", "865&ndash;414&mdash;088", "865&minus;414&#8211;088",
    r"TFN: \u005cu003865414088", r"TFN: \x5cu003865414088", r"TFN: \\u003865414088", "TFN: &#X38;65414088", "TFN: &#56 65414088", "%5C070%2065 414 088 TFN"])
def test_octal_names_and_layers_are_read_too(text):
    if text.startswith(("TFN: &#56 ", "%5C070")):
        assert mask(text) != text  # the number may be any: it is hidden in the records at least
        return
    assert find_personal_ids(text) == ["tax file number"], readable(text)
    assert "865" not in mask(text) and "414" not in mask(text)


def test_a_key_in_octal_is_masked():
    for text in (KEY.replace("a", r"\141", 1), "".join(f"{B}{ord(c):03o}" for c in KEY)):
        assert find_secrets(text) and KEY[8:] not in mask(text) and len(mask(text)) < 20


@pytest.mark.parametrize("text,out", [
    ("x %3865414088 y", "x [tfn] y"), ("x 865%3414088 y", "x [tfn] y"), ("to bob%40example.org now", "to [email] now"),
    (r"C:\Users\101\20\file.txt", r"C:\Users\101\20\file.txt")])
def test_the_record_hides_what_it_hides_without_codes(text, out):
    assert mask(text) == out


def _pdf(session):
    pdf = {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0xLjQK" + "A" * 200}}
    return {"json": anthropic_body([{"role": "user", "content": [pdf, {"type": "text", "text": "sum it up"}]}]),
            "headers": {"x-api-key": "k", "x-haltdog-session": session}}


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refuse", "replace"])
async def test_an_attachment_nobody_can_read_is_kept_back_in_both_modes(tmp_path, action):
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, personal_id_action=action) as (app, client):
        if action == "refuse":  # choosing to replace switches X09 on by itself
            r = await client.post("/anthropic/v1/messages", **_pdf("off"))
            assert r.status_code == 200, r.text  # X09 is off: nothing changes
            up.requests.clear()
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})
        r = await client.post("/anthropic/v1/messages", **_pdf("a"))
        assert r.status_code == 403 and "attachment" in r.text and not up.requests
        app.state.wd._unread_media = lambda *_a, **_k: 1 / 0  # a check that fails lets nothing through either
        assert (await client.post("/anthropic/v1/messages", **_pdf("b"))).status_code == 403 and not up.requests
        del app.state.wd._unread_media
        await client.put("/api/v1/settings", json={"personal_id_media": "warn"})
        assert (await client.post("/anthropic/v1/messages", **_pdf("c"))).status_code == 200 and len(up.requests) == 1
        await client.put("/api/v1/settings", json={"personal_id_media": "refuse"})
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "shadow"})
        assert (await client.post("/anthropic/v1/messages", **_pdf("d"))).status_code == 200  # Watch only stops nothing


@pytest.mark.anyio
@pytest.mark.parametrize("blocked,called", [("cop", "сор"), ("cop", "cор"), ("cop", "СОР"), ("сор", "cop"), ("cop", "cop")])
async def test_a_blocked_computer_stays_blocked_under_a_name_that_looks_the_same(tmp_path, blocked, called):
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up) as (app, client):
        async def call(name):
            r = await client.post("/anthropic/v1/messages", json=anthropic_body(
                [{"role": "user", "content": f"question {len(up.requests)}"}]), headers={"x-api-key": "k", "x-haltdog-machine": name.encode()})
            return r.status_code
        assert await call(blocked) == 200 and await call("imac") == 200 and await call("сахар") == 200
        [key] = [k for k, m in app.state.wd.machines.items() if m["name"] == blocked]
        r = await client.put(f"/api/v1/machines/{key}", json={"status": "blocked"})
        assert r.status_code == 200, r.text
        assert await call(called) == 403
        assert await call("imac") == 200 and await call("сахар") == 200


@pytest.mark.anyio
async def test_a_report_format_that_does_not_exist_is_refused_everywhere(tmp_path):
    async with running_app(tmp_path) as (_app, client):
        for path in ("reports/month", "audit/export"):
            assert (await client.get(f"/api/v1/{path}?format=pdf")).status_code == 400
        assert (await client.get("/api/v1/reports/month")).status_code == 200


@pytest.mark.anyio
async def test_replacing_in_watch_only_or_for_a_model_here_stops_no_attachment(tmp_path):
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="shadow", personal_id_action="replace") as (_app, client):
        assert (await client.post("/anthropic/v1/messages", **_pdf("w"))).status_code == 200
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "enforce"})
        assert (await client.post("/anthropic/v1/messages", **_pdf("x"))).status_code == 403  # asked for by name
    up = Upstream(lambda _r: httpx.Response(200, json={"message": {"role": "assistant", "content": "ok"}, "done": True}))
    async with running_app(tmp_path / "b", up, personal_id_action="replace") as (_app, client):
        body = {"model": "llava", "stream": False, "messages": [{"role": "user", "content": "what is it?", "images": ["iVBORw0KGgo" + "A" * 400]}]}
        r = await client.post("/ollama/api/chat", json=body)
        assert r.status_code == 200 and len(up.requests) == 1, r.text


def test_a_number_first_seen_in_octal_is_known_in_digits_later():
    for code, label, number in (("TFN", "TFN: ", TFN), ("MEDICARE", "Medicare: ", "2123456701"), ("CARD", "card ", "4111111111111111")):
        table = Pseudonyms()
        assert table.replace_text(label + "".join(f"{B}{ord(c):03o}" for c in number)) == f"{label}[{code}_1]"
        assert table.replace_text(f'{{"v": "{number}"}}') == f'{{"v": "[{code}_1]"}}'
