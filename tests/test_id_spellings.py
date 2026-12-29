"""X09 again, by how people really write the numbers (AI Monitor 管家's S5 on 0.5.3): other separators, a label behind
the number, an expiry date behind a card, banks by name. Each spelling is refused, replaced and hidden from the record.
Then what stays readable, and what happens when the gate fails on a body that is not JSON (D5-N2)."""

import base64
import json
import re
import sqlite3
from urllib.parse import urlencode

import httpx
import pytest

from haltdog.rules.mask import find_personal_ids, mask, personal_id_spans
from haltdog.rules.pseudonym import Pseudonyms
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

SPELLINGS = {
    "tax file number": [
        "TFN: 865;414;088", "TFN: 865'414'088", "TFN: 865\\414\\088", "TFN: (865) 414 088", "TFN: (865)(414)(088)",
        "TFN: 865~414~088", "TFN: 865+414+088", "TFN: 123.456.77", "TFN: 123/456/77", "TFN: 123_456_77", "TFN: 123;456;77",
        "865.414.088 (TFN)", "865 414 088 is my TFN", "865414088 (tax file number)", "123 456 77 (TFN)"],
    "Medicare number": [
        "Medicare: 2123;45670;1", "Medicare: 2123'45670'1", "Medicare: 2123\\45670\\1", "Medicare: (2123) 45670 1",
        "2123.45670.1 (Medicare)", "2123456701 is their Medicare number"],
    "Individual Healthcare Identifier": [
        "IHI: 8003.6088.3335.7361", "IHI: 8003/6088/3335/7361", "8003_6088_3335_7361", "8003;6088;3335;7361"],
    "bank account details": [
        "Bank details: 014-002", "BSB: 014.002", "BSB: 014/002", "BSB code 014_002", "BSB: 014.002 Account: 12345678",
        "ING 923-100 12345678", "BOQ 124-001 12345678", "ubank 670-864 12345678", "Rabobank 939-200 12345678",
        "Virgin Money 939-200 12345678", "Newcastle Permanent 611-100 12345678", "sort code 20.45.99",
        "sort code: 20/45/99 12345678"],
    "card number": [
        "card 4111.1111.1111.1111", "4111.1111.1111.1111", "4111_1111_1111_1111", "Visa: 4111/1111/1111/1111",
        "card: 4111;1111;1111;1111", "4111 1111 1111 1111 12/27 123", "4111 1111 1111 1111 123", "4111-1111-1111-1111 12/27",
        "4111111111111111 12/27 123", "7 4111 1111 1111 1111", "3782 822463 10005 1234", "amex 3782.822463.10005 12/27"],
}


@pytest.mark.parametrize("kind,text", [(k, t) for k, ts in SPELLINGS.items() for t in ts])
def test_however_it_is_written_it_is_found_replaced_and_hidden(kind, text):
    text = f"Client 9. {text}\n"
    assert find_personal_ids(text) == [kind]
    replaced = text
    for a, b, code in reversed(personal_id_spans(text)):
        replaced = replaced[:a] + f"[{code}_1]" + replaced[b:]
    for left in (replaced, mask(text), mask(text, contacts=False)):
        assert not re.search(r"\d{3}\D{0,3}\d{2,3}(?!/)", left), left


@pytest.mark.parametrize("text", [
    "Tax file due 30/06/2025, lodge by 28.10.2025", "tax file size: 123.456.78 KB", "[4111, 1111, 1111, 1111]",
    "prices 4111;1111;1111;1111", "gears 4000/4010/4020/4030 rpm", "between 100-200 bank branches", "ip 192.168.100.200",
    "order 865.414.088 shipped", "123.456 seconds at the bank", "a bank fee of 100.200 AUD", "2024_11_12_10_11_12",
    "session 2123_45670_1", "1609459200 (TFN)", "ABN 51 824 753 556 (TFN withheld)", "Medicare 1800 132 468",
    "credit card fees 2024: 1,234.56; 4,111.11", "card 4111.1111.1111.1112", "IHI: 8003.6088.3335.7362"])
def test_numbers_that_only_look_alike_still_go_out(text):
    assert find_personal_ids(text) == [] and personal_id_spans(text) == []


def test_an_ihi_comes_back_like_the_other_numbers():
    table = Pseudonyms()
    out = table.replace_text("Look up IHI 8003 6088 3335 7361")
    assert out == "Look up IHI [IHI_1]" and table.restore_text("[IHI_1] is active") == "8003 6088 3335 7361 is active"


def _hdr(session):
    return {"x-api-key": "k", "x-haltdog-agent": "bookkeeper", "x-haltdog-session": session}


async def test_the_record_of_a_stopped_command_holds_no_personal_numbers(tmp_path):
    """The command of a refused call was kept as it was, numbers in its comment included, and exported."""
    notes = ["Client TFN: 865 414 088", "Medicare: 2123 45670 1", "BSB: 014-002 Account: 12345678", "card 4111 1111 1111 1111"]
    said = iter(notes)
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json(
        [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": f"rm -rf / # {next(said)} for amy@example.com"}}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        for i in range(len(notes)):
            r = await client.post("/anthropic/v1/messages", headers={**_hdr(f"n-{i}"), "x-haltdog-agent": f"a{i}"},
                                  json=anthropic_body())
            assert r.status_code == 403
        await app.state.wd.drain()
        kept = (await client.get("/api/v1/export")).text
        evidence = [s["evidence"] for s in json.loads(kept)["signals"] if s["evidence"]]
        assert len(evidence) >= len(notes) and all("rm -rf /" in e for e in evidence)
        assert any("amy@example.com" in e for e in evidence)  # where something goes stays readable
        for number in ("865 414 088", "2123 45670 1", "014-002", "12345678", "4111 1111"):
            assert number not in kept, number


async def test_no_table_and_no_export_keeps_a_number_however_it_was_written(tmp_path):
    """0.5.3 kept 35 of these in the task's title, and more in its steps, with the default settings."""
    said = [t for ts in SPELLINGS.values() for t in ts]
    now = {}

    def answer(request):
        call = {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": f"rm -rf / # {now['t']}"}}
        return httpx.Response(200, json=anthropic_json([call if now["cmd"] else {"type": "text", "text": f"Done: {now['t']}"}]))

    async with running_app(tmp_path, Upstream(answer), mode="enforce") as (app, client):
        for i, text in enumerate(said):
            for cmd in (False, True):
                now.update(t=text, cmd=cmd)
                await client.post("/anthropic/v1/messages", headers={**_hdr(f"s{i}{cmd}"), "x-haltdog-agent": f"a{i}{cmd}"},
                                  json=anthropic_body([{"role": "user", "content": f"Job {i} of the day" if cmd else text}]))
        await app.state.wd.drain()
        exported = (await client.get("/api/v1/export?days=7")).text
    kept = [exported]
    for file in tmp_path.rglob("*.db"):
        with sqlite3.connect(file) as db:
            for (table,) in db.execute("select name from sqlite_master where type = 'table'").fetchall():
                kept += [v for row in db.execute(f"select * from {table}") for v in row if isinstance(v, str)]
    assert len(kept) > 2 * len(said)
    for text in said:
        for number in re.findall(r"\d[\d\s;'\\()~+./_-]*\d", text):
            if len(re.sub(r"\D", "", number)) >= 6:
                for form in (number, json.dumps(number)[1:-1]):
                    assert not [v[:120] for v in kept if form in v], number


def _bodies(text):
    raw = json.dumps(anthropic_body([{"role": "user", "content": text}]))
    part = b'--XYZ\r\nContent-Disposition: form-data; name="payload"\r\n\r\n'
    form = "multipart/form-data; boundary=XYZ"
    return {
        "utf-16 little": (form, part + raw.encode("utf-16-le") + b"\r\n--XYZ--\r\n"),
        "utf-16 big": (form, part + raw.encode("utf-16-be") + b"\r\n--XYZ--\r\n"),
        "base64": ("text/plain", base64.b64encode(raw.encode())),
        "form": ("application/x-www-form-urlencoded", urlencode({"payload": raw}).encode()),
    }


@pytest.mark.parametrize("action", ["refuse", "replace"])
@pytest.mark.parametrize("shape", ["utf-16 little", "utf-16 big", "base64", "form"])
async def test_a_body_it_cannot_read_is_not_sent_when_the_gate_fails(tmp_path, monkeypatch, shape, action):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        assert (await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})).status_code == 200
        assert (await client.put("/api/v1/settings", json={"personal_id_action": action})).status_code == 200
        kind, body = _bodies("Client TFN: 865 414 088")[shape]
        for broken in (False, True):
            if broken:
                monkeypatch.setattr(app.state.wd, "prepare", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
            r = await client.post("/anthropic/v1/messages", headers={**_hdr("b-1"), "content-type": kind}, content=body)
            assert r.status_code == 403 and up.requests == [], broken
        r = await client.post("/anthropic/v1/messages", headers=_hdr("b-2"), json=anthropic_body())
        assert r.status_code == 200 and len(up.requests) == 1  # what it can read, and holds nothing, still goes


@pytest.mark.parametrize("broken", [False, True])
async def test_a_key_written_in_utf_16_inside_a_form_is_not_sent(tmp_path, monkeypatch, broken):
    key = "sk-ant-api03-" + "Ab3dEf6h" * 6
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        if broken:
            monkeypatch.setattr(app.state.wd, "prepare", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
        for shape in ("utf-16 little", "utf-16 big"):
            kind, body = _bodies(f"deploy with {key}")[shape]
            r = await client.post("/anthropic/v1/messages", headers={**_hdr("k-1"), "content-type": kind}, content=body)
            assert r.status_code == 403 and up.requests == [], shape
