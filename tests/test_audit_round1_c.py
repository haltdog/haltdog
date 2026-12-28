"""Audit round 1, batch C (P2): each test failed before its fix.

AUD-10 a placeholder written with JSON-escaped brackets came back unrestored; AUD-11 records cut from the end of
the audit log or of an export did not show, a cell starting with ' changed on its way through the CSV, several
Haltdogs on one Postgres could fork the chain, and record level 2 kept personal identifiers in tool arguments."""

import json

import httpx
import pytest

from haltdog.__main__ import main as cli
from haltdog.auditlog import audit_key, read_export, to_csv, verify_rows
from haltdog.rules.pseudonym import Pseudonyms
from haltdog.store import SqlRepository
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

TFN = "123 456 782"


# ---------------------------------------------------------------------------------------------- AUD-10
def test_aud10_escaped_placeholders_are_restored():
    t = Pseudonyms()
    assert t.replace_text(f"TFN {TFN}") == "TFN [TFN_1]"
    assert t.restore_text('{"tfn": "\\u005bTFN_1\\u005d"}') == '{"tfn": "' + TFN + '"}'
    assert t.restore_text('{"tfn": "\\u005BTFN_1]"}') == '{"tfn": "' + TFN + '"}'
    raw = json.dumps({"content": [{"type": "text", "text": "x"}], "note": "\\u005bTFN_1\\u005d"}).encode()
    assert TFN.encode() in t.restore_body(raw.replace(b"\\\\u", b"\\u"))
    assert t.restore_text("[TFN_9]") == "[TFN_9]"  # not in the table: left as written


async def test_aud10_a_streamed_tool_call_with_an_escaped_placeholder_gets_the_real_value(tmp_path):
    def answer(request):
        events = [
            {"type": "message_start", "message": {"id": "m", "model": "claude-sonnet-5-6", "usage": {"input_tokens": 5}}},
            {"type": "content_block_start", "index": 0,
             "content_block": {"type": "tool_use", "id": "tu_1", "name": "lodge", "input": {}}},
            {"type": "content_block_delta", "index": 0,
             "delta": {"type": "input_json_delta", "partial_json": '{"tfn": "\\u005bTFN_1\\u005d"}'}},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 5}},
            {"type": "message_stop"}]
        body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    hdr = {"x-api-key": "k", "x-haltdog-agent": "bookkeeper", "x-haltdog-session": "t-1"}
    async with running_app(tmp_path, Upstream(answer), mode="enforce") as (_app, client):
        await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())
        assert (await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "enforce"})).status_code == 200
        assert (await client.put("/api/v1/agents/bookkeeper/config",
                                 json={"personal_id_action": "replace"})).status_code == 200
        r = await client.post("/anthropic/v1/messages", headers=hdr,
                              json=anthropic_body([{"role": "user", "content": f"Lodge for TFN {TFN}"}], stream=True))
        parts = [json.loads(line[6:]) for line in r.text.splitlines() if line.startswith("data: ")]
        args = "".join(p["delta"]["partial_json"] for p in parts if p.get("type") == "content_block_delta")
        assert json.loads(args) == {"tfn": TFN}


# ---------------------------------------------------------------------------------------------- AUD-11
async def _repo(tmp_path, n=4):
    repo = SqlRepository(f"sqlite+aiosqlite:///{tmp_path / 'a.db'}")
    repo.audit_head = tmp_path / "audit-head.json"
    await repo.init()
    for i in range(n):
        await repo.audit("dashboard", "settings_changed", {"i": i})
    return repo


def _verify(path):
    with pytest.raises(SystemExit) as e:
        cli(["audit", "verify", str(path)])
    return e.value.code


async def test_aud11_records_cut_from_the_end_of_the_log_show(tmp_path):
    from sqlalchemy import delete, func, select

    from haltdog.store.schema import audit_log

    repo = await _repo(tmp_path)
    assert await repo.verify_audit_chain()
    async with repo.engine.begin() as conn:
        top = (await conn.execute(select(func.max(audit_log.c.seq)))).scalar()
        await conn.execute(delete(audit_log).where(audit_log.c.seq == top))
    assert verify_rows(await repo.audit_rows()).ok  # the chain alone cannot tell
    assert not await repo.verify_audit_chain()  # the newest record kept beside the database can
    await repo.close()


async def test_aud11_an_export_cut_short_is_broken(tmp_path, capsys, monkeypatch):
    repo = await _repo(tmp_path)
    # the end line is signed with this computer's audit key, which verify finds in the data folder (D4B2-P1-09)
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    text = to_csv(await repo.audit_rows(), None, audit_key(tmp_path, create=True))
    await repo.close()
    whole = tmp_path / "whole.csv"
    whole.write_text(text, encoding="utf-8")
    assert _verify(whole) == 0
    lines = text.splitlines(keepends=True)
    cut = tmp_path / "cut.csv"
    cut.write_text("".join(lines[:-2] + lines[-1:]), encoding="utf-8")  # last record gone, end line kept
    assert _verify(cut) == 1
    assert "cut short" in capsys.readouterr().out
    old = tmp_path / "old.csv"  # no end line: not accepted (D3-P2-02), unless it says it is from before 0.2
    old.write_text("".join(lines[:-1]), encoding="utf-8")
    assert _verify(old) == 1
    assert "no end line" in capsys.readouterr().out
    with pytest.raises(SystemExit) as e:
        cli(["audit", "verify", str(old), "--allow-no-end"])
    assert e.value.code == 0 and "no end line" in capsys.readouterr().out


async def test_aud11_json_export_has_an_end_and_is_checked(tmp_path, capsys):
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200, json=anthropic_json([])))) as (_app, client):
        await client.post("/api/v1/mode", json={"mode": "shadow"})
        await client.post("/api/v1/mode", json={"mode": "enforce"})
        data = (await client.get("/api/v1/audit/export?format=json")).json()
    assert data["end"]["records"] == len(data["entries"]) >= 2
    data["entries"] = data["entries"][:-1]
    f = tmp_path / "cut.json"
    f.write_text(json.dumps(data), encoding="utf-8")
    assert _verify(f) == 1


def test_aud11_a_cell_starting_with_a_quote_survives_the_csv():
    from haltdog.auditlog import chain_hash, GENESIS

    rows = []
    prev = GENESIS
    for i, who in enumerate(["'=SUM(A1)", "'plain", "=1+1", "'", "ok"]):
        h = chain_hash(prev, 1000 + i, who, "'-event", {})
        rows.append({"seq": i + 1, "ts_ms": 1000 + i, "who": who, "event": "'-event", "detail": {},
                     "prev_hash": prev, "hash": h})
        prev = h
    back = read_export(to_csv(rows))
    assert [r["who"] for r in back] == [r["who"] for r in rows]
    assert verify_rows(back).ok


def test_aud11_postgres_writers_take_turns():
    import inspect

    from haltdog.store.repository import SqlRepository as R

    assert "pg_advisory_xact_lock" in inspect.getsource(R._write_audit)


async def test_aud11_record_level_2_masks_identifiers_in_tool_arguments(tmp_path):
    def answer(request):
        return httpx.Response(200, json=anthropic_json(
            [{"type": "tool_use", "id": "tu_1", "name": "lookup_customer",
              "input": {"email": "jane.citizen@example.com", "phone": "0412 345 678"}}], stop="tool_use"))

    hdr = {"x-api-key": "k", "x-haltdog-agent": "shop", "x-haltdog-session": "s-1"}
    async with running_app(tmp_path, Upstream(answer), record_level=2) as (app, client):
        assert (await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())).status_code == 200
        await app.state.wd.drain()
        steps = (await client.get("/api/v1/sessions/s-1")).text
        assert "lookup_customer" in steps and "jane.citizen" not in steps and "345 678" not in steps
