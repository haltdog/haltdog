"""Audit export: the CSV/JSON an auditor downloads carries the hash chain, and `haltdog audit verify`
recomputes it offline and catches any edit, deletion or reordering."""

import csv
import io
import json

import httpx
import pytest

from haltdog.__main__ import main as cli
from haltdog.auditlog import audit_key, GENESIS, read_export, to_csv, verify_rows
from haltdog.store import SqlRepository
from helpers import Upstream, anthropic_json, running_app

pytestmark = pytest.mark.anyio


async def _repo_with_records(tmp_path, n=5):
    repo = SqlRepository(f"sqlite+aiosqlite:///{tmp_path / 'a.db'}")
    await repo.init()
    for i in range(n):
        await repo.audit("dashboard", "settings_changed", {"mode": "shadow" if i % 2 else "enforce", "i": i,
                                                           "usd": 0.1 * i, "note": "預算 A$"})
    return repo


def _verify(path):
    with pytest.raises(SystemExit) as e:
        cli(["audit", "verify", str(path)])
    return e.value.code


async def test_export_endpoint_csv_and_json_verify(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up) as (app, client):
        wd = app.state.wd
        await wd.update_settings({"mode": "shadow"})
        await wd.update_settings({"mode": "enforce", "daily_budget_usd": 2.5})
        await wd.pause_session("s1", "dashboard")
        await wd.resume_session("s1", "dashboard")

        r = await client.get("/api/v1/audit/export")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/csv")
        assert r.headers["x-haltdog-chain"] == "intact"
        assert "attachment" in r.headers["content-disposition"] and ".csv" in r.headers["content-disposition"]
        rows = read_export(r.text)
        assert [x["event"] for x in rows][:2] == ["settings_changed", "settings_changed"]
        assert rows[0]["prev_hash"] == GENESIS
        res = verify_rows(rows)
        assert res.ok and res.from_start and res.records == len(rows) >= 4

        j = await client.get("/api/v1/audit/export", params={"format": "json"})
        data = j.json()
        assert data["chain"]["ok"] and data["chain"]["records"] == len(rows)
        assert verify_rows(read_export(j.text)).ok

        assert (await client.get("/api/v1/audit/export", params={"format": "xml"})).status_code == 400
        assert (await client.get("/api/v1/audit/export", params={"days": -1})).status_code == 400
        # the last 1 day is everything here, so it still starts from the genesis hash
        assert verify_rows(read_export((await client.get("/api/v1/audit/export", params={"days": 1})).text)).from_start


async def test_cli_verify_ok_tampered_and_unreadable(tmp_path, capsys, monkeypatch):
    repo = await _repo_with_records(tmp_path)
    # the end line is signed with this computer's audit key, which verify finds in the data folder (D4B2-P1-09)
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    text = to_csv(await repo.audit_rows(), None, audit_key(tmp_path, create=True))
    await repo.close()
    good = tmp_path / "audit.csv"
    good.write_text(text, encoding="utf-8")
    assert _verify(good) == 0
    assert "OK: hash chain intact, 5 records" in capsys.readouterr().out

    # change one value inside one record's detail
    rows = list(csv.DictReader(io.StringIO(text)))
    detail = json.loads(rows[2]["detail"])
    detail["mode"] = "enforce" if detail["mode"] == "shadow" else "shadow"
    rows[2]["detail"] = json.dumps(detail, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    bad = tmp_path / "edited.csv"
    with bad.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    assert _verify(bad) == 1
    assert "BROKEN: record #3 was changed" in capsys.readouterr().out

    # drop a record in the middle
    lines = text.splitlines(keepends=True)
    gap = tmp_path / "gap.csv"
    gap.write_text("".join(lines[:3] + lines[4:]), encoding="utf-8")
    assert _verify(gap) == 1
    assert "record #4 does not follow" in capsys.readouterr().out

    for name, text in (("a.json", '{"entries":[{"seq":1}]}'), ("b.json", '{"entries":5}'), ("c.json", "[1,2]"),
                       ("d.csv", "seq,ts_ms,who,event,detail,prev_hash,hash\n1,x,a,b,{},p,h\n")):
        (tmp_path / name).write_text(text, encoding="utf-8")
        assert _verify(tmp_path / name) == 2, name
    junk = tmp_path / "junk.csv"
    junk.write_text("a,b\n1,2\n", encoding="utf-8")
    assert _verify(junk) == 2
    assert _verify(tmp_path / "missing.csv") == 2


async def test_slice_and_deleted_start(tmp_path):
    repo = await _repo_with_records(tmp_path)
    rows = await repo.audit_rows()
    res = verify_rows(rows[2:])
    assert res.ok and not res.from_start and res.first_seq == 3
    assert verify_rows([]).ok

    # deleting the first records in the database is caught: the log no longer starts at genesis
    from sqlalchemy import delete

    from haltdog.store.schema import audit_log
    assert await repo.verify_audit_chain()
    async with repo.engine.begin() as conn:
        await conn.execute(delete(audit_log).where(audit_log.c.seq <= 2))
    assert not await repo.verify_audit_chain()
    await repo.close()


def test_spreadsheet_formula_cells_are_neutralised_and_still_verify():
    from haltdog.auditlog import chain_hash
    prev, rows = GENESIS, []
    for i, who in enumerate(["=cmd|' /C calc'!A0", "+1", "dashboard"], start=1):
        h = chain_hash(prev, 1000 + i, who, "-event", {"x": "=1+1"})
        rows.append({"seq": i, "ts_ms": 1000 + i, "who": who, "event": "-event", "detail": {"x": "=1+1"},
                     "prev_hash": prev, "hash": h})
        prev = h
    text = to_csv(rows)
    cells = list(csv.reader(io.StringIO(text)))[1]
    assert cells[3].startswith("'=") and cells[4].startswith("'-")
    back = read_export(text)
    assert back[0]["who"] == rows[0]["who"] and back[0]["event"] == "-event"
    assert verify_rows(back).ok
