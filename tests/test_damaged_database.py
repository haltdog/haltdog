"""A SQLite file damaged beyond reading no longer stops Haltdog, and every agent calling through it, for good."""

from __future__ import annotations

import json

import pytest
from helpers import running_app

from haltdog.store import SqlRepository

pytestmark = pytest.mark.anyio


async def test_a_damaged_file_is_kept_aside_and_a_new_one_started(tmp_path):
    db = tmp_path / "haltdog.db"
    junk = b"not sqlite at all " * 300
    db.write_bytes(junk)
    (tmp_path / "audit-head.json").write_text(json.dumps({"seq": 41, "hash": "ab" * 32}))

    async with running_app(tmp_path) as (app, client):
        assert (await client.get("/healthz")).status_code == 200
        ov = (await client.get("/api/v1/overview")).json()
        kept = app.state.wd.repo.recovered_from
        assert kept is not None and kept.name.startswith("haltdog.db.damaged-")
        assert kept.read_bytes() == junk  # kept as it was, never deleted
        assert kept.name in ov["storage_problem"] and "could not be read" in ov["storage_problem"]
        audit = await app.state.wd.repo.list_audit()
        assert audit[-1]["event"] == "database_recovered" and audit[-1]["detail"] == {"kept": kept.name}
        assert await app.state.wd.repo.verify_audit_chain()  # the new chain is whole, the old head kept aside
    heads = sorted(p.name for p in tmp_path.glob("audit-head.json*"))
    assert any(h.startswith("audit-head.json.damaged-") for h in heads)

    async with running_app(tmp_path) as (app, client):  # the next start is a normal one
        assert app.state.wd.repo.recovered_from is None
        assert (await client.get("/api/v1/overview")).json()["storage_problem"] is None


async def test_other_database_errors_are_not_taken_for_damage(tmp_path):
    (tmp_path / "haltdog.db").mkdir()  # cannot be opened at all: not a damaged file, so nothing is moved
    repo = SqlRepository(f"sqlite+aiosqlite:///{tmp_path / 'haltdog.db'}")
    with pytest.raises(Exception):
        await repo.init()
    assert (tmp_path / "haltdog.db").is_dir() and not list(tmp_path.glob("*.damaged-*"))
    await repo.engine.dispose()
