"""A disk that fills up: stops keep working, nothing written meanwhile is lost, and the person is told."""

import asyncio
import json
import sqlite3

import httpx
import pytest
from sqlalchemy import event
from sqlalchemy.exc import OperationalError

from haltdog import core
from haltdog.store import SqlRepository, repository
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def _reply(request: httpx.Request) -> httpx.Response:
    q = json.loads(request.content)["messages"][0]["content"]
    return httpx.Response(200, json=anthropic_json([{"type": "text", "text": f"Here is the answer to {q}."}]))


class Disk:
    """Makes SQLite refuse every write to this repository's file, as it does when the disk can't be written."""

    def __init__(self, repo: SqlRepository, monkeypatch) -> None:
        self.full, self.repo = False, repo
        monkeypatch.setattr(repo, "_no_space", lambda: self.full)

        @event.listens_for(repo.engine.sync_engine, "checkout")
        def _checkout(dbapi_conn, _record, _proxy):
            cur = dbapi_conn.cursor()
            cur.execute(f"PRAGMA query_only={'ON' if self.full else 'OFF'}")
            cur.close()


async def _ask(client, i, task="t"):
    return await client.post("/anthropic/v1/messages", headers={"x-haltdog-session": task, "x-haltdog-agent": "a"},
                             json=anthropic_body([{"role": "user", "content": f"question {i}"}]))


async def test_panic_works_and_calls_are_written_once_there_is_room(tmp_path, monkeypatch):
    async with running_app(tmp_path, Upstream(_reply)) as (app, client):
        wd = app.state.wd
        disk = Disk(wd.repo, monkeypatch)
        assert (await _ask(client, 0)).status_code == 200
        await wd.drain()
        disk.full = True
        for i in range(1, 6):
            assert (await _ask(client, i)).status_code == 200
        assert (await _ask(client, 9, "new")).status_code == 200
        await wd.drain()
        r = await client.post("/api/v1/panic", json={"on": True})
        assert r.status_code == 200 and r.json()["on"] is True
        assert (await _ask(client, 6)).status_code == 403  # stopped, though it could not be written down
        r = await client.post("/api/v1/panic", json={"on": False})
        assert r.status_code == 200
        ov = (await client.get("/api/v1/overview")).json()
        assert "The disk is full" in ov["storage_problem"]
        check = (await client.get("/api/v1/selfcheck")).json()
        assert not check["ok"] and check["items"][0]["name"] == "History"
        assert not [a for a in await wd.repo.list_audit() if a["event"] == "global_pause"]

        disk.full = False
        assert await wd.repo.catch_up(force=True)
        assert wd.storage_problem() is None
        steps = {s["id"]: s["steps"] for s in await wd.repo.list_sessions(limit=10)}
        assert steps["t"] >= 6 and steps["new"] == 1
        assert [a["event"] for a in await wd.repo.list_audit() if a["event"].startswith("global_")] == ["global_resume", "global_pause"]
        assert (await wd.repo.verify_audit_chain())
        assert (await client.get("/api/v1/overview")).json()["storage_problem"] is None


async def test_a_paused_task_survives_a_restart_after_the_disk_was_full(tmp_path, monkeypatch):
    async with running_app(tmp_path, Upstream(_reply)) as (app, client):
        wd = app.state.wd
        disk = Disk(wd.repo, monkeypatch)
        await _ask(client, 0)
        await wd.drain()
        disk.full = True
        await wd.pause_session("t", "dashboard")
        assert (await _ask(client, 1)).status_code == 403
        disk.full = False  # room again; Haltdog ends before it looked
    async with running_app(tmp_path, Upstream(_reply)) as (app, client):
        assert (await _ask(client, 2)).status_code == 403


async def test_a_switch_turned_while_the_disk_is_full_holds(tmp_path, monkeypatch):
    async with running_app(tmp_path, Upstream(_reply)) as (app, _client):
        wd = app.state.wd
        Disk(wd.repo, monkeypatch).full = True
        await wd.set_rule("X04", False, "inherit")
        assert wd.rule_configs["X04"]["enabled"] is False


async def test_the_person_is_told_once_and_again_when_it_is_over(tmp_path, monkeypatch):
    monkeypatch.setattr(core.Watchdog, "STORAGE_LOOK_S", 0.02)
    async with running_app(tmp_path, Upstream(_reply)) as (app, _client):
        wd = app.state.wd
        disk, sent = Disk(wd.repo, monkeypatch), []

        async def send(alert, **_):
            sent.append(alert)
            return []

        monkeypatch.setattr(wd, "send_alert", send)
        disk.full = True
        await wd.repo.audit("x", "y")
        await _until(lambda: sent)
        await asyncio.sleep(0.2)
        assert len(sent) == 1 and "The disk is full" in sent[0].summary
        disk.full = False
        await _until(lambda: wd.repo.trouble is None)
        for _ in range(100):
            if any(a["event"] == "history_caught_up" for a in await wd.repo.list_audit()):
                return
            await asyncio.sleep(0.02)
        raise AssertionError("not written down")


async def _until(ready):
    for _ in range(250):
        if ready():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("waited too long")


async def test_a_long_outage_keeps_no_more_than_it_may(tmp_path, monkeypatch):
    monkeypatch.setattr(repository, "CALLS_WAITING_MAX", 5)
    async with running_app(tmp_path, Upstream(_reply)) as (app, client):
        wd = app.state.wd
        disk = Disk(wd.repo, monkeypatch)
        disk.full = True
        for i in range(12):
            assert (await _ask(client, i, f"task{i}")).status_code == 200
            await wd.drain()
        assert wd.repo.trouble["dropped"] == 7
        disk.full = False
        assert await wd.repo.catch_up(force=True)
        await _ask(client, 50, "task11")  # a task whose first call was dropped is known from its next one
        await wd.drain()
        assert "task11" in {s["id"] for s in await wd.repo.list_sessions(limit=50)}


async def test_it_starts_on_a_full_disk_and_moves_to_the_file_later(tmp_path, monkeypatch):
    async with running_app(tmp_path, Upstream(_reply)) as (app, client):
        await _ask(client, 0)
        await app.state.wd.drain()
        await app.state.wd.set_global_pause(True, "dashboard")
    room = {"yes": False}
    init = SqlRepository._init

    async def full(self, engine=None):
        if not room["yes"] and "memory" not in str((engine or self.engine).url):
            raise OperationalError("PRAGMA journal_mode=WAL", {}, sqlite3.OperationalError("database or disk is full"))
        await init(self, engine)

    monkeypatch.setattr(SqlRepository, "_init", full)
    async with running_app(tmp_path, Upstream(_reply)) as (app, client):
        wd = app.state.wd
        assert (await _ask(client, 1)).status_code == 403  # Panic from before the restart still holds
        await wd.set_global_pause(False, "dashboard")
        assert (await _ask(client, 2)).status_code == 200
        await wd.drain()
        assert {s["id"]: s["steps"] for s in await wd.repo.list_sessions()}["t"] == 2  # shown meanwhile, from memory
        assert "The disk is full" in wd.storage_problem()
        room["yes"] = True
        assert await wd.repo.catch_up(force=True)
        assert wd.storage_problem() is None and "memory" not in str(wd.repo.engine.url)
        assert {s["id"]: s["steps"] for s in await wd.repo.list_sessions()}["t"] == 2
        assert (await wd.repo.verify_audit_chain())
        assert (await _ask(client, 3)).status_code == 200
    async with running_app(tmp_path, Upstream(_reply)) as (app, client):
        assert (await _ask(client, 4)).status_code == 200


async def test_a_mistake_in_a_write_is_still_an_error(tmp_path):
    repo = SqlRepository(f"sqlite+aiosqlite:///{tmp_path / 'x.db'}")
    await repo.init()
    with pytest.raises(Exception, match="NOT NULL|IntegrityError"):
        await repo.add_signal({"session_id": "s", "id": "1"})
    assert repo.trouble is None and not repo.unwritten
    await repo.close()


async def test_a_database_server_that_is_down_stops_no_call_and_loses_no_alert(tmp_path, monkeypatch):
    """Postgres refuses the connection: limits hold, the alert goes out, a page says why, and all of it is written after."""
    async with running_app(tmp_path, Upstream(_reply)) as (app, client):
        wd, sent = app.state.wd, []

        async def send_alert(alert, **_kw):
            sent.append(alert.kind)

        monkeypatch.setattr(wd, "send_alert", send_alert)
        assert (await _ask(client, 0)).status_code == 200
        await wd.drain()
        engine = wd.repo.engine

        class Down:
            dialect = engine.dialect

            def connect(self, *_a, **_k):
                raise ConnectionRefusedError(111, "Connect call failed")

            begin = connect

        wd.repo.engine = Down()
        codes = [(await _ask(client, 0)).status_code for _ in range(12)]
        await wd.drain()
        assert codes[0] == 200 and codes[-1] == 403 and "paused" in sent
        page = await client.get("/api/v1/sessions")
        assert page.status_code == 503 and "can't reach its database" in page.json()["detail"]
        wd.repo.engine = engine
        assert await wd.repo.catch_up(force=True) and not wd.repo.unwritten
        assert await wd.repo.verify_audit_chain()
        actions = (await client.get("/api/v1/sessions/t")).json()
        assert "pause" in str(actions)
