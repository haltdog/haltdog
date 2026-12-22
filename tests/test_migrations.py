"""A database made by an older version gets the new columns on start, without losing anything."""

import pytest

from haltdog.store import SqlRepository, now_ms

pytestmark = pytest.mark.anyio


async def _columns(repo, table):
    async with repo.engine.connect() as conn:
        return {r[1] for r in (await conn.exec_driver_sql(f"PRAGMA table_info({table})")).fetchall()}


async def test_old_database_gets_new_columns_and_the_project_backfilled(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 'old.db'}"
    repo = SqlRepository(url)
    await repo.init()
    async with repo.engine.begin() as conn:  # make it look like a 0.1.0 database
        await conn.exec_driver_sql("DROP INDEX ix_sessions_project")
        for col in ("project", "client_id", "org_id"):
            await conn.exec_driver_sql(f"ALTER TABLE sessions DROP COLUMN {col}")
    assert "project" not in await _columns(repo, "sessions")
    await repo.upsert_actor("a", "Coder")
    await repo._write(repo._session_stmt("s1", "a", meta={"project": "client-a"}))
    await repo._write(repo._session_stmt("s2", "a"))
    async with repo.engine.begin() as conn:
        await conn.exec_driver_sql(
            "INSERT INTO steps (id, session_id, seq, kind, blocked, stream, input_tokens, output_tokens, "
            "cache_read_tokens, cache_write_tokens, cost_usd, estimated, tool_calls, fingerprints, evidence, "
            f"created_ms) VALUES ('st1', 's1', 1, 'model_call', 0, 0, 10, 2, 0, 0, 1.25, 0, '[]', '{{}}', '{{}}', {now_ms()})")
    await repo.close()

    repo = SqlRepository(url)
    await repo.init()  # the upgrade
    assert {"project", "client_id", "org_id"} <= await _columns(repo, "sessions")
    s1 = await repo.get_session("s1")
    assert s1["project"] == "client-a" and s1["meta"] == {"project": "client-a"} and s1["client_id"] is None
    assert (await repo.get_session("s2"))["project"] is None
    assert await repo.projects_since(0) == ["client-a"]
    assert await repo.cost_by_project_since(0) == {"client-a": 1.25}
    assert [s["id"] for s in await repo.list_sessions(project="client-a")] == ["s1"]
    async with repo.engine.connect() as conn:
        idx = {r[1] for r in (await conn.exec_driver_sql("PRAGMA index_list(sessions)")).fetchall()}
    assert "ix_sessions_project" in idx
    await repo.close()

    repo = SqlRepository(url)
    await repo.init()  # starting again changes nothing
    assert (await repo.get_session("s1"))["project"] == "client-a"
    await repo.close()
