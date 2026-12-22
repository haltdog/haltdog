"""History retention: old finished tasks are deleted when the user asks for it; nothing is deleted by default."""

import httpx
import pytest
from sqlalchemy import update

from haltdog.store import SqlRepository, now_ms
from haltdog.store.schema import alerts_log, sessions, steps
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

DAY = 86_400_000


async def _age(repo: SqlRepository, session_id: str, days: int) -> None:
    """Make a task look `days` old."""
    then = now_ms() - days * DAY
    async with repo.engine.begin() as conn:
        await conn.execute(update(sessions).where(sessions.c.id == session_id).values(last_ms=then, started_ms=then))
        await conn.execute(update(steps).where(steps.c.session_id == session_id).values(created_ms=then))


async def test_purge_keeps_recent_and_paused_tasks(tmp_path):
    repo = SqlRepository(f"sqlite+aiosqlite:///{tmp_path / 'r.db'}")
    await repo.init()
    await repo.upsert_actor("a", "Coder")
    for sid in ("old", "old-paused", "new"):
        await repo.upsert_session(sid, "a")
        await repo.add_step({"session_id": sid, "seq": 1, "input_tokens": 1})
        await repo.add_signal({"session_id": sid, "label": "x", "rule_id": "W03", "severity": "warn", "summary": "s"})
    await repo.update_session("old-paused", status="paused")
    await _age(repo, "old", 40)
    await _age(repo, "old-paused", 40)
    await repo.add_alert_log("telegram", True, "old alert")
    async with repo.engine.begin() as conn:
        await conn.execute(update(alerts_log).values(created_ms=now_ms() - 40 * DAY))
    await repo.add_alert_log("telegram", True, "new alert")

    size = await repo.storage_bytes()
    assert size and size > 0
    n, gone = await repo.purge_before(now_ms() - 30 * DAY)
    assert n == 1 and gone == ["old"]
    left = {s["id"] for s in await repo.list_sessions(limit=10)}
    assert left == {"old-paused", "new"}
    assert await repo.list_steps("old") == [] and await repo.list_signals(session_id="old") == []
    assert len(await repo.list_steps("old-paused")) == 1
    assert [a["detail"] for a in await repo.list_alert_logs()] == ["new alert"]
    await repo.close()


async def test_retention_setting_deletes_old_history_and_audits_it(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up) as (app, client):
        wd = app.state.wd
        for sid in ("t-old", "t-new"):
            r = await client.post("/anthropic/v1/messages", headers={"x-api-key": "k", "x-haltdog-session": sid},
                                  json=anthropic_body([{"role": "user", "content": sid}]))
            assert r.status_code == 200
        await wd.drain()
        await _age(wd.repo, "t-old", 100)

        s = (await client.get("/api/v1/settings")).json()
        assert s["retention_days"] == 0 and s["storage_bytes"] > 0  # default: keep everything
        assert await wd.purge_history() == 0
        assert (await client.put("/api/v1/settings", json={"retention_days": -1})).status_code == 400
        assert (await client.put("/api/v1/settings", json={"retention_days": 90})).status_code == 200
        await wd.drain()
        ids = {x["id"] for x in await wd.repo.list_sessions(limit=10)}
        assert "t-old" not in ids and "t-new" in ids
        audit = await wd.repo.list_audit(limit=20)
        assert any(e["event"] == "history_deleted" and e["detail"]["older_than_days"] == 90 for e in audit)
        assert await wd.repo.verify_audit_chain()
