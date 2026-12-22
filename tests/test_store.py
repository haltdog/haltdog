import os

import pytest

from haltdog.store import SqlRepository, new_id, now_ms

pytestmark = pytest.mark.anyio


def _urls(tmp_path):
    urls = [f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"]
    if os.environ.get("HALTDOG_TEST_POSTGRES_URL"):
        urls.append(os.environ["HALTDOG_TEST_POSTGRES_URL"])
    return urls


async def test_ids_are_sortable():
    a = new_id()
    b = new_id()
    assert len(a) == 26 and a <= b or a[:10] == b[:10]


async def test_repository_round_trip(tmp_path):
    for url in _urls(tmp_path):
        repo = SqlRepository(url)
        await repo.init()
        await repo.upsert_actor("agent-1", "Coder")
        await repo.upsert_session("s1", "agent-1", provider="openai", model="gpt-x")
        sid = await repo.add_step({"session_id": "s1", "seq": 1, "input_tokens": 10, "output_tokens": 5, "cost_usd": 0.01})
        assert sid.startswith("st_")
        await repo.add_signal({"session_id": "s1", "label": "stuck_in_loop", "rule_id": "W03",
                               "severity": "critical", "summary": "same tool 3x"})
        await repo.meter_add(now_ms(), "agent-1", requests=1, cost_usd=0.01)
        await repo.meter_add(now_ms(), "agent-1", requests=1, cost_usd=0.02, blocked=1, saved_usd=3.5)
        from haltdog.store import day_of
        m = await repo.meter_for(day_of(now_ms()))
        assert m["requests"] == 2 and abs(m["cost_usd"] - 0.03) < 1e-9 and m["blocked"] == 1
        assert (await repo.list_steps("s1"))[0]["input_tokens"] == 10
        assert (await repo.list_signals(session_id="s1"))[0]["rule_id"] == "W03"
        await repo.set_rule_config("W03", enabled=False, mode="shadow")
        assert (await repo.get_rule_configs())["W03"]["mode"] == "shadow"
        await repo.set_settings({"mode": "shadow"})
        await repo.set_settings({"mode": "enforce"})
        assert (await repo.get_settings())["mode"] == "enforce"
        await repo.close()


async def test_audit_chain_detects_tampering(tmp_path):
    repo = SqlRepository(f"sqlite+aiosqlite:///{tmp_path / 'a.db'}")
    await repo.init()
    await repo.audit("dashboard", "mode_changed", {"to": "shadow"})
    await repo.audit("telegram", "session_resumed", {"session": "s1"})
    assert await repo.verify_audit_chain()
    from sqlalchemy import update
    from haltdog.store.schema import audit_log
    async with repo.engine.begin() as conn:
        await conn.execute(update(audit_log).where(audit_log.c.seq == 1).values(detail={"to": "enforce"}))
    assert not await repo.verify_audit_chain()
    await repo.close()
