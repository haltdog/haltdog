"""Batch writer (patch #8): calls are written in batches off the request path, stops still land in order,
one bad row never loses the rest, and a stuck database cannot grow memory without limit."""

import asyncio
import json

import httpx
import pytest

from haltdog import core
from haltdog.store import SqlRepository, StepWrite, new_id, now_ms
from haltdog.store.repository import day_of
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def _reply(request: httpx.Request) -> httpx.Response:
    q = json.loads(request.content)["messages"][0]["content"]
    return httpx.Response(200, json=anthropic_json([{"type": "text", "text": f"Here is the answer to {q}."}]))


async def _count_writes(wd):
    calls = []
    orig = wd.repo.record_steps

    async def counting(items):
        calls.append(len(items))
        return await orig(items)

    wd.repo.record_steps = counting
    return calls


async def test_a_burst_is_written_in_a_few_transactions_with_exact_totals(tmp_path):
    async with running_app(tmp_path, Upstream(_reply)) as (app, client):
        wd = app.state.wd
        writes = await _count_writes(wd)

        async def task(k):
            for i in range(10):
                r = await client.post("/anthropic/v1/messages", headers={"x-haltdog-session": f"t{k}",
                                                                          "x-haltdog-agent": f"agent {k % 3}"},
                                      json=anthropic_body([{"role": "user", "content": f"question {k}.{i} {'x' * i}"}]))
                assert r.status_code == 200

        await asyncio.gather(*(task(k) for k in range(20)))
        await wd.drain()
        assert sum(writes) == 200
        assert len(writes) < 40  # batched: far fewer transactions than calls
        tasks = {s["id"]: s for s in await wd.repo.list_sessions(limit=50)}
        assert {f"t{k}" for k in range(20)} <= set(tasks)
        assert all(tasks[f"t{k}"]["steps"] == 10 for k in range(20))
        m = await wd.repo.meter_for(day_of(now_ms()))
        assert m["requests"] == 200
        assert abs(m["cost_usd"] - sum(s["cost_usd"] for s in tasks.values())) < 1e-9
        assert {a["name"] for a in await wd.repo.list_actors()} >= {"agent 0", "agent 1", "agent 2"}


async def test_a_stop_is_written_after_its_call_with_signal_action_audit_and_alert(tmp_path):
    loop = anthropic_json([{"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": "pytest -q"}}],
                          stop="tool_use")
    sent = []

    def telegram(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200, json=loop)), alert_handler=telegram,
                           telegram_bot_token="123:abc", telegram_chat_id="42") as (app, client):
        wd = app.state.wd
        codes = []
        for i in range(6):
            body = anthropic_body([{"role": "user", "content": "fix the tests"}] + [
                {"role": "assistant", "content": [{"type": "tool_use", "id": f"t{j}", "name": "Bash",
                                                   "input": {"command": "pytest -q"}}]} for j in range(i)])
            r = await client.post("/anthropic/v1/messages", json=body, headers={"x-haltdog-session": "looping"})
            codes.append(r.status_code)
        await wd.drain()
        assert 403 in codes
        s = await wd.repo.get_session("looping")
        assert s["status"] == "paused"
        sigs = [g for g in await wd.repo.list_signals(session_id="looping") if g["disposition"] == "paused"]
        assert len(sigs) == 1
        steps = {st["id"] for st in await wd.repo.list_steps("looping")}
        assert sigs[0]["step_id"] in steps  # the signal points at a written call
        acts = await wd.repo.list_actions(session_id="looping")
        assert any(a["kind"] == "pause" and a["rule_id"] == sigs[0]["rule_id"] for a in acts)
        stop_audit = [e for e in await wd.repo.list_audit() if e["event"] == "paused"]
        assert len(stop_audit) == 1
        detail = stop_audit[0]["detail"]  # which rule, why, and which policy made the decision (patch #19)
        assert detail["rule"] == sigs[0]["rule_id"] and detail["reason"] == sigs[0]["summary"]
        assert len(detail["policy"]) == 12 and detail["policy"] == wd.guardrails_for(s["actor_id"]).version()
        assert sent and any(sigs[0]["id"] in json.dumps(m) for m in sent)  # the alert's buttons name that signal


async def test_one_bad_row_does_not_lose_the_others(tmp_path):
    repo = SqlRepository(f"sqlite+aiosqlite:///{tmp_path / 'b.db'}")
    await repo.init()
    items = []
    for i in range(5):
        st = {"id": new_id("st_"), "session_id": "s", "seq": i, "input_tokens": 1, "created_ms": now_ms()}
        if i == 2:
            st["id"] = items[1].step["id"]  # a row the database refuses (same id twice)
        items.append(StepWrite(step=st, actor_id="a", light="green",
                               session={"session_id": "s", "actor_id": "a"} if i == 0 else None,
                               actor={"actor_id": "a", "name": "A"} if i == 0 else None))
    failed = await repo.record_steps(items)
    assert failed == [items[2]]
    assert len(await repo.list_steps("s")) == 4
    assert (await repo.get_session("s"))["steps"] == 4
    await repo.close()


async def test_a_stuck_database_drops_plain_records_but_never_stops(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "WRITE_QUEUE_MAX", 3)
    async with running_app(tmp_path, Upstream(_reply)) as (app, client):
        wd = app.state.wd
        await wd.repo._write_lock.acquire()  # the database stops answering
        try:
            for i in range(12):
                r = await client.post("/anthropic/v1/messages", headers={"x-haltdog-session": f"q{i}"},
                                      json=anthropic_body([{"role": "user", "content": f"q {i}"}]))
                assert r.status_code == 200  # agents are never slowed down by the database
            await asyncio.sleep(0.2)
            assert wd.stats.get("write_dropped", 0) > 0
            assert len(wd._wq) <= 3
            ran = []

            async def stop_record():
                ran.append(True)

            wd._enqueue(("call", stop_record))  # a stop or block record is queued even past the limit
            assert len(wd._wq) == 4 or wd._writing
        finally:
            wd.repo._write_lock.release()
        await wd.drain()
        assert ran == [True]
        assert sum(wd.cost_today.values()) > 0  # limits keep counting in memory


def test_policy_version_changes_with_the_policy_only():
    from haltdog.rules.engine import Guardrails
    a = Guardrails(disabled_rules={"X07", "S06"}, rule_modes={"W03": "alert"})
    b = Guardrails(disabled_rules={"S06", "X07"}, rule_modes={"W03": "alert"})
    assert a.version() == b.version()  # same policy, same fingerprint
    assert a.version() != Guardrails(disabled_rules={"X07", "S06"}, rule_modes={"W03": "enforce"}).version()
    assert Guardrails().version() != Guardrails(daily_budget_usd=1.0).version()
