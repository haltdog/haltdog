"""Storage behind one interface.

``Repository`` is the abstract contract the rest of the code depends on.
``SqlRepository`` implements it with SQLAlchemy Core, so the same code runs on the
embedded SQLite file (default) and on Postgres (set ``HALTDOG_DATABASE_URL`` to a
``postgresql+asyncpg://`` URL). Nothing outside this package writes SQL.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Iterable

from sqlalchemy import and_, desc, func, select, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from .schema import (
    actions,
    actors,
    alerts_log,
    audit_log,
    meter_daily,
    metadata,
    new_id,
    now_ms,
    rules_config,
    sessions,
    settings_kv,
    signals,
    steps,
)


def day_of(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%d")


def _row(r: Any) -> dict[str, Any]:
    return dict(r._mapping) if r is not None else None  # type: ignore[return-value]


class Repository(ABC):
    """Everything the app needs from storage. Swap implementations without touching callers."""

    @abstractmethod
    async def init(self) -> None: ...

    @abstractmethod
    async def close(self) -> None: ...

    # actors
    @abstractmethod
    async def upsert_actor(self, actor_id: str, name: str, *, tool: str = "api", machine: str = "local",
                           billing: str = "metered", parent_id: str | None = None) -> dict[str, Any]: ...

    @abstractmethod
    async def get_actor(self, actor_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    async def list_actors(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def update_actor(self, actor_id: str, **fields: Any) -> None: ...

    # sessions
    @abstractmethod
    async def upsert_session(self, session_id: str, actor_id: str, **fields: Any) -> dict[str, Any]: ...

    @abstractmethod
    async def get_session(self, session_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    async def update_session(self, session_id: str, **fields: Any) -> None: ...

    @abstractmethod
    async def list_sessions(self, *, light: str | None = None, actor_id: str | None = None,
                            status: str | None = None, since_ms: int | None = None,
                            limit: int = 100) -> list[dict[str, Any]]: ...

    # steps / signals / actions
    @abstractmethod
    async def add_step(self, step: dict[str, Any]) -> str: ...

    @abstractmethod
    async def list_steps(self, session_id: str) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def add_signal(self, signal: dict[str, Any]) -> str: ...

    @abstractmethod
    async def list_signals(self, *, session_id: str | None = None, since_ms: int | None = None,
                           limit: int = 200) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def get_signal(self, signal_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    async def set_signal_feedback(self, signal_id: str, feedback: str | None) -> None: ...

    @abstractmethod
    async def add_action(self, action: dict[str, Any]) -> str: ...

    @abstractmethod
    async def list_actions(self, *, since_ms: int | None = None, session_id: str | None = None,
                           limit: int = 200) -> list[dict[str, Any]]: ...

    # metering
    @abstractmethod
    async def record_step(self, step: dict[str, Any], *, actor_id: str, light: str, status: str) -> str:
        """Insert a step and add its tokens and cost to its session and to today's meter, atomically."""

    @abstractmethod
    async def add_saved(self, session_id: str, actor_id: str, ms: int, saved_usd: float) -> None: ...

    @abstractmethod
    async def cost_by_session_since(self, since_ms: int) -> dict[str, float]: ...

    @abstractmethod
    async def meter_add(self, ms: int, actor_id: str, *, requests: int = 0, input_tokens: int = 0,
                        output_tokens: int = 0, cost_usd: float = 0.0, blocked: int = 0,
                        saved_usd: float = 0.0) -> None: ...

    @abstractmethod
    async def meter_for(self, day: str, actor_id: str | None = None) -> dict[str, Any]: ...

    @abstractmethod
    async def meter_range(self, days: Iterable[str]) -> list[dict[str, Any]]: ...

    # config
    @abstractmethod
    async def get_rule_configs(self) -> dict[str, dict[str, Any]]: ...

    @abstractmethod
    async def set_rule_config(self, rule_id: str, *, enabled: bool, mode: str,
                              params: dict[str, Any] | None = None) -> None: ...

    @abstractmethod
    async def get_settings(self) -> dict[str, Any]: ...

    @abstractmethod
    async def set_settings(self, values: dict[str, Any]) -> None: ...

    # audit + alerts
    @abstractmethod
    async def audit(self, who: str, event: str, detail: dict[str, Any] | None = None) -> None: ...

    @abstractmethod
    async def list_audit(self, limit: int = 100) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def verify_audit_chain(self) -> bool: ...

    @abstractmethod
    async def add_alert_log(self, channel: str, ok: bool, detail: str, *, signal_id: str | None = None,
                            session_id: str | None = None) -> None: ...

    @abstractmethod
    async def list_alert_logs(self, limit: int = 50) -> list[dict[str, Any]]: ...

    # reporting
    @abstractmethod
    async def steps_since(self, since_ms: int) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def purge_before(self, before_ms: int) -> int:
        """Delete tasks last active before before_ms (not paused ones), their steps and signals, and older
        alert records. Returns the number of steps deleted."""

    @abstractmethod
    async def storage_bytes(self) -> int | None:
        """Size of the database on disk, or None when it can't be told (Postgres without rights)."""


class SqlRepository(Repository):
    def __init__(self, url: str) -> None:
        self.url = url
        kwargs: dict[str, Any] = {}
        if url.startswith("sqlite"):
            kwargs["connect_args"] = {"timeout": 30}
        self.engine: AsyncEngine = create_async_engine(url, **kwargs)
        self._write_lock = asyncio.Lock()  # SQLite allows one writer; serialising avoids "database is locked"
        self._is_pg = url.startswith("postgresql")

    # ---------- lifecycle ----------
    async def init(self) -> None:
        async with self.engine.begin() as conn:
            if not self._is_pg:
                await conn.exec_driver_sql("PRAGMA journal_mode=WAL")
                await conn.exec_driver_sql("PRAGMA synchronous=NORMAL")
            await conn.run_sync(metadata.create_all)

    async def close(self) -> None:
        await self.engine.dispose()

    # ---------- helpers ----------
    def _insert(self, table: Any):
        return (postgresql.insert if self._is_pg else sqlite.insert)(table)

    async def _write(self, *stmts: Any) -> None:
        async with self._write_lock:
            async with self.engine.begin() as conn:
                for stmt in stmts:
                    await conn.execute(stmt)

    async def _fetchall(self, stmt: Any) -> list[dict[str, Any]]:
        async with self.engine.connect() as conn:
            res = await conn.execute(stmt)
            return [_row(r) for r in res.fetchall()]

    async def _fetchone(self, stmt: Any) -> dict[str, Any] | None:
        async with self.engine.connect() as conn:
            res = await conn.execute(stmt)
            r = res.first()
            return _row(r) if r is not None else None

    # ---------- actors ----------
    async def upsert_actor(self, actor_id: str, name: str, *, tool: str = "api", machine: str = "local",
                           billing: str = "metered", parent_id: str | None = None) -> dict[str, Any]:
        ts = now_ms()
        stmt = self._insert(actors).values(
            id=actor_id, name=name, tool=tool, machine=machine, billing=billing, parent_id=parent_id,
            paused=False, config={}, created_ms=ts, last_seen_ms=ts,
        )
        stmt = stmt.on_conflict_do_update(index_elements=[actors.c.id], set_={"last_seen_ms": ts})
        await self._write(stmt)
        return await self.get_actor(actor_id)  # type: ignore[return-value]

    async def get_actor(self, actor_id: str) -> dict[str, Any] | None:
        return await self._fetchone(select(actors).where(actors.c.id == actor_id))

    async def list_actors(self) -> list[dict[str, Any]]:
        return await self._fetchall(select(actors).order_by(desc(actors.c.last_seen_ms)))

    async def update_actor(self, actor_id: str, **fields: Any) -> None:
        await self._write(update(actors).where(actors.c.id == actor_id).values(**fields))

    # ---------- sessions ----------
    async def upsert_session(self, session_id: str, actor_id: str, **fields: Any) -> dict[str, Any]:
        ts = now_ms()
        values = {"id": session_id, "actor_id": actor_id, "started_ms": ts, "last_ms": ts, "meta": {}}
        values.update(fields)
        stmt = self._insert(sessions).values(**values)
        stmt = stmt.on_conflict_do_update(index_elements=[sessions.c.id], set_={"last_ms": ts})
        await self._write(stmt)
        return await self.get_session(session_id)  # type: ignore[return-value]

    async def get_session(self, session_id: str) -> dict[str, Any] | None:
        return await self._fetchone(select(sessions).where(sessions.c.id == session_id))

    async def update_session(self, session_id: str, **fields: Any) -> None:
        await self._write(update(sessions).where(sessions.c.id == session_id).values(**fields))

    async def list_sessions(self, *, light: str | None = None, actor_id: str | None = None,
                            status: str | None = None, since_ms: int | None = None,
                            limit: int = 100) -> list[dict[str, Any]]:
        conds = []
        if light:
            conds.append(sessions.c.light == light)
        if actor_id:
            conds.append(sessions.c.actor_id == actor_id)
        if status:
            conds.append(sessions.c.status == status)
        if since_ms is not None:
            conds.append(sessions.c.last_ms >= since_ms)
        stmt = select(sessions).order_by(desc(sessions.c.last_ms)).limit(limit)
        if conds:
            stmt = stmt.where(and_(*conds))
        return await self._fetchall(stmt)

    # ---------- steps ----------
    async def add_step(self, step: dict[str, Any]) -> str:
        step = dict(step)
        step.setdefault("id", new_id("st_"))
        step.setdefault("created_ms", now_ms())
        await self._write(steps.insert().values(**step))
        return step["id"]

    async def list_steps(self, session_id: str) -> list[dict[str, Any]]:
        return await self._fetchall(select(steps).where(steps.c.session_id == session_id).order_by(steps.c.seq))

    async def cost_by_session_since(self, since_ms: int) -> dict[str, float]:
        stmt = (select(steps.c.session_id, func.sum(steps.c.cost_usd).label("cost"))
                .where(steps.c.created_ms >= since_ms).group_by(steps.c.session_id))
        return {r["session_id"]: float(r["cost"] or 0.0) for r in await self._fetchall(stmt)}

    async def steps_since(self, since_ms: int) -> list[dict[str, Any]]:
        return await self._fetchall(select(steps).where(steps.c.created_ms >= since_ms).order_by(steps.c.created_ms))

    # ---------- signals ----------
    async def add_signal(self, signal: dict[str, Any]) -> str:
        signal = dict(signal)
        signal.setdefault("id", new_id("sg_"))
        signal.setdefault("created_ms", now_ms())
        await self._write(signals.insert().values(**signal))
        return signal["id"]

    async def list_signals(self, *, session_id: str | None = None, since_ms: int | None = None,
                           limit: int = 200) -> list[dict[str, Any]]:
        stmt = select(signals).order_by(desc(signals.c.created_ms)).limit(limit)
        if session_id:
            stmt = stmt.where(signals.c.session_id == session_id)
        if since_ms is not None:
            stmt = stmt.where(signals.c.created_ms >= since_ms)
        return await self._fetchall(stmt)

    async def get_signal(self, signal_id: str) -> dict[str, Any] | None:
        return await self._fetchone(select(signals).where(signals.c.id == signal_id))

    async def set_signal_feedback(self, signal_id: str, feedback: str | None) -> None:
        await self._write(update(signals).where(signals.c.id == signal_id).values(feedback=feedback))

    # ---------- actions ----------
    async def add_action(self, action: dict[str, Any]) -> str:
        action = dict(action)
        action.setdefault("id", new_id("ac_"))
        action.setdefault("created_ms", now_ms())
        await self._write(actions.insert().values(**action))
        return action["id"]

    async def list_actions(self, *, since_ms: int | None = None, session_id: str | None = None,
                           limit: int = 200) -> list[dict[str, Any]]:
        stmt = select(actions).order_by(desc(actions.c.created_ms)).limit(limit)
        if since_ms is not None:
            stmt = stmt.where(actions.c.created_ms >= since_ms)
        if session_id:
            stmt = stmt.where(actions.c.session_id == session_id)
        return await self._fetchall(stmt)

    async def record_step(self, step: dict[str, Any], *, actor_id: str, light: str, status: str) -> str:
        # Counters are added in SQL (x = x + n), never read-modify-write in Python: parallel calls in one
        # session (Claude Code sub-agents share a session id) would otherwise overwrite each other's totals.
        step = dict(step)
        step.setdefault("id", new_id("st_"))
        step.setdefault("created_ms", now_ms())
        c = sessions.c
        n_in, n_out = int(step.get("input_tokens") or 0), int(step.get("output_tokens") or 0)
        n_cr, n_cw = int(step.get("cache_read_tokens") or 0), int(step.get("cache_write_tokens") or 0)
        cost = float(step.get("cost_usd") or 0.0)
        bump = update(sessions).where(c.id == step["session_id"]).values(
            last_ms=now_ms(), steps=c.steps + 1, input_tokens=c.input_tokens + n_in,
            output_tokens=c.output_tokens + n_out, cache_read_tokens=c.cache_read_tokens + n_cr,
            cache_write_tokens=c.cache_write_tokens + n_cw, cost_usd=c.cost_usd + cost, light=light, status=status,
            model=func.coalesce(step.get("model"), c.model),
        )
        meter = self._meter_stmt(step["created_ms"], actor_id, requests=1, input_tokens=n_in + n_cr + n_cw,
                                 output_tokens=n_out, cost_usd=cost)
        await self._write(steps.insert().values(**step), bump, meter)
        return step["id"]

    async def add_saved(self, session_id: str, actor_id: str, ms: int, saved_usd: float) -> None:
        bump = update(sessions).where(sessions.c.id == session_id).values(
            saved_usd=sessions.c.saved_usd + saved_usd)
        await self._write(bump, self._meter_stmt(ms, actor_id, saved_usd=saved_usd))

    # ---------- metering ----------
    async def meter_add(self, ms: int, actor_id: str, *, requests: int = 0, input_tokens: int = 0,
                        output_tokens: int = 0, cost_usd: float = 0.0, blocked: int = 0,
                        saved_usd: float = 0.0) -> None:
        await self._write(self._meter_stmt(ms, actor_id, requests=requests, input_tokens=input_tokens,
                                           output_tokens=output_tokens, cost_usd=cost_usd, blocked=blocked,
                                           saved_usd=saved_usd))

    def _meter_stmt(self, ms: int, actor_id: str, *, requests: int = 0, input_tokens: int = 0,
                    output_tokens: int = 0, cost_usd: float = 0.0, blocked: int = 0, saved_usd: float = 0.0) -> Any:
        d = day_of(ms)
        stmt = self._insert(meter_daily).values(
            day=d, actor_id=actor_id, requests=requests, input_tokens=input_tokens,
            output_tokens=output_tokens, cost_usd=cost_usd, blocked=blocked, saved_usd=saved_usd,
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=[meter_daily.c.day, meter_daily.c.actor_id],
            set_={
                "requests": meter_daily.c.requests + requests,
                "input_tokens": meter_daily.c.input_tokens + input_tokens,
                "output_tokens": meter_daily.c.output_tokens + output_tokens,
                "cost_usd": meter_daily.c.cost_usd + cost_usd,
                "blocked": meter_daily.c.blocked + blocked,
                "saved_usd": meter_daily.c.saved_usd + saved_usd,
            },
        )
        return stmt

    async def meter_for(self, day: str, actor_id: str | None = None) -> dict[str, Any]:
        stmt = select(
            func.coalesce(func.sum(meter_daily.c.requests), 0).label("requests"),
            func.coalesce(func.sum(meter_daily.c.input_tokens), 0).label("input_tokens"),
            func.coalesce(func.sum(meter_daily.c.output_tokens), 0).label("output_tokens"),
            func.coalesce(func.sum(meter_daily.c.cost_usd), 0.0).label("cost_usd"),
            func.coalesce(func.sum(meter_daily.c.blocked), 0).label("blocked"),
            func.coalesce(func.sum(meter_daily.c.saved_usd), 0.0).label("saved_usd"),
        ).where(meter_daily.c.day == day)
        if actor_id:
            stmt = stmt.where(meter_daily.c.actor_id == actor_id)
        row = await self._fetchone(stmt)
        return row or {}

    async def meter_range(self, days: Iterable[str]) -> list[dict[str, Any]]:
        days = list(days)
        stmt = (
            select(
                meter_daily.c.day,
                func.sum(meter_daily.c.requests).label("requests"),
                func.sum(meter_daily.c.cost_usd).label("cost_usd"),
                func.sum(meter_daily.c.blocked).label("blocked"),
                func.sum(meter_daily.c.saved_usd).label("saved_usd"),
            )
            .where(meter_daily.c.day.in_(days))
            .group_by(meter_daily.c.day)
        )
        rows = {r["day"]: r for r in await self._fetchall(stmt)}
        return [rows.get(d, {"day": d, "requests": 0, "cost_usd": 0.0, "blocked": 0, "saved_usd": 0.0}) for d in days]

    # ---------- config ----------
    async def get_rule_configs(self) -> dict[str, dict[str, Any]]:
        return {r["rule_id"]: r for r in await self._fetchall(select(rules_config))}

    async def set_rule_config(self, rule_id: str, *, enabled: bool, mode: str,
                              params: dict[str, Any] | None = None) -> None:
        values = {"rule_id": rule_id, "enabled": enabled, "mode": mode, "params": params or {}, "updated_ms": now_ms()}
        stmt = self._insert(rules_config).values(**values)
        stmt = stmt.on_conflict_do_update(
            index_elements=[rules_config.c.rule_id],
            set_={k: v for k, v in values.items() if k != "rule_id"},
        )
        await self._write(stmt)

    async def get_settings(self) -> dict[str, Any]:
        return {r["key"]: r["value"] for r in await self._fetchall(select(settings_kv))}

    async def set_settings(self, values: dict[str, Any]) -> None:
        stmts = []
        ts = now_ms()
        for key, value in values.items():
            stmt = self._insert(settings_kv).values(key=key, value=value, updated_ms=ts)
            stmts.append(stmt.on_conflict_do_update(index_elements=[settings_kv.c.key],
                                                    set_={"value": value, "updated_ms": ts}))
        await self._write(*stmts)

    # ---------- audit log (hash chained, append only) ----------
    @staticmethod
    def _chain_hash(prev: str, ts: int, who: str, event: str, detail: dict[str, Any]) -> str:
        payload = json.dumps([prev, ts, who, event, detail], sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(payload.encode()).hexdigest()

    async def audit(self, who: str, event: str, detail: dict[str, Any] | None = None) -> None:
        detail = detail or {}
        async with self._write_lock:
            async with self.engine.begin() as conn:
                res = await conn.execute(select(audit_log.c.hash).order_by(desc(audit_log.c.seq)).limit(1))
                r = res.first()
                prev = r[0] if r else "0" * 64
                ts = now_ms()
                h = self._chain_hash(prev, ts, who, event, detail)
                await conn.execute(audit_log.insert().values(ts_ms=ts, who=who, event=event, detail=detail,
                                                             prev_hash=prev, hash=h))

    async def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        return await self._fetchall(select(audit_log).order_by(desc(audit_log.c.seq)).limit(limit))

    async def verify_audit_chain(self) -> bool:
        rows = await self._fetchall(select(audit_log).order_by(audit_log.c.seq))
        prev = "0" * 64
        for r in rows:
            if r["prev_hash"] != prev:
                return False
            if self._chain_hash(prev, r["ts_ms"], r["who"], r["event"], r["detail"]) != r["hash"]:
                return False
            prev = r["hash"]
        return True

    # ---------- alerts ----------
    async def add_alert_log(self, channel: str, ok: bool, detail: str, *, signal_id: str | None = None,
                            session_id: str | None = None) -> None:
        await self._write(alerts_log.insert().values(id=new_id("al_"), channel=channel, ok=ok, detail=detail[:2000],
                                                     signal_id=signal_id, session_id=session_id,
                                                     created_ms=now_ms()))

    async def list_alert_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        return await self._fetchall(select(alerts_log).order_by(desc(alerts_log.c.created_ms)).limit(limit))

    # ---------- retention ----------
    async def purge_before(self, before_ms: int) -> int:
        async with self._write_lock:
            async with self.engine.begin() as conn:
                stale = and_(sessions.c.last_ms < before_ms, sessions.c.status != "paused")
                old = select(sessions.c.id).where(stale)
                n = (await conn.execute(steps.delete().where(steps.c.session_id.in_(old)))).rowcount or 0
                await conn.execute(signals.delete().where(signals.c.session_id.in_(old)))
                await conn.execute(sessions.delete().where(stale))
                await conn.execute(alerts_log.delete().where(alerts_log.c.created_ms < before_ms))
                return n

    async def storage_bytes(self) -> int | None:
        try:
            async with self.engine.connect() as conn:
                if self._is_pg:
                    return int((await conn.exec_driver_sql("SELECT pg_database_size(current_database())")).scalar())
                pages = (await conn.exec_driver_sql("PRAGMA page_count")).scalar() or 0
                size = (await conn.exec_driver_sql("PRAGMA page_size")).scalar() or 0
                return int(pages) * int(size)
        except Exception:  # noqa: BLE001 - a size readout must never break the settings page
            return None
