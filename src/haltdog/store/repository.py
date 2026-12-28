"""Storage behind one interface.

``Repository`` is the abstract contract the rest of the code depends on.
``SqlRepository`` implements it with SQLAlchemy Core, so the same code runs on the
embedded SQLite file (default) and on Postgres (set ``HALTDOG_DATABASE_URL`` to a
``postgresql+asyncpg://`` URL). Nothing outside this package writes SQL.
"""

from __future__ import annotations

from pathlib import Path

import json
import logging
import shutil
import time
from urllib.parse import quote

import asyncio
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from sqlalchemy import (BigInteger, Float, Integer, String, and_, bindparam, case, desc, event, func, inspect, select,
                        text, update)
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DatabaseError, DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import AsyncAdaptedQueuePool

from ..auditlog import GENESIS, chain_hash, verify_rows
from .schema import (
    ADDED_COLUMNS,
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


log = logging.getLogger("haltdog")
PRESET_TOOL = "preset"  # R2-03: an agent added on the Agents page before its first call


@dataclass
class StepWrite:
    """One model call to store: the step, plus its agent and task the first time they are seen."""

    step: dict[str, Any]  # must carry its id and created_ms, so a retried write is the same row
    actor_id: str
    light: str
    status: str = "active"
    actor: dict[str, Any] | None = None  # first sight of the agent: upsert_actor(**actor)
    session: dict[str, Any] | None = None  # first sight of the task: upsert_session(**session)
    signals: list[dict[str, Any]] | None = None  # quiet signals of this call (with ids), written with it


def _utf8_safe(value: Any) -> tuple[Any, bool]:
    """(value with lone surrogates replaced by "?", whether anything changed). A model reply or a request can
    carry half of an emoji as a JSON escape; SQLite and Postgres both refuse such text."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
            return value, False
        except UnicodeEncodeError:
            return value.encode("utf-8", "replace").decode("utf-8"), True
    if isinstance(value, dict):
        changed = False
        out = {}
        for k, v in value.items():
            out[k], c = _utf8_safe(v)
            changed = changed or c
        return (out, True) if changed else (value, False)
    if isinstance(value, list):
        pairs = [_utf8_safe(v) for v in value]
        if any(c for _, c in pairs):
            return [v for v, _ in pairs], True
    return value, False


def _utf8_safe_item(it: StepWrite) -> bool:
    changed = False
    for name in ("step", "actor", "session", "signals"):
        value, c = _utf8_safe(getattr(it, name))
        if c:
            setattr(it, name, value)
            changed = True
    return changed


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
                            limit: int = 100, project: str | None = None) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def paused_sessions(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def projects_since(self, since_ms: int) -> list[str]:
        """Names of the projects with a task active since since_ms."""

    @abstractmethod
    async def cost_by_project_since(self, since_ms: int) -> dict[str, float]:
        """Spend per project from the calls made since since_ms."""

    async def cost_by_actor_since(self, since_ms: int) -> dict[str, float]:
        """Spend per agent from the calls made since since_ms (a budget day that is not a UTC day)."""
        raise NotImplementedError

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
    async def record_steps(self, items: list[StepWrite]) -> list[StepWrite]:
        """Write many steps in one transaction (the batch writer). If that fails, each item is tried on its
        own so one bad row never loses the rest. Returns the items that could not be written."""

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
    async def meter_by_actor(self, day: str) -> dict[str, dict[str, Any]]: ...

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
    async def audit_rows(self, since_ms: int | None = None) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def step_costs_since(self, since_ms: int, limit: int = 200_000) -> list[dict[str, Any]]: ...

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
    async def purge_before(self, before_ms: int) -> tuple[int, list[str]]:
        """Delete tasks last active before before_ms (not paused ones), their steps and signals, and older
        alert records. Returns the number of steps deleted and the ids of the deleted tasks."""

    @abstractmethod
    async def storage_bytes(self) -> int | None:
        """Size of the database on disk, or None when it can't be told (Postgres without rights)."""


# What SQLite says about a file it cannot read at all (not "database is locked", which is another Haltdog)
_DAMAGED = ("file is not a database", "database disk image is malformed")


# What a database says when it can take no write now, though nothing is wrong with the write itself
_FULL = ("disk is full", "no space left", "disk full")
_CANNOT_WRITE = (*_FULL, "readonly database", "read-only", "disk i/o error", "unable to open database file",
                 "database is locked", "connection is closed", "connection was closed", "starting up", "shutting down")
_NO_START = (*_FULL, "readonly database", "disk i/o error")  # reasons to start on a copy in memory
CALLS_WAITING_MAX = 5_000  # calls kept in memory while the database can't be written; the rest go uncounted
WRITES_WAITING_MAX = 50_000  # pauses, settings and audit records: far more than people make


def _cannot_write(exc: BaseException) -> bool:
    if isinstance(exc, DBAPIError):
        return exc.connection_invalidated or any(m in str(exc.orig).lower() for m in _CANNOT_WRITE)
    return isinstance(exc, OSError)  # Postgres does not answer


class SqlRepository(Repository):
    def __init__(self, url: str) -> None:
        from ..config import database_url

        url = database_url(url)
        self.url = url
        self.engine: AsyncEngine = self._make_engine()
        self._write_lock = asyncio.Lock()  # SQLite allows one writer; serialising avoids "database is locked"
        self._is_pg = url.startswith("postgresql")
        # Writes that wait for room, oldest first: (kind, what). A full disk must not turn the Panic button into an
        # error or lose a stop; what was done holds at once and is written down when the database takes it again.
        self.unwritten: deque[tuple[str, Any]] = deque()
        self.trouble: dict[str, Any] | None = None  # {"since_ms", "full", "error", "dropped"} while it can't be written
        self._retry_at = 0.0
        # Started on a full disk: `engine` is a copy in memory until this one, the file, can be written
        self._file: AsyncEngine | None = None
        self.recovered_from: Path | None = None  # a damaged SQLite file set aside at start (kept, never deleted)

    def _make_engine(self) -> AsyncEngine:
        kwargs: dict[str, Any] = {}
        if self.url.startswith("sqlite"):
            kwargs["connect_args"] = {"timeout": 30}
        engine = create_async_engine(self.url, **kwargs)
        if self.url.startswith("sqlite"):
            # synchronous is kept per connection: every new one gets NORMAL (safe with WAL, far fewer fsyncs),
            # not only the first (D3B-P1-03)
            @event.listens_for(engine.sync_engine, "connect")
            def _pragmas(dbapi_conn: Any, _record: Any) -> None:
                cur = dbapi_conn.cursor()
                try:
                    cur.execute("PRAGMA synchronous=NORMAL")
                    cur.execute("PRAGMA busy_timeout=30000")
                finally:
                    cur.close()
        return engine

    def _sqlite_file(self) -> Path | None:
        if not self.url.startswith("sqlite"):
            return None
        name = make_url(self.url).database or ""
        return Path(name) if name and name != ":memory:" and not name.startswith("file:") else None

    # ---------- lifecycle ----------
    async def init(self) -> None:
        """Create or update the tables. A SQLite file damaged beyond reading (power cut, full disk) would stop
        Haltdog for good, and with it every agent that calls through it: it is set aside, renamed, never deleted,
        with its audit head, and a new one is started; recovered_from says where the old one is."""
        try:
            await self._init()
        except DatabaseError as exc:
            path = self._sqlite_file()
            if path is not None and any(m in str(exc.orig).lower() for m in _NO_START):
                await self._start_in_memory(path, exc)
                return
            if path is None or not path.is_file() or not any(m in str(exc).lower() for m in _DAMAGED):
                raise
            await self.engine.dispose()
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            kept = path.with_name(f"{path.name}.damaged-{stamp}")
            path.replace(kept)
            for side in ("-wal", "-shm", "-journal"):
                extra = path.with_name(path.name + side)
                if extra.exists():
                    extra.replace(kept.with_name(kept.name + side))
            if self.audit_head is not None and self.audit_head.is_file():
                # the head names the old chain's newest record; kept beside the old file, to check it with
                self.audit_head.replace(self.audit_head.with_name(f"{self.audit_head.name}.damaged-{stamp}"))
            self.engine = self._make_engine()
            await self._init()
            self.recovered_from = kept

    async def _start_in_memory(self, path: Path, exc: DatabaseError) -> None:
        """After a restart on a full disk every agent that calls through Haltdog would have no way to its model. It
        starts on a copy in memory of what it must know (settings, pauses, budgets, the last day) and moves to the
        file, with everything written since, once there is room."""
        self._file, self.engine = self.engine, create_async_engine(
            "sqlite+aiosqlite:///file::memory:?uri=true", poolclass=AsyncAdaptedQueuePool, pool_size=1, max_overflow=0,
            pool_timeout=30)
        await self._init()
        for how in ("mode=ro", "immutable=1") if path.is_file() else ():
            try:
                await self._copy_from(f"file:{quote(str(path))}?{how}")
                break
            except DatabaseError as e:
                log.warning("could not read %s (%s): %s", path.name, how, e.orig)
        self._in_trouble(exc)

    async def _copy_from(self, uri: str) -> None:
        recent = now_ms() - 2 * 86_400_000
        only = {"steps": f"created_ms > {recent}", "signals": f"created_ms > {recent}", "actions": f"created_ms > {recent}",
                "alerts_log": f"created_ms > {recent}", "sessions": f"last_ms > {recent} OR status = 'paused'"}
        async with self.engine.connect() as conn:
            conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
            await conn.exec_driver_sql("ATTACH DATABASE ? AS kept", (uri,))
            try:
                for table in metadata.sorted_tables:
                    have = [row[1] for row in (await conn.exec_driver_sql(f"PRAGMA kept.table_info({table.name})")).fetchall()]
                    cols = ", ".join(f'"{c.name}"' for c in table.columns if c.name in have)
                    if cols:
                        await conn.exec_driver_sql(f"INSERT OR IGNORE INTO main.{table.name} ({cols}) SELECT {cols} FROM "
                                                   f"kept.{table.name} WHERE {only.get(table.name, '1')}")
            finally:
                await conn.exec_driver_sql("DETACH DATABASE kept")

    async def _init(self, engine: AsyncEngine | None = None) -> None:
        async with (engine or self.engine).begin() as conn:
            if not self._is_pg:
                await conn.exec_driver_sql("PRAGMA journal_mode=WAL")
                await conn.exec_driver_sql("PRAGMA synchronous=NORMAL")
            await conn.run_sync(metadata.create_all)
            await conn.run_sync(self._add_missing_columns)

    def _add_missing_columns(self, sync_conn: Any) -> None:
        """Bring a database made by an older version up to date: add new nullable columns and their indexes."""
        insp = inspect(sync_conn)
        for table_name, names in ADDED_COLUMNS.items():
            table = metadata.tables[table_name]
            have = {c["name"] for c in insp.get_columns(table_name)}
            added = [n for n in names if n not in have]
            for name in added:
                col = table.c[name]
                sync_conn.exec_driver_sql(f'ALTER TABLE {table_name} ADD COLUMN {name} '
                                          f'{col.type.compile(dialect=sync_conn.dialect)}')
            if added:
                for idx in table.indexes:
                    idx.create(sync_conn, checkfirst=True)
            if table_name == "sessions" and "project" in added:  # 0.1.1 kept the project in meta first
                expr = "meta->>'project'" if self._is_pg else "json_extract(meta, '$.project')"
                sync_conn.exec_driver_sql(f"UPDATE sessions SET project = {expr} "
                                          f"WHERE project IS NULL AND {expr} IS NOT NULL")

    async def close(self) -> None:
        if self.unwritten:
            await self.catch_up(force=True)
            if self.unwritten:
                log.error("%d records could not be written before Haltdog ended: %s", len(self.unwritten),
                          (self.trouble or {}).get("error"))
        if self._file is not None:
            await self._file.dispose()
        await self.engine.dispose()

    # ---------- helpers ----------
    def _insert(self, table: Any):
        return (postgresql.insert if self._is_pg else sqlite.insert)(table)

    async def _write(self, *stmts: Any) -> None:
        await self._put("statements", stmts)

    async def _put(self, kind: str, what: Any) -> bool:
        """Write it now, or keep it for later, after what waits already, when the database can take no write.
        False: neither, too much waits already."""
        async with self._write_lock:
            if (self.unwritten or self._file is not None) and not await self._catch_up():
                if not self._wait(kind, what):
                    return False
                if self._file is not None:  # it is read from memory meanwhile
                    try:
                        await self._do(kind, what)
                    except Exception:
                        self.unwritten.pop()
                        raise
                return True
            try:
                await self._do(kind, what)
            except Exception as exc:  # noqa: BLE001 - told apart in _cannot_write
                if not _cannot_write(exc):
                    raise
                self._in_trouble(exc)
                return self._wait(kind, what)
        return True

    async def _do(self, kind: str, what: Any) -> None:
        if kind == "calls":
            await self._write_batch(what)
        elif kind == "audit":
            await self._write_audit(*what)
        else:
            async with self.engine.begin() as conn:
                for stmt in what:
                    await conn.execute(stmt)

    def _in_trouble(self, exc: Exception) -> None:
        self._retry_at = time.monotonic() + 2
        if self.trouble is None:
            said = str(getattr(exc, "orig", None) or exc)[:200]
            self.trouble = {"since_ms": now_ms(), "full": any(m in said.lower() for m in _FULL) or self._no_space(),
                            "error": said, "dropped": 0}
            log.error("the database can't be written (%s): limits, stops and alerts go on, records wait in memory", said)

    def _no_space(self) -> bool:
        """SQLite says "disk I/O error" for some writes to a full disk."""
        path = self._sqlite_file()
        try:
            return path is not None and shutil.disk_usage(path.parent).free < 1024 * 1024
        except OSError:
            return False

    def _wait(self, kind: str, what: Any) -> bool:
        waiting = sum(len(w) for k, w in self.unwritten if k == "calls") if kind == "calls" else len(self.unwritten)
        if waiting >= (CALLS_WAITING_MAX if kind == "calls" else WRITES_WAITING_MAX):
            if self.trouble is not None:
                self.trouble["dropped"] += len(what) if kind == "calls" else 1
            return False
        self.unwritten.append((kind, what))
        return True

    async def catch_up(self, *, force: bool = False) -> bool:
        """Write what waits; True when nothing waits any more."""
        async with self._write_lock:
            return await self._catch_up(force=force)

    async def _catch_up(self, *, force: bool = False) -> bool:
        if not force and time.monotonic() < self._retry_at:
            return False
        memory = self.engine
        if self._file is not None:
            try:
                await self._init(self._file)
            except DatabaseError:
                self._retry_at = time.monotonic() + 2
                return False
            self.engine = self._file
        try:
            done = await self._write_waiting()
        except BaseException:
            self.engine = memory
            raise
        if not done:
            self.engine = memory
            return False
        if self._file is not None:
            self._file = None
            await memory.dispose()
        if self.trouble is not None:
            log.warning("the database can be written again")
            self.trouble = None
        return True

    async def _write_waiting(self) -> bool:
        while self.unwritten:
            kind, what = self.unwritten[0]
            try:
                await self._do(kind, what)
            except Exception as exc:  # noqa: BLE001
                if _cannot_write(exc):
                    self._retry_at = time.monotonic() + 2
                    return False
                self.unwritten.popleft()
                if kind == "calls" and len(what) > 1:  # one bad row must not lose the rest
                    self.unwritten.extendleft(("calls", [it]) for it in reversed(what))
                elif kind == "calls" and _utf8_safe_item(what[0]):
                    self.unwritten.appendleft((kind, what))
                else:
                    log.error("a record that waited could not be written: %r", exc)
                continue
            self.unwritten.popleft()
        return True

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
    def _actor_stmt(self, actor_id: str, name: str, *, tool: str = "api", machine: str = "local",
                    billing: str = "metered", parent_id: str | None = None) -> Any:
        ts = now_ms()
        stmt = self._insert(actors).values(
            id=actor_id, name=name, tool=tool, machine=machine, billing=billing, parent_id=parent_id,
            paused=False, config={}, created_ms=ts, last_seen_ms=ts,
        )
        # R2-03: an agent added before its first call ("preset") takes its tool, machine and billing from that call
        preset = actors.c.tool == PRESET_TOOL
        return stmt.on_conflict_do_update(index_elements=[actors.c.id], set_={
            "last_seen_ms": ts,
            "tool": case((preset, stmt.excluded.tool), else_=actors.c.tool),
            "machine": case((preset, stmt.excluded.machine), else_=actors.c.machine),
            "billing": case((preset, stmt.excluded.billing), else_=actors.c.billing),
        })

    async def upsert_actor(self, actor_id: str, name: str, *, tool: str = "api", machine: str = "local",
                           billing: str = "metered", parent_id: str | None = None) -> dict[str, Any]:
        await self._write(self._actor_stmt(actor_id, name, tool=tool, machine=machine, billing=billing,
                                           parent_id=parent_id))
        return await self.get_actor(actor_id)  # type: ignore[return-value]

    async def get_actor(self, actor_id: str) -> dict[str, Any] | None:
        return await self._fetchone(select(actors).where(actors.c.id == actor_id))

    async def list_actors(self) -> list[dict[str, Any]]:
        return await self._fetchall(select(actors).order_by(desc(actors.c.last_seen_ms)))

    async def update_actor(self, actor_id: str, **fields: Any) -> None:
        await self._write(update(actors).where(actors.c.id == actor_id).values(**fields))

    # ---------- sessions ----------
    @staticmethod
    def _session_row(session_id: str, actor_id: str, **fields: Any) -> dict[str, Any]:
        ts = now_ms()
        values = {"id": session_id, "actor_id": actor_id, "started_ms": ts, "last_ms": ts, "meta": {}}
        values.update(fields)
        return values

    def _session_stmt(self, session_id: str, actor_id: str, **fields: Any) -> Any:
        values = self._session_row(session_id, actor_id, **fields)
        stmt = self._insert(sessions).values(**values)
        return stmt.on_conflict_do_update(index_elements=[sessions.c.id], set_={"last_ms": values["last_ms"]})

    def _sessions_upsert_many(self) -> Any:
        ins = self._insert(sessions)
        return ins.on_conflict_do_update(index_elements=[sessions.c.id], set_={"last_ms": ins.excluded.last_ms})

    @staticmethod
    def _task_bump_many() -> Any:
        """One UPDATE run for many tasks (executemany): add each task's calls, tokens and cost."""
        c = sessions.c
        return update(sessions).where(c.id == bindparam("b_id", type_=String)).values(
            last_ms=bindparam("b_ts", type_=BigInteger), steps=c.steps + bindparam("b_steps", type_=Integer),
            input_tokens=c.input_tokens + bindparam("b_in", type_=Integer),
            output_tokens=c.output_tokens + bindparam("b_out", type_=Integer),
            cache_read_tokens=c.cache_read_tokens + bindparam("b_cr", type_=Integer),
            cache_write_tokens=c.cache_write_tokens + bindparam("b_cw", type_=Integer),
            cost_usd=c.cost_usd + bindparam("b_cost", type_=Float), light=bindparam("b_light", type_=String),
            status=bindparam("b_status", type_=String),
            model=func.coalesce(bindparam("b_model", type_=String), c.model))

    async def upsert_session(self, session_id: str, actor_id: str, **fields: Any) -> dict[str, Any]:
        await self._write(self._session_stmt(session_id, actor_id, **fields))
        return await self.get_session(session_id)  # type: ignore[return-value]

    async def get_session(self, session_id: str) -> dict[str, Any] | None:
        return await self._fetchone(select(sessions).where(sessions.c.id == session_id))

    async def update_session(self, session_id: str, **fields: Any) -> None:
        await self._write(update(sessions).where(sessions.c.id == session_id).values(**fields))

    async def list_sessions(self, *, light: str | None = None, actor_id: str | None = None,
                            status: str | None = None, since_ms: int | None = None,
                            limit: int = 100, project: str | None = None) -> list[dict[str, Any]]:
        conds = []
        if project:
            conds.append(sessions.c.project == project)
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

    async def paused_sessions(self) -> list[dict[str, Any]]:
        """Every paused task, however many: after a restart each one must still be stopped (AUD-34)."""
        return await self._fetchall(select(sessions.c.id, sessions.c.meta, sessions.c.last_ms)
                                    .where(sessions.c.status == "paused"))

    # ---------- steps ----------
    async def add_step(self, step: dict[str, Any]) -> str:
        step = dict(step)
        step.setdefault("id", new_id("st_"))
        step.setdefault("created_ms", now_ms())
        await self._write(steps.insert().values(**step))
        return step["id"]

    async def list_steps(self, session_id: str) -> list[dict[str, Any]]:
        return await self._fetchall(select(steps).where(steps.c.session_id == session_id).order_by(steps.c.seq))

    async def step_costs_since(self, since_ms: int, limit: int = 200_000) -> list[dict[str, Any]]:
        """Token counts and cost of each call since a time, newest first, for the savings tips."""
        c = steps.c
        stmt = (select(c.session_id, c.seq, c.provider, c.model, c.input_tokens, c.output_tokens, c.cache_read_tokens,
                       c.cache_write_tokens, c.cost_usd, c.created_ms, c.stop_reason, c.blocked)
                .where(c.created_ms >= since_ms).order_by(desc(c.created_ms)).limit(limit))
        return await self._fetchall(stmt)

    async def projects_since(self, since_ms: int) -> list[str]:
        stmt = (select(sessions.c.project).where(sessions.c.last_ms >= since_ms, sessions.c.project.isnot(None))
                .distinct())
        return [r["project"] for r in await self._fetchall(stmt)]

    async def cost_by_project_since(self, since_ms: int) -> dict[str, float]:
        stmt = (select(sessions.c.project, func.sum(steps.c.cost_usd).label("cost"))
                .select_from(steps.join(sessions, steps.c.session_id == sessions.c.id))
                .where(steps.c.created_ms >= since_ms, sessions.c.project.isnot(None))
                .group_by(sessions.c.project))
        return {r["project"]: float(r["cost"] or 0.0) for r in await self._fetchall(stmt)}

    async def cost_by_actor_since(self, since_ms: int) -> dict[str, float]:
        stmt = (select(sessions.c.actor_id, func.sum(steps.c.cost_usd).label("cost"))
                .select_from(steps.join(sessions, steps.c.session_id == sessions.c.id))
                .where(steps.c.created_ms >= since_ms).group_by(sessions.c.actor_id))
        return {r["actor_id"]: float(r["cost"] or 0.0) for r in await self._fetchall(stmt)}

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
        step = dict(step)
        step.setdefault("id", new_id("st_"))
        step.setdefault("created_ms", now_ms())
        await self._write(*self._step_stmts(step, actor_id, light, status))
        return step["id"]

    def _item_stmts(self, it: StepWrite) -> list[Any]:
        out: list[Any] = []
        if it.actor:
            out.append(self._actor_stmt(**it.actor))
        if it.session:
            out.append(self._session_stmt(**it.session))
        out += self._step_stmts(it.step, it.actor_id, it.light, it.status, seq_from_db=True)
        return out + [signals.insert().values(**sg) for sg in it.signals or ()]

    async def record_steps(self, items: list[StepWrite]) -> list[StepWrite]:
        if not items:
            return []
        try:
            return [] if await self._put("calls", items) else items
        except Exception:
            pass
        failed = []
        for it in items:
            try:
                await self._write(*self._item_stmts(it))
                continue
            except Exception:
                if not _utf8_safe_item(it):
                    failed.append(it)
                    continue
            try:  # the only problem was text no database can hold: keep the call with "?" in its place
                await self._write(*self._item_stmts(it))
            except Exception:
                failed.append(it)
        return failed

    async def _write_batch(self, items: list[StepWrite]) -> None:
        """Few statements for many calls: one multi-row insert of the steps, one counter update per task and
        one meter update per agent and day, in one transaction."""
        by_keys: dict[tuple[str, ...], list[dict[str, Any]]] = {}
        sig_by_keys: dict[tuple[str, ...], list[dict[str, Any]]] = {}
        per_task: dict[str, dict[str, Any]] = {}
        per_meter: dict[tuple[str, str], dict[str, Any]] = {}
        for it in items:
            st = it.step
            by_keys.setdefault(tuple(sorted(st)), []).append(st)
            for sg in it.signals or ():
                sig_by_keys.setdefault(tuple(sorted(sg)), []).append(sg)
            n_in, n_out = int(st.get("input_tokens") or 0), int(st.get("output_tokens") or 0)
            n_cr, n_cw = int(st.get("cache_read_tokens") or 0), int(st.get("cache_write_tokens") or 0)
            cost = float(st.get("cost_usd") or 0.0)
            t = per_task.setdefault(st["session_id"], {"steps": 0, "in": 0, "out": 0, "cr": 0, "cw": 0, "cost": 0.0,
                                                        "model": None})
            t["steps"] += 1
            t["in"] += n_in
            t["out"] += n_out
            t["cr"] += n_cr
            t["cw"] += n_cw
            t["cost"] += cost
            t["light"], t["status"] = it.light, it.status
            t["model"] = st.get("model") or t["model"]
            m = per_meter.setdefault((day_of(st["created_ms"]), it.actor_id),
                                     {"ms": st["created_ms"], "requests": 0, "tokens_in": 0, "tokens_out": 0, "cost": 0.0})
            m["requests"] += 1
            m["tokens_in"] += n_in + n_cr + n_cw
            m["tokens_out"] += n_out
            m["cost"] += cost
        ts = now_ms()
        c = sessions.c
        new_tasks: dict[tuple[str, ...], list[dict[str, Any]]] = {}
        for it in items:
            if it.session:
                row = self._session_row(**it.session)
                new_tasks.setdefault(tuple(sorted(row)), []).append(row)
        bumps = [{"b_id": sid, "b_ts": ts, "b_steps": t["steps"], "b_in": t["in"], "b_out": t["out"], "b_cr": t["cr"],
                  "b_cw": t["cw"], "b_cost": t["cost"], "b_light": t["light"], "b_status": t["status"],
                  "b_model": t["model"]} for sid, t in per_task.items()]
        async with self.engine.begin() as conn:
            for it in items:
                if it.actor:
                    await conn.execute(self._actor_stmt(**it.actor))
            for rows in new_tasks.values():
                await conn.execute(self._sessions_upsert_many(), rows)
            # Call numbers come from the database, in write order: they continue across restarts, tasks that
            # left memory and parallel callers, and never repeat.
            base: dict[str, int] = {}
            ids = list(per_task)
            for i in range(0, len(ids), 500):
                res = await conn.execute(select(c.id, c.steps).where(c.id.in_(ids[i:i + 500])))
                base.update({r[0]: int(r[1] or 0) for r in res.fetchall()})
            for it in items:
                sid = it.step["session_id"]
                base[sid] = base.get(sid, 0) + 1
                it.step["seq"] = base[sid]
            for rows in by_keys.values():
                await conn.execute(steps.insert(), rows)
            for rows in sig_by_keys.values():
                await conn.execute(signals.insert(), rows)
            await conn.execute(self._task_bump_many(), bumps)
            for (_, actor_id), m in per_meter.items():
                await conn.execute(self._meter_stmt(m["ms"], actor_id, requests=m["requests"],
                                                    input_tokens=m["tokens_in"], output_tokens=m["tokens_out"],
                                                    cost_usd=m["cost"]))

    def _step_stmts(self, step: dict[str, Any], actor_id: str, light: str, status: str,
                    seq_from_db: bool = False) -> list[Any]:
        # Counters are added in SQL (x = x + n), never read-modify-write in Python: parallel calls in one
        # session (Claude Code sub-agents share a session id) would otherwise overwrite each other's totals.
        c = sessions.c
        if seq_from_db:  # the call's number is the task's count before this call, plus one
            step = {**step, "seq": func.coalesce(select(c.steps).where(c.id == step["session_id"]).scalar_subquery(),
                                                 0) + 1}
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
        return [steps.insert().values(**step), bump, meter]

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

    async def meter_by_actor(self, day: str) -> dict[str, dict[str, Any]]:
        """Each agent's totals for one day in one query (the Agents page with hundreds of agents)."""
        stmt = (
            select(
                meter_daily.c.actor_id,
                func.coalesce(func.sum(meter_daily.c.requests), 0).label("requests"),
                func.coalesce(func.sum(meter_daily.c.input_tokens), 0).label("input_tokens"),
                func.coalesce(func.sum(meter_daily.c.output_tokens), 0).label("output_tokens"),
                func.coalesce(func.sum(meter_daily.c.cost_usd), 0.0).label("cost_usd"),
                func.coalesce(func.sum(meter_daily.c.blocked), 0).label("blocked"),
                func.coalesce(func.sum(meter_daily.c.saved_usd), 0.0).label("saved_usd"),
            )
            .where(meter_daily.c.day == day)
            .group_by(meter_daily.c.actor_id)
        )
        return {r["actor_id"]: r for r in await self._fetchall(stmt)}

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
    _chain_hash = staticmethod(chain_hash)

    audit_head: Path | None = None  # a file beside the database naming the newest audit record (set by the app)
    _AUDIT_LOCK = 0x48414C54  # "HALT": Postgres advisory lock taken while a record is added

    async def audit(self, who: str, event: str, detail: dict[str, Any] | None = None) -> None:
        await self._put("audit", (now_ms(), who, event, detail or {}))

    async def _write_audit(self, ts: int, who: str, event: str, detail: dict[str, Any]) -> None:
        async with self.engine.begin() as conn:
            if self.engine.dialect.name == "postgresql":
                await conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": self._AUDIT_LOCK})
            res = await conn.execute(select(audit_log.c.hash).order_by(desc(audit_log.c.seq)).limit(1))
            r = res.first()
            prev = r[0] if r else GENESIS
            h = self._chain_hash(prev, ts, who, event, detail)
            done = await conn.execute(audit_log.insert().values(ts_ms=ts, who=who, event=event, detail=detail,
                                                                prev_hash=prev, hash=h))
            seq = (done.inserted_primary_key or [None])[0]
        self._keep_head(seq, h)

    def _keep_head(self, seq: Any, h: str) -> None:
        if self.audit_head is None or seq is None:
            return
        try:
            tmp = self.audit_head.with_suffix(".tmp")
            tmp.write_text(json.dumps({"seq": int(seq), "hash": h}), encoding="utf-8")
            tmp.replace(self.audit_head)
        except OSError:
            pass

    def _head(self) -> dict[str, Any] | None:
        if self.audit_head is None:
            return None
        try:
            data = json.loads(self.audit_head.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) and "seq" in data and "hash" in data else None
        except (OSError, ValueError):
            return None

    async def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        return await self._fetchall(select(audit_log).order_by(desc(audit_log.c.seq)).limit(limit))

    async def audit_rows(self, since_ms: int | None = None) -> list[dict[str, Any]]:
        q = select(audit_log).order_by(audit_log.c.seq)
        if since_ms is not None:
            q = q.where(audit_log.c.ts_ms >= since_ms)
        return await self._fetchall(q)

    async def verify_audit_chain(self) -> bool:
        rows = await self.audit_rows()
        res = verify_rows(rows)
        if not (res.ok and res.from_start):
            return False
        head = self._head()
        if head is None:
            return True
        # the newest record named beside the database must still be there, unchanged
        return any(int(r["seq"]) == int(head["seq"]) and r["hash"] == head["hash"] for r in rows)

    # ---------- alerts ----------
    async def add_alert_log(self, channel: str, ok: bool, detail: str, *, signal_id: str | None = None,
                            session_id: str | None = None) -> None:
        await self._write(alerts_log.insert().values(id=new_id("al_"), channel=channel, ok=ok, detail=detail[:2000],
                                                     signal_id=signal_id, session_id=session_id,
                                                     created_ms=now_ms()))

    async def list_alert_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        return await self._fetchall(select(alerts_log).order_by(desc(alerts_log.c.created_ms)).limit(limit))

    # ---------- retention ----------
    async def purge_before(self, before_ms: int) -> tuple[int, list[str]]:
        async with self._write_lock:
            async with self.engine.begin() as conn:
                stale = and_(sessions.c.last_ms < before_ms, sessions.c.status != "paused")
                old = select(sessions.c.id).where(stale)
                gone = [r[0] for r in (await conn.execute(old)).fetchall()]
                n = (await conn.execute(steps.delete().where(steps.c.session_id.in_(old)))).rowcount or 0
                await conn.execute(signals.delete().where(signals.c.session_id.in_(old)))
                await conn.execute(sessions.delete().where(stale))
                await conn.execute(alerts_log.delete().where(alerts_log.c.created_ms < before_ms))
                return n, gone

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
