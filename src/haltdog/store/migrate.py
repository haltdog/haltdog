"""``haltdog db migrate``: copy a Haltdog database to another, keeping the audit chain intact (G3).

The usual move is from the SQLite file Haltdog starts with to Postgres, when a team shares one Haltdog::

    haltdog db migrate sqlite-to-postgres --to postgres://user:pass@db.example.com/haltdog

Every table is copied as it is, read in one transaction so the copy is a consistent snapshot. The audit log keeps
its sequence numbers and SHA-256 hashes, so the chain is checked before (the source must verify from its first
record) and after (the target must verify and end on the same record). The target must be empty. The source is
only read. Afterwards point Haltdog at the target (``database_url`` in haltdog.yaml or ``HALTDOG_DATABASE_URL``)
and restart it; the signed audit head beside the database (``audit-head.json``) still names the same last record.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlalchemy import func, select, text

from ..auditlog import verify_rows
from .repository import SqlRepository
from .schema import audit_log, metadata

BATCH = 1000


class MigrateError(RuntimeError):
    """The copy was refused or did not check out; nothing in the source changed."""


def as_url(where: str) -> str:
    """A database address, or a path to a SQLite file."""
    where = where.strip()
    if "://" in where:
        return where
    return f"sqlite+aiosqlite:///{Path(where).expanduser().resolve().as_posix()}"


def redacted(url: str) -> str:
    """The address with any password taken out, for messages."""
    if "://" not in url or "@" not in url:
        return url
    scheme, rest = url.split("://", 1)
    creds, host = rest.rsplit("@", 1)
    user = creds.split(":", 1)[0]
    return f"{scheme}://{user}:***@{host}" if ":" in creds else url


def _pk_order(table: Any) -> list[Any]:
    cols = list(table.primary_key.columns) or list(table.columns)
    return cols


async def migrate(src_url: str, dst_url: str, *, batch: int = BATCH,
                  progress: Callable[[str, int], None] | None = None) -> dict[str, Any]:
    """Copy every table from ``src_url`` to ``dst_url`` and check the audit chain on both ends."""
    if as_url(src_url) == as_url(dst_url):
        raise MigrateError("the source and the target are the same database")
    src, dst = SqlRepository(as_url(src_url)), SqlRepository(as_url(dst_url))
    try:
        src_path = src.url.split(":///", 1)[1] if src.url.startswith("sqlite") else None
        if src_path is not None and not Path(src_path).is_file():
            raise MigrateError(f"no Haltdog database at {src_path}")
        await src.init()  # brings an older file's columns up to date, as Haltdog itself does on start
        try:
            await dst.init()
        except Exception as exc:  # noqa: BLE001 - say which end failed, without the password
            raise MigrateError(f"could not open the target {redacted(dst.url)}: {exc}") from exc

        async with dst.engine.connect() as conn:
            for table in metadata.sorted_tables:
                n = (await conn.execute(select(func.count()).select_from(table))).scalar_one()
                if n:
                    raise MigrateError(f"the target already holds data ({n} rows in {table.name}); "
                                       "use an empty database")

        counts: dict[str, int] = {}
        async with src.engine.connect() as sconn:
            async with sconn.begin():  # one snapshot of the source, also while Haltdog writes to it
                rows = [dict(r._mapping) for r in (await sconn.execute(select(audit_log).order_by(audit_log.c.seq)))]
                check = verify_rows(rows)
                if rows and not (check.ok and check.from_start):
                    raise MigrateError("the source audit log does not verify, so it was not copied: "
                                       f"record #{check.bad_seq} {check.problem or 'does not verify'}"
                                       + ("" if check.from_start else " (records before it are missing)"))
                head = {"seq": int(rows[-1]["seq"]), "hash": rows[-1]["hash"]} if rows else None
                async with dst.engine.begin() as dconn:
                    for table in metadata.sorted_tables:
                        done = 0
                        order = _pk_order(table)
                        while True:
                            chunk = [dict(r._mapping) for r in (await sconn.execute(
                                select(table).order_by(*order).limit(batch).offset(done)))]
                            if not chunk:
                                break
                            await dconn.execute(table.insert(), chunk)
                            done += len(chunk)
                            if progress:
                                progress(table.name, done)
                        counts[table.name] = done
                    if dst._is_pg and head is not None:
                        # rows kept their own seq: move the counter past them, or the next record would collide
                        await dconn.execute(text("SELECT setval(pg_get_serial_sequence('audit_log', 'seq'), "
                                                 "(SELECT MAX(seq) FROM audit_log))"))

        after = await dst.audit_rows()
        check = verify_rows(after)
        if len(after) != len(rows) or (after and not (check.ok and check.from_start)):
            raise MigrateError("the copied audit log does not verify; the target holds a partial copy, empty it "
                               "before trying again")
        if head is not None and (int(after[-1]["seq"]), after[-1]["hash"]) != (head["seq"], head["hash"]):
            raise MigrateError("the copied audit log ends on a different record than the source")
        async with dst.engine.connect() as conn:
            for table in metadata.sorted_tables:
                n = (await conn.execute(select(func.count()).select_from(table))).scalar_one()
                if n != counts[table.name]:
                    raise MigrateError(f"{table.name}: copied {counts[table.name]} rows, the target holds {n}")
        return {"source": redacted(src.url), "target": redacted(dst.url), "tables": counts,
                "audit": {"records": len(rows), "head": head, "verified": True}}
    finally:
        await src.close()
        await dst.close()


def main(args: Any) -> int:
    """`haltdog db migrate [sqlite-to-postgres] --to URL [--from PATH_OR_URL]`."""
    import json
    import sys

    from ..config import load_settings

    if getattr(args, "kind", None) not in (None, "", "sqlite-to-postgres"):
        sys.stderr.write(f"Unknown migration {args.kind!r}: the one there is is sqlite-to-postgres.\n")
        return 2
    source = args.source or load_settings().resolved_database_url
    try:
        report = asyncio.run(migrate(source, args.to))
    except MigrateError as exc:
        sys.stderr.write(f"Not migrated: {exc}\n")
        return 1
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    total = sum(report["tables"].values())
    print(f"Copied {total} rows from {report['source']} to {report['target']}.")
    for name, n in report["tables"].items():
        print(f"  · {name}: {n}")
    head = report["audit"]["head"]
    print(f"Audit log: {report['audit']['records']} records, chain verified on both ends"
          + (f", last #{head['seq']} {head['hash'][:16]}…" if head else "") + ".")
    print("Next: set database_url in haltdog.yaml (or HALTDOG_DATABASE_URL) to the target and restart Haltdog.")
    return 0
