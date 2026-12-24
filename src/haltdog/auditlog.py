"""The audit log's hash chain, its export file, and an offline check of that file.

Every audit record stores the SHA-256 of (previous hash, time, who, event, detail). An exported file keeps
those fields exactly, so anyone can recompute the chain without Haltdog's database:

    haltdog audit verify haltdog-audit.csv

Standard library only, so an auditor's machine needs nothing but Haltdog itself (or this one file).
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

GENESIS = "0" * 64
CSV_FIELDS = ("seq", "time_utc", "ts_ms", "who", "event", "detail", "prev_hash", "hash")
_FORMULA = ("=", "+", "-", "@", "\t", "\r")  # cells a spreadsheet would run as a formula


def chain_hash(prev: str, ts: int, who: str, event: str, detail: dict[str, Any]) -> str:
    payload = json.dumps([prev, ts, who, event, detail], sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


@dataclass
class ChainCheck:
    ok: bool
    records: int
    first_seq: int | None = None
    last_seq: int | None = None
    bad_seq: int | None = None
    problem: str = ""
    from_start: bool = True  # False when the file is a slice that starts after record #1

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "records": self.records, "first_seq": self.first_seq, "last_seq": self.last_seq,
                "bad_seq": self.bad_seq, "problem": self.problem, "from_start": self.from_start}


def verify_rows(rows: Iterable[dict[str, Any]]) -> ChainCheck:
    """Rows in seq order. Each record must carry the hash of the one before it and its own hash must
    match its contents. A file whose first record starts from the genesis hash holds the whole log;
    any other file is a slice (an export of the last N days) and is checked from its first record on."""
    prev: str | None = None
    n = 0
    first = last = None
    start = True
    for r in rows:
        seq = int(r["seq"])
        if prev is None:
            first = seq
            prev = r["prev_hash"]
            start = prev == GENESIS
        if r["prev_hash"] != prev:
            return ChainCheck(False, n, first, last, seq, "does not follow the record before it", start)
        if chain_hash(prev, int(r["ts_ms"]), r["who"], r["event"], r["detail"]) != r["hash"]:
            return ChainCheck(False, n, first, last, seq, "was changed after it was written", start)
        prev = r["hash"]
        last = seq
        n += 1
    return ChainCheck(True, n, first, last, from_start=start)


def _cell(v: str) -> str:
    return "'" + v if v.startswith(_FORMULA + ("'",)) else v


def _uncell(v: str) -> str:
    return v[1:] if v.startswith("'") and v[1:].startswith(_FORMULA + ("'",)) else v


def iso_utc(ts_ms: int) -> str:
    return datetime.fromtimestamp(ts_ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


END = "end"  # the seq of the last line of an export, which names the export's last record


def end_of(rows: list[dict[str, Any]], selection: dict[str, Any] | None = None) -> dict[str, Any]:
    """What the end line holds: how many records, and the last one's number and hash. An export of one project's
    records (D3-P1-09) also says so, and names the whole log's last record so it can be matched to a full export."""
    last = rows[-1] if rows else None
    end = {"records": len(rows), "last_seq": last["seq"] if last else None, "last_hash": last["hash"] if last else None}
    if selection:
        end["selection"] = selection
    return end


def verify_each(rows: Iterable[dict[str, Any]]) -> ChainCheck:
    """A selection (one project's records): each record's own hash must match its contents and the hash it names
    before it; records between them belong to other projects, so the links are not followed."""
    n, first, last = 0, None, None
    for r in rows:
        seq = int(r["seq"])
        if last is not None and seq <= last:
            return ChainCheck(False, n, first, last, seq, "is out of order", False)
        if chain_hash(r["prev_hash"], int(r["ts_ms"]), r["who"], r["event"], r["detail"]) != r["hash"]:
            return ChainCheck(False, n, first, last, seq, "was changed after it was written", False)
        first = seq if first is None else first
        last = seq
        n += 1
    return ChainCheck(True, n, first, last, from_start=False)


def to_csv(rows: Iterable[dict[str, Any]], selection: dict[str, Any] | None = None) -> str:
    rows = list(rows)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(CSV_FIELDS)
    for r in rows:
        detail = json.dumps(r["detail"] or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        w.writerow([r["seq"], iso_utc(r["ts_ms"]), r["ts_ms"], _cell(str(r["who"])), _cell(str(r["event"])),
                    detail, r["prev_hash"], r["hash"]])
    end = end_of(rows, selection)
    w.writerow([END, "", "", "", "export_end", json.dumps(end, sort_keys=True, separators=(",", ":")), "", ""])
    return buf.getvalue()


def check_end(rows: list[dict[str, Any]], end: dict[str, Any] | None) -> str:
    """"" when the file ends where its end line says, else what is wrong. Files from before 0.2 have no end line."""
    if end is None:
        return ""
    if end != end_of(rows, end.get("selection")):
        return (f"the file is cut short or added to: its end line names {end.get('records')} records ending at "
                f"#{end.get('last_seq')}")
    return ""


def read_export(text: str) -> list[dict[str, Any]]:
    """Rows from an exported CSV or JSON file, ready for verify_rows."""
    return read_export_end(text)[0]


def read_export_end(text: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Rows from an exported CSV or JSON file, and its end line (None in files from before 0.2)."""
    s = text.lstrip("\ufeff").lstrip()
    rows = []
    end: dict[str, Any] | None = None
    if s.startswith("{") or s.startswith("["):
        data = json.loads(s)
        if isinstance(data, dict) and isinstance(data.get("end"), dict):
            end = data["end"]
        entries = data.get("entries") if isinstance(data, dict) else data
        if not isinstance(entries, list) or not all(isinstance(r, dict) for r in entries):
            raise ValueError("not a Haltdog audit export (no list of entries)")
        for r in entries:
            _need(r, "field")
            rows.append({"seq": int(r["seq"]), "ts_ms": int(r["ts_ms"]), "who": str(r["who"]), "event": str(r["event"]),
                         "detail": r["detail"] if isinstance(r["detail"], dict) else {},
                         "prev_hash": str(r["prev_hash"]), "hash": str(r["hash"])})
        return sorted(rows, key=lambda r: r["seq"]), end
    for r in csv.DictReader(io.StringIO(s)):
        if r.get("seq") == END:
            end = json.loads(r.get("detail") or "{}")
            continue
        if end is not None:
            raise ValueError("records after the end line")
        _need(r, "column")
        rows.append({"seq": int(r["seq"]), "ts_ms": int(r["ts_ms"]), "who": _uncell(r["who"]),
                     "event": _uncell(r["event"]), "detail": json.loads(r["detail"] or "{}"),
                     "prev_hash": r["prev_hash"], "hash": r["hash"]})
    return sorted(rows, key=lambda r: r["seq"]), end


def _need(r: dict[str, Any], what: str) -> None:
    missing = [f for f in ("seq", "ts_ms", "who", "event", "detail", "prev_hash", "hash") if r.get(f) is None]
    if missing:
        raise ValueError(f"not a Haltdog audit export (no {', '.join(missing)} {what})")


def main(args: Any) -> int:
    """`haltdog audit verify FILE`: 0 when the chain holds, 1 when it is broken, 2 when the file can't be read."""
    path = Path(args.file)
    try:
        rows, end = read_export_end(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as exc:
        print(f"Can't read {path}: {exc}", file=sys.stderr)
        return 2
    selection = (end or {}).get("selection")
    res = verify_each(rows) if selection else verify_rows(rows)
    cut = check_end(rows, end) if res.ok else ""
    if res.ok and not cut and end is None and not getattr(args, "allow_no_end", False):
        # D3-P2-02: without its end line, records cut from the end of a file would not show
        cut = ("there is no end line, so records cut from its end would not show (a file from before 0.2 has none: "
               "check it with --allow-no-end)")
    if cut:
        res = ChainCheck(False, res.records, res.first_seq, res.last_seq, res.last_seq, cut, res.from_start)
    if args.json:
        print(json.dumps(res.as_dict()))
    elif res.ok:
        span = f"records #{res.first_seq} to #{res.last_seq}" if res.records else "no records"
        where = "" if res.from_start else " (a slice: earlier records are not in this file)"
        what = "hash chain intact"
        if selection:
            what = "every record checks out"
            where = f" (only the records naming project {selection.get('project')}; the log's last record is " \
                    f"#{selection.get('log_last_seq')}; records of other projects are left out, so each is checked on its own)"
        if end is None:
            where += " (no end line: a file from before 0.2, so records cut from its end would not show)"
        print(f"OK: {what}, {res.records} {'record' if res.records == 1 else 'records'}, {span}{where}.")
    elif cut and end is None:
        print(f"NOT CHECKED: {cut}. Its {res.records} records check out.")
    elif cut:
        print(f"BROKEN: {cut}, but it holds {res.records}.")
    else:
        print(f"BROKEN: record #{res.bad_seq} {res.problem}. {res.records} records before it check out.")
    return 0 if res.ok else 1
