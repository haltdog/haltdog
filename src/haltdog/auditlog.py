"""The audit log's hash chain, its export file, and an offline check of that file.

Every audit record stores the SHA-256 of (previous hash, time, who, event, detail). An exported file keeps
those fields exactly, so anyone can recompute the chain without Haltdog's database:

    haltdog audit verify haltdog-audit.csv

Standard library only, so an auditor's machine needs nothing but Haltdog itself (or this one file).
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import secrets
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
KEY_FILE = "audit-key"  # D4B2-P1-09: signs each export's end line; readable by its owner only, never served


def audit_key(data_dir: Path | str, create: bool = False) -> bytes | None:
    """This computer's key for signing export end lines (HMAC-SHA256). Made on the first export."""
    path = Path(data_dir) / KEY_FILE
    try:
        raw = path.read_text(encoding="ascii").strip()
        if len(raw) >= 32:
            return bytes.fromhex(raw)
    except (OSError, ValueError):
        pass
    if not create:
        return None
    key = secrets.token_bytes(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(KEY_FILE + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(key.hex())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return key


def key_id(key: bytes) -> str:
    return hashlib.sha256(b"haltdog-audit-key:" + key).hexdigest()[:12]


def _end_body(end: dict[str, Any]) -> bytes:
    return json.dumps({k: v for k, v in end.items() if k not in ("sig", "kid")}, sort_keys=True,
                      separators=(",", ":"), default=str).encode()


def sign_end(end: dict[str, Any], key: bytes | None) -> dict[str, Any]:
    """The end line with this computer's signature, so records cut from the end of a file and an end line written
    again to match are caught (M11/M06: the end line alone could be rewritten by anyone)."""
    if not key:
        return end
    return {**end, "kid": key_id(key), "sig": hmac.new(key, _end_body(end), hashlib.sha256).hexdigest()}


def end_signature(end: dict[str, Any] | None, key: bytes | None) -> str:
    """"ok", "bad", "other_key" (signed on another computer), "no_key" (nothing here to check it with) or
    "unsigned" (exported before 0.3.2, or the signature was taken out)."""
    if not end or not end.get("sig"):
        return "unsigned"
    if not key:
        return "no_key"
    if end.get("kid") != key_id(key):
        return "other_key"
    good = hmac.new(key, _end_body(end), hashlib.sha256).hexdigest()
    return "ok" if hmac.compare_digest(good, str(end.get("sig"))) else "bad"


def parse_head(text: str) -> tuple[int | None, str]:
    """--head as the dashboard shows it: "#1234:abcd...", "1234:abcd..." or the hash alone."""
    s = text.strip().lstrip("#")
    seq, _, h = s.rpartition(":")
    h = h.strip().lower()
    if not h or any(c not in "0123456789abcdef" for c in h) or len(h) < 12:
        raise ValueError("--head is the last record's number and hash as the dashboard shows it, like #1234:9f3c...")
    return (int(seq) if seq.strip() else None), h


def head_check(rows: list[dict[str, Any]], end: dict[str, Any] | None, head: tuple[int | None, str]) -> str:
    """"" when the file holds the record the person noted (by number and hash, or hash alone), else what is wrong."""
    seq, h = head
    sel = (end or {}).get("selection")
    if sel:  # one project's records: the file names the whole log's last record
        ok = str(sel.get("log_last_hash") or "").lower().startswith(h) and (seq is None or sel.get("log_last_seq") == seq)
        return "" if ok else "the log's last record it names is not the one given with --head"
    for r in rows:
        if (seq is None or int(r["seq"]) == seq) and str(r["hash"]).lower().startswith(h):
            return ""
    last = rows[-1]["seq"] if rows else None
    if seq is not None and (last is None or last < seq):
        return f"it ends at #{last}, before record #{seq} given with --head: records were cut from its end"
    return "it does not hold the record given with --head"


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


def to_csv(rows: Iterable[dict[str, Any]], selection: dict[str, Any] | None = None, key: bytes | None = None) -> str:
    rows = list(rows)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(CSV_FIELDS)
    for r in rows:
        detail = json.dumps(r["detail"] or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        w.writerow([r["seq"], iso_utc(r["ts_ms"]), r["ts_ms"], _cell(str(r["who"])), _cell(str(r["event"])),
                    detail, r["prev_hash"], r["hash"]])
    end = sign_end(end_of(rows, selection), key)
    w.writerow([END, "", "", "", "export_end", json.dumps(end, sort_keys=True, separators=(",", ":")), "", ""])
    return buf.getvalue()


def check_end(rows: list[dict[str, Any]], end: dict[str, Any] | None) -> str:
    """"" when the file ends where its end line says, else what is wrong. Files from before 0.2 have no end line."""
    if end is None:
        return ""
    if {k: v for k, v in end.items() if k not in ("sig", "kid")} != end_of(rows, end.get("selection")):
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


def bundle_main(args: Any) -> int:
    """`haltdog audit bundle --days 30 --out FILE.zip` (R3-04): read from this computer's database."""
    import asyncio
    from datetime import datetime, timezone

    from .config import load_settings
    from .report.bundle import make

    days = int(getattr(args, "days", 30) or 0)
    if not 0 <= days <= 3650:
        print("--days must be between 0 and 3650", file=sys.stderr)
        return 2
    out = Path(getattr(args, "out", None) or f"haltdog-evidence-{datetime.now(timezone.utc):%Y%m%d}.zip")
    try:
        data = asyncio.run(make(load_settings(), days))
        out.write_bytes(data)
    except OSError as exc:
        print(f"Can't write {out}: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {out} ({len(data):,} bytes): audit log, signed head, policy snapshot, summary, controls and a "
          f"signed manifest. Check it with: haltdog audit verify {out}")
    return 0


def verify_bundle_main(path: Path, args: Any) -> int:
    from .report.bundle import verify

    try:
        data = path.read_bytes()
        key = _cli_key(args)
    except (OSError, ValueError) as exc:
        print(f"Can't read {path}: {exc}", file=sys.stderr)
        return 2
    res = verify(data, key)
    if args.json:
        print(json.dumps(res))
    elif res["ok"]:
        print(f"OK: evidence bundle intact, {res['records']} audit records, head #{res['head']['seq']} "
              f"({'; '.join(res['notes'])}).")
    else:
        print("FAILED: " + "; ".join(res["problems"]) + ".")
    return 0 if res["ok"] else 1


def _cli_key(args: Any) -> bytes | None:
    """The key named with --key, else this computer's (HALTDOG_DATA_DIR or ~/.haltdog)."""
    given = getattr(args, "key", None)
    if given:
        return bytes.fromhex(Path(given).read_text(encoding="ascii").strip())
    from . import brand
    from .config import Settings
    return audit_key(Path(os.environ.get(f"{brand.ENV_PREFIX}DATA_DIR", str(Settings().data_dir))).expanduser())


def main(args: Any) -> int:
    """`haltdog audit verify FILE`: 0 when the chain holds, 1 when it is broken or can't be vouched for, 2 when the
    file can't be read. D4B2-P1-09: the end line must be signed by this computer's audit key (or --key), or the file
    must hold the record given with --head; --allow-legacy lets files exported before 0.3.2 pass."""
    if getattr(args, "audit_cmd", "verify") == "bundle":
        return bundle_main(args)
    path = Path(args.file)
    legacy = bool(getattr(args, "allow_legacy", False) or getattr(args, "allow_no_end", False))
    if path.suffix.lower() == ".zip":
        return verify_bundle_main(path, args)
    head_sig = ""
    try:
        rows, end = read_export_end(path.read_text(encoding="utf-8"))
        key = _cli_key(args)
        head = None
        if getattr(args, "head", None):
            given = Path(args.head)
            if given.suffix.lower() == ".json" and given.is_file():  # R3-04: a bundle's audit-head.json
                from .report.bundle import read_head_file
                head, head_sig = read_head_file(given.read_text(encoding="utf-8"), key)
            else:
                head = parse_head(args.head)
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as exc:
        print(f"Can't read {path}: {exc}", file=sys.stderr)
        return 2
    selection = (end or {}).get("selection")
    res = verify_each(rows) if selection else verify_rows(rows)
    cut = check_end(rows, end) if res.ok else ""
    sig = end_signature(end, key)
    vouched, unvouched = "", False
    if res.ok and not cut and head is not None:
        cut = head_check(rows, end, head)
        if not cut and head_sig == "bad":
            cut = "the audit-head.json given with --head was changed after it was signed"
        vouched = "" if cut else ("it holds the record in the signed audit-head.json" if head_sig == "ok"
                                  else "it holds the record given with --head")
    if res.ok and not cut and sig == "bad":
        cut = "its end line was changed after export (the signature doesn't match this computer's audit key)"
    elif res.ok and not cut and sig == "ok":
        vouched = "; ".join(filter(None, [vouched, "end line signed by this computer's audit key"]))
    if res.ok and not cut and (end is None or not vouched) and not legacy:
        unvouched = True
    if unvouched and end is None:
        # D3-P2-02: without its end line, records cut from the end of a file would not show
        cut = ("there is no end line, so records cut from its end would not show (a file from before 0.2 has none: "
               "check it with --allow-legacy)")
    elif unvouched:
        why = {"unsigned": "its end line is not signed (files exported before 0.3.2 aren't: check one with "
                           "--allow-legacy), so records cut from its end and an end line written again to match would "
                           "not show",
               "other_key": "its end line was signed on another computer",
               "no_key": "its end line is signed, but this computer has no audit key to check it with"}[sig]
        cut = (f"{why}. Run this on the Haltdog computer that exported it, pass --key with a copy of its audit-key "
               f"file, or --head with the last record shown in the dashboard (Settings > Audit log)")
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
        elif vouched:
            where += f" ({vouched})"
        else:
            where += " (end line not checked: --allow-legacy)"
        print(f"OK: {what}, {res.records} {'record' if res.records == 1 else 'records'}, {span}{where}.")
    elif unvouched:
        print(f"NOT CHECKED: {cut}. Its {res.records} records check out.")
    elif cut:
        print(f"BROKEN: {cut}, but it holds {res.records}.")
    else:
        print(f"BROKEN: record #{res.bad_seq} {res.problem}. {res.records} records before it check out.")
    return 0 if res.ok else 1
