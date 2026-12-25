"""Evidence bundle (R3-04): one ZIP an auditor can check offline.

    audit.csv, audit.json    the audit log of the period, every record with its SHA-256 chain hash and a signed end line
    audit-head.json          the last record (number and hash), signed with this computer's audit key (HMAC-SHA256)
    policy-snapshot.json     the policy in force when the bundle was made (policy.py), with its fingerprint
    summary.html             what happened in the period, for a person, in one self-contained page
    controls.md              each Haltdog control and where this bundle shows it at work
    manifest.json            the SHA-256 of every file above, signed with the audit key

``haltdog audit verify bundle.zip`` checks the manifest, every file's hash, the chain and the head;
``haltdog audit verify --head audit-head.json audit.csv`` checks an export against the head. The audit key never
leaves this computer: on another computer pass a copy of it with ``--key``.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import time
import zipfile
from collections import Counter
from datetime import UTC, datetime
from html import escape
from typing import Any

from .. import __version__, auditlog, brand

SCHEMA = "haltdog.evidence/v1"
FILES = ("audit.csv", "audit.json", "audit-head.json", "policy-snapshot.json", "summary.html", "controls.md")
_MAX_BUNDLE = 200 * 1024 * 1024  # a ZIP bigger than this is not read back

CONTROLS = [
    ("Emergency stop", "Panic pauses every agent at once; a person resumes.",
     "`global_pause`, `agent_paused`, `session_paused` and the resumes in audit.csv"),
    ("Spending limits", "Daily budgets per agent, project, customer and in total; spend-per-minute and burst stops.",
     "`settings` limits in policy-snapshot.json; `paused` records with the budget rule"),
    ("Loop and runaway detection", "Repeated calls, no progress and step caps stop a task.",
     "`paused` records with W-rules in audit.csv; limits in policy-snapshot.json"),
    ("Dangerous actions", "Destructive commands and tool calls are refused or held for a person before they run.",
     "rules X04/X13/X14 in policy-snapshot.json; `refused` and approval records in audit.csv"),
    ("Secrets and personal data", "Keys (X01) and personal identifiers (X09) are kept from the model.",
     "`rule` `refused` records in audit.csv (masked, never the data)"),
    ("Human approval", "Guarded tools always need a person; dual control where configured.",
     "`guarded_tools` in policy-snapshot.json; approval records in audit.csv"),
    ("Change management", "Every change to settings, rules and agent limits is recorded with who made it.",
     "`settings_changed`, `rule_changed`, `agent_rules_changed` in audit.csv; `haltdog policy diff`"),
    ("Tamper-evident log", "Each audit record carries the SHA-256 of the one before; exports end with a signed line.",
     "audit.csv / audit.json chain, audit-head.json, manifest.json"),
    ("Data minimisation", "No prompt text in the audit log; record level and offline mode are settings.",
     "`record_level` and `offline` in policy-snapshot.json"),
    ("Alerting", "Stops and refusals are sent to the configured channels; security events can go to a SIEM.",
     "`security_events` in policy-snapshot.json"),
]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sign(key: bytes | None, body: dict[str, Any]) -> dict[str, Any]:
    if not key:
        return body
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()
    return {**body, "kid": auditlog.key_id(key), "hmac": hmac.new(key, raw, hashlib.sha256).hexdigest()}


def signature_state(doc: dict[str, Any], key: bytes | None) -> str:
    """"ok", "bad", "other_key", "no_key" or "unsigned", as auditlog.end_signature."""
    if not doc.get("hmac"):
        return "unsigned"
    if not key:
        return "no_key"
    if doc.get("kid") != auditlog.key_id(key):
        return "other_key"
    body = {k: v for k, v in doc.items() if k not in ("kid", "hmac")}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()
    good = hmac.new(key, raw, hashlib.sha256).hexdigest()
    return "ok" if hmac.compare_digest(good, str(doc["hmac"])) else "bad"


def head_doc(rows: list[dict[str, Any]], key: bytes | None, made_ms: int) -> dict[str, Any]:
    last = rows[-1] if rows else None
    return _sign(key, {"schema": SCHEMA, "seq": last["seq"] if last else None, "hash": last["hash"] if last else None,
                       "records": len(rows), "made_ms": made_ms})


def controls_md(policy: dict[str, Any]) -> str:
    lines = [f"# {brand.NAME} controls and evidence", "",
             f"Made by {brand.NAME} {__version__}. Policy fingerprint `{policy.get('fingerprint', '')}`.", "",
             "This maps what Haltdog does to where this bundle shows it. It is not a certification or an auditor's "
             "opinion.", "", "| Control | What Haltdog does | Evidence in this bundle |", "|---|---|---|"]
    lines += [f"| {c} | {w} | {e} |" for c, w, e in CONTROLS]
    off = [rid for rid, r in (policy.get("rules") or {}).items() if not r.get("enabled", True)]
    watch = [rid for rid, r in (policy.get("rules") or {}).items() if r.get("mode") in ("shadow", "alert")]
    lines += ["", "## Exceptions in force", ""]
    lines.append(f"- Mode: {(policy.get('settings') or {}).get('mode', 'enforce')}")
    lines.append(f"- Rules turned off: {', '.join(off) if off else 'none'}")
    lines.append(f"- Rules that only record or alert: {', '.join(watch) if watch else 'none'}")
    return "\n".join(lines) + "\n"


def summary_html(rows: list[dict[str, Any]], check: Any, policy: dict[str, Any], days: int,
                 numbers: dict[str, Any] | None, made_ms: int) -> str:
    events = Counter(str(r.get("event")) for r in rows)
    first = auditlog.iso_utc(rows[0]["ts_ms"]) if rows else "-"
    last = auditlog.iso_utc(rows[-1]["ts_ms"]) if rows else "-"
    n = numbers or {}
    period = f"the last {days} days" if days else "the whole log"
    chain = "intact" if check.ok else f"BROKEN at record #{check.bad_seq}"
    ev_rows = "".join(f"<tr><td>{escape(e)}</td><td class=n>{c:,}</td></tr>" for e, c in events.most_common())
    ctl_rows = "".join(f"<tr><td>{escape(c)}</td><td>{escape(w)}</td></tr>" for c, w, _ in CONTROLS)
    s = policy.get("settings") or {}
    made = datetime.fromtimestamp(made_ms / 1000, UTC).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{escape(brand.NAME)} evidence bundle</title>
<style>body{{font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:880px;margin:32px auto;
padding:0 20px;color:#1d2433}}h1{{font-size:26px}}h2{{font-size:18px;margin-top:28px}}table{{border-collapse:collapse;
width:100%}}td,th{{border-bottom:1px solid #e3e7ee;padding:6px 8px;text-align:left;vertical-align:top}}.n{{text-align:right}}
.ok{{color:#137333}}.bad{{color:#b3261e}}.k{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}}
.k div{{background:#f4f6fa;border-radius:10px;padding:12px}}.k b{{display:block;font-size:22px}}small{{color:#5b6474}}</style>
</head><body><h1>{escape(brand.NAME)} evidence bundle</h1>
<p>Made {escape(made)} by {escape(brand.NAME)} {escape(__version__)} for {escape(period)}. Audit records {escape(first)} to
{escape(last)}. No prompts, commands, code or keys are in this bundle.</p>
<div class="k"><div><small>Audit records</small><b>{len(rows):,}</b></div><div><small>Hash chain</small><b class="{'ok' if check.ok else 'bad'}">{escape(chain)}</b></div>
<div><small>Stops</small><b>{int(n.get('stops') or 0):,}</b></div><div><small>Saved (estimate)</small><b>US${float(n.get('saved_usd') or 0):,.2f}</b></div></div>
<h2>Policy in force</h2><p>Fingerprint <code>{escape(str(policy.get('fingerprint')))}</code>. Mode {escape(str(s.get('mode', 'enforce')))},
offline {escape(str(s.get('offline')))}, record level {escape(str(s.get('record_level')))}, daily budget per agent
US${escape(str(s.get('daily_budget_usd')))}. Full detail in policy-snapshot.json.</p>
<h2>What the audit log recorded</h2><table><tr><th>Event</th><th class=n>Records</th></tr>{ev_rows or '<tr><td colspan=2>None</td></tr>'}</table>
<h2>Controls</h2><table>{ctl_rows}</table><p><small>Where each control shows in this bundle: controls.md. Check the
bundle offline with <code>haltdog audit verify bundle.zip</code>. This is evidence, not a certification.</small></p>
</body></html>
"""


def build(rows: list[dict[str, Any]], policy: dict[str, Any], key: bytes | None, *, days: int,
          numbers: dict[str, Any] | None = None, made_ms: int | None = None) -> bytes:
    """The ZIP's bytes. ``rows`` are the audit records of the period (oldest first)."""
    made_ms = int(time.time() * 1000) if made_ms is None else made_ms
    check = auditlog.verify_rows(rows)
    audit_json = {"exported_at": made_ms // 1000, "product": brand.NAME, "version": __version__, "days": days,
                  "chain": check.as_dict(), "entries": rows, "end": auditlog.sign_end(auditlog.end_of(rows), key)}
    files = {
        "audit.csv": auditlog.to_csv(rows, None, key).encode(),
        "audit.json": json.dumps(audit_json, indent=1, ensure_ascii=False, default=str).encode(),
        "audit-head.json": json.dumps(head_doc(rows, key, made_ms), indent=1).encode(),
        "policy-snapshot.json": json.dumps(policy, indent=1, ensure_ascii=False, default=str).encode(),
        "summary.html": summary_html(rows, check, policy, days, numbers, made_ms).encode(),
        "controls.md": controls_md(policy).encode(),
    }
    manifest = _sign(key, {"schema": SCHEMA, "product": brand.NAME, "version": __version__, "made_ms": made_ms,
                           "days": days, "chain_ok": check.ok, "files": {n: _sha(b) for n, b in files.items()}})
    buf = io.BytesIO()
    stamp = datetime.fromtimestamp(made_ms / 1000, UTC).timetuple()[:6]
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in [*files.items(), ("manifest.json", json.dumps(manifest, indent=1).encode())]:
            info = zipfile.ZipInfo(name, date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            z.writestr(info, data)
    return buf.getvalue()


def verify(data: bytes, key: bytes | None) -> dict[str, Any]:
    """Check a bundle: every file listed with the right SHA-256, nothing added, the manifest and head signed by
    ``key``, the chain intact and the head matching the export. ``ok`` is True only when all of it holds."""
    problems: list[str] = []
    notes: list[str] = []
    if len(data) > _MAX_BUNDLE:
        return {"ok": False, "problems": ["the file is too big to be a Haltdog evidence bundle"], "notes": []}
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        names = set(z.namelist())
        manifest = json.loads(z.read("manifest.json"))
    except (zipfile.BadZipFile, KeyError, ValueError) as exc:
        return {"ok": False, "problems": [f"not a Haltdog evidence bundle ({exc.__class__.__name__})"], "notes": []}
    listed = manifest.get("files") or {}
    for name in sorted(set(listed) | (names - {"manifest.json"})):
        if name not in listed:
            problems.append(f"{name} is in the ZIP but not in the manifest")
        elif name not in names:
            problems.append(f"{name} is in the manifest but missing")
        elif _sha(z.read(name)) != listed[name]:
            problems.append(f"{name} was changed after the bundle was made (SHA-256 differs)")
    state = signature_state(manifest, key)
    sig_words = {"ok": "manifest signed by this computer's audit key",
                 "bad": "the manifest was changed after it was signed",
                 "other_key": "the manifest was signed on another computer (pass --key with a copy of its audit key)",
                 "no_key": "there is no audit key here to check the manifest's signature (pass --key)",
                 "unsigned": "the manifest is not signed"}
    (notes if state == "ok" else problems).append(sig_words[state])
    rows: list[dict[str, Any]] = []
    head: dict[str, Any] = {}
    if "audit.json" in names and "audit-head.json" in names:
        try:
            doc = json.loads(z.read("audit.json"))
            rows = doc.get("entries") or []
            head = json.loads(z.read("audit-head.json"))
        except ValueError:
            problems.append("audit.json or audit-head.json can't be read")
        check = auditlog.verify_rows(rows)
        if not check.ok:
            problems.append(f"the audit hash chain is broken at record #{check.bad_seq}")
        cut = auditlog.check_end(rows, doc.get("end") if isinstance(doc, dict) else None) if check.ok else ""
        if cut:
            problems.append(cut)
        last = rows[-1] if rows else None
        if head.get("seq") != (last["seq"] if last else None) or head.get("hash") != (last["hash"] if last else None):
            problems.append("audit-head.json does not name the export's last record")
        hstate = signature_state(head, key)
        if hstate == "bad":
            problems.append("audit-head.json was changed after it was signed")
        elif hstate == "ok":
            notes.append(f"head #{head.get('seq')} signed by this computer's audit key")
    return {"ok": not problems, "problems": problems, "notes": notes, "records": len(rows),
            "head": {"seq": head.get("seq"), "hash": head.get("hash")}, "made_ms": manifest.get("made_ms"),
            "files": sorted(listed)}


def read_head_file(text: str, key: bytes | None) -> tuple[tuple[int | None, str], str]:
    """--head audit-head.json: ((seq, hash), signature state)."""
    doc = json.loads(text)
    if not isinstance(doc, dict) or not doc.get("hash"):
        raise ValueError("not an audit-head.json from a Haltdog evidence bundle")
    return (doc.get("seq"), str(doc["hash"]).lower()), signature_state(doc, key)


async def make(wd_or_settings: Any, days: int = 30) -> bytes:
    """A bundle from a running Haltdog (its Watchdog) or, for the CLI, from settings (the database is read)."""
    from ..policy import apply_saved, snapshot
    from ..store import day_of, now_ms
    from .card import summary_numbers

    since = now_ms() - days * 86_400_000 if days else None
    day_list = [day_of(now_ms() - i * 86_400_000) for i in range(max(1, days or 90))]
    wd = wd_or_settings if hasattr(wd_or_settings, "repo") else None
    if wd is not None:
        repo, settings, own = wd.repo, wd.settings, False
    else:
        from ..store.repository import SqlRepository
        settings = wd_or_settings
        repo, own = SqlRepository(settings.resolved_database_url), True
        await repo.init()
    try:
        rows = await repo.audit_rows(since)
        if own:
            settings = apply_saved(settings, await repo.get_settings())
        policy = snapshot(settings, await repo.get_rule_configs(), await repo.list_actors(), at_ms=now_ms())
        numbers = summary_numbers(await repo.meter_range(day_list),
                                  await repo.list_signals(since_ms=since or 0, limit=20000))
    finally:
        if own:
            await repo.close()
    key = auditlog.audit_key(settings.data_dir, create=True)
    return build(rows, policy, key, days=days, numbers=numbers)
