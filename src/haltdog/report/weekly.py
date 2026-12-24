"""Weekly agent health: what each agent did in the last seven days, which ones need a look and why, and a
name that is safe to put on a card others will see (no client brand or client id).

Everything here works on numbers Haltdog already keeps (the daily meter and the signals); no prompt text."""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import date, timedelta
from typing import Any

STOPS = ("paused", "blocked")
HELD = {"U02", "B03"}  # a refused call that did not stop the task (the user's own instruction, one customer)
LIGHT_ORDER = {"red": 0, "yellow": 1, "green": 2}


def week_days(today: date, days: int = 7) -> tuple[list[str], list[str]]:
    """The last `days` days up to and including today, and the `days` before them (ISO dates)."""
    this = [(today - timedelta(days=days - 1 - i)).isoformat() for i in range(days)]
    prev = [(today - timedelta(days=2 * days - 1 - i)).isoformat() for i in range(days)]
    return this, prev


def _sum(per_day: Iterable[dict[str, dict[str, Any]]]) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for day in per_day:
        for actor, r in day.items():
            t = out.setdefault(actor, {"calls": 0, "spend_usd": 0.0, "saved_usd": 0.0})
            t["calls"] += int(r.get("requests") or 0)
            t["spend_usd"] += float(r.get("cost_usd") or 0)
            t["saved_usd"] += float(r.get("saved_usd") or 0)
    return out


def _times(n: int) -> str:
    return "once" if n == 1 else "twice" if n == 2 else f"{n} times"


def weekly_health(this_week: Iterable[dict[str, dict[str, Any]]], last_week: Iterable[dict[str, dict[str, Any]]],
                  signals: Iterable[dict[str, Any]], names: dict[str, str], *, since_ms: int,
                  first_day: str = "", last_day: str = "") -> dict[str, Any]:
    """this_week/last_week: one {actor_id: meter row} per day. signals: rows since the start of the week before
    (only those from since_ms on count). names: actor id -> name shown in the dashboard."""
    now, before = _sum(this_week), _sum(last_week)
    counts: dict[str, dict[str, int]] = {}
    for s in signals:
        if (s.get("created_ms") or 0) < since_ms or not s.get("actor_id"):
            continue
        c = counts.setdefault(s["actor_id"], {"stops": 0, "loops": 0, "dangerous": 0, "held": 0, "alerts": 0, "shadow": 0})
        disp, rule = s.get("disposition"), s.get("rule_id")
        if disp in STOPS and rule in HELD:
            c["held"] += 1
        elif disp in STOPS:
            c["stops"] += 1
            if s.get("label") == "stuck_in_loop":
                c["loops"] += 1
            if s.get("label") == "policy_violation" and disp == "blocked":
                c["dangerous"] += 1
        elif disp == "alerted":
            c["alerts"] += 1
        elif disp == "shadow":
            c["shadow"] += 1
    agents = []
    for actor in sorted(set(now) | set(counts)):
        m = now.get(actor, {"calls": 0, "spend_usd": 0.0, "saved_usd": 0.0})
        c = counts.get(actor, {"stops": 0, "loops": 0, "dangerous": 0, "held": 0, "alerts": 0, "shadow": 0})
        prev = before.get(actor, {}).get("spend_usd", 0.0)
        change = round((m["spend_usd"] - prev) / prev * 100) if prev >= 0.01 else None
        light, why = "green", "Ran without trouble"
        if c["dangerous"]:
            light, why = "red", f"Tried a dangerous action {_times(c['dangerous'])} (blocked)"
        elif c["stops"] >= 3:
            light, why = "red", f"Stopped {_times(c['stops'])}" + (f", {c['loops']} of them loops" if c["loops"] else "")
        elif c["stops"]:
            light, why = "yellow", f"Stopped {_times(c['stops'])}" + (" (a loop)" if c["loops"] else "")
        elif change is not None and change >= 50 and m["spend_usd"] - prev >= 1:
            light, why = "yellow", f"Spend up {change}% on the week before"
        elif c["alerts"]:
            light, why = "yellow", f"Needed a look {_times(c['alerts'])}"
        elif c["shadow"] >= 3:
            light, why = "yellow", f"Watch-only rules would have stopped it {_times(c['shadow'])}"
        agents.append({"agent_id": actor, "agent": names.get(actor) or actor, "calls": int(m["calls"]),
                       "spend_usd": round(m["spend_usd"], 4), "saved_usd": round(m["saved_usd"], 2),
                       "spend_change_pct": change, **c, "light": light, "why": why})
    agents.sort(key=lambda a: (LIGHT_ORDER[a["light"]], -a["spend_usd"], a["agent"].lower()))
    spend, prev_spend = sum(a["spend_usd"] for a in agents), sum(r["spend_usd"] for r in before.values())
    totals = {"agents": len(agents), "calls": sum(a["calls"] for a in agents), "spend_usd": round(spend, 4),
              "saved_usd": round(sum(a["saved_usd"] for a in agents), 2),
              "stops": sum(a["stops"] for a in agents), "dangerous": sum(a["dangerous"] for a in agents),
              "held": sum(a["held"] for a in agents),
              "spend_change_pct": round((spend - prev_spend) / prev_spend * 100) if prev_spend >= 0.01 else None,
              "lights": {k: sum(1 for a in agents if a["light"] == k) for k in ("red", "yellow", "green")}}
    look = [f"{a['agent']}: {a['why']}" for a in agents if a["light"] != "green"][:5]
    return {"first_day": first_day, "last_day": last_day, "totals": totals, "agents": agents, "look_at": look}


def digest_text(report: dict[str, Any], money: Any = None) -> str:
    """The weekly report as a few plain lines for Telegram, a webhook or an add-on channel."""
    fmt = money or (lambda v: f"${v:,.2f}")
    t = report["totals"]
    head = (f"{t['agents']} agent{'s' if t['agents'] != 1 else ''}, {t['calls']:,} model calls, {fmt(t['spend_usd'])} spent"
            f", {fmt(t['saved_usd'])} saved (estimate), {t['stops']} stop{'s' if t['stops'] != 1 else ''}.")
    if t["spend_change_pct"] is not None:
        head += f" Spend {'up' if t['spend_change_pct'] >= 0 else 'down'} {abs(t['spend_change_pct'])}% on the week before."
    dot = {"red": "🔴", "yellow": "🟡"}
    lines = [head] + [f"{dot[a['light']]} {a['agent']}: {a['why']}" for a in report["agents"] if a["light"] != "green"][:8]
    calm = t["lights"]["green"]
    if calm:
        lines.append(f"🟢 {calm} agent{'s' if calm != 1 else ''} ran without trouble")
    return "\n".join(lines)


# ---------------------------------------------------------------- Safe-Share
_ID_LIKE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"  # a UUID
    r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)+"  # an email address
    r"|\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|io|ai|co|au|uk|nz|dev|app|hk|cn|tw|sg|jp|de|fr|shop|store)\b"  # a web address
    r"|\b(?:cus|cust|customer|client|acct|account|org|tenant|user|usr|uid|proj|prj|team|ws|store|shop|merchant|brand)"
    r"[-_ #:.]?[a-z0-9]*\d[a-z0-9_-]*"  # client_42, cus_N8f2..., acct-0193
    r"|\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b"  # a long hex id
    r"|\b\d{5,}\b",  # a long number
    re.I,
)
_TRIM = re.compile(r"^[\s\-_·:|/@#.,()\[\]x×&+]+|[\s\-_·:|/@#.,()\[\]x×&+]+$")
_JOINERS = re.compile(r"^(?:for|of|at|by|from|to|with|and)\b\s*|\s*\b(?:for|of|at|by|from|to|with|and)$|^[的給为為]|[的給为為]$", re.I)


def safe_name(name: str, hide: Iterable[str] = ()) -> str:
    """The agent's name without client brands or ids, for a card that will be shared. `hide` holds the words to
    take out: project names (often a client's name) and the words in Settings > Words to hide on shared cards.
    Returns "" when nothing safe is left, so the card says "An AI agent"."""
    out = str(name or "")
    for word in sorted({w.strip() for w in hide if w and len(w.strip()) >= 2}, key=len, reverse=True):
        if word.isascii():
            out = re.sub(rf"(?<![A-Za-z0-9]){re.escape(word)}(?![A-Za-z0-9])", " ", out, flags=re.I)
        else:
            out = out.replace(word, " ")
    out = _ID_LIKE.sub(" ", out)
    for _ in range(3):
        out = re.sub(r"\s{2,}", " ", _JOINERS.sub("", _TRIM.sub("", out))).strip()
    out = re.sub(r"\s*([\-_·:|/])\s*(?:[\-_·:|/]\s*)+", r" \1 ", out).strip()
    return out if re.search(r"\w", out) else ""
