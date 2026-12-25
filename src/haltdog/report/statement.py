"""Savings month statement: what the agents spent in a calendar month, what Haltdog's stops saved (an estimate),
and the day the savings passed the price of Pro (payback). Numbers from the daily meter only; no prompt text."""

from __future__ import annotations

import calendar
import re
from datetime import date
from typing import Any

from .. import entitlements

FOUNDER_USD = entitlements.PLAN_PRICES_USD["founder_month"]  # the lowest Pro price, so payback is never flattered
MONTH = re.compile(r"^(\d{4})-(0[1-9]|1[0-2])$")


def month_days(month: str, today: date) -> list[str]:
    """Every day of `month` (YYYY-MM) up to and including today. Raises ValueError for a bad or future month."""
    m = MONTH.match(month or "")
    if not m:
        raise ValueError("month must look like 2026-12")
    y, mo = int(m[1]), int(m[2])
    if (y, mo) > (today.year, today.month):
        raise ValueError("that month has not started")
    last = calendar.monthrange(y, mo)[1]
    if (y, mo) == (today.year, today.month):
        last = today.day
    return [date(y, mo, d).isoformat() for d in range(1, last + 1)]


def month_statement(month: str, days: list[str], per_day: list[dict[str, dict[str, Any]]], names: dict[str, str],
                    *, price_usd: float = FOUNDER_USD, stops: int = 0) -> dict[str, Any]:
    """days[i] -> per_day[i] = {actor_id: meter row}. Payback: the first day the month's savings reached price_usd."""
    running, cum, payback = [], 0.0, None
    agents: dict[str, dict[str, float]] = {}
    for d, rows in zip(days, per_day):
        spend = sum(float(r.get("cost_usd") or 0) for r in rows.values())
        saved = sum(float(r.get("saved_usd") or 0) for r in rows.values())
        cum += saved
        if payback is None and price_usd > 0 and cum >= price_usd:
            payback = d
        running.append({"day": d, "spend_usd": round(spend, 4), "saved_usd": round(saved, 2), "saved_to_date_usd": round(cum, 2)})
        for actor, r in rows.items():
            a = agents.setdefault(actor, {"spend_usd": 0.0, "saved_usd": 0.0, "calls": 0})
            a["spend_usd"] += float(r.get("cost_usd") or 0)
            a["saved_usd"] += float(r.get("saved_usd") or 0)
            a["calls"] += int(r.get("requests") or 0)
    spend = sum(x["spend_usd"] for x in running)
    top = sorted(({"agent_id": k, "agent": names.get(k) or k, "spend_usd": round(v["spend_usd"], 4),
                   "saved_usd": round(v["saved_usd"], 2), "calls": int(v["calls"])} for k, v in agents.items()
                  if v["calls"] or v["spend_usd"] or v["saved_usd"]),
                 key=lambda a: (-a["saved_usd"], -a["spend_usd"], a["agent"].lower()))
    return {
        "month": month, "first_day": days[0] if days else "", "last_day": days[-1] if days else "",
        "spend_usd": round(spend, 4), "saved_usd": round(cum, 2), "stops": stops,
        # what the month would have cost without the stops (spend plus what the stops saved)
        "without_haltdog_usd": round(spend + cum, 2),
        "price_usd": price_usd, "net_usd": round(cum - price_usd, 2),
        "payback_day": payback, "payback_days": days.index(payback) + 1 if payback else None,
        "days": running, "agents": top[:10],
    }


def statement_csv(s: dict[str, Any]) -> str:
    lines = ["day,spend_usd,saved_usd_estimate,saved_to_date_usd"]
    lines += [f"{d['day']},{d['spend_usd']:.4f},{d['saved_usd']:.2f},{d['saved_to_date_usd']:.2f}" for d in s["days"]]
    lines.append(f"total,{s['spend_usd']:.4f},{s['saved_usd']:.2f},{s['saved_usd']:.2f}")
    return "\n".join(lines) + "\n"
