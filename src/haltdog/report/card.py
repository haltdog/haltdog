"""Shareable, de-identified report cards ("caught in the act" cards) as SVG.

Cards never include prompts, file paths, commands, keys or customer names. By default the
agent is shown as "an AI agent"; the owner can opt in to show the agent's name.
Size 1200×630 fits X, LinkedIn and Reddit previews.
"""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any

from .. import brand
from ..rules.engine import RULES

LABEL_HEADLINES = {
    "stuck_in_loop": "Loop stopped",
    "token_burn_spike": "Token burn stopped",
    "multi_agent_chatter": "Chatter stopped",
    "policy_violation": "Dangerous action blocked",
    "lazy_shortcut": "Shortcut flagged",
    "fake_completion": "Fake “done” flagged",
}

LABEL_NAMES = {
    "stuck_in_loop": "Stuck in a loop",
    "token_burn_spike": "Token burn",
    "multi_agent_chatter": "Agent chatter",
    "policy_violation": "Dangerous action",
    "lazy_shortcut": "Lazy shortcut",
    "fake_completion": "Fake completion",
}

# Navy card from the 2026-12 design: gradient background, white type, green savings, blue spend.
BG_A = "#152038"
BG_B = "#22375C"
INK = "#F4F7FC"
MUTED = "#A9B8CE"
RED = "#FF4D4F"
GREEN = "#5FE3A1"
BLUE = "#8FB8FF"
RULE = "#3A4D70"
FONT = "-apple-system, BlinkMacSystemFont, 'SF Pro Display', 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"


def _money(v: float | None) -> str:
    return f"${(v or 0):,.2f}"


def _plural(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def _fit(chars: int, size: int, width: int = 1040, ratio: float = 0.56) -> int:
    """Shrink a bold headline so it fits the card width (rough glyph-width estimate)."""
    return max(36, min(size, int(width / max(1, ratio * chars))))


def _day(dt: datetime) -> str:
    return f"{dt.day} {dt:%b %Y}"


def _range(first: str, last: str) -> str:
    try:
        a, b = datetime.fromisoformat(first), datetime.fromisoformat(last)
    except ValueError:
        return ""
    if (a.year, a.month) == (b.year, b.month):
        return f"{a.day} – {b.day} {b:%b %Y}"
    if a.year == b.year:
        return f"{a.day} {a:%b} – {b.day} {b:%b %Y}"
    return f"{_day(a)} – {_day(b)}"


def _frame(body: str) -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" font-family="{FONT}">
<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{BG_A}"/><stop offset="1" stop-color="{BG_B}"/></linearGradient></defs>
<rect width="1200" height="630" rx="28" fill="url(#bg)"/>
<g transform="translate(72,62)"><rect width="48" height="48" rx="13" fill="{RED}"/><rect x="15" y="13" width="7" height="22" rx="3.5" fill="#fff"/><rect x="26" y="13" width="7" height="22" rx="3.5" fill="#fff"/>
<text x="64" y="35" font-size="30" font-weight="700" fill="{INK}">{escape(brand.NAME)}</text></g>
{body}
<line x1="72" y1="540" x2="1128" y2="540" stroke="{RULE}" stroke-width="2"/>
<text x="72" y="590" font-size="24" fill="{INK}">{escape(brand.TAGLINE.replace("The sleep", "Sleep"))}</text>
<text x="1128" y="590" font-size="22" fill="{MUTED}" text-anchor="end">haltdog.com</text>
</svg>"""


def incident_card_svg(signal: dict[str, Any], session: dict[str, Any], stop: dict[str, Any] | None,
                      *, agent_name: str | None = None, rule_name: str | None = None) -> str:
    label = signal.get("label", "")
    headline = LABEL_HEADLINES.get(label, "Agent stopped")
    kill_ms = (stop or {}).get("latency_ms")
    if isinstance(kill_ms, (int, float)):
        headline += f" in {kill_ms:.1f} ms" if kill_ms >= 0.1 else f" in {kill_ms:.2f} ms"
    who = agent_name or "An AI agent"
    desc = RULES.get(signal.get("rule_id", ""), {}).get("desc", "") or (rule_name or "")
    when = _day(datetime.fromtimestamp((signal.get("created_ms") or 0) / 1000, tz=timezone.utc))
    spent = session.get("cost_usd") or 0.0
    steps = session.get("steps") or 0
    tokens = (session.get("input_tokens") or 0) + (session.get("output_tokens") or 0) + \
        (session.get("cache_read_tokens") or 0) + (session.get("cache_write_tokens") or 0)
    outcome = "Blocked" if signal.get("disposition") == "blocked" or label == "policy_violation" else \
        "Stopped" if signal.get("disposition") == "paused" else "Flagged"
    tok = f"{tokens / 1e6:,.1f}M" if tokens >= 1e6 else f"{tokens / 1000:,.0f}k" if tokens >= 1000 else f"{tokens}"

    def stat(x: int, name: str, value: str, color: str = INK) -> str:
        return (f'<text x="{x}" y="400" font-size="24" fill="{MUTED}">{escape(name)}</text>'
                f'<text x="{x}" y="462" font-size="50" font-weight="700" fill="{color}">{escape(value)}</text>')

    body = f"""<text x="1128" y="97" font-size="24" fill="{MUTED}" text-anchor="end">{escape(when)}</text>
<text x="72" y="236" font-size="{_fit(len(headline), 72)}" font-weight="700" fill="{INK}" letter-spacing="-1">{escape(headline)}</text>
<text x="72" y="294" font-size="27" fill="{MUTED}">{escape(who)}  ·  {escape(desc)}</text>
{stat(72, "Spend", _money(spent))}{stat(352, "Outcome", outcome, GREEN)}{stat(632, "Calls", f"{steps:,}")}{stat(872, "Tokens", tok)}"""
    return _frame(body)


def summary_card_svg(meter_rows: list[dict[str, Any]], signals: list[dict[str, Any]], days: int) -> str:
    cost = sum(float(r.get("cost_usd") or 0) for r in meter_rows)
    saved = sum(float(r.get("saved_usd") or 0) for r in meter_rows)
    reqs = sum(int(r.get("requests") or 0) for r in meter_rows)
    stops = sum(1 for s in signals if s.get("disposition") in ("paused", "blocked"))
    loops = sum(1 for s in signals if s.get("label") == "stuck_in_loop" and s.get("disposition") in ("paused", "blocked"))
    danger = sum(1 for s in signals if s.get("label") == "policy_violation" and s.get("disposition") == "blocked")
    rows = meter_rows[-14:]
    when = _range(str(rows[0].get("day", "")), str(rows[-1].get("day", ""))) if rows else f"Last {days} days"
    peak = max([float(r.get("cost_usd") or 0) for r in rows] + [float(r.get("saved_usd") or 0) for r in rows] + [0.01])
    x0, x1, base, top = 730, 1128, 474, 290
    slot = (x1 - x0) / max(1, len(rows))
    bw = max(5.0, min(14.0, slot / 2 - 5))
    bars = []
    for i, r in enumerate(rows):
        cx = x0 + slot * i + slot / 2
        for j, (v, col) in enumerate(((float(r.get("cost_usd") or 0), BLUE), (float(r.get("saved_usd") or 0), GREEN))):
            h = max(bw, (base - top) * v / peak)
            bars.append(f'<rect x="{cx - bw - 2 + j * (bw + 4):.1f}" y="{base - h:.1f}" width="{bw:.1f}" height="{h:.1f}" rx="{bw / 2 - 1:.1f}" fill="{col}"/>')
        if len(rows) <= 7 or i % 2 == (len(rows) - 1) % 2:
            bars.append(f'<text x="{cx:.1f}" y="{base + 34}" font-size="19" fill="{MUTED}" text-anchor="middle">{escape(str(r.get("day", ""))[8:].lstrip("0"))}</text>')
    head = f"{_plural(stops, 'runaway task', 'runaway tasks')} stopped"
    body = f"""<text x="1128" y="97" font-size="24" fill="{MUTED}" text-anchor="end">{escape(when)}</text>
<text x="72" y="236" font-size="{_fit(len(head), 72)}" font-weight="700" fill="{INK}" letter-spacing="-1">{escape(head)}</text>
<text x="72" y="294" font-size="27" fill="{MUTED}">{_plural(loops, "loop", "loops")}  ·  {_plural(danger, "dangerous action", "dangerous actions")}  ·  {reqs:,} model calls</text>
<text x="72" y="398" font-size="25" fill="{GREEN}">Saved · estimate</text>
<text x="72" y="468" font-size="62" font-weight="700" fill="{GREEN}">{escape(_money(saved))}</text>
<text x="400" y="398" font-size="25" fill="{BLUE}">AI spend</text>
<text x="400" y="468" font-size="62" font-weight="700" fill="{BLUE}">{escape(_money(cost))}</text>
<g>{''.join(bars)}</g>"""
    return _frame(body)
