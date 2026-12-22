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
    "stuck_in_loop": "Runaway loop stopped",
    "token_burn_spike": "Token burn stopped",
    "multi_agent_chatter": "Agent chatter stopped",
    "policy_violation": "Dangerous action blocked",
    "lazy_shortcut": "Lazy shortcut flagged",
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

BG = "#0B0F14"
PANEL = "#111821"
INK = "#F4F6F8"
MUTED = "#8A97A6"
RED = "#FF4D4F"
GREEN = "#2BD67B"
AMBER = "#FFB020"


def _money(v: float | None) -> str:
    return f"${(v or 0):,.2f}"


def _plural(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def _fit(chars: int, size: int, width: int = 1072, ratio: float = 0.58) -> int:
    """Shrink a bold headline so it fits the card width (rough glyph-width estimate)."""
    return max(36, min(size, int(width / max(1, ratio * chars))))


def _logo(x: int, y: int) -> str:
    return (f'<g transform="translate({x},{y})">'
            f'<rect width="44" height="44" rx="12" fill="{RED}"/>'
            f'<rect x="13" y="12" width="6" height="20" rx="2" fill="{BG}"/>'
            f'<rect x="25" y="12" width="6" height="20" rx="2" fill="{BG}"/>'
            f'<text x="58" y="31" font-size="26" font-weight="800" fill="{INK}">{escape(brand.NAME)}</text></g>')


def _stat(x: int, y: int, label: str, value: str, color: str = INK) -> str:
    return (f'<g transform="translate({x},{y})"><rect width="252" height="132" rx="18" fill="{PANEL}"/>'
            f'<text x="24" y="44" font-size="20" fill="{MUTED}">{escape(label)}</text>'
            f'<text x="24" y="100" font-size="46" font-weight="800" fill="{color}">{escape(value)}</text></g>')


def incident_card_svg(signal: dict[str, Any], session: dict[str, Any], stop: dict[str, Any] | None,
                      *, agent_name: str | None = None, rule_name: str | None = None) -> str:
    label = signal.get("label", "")
    headline = LABEL_HEADLINES.get(label, "Agent stopped")
    kill_ms = (stop or {}).get("latency_ms")
    speed = f"in {kill_ms:.1f} ms" if isinstance(kill_ms, (int, float)) else ""
    who = escape(agent_name) if agent_name else "an AI agent"
    rule = rule_name or RULES.get(signal.get("rule_id", ""), {}).get("name", "")
    desc = RULES.get(signal.get("rule_id", ""), {}).get("desc", "")
    when = datetime.fromtimestamp((signal.get("created_ms") or 0) / 1000, tz=timezone.utc).strftime("%d %b %Y")
    spent = session.get("cost_usd") or 0.0
    saved = (stop or {}).get("saved_usd") or session.get("saved_usd") or 0.0
    steps = session.get("steps") or 0
    tokens = (session.get("input_tokens") or 0) + (session.get("output_tokens") or 0) + \
        (session.get("cache_read_tokens") or 0) + (session.get("cache_write_tokens") or 0)
    color = RED if signal.get("severity") == "critical" else AMBER
    pill = LABEL_NAMES.get(label, label)
    hsize = _fit(len(headline) + 1 + len(speed), 64)
    if label == "policy_violation":
        second = _stat(332, 380, "Outcome", "Blocked", GREEN)
    else:
        second = _stat(332, 380, "Saved (estimate)", _money(saved), GREEN)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" font-family="Inter, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif">
<rect width="1200" height="630" fill="{BG}"/>
<rect x="0" y="0" width="1200" height="8" fill="{color}"/>
{_logo(64, 52)}
<text x="1136" y="82" font-size="20" fill="{MUTED}" text-anchor="end">{escape(when)}</text>
<rect x="64" y="132" width="{min(520, 44 + 12 * len(pill))}" height="40" rx="20" fill="{color}" fill-opacity="0.14"/>
<text x="84" y="159" font-size="20" font-weight="700" fill="{color}">● {escape(pill)}</text>
<text x="64" y="240" font-size="{hsize}" font-weight="800" fill="{INK}">{escape(headline)} <tspan fill="{color}">{escape(speed)}</tspan></text>
<text x="64" y="292" font-size="26" fill="{MUTED}">{escape(rule)} · caught on {who}</text>
<text x="64" y="330" font-size="22" fill="{MUTED}">{escape(desc)}</text>
{_stat(64, 380, "Burned before stop", _money(spent))}
{second}
{_stat(600, 380, "Model calls", f"{steps:,}")}
{_stat(868, 380, "Tokens", f"{tokens / 1000:,.0f}k" if tokens >= 1000 else f"{tokens}")}
<text x="64" y="590" font-size="20" fill="{MUTED}">{escape(brand.TAGLINE)}  Prompts, code and keys never leave the machine.</text>
</svg>"""


def summary_card_svg(meter_rows: list[dict[str, Any]], signals: list[dict[str, Any]], days: int) -> str:
    cost = sum(float(r.get("cost_usd") or 0) for r in meter_rows)
    saved = sum(float(r.get("saved_usd") or 0) for r in meter_rows)
    reqs = sum(int(r.get("requests") or 0) for r in meter_rows)
    stops = sum(1 for s in signals if s.get("disposition") in ("paused", "blocked"))
    loops = sum(1 for s in signals if s.get("label") == "stuck_in_loop" and s.get("disposition") in ("paused", "blocked"))
    danger = sum(1 for s in signals if s.get("label") == "policy_violation" and s.get("disposition") == "blocked")
    rows = meter_rows[-14:]
    peak = max([float(r.get("cost_usd") or 0) for r in rows] + [float(r.get("saved_usd") or 0) for r in rows] + [0.01])
    x0, x1, base, top = 640, 1136, 520, 300
    slot = (x1 - x0) / max(1, len(rows))
    bw = max(3.0, min(22.0, slot / 2 - 4))
    bars = [f'<text x="{x0}" y="{top - 14}" font-size="18" fill="{MUTED}">Per day: <tspan fill="#3B82F6">■</tspan> spend  <tspan fill="{GREEN}">■</tspan> saved</text>',
            f'<line x1="{x0}" y1="{base}" x2="{x1}" y2="{base}" stroke="#223040" stroke-width="2"/>']
    for i, r in enumerate(rows):
        cx = x0 + slot * i + slot / 2
        for j, (v, col) in enumerate(((float(r.get("cost_usd") or 0), "#3B82F6"), (float(r.get("saved_usd") or 0), GREEN))):
            h = (base - top) * v / peak
            if h > 0:
                bars.append(f'<rect x="{cx - bw - 2 + j * (bw + 4):.1f}" y="{base - h:.1f}" width="{bw:.1f}" height="{h:.1f}" rx="3" fill="{col}"/>')
        if len(rows) <= 7 or i % 2 == len(rows) % 2 - 1 or i == len(rows) - 1:
            bars.append(f'<text x="{cx:.1f}" y="{base + 28}" font-size="16" fill="{MUTED}" text-anchor="middle">{escape(str(r.get("day", ""))[5:])}</text>')
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" font-family="Inter, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif">
<rect width="1200" height="630" fill="{BG}"/>
{_logo(64, 52)}
<text x="1136" y="82" font-size="20" fill="{MUTED}" text-anchor="end">Last {days} days</text>
<text x="64" y="200" font-size="{_fit(len(str(stops)) + 22, 60)}" font-weight="800" fill="{INK}">{_plural(stops, "runaway task", "runaway tasks")} stopped</text>
<text x="64" y="250" font-size="26" fill="{MUTED}">{_plural(loops, "loop", "loops")} · {_plural(danger, "dangerous action", "dangerous actions")} blocked · {reqs:,} model calls watched</text>
{_stat(64, 300, "Saved (estimate)", _money(saved), GREEN)}
{_stat(332, 300, "Total AI spend", _money(cost))}
<g>{''.join(bars)}</g>
<text x="64" y="590" font-size="20" fill="{MUTED}">{escape(brand.TAGLINE)}</text>
</svg>"""
