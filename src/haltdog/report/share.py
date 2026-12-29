"""Share kit (R3-02): the words to post next to a report card, and a README badge.

Post text is de-identified: numbers, the rule's public name and what Haltdog did, never an agent, project, task,
person, path or client name, so it can be pasted anywhere without a second look. Every text ends with how to try
it, ``npx haltdog``, the same line the cards carry.
"""

from __future__ import annotations

from html import escape
from typing import Any

from .. import brand
from .words import say

TRY = f"Try it: npx {brand.SLUG}"
TAIL = f"{brand.TAGLINE.replace('The sleep', 'Sleep')} {TRY}"


def _money(v: float) -> str:
    return f"US${v:,.0f}" if v >= 100 else f"US${v:,.2f}"


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _tail(lang: str) -> str:
    return say(brand.TAGLINE.replace("The sleep", "Sleep"), lang) + say("Try it: npx {}", lang, brand.SLUG)


def _week_post_zh(n: dict[str, Any], stops: int, saved: float, days: int, lang: str) -> str:
    span = say("this week", lang) if days == 7 else say("in the last {} days", lang, days)
    if not stops:
        return say("{who} watched every call my AI agents made {span}.", lang, who=brand.NAME, span=span) + _tail(lang)
    parts = [say("{who} stopped {n} runaway tasks {span}", lang, who=brand.NAME, n=f"{stops:,}", span=span)]
    extra = [say(t, lang, f"{int(n[k]):,}") for k, t in (("loops", "{} loops"), ("dangerous", "{} dangerous actions"))
             if int(n.get(k) or 0)]
    if extra:
        parts.append(say("caught {}", lang, "、".join(extra)))
    if saved >= 0.01:
        parts.append(say("saved about {}", lang, _money(saved)))
    return "，".join(parts) + "。" + _tail(lang)


def week_post(numbers: dict[str, Any] | None, days: int = 7, lang: str = "en") -> str:
    n = numbers or {}
    stops, saved = int(n.get("stops") or 0), float(n.get("saved_usd") or 0)
    if lang != "en":
        return _week_post_zh(n, stops, saved, days, lang)
    span = "this week" if days == 7 else f"in the last {days} days"
    if not stops:
        return f"My AI agents ran {span} with {brand.NAME} watching every call. {TAIL}"
    parts = [f"{brand.NAME} stopped {_plural(stops, 'runaway AI agent task')} {span}"]
    if saved >= 0.01:
        parts.append(f"saved an estimated {_money(saved)}")
    extra = []
    if int(n.get("loops") or 0):
        extra.append(_plural(int(n["loops"]), "loop"))
    if int(n.get("dangerous") or 0):
        extra.append(_plural(int(n["dangerous"]), "dangerous action"))
    text = " and ".join(parts) + (f" ({', '.join(extra)} caught)" if extra else "") + "."
    return f"{text} {TAIL}"


def incident_post(signal: dict[str, Any], rule_name: str, kill_ms: float | None = None, lang: str = "en",
                  demo: bool = False) -> str:
    disp = signal.get("disposition")
    what = {"blocked": "blocked the action before it ran", "paused": "stopped the task"}.get(disp, "flagged it")
    timed = isinstance(kill_ms, (int, float)) and 0 < kill_ms < 10_000
    if lang != "en":
        speed = "，" + say("in {} ms", lang, f"{kill_ms:.1f}") if timed else ""
        return ((say("Simulated demo", lang) + "：" if demo else "") + say("{who} caught an AI agent: {rule}.", lang, who=brand.NAME, rule=say(rule_name, lang))
                + say(what, lang) + speed + "。" + _tail(lang))
    speed = f" in {kill_ms:.1f} ms" if timed else ""
    return f"{'Simulated demo: ' if demo else ''}{brand.NAME} caught an AI agent: {rule_name}. It {what}{speed}. {TAIL}"


def badge_svg(stops: int, saved_usd: float, days: int = 30) -> str:
    """A flat 20 px badge for a README: ``haltdog | 12 stops · US$340 saved (30 d)``."""
    left = brand.SLUG
    right = f"{_plural(stops, 'stop')} · {_money(saved_usd)} saved ({days} d)" if stops else f"watching · {days} d"

    def width(text: str) -> int:
        return int(len(text) * 6.6) + 12

    lw, rw = width(left), width(right)
    total = lw + rw
    color = "#2EA043" if stops else "#57606A"
    label = escape(f"{left}: {right}")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" aria-label="{label}">'
            f"<title>{label}</title>"
            f'<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
            f'<stop offset="1" stop-opacity=".1"/></linearGradient>'
            f'<clipPath id="r"><rect width="{total}" height="20" rx="3" fill="#fff"/></clipPath>'
            f'<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#152038"/>'
            f'<rect x="{lw}" width="{rw}" height="20" fill="{color}"/>'
            f'<rect width="{total}" height="20" fill="url(#s)"/></g>'
            f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
            f'<text x="{lw / 2:.1f}" y="14">{escape(left)}</text>'
            f'<text x="{lw + rw / 2:.1f}" y="14">{escape(right)}</text></g></svg>')
