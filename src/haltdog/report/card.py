"""Shareable, de-identified report cards ("caught in the act" cards) as SVG.

Cards never include prompts, file paths, commands, keys or customer names. By default the
agent is shown as "an AI agent"; the owner can opt in to show the agent's name.
Sizes: "link" 1200×630 (X, LinkedIn and Reddit link previews), "x" 1200×675 (16:9, an image post on X)
and "tall" 1080×1440 (3:4, Instagram and Xiaohongshu). In English or in either Chinese script (words.py).
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timezone
from html import escape
from typing import Any

from .. import brand
from ..rules.engine import RULES
from .words import say

LABEL_HEADLINES = {
    "stuck_in_loop": "Loop stopped",
    "token_burn_spike": "Token burn stopped",
    "multi_agent_chatter": "Chatter stopped",
    "policy_violation": "Dangerous action blocked",
    "lazy_shortcut": "Shortcut flagged",
    "fake_completion": "Fake “done” flagged",
    "user_stop": "Stopped when told to",
    "user_instruction": "Waited for your go-ahead",
    # D4B2-P2-04: every label a signal or refusal carries has its own headline
    "personal_data": "Personal data kept back",
    "credential_leak": "Key kept from the model",
}

LABEL_NAMES = {
    "stuck_in_loop": "Stuck in a loop",
    "token_burn_spike": "Token burn",
    "multi_agent_chatter": "Agent chatter",
    "policy_violation": "Dangerous action",
    "lazy_shortcut": "Lazy shortcut",
    "fake_completion": "Fake completion",
    "user_stop": "Told to stop",
    "user_instruction": "Your earlier instruction",
    "personal_data": "Personal data",
    "credential_leak": "Credential leak",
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
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"  # R3-02: npx haltdog
FONT = "-apple-system, BlinkMacSystemFont, 'SF Pro Display', 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
# Chinese letters have shapes of their own in each script, so each card names its script's fonts first
CJK = {"zh-Hant": "'PingFang TC', 'PingFang HK', 'Microsoft JhengHei', 'Noto Sans TC', 'Noto Sans CJK TC', ",
       "zh-Hans": "'PingFang SC', 'Microsoft YaHei', 'Noto Sans SC', 'Noto Sans CJK SC', "}


SIZES = {"link": (1200, 630), "x": (1200, 675), "tall": (1080, 1440)}


def _money(v: float | None) -> str:
    return f"${(v or 0):,.2f}"


def _plural(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def _fit(chars: int, size: int, width: int = 1040, ratio: float = 0.56) -> int:
    """Shrink a bold headline so it fits the card width (rough glyph-width estimate). ``chars`` counts half-width
    places: give it _vis(text), so Chinese and Japanese, about twice as wide, shrink enough (D3B-P1-07)."""
    return max(36, min(size, int(width / max(1, ratio * chars))))


def _vis(text: str) -> int:
    """How wide the text is in half-width places: a CJK character or full-width sign takes two."""
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def _cut(text: str, places: int) -> str:
    out, used = "", 0
    for ch in text:
        w = _vis(ch)
        if used + w > places:
            break
        out, used = out + ch, used + w
    return out


def _day(dt: datetime, lang: str = "en") -> str:
    if lang != "en":
        return f"{dt.year} 年 {dt.month} 月 {dt.day} 日"
    return f"{dt.day} {dt:%b %Y}"


def _range(first: str, last: str, lang: str = "en") -> str:
    try:
        a, b = datetime.fromisoformat(first), datetime.fromisoformat(last)
    except ValueError:
        return ""
    if lang != "en":
        end = f"{b.year} 年 " if b.year != a.year else ""
        end += f"{b.month} 月 " if (a.year, a.month) != (b.year, b.month) else ""
        return f"{_day(a, lang) if end else _day(a, lang)[:-2]} – {end}{b.day} 日"
    if (a.year, a.month) == (b.year, b.month):
        return f"{a.day} – {b.day} {b:%b %Y}"
    if a.year == b.year:
        return f"{a.day} {a:%b} – {b.day} {b:%b %Y}"
    return f"{_day(a)} – {_day(b)}"


_CLOSING = frozenset("，。、；：？！）」』》】〉…”’")  # no line of Chinese begins with one of these
_OPENING = frozenset("（「『《【〈“‘")  # ... or ends with one of these


def _tokens(text: str) -> list[tuple[str, bool]]:
    """Words, with each CJK character a word of its own (they break anywhere), and whether a space came first. A
    closing mark stays with what is before it, an opening one with what follows."""
    out: list[tuple[str, bool]] = []
    word, space = "", False
    for ch in text:
        if ch.isspace():
            if word:
                out.append((word, space))
                word = ""
            space = True
        elif ch in _CLOSING and (word or out) and not (space and not word):
            if not word:
                word, space = out.pop()
            out.append((word + ch, space))
            word, space = "", False
        elif ch in _OPENING:
            if word and word[-1] not in _OPENING:
                out.append((word, space))
                word, space = "", False
            word += ch
        elif _vis(ch) == 2:
            if word and word[-1] not in _OPENING:
                out.append((word, space))
                word, space = "", False
            out.append((word + ch, space))
            word, space = "", False
        else:
            word += ch
    if word:
        out.append((word, space))
    return out


def _wrap(text: str, width: int, max_lines: int = 3) -> list[str]:
    """Greedy wrap by visual width in half-width places (cards have no text layout engine): Chinese breaks between
    characters, a word longer than a line is cut, and the last line gets an ellipsis (D3B-P1-07)."""
    lines: list[str] = []
    cur = ""
    for word, space in _tokens(text):
        while _vis(word) > width:  # a long address or number: cut it across lines
            room = width - _vis(cur) - (1 if cur and space else 0)
            if room < 4:
                lines.append(cur)
                cur, space = "", False
                room = width
            head = _cut(word, room)
            lines.append(f"{cur}{' ' if cur and space else ''}{head}")
            cur, space, word = "", False, word[len(head):]
        sep = " " if cur and space else ""
        if cur and _vis(cur) + len(sep) + _vis(word) > width:
            lines.append(cur)
            cur = word
        else:
            cur = f"{cur}{sep}{word}"
    if cur:
        lines.append(cur)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = _cut(lines[-1], width - 1).rstrip() + "…"
    return lines


def _brief(text: str, places: int) -> str:
    """A rule's description for a card, which has two or three lines: no brackets, whole sentences while they fit, else up to
    the last comma that does. It used to end in the middle of a bracket: "or cloud resources (S3, Kubernetes, …"."""
    text = re.sub(r"\s*\([^()]*\)|（[^（）]*）", "", text)
    out = ""
    for sentence in re.findall(r".+?(?:[.!?](?=\s|$)|[。！？]|$)\s*", text):
        if _vis(out + sentence.rstrip()) > places:
            break
        out += sentence
    if out:
        return out.strip()
    head = _cut(text, places - 2)
    cut = max(head.rfind(c) for c in ",;，；、")
    return head[:cut if cut > 0 else len(head)].rstrip() + " …"[_vis(text[:1]) - 1:]


def is_demo(session: dict[str, Any]) -> bool:
    """A task of the built-in demo: simulated agents, a made-up provider, no real money."""
    return str(session.get("provider") or "").startswith("demo-")


def without_demo(meter_rows: list[dict[str, Any]], signals: list[dict[str, Any]],
                 demos: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """What a weekly card, its post and the badge say to others is about real agents: the demo's stops and its made-up
    money are taken out."""
    ids = {d["id"] for d in demos}
    rows = [dict(r) for r in meter_rows]
    for d in demos:
        day = datetime.fromtimestamp((d.get("started_ms") or 0) / 1000, tz=timezone.utc).strftime("%Y-%m-%d")
        row = next((r for r in rows if str(r.get("day")) == day), None)
        if row is not None:
            for key, of in (("cost_usd", "cost_usd"), ("saved_usd", "saved_usd"), ("requests", "steps")):
                row[key] = max(0, (row.get(key) or 0) - (d.get(of) or 0))
    return rows, [s for s in signals if s.get("session_id") not in ids]


def summary_numbers(meter_rows: list[dict[str, Any]], signals: list[dict[str, Any]]) -> dict[str, Any]:
    """What the weekly summary card shows, also for its share text (D3B-P1-07: they said different things)."""
    return {"cost_usd": round(sum(float(r.get("cost_usd") or 0) for r in meter_rows), 2),
            "saved_usd": round(sum(float(r.get("saved_usd") or 0) for r in meter_rows), 2),
            "requests": sum(int(r.get("requests") or 0) for r in meter_rows),
            "stops": sum(1 for s in signals if s.get("disposition") in ("paused", "blocked")),
            "loops": sum(1 for s in signals if s.get("label") == "stuck_in_loop"
                         and s.get("disposition") in ("paused", "blocked")),
            "dangerous": sum(1 for s in signals if s.get("label") == "policy_violation"
                             and s.get("disposition") == "blocked")}


def _size(size: str) -> tuple[int, int]:
    return SIZES.get(size, SIZES["link"])


def _frame(body: str, size: str = "link", when: str = "", lang: str = "en") -> str:
    w, h = _size(size)
    dy = (h - 630) // 2 if size == "x" else 0  # 16:9: the same layout, centred in the taller card
    foot = h - 90 if size != "tall" else h - 130
    tag_size, url_size = (24, 22) if size != "tall" else (30, 28)
    if dy:
        body = f'<g transform="translate(0,{dy})">{body}</g>'
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" font-family="{CJK.get(lang, "")}{FONT}"{f' xml:lang="{lang}"' if lang != "en" else ""}>
<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{BG_A}"/><stop offset="1" stop-color="{BG_B}"/></linearGradient></defs>
<rect width="{w}" height="{h}" rx="28" fill="url(#bg)"/>
<g transform="translate(72,62)"><rect width="48" height="48" rx="13" fill="{RED}"/><rect x="15" y="13" width="7" height="22" rx="3.5" fill="#fff"/><rect x="26" y="13" width="7" height="22" rx="3.5" fill="#fff"/>
<text x="64" y="35" font-size="30" font-weight="700" fill="{INK}">{escape(brand.NAME)}</text></g>
<text x="{w - 72}" y="97" font-size="{tag_size}" fill="{MUTED}" text-anchor="end">{escape(when)}</text>
{body}
<line x1="72" y1="{foot}" x2="{w - 72}" y2="{foot}" stroke="{RULE}" stroke-width="2"/>
<text x="72" y="{foot + 50}" font-size="{tag_size}" fill="{INK}">{escape(say(brand.TAGLINE.replace("The sleep", "Sleep"), lang))}</text>
<text x="{w - 72}" y="{foot + 50}" font-size="{url_size}" fill="{MUTED}" text-anchor="end"><tspan font-family="{MONO}" font-weight="700" fill="{GREEN}">npx {brand.SLUG}</tspan> · haltdog.com</text>
</svg>"""


def incident_card_svg(signal: dict[str, Any], session: dict[str, Any], stop: dict[str, Any] | None,
                      *, agent_name: str | None = None, rule_name: str | None = None, size: str = "link",
                      lang: str = "en") -> str:
    label = signal.get("label", "")
    title = headline = say(LABEL_HEADLINES.get(label, "Agent stopped"), lang)
    kill_ms = (stop or {}).get("latency_ms")
    speed = ""
    if isinstance(kill_ms, (int, float)):
        speed = say("in {} ms", lang, f"{kill_ms:.1f}" if kill_ms >= 0.1 else f"{kill_ms:.2f}")
        headline += f" {speed}" if lang == "en" else f"，{speed}"
    who = agent_name or say("An AI agent", lang)
    desc = say(RULES.get(signal.get("rule_id", ""), {}).get("desc", "") or (rule_name or ""), lang)
    when = _day(datetime.fromtimestamp((signal.get("created_ms") or 0) / 1000, tz=timezone.utc), lang)
    if is_demo(session):  # a picture leaves the page that said so
        when = f"{say('Simulated demo', lang)}  ·  {when}"
    spent = session.get("cost_usd") or 0.0
    steps = session.get("steps") or 0
    tokens = (session.get("input_tokens") or 0) + (session.get("output_tokens") or 0) + \
        (session.get("cache_read_tokens") or 0) + (session.get("cache_write_tokens") or 0)
    outcome = "Blocked" if signal.get("disposition") == "blocked" or label == "policy_violation" else \
        "Stopped" if signal.get("disposition") == "paused" else "Flagged"
    outcome, spend, calls, used = (say(x, lang) for x in (outcome, "Spend", "Calls", "Tokens"))
    tok = f"{tokens / 1e6:,.1f}M" if tokens >= 1e6 else f"{tokens / 1000:,.0f}k" if tokens >= 1000 else f"{tokens}"

    if size == "tall":
        return _incident_tall(title, speed, who, desc, when,
                              [(spend, _money(spent), INK), (say("Outcome", lang), outcome, GREEN),
                               (calls, f"{steps:,}", INK), (used, tok, INK)], lang)

    def stat(x: int, name: str, value: str, color: str = INK) -> str:
        return (f'<text x="{x}" y="400" font-size="24" fill="{MUTED}">{escape(name)}</text>'
                f'<text x="{x}" y="462" font-size="50" font-weight="700" fill="{color}">{escape(value)}</text>')

    line = 82 if lang == "en" else 76
    sub = _wrap(f"{who}  ·  {_brief(desc, 2 * line - _vis(who) - 14)}", line, 2)  # 1056 px at 27 px: about 82 half-width places a line, 78 when all is Chinese
    body = f"""<text x="72" y="236" font-size="{_fit(_vis(headline), 72)}" font-weight="700" fill="{INK}" letter-spacing="-1">{escape(headline)}</text>
{"".join(f'<text x="72" y="{290 + i * 36}" font-size="27" fill="{MUTED}">{escape(t)}</text>' for i, t in enumerate(sub))}
{stat(72, spend, _money(spent))}{stat(352, say("Outcome", lang), outcome, GREEN)}{stat(632, calls, f"{steps:,}")}{stat(872, used, tok)}"""
    return _frame(body, size, when, lang)


def _stats_grid(stats: list[tuple[str, str, str]], top: int) -> str:
    out = []
    for i, (name, value, color) in enumerate(stats):
        x, y = 72 + (i % 2) * 468, top + (i // 2) * 190
        out.append(f'<text x="{x}" y="{y}" font-size="30" fill="{MUTED}">{escape(name)}</text>'
                   f'<text x="{x}" y="{y + 78}" font-size="{_fit(_vis(value), 72, 430, 0.6)}" font-weight="700" '
                   f'fill="{color}">{escape(value)}</text>')
    return "".join(out)


def _incident_tall(headline: str, speed: str, who: str, desc: str, when: str,
                   stats: list[tuple[str, str, str]], lang: str = "en") -> str:
    lines = _wrap(headline, 16, 2)
    y = 400 - 60 * (len(lines) - 1)
    head = "".join(f'<text x="72" y="{y + i * 118}" font-size="{_fit(max(map(_vis, lines)), 104, 936, 0.56)}" '
                   f'font-weight="700" fill="{INK}" letter-spacing="-2">{escape(t)}</text>' for i, t in enumerate(lines))
    y_speed = y + 118 * (len(lines) - 1) + 104
    sub = _wrap(who, 50, 1) + _wrap(_brief(desc, 136), 50, 3)
    body = f"""{head}
{f'<text x="72" y="{y_speed}" font-size="64" font-weight="700" fill="{RED}">{escape(speed)}</text>' if speed else ''}
{"".join(f'<text x="72" y="{y_speed + 90 + i * 46}" font-size="32" fill="{INK if i == 0 else MUTED}">{escape(t)}</text>' for i, t in enumerate(sub))}
{_stats_grid(stats, 930)}"""
    return _frame(body, "tall", when, lang)


def summary_card_svg(meter_rows: list[dict[str, Any]], signals: list[dict[str, Any]], days: int,
                     size: str = "link", lang: str = "en") -> str:
    n = summary_numbers(meter_rows, signals)
    cost, saved, reqs, stops, loops, danger = (n["cost_usd"], n["saved_usd"], n["requests"], n["stops"], n["loops"],
                                               n["dangerous"])
    rows = meter_rows[-14:]
    when = _range(str(rows[0].get("day", "")), str(rows[-1].get("day", "")), lang) \
        if rows else say("Last {} days", lang, days)
    peak = max([float(r.get("cost_usd") or 0) for r in rows] + [float(r.get("saved_usd") or 0) for r in rows] + [0.01])
    x0, x1, base, top = (730, 1128, 474, 290) if size != "tall" else (72, 1008, 1210, 980)
    slot = (x1 - x0) / max(1, len(rows))
    bw = max(5.0, min(14.0 if size != "tall" else 24.0, slot / 2 - 5))
    bars = []
    for i, r in enumerate(rows):
        cx = x0 + slot * i + slot / 2
        for j, (v, col) in enumerate(((float(r.get("cost_usd") or 0), BLUE), (float(r.get("saved_usd") or 0), GREEN))):
            h = max(bw, (base - top) * v / peak)
            bars.append(f'<rect x="{cx - bw - 2 + j * (bw + 4):.1f}" y="{base - h:.1f}" width="{bw:.1f}" height="{h:.1f}" rx="{bw / 2 - 1:.1f}" fill="{col}"/>')
        if len(rows) <= 7 or i % 2 == (len(rows) - 1) % 2:
            bars.append(f'<text x="{cx:.1f}" y="{base + 34}" font-size="{19 if size != "tall" else 24}" fill="{MUTED}" text-anchor="middle">{escape(str(r.get("day", ""))[8:].lstrip("0"))}</text>')
    if lang == "en":
        head = f"{_plural(stops, 'runaway task', 'runaway tasks')} stopped"
        what = f"{'runaway task' if stops == 1 else 'runaway tasks'} stopped"
        parts = [_plural(loops, "loop", "loops"), _plural(danger, "dangerous action", "dangerous actions"),
                 f"{reqs:,} model calls"]
    else:
        head, what = say("{} runaway tasks stopped", lang, f"{stops:,}"), say("runaway tasks stopped", lang)
        parts = [say(t, lang, f"{v:,}") for t, v in (("{} loops", loops), ("{} dangerous actions", danger),
                                                     ("{} model calls", reqs))]
    facts, est, spend = "  ·  ".join(parts), say("Saved · estimate", lang), say("AI spend", lang)
    if size == "tall":
        sub = _wrap(facts, 50, 2)
        body = f"""<text x="72" y="400" font-size="{_fit(len(f'{stops:,}'), 220, 936, 0.6)}" font-weight="700" fill="{INK}" letter-spacing="-4">{stops:,}</text>
<text x="72" y="490" font-size="{_fit(_vis(what), 64, 936)}" font-weight="700" fill="{INK}">{escape(what)}</text>
{"".join(f'<text x="72" y="{560 + i * 46}" font-size="32" fill="{MUTED}">{escape(t)}</text>' for i, t in enumerate(sub))}
<text x="72" y="740" font-size="30" fill="{GREEN}">{est}</text>
<text x="72" y="822" font-size="{_fit(len(_money(saved)), 76, 430, 0.6)}" font-weight="700" fill="{GREEN}">{escape(_money(saved))}</text>
<text x="540" y="740" font-size="30" fill="{BLUE}">{spend}</text>
<text x="540" y="822" font-size="{_fit(len(_money(cost)), 76, 430, 0.6)}" font-weight="700" fill="{BLUE}">{escape(_money(cost))}</text>
<g>{''.join(bars)}</g>"""
        return _frame(body, "tall", when, lang)
    body = f"""<text x="72" y="236" font-size="{_fit(_vis(head), 72)}" font-weight="700" fill="{INK}" letter-spacing="-1">{escape(head)}</text>
<text x="72" y="294" font-size="27" fill="{MUTED}">{facts}</text>
<text x="72" y="398" font-size="25" fill="{GREEN}">{est}</text>
<text x="72" y="468" font-size="62" font-weight="700" fill="{GREEN}">{escape(_money(saved))}</text>
<text x="400" y="398" font-size="25" fill="{BLUE}">{spend}</text>
<text x="400" y="468" font-size="62" font-weight="700" fill="{BLUE}">{escape(_money(cost))}</text>
<g>{''.join(bars)}</g>"""
    return _frame(body, size, when, lang)
