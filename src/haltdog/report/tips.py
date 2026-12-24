"""Savings tips: where the last days' spend could have been lower, in dollars, from the calls Haltdog saw.

Two kinds of money are kept apart on purpose:
- *stopped*: runaway spend Haltdog cut off (loops, burns). An estimate, already shown as "Saved".
- *could save*: lasting cost cuts the owner can make (prompt caching, off-peak hours, a smaller model
  for short calls). Each tip counts only what its change would have saved on the same calls.

Read-only and offline: nothing here calls a model or the network. Every figure is a rough guide and the
dashboard says so.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from .. import pricing

MIN_TIP_USD = 0.50  # smaller savings are noise
SHORT_OUTPUT = 300  # tokens; a classification, routing or yes/no style call
SHORT_INPUT = 20_000
SMALLER = {"fable": "claude-sonnet-5-6", "opus": "claude-sonnet-5-6"}
MIN_CACHE_PROMPT = 2048  # shorter prompts can't be cached


@dataclass
class Tip:
    id: str
    title: str
    detail: str
    saving_usd: float
    calls: int
    spend_usd: float
    extra: dict[str, Any] = field(default_factory=dict)


def _price(model: str | None, extra: dict[str, Any] | None) -> pricing.Price:
    return pricing.lookup(model, extra)


def _family(model: str | None) -> str | None:
    name = pricing.canonical(model)  # anthropic/claude-opus-4.1 through OpenRouter is a Claude model too
    for fam in SMALLER:
        if fam in name and name.startswith("claude"):
            return fam
    return None


def compute(rows: Iterable[dict[str, Any]], *, days: int, stopped_usd: float,
            extra_prices: dict[str, Any] | None = None) -> dict[str, Any]:
    """rows: steps with session_id, seq, provider, model, input/output/cache tokens, cost_usd, created_ms,
    stop_reason and blocked."""
    by_session: dict[str, list[dict[str, Any]]] = defaultdict(list)
    spend = 0.0
    n = 0
    for r in rows:
        if r.get("blocked") and not r.get("output_tokens"):
            continue
        n += 1
        spend += float(r.get("cost_usd") or 0)
        by_session[r["session_id"]].append(r)

    tips: list[Tip] = []

    # 1. Prompt caching (Anthropic needs it switched on; OpenAI, Gemini and DeepSeek cache by themselves)
    cache_save, cache_calls, cache_spend, cache_sessions = 0.0, 0, 0.0, 0
    for calls in by_session.values():
        calls.sort(key=lambda r: r.get("seq") or 0)
        prev_prompt = 0
        hit = False
        for r in calls:
            u, cr, cw = int(r.get("input_tokens") or 0), int(r.get("cache_read_tokens") or 0), int(r.get("cache_write_tokens") or 0)
            prompt = u + cr + cw
            p = _price(r.get("model"), extra_prices)
            if pricing.canonical(r.get("model")).startswith("claude") and prompt >= MIN_CACHE_PROMPT:
                if prev_prompt and p.verified and p.cache_read < p.input:
                    # the part of this prompt the call before already sent, billed at full price again
                    repeated = min(u, max(0, min(prev_prompt, prompt) - cr))
                    new = u - repeated  # caching would write these at a small premium
                    s = (repeated * (p.input - p.cache_read) - new * max(0.0, p.cache_write - p.input)) / 1_000_000
                    if s > 0:
                        cache_save += s
                        cache_calls += 1
                        cache_spend += float(r.get("cost_usd") or 0)
                        hit = True
            prev_prompt = prompt
        cache_sessions += hit
    if cache_save >= MIN_TIP_USD:
        tips.append(Tip("prompt_caching", "Turn on prompt caching",
                        f"{cache_calls:,} Claude calls in {cache_sessions:,} tasks re-sent the start of the conversation at "
                        "full price. Mark it with cache_control and those tokens cost a tenth.",
                        round(cache_save, 2), cache_calls, round(cache_spend, 2)))

    # 2. Off-peak prices (DeepSeek: half price outside its peak hours); the saving is each model's own factor
    peak_spend, peak_calls, peak_save, peak_names = 0.0, 0, 0.0, set()
    for calls in by_session.values():
        for r in calls:
            p = _price(r.get("model"), extra_prices)
            if p.offpeak_factor < 1.0 and r.get("created_ms"):
                when = datetime.fromtimestamp(r["created_ms"] / 1000, timezone.utc)
                if pricing.is_peak(when):
                    cost = float(r.get("cost_usd") or 0)
                    peak_spend += cost
                    peak_save += cost * (1.0 - p.offpeak_factor)
                    peak_calls += 1
                    peak_names.add("DeepSeek" if pricing.canonical(str(r.get("model") or "")).startswith("deepseek")
                                   else "")
    if peak_save >= MIN_TIP_USD:
        who = "DeepSeek" if peak_names == {"DeepSeek"} else ""
        share = round(100 * peak_save / peak_spend) if peak_spend else 0
        tips.append(Tip("offpeak", f"Run {who + ' ' if who else ''}batch work off-peak",
                        f"{peak_calls:,} {who + ' ' if who else ''}calls ran in peak hours (weekdays 01:00–04:00 and "
                        f"06:00–10:00 UTC). The same calls cost {'half' if share == 50 else f'{share}% less'} at other "
                        "times.",
                        round(peak_save, 2), peak_calls, round(peak_spend, 2),
                        {"peak_utc": [[1, 4], [6, 10]]}))

    # 3. A smaller model for short calls on the largest models
    small_save, small_calls, small_spend = 0.0, 0, 0.0
    target = None
    for calls in by_session.values():
        for r in calls:
            fam = _family(r.get("model"))
            if not fam or r.get("stop_reason") in ("tool_use", "tool_calls"):
                continue
            prompt = int(r.get("input_tokens") or 0) + int(r.get("cache_read_tokens") or 0) + int(r.get("cache_write_tokens") or 0)
            if int(r.get("output_tokens") or 0) >= SHORT_OUTPUT or prompt >= SHORT_INPUT:
                continue
            target = SMALLER[fam]
            alt, _ = pricing.cost_usd(target, input_tokens=int(r.get("input_tokens") or 0),
                                      output_tokens=int(r.get("output_tokens") or 0),
                                      cache_read_tokens=int(r.get("cache_read_tokens") or 0),
                                      cache_write_tokens=int(r.get("cache_write_tokens") or 0), extra=extra_prices)
            cost = float(r.get("cost_usd") or 0)
            if cost > alt:
                small_save += cost - alt
                small_calls += 1
                small_spend += cost
    if small_save >= MIN_TIP_USD and target:
        tips.append(Tip("smaller_model", "Use a smaller model for short calls",
                        f"{small_calls:,} short calls (under {SHORT_OUTPUT} tokens out, no tool use) went to the largest "
                        f"Claude models. On {target} they would have cost about {small_save / small_spend:.0%} less.",
                        round(small_save, 2), small_calls, round(small_spend, 2), {"model": target}))

    tips.sort(key=lambda t: -t.saving_usd)
    return {
        "days": days,
        "calls": n,
        "spend_usd": round(spend, 2),
        "stopped_usd": round(stopped_usd, 2),
        "could_save_usd": round(sum(t.saving_usd for t in tips), 2),
        "tips": [asdict(t) for t in tips],
        "prices_as_of": pricing.PRICES_AS_OF,
    }
