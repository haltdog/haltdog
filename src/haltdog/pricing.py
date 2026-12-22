"""Price table (USD per million tokens) and cost calculation.

Anthropic prices were read from platform.claude.com/docs/en/about-claude/pricing on 2026-12-22.
DeepSeek prices were read from api-docs.deepseek.com/quick_start/pricing on 2026-12-22. DeepSeek
charges half outside its peak hours (01:00-04:00 and 06:00-10:00 UTC, Monday to Friday); the table
holds peak prices and ``cost_usd`` halves them off-peak. Chinese public holidays are off-peak too
but are not tracked, so a holiday call is costed at the higher peak price, never under.
Other providers change prices often: add or correct them in ``haltdog.yaml`` under ``pricing:``
(model-name prefix -> ``input``, ``output``, optional ``cache_read``, ``cache_write``, ``offpeak_factor``,
US$ per million tokens), or in the ``HALTDOG_PRICING`` variable as JSON. A model with no known price is costed with ``FALLBACK`` and flagged as
estimated, so the dashboard never shows a guessed number as exact.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

PRICES_AS_OF = "2026-12-22"


@dataclass(frozen=True)
class Price:
    input: float
    output: float
    cache_read: float
    cache_write: float
    verified: bool = True
    offpeak_factor: float = 1.0  # multiplier outside the provider's peak hours (DeepSeek: 0.5)


# Longest prefix wins, so "claude-opus-5-6" matches before "claude-opus".
PRICES: dict[str, Price] = {
    "claude-fable-5-2": Price(8, 40, 0.20, 10),
    "claude-fable-5-1": Price(10, 50, 0.25, 12.5),
    "claude-fable-5": Price(10, 50, 1.0, 12.5),
    "claude-opus-5-6": Price(4, 20, 0.20, 5),
    "claude-opus-5-5": Price(4, 20, 0.20, 5),
    "claude-opus-5": Price(5, 25, 0.50, 6.25),
    "claude-opus-4": Price(5, 25, 0.50, 6.25),
    "claude-sonnet-5-6": Price(2, 10, 0.10, 2.5),
    "claude-sonnet-5-5": Price(2, 10, 0.10, 2.5),
    "claude-sonnet-5": Price(2, 10, 0.20, 2.5),
    "claude-sonnet-4": Price(3, 15, 0.30, 3.75),
    "claude-haiku-5-5": Price(0.10, 0.50, 0.01, 0.125),
    "claude-haiku-4": Price(1, 5, 0.10, 1.25),
    # DeepSeek (peak prices; there is no cache-write charge). Legacy deepseek-v4-flash names are billed as Flash.
    "deepseek-flash": Price(0.30, 1.20, 0.006, 0.30, offpeak_factor=0.5),
    "deepseek-v4-flash": Price(0.30, 1.20, 0.006, 0.30, offpeak_factor=0.5),
    "deepseek-v4-pro": Price(1.32, 3.96, 0.044, 1.32, offpeak_factor=0.5),
    # Older aliases (deepseek-chat, deepseek-reasoner) are not on the price page: estimate them as Flash.
    "deepseek": Price(0.30, 1.20, 0.006, 0.30, verified=False, offpeak_factor=0.5),
    # Demo models used by the built-in simulator (priced like Opus 5.6 so the demo is realistic).
    "demo-opus": Price(4, 20, 0.20, 5),
    "demo-sonnet": Price(2, 10, 0.10, 2.5),
}

FALLBACK = Price(3, 15, 0.30, 3.75, verified=False)

# DeepSeek's peak windows, UTC: (weekday Mon=0..Fri=4, start hour inclusive, end hour exclusive)
_DEEPSEEK_PEAK = ((1, 4), (6, 10))


def is_peak(when: datetime | None = None) -> bool:
    t = (when or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return t.weekday() < 5 and any(a <= t.hour < b for a, b in _DEEPSEEK_PEAK)


def lookup(model: str | None, extra: dict[str, Any] | None = None) -> Price:
    name = (model or "").lower()
    table: dict[str, Price] = dict(PRICES)
    for key, value in (extra or {}).items():
        table[key.lower()] = Price(**value) if isinstance(value, dict) else value
    best = ""
    for prefix in table:
        if name.startswith(prefix) and len(prefix) > len(best):
            best = prefix
    if best:
        return table[best]
    # Anthropic models are sometimes addressed with a date suffix or an alias (claude-opus-latest)
    for family in ("fable", "opus", "sonnet", "haiku"):
        if family in name:
            for prefix, price in table.items():
                if family in prefix:
                    return price
    return FALLBACK


def prices_from(overrides: dict[str, Any] | None) -> dict[str, Price]:
    """Settings.pricing (model prefix -> input/output/cache prices) as Price entries for ``extra``."""
    out: dict[str, Price] = {}
    for prefix, v in (overrides or {}).items():
        d = v if isinstance(v, dict) else v.model_dump()
        inp = float(d["input"])
        out[prefix.lower()] = Price(
            input=inp, output=float(d["output"]),
            cache_read=inp if d.get("cache_read") is None else float(d["cache_read"]),
            cache_write=inp if d.get("cache_write") is None else float(d["cache_write"]),
            offpeak_factor=float(d.get("offpeak_factor") or 1.0))
    return out


def cost_usd(model: str | None, *, input_tokens: int = 0, output_tokens: int = 0, cache_read_tokens: int = 0,
             cache_write_tokens: int = 0, extra: dict[str, Any] | None = None,
             when: datetime | None = None) -> tuple[float, bool]:
    """Return (cost, estimated). ``input_tokens`` excludes cache reads and writes (Anthropic convention)."""
    p = lookup(model, extra)
    total = (
        input_tokens * p.input
        + output_tokens * p.output
        + cache_read_tokens * p.cache_read
        + cache_write_tokens * p.cache_write
    ) / 1_000_000
    if p.offpeak_factor != 1.0 and not is_peak(when):
        total *= p.offpeak_factor
    return round(total, 8), not p.verified
