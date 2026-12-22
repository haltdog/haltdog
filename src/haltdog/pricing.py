"""Price table (USD per million tokens) and cost calculation.

Anthropic prices were read from platform.claude.com/docs/en/about-claude/pricing on 2026-12-22.
Other providers change prices often: add or correct them in ``haltdog.yaml`` under ``pricing:``
(same keys as below). A model with no known price is costed with ``FALLBACK`` and flagged as
estimated, so the dashboard never shows a guessed number as exact.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

PRICES_AS_OF = "2026-12-22"


@dataclass(frozen=True)
class Price:
    input: float
    output: float
    cache_read: float
    cache_write: float
    verified: bool = True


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
    # Demo models used by the built-in simulator (priced like Opus 5.6 so the demo is realistic).
    "demo-opus": Price(4, 20, 0.20, 5),
    "demo-sonnet": Price(2, 10, 0.10, 2.5),
}

FALLBACK = Price(3, 15, 0.30, 3.75, verified=False)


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


def cost_usd(model: str | None, *, input_tokens: int = 0, output_tokens: int = 0, cache_read_tokens: int = 0,
             cache_write_tokens: int = 0, extra: dict[str, Any] | None = None) -> tuple[float, bool]:
    """Return (cost, estimated). ``input_tokens`` excludes cache reads and writes (Anthropic convention)."""
    p = lookup(model, extra)
    total = (
        input_tokens * p.input
        + output_tokens * p.output
        + cache_read_tokens * p.cache_read
        + cache_write_tokens * p.cache_write
    ) / 1_000_000
    return round(total, 8), not p.verified
