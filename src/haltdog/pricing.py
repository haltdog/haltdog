"""Price table (USD per million tokens) and cost calculation.

Anthropic prices were read from platform.claude.com/docs/en/about-claude/pricing on 2026-12-25: Haiku 5.5 charges
five times as much for a request above 100,000 prompt tokens.
OpenAI prices (Standard tier) were read from developers.openai.com/api/docs/pricing on 2026-12-25: above
272,000 prompt tokens the GPT-5.4 to 6.3 models charge their long-context rates for the whole request, and from
GPT-5.6 on writing the cache costs 1.25 times the input price (2.5 times when it is kept 12 hours).
``rate`` adds what the way a call is served does to its price (Fast mode, OpenAI's Flex and Ultrafast, US-only
inference), and a web search the provider makes costs US$0.01.
Gemini prices (paid tier, text) were read from aistudio.google.com/docs/pricing on 2026-12-23; Gemini 3.1 Pro
charges more above 200,000 prompt tokens and Gemini 3.8 Flash doubles its prices on 2027-01-01. Cache storage
fees (Gemini) are not per call and are not counted.
DeepSeek prices were read from api-docs.deepseek.com/quick_start/pricing on 2026-12-22. DeepSeek
charges half outside its peak hours (01:00-04:00 and 06:00-10:00 UTC, Monday to Friday); the table
holds peak prices and ``cost_usd`` halves them off-peak. Chinese public holidays are off-peak too
but are not tracked, so a holiday call is costed at the higher peak price, never under.
gpt-4o and gpt-4o-mini were read from developers.openai.com/api/docs/pricing.md on 2026-12-24. The o-series (o1,
o3, o4-mini...) and Gemini 2.5 Flash are no longer on those pages; they keep their last published prices and are
marked estimated, which is far closer than the fallback (a gpt-4o-mini call costed at the fallback was 20 times
too high). Names as routers and clouds send them are read too: OpenRouter's ``openai/gpt-4o-mini`` and
``anthropic/claude-sonnet-4.5``, ``:free``/``:nitro`` variants, Gemini's ``models/...``, Bedrock's
``us.anthropic.claude-...``.
Other providers change prices often: add or correct them in ``haltdog.yaml`` under ``pricing:``
(model-name prefix -> ``input``, ``output``, optional ``cache_read``, ``cache_write``, ``offpeak_factor``,
US$ per million tokens), or in the ``HALTDOG_PRICING`` variable as JSON. A model with no known price is costed with ``FALLBACK`` and flagged as
estimated, so the dashboard never shows a guessed number as exact.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any

PRICES_AS_OF = "2026-12-25"


@dataclass(frozen=True)
class Price:
    input: float
    output: float
    cache_read: float
    cache_write: float
    verified: bool = True
    offpeak_factor: float = 1.0  # multiplier outside the provider's peak hours (DeepSeek: 0.5)
    long_above: int = 0  # prompt tokens (input + cache) above which `long` prices apply to the whole call
    long: Price | None = None
    kept_write: float = 2.0  # a cache write kept long (Anthropic an hour, OpenAI 12), as a multiple of ``input``
    changes_on: str = ""  # ISO date (UTC) from which `changed` prices apply
    changed: Price | None = None


def _long(short: Price, above: int, inp: float, out: float, cache: float) -> Price:
    return replace(short, long_above=above, long=Price(inp, out, cache, inp * short.cache_write / short.input,
                                                       kept_write=short.kept_write))


def _gpt(inp: float, out: float, cache: float) -> Price:
    """An OpenAI model from GPT-5.6 on: above 272,000 prompt tokens twice the input price and half as much again
    for output; writes to its cache are charged."""
    return _long(Price(inp, out, cache, inp * 1.25, kept_write=2.5), 272_000, inp * 2, out * 1.5, cache * 2)


# Longest prefix wins, so "claude-opus-5-6" matches before "claude-opus".
PRICES: dict[str, Price] = {
    "claude-fable-5-2": Price(8, 40, 0.20, 10),
    "claude-fable-5-1": Price(10, 50, 0.25, 12.5),
    "claude-fable-5": Price(10, 50, 1.0, 12.5),
    "claude-opus-5-6": Price(4, 20, 0.20, 5),
    "claude-opus-5-5": Price(4, 20, 0.20, 5),
    "claude-opus-5": Price(5, 25, 0.50, 6.25),
    "claude-opus-4-8": Price(5, 25, 0.50, 6.25),
    "claude-opus-4-7": Price(5, 25, 0.50, 6.25),
    "claude-opus-4-6": Price(5, 25, 0.50, 6.25),
    "claude-opus-4-5": Price(5, 25, 0.50, 6.25),
    "claude-opus-4": Price(15, 75, 1.50, 18.75),  # Opus 4 and 4.1
    "claude-sonnet-5-6": Price(2, 10, 0.10, 2.5),
    "claude-sonnet-5-5": Price(2, 10, 0.10, 2.5),
    "claude-sonnet-5": Price(2, 10, 0.20, 2.5),
    "claude-sonnet-4": Price(3, 15, 0.30, 3.75),
    "claude-haiku-5-5": _long(Price(0.10, 0.50, 0.01, 0.125), 100_000, 0.50, 2.50, 0.05),
    "claude-haiku-4": Price(1, 5, 0.10, 1.25),
    "claude-mythos-5-2": Price(8, 40, 0.20, 10),
    "claude-mythos-5-1": Price(10, 50, 0.25, 12.5),
    "claude-mythos-5": Price(10, 50, 1.0, 12.5),
    # Claude 3 models (D4B1-P1-09): no longer on the price page; their last published prices. Costed by family
    # before, claude-3-5-haiku-20241022 took Haiku 5.5's price and looked eight times cheaper than it is.
    "claude-3-7-sonnet": Price(3, 15, 0.30, 3.75, verified=False),
    "claude-3-5-sonnet": Price(3, 15, 0.30, 3.75, verified=False),
    "claude-3-5-haiku": Price(0.80, 4, 0.08, 1, verified=False),
    "claude-3-opus": Price(15, 75, 1.50, 18.75, verified=False),
    "claude-3-sonnet": Price(3, 15, 0.30, 3.75, verified=False),
    "claude-3-haiku": Price(0.25, 1.25, 0.03, 0.30, verified=False),
    # DeepSeek (peak prices; there is no cache-write charge). Legacy deepseek-v4-flash names are billed as Flash.
    "deepseek-flash": Price(0.30, 1.20, 0.006, 0.30, offpeak_factor=0.5),
    "deepseek-v4-flash": Price(0.30, 1.20, 0.006, 0.30, offpeak_factor=0.5),
    "deepseek-v4-pro": Price(1.32, 3.96, 0.044, 1.32, offpeak_factor=0.5),
    # Older aliases (deepseek-chat, deepseek-reasoner) are not on the price page: estimate them as Flash.
    "deepseek-chat": Price(0.30, 1.20, 0.006, 0.30, verified=False, offpeak_factor=0.5),
    "deepseek-reasoner": Price(0.30, 1.20, 0.006, 0.30, verified=False, offpeak_factor=0.5),
    "deepseek": Price(0.30, 1.20, 0.006, 0.30, verified=False, offpeak_factor=0.5),
    # OpenAI, Standard tier: the newest of each size first (a size without a version in the table is costed as that).
    # Before GPT-5.6 a cache write is not charged on its own, so it costs the input price.
    "gpt-6.3-astra": _gpt(8.00, 40.00, 0.40),
    "gpt-6.2-astra": _gpt(8.00, 40.00, 0.40),
    "gpt-6-astra": _gpt(10.00, 50.00, 1.00),
    "gpt-6.2-sol": _gpt(2.00, 10.00, 0.10),
    "gpt-6.1-sol": _gpt(2.00, 10.00, 0.10),
    "gpt-6-sol": _gpt(2.00, 10.00, 0.20),
    "gpt-6.1-terra": _gpt(1.00, 5.00, 0.05),
    "gpt-6-luna": _gpt(0.10, 0.50, 0.01),
    "gpt-6.2-cyber": _gpt(40.00, 200.00, 2.00),
    "gpt-6-cyber": _gpt(20.00, 100.00, 2.00),
    "gpt-5.6-sol": _gpt(5.00, 30.00, 0.50),
    "gpt-5.6-terra": _gpt(2.00, 12.00, 0.20),
    "gpt-5.6-luna": _gpt(0.20, 1.20, 0.02),
    "gpt-5.5": _long(Price(5.00, 30.00, 0.50, 5.00), 272_000, 10.00, 45.00, 1.00),
    "gpt-5.5-pro": _long(Price(30.00, 180.00, 30.00, 30.00), 272_000, 60.00, 270.00, 60.00),
    "gpt-5.4": _long(Price(2.50, 15.00, 0.25, 2.50), 272_000, 5.00, 22.50, 0.50),
    "gpt-5.4-pro": _long(Price(30.00, 180.00, 30.00, 30.00), 272_000, 60.00, 270.00, 60.00),
    "gpt-5.4-mini": Price(0.75, 4.50, 0.075, 0.75),
    "gpt-5.4-nano": Price(0.20, 1.25, 0.02, 0.20),
    "gpt-5.3-codex": Price(1.75, 14.00, 0.175, 1.75),
    "gpt-5.2": Price(1.75, 14.00, 0.175, 1.75),
    "gpt-5.2-pro": Price(21.00, 168.00, 21.00, 21.00),
    "gpt-5.1": Price(1.25, 10.00, 0.125, 1.25),
    "gpt-4.1": Price(2.00, 8.00, 0.50, 2.00),
    # D4B1-P1-09: costed as gpt-4.1 before, five and twenty times too dear (model pages, read 2026-12-25)
    "gpt-4.1-mini": Price(0.40, 1.60, 0.10, 0.40),
    "gpt-4.1-nano": Price(0.10, 0.40, 0.025, 0.10),
    "gpt-4o": Price(2.50, 10.00, 1.25, 2.50),
    "gpt-4o-mini": Price(0.15, 0.60, 0.075, 0.15),
    # o-series reasoning models: last published prices, no longer on OpenAI's page (D3-P1-03). Their hidden
    # reasoning tokens are billed as output and are in the usage OpenAI reports.
    "o1": Price(15.00, 60.00, 7.50, 15.00, verified=False),
    "o1-mini": Price(1.10, 4.40, 0.55, 1.10, verified=False),
    "o1-pro": Price(150.00, 600.00, 150.00, 150.00, verified=False),
    "o3": Price(2.00, 8.00, 0.50, 2.00, verified=False),
    "o3-mini": Price(1.10, 4.40, 0.55, 1.10, verified=False),
    "o3-pro": Price(20.00, 80.00, 20.00, 20.00, verified=False),
    "o4-mini": Price(1.10, 4.40, 0.275, 1.10, verified=False),
    # Gemini, paid tier, text input. Implicit cache hits cost the context caching price.
    "gemini-4-carbon": Price(4.00, 20.00, 0.20, 4.00),
    "gemini-4-neon": Price(3.00, 15.00, 0.15, 3.00),
    "gemini-3.1-pro": _long(Price(2.00, 12.00, 0.20, 2.00), 200_000, 4.00, 18.00, 0.40),
    "gemini-3.8-flash": Price(0.75, 3.75, 0.075, 0.75, changes_on="2027-01-01",
                              changed=Price(1.50, 7.50, 0.15, 1.50)),
    "gemini-3.5-flash-lite": Price(0.30, 2.50, 0.03, 0.30),
    "gemini-3.1-flash-lite": Price(0.25, 1.50, 0.025, 0.25),
    "gemini-3-flash": Price(0.50, 3.00, 0.05, 0.50),
    "gemini-2.5-flash-lite": Price(0.10, 0.40, 0.01, 0.10),
    "gemini-2.5-flash": Price(0.30, 2.50, 0.03, 0.30, verified=False),  # last published; output $2.50 still listed
    # Groq (D4B2-P1-01): open models it serves, costed at the fallback before (five to ten times too dear).
    # Prices from model price lists, not Groq's own page, so estimated; no cache discount assumed.
    "llama-3.3-70b-versatile": Price(0.59, 0.79, 0.59, 0.59, verified=False),
    "qwen3-32b": Price(0.29, 0.59, 0.29, 0.29, verified=False),
    # Demo models used by the built-in simulator (priced like Opus 5.6 so the demo is realistic).
    "demo-opus": Price(4, 20, 0.20, 5),
    "demo-sonnet": Price(2, 10, 0.10, 2.5),
}

FALLBACK = Price(3, 15, 0.30, 3.75, verified=False)
_GPT_SIZES = ("-astra", "-sol", "-terra", "-luna", "-cyber")
WEB_SEARCH_USD = 0.01  # one search made by the provider's own tool (Anthropic and OpenAI: US$10 per 1,000)
FREE = Price(0, 0, 0, 0)  # a router's free variant (OpenRouter's model:free) costs nothing (D4B1-P1-09)

# DeepSeek's peak windows, UTC: (weekday Mon=0..Fri=4, start hour inclusive, end hour exclusive)
_DEEPSEEK_PEAK = ((1, 4), (6, 10))
PEAK_HOURS_UTC = _DEEPSEEK_PEAK
# who charges less off-peak, by model-name prefix: named in savings tips (D4B2-P2-02: not written into the tip)
OFFPEAK_PROVIDERS = {"deepseek": "DeepSeek"}


def is_peak(when: datetime | None = None) -> bool:
    t = (when or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return t.weekday() < 5 and any(a <= t.hour < b for a, b in PEAK_HOURS_UTC)


def offpeak_provider(model: str | None) -> str:
    name = canonical(model)
    return next((label for prefix, label in OFFPEAK_PROVIDERS.items() if name.startswith(prefix)), "")


def peak_hours_text() -> str:
    """"weekdays 01:00–04:00 and 06:00–10:00 UTC", from PEAK_HOURS_UTC."""
    spans = [f"{a:02d}:00–{b:02d}:00" for a, b in PEAK_HOURS_UTC]
    return "weekdays " + (" and ".join([", ".join(spans[:-1]), spans[-1]]) if len(spans) > 1 else spans[0]) + " UTC"


# a router's variant of a model (OpenRouter): priced as the model
_VARIANT = re.compile(r":(?:free|nitro|floor|online|thinking|extended|beta|exacto)$")
# Bedrock: an optional region, then the vendor, then the model (us.anthropic.claude-sonnet-4-5-...)
_VENDOR_DOT = re.compile(r"^(?:(?:us|eu|apac|global|us-gov|jp|au)\.)?(?:anthropic|meta|amazon|mistral|cohere|ai21|"
                         r"deepseek|openai|google|qwen|writer)\.")


def canonical(model: str | None) -> str:
    """The model's own name, as the price table has it (D3B-P1-02): without a router's or cloud's provider part
    (openai/gpt-4o-mini, models/gemini-2.5-flash, us.anthropic.claude-...), a variant (:free) or dots in a
    Claude version (claude-sonnet-4.5 is claude-sonnet-4-5)."""
    name = model.strip().lower() if isinstance(model, str) else ""
    name = _VARIANT.sub("", name)
    if "/" in name:
        name = name.rsplit("/", 1)[1]
    name = _VENDOR_DOT.sub("", name)
    if name.startswith("claude-"):
        name = re.sub(r"(?<=\d)\.(?=\d)", "-", name)
    return name


def _match(model: str | None, extra: dict[str, Any] | None) -> tuple[str, Price]:
    """(the matching table key or "", its price). Longest prefix wins; the user's entries replace built-in ones.
    A name as the user wrote it in haltdog.yaml (openrouter/my-model) is looked for first, then the model's own
    name: costing openai/gpt-4o-mini at the fallback price made it 20 times too dear."""
    raw = model.strip().lower() if isinstance(model, str) else ""
    table: dict[str, Price] = dict(PRICES)
    for key, value in (extra or {}).items():
        table[key.lower()] = Price(**value) if isinstance(value, dict) else value
    name = canonical(model)
    passes = ([(raw, {k.lower() for k in (extra or {})})] if raw != name else []) + [(name, set(table))]
    for i, (text, keys) in enumerate(passes):
        if i == len(passes) - 1 and raw.endswith(":free"):
            return ":free", FREE  # unless the user priced that name themselves (the pass before)
        best = ""
        for prefix in keys:
            if text.startswith(prefix) and len(prefix) > len(best):
                best = prefix
        if best:
            return best, table[best]
    # Anthropic models are sometimes addressed with a date suffix or an alias (claude-opus-latest): costed as the
    # family's newest, and marked estimated (D4B1-P1-09), as the model may be an older one priced differently
    # (a new GPT version of a size the table has, gpt-7-sol, the same way)
    families = ("fable", "opus", "sonnet", "haiku", "mythos") if not name.startswith("gpt-") else _GPT_SIZES
    for family in families:
        if family in name:
            for prefix, price in table.items():
                if family in prefix:
                    return prefix, replace(price, verified=False)
    return "", FALLBACK


def lookup(model: str | None, extra: dict[str, Any] | None = None) -> Price:
    return _match(model, extra)[1]


def source(model: str | None, extra: dict[str, Any] | None = None) -> str:
    """Where a model's price comes from: "yours" (haltdog.yaml), "built-in", or "estimated" (fallback)."""
    key, price = _match(model, extra)
    if key and key in {k.lower() for k in (extra or {})}:
        return "yours"
    return "built-in" if key and price.verified else "estimated"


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


_OPENAI = re.compile(r"gpt-(?!oss)|o\d")
# Ultrafast on GPT-6.2 costs 3 times Standard until the end of February 2027, and 6 times from then on
_ULTRAFAST_OFFER = ("gpt-6.2", "2027-03-01")


def rate(model: str | None, tier: str = "", geo: str = "", when: datetime | None = None) -> float:
    """How many times the list price a call costs for the way it is served: ``tier`` is Anthropic's speed ("fast")
    or OpenAI's service tier ("fast" or "priority", "ultrafast", "flex"), ``geo`` Anthropic's inference_geo. Claude
    Code's /fast costs twice as much: counted at the list price, a budget let twice its amount through."""
    name = canonical(model)
    if name.startswith("claude-"):
        return (2.0 if tier == "fast" else 1.0) * (1.1 if geo == "us" else 1.0)
    if not _OPENAI.match(name):  # another provider's tiers have other prices (Groq's flex costs the same)
        return 1.0
    if tier in ("fast", "priority"):
        return 2.5 if name.startswith("gpt-5.5") else 2.0
    if tier == "ultrafast":
        day = (when or datetime.now(timezone.utc)).astimezone(timezone.utc).date().isoformat()
        return 3.0 if name.startswith(_ULTRAFAST_OFFER[0]) and day < _ULTRAFAST_OFFER[1] else 6.0
    return 0.5 if tier == "flex" else 1.0


def cost_usd(model: str | None, *, input_tokens: int = 0, output_tokens: int = 0, cache_read_tokens: int = 0,
             cache_write_tokens: int = 0, cache_write_1h_tokens: int = 0, searches: int = 0, times: float = 1.0,
             extra: dict[str, Any] | None = None, when: datetime | None = None) -> tuple[float, bool]:
    """Return (cost, estimated). ``input_tokens`` excludes cache reads and writes (Anthropic convention).
    ``cache_write_1h_tokens`` are the part of ``cache_write_tokens`` kept long (an hour at Anthropic, 12 at
    OpenAI), ``searches`` the web searches the provider made, ``times`` what ``rate`` says."""
    p = lookup(model, extra)
    if p.changed is not None and p.changes_on:
        day = (when or datetime.now(timezone.utc)).astimezone(timezone.utc).date().isoformat()
        if day >= p.changes_on:
            p = p.changed
    if p.long is not None and p.long_above and input_tokens + cache_read_tokens + cache_write_tokens > p.long_above:
        p = replace(p.long, verified=p.verified, offpeak_factor=p.offpeak_factor)
    hour = max(0, min(cache_write_1h_tokens, cache_write_tokens))
    total = (
        input_tokens * p.input
        + output_tokens * p.output
        + cache_read_tokens * p.cache_read
        + (cache_write_tokens - hour) * p.cache_write
        + hour * p.input * p.kept_write
    ) / 1_000_000 * times
    if p.offpeak_factor != 1.0 and not is_peak(when):
        total *= p.offpeak_factor
    return round(total + searches * WEB_SEARCH_USD, 8), not p.verified
