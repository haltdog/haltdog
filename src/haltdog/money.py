"""How money is written for the person reading it (D3-P1-07): US$ by default, A$ when they chose AUD. Amounts are
kept and set in US$; only what is shown changes."""

from __future__ import annotations


def fmt(usd: float | None, currency: str = "USD", aud_per_usd: float = 1.0, digits: int = 2) -> str:
    v = float(usd or 0.0)
    if currency == "AUD":
        return f"A${v * (aud_per_usd or 1.0):,.{digits}f}"
    return f"${v:,.{digits}f}"
