"""Provider health: time to first token, output speed, rate-limit and error rates.

Kept in memory over a rolling window; every request is also stored as a step, so the
numbers can be rebuilt from the database after a restart.
"""

from __future__ import annotations

import statistics
import time
from collections import deque
from dataclasses import dataclass

BUSY = (429, 529)  # rate limited, or (Anthropic) overloaded: the provider asks to slow down


@dataclass
class Sample:
    ts: float
    status: int
    ttft_ms: float | None
    latency_ms: float | None
    tokens_per_s: float | None
    error_kind: str | None = None


def _pct(values: list[float], q: float) -> float | None:
    if not values:
        return None
    values = sorted(values)
    k = max(0, min(len(values) - 1, int(round(q * (len(values) - 1)))))
    return round(values[k], 1)


class ProviderHealth:
    def __init__(self, window_s: float = 900.0, max_samples: int = 2000) -> None:
        self.window_s = window_s
        self.samples: dict[tuple[str, str], deque[Sample]] = {}
        self.max_samples = max_samples

    def record(self, provider: str, model: str | None, status: int, *, ttft_ms: float | None = None,
               latency_ms: float | None = None, tokens_per_s: float | None = None,
               error_kind: str | None = None, ts: float | None = None) -> None:
        key = (provider, model or "unknown")
        dq = self.samples.setdefault(key, deque(maxlen=self.max_samples))
        dq.append(Sample(ts or time.time(), status, ttft_ms, latency_ms, tokens_per_s, error_kind))

    def snapshot(self, now: float | None = None) -> list[dict]:
        now = now or time.time()
        out = []
        for (provider, model), dq in self.samples.items():
            recent = [s for s in dq if now - s.ts <= self.window_s]
            if not recent:
                continue
            n = len(recent)
            # D3B-P1-10: Anthropic's 529 "overloaded" is the provider asking to slow down, like 429, not a failure
            r429 = sum(1 for s in recent if s.status in BUSY) / n
            r5xx = sum(1 for s in recent if (s.status >= 500 and s.status not in BUSY) or s.status == 0) / n
            timeouts = sum(1 for s in recent if s.error_kind == "timeout") / n
            ttfts = [s.ttft_ms for s in recent if s.ttft_ms is not None and 200 <= s.status < 300]
            tps = [s.tokens_per_s for s in recent if s.tokens_per_s]
            err = r429 + r5xx
            p95 = _pct(ttfts, 0.95)
            if err >= 0.2 or (p95 is not None and p95 > 20000):
                light = "red"
            elif err >= 0.05 or (p95 is not None and p95 > 8000):
                light = "yellow"
            else:
                light = "green"
            out.append({
                "provider": provider,
                "model": model,
                "requests": n,
                "ttft_p50_ms": _pct(ttfts, 0.5),
                "ttft_p95_ms": p95,
                "tokens_per_s": round(statistics.median(tps), 1) if tps else None,
                "rate_limited_pct": round(r429 * 100, 1),
                "server_error_pct": round(r5xx * 100, 1),
                "timeout_pct": round(timeouts * 100, 1),
                "light": light,
                "last_status": recent[-1].status,
            })
        out.sort(key=lambda r: (-r["requests"], r["provider"]))
        return out
