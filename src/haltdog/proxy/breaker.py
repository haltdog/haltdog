"""Circuit breaker for providers that keep failing (Wave H2).

When a provider answers one model with 429, 529 or a 5xx (or can't be reached) several times in a row, every agent
using it is sending calls that will fail too, and each SDK retries on its own. Haltdog then answers those calls at
once for a short while, as the provider would (529 overloaded for Anthropic, 503 for the others, with Retry-After),
instead of sending them: the provider gets room to recover, rate-limit penalties don't grow, and agents wait the
right time instead of hammering. After the pause one call goes through to try; if it works, calls flow again,
if not the next pause is twice as long (5 s, 10 s, 20 s, up to a minute, or what the provider's Retry-After asks).

Nothing here refuses a call for what it does: a paused provider is not a stop, is not counted against the agent and
does not alert. With ``fallback_models`` set, a call to a model that is failing goes to the model named for it
instead (claude-opus-5-6 to claude-sonnet-5-6, say), both while the breaker is open and, once per call, when the
provider answers it with an overload or server error before anything was sent back.
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from typing import Any, Callable

BASE_S = 5.0  # the first pause
MAX_S = 60.0  # the longest pause Haltdog chooses itself
MAX_RETRY_AFTER_S = 300.0  # the longest a provider's Retry-After may hold calls
PROBE_S = 30.0  # a trial call that has not answered in this long no longer holds the others back
RETRYABLE = frozenset({429, 500, 502, 503, 504, 529})  # worth one try on the fallback model


def failed(status: int) -> bool:
    """A provider failure: rate limited (429), overloaded (529), a server error, or not reached at all (0)."""
    return status == 0 or status == 429 or status >= 500


def retry_after(value: str | None) -> float | None:
    """Seconds from a Retry-After header (a number; a date is ignored), else None."""
    if not value:
        return None
    try:
        secs = float(value.strip())
    except ValueError:
        return None
    return secs if 0 < secs < 86_400 and math.isfinite(secs) else None


@dataclass
class _Circuit:
    fails: int = 0  # failures in a row
    state: str = "closed"  # closed | open | half_open
    until: float = 0.0  # open: when the trial call may go
    probe_at: float = 0.0  # half_open: when the trial call went
    trips: int = 0  # pauses in a row without a success between them (each doubles the next)
    last_status: int = 0
    opened_at: float = 0.0


class CircuitBreaker:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._circuits: dict[tuple[str, str], _Circuit] = {}
        self.fast_failed = 0  # calls answered at once while a provider was paused
        self.fallbacks = 0  # calls sent to a fallback model

    def wait(self, key: tuple[str, str]) -> float:
        """0 when a call may go now (it may be the trial call after a pause), else the seconds left to wait."""
        c = self._circuits.get(key)
        if c is None or c.state == "closed":
            return 0.0
        now = self.clock()
        if c.state == "open":
            if now < c.until:
                return c.until - now
            c.state, c.probe_at = "half_open", now  # this call is the trial
            return 0.0
        if now - c.probe_at >= PROBE_S:  # the trial never answered (the agent hung up): try again
            c.probe_at = now
            return 0.0
        return 1.0  # wait for the trial call's answer

    def record(self, key: tuple[str, str], status: int, *, after: float | None = None, failures: int = 5) -> bool:
        """Count one answer from the provider; True when it opened (or kept open) the breaker."""
        c = self._circuits.get(key)
        if not failed(status):
            if c is not None:
                c.fails, c.state, c.trips = 0, "closed", 0
            return False
        if c is None:
            if len(self._circuits) >= 10_000:  # model names come from requests: keep the table bounded
                self._circuits.pop(next(iter(self._circuits)))
            c = self._circuits[key] = _Circuit()
        c.fails += 1
        c.last_status = status
        if c.state == "half_open" or c.fails >= max(1, failures):
            now = self.clock()
            pause = min(MAX_S, BASE_S * 2 ** min(c.trips, 10))
            if after:
                pause = max(pause, min(after, MAX_RETRY_AFTER_S))
            if c.state != "open":
                c.opened_at = now
            c.state, c.until, c.trips = "open", now + pause, c.trips + 1
            return True
        return False

    def snapshot(self) -> list[dict[str, Any]]:
        """The providers paused now, for the dashboard and doctor."""
        now = self.clock()
        out = []
        for (provider, model), c in self._circuits.items():
            if c.state == "closed":
                continue
            out.append({"provider": provider, "model": model or "unknown", "state": c.state,
                        "seconds_left": round(max(0.0, c.until - now), 1) if c.state == "open" else 0.0,
                        "failures_in_a_row": c.fails, "last_status": c.last_status})
        return out


def with_model(body: bytes, model: str) -> bytes | None:
    """The request body with its top-level "model" changed, or None when it has none to change."""
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("model"), str):
        return None
    data["model"] = model
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
