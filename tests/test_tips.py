"""Savings tips: each tip counts only what its change would have saved on the same calls."""

from datetime import datetime, timezone

import pytest

from haltdog import pricing
from haltdog.report.tips import MIN_TIP_USD, compute
from helpers import running_app

MON_PEAK = int(datetime(2026, 12, 21, 2, 30, tzinfo=timezone.utc).timestamp() * 1000)  # Monday 02:30 UTC
MON_OFF = int(datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc).timestamp() * 1000)


def _row(sid, seq, model, *, u=0, out=100, cr=0, cw=0, when=MON_OFF, stop="end_turn", blocked=False, provider="anthropic"):
    cost, _ = pricing.cost_usd(model, input_tokens=u, output_tokens=out, cache_read_tokens=cr, cache_write_tokens=cw,
                               when=datetime.fromtimestamp(when / 1000, timezone.utc))
    return {"session_id": sid, "seq": seq, "provider": provider, "model": model, "input_tokens": u, "output_tokens": out,
            "cache_read_tokens": cr, "cache_write_tokens": cw, "cost_usd": cost, "created_ms": when,
            "stop_reason": stop, "blocked": blocked}


def _growing(sid, cached: bool):
    """Five calls whose prompt grows by 100k tokens each time."""
    rows = []
    for k in range(1, 6):
        if cached:
            rows.append(_row(sid, k, "claude-sonnet-5-6", u=10, cr=100_000 * (k - 1), cw=100_000, stop="tool_use"))
        else:
            rows.append(_row(sid, k, "claude-sonnet-5-6", u=100_000 * k, stop="tool_use"))
    return rows


def test_prompt_caching_tip_counts_the_resent_prefix():
    res = compute(_growing("a", cached=False), days=7, stopped_usd=0)
    tip = next(t for t in res["tips"] if t["id"] == "prompt_caching")
    # calls 2..5 re-send 100k+200k+300k+400k tokens at $2/M instead of $0.10/M, minus the write premium
    # ($0.50/M) on the 100k new tokens of each of those calls
    expected = (1_000_000 * (2 - 0.1) - 4 * 100_000 * (2.5 - 2)) / 1e6
    assert tip["saving_usd"] == pytest.approx(expected, abs=0.01)
    assert tip["calls"] == 4
    # a task that already caches gets no tip
    assert not compute(_growing("b", cached=True), days=7, stopped_usd=0)["tips"]


def test_offpeak_tip_halves_peak_deepseek_spend():
    rows = [_row("d", i, "deepseek-v4-pro", u=400_000, out=100_000, when=MON_PEAK, provider="deepseek")
            for i in range(1, 4)]
    rows += [_row("d", i, "deepseek-v4-pro", u=400_000, out=100_000, when=MON_OFF, provider="deepseek")
             for i in range(4, 7)]
    peak = sum(r["cost_usd"] for r in rows[:3])
    res = compute(rows, days=7, stopped_usd=0)
    tip = next(t for t in res["tips"] if t["id"] == "offpeak")
    assert tip["calls"] == 3 and tip["saving_usd"] == pytest.approx(peak / 2, abs=0.01)


def test_smaller_model_tip_only_for_short_calls_without_tools():
    rows = [_row(f"s{i}", 1, "claude-opus-5-6", u=1_500, out=120) for i in range(400)]
    rows += [_row(f"t{i}", 1, "claude-opus-5-6", u=1_500, out=120, stop="tool_use") for i in range(400)]
    rows += [_row(f"l{i}", 1, "claude-opus-5-6", u=1_500, out=2_000) for i in range(50)]
    res = compute(rows, days=7, stopped_usd=0)
    tip = next(t for t in res["tips"] if t["id"] == "smaller_model")
    assert tip["calls"] == 400 and tip["extra"]["model"] == "claude-sonnet-5-6"
    assert tip["saving_usd"] == pytest.approx(tip["spend_usd"] / 2, rel=0.02)  # Sonnet 5.6 is half of Opus 5.6
    assert "50%" in tip["detail"]


def test_totals_small_noise_and_blocked_calls():
    rows = [_row("x", 1, "claude-opus-5-6", u=100, out=10)]  # a few cents: no tip
    rows.append({**_row("x", 2, "claude-opus-5-6", u=0, out=0), "blocked": True})
    res = compute(rows, days=7, stopped_usd=12.345)
    assert res["tips"] == [] and res["could_save_usd"] == 0
    assert res["calls"] == 1 and res["stopped_usd"] == 12.35
    assert MIN_TIP_USD > 0


@pytest.mark.anyio
async def test_tips_endpoint(tmp_path):
    async with running_app(tmp_path) as (app, client):
        r = await client.get("/api/v1/tips")
        assert r.status_code == 200
        data = r.json()
        assert data["days"] == 7 and data["tips"] == [] and "stopped_usd" in data and "as_of_ms" in data
        assert (await client.get("/api/v1/tips", params={"days": 0})).status_code == 400
        assert (await client.get("/api/v1/tips", params={"days": 30})).json()["days"] == 30
