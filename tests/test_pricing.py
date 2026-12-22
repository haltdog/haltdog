"""Price table: DeepSeek peak/off-peak, cache-hit pricing, aliases."""

from datetime import datetime, timezone

from haltdog import pricing

TUE_PEAK = datetime(2026, 12, 22, 2, 30, tzinfo=timezone.utc)      # Tuesday 02:30 UTC
TUE_OFF = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)       # Tuesday 12:00 UTC
SAT_PEAK_HOUR = datetime(2026, 12, 26, 2, 30, tzinfo=timezone.utc)  # Saturday: no peak


def test_peak_windows():
    assert pricing.is_peak(TUE_PEAK)
    assert pricing.is_peak(datetime(2026, 12, 22, 9, 59, tzinfo=timezone.utc))
    assert not pricing.is_peak(datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc))
    assert not pricing.is_peak(datetime(2026, 12, 22, 4, 0, tzinfo=timezone.utc))
    assert not pricing.is_peak(TUE_OFF)
    assert not pricing.is_peak(SAT_PEAK_HOUR)


def test_deepseek_flash_with_cache_hits():
    # 400k uncached in, 600k cache hits, 100k out at peak: 0.4*0.30 + 0.6*0.006 + 0.1*1.20
    peak, est = pricing.cost_usd("deepseek-flash", input_tokens=400_000, cache_read_tokens=600_000,
                                 output_tokens=100_000, when=TUE_PEAK)
    assert est is False
    assert abs(peak - (0.12 + 0.0036 + 0.12)) < 1e-9
    off, _ = pricing.cost_usd("deepseek-flash", input_tokens=400_000, cache_read_tokens=600_000,
                              output_tokens=100_000, when=TUE_OFF)
    assert abs(off - peak / 2) < 1e-9


def test_deepseek_names():
    assert pricing.lookup("deepseek-v4-pro").output == 3.96
    assert pricing.lookup("deepseek-v4-flash-vision-exp") == pricing.lookup("deepseek-flash")
    legacy = pricing.lookup("deepseek-chat")
    assert legacy.verified is False and legacy.input == 0.30  # estimated, but not at Claude prices


def test_anthropic_prices_ignore_time_of_day():
    a, _ = pricing.cost_usd("claude-sonnet-5-6", input_tokens=1_000_000, when=TUE_PEAK)
    b, _ = pricing.cost_usd("claude-sonnet-5-6", input_tokens=1_000_000, when=TUE_OFF)
    assert a == b == 2.0
