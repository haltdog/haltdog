"""Price table: DeepSeek peak/off-peak, cache-hit pricing, aliases."""

import json
from datetime import datetime, timezone

import httpx
import pytest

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


def test_user_prices_from_settings_are_used(tmp_path, monkeypatch):
    """haltdog.yaml `pricing:` (and HALTDOG_PRICING) add or correct prices; such models are not estimated."""
    from haltdog import pricing
    from haltdog.config import load_settings

    (tmp_path / "haltdog.yaml").write_text("pricing:\n  gpt-5: {input: 1.25, output: 10, cache_read: 0.125}\n")
    s = load_settings(env={"HALTDOG_DATA_DIR": str(tmp_path)})
    extra = pricing.prices_from(s.pricing)
    cost, est = pricing.cost_usd("gpt-5-mini-2026", input_tokens=1_000_000, output_tokens=100_000,
                                 cache_read_tokens=1_000_000, extra=extra)
    assert (cost, est) == (pytest.approx(1.25 + 1.0 + 0.125), False)
    assert pricing.cost_usd("gpt-5", input_tokens=1_000_000)[1] is True  # without them: fallback, estimated
    # cache prices default to the input price; the environment wins over the file
    s = load_settings(env={"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PRICING": '{"Kimi-K3": {"input": 0.6, "output": 2.5}}'})
    extra = pricing.prices_from(s.pricing)
    assert set(extra) == {"kimi-k3"} and extra["kimi-k3"].cache_read == 0.6 and extra["kimi-k3"].cache_write == 0.6
    with pytest.raises(Exception):
        load_settings(env={"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PRICING": '{"x": {"input": -1, "output": 1}}'})


@pytest.mark.anyio
async def test_proxy_costs_calls_with_user_prices(tmp_path):
    from helpers import Upstream, running_app

    body = {"id": "c1", "object": "chat.completion", "model": "gpt-5", "choices": [
        {"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 2_000_000, "completion_tokens": 100_000,
                  "prompt_tokens_details": {"cached_tokens": 1_000_000}}}
    up = Upstream(lambda r: httpx.Response(200, json=body))
    async with running_app(tmp_path, up, pricing={"gpt-5": {"input": 1.25, "output": 10, "cache_read": 0.125}}) as (app, client):
        r = await client.post("/openai/v1/chat/completions", headers={"authorization": "Bearer k", "x-haltdog-session": "p1"},
                              json={"model": "gpt-5", "messages": [{"role": "user", "content": "hi"}]})
        assert r.status_code == 200
        await app.state.wd.drain()
        st = (await app.state.wd.repo.list_steps("p1"))[0]
        assert st["cost_usd"] == pytest.approx(1.25 + 0.125 + 1.0) and st["estimated"] is False


def test_openai_and_gemini_prices_with_long_context_and_dated_changes():
    # GPT-5.4: $2.50 in, $15 out, $0.25 cached; above 272k prompt tokens the whole call is $5 / $22.50 / $0.50
    assert pricing.cost_usd("gpt-5.4-2026-03-05", input_tokens=100_000, output_tokens=10_000,
                            cache_read_tokens=100_000) == (pytest.approx(0.25 + 0.15 + 0.025), False)
    assert pricing.cost_usd("gpt-5.4", input_tokens=200_000, output_tokens=10_000,
                            cache_read_tokens=100_000) == (pytest.approx(1.0 + 0.225 + 0.05), False)
    assert pricing.cost_usd("gpt-5.4-mini", input_tokens=1_000_000)[0] == pytest.approx(0.75)
    assert pricing.cost_usd("gpt-5.5-pro", input_tokens=200_000)[0] == pytest.approx(6.0)
    # Gemini 3.1 Pro: long rates above 200k; 3.8 Flash doubles on 2027-01-01
    assert pricing.cost_usd("gemini-3.1-pro-preview", input_tokens=150_000)[0] == pytest.approx(0.30)
    assert pricing.cost_usd("gemini-3.1-pro-preview", input_tokens=250_000)[0] == pytest.approx(1.00)
    dec = datetime(2026, 12, 31, 23, 0, tzinfo=timezone.utc)
    jan = datetime(2027, 1, 1, 0, 30, tzinfo=timezone.utc)
    assert pricing.cost_usd("gemini-3.8-flash", input_tokens=1_000_000, when=dec)[0] == pytest.approx(0.75)
    assert pricing.cost_usd("gemini-3.8-flash", input_tokens=1_000_000, when=jan)[0] == pytest.approx(1.50)
    assert pricing.cost_usd("gemini-3-flash-preview", output_tokens=1_000_000)[0] == pytest.approx(3.0)
    # unknown models still fall back and say so
    assert pricing.cost_usd("gpt-9-ultra", input_tokens=1)[1] is True


def test_price_source():
    extra = pricing.prices_from({"acme-chat": {"input": 1, "output": 2}, "gpt-5.4": {"input": 9, "output": 9}})
    assert pricing.source("acme-chat-2", extra) == "yours"
    assert pricing.source("gpt-5.4-2026-03-05", extra) == "yours"  # same name replaces the built-in price
    assert pricing.source("gpt-5.4-mini", extra) == "built-in"   # a longer built-in name still wins
    assert pricing.source("claude-sonnet-5-6") == "built-in"
    assert pricing.source("deepseek-chat") == "estimated"  # alias priced as Flash, not on the price page
    assert pricing.source("mystery-model") == "estimated"


@pytest.mark.anyio
async def test_providers_page_says_where_each_price_comes_from(tmp_path):
    from helpers import Upstream, running_app

    def answer(r):
        model = json.loads(r.content)["model"]
        return httpx.Response(200, json={"id": "c", "object": "chat.completion", "model": model, "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 2}})
    async with running_app(tmp_path, Upstream(answer), pricing={"acme-chat": {"input": 1, "output": 2}}) as (app, client):
        for model in ("gpt-5.4", "acme-chat-1", "mystery-model"):
            r = await client.post("/openai/v1/chat/completions", headers={"authorization": "Bearer k"},
                                  json={"model": model, "messages": [{"role": "user", "content": model}]})
            assert r.status_code == 200
        h = {m["model"]: m["price"] for m in (await client.get("/api/v1/providers")).json()["health"]}
        assert h == {"gpt-5.4": "built-in", "acme-chat-1": "yours", "mystery-model": "estimated"}
