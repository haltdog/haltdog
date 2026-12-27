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


@pytest.mark.parametrize("model,inp,out,cached,written", [
    ("gpt-6.3-astra", 8, 40, 0.40, 10), ("gpt-6-astra", 10, 50, 1.00, 12.5), ("gpt-6.2-sol", 2, 10, 0.10, 2.5),
    ("openai/gpt-6.1-terra", 1, 5, 0.05, 1.25), ("gpt-6-luna", 0.10, 0.50, 0.01, 0.125), ("gpt-5.6-sol", 5, 30, 0.50, 6.25),
    ("gpt-5.3-codex", 1.75, 14, 0.175, 1.75), ("claude-opus-4-1-20250805", 15, 75, 1.50, 18.75),
    ("claude-opus-4-20250514", 15, 75, 1.50, 18.75), ("claude-opus-4-5-20251101", 5, 25, 0.50, 6.25),
    ("claude-opus-4-8", 5, 25, 0.50, 6.25), ("claude-mythos-5-2", 8, 40, 0.20, 10)])
def test_the_models_people_use_now_have_their_own_price(model, inp, out, cached, written):
    """The GPT-6 models Codex uses were costed at the fallback: Astra at a third of its price, Luna at thirty times."""
    many = 100_000  # below every long-prompt price
    for kind, price in (("input_tokens", inp), ("output_tokens", out), ("cache_read_tokens", cached), ("cache_write_tokens", written)):
        assert pricing.cost_usd(model, **{kind: many}) == (pytest.approx(price / 10), False), kind


def test_long_prompts_cost_what_the_provider_charges():
    # Haiku 5.5: five times as much once the prompt, cache included, is above 100,000 tokens
    assert pricing.cost_usd("claude-haiku-5-5", input_tokens=50_000, cache_read_tokens=50_000,
                            output_tokens=1_000)[0] == pytest.approx(0.005 + 0.0005 + 0.0005)
    assert pricing.cost_usd("claude-haiku-5-5", input_tokens=50_000, cache_read_tokens=50_001,
                            output_tokens=1_000)[0] == pytest.approx(0.025 + 0.00250005 + 0.0025)
    assert pricing.cost_usd("claude-haiku-5-5", cache_write_tokens=200_000)[0] == pytest.approx(0.125)
    assert pricing.cost_usd("claude-haiku-5-5", cache_write_tokens=200_000, cache_write_1h_tokens=200_000)[0] == pytest.approx(0.2)
    # GPT-6: above 272,000
    assert pricing.cost_usd("gpt-6.2-sol", input_tokens=300_000, output_tokens=10_000)[0] == pytest.approx(1.2 + 0.15)
    assert pricing.cost_usd("gpt-6.2-sol", cache_write_tokens=300_000)[0] == pytest.approx(1.5)
    assert pricing.cost_usd("gpt-6.2-sol", cache_write_tokens=300_000, cache_write_1h_tokens=300_000)[0] == pytest.approx(3.0)
    assert pricing.cost_usd("gpt-6.2-sol", cache_write_tokens=100_000, cache_write_1h_tokens=100_000)[0] == pytest.approx(0.5)


def test_a_new_version_of_a_known_size_is_costed_as_the_newest_and_marked_estimated():
    assert pricing.cost_usd("gpt-7-sol", input_tokens=100_000) == (pytest.approx(0.2), True)
    assert pricing.cost_usd("gpt-6.9-astra-codex", output_tokens=100_000) == (pytest.approx(4.0), True)
    assert pricing.lookup("solar-pro") == pricing.FALLBACK  # not a GPT "sol"


def test_fast_mode_and_the_other_ways_a_call_is_served_change_its_price():
    assert pricing.rate("claude-opus-5-6", "fast") == 2.0 and pricing.rate("claude-opus-5-6", "standard") == 1.0
    assert pricing.rate("claude-opus-5-6", "fast", "us") == pytest.approx(2.2) and pricing.rate("claude-opus-5-6", "", "global") == 1.0
    assert pricing.rate("gpt-6.3-astra", "fast") == pricing.rate("gpt-5.4", "priority") == 2.0
    assert pricing.rate("gpt-5.5-2026-04-01", "priority") == 2.5 and pricing.rate("openai/gpt-6-luna", "flex") == 0.5
    feb, mar = datetime(2027, 2, 28, 12, tzinfo=timezone.utc), datetime(2027, 3, 1, 12, tzinfo=timezone.utc)
    assert pricing.rate("gpt-6.2-sol", "ultrafast", when=feb) == 3.0 and pricing.rate("gpt-6.2-sol", "ultrafast", when=mar) == 6.0
    assert pricing.rate("gpt-6.1-sol", "ultrafast", when=feb) == 6.0 and pricing.rate("gpt-6.1-sol", "default") == 1.0
    # another provider's tier of the same name has its own price
    assert pricing.rate("openai/gpt-oss-120b", "flex") == 1.0 and pricing.rate("llama-3.3-70b-versatile", "flex") == 1.0
    assert pricing.cost_usd("claude-opus-5-6", input_tokens=100_000, searches=3, times=2.0)[0] == pytest.approx(0.8 + 0.03)


@pytest.mark.anyio
async def test_a_call_is_costed_as_it_was_served(tmp_path):
    """Claude Code's /fast costs twice as much, and the searches Claude makes itself are charged on top."""
    from helpers import Upstream, running_app

    usage = {"input_tokens": 1_000, "output_tokens": 1_000, "cache_read_input_tokens": 100_000}
    said = {"fast": {**usage, "speed": "fast"}, "us": {**usage, "inference_geo": "us"},
            "slow": {**usage, "speed": "standard"}, "quiet": usage, "search": {**usage, "server_tool_use": {"web_search_requests": 2}}}

    def answer(request):
        kind = request.headers["x-kind"]
        if kind.startswith("gpt"):
            wrote = {"cached_tokens": 4_000, "cache_write_tokens": 7_000,
                     "cache_write_tokens_details": {"ttl_30m_tokens": 3_000, "ttl_12h_tokens": 4_000}}
            return httpx.Response(200, json={"id": "r", "object": "response", "status": "completed", "model": "gpt-6.2-sol",
                "service_tier": "priority" if kind == "gpt-fast" else "default", "output": [
                    {"type": "web_search_call", "id": "w1", "status": "completed", "action": {"type": "search", "query": "x"}},
                    {"type": "web_search_call", "id": "w2", "status": "completed", "action": {"type": "open_page", "url": "https://x"}},
                    {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}],
                "usage": {"input_tokens": 12_000, "input_tokens_details": wrote, "output_tokens": 1_000}})
        return httpx.Response(200, json={"id": "m", "type": "message", "role": "assistant", "model": "claude-opus-5-6",
                                         "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "usage": said[kind]})

    async with running_app(tmp_path, Upstream(answer)) as (app, client):
        async def cost(kind, **body):
            head = {"x-api-key": "k", "authorization": "Bearer k", "x-haltdog-session": kind + str(len(body)), "x-kind": kind}
            if kind.startswith("gpt"):
                r = await client.post("/openai/v1/responses", headers=head, json={"model": "gpt-6.2-sol", "input": "hi", **body})
            else:
                r = await client.post("/anthropic/v1/messages", headers=head, json={
                    "model": "claude-opus-5-6", "max_tokens": 1_000, "messages": [{"role": "user", "content": "hi"}], **body})
            assert r.status_code == 200, r.text
            await app.state.wd.drain()
            return (await app.state.wd.repo.list_steps(head["x-haltdog-session"]))[0]["cost_usd"]

        plain = 0.004 + 0.02 + 0.02  # 1,000 in, 1,000 out, 100,000 read from the cache
        assert await cost("quiet") == pytest.approx(plain)
        assert await cost("fast", speed="fast") == pytest.approx(plain * 2)
        assert await cost("quiet", speed="fast") == pytest.approx(plain * 2)  # the answer doesn't say: as it was asked
        assert await cost("slow", speed="fast") == pytest.approx(plain)  # the provider's own word wins
        assert await cost("us") == pytest.approx(plain * 1.1)
        assert await cost("search") == pytest.approx(plain + 0.02)
        # OpenAI: 1,000 new, 4,000 cached, 3,000 written for 30 minutes and 4,000 for 12 hours, 1,000 out, one search
        gpt = 0.002 + 0.0004 + 0.0075 + 0.02 + 0.01
        assert await cost("gpt") == pytest.approx(gpt + 0.01)
        assert await cost("gpt-fast", service_tier="fast") == pytest.approx(gpt * 2 + 0.01)


def test_how_a_call_asks_to_be_served_is_read():
    from haltdog.proxy.protocols import parse_request

    body = {"model": "claude-opus-5-6", "max_tokens": 1_000, "messages": [{"role": "user", "content": "hi"}]}
    fast = parse_request("anthropic", "/v1/messages", "", json.dumps({**body, "speed": "fast", "inference_geo": "us"}).encode())
    odd = parse_request("anthropic", "/v1/messages", "", json.dumps({**body, "speed": 3, "inference_geo": None}).encode())
    gpt = parse_request("openai", "/v1/responses", "", json.dumps({"model": "gpt-6.2-sol", "input": "hi", "service_tier": "flex"}).encode())
    assert (fast.tier, fast.geo) == ("fast", "us") and (odd.tier, odd.geo) == ("", "") and gpt.tier == "flex"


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
