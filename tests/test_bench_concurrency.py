"""Wave E2: scripts/bench_concurrency.py renders its report (the run itself starts servers, so it is not run here)."""

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
_spec = importlib.util.spec_from_file_location("bench_concurrency", ROOT / "scripts" / "bench_concurrency.py")
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)


def _level(c):
    return {"concurrency": c, "calls": c * 10, "calls_per_s": c * 1.2, "status": {200: c * 10},
            "overhead_ms": {"p50": 1.0, "p95": 1.5, "p99": 2.0}, "added_ms": {"p50": 6.0, "p95": 9.0, "p99": 11.0}}


def test_the_page_has_every_section_and_number():
    r = {"haltdog": "0.3.2", "commit": "abc1234", "generated_at": "2026-12-25T03:00:00+00:00", "platform": "Linux x86_64",
         "python": "3.13", "cpus": 4, "latency_ms": 800.0, "load": [_level(c) for c in (1, 10, 50, 100, 125)],
         "saturation": {**_level(50), "calls_per_s": 497.3},
         "panic_streams": {"streams": 50, "panic_request_ms": 20.0, "streams_cut": 50, "streams_finished": 0,
                           "streams_with_error_event": 50, "cut_after_panic_ms": {"p50": 110.0, "p95": 128.0, "max": 130.0},
                           "new_call_while_on": {"status": 403, "ms": 3.5}},
         "paused_agent": {"calls": 100, "status": {403: 100}, "refused_in_ms": {"p50": 90.0, "p95": 160.0, "max": 174.0},
                          "other_agent_status": 200},
         "budget_burst": {"calls": 125, "agents": 20, "budget_usd": 0.05, "cost_per_call_usd": 0.0105, "passed": 8,
                          "status": {200: 8, 403: 117}, "spent_usd": 0.084, "over_budget_usd": 0.034}}
    md = bench.markdown(r)
    for want in ("commit abc1234", "| 125 | 1250 |", "**497.3 calls/s**", "50 of 50", "HTTP 403 in 3.5 ms",
                 "{403: 100}", "8 of 125", "US$0.034", "## What this does not show"):
        assert want in md, want


def test_the_budget_prompt_is_about_as_long_as_the_usage_it_reports():
    assert 10_000 < len(bench._FILLER) < 14_000  # ~3,000 tokens, what the stand-in's answer says was read
