"""Haltdog under many agents at once: throughput and added time, and how fast its stops land (Wave E2).

Starts Haltdog in its own process (one worker, as `haltdog run` does, SQLite in a temporary folder) in front of a
stand-in provider, and measures:

* load at 1, 10, 50, 100 and 125 agents at once (provider answers in ``--latency-ms``), and one worker's ceiling
  (provider answers at once);
* Panic during streaming answers: how long after Panic every open stream is cut, and that each ends with an error
  event instead of the rest of the answer;
* a paused agent's non-streaming calls: refused before the provider is called, and how fast;
* a burst under a shared daily budget (B06): many agents spend at once; how many calls get through and how far
  the spend can pass the budget before Haltdog knows what the calls cost.

Nothing leaves this computer. Writes JSON (``--json FILE``) and a Markdown page (``--md FILE``).

    python scripts/bench_concurrency.py --md docs/dataroom/benchmarks/concurrency-v0.3.2.md
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import bench_overhead  # noqa: E402

STREAM_GAP_S = 0.1  # one text event every 100 ms
STREAM_EVENTS = 300  # 30 seconds of answer, unless Haltdog cuts it


def _sse(event: str, data: dict[str, Any]) -> bytes:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n".encode()


def serve(port: int, latency_ms: float, data_dir: str) -> None:
    """The Haltdog process: the real app, one worker; the stand-in provider streams when asked to."""
    sys.path.insert(0, str(ROOT / "src"))
    import uvicorn

    from haltdog.app import create_app
    from haltdog.config import load_settings

    async def stream():
        yield _sse("message_start", {"type": "message_start", "message": {
            "id": "m1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-6", "content": [],
            "usage": {"input_tokens": 400, "output_tokens": 1}}})
        yield _sse("content_block_start", {"type": "content_block_start", "index": 0,
                                           "content_block": {"type": "text", "text": ""}})
        for i in range(STREAM_EVENTS):
            yield _sse("content_block_delta", {"type": "content_block_delta", "index": 0,
                                               "delta": {"type": "text_delta", "text": f" part {i}."}})
            await asyncio.sleep(STREAM_GAP_S)
        yield _sse("content_block_stop", {"type": "content_block_stop", "index": 0})
        yield _sse("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                     "usage": {"output_tokens": STREAM_EVENTS * 3}})
        yield _sse("message_stop", {"type": "message_stop"})

    async def provider(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"{}")
        if body.get("stream"):
            return httpx.Response(200, content=stream(), headers={"content-type": "text/event-stream"})
        if latency_ms:
            await asyncio.sleep(latency_ms / 1000)
        answer = dict(bench_overhead.ANSWER)
        if body.get("metadata", {}).get("bench") == "budget":  # about US$0.0105 a call at Sonnet prices
            answer = {**answer, "usage": {**answer["usage"], "input_tokens": 3000, "output_tokens": 100}}
        return httpx.Response(200, json=answer)

    settings = load_settings(env={"HALTDOG_DATA_DIR": data_dir}, telegram_poll=False, retry_slowdown_s=0)
    app = create_app(settings, upstream_transport=httpx.MockTransport(provider))
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", workers=1)


class Server:
    """A fresh Haltdog with its own data folder and settings (haltdog.yaml)."""

    def __init__(self, latency_ms: float, config: dict[str, Any] | None = None) -> None:
        self.latency_ms, self.config = latency_ms, config or {}

    def __enter__(self) -> Server:
        self.tmp = tempfile.TemporaryDirectory()
        if self.config:
            Path(self.tmp.name, "haltdog.yaml").write_text(json.dumps(self.config), encoding="utf-8")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.proc = subprocess.Popen([sys.executable, __file__, "--serve", str(self.port), "--latency-ms",
                                      str(self.latency_ms), "--data-dir", self.tmp.name],
                                     env={**os.environ, "PYTHONUNBUFFERED": "1"})
        self.base = f"http://127.0.0.1:{self.port}"
        for _ in range(300):
            try:
                if httpx.get(self.base + "/healthz", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        token = Path(self.tmp.name, "api-token")
        for _ in range(50):
            if token.is_file():
                break
            time.sleep(0.1)
        self.token = token.read_text(encoding="utf-8").strip() if token.is_file() else ""
        return self

    def __exit__(self, *exc: Any) -> None:
        self.proc.terminate()
        self.proc.wait(timeout=20)
        self.tmp.cleanup()

    @property
    def admin(self) -> dict[str, str]:
        return {"x-haltdog-token": self.token}


def _call_headers(agent: str, session: str) -> dict[str, str]:
    return {"x-api-key": "sk-ant-test", "anthropic-version": "2023-06-01", "x-haltdog-agent": agent,
            "x-haltdog-session": session}


def _body(text: str, *, stream: bool = False, tag: str | None = None) -> dict[str, Any]:
    b: dict[str, Any] = {"model": "claude-sonnet-5-6", "max_tokens": 256,
                         "messages": [{"role": "user", "content": text}]}
    if stream:
        b["stream"] = True
    if tag:
        b["metadata"] = {"bench": tag}
    return b


def pct(values: list[float], p: float) -> float:
    return bench_overhead.pct(values, p)


def load_levels(levels: list[int], latency_ms: float, seconds: float, warmup_s: float) -> list[dict[str, Any]]:
    out = []
    with Server(latency_ms) as srv:
        for c in levels:
            a = SimpleNamespace(concurrency=c, seconds=seconds, latency_ms=latency_ms, agents=min(20, c),
                                warmup_s=warmup_s, client_procs=3 if c >= 50 else 1)
            out.append(bench_overhead.run_clients(srv.base, a))
    return out


async def _panic_streams(srv: Server, streams: int) -> dict[str, Any]:
    ends: list[float] = []
    cut, errors, full = 0, 0, 0
    first_bytes = asyncio.Event()
    started = 0
    limits = httpx.Limits(max_connections=streams + 10)
    async with httpx.AsyncClient(base_url=srv.base, limits=limits, timeout=60) as client:
        async def one(i: int) -> None:
            nonlocal cut, errors, full, started
            text = ""
            async with client.stream("POST", "/anthropic/v1/messages", json=_body(f"Write part {i}.", stream=True),
                                     headers=_call_headers(f"writer-{i % 10}", f"stream-{i}")) as r:
                async for chunk in r.aiter_text():
                    if "part 0." in chunk and "part 0." not in text:
                        started += 1
                        if started == streams:
                            first_bytes.set()
                    text += chunk
            ends.append(time.perf_counter())
            if "event: error" in text:
                errors += 1
            if "message_stop" in text:
                full += 1
            elif "part 0." in text:
                cut += 1

        tasks = [asyncio.create_task(one(i)) for i in range(streams)]
        await asyncio.wait_for(first_bytes.wait(), 30)
        await asyncio.sleep(1.0)  # every stream is a second into its answer
        t0 = time.perf_counter()
        r = await client.post("/api/v1/panic", json={"on": True}, headers=srv.admin)
        panic_ms = (time.perf_counter() - t0) * 1000
        await asyncio.wait_for(asyncio.gather(*tasks), 40)
        took = [(e - t0) * 1000 for e in ends]
        # while Panic is on, a new call is refused at once
        t1 = time.perf_counter()
        nr = await client.post("/anthropic/v1/messages", json=_body("one more"), headers=_call_headers("writer-0", "late"))
        refused_ms = (time.perf_counter() - t1) * 1000
        await client.post("/api/v1/panic", json={"on": False}, headers=srv.admin)
    return {"streams": streams, "panic_status": r.status_code, "panic_request_ms": round(panic_ms, 1),
            "streams_cut": cut, "streams_finished": full, "streams_with_error_event": errors,
            "cut_after_panic_ms": {"p50": pct(took, 0.5), "p95": pct(took, 0.95), "max": round(max(took), 1)},
            "new_call_while_on": {"status": nr.status_code, "ms": round(refused_ms, 1)}}


async def _paused_agent(srv: Server, calls: int) -> dict[str, Any]:
    async with httpx.AsyncClient(base_url=srv.base, timeout=60) as client:
        await client.post("/anthropic/v1/messages", json=_body("hello"), headers=_call_headers("paused-bot", "p0"))
        r = await client.post("/api/v1/agents/paused-bot/pause", headers=srv.admin)
        times: list[float] = []
        codes: dict[int, int] = {}

        async def one(i: int) -> None:
            t = time.perf_counter()
            resp = await client.post("/anthropic/v1/messages", json=_body(f"step {i}"),
                                     headers=_call_headers("paused-bot", f"p{i}"))
            times.append((time.perf_counter() - t) * 1000)
            codes[resp.status_code] = codes.get(resp.status_code, 0) + 1

        await asyncio.gather(*(one(i) for i in range(1, calls + 1)))
        # the other agents carry on
        o = await client.post("/anthropic/v1/messages", json=_body("hi"), headers=_call_headers("other-bot", "o1"))
    return {"pause_status": r.status_code, "calls": calls, "status": codes,
            "refused_in_ms": {"p50": pct(times, 0.5), "p95": pct(times, 0.95), "max": round(max(times), 1)},
            "other_agent_status": o.status_code}


_FILLER = " ".join(f"line {n} of the customer's ticket history, read before answering." for n in range(180))


async def _budget_burst(srv: Server, calls: int, agents: int, budget: float) -> dict[str, Any]:
    codes: dict[int, int] = {}
    reasons: dict[str, int] = {}
    limits = httpx.Limits(max_connections=calls + 10)
    async with httpx.AsyncClient(base_url=srv.base, limits=limits, timeout=60) as client:
        async def one(i: int) -> None:
            # a prompt about as long as the 3,000 input tokens the answer reports, so Haltdog's estimate before the
            # call can be right
            r = await client.post("/anthropic/v1/messages", json=_body(f"task {i}: " + _FILLER, tag="budget"),
                                  headers=_call_headers(f"burst-{i % agents}", f"b{i}"))
            codes[r.status_code] = codes.get(r.status_code, 0) + 1
            if r.status_code != 200:
                why = r.headers.get("x-haltdog-blocked") or r.headers.get("x-haltdog-reason") or "refused"
                reasons[why] = reasons.get(why, 0) + 1

        t0 = time.perf_counter()
        await asyncio.gather(*(one(i) for i in range(calls)))
        took = time.perf_counter() - t0
    passed = codes.get(200, 0)
    per_call = 3000 * 3 / 1e6 + 100 * 15 / 1e6  # every answer reports the same usage, at Sonnet's list price
    spent = passed * per_call
    return {"calls": calls, "agents": agents, "budget_usd": budget, "cost_per_call_usd": round(per_call, 4),
            "status": codes, "refusals": reasons, "passed": passed, "spent_usd": round(float(spent), 4),
            "over_budget_usd": round(max(0.0, float(spent) - budget), 4), "seconds": round(took, 2)}


def markdown(r: dict[str, Any]) -> str:
    L = [f"# Haltdog under concurrent load ({r['haltdog']}" + (f", commit {r['commit']})" if r.get("commit") else ")"),
         "", f"Generated {r['generated_at']} on {r['platform']}, Python {r['python']}, {r['cpus']} CPU cores. "
         "One Haltdog worker (as `haltdog run`), SQLite, a stand-in provider in the same process; the load comes "
         "from separate processes on the same machine. Made by `scripts/bench_concurrency.py`.", "",
         f"## Load (provider answers in {r['latency_ms']:g} ms)", "",
         "| Agents at once | Calls | Calls/s | Answers | Haltdog's checks p50 / p95 / p99 (ms) | Added to a call p50 / p95 / p99 (ms) |",
         "|---:|---:|---:|---|---|---|"]
    for x in r["load"]:
        o, d = x["overhead_ms"], x["added_ms"]
        L.append(f"| {x['concurrency']} | {x['calls']} | {x['calls_per_s']} | {x['status']} | "
                 f"{o['p50']} / {o['p95']} / {o['p99']} | {d['p50']} / {d['p95']} / {d['p99']} |")
    s = r["saturation"]
    L += ["", f"One worker's ceiling (provider answers at once, {s['concurrency']} agents): **{s['calls_per_s']} calls/s**, "
          f"checks p95 {s['overhead_ms']['p95']} ms.", ""]
    p = r["panic_streams"]
    L += ["## Panic while answers stream in", "",
          f"{p['streams']} answers streaming at once (one event every {STREAM_GAP_S * 1000:g} ms, 30 s each). "
          f"A second in, Panic (`POST /api/v1/panic`, answered in {p['panic_request_ms']} ms).", "",
          "| Measure | Result |", "|---|---|",
          f"| Streams cut | {p['streams_cut']} of {p['streams']} (finished anyway: {p['streams_finished']}) |",
          f"| Streams ending with an error event | {p['streams_with_error_event']} |",
          f"| Time from Panic to the stream's end p50 / p95 / max | {p['cut_after_panic_ms']['p50']} / "
          f"{p['cut_after_panic_ms']['p95']} / {p['cut_after_panic_ms']['max']} ms |",
          f"| A new call while Panic is on | HTTP {p['new_call_while_on']['status']} in {p['new_call_while_on']['ms']} ms |", ""]
    q = r["paused_agent"]
    L += ["## A paused agent's calls (not streaming)", "",
          f"{q['calls']} calls at once from an agent paused from the dashboard: answers {q['status']}, refused in "
          f"p50 {q['refused_in_ms']['p50']} ms / p95 {q['refused_in_ms']['p95']} ms / max {q['refused_in_ms']['max']} ms "
          f"(the provider is never called). Another agent's call at the same time: HTTP {q['other_agent_status']}.", ""]
    b = r["budget_burst"]
    L += ["## Burst under a shared daily budget (B06)", "",
          f"{b['calls']} calls at once from {b['agents']} agent names, each costing about US${b['cost_per_call_usd']}, "
          f"against a daily budget for all agents of US${b['budget_usd']}.", "",
          "| Measure | Result |", "|---|---|",
          f"| Calls let through | {b['passed']} of {b['calls']} |",
          f"| Answers | {b['status']} |", f"| Spent | US${b['spent_usd']} |",
          f"| Over the budget | US${b['over_budget_usd']} |", ""]
    L += ["## What this does not show", "",
          "- Real providers vary far more than the stand-in; the numbers show Haltdog's own cost, not a provider's.",
          "- The load generator shares the machine's CPU cores with Haltdog, so the busiest levels understate it.",
          "- One worker and SQLite: the setup `haltdog run` starts. Several machines on one Team Hub are not measured here.", ""]
    return "\n".join(L)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--levels", default="1,10,50,100,125")
    ap.add_argument("--latency-ms", type=float, default=800.0)
    ap.add_argument("--seconds", type=float, default=8.0)
    ap.add_argument("--warmup-s", type=float, default=2.0)
    ap.add_argument("--streams", type=int, default=50)
    ap.add_argument("--json", help="write the JSON report here")
    ap.add_argument("--md", help="write the Markdown page here")
    ap.add_argument("--serve", type=int, help=argparse.SUPPRESS)
    ap.add_argument("--data-dir", help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.serve:
        serve(a.serve, a.latency_ms, a.data_dir)
        return
    sys.path.insert(0, str(ROOT / "src"))
    from haltdog import __version__

    levels = [int(x) for x in a.levels.split(",") if x.strip()]
    report: dict[str, Any] = {
        "schema": "haltdog.benchmark.concurrency/v1", "haltdog": __version__,
        "commit": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True,
                                 text=True).stdout.strip() or None,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python": platform.python_version(), "platform": f"{platform.system()} {platform.machine()}",
        "cpus": os.cpu_count(), "latency_ms": a.latency_ms}
    report["load"] = load_levels(levels, a.latency_ms, a.seconds, a.warmup_s)
    report["saturation"] = load_levels([50], 0.0, a.seconds, a.warmup_s)[0]
    with Server(a.latency_ms) as srv:
        report["panic_streams"] = asyncio.run(_panic_streams(srv, a.streams))
    with Server(a.latency_ms) as srv:
        report["paused_agent"] = asyncio.run(_paused_agent(srv, 100))
    with Server(a.latency_ms, {"global_daily_budget_usd": 0.05}) as srv:
        report["budget_burst"] = asyncio.run(_budget_burst(srv, 125, 20, 0.05))
    text = json.dumps(report, indent=2)
    if a.json:
        Path(a.json).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if a.md:
        Path(a.md).write_text(markdown(report), encoding="utf-8")


if __name__ == "__main__":
    main()
