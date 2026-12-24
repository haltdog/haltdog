"""How much time Haltdog adds to a call while 100 agents use it at once (D3-P1-10).

Starts Haltdog in a separate process (one worker, as `haltdog run` does, with its SQLite database in a temporary
folder) in front of a stand-in provider that answers after ``--latency-ms``. ``--concurrency`` agents then call it
over HTTP for ``--seconds``, each sending its next call when the last one is answered, and the script prints the
50th, 95th and 99th percentile of the time Haltdog added: its X-Haltdog-Overhead-Ms header (the checks before
the call is sent on) and the whole call minus the provider's time. Nothing leaves this computer.

    python scripts/bench_overhead.py                      # 100 agents, provider answers in 800 ms, 20 s
    python scripts/bench_overhead.py --latency-ms 0       # saturation: how many calls a second one worker takes
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]

ANSWER = {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-6",
          "content": [{"type": "text", "text": "Done: the ticket asks for a refund of order 1043."}],
          "stop_reason": "end_turn", "stop_sequence": None,
          "usage": {"input_tokens": 420, "output_tokens": 14, "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 0}}


def serve(port: int, latency_ms: float, data_dir: str) -> None:
    """The Haltdog process: the real app, one worker, a stand-in provider inside it."""
    sys.path.insert(0, str(ROOT / "src"))
    import uvicorn

    from haltdog.app import create_app
    from haltdog.config import load_settings

    async def provider(request: httpx.Request) -> httpx.Response:
        if latency_ms:
            await asyncio.sleep(latency_ms / 1000)
        return httpx.Response(200, json=ANSWER)

    settings = load_settings(env={}, data_dir=Path(data_dir), telegram_poll=False, retry_slowdown_s=0)
    app = create_app(settings, upstream_transport=httpx.MockTransport(provider))
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", workers=1)


def pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    return round(s[min(len(s) - 1, int(round(p * (len(s) - 1))))], 2)


async def load(base: str, concurrency: int, seconds: float, latency_ms: float, agents: int,
               warmup_s: float = 3.0, *, first: int = 0, raw: bool = False) -> dict:
    overhead: list[float] = []
    added: list[float] = []
    codes: dict[int, int] = {}
    limits = httpx.Limits(max_connections=concurrency + 10, max_keepalive_connections=concurrency + 10)
    async with httpx.AsyncClient(base_url=base, limits=limits, timeout=60) as client:
        async def call(agent: int, n: int, keep: bool) -> None:
            body = {"model": "claude-sonnet-5-6", "max_tokens": 256,
                    "messages": [{"role": "user", "content": f"Agent {agent}, step {n}: read ticket {agent * 1000 + n} "
                                                             "and say what the customer wants, in one line."}]}
            t = time.perf_counter()
            r = await client.post("/anthropic/v1/messages", json=body,
                                  headers={"x-api-key": "sk-ant-test", "anthropic-version": "2023-06-01",
                                           "x-haltdog-agent": f"bench-{agent % agents}",
                                           "x-haltdog-session": f"bench-{agent}-{n}"})
            took = (time.perf_counter() - t) * 1000
            if not keep:
                return
            codes[r.status_code] = codes.get(r.status_code, 0) + 1
            added.append(max(0.0, took - latency_ms))
            v = r.headers.get("x-haltdog-overhead-ms")
            if v:
                overhead.append(float(v))

        # The first seconds are not counted: the load generator's own connections settle then (the same pause
        # shows in front of a server that does nothing).
        start = time.perf_counter()
        measure_from = start + warmup_s
        stop = measure_from + seconds

        async def agent_loop(i: int) -> None:
            n = 1
            while time.perf_counter() < stop:
                await call(i, n, time.perf_counter() >= measure_from)
                n += 1

        await asyncio.gather(*(agent_loop(i) for i in range(first, first + concurrency)))
        took = time.perf_counter() - max(measure_from, start)
    if raw:
        return {"overhead": overhead, "added": added, "status": codes, "took": took}
    calls = sum(codes.values())
    return {"concurrency": concurrency, "provider_latency_ms": latency_ms, "seconds": round(took, 1), "calls": calls,
            "calls_per_s": round(calls / took, 1), "status": codes,
            "overhead_ms": {"p50": pct(overhead, 0.5), "p95": pct(overhead, 0.95), "p99": pct(overhead, 0.99),
                            "mean": round(statistics.fmean(overhead), 2) if overhead else 0.0},
            "added_ms": {"p50": pct(added, 0.5), "p95": pct(added, 0.95), "p99": pct(added, 0.99)}}


def _client(args: tuple) -> dict:
    base, first, concurrency, seconds, latency_ms, agents, warmup_s = args
    return asyncio.run(load(base, concurrency, seconds, latency_ms, agents, warmup_s, first=first, raw=True))


def run_clients(base: str, a: argparse.Namespace) -> dict:
    """The agents are spread over a few processes, so the load generator is not what limits the numbers."""
    import multiprocessing

    n = max(1, min(a.client_procs, a.concurrency))
    share = [a.concurrency // n + (1 if i < a.concurrency % n else 0) for i in range(n)]
    firsts = [sum(share[:i]) for i in range(n)]
    jobs = [(base, firsts[i], share[i], a.seconds, a.latency_ms, a.agents, a.warmup_s) for i in range(n)]
    with multiprocessing.get_context("spawn").Pool(n) as pool:
        parts = pool.map(_client, jobs)
    overhead = [v for p in parts for v in p["overhead"]]
    added = [v for p in parts for v in p["added"]]
    codes: dict[int, int] = {}
    for p in parts:
        for k, v in p["status"].items():
            codes[int(k)] = codes.get(int(k), 0) + v
    took = max(p["took"] for p in parts)
    calls = sum(codes.values())
    return {"concurrency": a.concurrency, "client_processes": n, "provider_latency_ms": a.latency_ms,
            "seconds": round(took, 1), "calls": calls, "calls_per_s": round(calls / took, 1), "status": codes,
            "overhead_ms": {"p50": pct(overhead, 0.5), "p95": pct(overhead, 0.95), "p99": pct(overhead, 0.99),
                            "mean": round(statistics.fmean(overhead), 2) if overhead else 0.0},
            "added_ms": {"p50": pct(added, 0.5), "p95": pct(added, 0.95), "p99": pct(added, 0.99)}}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--concurrency", type=int, default=100)
    ap.add_argument("--seconds", type=float, default=20.0)
    ap.add_argument("--latency-ms", type=float, default=800.0, help="how long the stand-in provider takes")
    ap.add_argument("--agents", type=int, default=20, help="how many agent names the calls are spread over")
    ap.add_argument("--warmup-s", type=float, default=3.0, help="seconds at the start that are not counted")
    ap.add_argument("--client-procs", type=int, default=3, help="processes that send the calls")
    ap.add_argument("--target-p95-ms", type=float, default=50.0)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--serve", type=int, help=argparse.SUPPRESS)
    ap.add_argument("--data-dir", help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.serve:
        serve(a.serve, a.latency_ms, a.data_dir)
        return
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        proc = subprocess.Popen([sys.executable, __file__, "--serve", str(port), "--latency-ms", str(a.latency_ms),
                                 "--data-dir", tmp], env={**os.environ, "PYTHONUNBUFFERED": "1"})
        try:
            base = f"http://127.0.0.1:{port}"
            for _ in range(200):
                try:
                    if httpx.get(base + "/healthz", timeout=1).status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
            res = run_clients(base, a)
        finally:
            proc.terminate()
            proc.wait(timeout=20)
    res["target_p95_ms"] = a.target_p95_ms
    res["ok"] = set(res["status"]) == {200} and res["overhead_ms"]["p95"] < a.target_p95_ms
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        o, d = res["overhead_ms"], res["added_ms"]
        print(f"{res['calls']} calls by {res['concurrency']} agents at once in {res['seconds']} s "
              f"({res['calls_per_s']}/s), provider {a.latency_ms:g} ms, answers {res['status']}")
        print(f"Haltdog's checks: p50 {o['p50']} ms, p95 {o['p95']} ms, p99 {o['p99']} ms "
              f"(target p95 < {a.target_p95_ms:g} ms)")
        print(f"added to a call:  p50 {d['p50']} ms, p95 {d['p95']} ms, p99 {d['p99']} ms")
    sys.exit(0 if res["ok"] else 1)


if __name__ == "__main__":
    main()
