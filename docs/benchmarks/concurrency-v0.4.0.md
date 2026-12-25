# Haltdog under concurrent load (0.4.0, commit d8ec0e2)

Generated 2026-12-25T15:55:20+00:00 on Linux x86_64, Python 3.13.18, 4 CPU cores. One Haltdog worker (as `haltdog run`), SQLite, a stand-in provider in the same process; the load comes from separate processes on the same machine. Made by `scripts/bench_concurrency.py`.

## Load (provider answers in 800 ms)

| Agents at once | Calls | Calls/s | Answers | Haltdog's checks p50 / p95 / p99 (ms) | Added to a call p50 / p95 / p99 (ms) |
|---:|---:|---:|---|---|---|
| 1 | 10 | 1.2 | {200: 10} | 1.34 / 1.52 / 1.52 | 5.91 / 6.9 / 6.9 |
| 10 | 100 | 11.7 | {200: 100} | 1.02 / 1.73 / 2.05 | 6.97 / 11.29 / 12.27 |
| 50 | 500 | 57.0 | {200: 500} | 0.98 / 1.6 / 2.36 | 8.7 / 50.03 / 76.85 |
| 100 | 959 | 109.0 | {200: 959} | 0.94 / 1.57 / 3.55 | 7.4 / 72.27 / 138.21 |
| 125 | 1212 | 137.6 | {200: 1212} | 0.89 / 1.48 / 2.52 | 21.94 / 82.76 / 110.86 |

One worker's ceiling (provider answers at once, 50 agents): **469.8 calls/s**, checks p95 1.28 ms.

## Panic while answers stream in

50 answers streaming at once (one event every 100 ms, 30 s each). A second in, Panic (`POST /api/v1/panic`, answered in 17.8 ms).

| Measure | Result |
|---|---|
| Streams cut | 50 of 50 (finished anyway: 0) |
| Streams ending with an error event | 50 |
| Time from Panic to the stream's end p50 / p95 / max | 106.87 / 120.21 / 121.5 ms |
| A new call while Panic is on | HTTP 403 in 4.0 ms |

## A paused agent's calls (not streaming)

100 calls at once from an agent paused from the dashboard: answers {403: 100}, refused in p50 88.58 ms / p95 157.9 ms / max 178.9 ms (the provider is never called). Another agent's call at the same time: HTTP 200.

## Burst under a shared daily budget (B06)

125 calls at once from 20 agent names, each costing about US$0.0105, against a daily budget for all agents of US$0.05.

| Measure | Result |
|---|---|
| Calls let through | 8 of 125 |
| Answers | {200: 8, 403: 117} |
| Spent | US$0.084 |
| Over the budget | US$0.034 |

## What this does not show

- Real providers vary far more than the stand-in; the numbers show Haltdog's own cost, not a provider's.
- The load generator shares the machine's CPU cores with Haltdog, so the busiest levels understate it.
- One worker and SQLite: the setup `haltdog run` starts. Several machines on one Team Hub are not measured here.
