# Haltdog under concurrent load (0.3.1, commit f8471c8)

Generated 2026-12-25T03:02:17+00:00 on Linux x86_64, Python 3.13.18, 4 CPU cores. One Haltdog worker (as `haltdog run`), SQLite, a stand-in provider in the same process; the load comes from separate processes on the same machine. Made by `scripts/bench_concurrency.py`.

## Load (provider answers in 800 ms)

| Agents at once | Calls | Calls/s | Answers | Haltdog's checks p50 / p95 / p99 (ms) | Added to a call p50 / p95 / p99 (ms) |
|---:|---:|---:|---|---|---|
| 1 | 10 | 1.2 | {200: 10} | 1.4 / 1.6 / 1.6 | 6.37 / 7.06 / 7.06 |
| 10 | 100 | 11.7 | {200: 100} | 0.98 / 1.59 / 2.12 | 6.56 / 8.94 / 11.08 |
| 50 | 500 | 57.0 | {200: 500} | 0.93 / 1.73 / 2.84 | 8.99 / 58.83 / 76.94 |
| 100 | 947 | 107.6 | {200: 947} | 0.94 / 1.46 / 2.55 | 9.2 / 33.35 / 47.9 |
| 125 | 1208 | 137.2 | {200: 1208} | 0.81 / 1.29 / 2.41 | 9.4 / 57.06 / 84.47 |

One worker's ceiling (provider answers at once, 50 agents): **519.4 calls/s**, checks p95 1.08 ms.

## Panic while answers stream in

50 answers streaming at once (one event every 100 ms, 30 s each). A second in, Panic (`POST /api/v1/panic`, answered in 15.3 ms).

| Measure | Result |
|---|---|
| Streams cut | 50 of 50 (finished anyway: 0) |
| Streams ending with an error event | 50 |
| Time from Panic to the stream's end p50 / p95 / max | 112.49 / 128.68 / 129.8 ms |
| A new call while Panic is on | HTTP 403 in 3.7 ms |

## A paused agent's calls (not streaming)

100 calls at once from an agent paused from the dashboard: answers {403: 100}, refused in p50 91.79 ms / p95 160.32 ms / max 174.1 ms (the provider is never called). Another agent's call at the same time: HTTP 200.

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
