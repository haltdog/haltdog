# Haltdog under concurrent load (0.5.3, commit 6373fb5)

Generated 2026-12-29T03:20:53+00:00 on Linux x86_64, Python 3.13.18, 4 CPU cores. One Haltdog worker (as `haltdog run`), SQLite, a stand-in provider in the same process; the load comes from separate processes on the same machine. Made by `scripts/bench_concurrency.py`.

## Load (provider answers in 800 ms)

| Agents at once | Calls | Calls/s | Answers | Haltdog's checks p50 / p95 / p99 (ms) | Added to a call p50 / p95 / p99 (ms) |
|---:|---:|---:|---|---|---|
| 1 | 10 | 1.2 | {200: 10} | 1.41 / 1.65 / 1.65 | 6.22 / 6.76 / 6.76 |
| 10 | 100 | 11.7 | {200: 100} | 0.97 / 1.86 / 2.45 | 7.25 / 13.01 / 14.59 |
| 50 | 500 | 57.1 | {200: 500} | 0.92 / 1.43 / 2.95 | 7.28 / 11.61 / 14.97 |
| 100 | 950 | 108.0 | {200: 950} | 0.91 / 1.45 / 2.67 | 7.6 / 37.29 / 47.06 |
| 125 | 1196 | 135.8 | {200: 1196} | 0.89 / 1.5 / 2.57 | 9.8 / 30.52 / 103.94 |

One worker's ceiling (provider answers at once, 50 agents): **452.1 calls/s**, checks p95 1.17 ms.

## Panic while answers stream in

50 answers streaming at once (one event every 100 ms, 30 s each). A second in, Panic (`POST /api/v1/panic`, answered in 45.2 ms).

| Measure | Result |
|---|---|
| Streams cut | 50 of 50 (finished anyway: 0) |
| Streams ending with an error event | 50 |
| Time from Panic to the stream's end p50 / p95 / max | 36.32 / 112.77 / 114.0 ms |
| A new call while Panic is on | HTTP 403 in 4.2 ms |

## A paused agent's calls (not streaming)

100 calls at once from an agent paused from the dashboard: answers {403: 100}, refused in p50 107.0 ms / p95 171.94 ms / max 195.6 ms (the provider is never called). Another agent's call at the same time: HTTP 200.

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
