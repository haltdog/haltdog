# Haltdog under concurrent load (0.5.1, commit 5fb5d5d)

Generated 2026-12-28T04:53:27+00:00 on Linux x86_64, Python 3.13.18, 4 CPU cores. One Haltdog worker (as `haltdog run`), SQLite, a stand-in provider in the same process; the load comes from separate processes on the same machine. Made by `scripts/bench_concurrency.py`.

## Load (provider answers in 800 ms)

| Agents at once | Calls | Calls/s | Answers | Haltdog's checks p50 / p95 / p99 (ms) | Added to a call p50 / p95 / p99 (ms) |
|---:|---:|---:|---|---|---|
| 1 | 10 | 1.2 | {200: 10} | 1.51 / 2.39 / 2.39 | 7.06 / 7.58 / 7.58 |
| 10 | 100 | 11.7 | {200: 100} | 0.91 / 1.52 / 2.27 | 7.15 / 10.59 / 11.29 |
| 50 | 491 | 55.8 | {200: 491} | 0.89 / 1.29 / 2.13 | 9.45 / 55.26 / 69.73 |
| 100 | 933 | 106.0 | {200: 933} | 0.83 / 1.22 / 2.49 | 12.82 / 52.83 / 68.71 |
| 125 | 1194 | 136.5 | {200: 1194} | 0.81 / 1.17 / 1.8 | 33.26 / 97.24 / 113.49 |

One worker's ceiling (provider answers at once, 50 agents): **502.0 calls/s**, checks p95 0.97 ms.

## Panic while answers stream in

50 answers streaming at once (one event every 100 ms, 30 s each). A second in, Panic (`POST /api/v1/panic`, answered in 19.8 ms).

| Measure | Result |
|---|---|
| Streams cut | 50 of 50 (finished anyway: 0) |
| Streams ending with an error event | 50 |
| Time from Panic to the stream's end p50 / p95 / max | 111.34 / 128.29 / 129.8 ms |
| A new call while Panic is on | HTTP 403 in 4.4 ms |

## A paused agent's calls (not streaming)

100 calls at once from an agent paused from the dashboard: answers {403: 100}, refused in p50 94.79 ms / p95 170.77 ms / max 183.0 ms (the provider is never called). Another agent's call at the same time: HTTP 200.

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
