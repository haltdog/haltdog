# Haltdog under concurrent load (0.5.0, commit 9cf9e5d)

Generated 2026-12-26T10:10:19+00:00 on Linux x86_64, Python 3.13.18, 4 CPU cores. One Haltdog worker (as `haltdog run`), SQLite, a stand-in provider in the same process; the load comes from separate processes on the same machine. Made by `scripts/bench_concurrency.py`.

## Load (provider answers in 800 ms)

| Agents at once | Calls | Calls/s | Answers | Haltdog's checks p50 / p95 / p99 (ms) | Added to a call p50 / p95 / p99 (ms) |
|---:|---:|---:|---|---|---|
| 1 | 10 | 1.2 | {200: 10} | 1.33 / 1.55 / 1.55 | 5.67 / 7.0 / 7.0 |
| 10 | 100 | 11.7 | {200: 100} | 0.88 / 1.66 / 2.3 | 5.5 / 8.87 / 10.82 |
| 50 | 500 | 58.0 | {200: 500} | 0.89 / 1.31 / 2.25 | 5.73 / 10.77 / 13.4 |
| 100 | 956 | 108.6 | {200: 956} | 0.88 / 1.35 / 2.58 | 7.36 / 13.76 / 20.51 |
| 125 | 1189 | 135.1 | {200: 1189} | 0.88 / 1.21 / 2.52 | 6.31 / 47.25 / 90.59 |

One worker's ceiling (provider answers at once, 50 agents): **515.5 calls/s**, checks p95 1.0 ms.

## Panic while answers stream in

50 answers streaming at once (one event every 100 ms, 30 s each). A second in, Panic (`POST /api/v1/panic`, answered in 13.1 ms).

| Measure | Result |
|---|---|
| Streams cut | 50 of 50 (finished anyway: 0) |
| Streams ending with an error event | 50 |
| Time from Panic to the stream's end p50 / p95 / max | 117.62 / 133.29 / 134.6 ms |
| A new call while Panic is on | HTTP 403 in 3.8 ms |

## A paused agent's calls (not streaming)

100 calls at once from an agent paused from the dashboard: answers {403: 100}, refused in p50 87.14 ms / p95 147.24 ms / max 162.5 ms (the provider is never called). Another agent's call at the same time: HTTP 200.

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
