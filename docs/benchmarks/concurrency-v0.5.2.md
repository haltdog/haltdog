# Haltdog under concurrent load (0.5.2, commit cf0c741)

Generated 2026-12-28T12:36:56+00:00 on Linux x86_64, Python 3.13.18, 4 CPU cores. One Haltdog worker (as `haltdog run`), SQLite, a stand-in provider in the same process; the load comes from separate processes on the same machine. Made by `scripts/bench_concurrency.py`.

## Load (provider answers in 800 ms)

| Agents at once | Calls | Calls/s | Answers | Haltdog's checks p50 / p95 / p99 (ms) | Added to a call p50 / p95 / p99 (ms) |
|---:|---:|---:|---|---|---|
| 1 | 10 | 1.2 | {200: 10} | 1.41 / 1.6 / 1.6 | 6.55 / 7.59 / 7.59 |
| 10 | 100 | 11.7 | {200: 100} | 0.96 / 1.77 / 2.01 | 7.21 / 12.64 / 14.02 |
| 50 | 499 | 56.8 | {200: 499} | 0.93 / 1.42 / 2.17 | 6.79 / 38.18 / 50.83 |
| 100 | 970 | 110.2 | {200: 970} | 0.84 / 1.39 / 2.47 | 7.75 / 17.21 / 29.8 |
| 125 | 1183 | 134.3 | {200: 1183} | 0.83 / 1.18 / 2.0 | 9.23 / 60.69 / 83.93 |

One worker's ceiling (provider answers at once, 50 agents): **512.8 calls/s**, checks p95 1.0 ms.

## Panic while answers stream in

50 answers streaming at once (one event every 100 ms, 30 s each). A second in, Panic (`POST /api/v1/panic`, answered in 28.0 ms).

| Measure | Result |
|---|---|
| Streams cut | 50 of 50 (finished anyway: 0) |
| Streams ending with an error event | 50 |
| Time from Panic to the stream's end p50 / p95 / max | 111.03 / 125.81 / 127.0 ms |
| A new call while Panic is on | HTTP 403 in 4.7 ms |

## A paused agent's calls (not streaming)

100 calls at once from an agent paused from the dashboard: answers {403: 100}, refused in p50 86.26 ms / p95 153.13 ms / max 162.9 ms (the provider is never called). Another agent's call at the same time: HTTP 200.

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
