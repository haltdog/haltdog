# Benchmarks

Measured numbers for each Haltdog version (0.3.2's come from the code just before its version bump, so its pages say
0.3.1). Every file here is made by a script in this repository, so anyone can run it again and compare.

| File | What it measures | How to make it again |
|---|---|---|
| `golden-vX.json`, `.md` | The tool-call guard on the golden set (`tests/golden/dangerous_tool_calls.yaml`; 874 cases in 0.3.2, 2,370 in 0.4.0 and 0.5.0, 2,501 in 0.5.1, 2,529 in 0.5.2, 3,562 in 0.5.3 and 0.5.4): recall, precision, false-alarm rate, check time p50/p95/p99 | `python scripts/benchmark_golden.py --out golden.json --md golden.md` |
| `concurrency-vX.json`, `.md` | One Haltdog worker under 1 to 125 agents at once; Panic during streaming answers; a paused agent; a burst under a shared daily budget | `python scripts/bench_concurrency.py --json c.json --md c.md` |

Reports carry no case text, prompts or keys: golden cases appear only as a hash and a few features.

Read them with their limits in mind (each page ends with "What this does not show"). The golden set is a regression
set the Haltdog team wrote, so 100% there means no regressions, not that every possible dangerous call is caught.
The load numbers come from one machine running both Haltdog and the load, with a stand-in provider. From about 50 agents
up its cores are full, so the time added to a call changes from run to run: measured on the same day, 0.5.0 and 0.5.1
gave the same range (6 to 7 ms at the median with 10 agents, 11 to 52 ms with 125). One run of 0.5.2 gave 7 ms with 10
agents and 9 ms with 125, one run of 0.5.3 gave 7 ms and 10 ms.
