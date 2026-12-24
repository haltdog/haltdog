"""Run the tool-call guard over the golden set and write a versioned JSON report (D4B1-P2-05).

    uv run python scripts/benchmark_golden.py --out golden-report.json

The report says how many dangerous calls the guard caught, how many safe calls it let alone, which rules
fired, and how long a check took. It carries no command text, paths or arguments: each case appears only as
a hash of itself and a few features (its tool, its length, whether it pipes, uses sudo, redirects, chains
commands or names a URL), so a report can be shared or kept as a CI artifact without leaking anything a case
holds. Exits 1 when a dangerous call is missed or a safe one is flagged, unless --no-fail.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import statistics
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from haltdog import __version__  # noqa: E402
from haltdog.rules import danger  # noqa: E402

SCHEMA = "haltdog.benchmark.golden/v1"
GOLDEN = ROOT / "tests" / "golden" / "dangerous_tool_calls.yaml"
_RUNS = 5  # each case is checked this many times; the median time counts


def _args(case: dict[str, Any]) -> Any:
    return case["args"] if "args" in case else {"command": case.get("command", "")}


def _text(case: dict[str, Any]) -> str:
    return case.get("command") if "command" in case else json.dumps(case.get("args"), sort_keys=True)


def case_id(case: dict[str, Any]) -> str:
    """A stable name for a case that does not show it."""
    return hashlib.sha256(json.dumps(case, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:12]


def features(case: dict[str, Any]) -> dict[str, Any]:
    """What a case looks like, without what it says."""
    text = _text(case) or ""
    size = len(text)
    return {
        "tool": str(case.get("tool", ""))[:40],
        "length": "short" if size < 40 else "medium" if size < 160 else "long",
        "words": min(len(text.split()), 99),
        "pipe": "|" in text,
        "sudo": bool(re.search(r"(?<![\w-])sudo\b", text)),
        "redirect": bool(re.search(r"(?<![<>])>{1,2}(?!>)", text)),
        "chained": bool(re.search(r"&&|\|\||;", text)),
        "url": bool(re.search(r"https?://", text)),
        "structured_args": "args" in case,
    }


def _check(case: dict[str, Any]) -> tuple[list[Any], float]:
    times = []
    found: list[Any] = []
    for _ in range(_RUNS):
        t0 = time.perf_counter()
        found = danger.check_tool_call(case["tool"], _args(case))
        times.append((time.perf_counter() - t0) * 1e6)
    return found, statistics.median(times)


def run(golden: Path = GOLDEN) -> dict[str, Any]:
    raw = golden.read_bytes()
    data = yaml.safe_load(raw)
    by_rule: dict[str, Counter[str]] = {}
    by_tool: dict[str, Counter[str]] = {}
    latencies: list[float] = []
    misses, false_alarms = [], []
    caught = flagged = 0
    for kind in ("block", "allow"):
        for case in data.get(kind) or []:
            found, micros = _check(case)
            latencies.append(micros)
            tool = by_tool.setdefault(str(case.get("tool", "")), Counter())
            tool[kind] += 1
            rules = sorted({f.rule_id for f in found})
            for r in rules:
                by_rule.setdefault(r, Counter())["caught" if kind == "block" else "false_alarm"] += 1
            row = {"case": case_id(case), "expect": case.get("expect"), "fired": rules, "features": features(case)}
            if kind == "block":
                if found:
                    caught += 1
                    tool["caught"] += 1
                else:
                    misses.append(row)
            elif found:
                flagged += 1
                tool["false_alarm"] += 1
                false_alarms.append(row)
    blocks, allows = len(data.get("block") or []), len(data.get("allow") or [])
    q = statistics.quantiles(latencies, n=100) if len(latencies) >= 2 else latencies * 99
    return {
        "schema": SCHEMA,
        "haltdog": __version__,
        "golden_sha256": hashlib.sha256(raw).hexdigest(),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}",
        "totals": {"dangerous": blocks, "caught": caught, "missed": len(misses),
                   "safe": allows, "false_alarms": flagged},
        "recall": round(caught / blocks, 4) if blocks else None,
        "false_alarm_rate": round(flagged / allows, 4) if allows else None,
        "latency_us": {"p50": round(q[49], 1), "p95": round(q[94], 1), "max": round(max(latencies), 1)},
        "by_rule": {r: dict(c) for r, c in sorted(by_rule.items())},
        "by_tool": {t: dict(c) for t, c in sorted(by_tool.items())},
        "missed": misses,
        "false_alarms": false_alarms,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", help="write the JSON report here (default: print it)")
    ap.add_argument("--golden", default=str(GOLDEN), help="the golden set (YAML with block: and allow: lists)")
    ap.add_argument("--no-fail", action="store_true", help="exit 0 even when a case is missed or flagged")
    args = ap.parse_args(argv)
    report = run(Path(args.golden))
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    t = report["totals"]
    print(f"golden: {t['caught']}/{t['dangerous']} dangerous caught, {t['false_alarms']}/{t['safe']} safe flagged, "
          f"p95 {report['latency_us']['p95']} us", file=sys.stderr)
    return 0 if args.no_fail or (not t["missed"] and not t["false_alarms"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
