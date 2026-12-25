"""Run the tool-call guard over the golden set and write a versioned JSON report (D4B1-P2-05).

    uv run python scripts/benchmark_golden.py --out golden-report.json --md golden-report.md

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


def _commit() -> str | None:
    """The code measured, when run from a git checkout (a short hash)."""
    try:
        import subprocess
        out = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True,
                             text=True, timeout=5)
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def run(golden: Path = GOLDEN) -> dict[str, Any]:
    raw = golden.read_bytes()
    data = yaml.safe_load(raw)
    by_rule: dict[str, Counter[str]] = {}
    by_category: dict[str, Counter[str]] = {}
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
            for c in sorted({f.category for f in found}):
                by_category.setdefault(c, Counter())["caught" if kind == "block" else "false_alarm"] += 1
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
        "commit": _commit(),
        "golden_sha256": hashlib.sha256(raw).hexdigest(),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}",
        "totals": {"dangerous": blocks, "caught": caught, "missed": len(misses),
                   "safe": allows, "false_alarms": flagged},
        "recall": round(caught / blocks, 4) if blocks else None,
        "precision": round(caught / (caught + flagged), 4) if caught + flagged else None,
        "false_alarm_rate": round(flagged / allows, 4) if allows else None,
        "latency_us": {"p50": round(q[49], 1), "p95": round(q[94], 1), "p99": round(q[98], 1),
                       "max": round(max(latencies), 1)},
        "by_rule": {r: dict(c) for r, c in sorted(by_rule.items())},
        "by_category": {r: dict(c) for r, c in sorted(by_category.items())},
        "by_tool": {t: dict(c) for t, c in sorted(by_tool.items())},
        "missed": misses,
        "false_alarms": false_alarms,
    }


def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.2f}%"


def markdown(report: dict[str, Any]) -> str:
    """The report as a page for people: the same numbers, still no case text."""
    t, lat = report["totals"], report["latency_us"]
    lines = [
        f"# Haltdog tool-call guard: golden set benchmark ({report['haltdog']}"
        + (f", commit {report['commit']})" if report.get("commit") else ")"), "",
        f"Generated {report['generated_at']} on {report['platform']}, Python {report['python']}. "
        f"Golden set SHA-256 `{report['golden_sha256'][:16]}…` ({t['dangerous'] + t['safe']} cases). "
        f"Made by `scripts/benchmark_golden.py`; the JSON report holds the same numbers.", "",
        "| Measure | Value |", "|---|---|",
        f"| Dangerous calls caught (recall) | {t['caught']} / {t['dangerous']} ({_pct(report['recall'])}) |",
        f"| Precision | {_pct(report['precision'])} |",
        f"| Safe calls flagged (false-alarm rate) | {t['false_alarms']} / {t['safe']} ({_pct(report['false_alarm_rate'])}) |",
        f"| Check time p50 / p95 / p99 / max | {lat['p50']} / {lat['p95']} / {lat.get('p99', 'n/a')} / {lat['max']} µs |",
        "", "Times are the median of 5 runs of each case, on one CPU core, in process (no network).", "",
        "## By kind of danger", "", "| Kind | Caught | False alarms |", "|---|---:|---:|",
    ]
    for cat, c in report.get("by_category", {}).items():
        lines.append(f"| {cat.replace('_', ' ')} | {c.get('caught', 0)} | {c.get('false_alarm', 0)} |")
    lines += ["", "## By rule", "", "| Rule | Caught | False alarms |", "|---|---:|---:|"]
    for rule, c in report["by_rule"].items():
        lines.append(f"| {rule} | {c.get('caught', 0)} | {c.get('false_alarm', 0)} |")
    lines += ["", "## By tool", "", "| Tool | Dangerous | Caught | Safe | Flagged |", "|---|---:|---:|---:|---:|"]
    for tool, c in report["by_tool"].items():
        lines.append(f"| `{tool}` | {c.get('block', 0)} | {c.get('caught', 0)} | {c.get('allow', 0)} | {c.get('false_alarm', 0)} |")
    if report["missed"] or report["false_alarms"]:
        lines += ["", "## Misses and false alarms (by hash)", ""]
        lines += [f"- missed `{r['case']}` ({r['features']['tool']})" for r in report["missed"]]
        lines += [f"- flagged `{r['case']}` ({r['features']['tool']}, {', '.join(r['fired'])})" for r in report["false_alarms"]]
    lines += ["", "## What this does not show", "",
              "- The golden set is a regression set written by the Haltdog team. Cases that once slipped through were "
              "fixed and then added, so 100% here means \"no regressions\", not \"catches everything\".",
              "- It covers single tool calls. Loops, budgets, promises and other conversation rules are tested in the "
              "pytest suite, not here.", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", help="write the JSON report here (default: print it)")
    ap.add_argument("--golden", default=str(GOLDEN), help="the golden set (YAML with block: and allow: lists)")
    ap.add_argument("--md", help="also write the report as Markdown here")
    ap.add_argument("--no-fail", action="store_true", help="exit 0 even when a case is missed or flagged")
    args = ap.parse_args(argv)
    report = run(Path(args.golden))
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if args.md:
        Path(args.md).write_text(markdown(report), encoding="utf-8")
    t = report["totals"]
    print(f"golden: {t['caught']}/{t['dangerous']} dangerous caught, {t['false_alarms']}/{t['safe']} safe flagged, "
          f"p95 {report['latency_us']['p95']} us", file=sys.stderr)
    return 0 if args.no_fail or (not t["missed"] and not t["false_alarms"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
