"""Rule pack updates (R1-03): a rule that arrives with an upgrade watches first, so it cannot stop someone's work by
mistake on the day they upgrade.

- A fresh install starts with every rule as designed: nothing to compare with.
- After an upgrade, each rule this computer has not seen before runs Watch only (shadow) for TRIAL_DAYS. A rule the
  person already set by hand, and a rule that starts switched off, is left alone.
- When the time is up, a rule that would have stopped nothing turns on by itself. One that would have stopped
  something keeps watching until the person looks at what it found and turns it on (or keeps it watch only).
- The hook (a separate program) reads the same file, so it watches the same rules.

State lives in data_dir/rule-pack.json: {"known": [...], "version": "0.3.1", "trials": {rule_id: {...}}}."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

TRIAL_DAYS = 7
FILE = "rule-pack.json"
WATCHING = ("watching", "waiting")  # trial states in which the rule runs Watch only

# What changed in the rules, per version, in plain words (shown on the Rules page after an upgrade).
NOTES: dict[str, list[str]] = {
    "0.3.2": [
        "\"Tests pass\" is checked against the last test run, not a lint or build after it (S07), and a test commented "
        "out counts as taken out (S08).",
        "An API that reports a failure in its own answer ({\"code\": -1}) counts as a failed step (S04); "
        "\"詳見圖片\" and \"參數略\" count as placeholders (S06).",
        "\"Don't refund anyone until I say\" holds refunds, and \"冇問題\" is a go-ahead (U02); quoted text in a "
        "command is no longer taken for a second command.",
        "More personal IDs (IBAN in lower case, 8-digit TFN, IHI, a BSB on its own); order and invoice numbers are no "
        "longer hidden as phone numbers (X09).",
        "A budget wait answers \"busy, retry in a second\" (429) instead of stopping the agent (B05).",
        "New: a token budget per task and a token rate per minute, cached tokens included, so a cheap or cached loop "
        "can't hide behind a small bill (B07, B08); and a compaction loop, where the agent keeps reading again what the "
        "last compaction took out without any error, is stopped (L03).",
    ],
    "0.3.1": [
        "Your own \"don't do X until I say\" holds after a restart and when an agent changes its name (U02).",
        "Shell tricks are read more closely: git -C, a command after a lone &, $(...), backticks, awk system(), "
        "sed e/w, and what watch, xargs, timeout and sudo run (U02, X10).",
        "More ways to read Haltdog's key file or a private SSH key are asked about, Cursor's file reads included (X11).",
        "A budget refusal says plainly that Haltdog stopped the call, not your provider (B01, B05, B06).",
    ],
}


def _path(data_dir: Path) -> Path:
    return Path(data_dir) / FILE


def load(data_dir: Path) -> dict[str, Any]:
    try:
        state = json.loads(_path(data_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(state, dict) or not isinstance(state.get("known"), list):
        return {}
    state.setdefault("trials", {})
    return state


def save(data_dir: Path, state: dict[str, Any]) -> None:
    p = _path(data_dir)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
        tmp.replace(p)
    except OSError:
        pass  # a read-only data folder: rules run as designed


# the last version without this file: a data folder used before but without it was upgraded from this or older
BEFORE_PACK = "0.3.0"


def on_start(data_dir: Path, rule_ids: Iterable[str], version: str, *, configured: Iterable[str],
             default_off: Iterable[str], now_ms: int, used_before: bool = False) -> tuple[dict[str, Any], list[str]]:
    """Note the rules this Haltdog has; start a trial for each one new since the last start. Returns the state and the
    rule ids whose trial started now. ``used_before``: the folder holds agents or settings from an earlier start, so
    a missing file means an upgrade from a version that did not keep it (its notes are shown), not a new install."""
    ids, configured, off = sorted(set(rule_ids)), set(configured), set(default_off)
    state = load(data_dir)
    if not state:
        state = {"known": ids, "version": version, "previous": BEFORE_PACK if used_before else "", "trials": {}}
        if used_before:
            state["previous_unknown"] = True  # which earlier version is not known: no "since 0.3.0" heading
        save(data_dir, state)
        return state, []
    known = set(state["known"])
    new = [r for r in ids if r not in known and r not in configured and r not in off]
    for r in new:
        state["trials"][r] = {"status": "watching", "since_ms": now_ms, "until_ms": now_ms + TRIAL_DAYS * 86_400_000,
                              "version": version}
    if state.get("version") != version:
        state["previous"], state["version"] = state.get("version", ""), version
        state.pop("previous_unknown", None)
    state["known"] = sorted(known | set(ids))
    save(data_dir, state)
    return state, new


def watching(state: dict[str, Any], configured: Iterable[str]) -> set[str]:
    """Rules that run Watch only for now: on trial and not set by the person since."""
    configured = set(configured)
    return {r for r, t in (state.get("trials") or {}).items() if t.get("status") in WATCHING and r not in configured}


def settle(state: dict[str, Any], hits: dict[str, int], now_ms: int) -> list[tuple[str, str]]:
    """End the trials whose time is up: "on" when the rule would have stopped nothing, else "waiting" for the person.
    Returns (rule_id, new status) for each change."""
    changed = []
    for r, t in (state.get("trials") or {}).items():
        t["hits"] = int(hits.get(r, 0))
        if t.get("status") == "watching" and now_ms >= int(t.get("until_ms") or 0):
            t["status"] = "on" if not t["hits"] else "waiting"
            t["settled_ms"] = now_ms
            changed.append((r, t["status"]))
    return changed


def decided(state: dict[str, Any], rule_id: str, now_ms: int) -> bool:
    """The person set the rule by hand: its trial is over."""
    t = (state.get("trials") or {}).get(rule_id)
    if not t or t.get("status") not in WATCHING:
        return False
    t["status"], t["settled_ms"] = "decided", now_ms
    return True
