"""Policy as code: what Haltdog enforces, as one JSON document (R3-04 evidence bundle, R3-05 export and diff).

A snapshot holds the limits, lists, each rule's switch and every agent's own limits; never a token, secret, webhook
address or database address. ``fingerprint`` is a short hash of it, so two snapshots with the same policy match.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from . import __version__
from .rules.engine import RULES

SCHEMA = "haltdog.policy/v1"

# Numbers where a bigger value lets more through. ZERO_OFF: 0 means no limit at all (the loosest).
LIMIT_KEYS = ("daily_budget_usd", "project_daily_budget_usd", "customer_daily_budget_usd", "global_daily_budget_usd",
              "burst_cost_usd", "burst_tokens", "spend_per_minute_usd", "loop_repeat", "drift_steps",
              "max_steps_per_session", "max_tokens_per_session", "tokens_per_minute", "requests_per_minute",
              "alert_timeout_min")
ZERO_OFF = {"daily_budget_usd", "project_daily_budget_usd", "customer_daily_budget_usd", "global_daily_budget_usd",
            "max_tokens_per_session", "tokens_per_minute", "requests_per_minute", "alert_timeout_min"}
# Lists: tighter when it grows (guarded tools) or looser when it grows (hosts that may get keys, private folders).
GROW_TIGHTER = ("guarded_tools",)
GROW_LOOSER = ("allowed_domains", "private_folders_ok")
ALLOW_LISTS = ("allowed_agents", "allowed_projects")  # empty = anyone; a name added to an empty list tightens
OTHER_KEYS = ("mode", "fail_open", "offline", "record_level", "approval_wait_s", "retry_slowdown_s",
              "personal_id_action", "personal_id_media", "security_events")
SETTING_FIELDS = LIMIT_KEYS + GROW_TIGHTER + GROW_LOOSER + ALLOW_LISTS + OTHER_KEYS + ("project_budgets",)


def _plain(v: Any) -> Any:
    if isinstance(v, (set, tuple)):
        return sorted(_plain(x) for x in v)
    if isinstance(v, list):
        return [_plain(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in sorted(v.items())}
    if hasattr(v, "model_dump"):
        return _plain(v.model_dump())
    return v


def snapshot(settings: Any, rule_configs: dict[str, dict[str, Any]] | None = None,
             actors: list[dict[str, Any]] | None = None, *, at_ms: int | None = None) -> dict[str, Any]:
    """The policy in force: settings (dashboard changes included when ``settings`` is the running one), every rule's
    switch (on and inherit unless changed) and each agent's own limits."""
    rule_configs = rule_configs or {}
    s = {k: _plain(getattr(settings, k, None)) for k in SETTING_FIELDS if hasattr(settings, k)}
    rules = {}
    for rid in sorted(RULES):
        c = rule_configs.get(rid) or {}
        rules[rid] = {"name": RULES[rid].get("name", rid), "enabled": bool(c.get("enabled", True)),
                      "mode": str(c.get("mode") or "inherit")}
    agents = {}
    for a in actors or []:
        cfg = {k: _plain(v) for k, v in (a.get("config") or {}).items() if v not in (None, "", [], {})}
        if cfg:
            agents[str(a.get("name") or a.get("id"))] = cfg
    doc = {"schema": SCHEMA, "haltdog": __version__, "settings": s, "rules": rules, "agents": dict(sorted(agents.items()))}
    doc["fingerprint"] = fingerprint(doc)
    if at_ms is not None:
        doc["at_ms"] = int(at_ms)
    return doc


def fingerprint(doc: dict[str, Any]) -> str:
    body = {k: doc.get(k) for k in ("settings", "rules", "agents")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()[:12]


def apply_saved(settings: Any, saved: dict[str, Any]) -> Any:
    """``settings`` with the dashboard's saved changes (repo settings) laid over it, for commands run without the
    server. Unknown keys are left out."""
    update = {k: v for k, v in (saved or {}).items() if k in SETTING_FIELDS and hasattr(settings, k)}
    try:
        return settings.model_copy(update=update)
    except Exception:  # noqa: BLE001 - a settings object without model_copy: set them one by one
        for k, v in update.items():
            setattr(settings, k, v)
        return settings


async def live(settings: Any) -> dict[str, Any]:
    """The policy this computer's Haltdog enforces, read from its database (the server need not run)."""
    from .store import now_ms
    from .store.repository import SqlRepository

    repo = SqlRepository(settings.resolved_database_url)
    await repo.init()
    try:
        saved = await repo.get_settings()
        return snapshot(apply_saved(settings, saved), await repo.get_rule_configs(), await repo.list_actors(),
                        at_ms=now_ms())
    finally:
        await repo.close()


# --------------------------------------------------------------------------- diff (R3-05)
_MODE_RANK = {"shadow": 0, "alert": 1, "inherit": 2, "enforce": 2}
_INF = float("inf")


def _num(key: str, v: Any) -> float | None:
    if v is None or isinstance(v, bool):
        return _INF if key in ZERO_OFF and v is None else None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return _INF if key in ZERO_OFF and f == 0 else f


def direction(key: str, before: Any, after: Any) -> str:
    """"loosened", "tightened" or "changed" (neither, or can't tell) for one setting."""
    if before == after:
        return "same"
    if key in LIMIT_KEYS:
        a, b = _num(key, before), _num(key, after)
        if a is None or b is None or a == b:
            return "changed"
        return "loosened" if b > a else "tightened"
    if key in GROW_TIGHTER + GROW_LOOSER + ALLOW_LISTS:
        a, b = set(before or []), set(after or [])
        added, gone = b - a, a - b
        if key in ALLOW_LISTS and (not a or not b):  # an empty allow list lets every name through
            return "tightened" if not a else "loosened"
        if added and gone:
            return "changed"
        grew_looser = key in GROW_LOOSER or key in ALLOW_LISTS
        return ("loosened" if grew_looser else "tightened") if added else ("tightened" if grew_looser else "loosened")
    if key == "mode":
        return "loosened" if after == "shadow" else "tightened" if before == "shadow" else "changed"
    if key == "fail_open":
        return "loosened" if after else "tightened"
    if key in ("offline", "security_events"):
        return "tightened" if after else "loosened"
    if key == "approval_wait_s":
        return "loosened" if not after else "tightened" if not before else "changed"
    if key == "personal_id_media":
        return "tightened" if after == "refuse" else "loosened"
    return "changed"


def _rule_dir(before: dict[str, Any] | None, after: dict[str, Any] | None) -> str:
    b, a = before or {"enabled": True, "mode": "inherit"}, after or {"enabled": True, "mode": "inherit"}
    if bool(b.get("enabled", True)) != bool(a.get("enabled", True)):
        return "tightened" if a.get("enabled", True) else "loosened"
    rb, ra = _MODE_RANK.get(str(b.get("mode")), 2), _MODE_RANK.get(str(a.get("mode")), 2)
    return "same" if rb == ra else "tightened" if ra > rb else "loosened"


def _change(path: str, before: Any, after: Any, how: str) -> dict[str, Any]:
    return {"path": path, "from": before, "to": after, "direction": how}


def diff(a: dict[str, Any], b: dict[str, Any]) -> list[dict[str, Any]]:
    """What changed from policy ``a`` to policy ``b``, each change loosened, tightened or changed."""
    out = []
    sa, sb = a.get("settings") or {}, b.get("settings") or {}
    for k in sorted(set(sa) | set(sb)):
        if k == "project_budgets":
            pa, pb = sa.get(k) or {}, sb.get(k) or {}
            for p in sorted(set(pa) | set(pb)):
                how = direction("project_daily_budget_usd", pa.get(p), pb.get(p))
                if how != "same":
                    out.append(_change(f"settings.project_budgets.{p}", pa.get(p), pb.get(p), how))
            continue
        how = direction(k, sa.get(k), sb.get(k))
        if how != "same":
            out.append(_change(f"settings.{k}", sa.get(k), sb.get(k), how))
    ra, rb = a.get("rules") or {}, b.get("rules") or {}
    for rid in sorted(set(ra) | set(rb)):
        x = {k: v for k, v in (ra.get(rid) or {}).items() if k != "name"} or None
        y = {k: v for k, v in (rb.get(rid) or {}).items() if k != "name"} or None
        how = _rule_dir(x, y)
        if how != "same":
            out.append(_change(f"rules.{rid}", x, y, how))
    aa, ab = a.get("agents") or {}, b.get("agents") or {}
    for name in sorted(set(aa) | set(ab)):
        ca, cb = aa.get(name) or {}, ab.get(name) or {}
        for k in sorted(set(ca) | set(cb)):
            how = direction(k, ca.get(k), cb.get(k))
            if how == "same":
                continue
            if k in LIMIT_KEYS and (ca.get(k) is None or cb.get(k) is None):
                how = "changed"  # an agent's own limit added or taken out: it follows the global one instead
            out.append(_change(f"agents.{name}.{k}", ca.get(k), cb.get(k), how))
    return out


def diff_text(changes: list[dict[str, Any]]) -> str:
    if not changes:
        return "No policy changes."
    mark = {"loosened": "- loosened ", "tightened": "+ tightened", "changed": "~ changed  "}
    lines = [f"{mark[c['direction']]} {c['path']}: {json.dumps(c['from'], default=str)} -> "
             f"{json.dumps(c['to'], default=str)}" for c in changes]
    n = {d: sum(1 for c in changes if c["direction"] == d) for d in ("loosened", "tightened", "changed")}
    lines.append(f"{len(changes)} changes: {n['loosened']} loosened, {n['tightened']} tightened, {n['changed']} other.")
    return "\n".join(lines)


# --------------------------------------------------------------------------- timeline (R3-05)
POLICY_EVENTS = ("settings_changed", "rule_changed", "agent_rules_changed", "project_budget_set")


def timeline(rows: list[dict[str, Any]], limit: int = 200) -> list[dict[str, Any]]:
    """Every policy change in the audit log, newest first, with what it changed from (when an earlier record or the
    default says so) and whether it loosened or tightened the policy. Read-only: it comes from the hash-chained log."""
    seen: dict[str, Any] = {}
    out = []
    for r in rows:  # oldest first, so "from" is the value before
        ev, d = str(r.get("event")), r.get("detail") or {}
        if ev not in POLICY_EVENTS and not ev.startswith("rule_trial_"):
            continue
        changes = []
        if ev == "settings_changed":
            for k, v in d.items():
                if k not in SETTING_FIELDS:
                    continue
                before = seen.get(f"settings.{k}")
                how = direction(k, before, v) if f"settings.{k}" in seen else "changed"
                if how != "same":
                    changes.append(_change(f"settings.{k}", before, v, how))
                seen[f"settings.{k}"] = v
        elif ev == "rule_changed":
            rid = str(d.get("rule"))
            after = {"enabled": bool(d.get("enabled", True)), "mode": str(d.get("mode") or "inherit")}
            before = seen.get(f"rules.{rid}")
            changes.append(_change(f"rules.{rid}", before, after, _rule_dir(before, after)))
            seen[f"rules.{rid}"] = after
        elif ev == "agent_rules_changed":
            agent, cfg = str(d.get("agent")), d.get("config") or {}
            prev = seen.get(f"agents.{agent}") or {}
            for k in sorted(set(prev) | set(cfg)):
                how = direction(k, prev.get(k), cfg.get(k))
                if how != "same":
                    changes.append(_change(f"agents.{agent}.{k}", prev.get(k), cfg.get(k),
                                           how if f"agents.{agent}" in seen else "changed"))
            seen[f"agents.{agent}"] = cfg
        elif ev == "project_budget_set":
            p = str(d.get("project"))
            before = seen.get(f"projects.{p}")
            how = direction("project_daily_budget_usd", before, d.get("usd")) if f"projects.{p}" in seen else "changed"
            changes.append(_change(f"settings.project_budgets.{p}", before, d.get("usd"), how))
            seen[f"projects.{p}"] = d.get("usd")
        else:
            changes.append(_change(f"rules.{d.get('rule')}", None, ev.removeprefix("rule_"), "changed"))
        if not changes:
            continue
        dirs = {c["direction"] for c in changes}
        out.append({"seq": r.get("seq"), "ts_ms": r.get("ts_ms"), "who": r.get("who"), "event": ev,
                    "hash": r.get("hash"), "changes": changes,
                    "direction": "loosened" if "loosened" in dirs else "tightened" if "tightened" in dirs else "changed"})
    return list(reversed(out))[:limit]
