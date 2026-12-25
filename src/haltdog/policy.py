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

