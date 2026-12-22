"""Single entry point for plans and feature limits.

The open-source core allows every local feature, forever: kill switch, all rules, alerts,
dashboard, demo, exports. Paid plans add cloud features (multi-machine dashboard, hosted
audits, team roles, long retention) that live in a separate private module; that module
replaces ``current_plan`` and ``allowed`` at install time. Nothing in the core is locked.
"""

from __future__ import annotations

from typing import Any

FREE_FEATURES = {
    "kill_switch", "all_rules", "telegram", "webhook", "dashboard", "demo", "export", "report_cards",
    "shadow_mode", "per_agent_rules", "provider_health",
}

CLOUD_FEATURES = {
    "cloud_sync": "Pro",
    "multi_machine_dashboard": "Pro",
    "hosted_semantic_audit": "Pro",
    "slack_alerts": "Pro",
    "monthly_roi_report": "Pro",
    "team_roles": "Team",
    "cross_project_budgets": "Team",
    "multi_approver": "Team",
    "audit_reports_180d": "Business",
    "sso": "Enterprise",
}


def current_plan() -> dict[str, Any]:
    return {"plan": "free", "label": "Free · self-hosted", "machines": 1, "features": sorted(FREE_FEATURES)}


def allowed(feature: str) -> bool:
    return feature in FREE_FEATURES
