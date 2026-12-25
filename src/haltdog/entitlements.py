"""Single entry point for plans and feature limits.

The open-source core allows every local feature, forever: kill switch, all rules, alerts,
dashboard, demo, exports. Haltdog Pro is a separate add-on (see addons.py), installed from its
license key, that adds team alerts, the monthly report and the audit pack; it replaces
``current_plan`` while its key is valid. Nothing in the core is locked.
"""

from __future__ import annotations

from typing import Any

FREE_FEATURES = {
    "kill_switch", "all_rules", "telegram", "webhook", "dashboard", "demo", "export", "report_cards",
    "shadow_mode", "per_agent_rules", "provider_health",
}

# What each paid plan adds: one list, read by the Plan page (D3B-P1-10), so the dashboard can't promise more
# than the add-on does. Pro is the haltdog-pro add-on; Team and Enterprise are not sold (Enterprise: talk to us).
# Team is not offered on the Plan page or haltdog.com; its features stay listed here for a later plan.
PAID_FEATURES = {
    "team_alerts": "Pro",
    "night_mode": "Pro",
    "monthly_report": "Pro",
    "audit_pack": "Pro",
    "machines_15": "Team",
    "team_roles": "Team",
    "cross_project_budgets": "Team",
    "multi_approver": "Team",
    "private_deployment": "Enterprise",
    "sso": "Enterprise",
    "compliance_packs": "Enterprise",
}

# Prices in US dollars, read by the Plan page and the monthly statement's payback (D4B2-P2-02: one place, so
# neither can drift from the other). Founder pricing is for the first customers.
PLAN_PRICES_USD = {"founder_month": 19.0, "founder_year": 49.0, "pro_month": 39.0}

# The Plan page's lists, in the order shown.
PLAN_FEATURES = {
    "free": ["Kill switch and every rule", "Telegram and webhook alerts", "Dashboard, demo and report cards",
             "Unlimited local traffic", "Community support on GitHub"],
    "pro": ["Everything in Free", "Team alerts in Slack, Microsoft Teams, Discord and email",
            "Night mode: a smaller budget and quicker stops while you sleep",
            "A monthly report of spend, savings and every stop, sent to your team on the 1st",
            "A monthly audit pack your auditor can check offline",
            "Turns on from your license key on your own computer, no account",
            "One key for up to 3 of your computers"],
    "team": ["Everything in Pro", "Up to 15 machines", "Roles: admin, member, read-only",
             "Shared budgets across projects", "Two-person approval for resumes"],
    "enterprise": ["Private deployment", "Single sign-on", "Compliance report packs"],
}


def current_plan() -> dict[str, Any]:
    return {"plan": "free", "label": "Free · self-hosted", "machines": 1, "features": sorted(FREE_FEATURES)}


def allowed(feature: str) -> bool:
    return feature in FREE_FEATURES
