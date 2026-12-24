"""Growth round 1 (AI Monitor product proposals, 2026-12-24): what makes the free version show its worth and say
plainly what Pro adds, without nagging and without locking anything that is free."""

import pytest

from haltdog import entitlements
from haltdog.store.repository import now_ms
from helpers import running_app

pytestmark = pytest.mark.anyio


# ---------------------------------------------------------------------------------------------- R1-01
async def test_r101_a_pro_note_only_after_haltdog_showed_its_worth(tmp_path, monkeypatch):
    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd

        async def hint():
            wd._hint_totals = None  # noqa: SLF001 - the totals are kept 5 minutes
            return (await client.get("/api/v1/overview")).json()["upgrade_hint"]

        assert await hint() is None  # nothing shown before Haltdog did anything
        await wd.repo.meter_add(now_ms(), "a", blocked=1)
        first = await hint()
        assert first["reason"] == "first_stop" and "Slack" in first["text"]
        await wd.repo.meter_add(now_ms(), "a", saved_usd=23.4)
        saved = await hint()
        assert saved["reason"] == "saved" and "$23" in saved["title"]
        monkeypatch.setattr(entitlements, "current_plan", lambda: {"plan": "pro", "label": "Pro"})
        assert await hint() is None  # never while Pro is on


async def test_r101_alerts_to_a_webhook_point_at_team_alerts(tmp_path):
    async with running_app(tmp_path, webhook_url="https://hooks.example/x") as (app, client):
        h = (await client.get("/api/v1/overview")).json()["upgrade_hint"]
        assert h["reason"] == "team_alerts" and "Microsoft Teams" in h["text"]
