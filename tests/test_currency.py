"""Showing money in A$: a display setting only; limits and prices stay in US$."""

import pytest

from haltdog.config import load_settings
from helpers import running_app

pytestmark = pytest.mark.anyio


async def test_currency_setting_round_trips_and_is_validated(tmp_path):
    async with running_app(tmp_path) as (app, client):
        s = (await client.get("/api/v1/settings")).json()
        assert s["currency"] == "USD" and s["aud_per_usd"] > 1
        r = await client.put("/api/v1/settings", json={"currency": "AUD", "aud_per_usd": "1.6"})
        assert r.status_code == 200 and r.json()["currency"] == "AUD" and r.json()["aud_per_usd"] == 1.6
        assert app.state.wd.settings.daily_budget_usd == s["daily_budget_usd"]  # limits untouched
        assert (await client.put("/api/v1/settings", json={"currency": "EUR"})).status_code == 400
        assert (await client.put("/api/v1/settings", json={"aud_per_usd": 0})).status_code == 400


def test_currency_from_environment(tmp_path):
    s = load_settings(env={"HALTDOG_CURRENCY": "aud", "HALTDOG_AUD_PER_USD": "1.5"}, data_dir=tmp_path)
    assert s.currency == "AUD" and s.aud_per_usd == 1.5
