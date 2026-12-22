"""Numbers and addresses a person sets are checked: a bad value is a 400, never a 500 or a rule that
quietly stops working (a NaN or negative budget) or fires on every call (loop_repeat 0, a step cap of 0)."""

import pytest

from helpers import running_app

pytestmark = pytest.mark.anyio

BAD_SETTINGS = [
    {"loop_repeat": "abc"}, {"loop_repeat": 0}, {"loop_repeat": -1}, {"loop_repeat": 2.5},
    {"daily_budget_usd": "x"}, {"daily_budget_usd": -5}, {"daily_budget_usd": "nan"}, {"daily_budget_usd": "inf"},
    {"daily_budget_usd": True}, {"max_steps_per_session": 0}, {"burst_cost_usd": 0}, {"drift_steps": 1},
    {"spend_per_minute_usd": None}, {"retention_days": "1e9"}, {"record_level": 3}, {"aud_per_usd": 0},
    {"approval_wait_s": 100000}, {"public_url": "javascript:alert(1)"}, {"webhook_url": "file:///etc/passwd"},
    {"webhook_url": "https://"}, {"project_budgets": {"acme": "lots"}}, {"project_budgets": {"acme": -1}},
    {"project_budgets": ["acme"]},
]


@pytest.mark.parametrize("body", BAD_SETTINGS, ids=lambda b: repr(b)[:50])
async def test_bad_settings_are_refused_with_a_reason(tmp_path, body):
    async with running_app(tmp_path) as (app, client):
        before = (await client.get("/api/v1/settings")).json()
        r = await client.put("/api/v1/settings", json=body)
        assert r.status_code == 400 and r.json()["detail"]
        after = (await client.get("/api/v1/settings")).json()
        assert {k: after[k] for k in body if k in after} == {k: before[k] for k in body if k in before}


async def test_form_strings_become_numbers(tmp_path):
    async with running_app(tmp_path) as (app, client):
        r = await client.put("/api/v1/settings", json={
            "daily_budget_usd": "12.5", "loop_repeat": "4", "max_steps_per_session": "500", "retention_days": "30",
            "public_url": " https://hd.example.com ", "webhook_url": "", "project_budgets": {"acme": "3"}})
        assert r.status_code == 200
        s = r.json()
        assert s["daily_budget_usd"] == 12.5 and s["loop_repeat"] == 4 and s["max_steps_per_session"] == 500
        assert s["retention_days"] == 30 and s["public_url"] == "https://hd.example.com"
        assert s["project_budgets"] == {"acme": 3.0}
        assert app.state.wd.settings.loop_repeat == 4


async def test_agent_and_project_limits(tmp_path):
    async with running_app(tmp_path) as (app, client):
        await app.state.wd.repo.upsert_actor("a1", "bot")
        for bad in ({"loop_repeat": 0}, {"daily_budget_usd": -1}, {"max_steps_per_session": 0},
                    {"spend_per_minute_usd": 1e12}):
            r = await client.put("/api/v1/agents/a1/config", json=bad)
            assert r.status_code == 400, bad
        r = await client.put("/api/v1/agents/a1/config", json={"loop_repeat": 5, "daily_budget_usd": 0})
        assert r.status_code == 200 and r.json()["config"] == {"loop_repeat": 5, "daily_budget_usd": 0.0}
        assert (await client.put("/api/v1/projects/acme", json={"daily_budget_usd": -2})).status_code == 400
        assert (await client.put("/api/v1/projects/acme", json={"daily_budget_usd": 7})).status_code == 200


def test_config_file_and_environment_are_checked_too(tmp_path):
    from haltdog.config import load_settings

    assert load_settings(env={"HALTDOG_LOOP_REPEAT": "5"}, data_dir=tmp_path).loop_repeat == 5
    for env in ({"HALTDOG_LOOP_REPEAT": "0"}, {"HALTDOG_DAILY_BUDGET_USD": "nan"},
                {"HALTDOG_PROJECT_BUDGETS": '{"acme": -1}'}):
        with pytest.raises(ValueError, match="must be"):
            load_settings(env=env, data_dir=tmp_path)
    (tmp_path / "haltdog.yaml").write_text("max_steps_per_session: 0\n")
    with pytest.raises(ValueError, match="Max model calls per task"):
        load_settings(env={"HALTDOG_DATA_DIR": str(tmp_path)})


async def test_a_bad_value_saved_by_an_older_version_is_ignored(tmp_path):
    async with running_app(tmp_path) as (app, client):
        await app.state.wd.repo.set_settings({"loop_repeat": 0, "daily_budget_usd": 9})
    async with running_app(tmp_path) as (app, client):
        s = app.state.wd.settings
        assert s.loop_repeat == 3 and s.daily_budget_usd == 9  # the bad one keeps its default, the good one loads
