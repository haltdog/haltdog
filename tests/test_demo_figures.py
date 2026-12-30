"""The built-in demo is what a new person sees first: its figures agree everywhere, it can be run again, and nothing of it
is told to others as real."""

import subprocess
import sys

import pytest

from haltdog.core import PauseInfo
from haltdog.report.card import _brief, _vis, incident_card_svg
from haltdog.report.words import say
from haltdog.rules.engine import RULES
from helpers import Upstream, running_app

pytestmark = pytest.mark.anyio


async def _play(app, scenario):
    demo = app.state.demo
    demo.start(scenario, seconds=3, step_delay=0.02)
    return await demo.task


@pytest.mark.parametrize("scenario", ["danger", "loop"])
async def test_the_result_says_what_the_task_page_says(tmp_path, scenario):
    async with running_app(tmp_path, Upstream(lambda r: None), mode="enforce", demo=True) as (app, client):
        s = await _play(app, scenario)
        task = (await client.get(f"/api/v1/sessions/{s['session_id']}")).json()["session"]
        assert s["right"]["steps"] == task["steps"]
        assert s["right"]["cost"] == round(task["cost_usd"], 2) > 0
        last = (await client.get("/api/v1/demo/last")).json()
        assert last["log"][0]["kind"] == "reset" and last["log"][-1]["kind"] == "summary"  # a reload plays it again


async def test_run_again_works_every_time(tmp_path):
    async with running_app(tmp_path, Upstream(lambda r: None), mode="enforce", demo=True) as (app, _):
        for _ in range(4):
            s = await _play(app, "danger")
            assert s["right"]["outcome"] == "blocked" and s["right"]["rule_id"] == "X04" and s["right"]["steps"] == 2


async def test_the_loop_plays_the_same_every_time(tmp_path):
    """From the third run in 10 minutes the same failing test "in several tasks" paused the demo's agent: $0.00, 0 calls."""
    async with running_app(tmp_path, Upstream(lambda r: None), mode="enforce", demo=True) as (app, _):
        seen = set()
        for _ in range(5):
            r = (await _play(app, "loop"))["right"]
            seen.add((r["outcome"], r["rule_id"], r["steps"], r["cost"]))
        assert len(seen) == 1 and seen.pop()[:2] == ("killed", "W03")
        assert not app.state.wd.paused_actors


async def test_an_agent_the_demo_left_paused_does_not_hold_it_up(tmp_path):
    async with running_app(tmp_path, Upstream(lambda r: None), mode="enforce", demo=True) as (app, client):
        app.state.wd.paused_actors["demo-coder"] = PauseInfo("stopped 3 times within an hour", "rule", "W03", 0)
        assert (await _play(app, "loop"))["right"]["steps"] > 0
        await client.post("/api/v1/panic", json={"on": True})  # a person's stop holds the demo too, and it says so plainly
        r = (await _play(app, "loop"))["right"]
        assert r["outcome"] == "refused" and r["steps"] == 0 and "http" not in r["text"]


async def test_a_card_says_that_it_was_a_demo_and_the_week_leaves_it_out(tmp_path):
    async with running_app(tmp_path, Upstream(lambda r: None), mode="enforce", demo=True) as (app, client):
        s = await _play(app, "loop")
        sig = s["right"]["signal_id"]
        assert "Simulated demo" in (await client.get(f"/api/v1/reports/incident/{sig}.svg")).text
        assert "模擬示範" in (await client.get(f"/api/v1/reports/incident/{sig}.svg?lang=zh-Hant&size=tall")).text
        assert (await client.get(f"/api/v1/reports/incident/{sig}/post")).json()["text"].startswith("Simulated demo: ")
        week = (await client.get("/api/v1/reports/summary")).json()
        assert (week["stops"], week["cost_usd"], week["saved_usd"], week["requests"]) == (0, 0, 0, 0)


def test_a_real_stop_is_not_called_a_demo():
    svg = incident_card_svg({"label": "stuck_in_loop", "rule_id": "W03", "disposition": "paused", "created_ms": 0},
                            {"provider": "anthropic", "cost_usd": 1.0, "steps": 3}, None)
    assert "demo" not in svg.lower()


@pytest.mark.parametrize("lang", ["en", "zh-Hant", "zh-Hans"])
def test_a_description_never_ends_inside_a_bracket(lang):
    for rule in RULES.values():
        text = _brief(say(rule["desc"], lang), 120)
        assert text and _vis(text) <= 124 and not set("()（）") & set(text), text


@pytest.mark.parametrize("scenario,ends", [("loop", "saved in this simulation"), ("danger", "The home directory survived."),
                                           ("healthy", "finished, nothing to stop")])
def test_the_terminal_demo_ends_with_whole_sentences(scenario, ends):
    out = subprocess.run([sys.executable, "-m", "haltdog", "demo", scenario, "--seconds", "8" if scenario == "loop" else "2"],
                         capture_output=True, text=True, encoding="utf-8", timeout=90).stdout
    assert ends in out and "None" not in out
    if scenario == "loop":
        assert "with the same result." in " ".join(out.split())
