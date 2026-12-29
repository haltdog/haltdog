"""Panic and pauses reach agents that use their own model: they never pass the proxy, only the hook."""

from __future__ import annotations

import json

import httpx
import pytest
from helpers import running_app

from haltdog import hook

pytestmark = pytest.mark.anyio


def event(command="ls", session="s-1", **more):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": session,
            "tool_input": {"command": command}, **more}


BUDDY = {"transcript_path": "/home/a/.codebuddy/projects/x.jsonl"}


@pytest.fixture
def data(tmp_path, monkeypatch):
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    return tmp_path


def denied(out):
    return (out or {}).get("hookSpecificOutput", {}).get("permissionDecision") == "deny"


def app_at(path):
    return running_app(path, lambda r: httpx.Response(200, json={}))


async def test_panic_stops_every_command_and_resume_lets_them_go_on(data):
    async with app_at(data) as (_, client):
        assert hook.decide(event()) is None
        assert (await client.post("/api/v1/panic", json={"on": True})).status_code == 200
        out = hook.decide(event())
        assert denied(out)
        said = out["hookSpecificOutput"]["permissionDecisionReason"]
        assert "all agents are paused" in said and "Do not retry" in said and "http" in said
        assert denied(hook.decide(event(**BUDDY)))
        cursor = hook.decide({"cursor_version": "1", "hook_event_name": "beforeShellExecution", "command": "ls"})
        assert cursor["permission"] == "deny"
        windsurf = hook.decide({"agent_action_name": "pre_run_command", "tool_info": {"command_line": "ls"}})
        assert windsurf["exit"] == 2
        assert hook.decide(event(session=hook.TEST_SESSION)) is None  # the test signal still says that the hook works
        assert (await client.post("/api/v1/panic", json={"on": False})).status_code == 200
        assert hook.decide(event()) is None
        assert not (data / hook.PAUSED_FILE).exists()


async def test_panic_holds_in_watch_only_and_over_a_restart(data):
    async with app_at(data) as (_, client):
        await client.post("/api/v1/mode", json={"mode": "shadow"})
        await client.post("/api/v1/panic", json={"on": True})
        assert denied(hook.decide(event()))
    assert denied(hook.decide(event()))  # Haltdog stopped: still paused
    (data / hook.PAUSED_FILE).unlink()
    async with app_at(data) as (app, client):
        app.state.wd.write_hook_pause()
        assert denied(hook.decide(event()))
        await client.post("/api/v1/panic", json={"on": False})
        assert hook.decide(event()) is None


async def test_one_paused_agent_leaves_the_others_alone(data):
    async with app_at(data) as (app, _):
        wd = app.state.wd
        await wd.repo.upsert_actor("codebuddy-x", "CodeBuddy", tool="codebuddy")
        wd.actor_names["codebuddy-x"] = "CodeBuddy"
        await wd.pause_actor("codebuddy-x", "dashboard")
        assert denied(hook.decide(event(**BUDDY))) and hook.decide(event()) is None
        await wd.resume_actor("codebuddy-x", "dashboard")
        assert hook.decide(event(**BUDDY)) is None


async def test_an_agent_paused_on_another_computer_does_not_stop_this_one(data):
    async with app_at(data) as (app, _):
        wd = app.state.wd
        wd.machines["m2"] = {"key": "m2", "name": "other", "local": False, "status": "known"}
        await wd.repo.upsert_actor("cb2", "CodeBuddy", tool="codebuddy")
        wd.actor_names["cb2"], wd.actor_machine["cb2"] = "CodeBuddy", "m2"
        await wd.pause_actor("cb2", "dashboard")
        assert hook.decide(event(**BUDDY)) is None


async def test_a_paused_task_of_the_hook_stops_only_that_task(data):
    async with app_at(data) as (app, _):
        wd = app.state.wd
        await wd.repo.upsert_actor("hook-claude", "Claude Code", tool="claude")
        await wd.repo.upsert_session("hook-a_b", "hook-claude", started_ms=1, last_ms=1, source="hook")
        await wd.pause_session("hook-a_b", "dashboard")
        assert denied(hook.decide(event(session="a/b"))) and hook.decide(event(session="c")) is None
        await wd.resume_session("hook-a_b", "dashboard")
        assert hook.decide(event(session="a/b")) is None


@pytest.mark.parametrize("text", ["", "[]", "{", '{"all": null, "tools": [], "tasks": 3}', '{"tools": {"claude": ""}}'])
def test_a_damaged_file_never_stops_an_agent(data, text):
    (data / hook.PAUSED_FILE).write_text(text)
    assert hook.decide(event()) is None


def test_the_pause_comes_from_the_file_alone(data):
    (data / hook.PAUSED_FILE).write_text(json.dumps({"all": "panic button"}))
    assert denied(hook.decide(event()))
