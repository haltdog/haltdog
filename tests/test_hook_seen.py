"""The hook leaves a sign of life for agents whose model does not go through Haltdog, so they are not called idle."""

from __future__ import annotations

import json
import os
import time

import httpx
import pytest
from helpers import running_app

from haltdog import hook


def event(command="ls", session="s-1", name="Bash"):
    return {"hook_event_name": "PreToolUse", "tool_name": name, "session_id": session, "tool_input": {"command": command}}


@pytest.fixture
def data(tmp_path, monkeypatch):
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    return tmp_path


def test_an_allowed_call_leaves_its_time_and_never_the_command(data):
    before = int(time.time() * 1000)
    assert hook.decide(event("ls /very/secret/place", "abc")) is None
    row = hook.seen(data)["claude"]
    assert row["ms"] >= before and row["session"] == "abc" and row["name"] == "Bash"
    text = (data / hook.SEEN_DIR / "claude.json").read_text()
    assert "secret" not in text and set(json.loads(text)) == {"ms", "session", "name"}
    assert os.listdir(data / hook.SEEN_DIR) == ["claude.json"]  # no half-written file stays


def test_a_stopped_call_counts_too(data):
    assert hook.decide(event("rm -rf ~/")) is not None
    assert "claude" in hook.seen(data)


def test_each_tool_has_its_own(data):
    hook.decide(event())
    hook.decide(event(), source="mcp")
    assert set(hook.seen(data)) == {"claude", "mcp"}


def test_a_test_signal_is_not_work(data):
    hook.decide(event(session=hook.TEST_SESSION))
    assert hook.seen(data) == {}


def test_it_is_written_at_most_every_few_seconds(data):
    hook.decide(event(session="one"))
    hook.decide(event(session="two"))
    assert hook.seen(data)["claude"]["session"] == "one"
    f = data / hook.SEEN_DIR / "claude.json"
    old = time.time() - 60
    os.utime(f, (old, old))
    hook.decide(event(session="two"))
    assert hook.seen(data)["claude"]["session"] == "two"
    os.utime(f, (time.time() + 9_000,) * 2)  # a clock that was set back does not stop it for hours
    hook.decide(event(session="three"))
    assert hook.seen(data)["claude"]["session"] == "three"


def test_a_folder_it_cannot_write_never_stops_the_agent(tmp_path, monkeypatch):
    blocked = tmp_path / "file"
    blocked.write_text("x")
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(blocked))
    assert hook.decide(event()) is None
    assert hook.decide(event("rm -rf ~/")) is not None
    assert hook.seen(blocked) == {}


def test_broken_files_are_skipped(data):
    d = data / hook.SEEN_DIR
    d.mkdir()
    for name, text in {"a": "", "b": "[]", "c": '{"ms": "x"}', "d": '{"ms": 5}'}.items():
        (d / f"{name}.json").write_text(text)
    assert hook.seen(data) == {"d": {"ms": 5, "session": "", "name": ""}}


@pytest.mark.anyio
async def test_the_server_reads_it(data):
    async with running_app(data, lambda r: httpx.Response(200, json={})) as (app, _):
        wd = app.state.wd
        hook.decide(event(session="live"))
        assert wd.read_hook_seen()["claude"]["session"] == "live"
        assert wd.hook_seen["claude"]["ms"] <= time.time() * 1000
        (data / hook.SEEN_DIR / "codebuddy.json").write_text(json.dumps({"ms": int(time.time() * 1000) + 86_400_000}))
        assert "codebuddy" not in wd.read_hook_seen()  # a time in the future is no sign of anything
