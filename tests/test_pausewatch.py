"""Panic on the hub holds back agents with a model of their own on the computers that joined it."""

import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn

from haltdog import helper, hook, pausewatch
from haltdog.app import create_app
from haltdog.config import load_settings
from helpers import running_app

PATH = pausewatch.PATH


def _from(app, ip):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 50000)), base_url="http://hd")


async def _join(app, ip="192.168.0.20", name="Mini"):
    async with _from(app, ip) as c:
        r = await c.post("/api/v1/join", json={"machine": name, "agents": [], "password": app.state.lan.password})
    return r.json()["key"]


def _event(**more):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s", "tool_input": {"command": "ls"}, **more}


@pytest.mark.anyio
async def test_the_answer_is_signed_for_this_question_and_address(tmp_path):
    async with running_app(tmp_path, lan=True) as (app, local):
        key = await _join(app)
        kid, _, secret = key.partition(".")
        ask = {"id": kid, "nonce": "n" * 32, "host": "hd"}
        async with _from(app, "192.168.0.20") as c:
            r = (await c.post(PATH, json=ask)).json()
            assert json.loads(r["state"]) == {"all": None, "tools": {}}
            assert r["proof"] == pausewatch.signed(helper._hash(secret), "n" * 32, "hd", r["state"])
            await local.post("/api/v1/panic", json={"on": True})
            assert json.loads((await c.post(PATH, json=ask)).json()["state"])["all"] == "panic button"
            assert (await c.post(PATH, json={**ask, "id": "0" * 16})).status_code == 404
            assert (await c.post(PATH, json={**ask, "host": "192.168.0.66"})).status_code == 404  # not our address


@pytest.mark.anyio
async def test_a_paused_agent_is_held_on_its_own_computer_only(tmp_path):
    async with running_app(tmp_path, lan=True) as (app, _):
        wd = app.state.wd
        keys = {n: await _join(app, ip, n) for n, ip in (("Mini", "192.168.0.20"), ("Other", "192.168.0.21"))}
        mini = next(k for k, m in wd.machines.items() if m["name"] == "Mini")
        await wd.repo.upsert_actor("cb", "CodeBuddy", tool="codebuddy")
        wd.actor_names["cb"], wd.actor_machine["cb"] = "CodeBuddy", mini
        await wd.pause_actor("cb", "dashboard")
        got = {n: json.loads(pausewatch.answer(wd, k.split(".")[0], "n", "x", ["x"])["state"])["tools"] for n, k in keys.items()}
        assert set(got["Mini"]) == {"codebuddy"} and got["Other"] == {} and wd.hook_pause()["tools"] == {}


@pytest.mark.anyio
async def test_the_dashboard_names_the_computers_a_pause_does_not_reach(tmp_path):
    async with running_app(tmp_path, lan=True) as (app, local):
        wd = app.state.wd
        new = (await _join(app, "192.168.0.20", "Mini")).split(".")[0]
        await _join(app, "192.168.0.21", "Old one")
        off = (await _join(app, "192.168.0.22", "Off since last week")).split(".")[0]
        wd.helpers.rows[off]["at_ms"] = int((time.time() - 7 * 86_400) * 1000)
        assert (await local.get("/api/v1/overview")).json()["pause_misses"] == []  # nothing is paused
        await local.post("/api/v1/panic", json={"on": True})
        pausewatch.answer(wd, new, "n", "x", ["x"])
        assert (await local.get("/api/v1/overview")).json()["pause_misses"] == ["Old one"]
        wd.helpers.asked[new] -= pausewatch.REACHED_S + 1
        assert (await local.get("/api/v1/overview")).json()["pause_misses"] == ["Mini", "Old one"]


@pytest.fixture
def there(tmp_path, monkeypatch):
    """The computer that joined."""
    d = tmp_path / "there"
    helper.remember(d, "http://192.168.0.5:8787", "Mini", "kid.secret")
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(d))
    return d


def _hub(monkeypatch, state, *, secret="secret", host="192.168.0.5", nonce=None):
    text = state if isinstance(state, str) else json.dumps(state)
    monkeypatch.setattr(helper, "_post", lambda url, body, timeout=5.0: {"state": text, "proof": pausewatch.signed(
        helper._hash(secret), nonce or body["nonce"], host, text)})


def test_panic_there_and_resume(there, monkeypatch):
    _hub(monkeypatch, {"all": "panic button", "tools": {}})
    assert pausewatch.ask(there) == pausewatch.EVERY_S
    said = hook.decide(_event())["hookSpecificOutput"]
    assert said["permissionDecision"] == "deny" and "http://192.168.0.5:8787" in said["permissionDecisionReason"]
    _hub(monkeypatch, {"all": None, "tools": {}})
    pausewatch.ask(there)
    assert hook.decide(_event()) is None and not (there / hook.PAUSED_FILE).exists()


@pytest.mark.parametrize("fake", [{"secret": "guess"}, {"host": "192.168.0.66"}, {"nonce": "an older question"}])
def test_nobody_else_can_pause_or_resume(there, monkeypatch, fake):
    _hub(monkeypatch, {"all": "x"}, **fake)
    pausewatch.ask(there)
    assert hook.decide(_event()) is None
    _hub(monkeypatch, {"all": "panic button"})
    pausewatch.ask(there)
    _hub(monkeypatch, {"all": None}, **fake)
    pausewatch.ask(there)
    assert hook.decide(_event()) is not None


def test_a_hub_that_is_off_changes_nothing(there, monkeypatch):
    _hub(monkeypatch, {"all": "panic button"})
    pausewatch.ask(there)

    def off(*a, **k):
        raise OSError("no route")
    monkeypatch.setattr(helper, "_post", off)
    assert pausewatch.ask(there) == pausewatch.EVERY_S
    assert hook.decide(_event()) is not None
    helper.leave(there)  # `join --undo`: nothing of the hub's holds here any more
    assert hook.decide(_event()) is None


@pytest.mark.parametrize("state", ["", "[]", "null", "{", "3"])
def test_an_odd_answer_is_no_pause(there, monkeypatch, state):
    _hub(monkeypatch, state)
    pausewatch.ask(there)
    assert hook.decide(_event()) is None


def test_with_a_real_hub_over_http(tmp_path, monkeypatch):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    settings = load_settings(data_dir=str(tmp_path / "hub"), port=port)
    app = create_app(settings)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(.05)
    there = tmp_path / "there"
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(there))
    app.state.wd.helpers.rows["k1"] = {"hash": helper._hash("s1"), "ip": "10.0.0.9", "name": "Mini", "agents": 0, "tools": [],
                                       "connected": [], "at_ms": 0, "version": ""}
    helper.remember(there, f"http://127.0.0.1:{port}", "Mini", "k1.s1")
    monkeypatch.setattr(pausewatch, "EVERY_S", .1)
    token = (tmp_path / "hub" / "api-token").read_text().strip()

    def panic(on):
        r = httpx.post(f"http://127.0.0.1:{port}/api/v1/panic", json={"on": on}, headers={"x-haltdog-token": token}, trust_env=False)
        assert r.status_code == 200

    def held(want):
        end = time.time() + 10
        while time.time() < end:
            if (hook.decide(_event()) is not None) == want:
                return True
            time.sleep(.05)
        return False
    pausewatch.watch(there)
    try:
        assert held(False)
        panic(True)
        assert held(True)
        panic(False)
        assert held(False)
    finally:
        server.should_exit = True
