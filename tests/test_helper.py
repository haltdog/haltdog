"""A computer that joined once needs nobody any more: its helper connects new agents, reports how many run there and
finds the hub at a new address, but only one that proves it is the same. And one click connects a computer over SSH."""

import asyncio
import json
import os
import socket
import subprocess
import threading
import time

import httpx
import pytest
import uvicorn

import haltdog.__main__ as cli
from haltdog import helper, join, network, running, service, sshjoin, wire
from haltdog.app import create_app
from haltdog.config import load_settings
from helpers import running_app

NOW = {"agents": 3, "tools": [{"name": "Claude Code", "count": 2}, {"name": "Ollama", "count": 1},
                              {"name": "Codex CLI", "count": 1}], "boxes": []}


def _from(app, ip):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 50000)), base_url="http://hd")


async def _join(app, ip="192.168.0.20", name="Mini"):
    async with _from(app, ip) as c:
        r = await c.post("/api/v1/join", json={"machine": name, "agents": [], "password": app.state.lan.password})
    return r.json()["key"]


# ---------------------------------------------------------------- the hub's side
@pytest.mark.anyio
async def test_a_joined_computer_says_what_runs_on_it(tmp_path):
    async with running_app(tmp_path, lan=True) as (app, local):
        key = await _join(app)
        body = {"key": key, "agents": 3, "tools": NOW["tools"], "connected": ["Claude Code"], "new": ["Codex CLI"],
                "version": "1"}
        async with _from(app, "192.168.0.20") as c:
            assert (await c.post("/api/v1/machines/report", json=body)).json() == {"ok": True}
        row = (await local.get("/api/v1/computers")).json()["work"][0]
        assert row["machine"] == "Mini" and row["through"] and row["said"]["agents"] == 3 and row["said"]["fresh"]
        assert key.split(".")[1] not in json.dumps(app.state.wd.helpers.rows)  # only its hash is kept
        audit = await app.state.wd.repo.list_audit(limit=20)
        assert "agent_connected" in str(audit)
        async with _from(app, "192.168.0.44") as c:  # the router gave it another address
            await c.post("/api/v1/machines/report", json=body)
        rows = (await local.get("/api/v1/computers")).json()["work"]
        assert [r["ip"] for r in rows] == ["192.168.0.44"]
        async with _from(app, "192.168.0.44") as c:
            await c.post("/api/v1/machines/report", json={"key": key, "gone": True})
            assert (await c.post("/api/v1/machines/report", json=body)).status_code == 401
        assert app.state.wd.helpers.rows == {}


@pytest.mark.anyio
async def test_what_it_said_survives_a_restart(tmp_path):
    async with running_app(tmp_path, lan=True) as (app, _):
        key = await _join(app)
        async with _from(app, "192.168.0.20") as c:
            await c.post("/api/v1/machines/report", json={"key": key, "agents": 2})
    async with running_app(tmp_path, lan=True) as (app, local):
        assert (await local.get("/api/v1/computers")).json()["work"][0]["said"]["agents"] == 2
        assert app.state.wd.helpers.find(key)


@pytest.mark.anyio
async def test_a_wrong_key_a_blocked_computer_and_odd_reports_are_refused(tmp_path):
    async with running_app(tmp_path, lan=True) as (app, local):
        key = await _join(app)
        async with _from(app, "192.168.0.20") as c:
            async def say(**kw):
                return (await c.post("/api/v1/machines/report", json={"key": key, **kw})).status_code
            for bad in ("", "x", "x.y", key.split(".")[0] + ".", key + "x", "." + key.split(".")[1]):
                assert await say(key=bad) == 401, bad
            assert await say(agents=-1) == 422 and await say(tools=[{"name": "x" * 500, "count": 1}]) == 422
            assert await say(tools=[{"name": "x", "count": 1}] * 1000) == 422
            assert await say(agents=1, tools=[{"name": "<img>\u202e", "count": 1}]) == 200
            assert "\u202e" not in json.dumps(app.state.wd.helpers.rows, ensure_ascii=False)
            assert (await c.get("/api/v1/computers")).status_code == 401  # the key opens nothing else
            await local.put("/api/v1/machines/192.168.0.20", json={"status": "blocked"})
            assert await say(agents=1) == 403


@pytest.mark.anyio
async def test_joining_on_the_hub_itself_gives_no_key_and_joining_again_ends_the_old_one(tmp_path):
    async with running_app(tmp_path, lan=True) as (app, local):
        assert "key" not in (await local.post("/api/v1/join", json={"machine": "here"})).json()
        first, second = await _join(app), await _join(app)
        assert app.state.wd.helpers.find(first) is None and app.state.wd.helpers.find(second)


@pytest.mark.anyio
async def test_the_hub_proves_itself_only_for_its_own_address(tmp_path, monkeypatch):
    monkeypatch.setattr("haltdog.api.lan_addresses", lambda: ["192.168.0.33"])
    async with running_app(tmp_path, lan=True) as (app, _):
        kid, secret = (await _join(app)).split(".")
        ask = {"id": kid, "nonce": "n" * 32, "host": "192.168.0.33"}
        async with _from(app, "192.168.0.20") as c:
            got = (await c.post("/api/v1/machines/prove", json=ask)).json()["proof"]
            assert got == helper.proof(helper._hash(secret), "n" * 32, "192.168.0.33")
            for wrong in ({"host": "192.168.0.66"}, {"id": "nobody"}):
                assert (await c.post("/api/v1/machines/prove", json={**ask, **wrong})).status_code == 404


# ---------------------------------------------------------------- the joined computer's side, against a real hub
@pytest.fixture
def hub(tmp_path, monkeypatch):
    """A Haltdog that listens on 127.0.0.1 and takes this computer for another one."""
    monkeypatch.setattr("haltdog.api.lan_addresses", lambda: ["127.0.0.1"])
    monkeypatch.setattr("haltdog.api.is_this_computer", lambda host: False)
    monkeypatch.setattr("haltdog.app.is_this_computer", lambda host: False)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    app = create_app(load_settings(env={}, data_dir=tmp_path / "hub", telegram_poll=False, lan=True, port=port,
                                   find_computers=False))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    end = time.monotonic() + 20
    while not server.started and time.monotonic() < end:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}", app
    server.should_exit = True
    t.join(20)


@pytest.fixture
def mini(tmp_path, monkeypatch):
    """The other computer: its home folder, with nothing there yet."""
    home = tmp_path / "mini"
    home.mkdir()
    for _, var in wire.FOLDERS.values():
        if var:
            monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(running, "running", lambda: NOW)
    monkeypatch.setattr(running, "folders", lambda v: {})
    monkeypatch.setattr(wire, "temporary_install", lambda: False)
    monkeypatch.setattr("haltdog.selfcheck._runnable", lambda command: True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(home / ".haltdog"))
    monkeypatch.setattr(join, "machine_name", lambda: "Mini")
    return home


@pytest.mark.real_signal
def test_join_once_then_everything_goes_by_itself(hub, mini, monkeypatch, capsys):
    url, app = hub
    installed = []
    monkeypatch.setattr(service, "install", lambda *a, **k: installed.append(k) or "Starts when you log in.")
    cli.main(["join", url, "--password", app.state.lan.password])
    said = capsys.readouterr().out
    assert installed == [{"helper": True}] and "From now on this works by itself" in said
    data = mini / ".haltdog"
    assert helper.joined(data)["hub"] == url
    if os.name != "nt":
        assert (data / helper.FILE).stat().st_mode & 0o077 == 0 and data.stat().st_mode & 0o077 == 0
    # an agent installed days later
    (mini / ".codex").mkdir()
    (mini / ".codex" / "config.toml").write_text('model = "gpt-5.2"\n')
    h = helper.Helper(data, mini)
    assert h.once() == "told"
    assert url in (mini / ".codex" / "config.toml").read_text()
    row = next(iter(app.state.wd.helpers.rows.values()))
    assert row["agents"] == 3 and row["connected"] == ["Codex CLI"] and row["name"] == "Mini"
    # taken out by the person: it stays out
    (mini / ".codex" / "config.toml").write_text('model = "gpt-5.2"\n')
    h.once()
    assert url not in (mini / ".codex" / "config.toml").read_text()
    monkeypatch.setattr(service, "installed", lambda home, helper=False: True)
    gone = []
    monkeypatch.setattr(service, "uninstall", lambda home, helper=False: gone.append(helper) or "")
    cli.main(["join", "--undo"])
    assert gone == [True] and helper.joined(data) == {} and app.state.wd.helpers.rows == {}


@pytest.mark.real_signal
def test_the_hub_at_a_new_address_is_found_and_only_the_real_one(hub, mini, monkeypatch):
    url, app = hub
    key = join.register(url, "Mini", [], password=app.state.lan.password)["key"]
    data, old = mini / ".haltdog", "http://127.0.0.1:9"
    (mini / ".codex").mkdir()
    (mini / ".codex" / "config.toml").write_text('model = "gpt-5.2"\n')
    second = mini / "codex-b"
    second.mkdir()
    (second / "config.toml").write_text('model = "gpt-5.2"\n')
    w = wire.Wiring(mini, data, old, machine="Mini")
    w.run(["codex"])
    wire.Wiring(mini, data, old, machine="Mini").connect_folder("codex", second)
    helper.remember(data, old, "Mini", key)
    monkeypatch.setattr(join, "find", lambda port: [(url, {})])
    h = helper.Helper(data, mini)
    assert h.once() == "no hub"  # it may only be restarting
    real = helper.is_hub
    monkeypatch.setattr(helper, "is_hub", lambda u, k: real(u, key.split(".")[0] + ".wrong") if u == url else False)
    assert h.once() == "no hub" and old in (mini / ".codex" / "config.toml").read_text()
    assert h.once() == "no hub"  # and it is not searched for every ten minutes
    monkeypatch.setattr(helper, "is_hub", real)
    h.searched = float("-inf")
    assert h.once() == "moved"
    for f in (mini / ".codex", second):
        assert url in (f / "config.toml").read_text() and old not in (f / "config.toml").read_text()
    assert helper.joined(data)["hub"] == url
    wire.undo(data)
    assert (mini / ".codex" / "config.toml").read_text() == (second / "config.toml").read_text() == 'model = "gpt-5.2"\n'


def test_a_haltdog_of_its_own_ends_the_helper(mini, monkeypatch):
    """Two of them would each pull new agents their way."""
    helper.remember(mini / ".haltdog", "http://127.0.0.1:9", "Mini", "")
    gone = []
    monkeypatch.setattr(service, "installed", lambda home, helper=False: helper)
    monkeypatch.setattr(service, "uninstall", lambda home, helper=False: gone.append(helper) or "")
    monkeypatch.setattr(service, "install", lambda *a, **k: "Starts when you log in.")
    monkeypatch.setattr(cli, "_answers", lambda *a, **k: True)
    cli.main(["setup", "--no-open"])
    assert gone == [True] and helper.joined(mini / ".haltdog") == {}


def test_nothing_is_pointed_at_a_hub_that_does_not_answer(mini):
    (mini / ".codex").mkdir()
    helper.remember(mini / ".haltdog", "http://127.0.0.1:9", "Mini", "")
    assert helper.Helper(mini / ".haltdog", mini).once() == "no hub"
    assert list((mini / ".codex").iterdir()) == []


@pytest.mark.parametrize("platform", ["macos", "linux", "windows"])
def test_the_helper_has_an_entry_of_its_own(tmp_path, platform):
    ran = []

    def run(cmd):
        ran.append(" ".join(cmd))
        return (1 if "print" in cmd else 0), ""

    said = service.install(tmp_path, tmp_path / "d", [], run=run, platform=platform, sleep=lambda s: None, helper=True)
    assert said.startswith("Starts")
    files = "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file())
    assert "helper" in files + " ".join(ran) and "<string>run</string>" not in files and " run" not in files
    if platform != "windows":
        assert service.installed(tmp_path, platform=platform, helper=True)
        assert not service.installed(tmp_path, platform=platform)
    service.uninstall(tmp_path, run=run, platform=platform, helper=True)
    assert not [p for p in tmp_path.rglob("*") if p.is_file()]


# ---------------------------------------------------------------- one click, over SSH
def _ssh(answer, config=None):
    asked = []

    def run(cmd, text):
        if "-G" in cmd:
            return 0, f"user luke\nhostname {(config or {}).get(cmd[-1], cmd[-1])}\n"
        asked.append((cmd, text))
        return answer
    return run, asked


def test_ssh_uses_only_what_is_there_and_hides_the_code(tmp_path):
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "config").write_text("Host imac *.lan\n  HostName 192.168.0.50\nHost prod -oProxyCommand=x\n  HostName 1.2.3.4\n")
    run, asked = _ssh((0, "x\n  imac joined Haltdog at http://192.168.0.33:8787.\n"), {"imac": "192.168.0.50", "prod": "1.2.3.4"})
    assert sshjoin.connect("192.168.0.50", "prod", False, "http://192.168.0.33:8787", "HD-AAAA", tmp_path, run) == (True, "")
    cmd, text = asked[0]
    assert cmd[-3:] == ["imac", "sh", "-s"] and "BatchMode=yes" in cmd and "StrictHostKeyChecking=yes" in cmd
    assert "HD-AAAA" not in " ".join(cmd) and "join http://192.168.0.33:8787 --invite HD-AAAA" in text
    assert sshjoin.names_for("192.168.0.50", "prod", tmp_path, run) == ["imac", "192.168.0.50", "prod.local"]
    assert sshjoin.names_for("192.168.0.50", "-oProxyCommand=x", tmp_path, run) == ["imac", "192.168.0.50"]


@pytest.mark.parametrize(("code", "said", "why"), [
    (255, "Host key verification failed.", "never logged in there"), (255, "Permission denied (publickey).", "No password was tried"),
    (255, "connect to host x port 22: Operation timed out", "asleep"), (3, "haltdog-needs-npx", "Node.js"),
    (1, "npm ERR! HD-AAAA", "stopped before the end")])
def test_what_went_wrong_is_said_in_words(tmp_path, code, said, why):
    run, asked = _ssh((code, said))
    ok, words = sshjoin.connect("192.168.0.50", "", False, "http://h", "HD-AAAA", tmp_path, run)
    assert not ok and why in words and "HD-AAAA" not in words
    assert len(asked) == 1


def test_the_name_that_answered_says_what_is_wrong(tmp_path):
    answers = iter([(255, "Host key verification failed."), (255, "Connection refused"), (255, "Could not resolve hostname")])
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "config").write_text("Host imac\n")

    def run(cmd, text):
        return (0, "hostname 192.168.0.50\n") if "-G" in cmd else next(answers)
    ok, words = sshjoin.connect("192.168.0.50", "imac", False, "http://h", "HD-AAAA", tmp_path, run)
    assert not ok and "never logged in there" in words


def test_the_windows_script_is_one_line():
    """PowerShell runs what comes over standard input line by line: an "elseif" on a line of its own is an error there
    (seen with PowerShell 7.4), and npx would read the lines after it."""
    text = sshjoin.script(True, "http://h:1", "HD-A")
    assert text.count("\n") == 1 and text.endswith("exit $LASTEXITCODE\n")


def test_the_script_runs_in_a_real_shell(tmp_path):
    """With a stand-in npx: the line that joins is the one a person would type."""
    npx = tmp_path / "npx"
    npx.write_text('#!/bin/sh\necho "args: $*"\n')
    npx.chmod(0o755)
    if os.name == "nt":
        pytest.skip("a shell script")
    p = subprocess.run(["sh", "-s"], input=sshjoin.script(False, "http://h:1", "HD-A"), capture_output=True, text=True,
                       env={"PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": str(tmp_path)})
    assert p.stdout.startswith("args: -y haltdog@") and p.stdout.strip().endswith("join http://h:1 --invite HD-A")


@pytest.mark.anyio
async def test_one_click_connects_one_computer(tmp_path, monkeypatch):
    monkeypatch.setattr(network, "lan_addresses", lambda: ["10.0.0.5", "192.168.0.33"])
    monkeypatch.setattr(network, "address_towards", lambda ip: "192.168.0.33")
    device = {"ip": "192.168.0.50", "mac": "", "host": "imac", "name": "iMac", "kind": "computer", "system": "macOS",
              "model": "", "tools": [], "what": "", "answered": True, "ssh": True}
    async with running_app(tmp_path, lan=True) as (app, local):
        f = app.state.wd.finder
        f.scan = lambda port, skip: {"devices": [device, {**device, "ip": "192.168.0.51", "host": "b", "name": "B", "ssh": False}],
                                     "blocked": False, "networks": []}
        await local.post("/api/v1/computers/look")
        got, go = [], threading.Event()

        def over_ssh(ip, name, windows, url, code, home):
            got.append((ip, windows, url, code))
            go.wait(10)
            return False, "It took too long."

        f.join_over_ssh = over_ssh
        async with _from(app, "192.168.0.20") as c:  # nobody else may ask for it
            assert (await c.post("/api/v1/computers/imac/connect", json={})).status_code == 401
        assert (await local.post("/api/v1/computers/b/connect", json={})).status_code == 404
        assert (await local.post("/api/v1/computers/imac/connect", json={})).status_code == 200
        assert (await local.post("/api/v1/computers/imac/connect", json={})).status_code == 409
        go.set()
        await asyncio.gather(*f._connects)
        assert got[0][:3] == ("192.168.0.50", False, f"http://192.168.0.33:{app.state.wd.settings.port}")
        row = next(r for r in (await local.get("/api/v1/computers")).json()["work"] if r["key"] == "imac")
        assert (row["connecting"]["state"], row["connecting"]["why"]) == ("failed", "It took too long.")
        app.state.wd.join_machine("192.168.0.50", "iMac", [])  # the line broke off, but it had joined
        row = next(r for r in (await local.get("/api/v1/computers")).json()["work"] if r["key"] == "imac")
        assert row["through"] and row["connecting"] is None
        assert app.state.invites.list()[0]["state"] == "withdrawn"


# ---------------------------------------------------------------- tried between two real networks
def test_a_computer_with_a_haltdog_of_its_own_is_left_alone(mini, monkeypatch, capsys):
    """Moved over, its agents lost its own budgets and pauses, and `join --undo` left them with no Haltdog at all."""
    from haltdog import selfcheck

    (mini / ".codex").mkdir()
    wire.Wiring(mini, mini / ".haltdog", "http://127.0.0.1:8787").run(["codex"])
    before = (mini / ".codex" / "config.toml").read_text()
    monkeypatch.setattr(service, "installed", lambda home, **k: False)
    monkeypatch.setattr("haltdog.join.register", lambda *a, **k: pytest.fail("the invite is not used up"))
    with pytest.raises(SystemExit) as stop:
        cli.main(["join", "http://192.168.0.33:8787", "--invite", "HD-A"])
    assert "of its own" in str(stop.value) and (mini / ".codex" / "config.toml").read_text() == before
    assert list(selfcheck._manifest(mini / ".haltdog")) == ["Codex CLI"]
    assert "setup --undo" in sshjoin.why(1, str(stop.value))


@pytest.mark.parametrize(("code", "said", "want"), [
    (255, "installing\nConnection to 192.168.77.3 closed by remote host.", "broke off"),
    (255, "client_loop: send disconnect: Broken pipe", "broke off"), (1, "npm error", "stopped before the end"),
    (255, "mini@192.168.77.3: Permission denied (publickey,password).", "No password was tried")])
def test_why_a_connection_ended(code, said, want):
    assert want in sshjoin.why(code, said)


def test_doctor_on_a_joined_computer_looks_at_the_other_one(mini, monkeypatch):
    from haltdog import doctor

    helper.remember(mini / ".haltdog", "http://192.168.0.33:8787", "Mini", "a.b")
    monkeypatch.setattr(doctor, "_service_installed", lambda: False)
    monkeypatch.setattr(doctor, "_probe", lambda host, port: None)
    settings = type("S", (), {"host": "127.0.0.1", "port": 8787, "data_dir": mini / ".haltdog"})
    for answer, level in (({"version": "1"}, doctor.OK), (None, doctor.FAIL)):
        monkeypatch.setattr("haltdog.join.probe", lambda url, timeout: answer)
        got = doctor._server(settings, {})
        assert [c.status for c in got] == [level] and "192.168.0.33" in got[0].detail


@pytest.mark.anyio
async def test_a_computer_that_left_is_not_shown_as_protected(tmp_path):
    async with running_app(tmp_path, lan=True) as (app, local):
        f = app.state.wd.finder
        device = {"ip": "192.168.0.20", "mac": "", "host": "mini", "name": "Mini", "kind": "computer", "system": "Linux",
                  "model": "", "tools": [], "what": "", "answered": True, "ssh": True}
        f.scan = lambda port, skip: {"devices": [device], "blocked": False, "networks": []}
        await local.post("/api/v1/computers/look")

        async def through():
            return [r["through"] for r in (await local.get("/api/v1/computers")).json()["work"]]

        key = await _join(app)
        assert await through() == [True]
        async with _from(app, "192.168.0.20") as c:
            assert (await c.post("/api/v1/machines/report", json={"key": key, "gone": True})).status_code == 200
        assert await through() == [False]
        await asyncio.sleep(0.01)
        await _join(app)
        assert await through() == [True]
