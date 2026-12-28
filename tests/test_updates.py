"""`haltdog update` and Settings > Updates: only when asked, only newer released versions, and never a version that
does not start."""

import json

import pytest
from helpers import running_app

from haltdog import __main__ as cli
from haltdog import __version__, service, updates

pytestmark = pytest.mark.anyio

PY = "/env/bin/python"


def _index(*versions, yanked=()):
    return json.dumps({"releases": {v: [{"yanked": v in yanked}] for v in versions} | {"9.9.9": []}}).encode()


class Env:
    """A Python environment: what is installed, which versions can be installed, and which of them load."""

    def __init__(self, installed="0.3.3", available=("0.3.3", "0.3.4"), broken=(), no_pip=False):
        self.installed, self.available, self.broken, self.no_pip = installed, set(available), set(broken), no_pip
        self.cmds = []

    def run(self, cmd):
        self.cmds.append(cmd)
        if "ensurepip" in cmd:
            self.no_pip = False
            return 0, ""
        if "install" in cmd:
            if self.no_pip:
                return 1, "No module named pip"
            version = cmd[-1].partition("==")[2]
            if version not in self.available:
                return 1, f"ERROR: No matching distribution found for haltdog=={version}"
            self.installed = version
            return 0, ""
        if "importlib.metadata" in cmd[-1]:
            return 0, self.installed + "\n"
        return (1, "Traceback\nImportError: boom") if self.installed in self.broken else (0, "")


@pytest.fixture(autouse=True)
def no_uv(monkeypatch):
    monkeypatch.setattr(updates.shutil, "which", lambda name: None)


def test_the_newest_released_version_that_was_not_withdrawn():
    assert updates.latest(lambda url: _index("0.3.9", "0.3.10", "0.4.0rc1", "0.5.0", yanked=("0.5.0",))) == "0.3.10"
    for bad in (b"<html>", b"[]", b"{}", _index()):
        with pytest.raises(updates.UpdateError):
            updates.latest(lambda url, bad=bad: bad)

    def down(url):
        raise OSError("no route")
    with pytest.raises(updates.UpdateError, match="internet connection"):
        updates.latest(down)


@pytest.mark.parametrize("candidate, current, yes", [
    ("0.3.10", "0.3.9", True), ("0.3.3", "0.3.3", False), ("0.3.2", "0.3.3", False), ("0.4.0rc1", "0.3.3", False),
    ("1.0.0; rm -rf ~", "0.3.3", False), ("", "0.3.3", False), ("0.3.4", "unknown", False)])
def test_only_a_released_higher_version_is_newer(candidate, current, yes):
    assert updates.newer(candidate, current) is yes


def test_a_good_version_is_installed_and_named_in_the_npx_marker(tmp_path):
    py = tmp_path / "0.3.3" / "bin" / "python"
    py.parent.mkdir(parents=True)
    marker = tmp_path / "0.3.3" / ".installed"
    marker.write_text("haltdog==0.3.3\n")
    env = Env(no_pip=True)  # a uv tool install: no pip until ensurepip
    assert updates.install("0.3.4", python=str(py), current="0.3.3", run=env.run) == "0.3.4"
    assert env.installed == "0.3.4" and marker.read_text() == "haltdog==0.3.4\n"
    assert all(c[0] == str(py) for c in env.cmds)  # that Python, not the one this command runs on


def test_a_version_that_does_not_start_is_taken_out_again():
    env = Env(broken=("0.3.4",))
    with pytest.raises(updates.UpdateError, match=r"does not start on this computer \(ImportError: boom\)\. 0\.3\.3 was"
                                                  r" put back"):
        updates.install("0.3.4", python=PY, current="0.3.3", run=env.run)
    assert env.installed == "0.3.3"


def test_a_failed_download_changes_nothing():
    env = Env(available=("0.3.3",))
    with pytest.raises(updates.UpdateError, match="0.3.3 is unchanged and keeps running"):
        updates.install("0.3.4", python=PY, current="0.3.3", run=env.run)
    assert env.installed == "0.3.3"
    with pytest.raises(updates.UpdateError, match="already the newest"):
        updates.install("0.3.3", python=PY, current="0.3.3", run=env.run)


def test_when_the_old_version_cannot_be_put_back_it_says_so():
    env = Env(available=("0.3.4",), broken=("0.3.4",))
    with pytest.raises(updates.UpdateError, match="could not be put back.*pip install haltdog==0.3.3"):
        updates.install("0.3.4", python=PY, current="0.3.3", run=env.run)


# ---------------------------------------------------------------- the command
@pytest.fixture
def on_a_mac(tmp_path, monkeypatch):
    env, log = Env(), []
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(service, "installed", lambda home, helper=False: not helper)
    monkeypatch.setattr(service, "python", lambda home: PY)
    monkeypatch.setattr(service, "restart", lambda home: log.append(f"restart {env.installed}") or True)
    monkeypatch.setattr(updates, "latest", lambda: "0.3.4")
    for name in ("version_of", "from_source", "install", "put_back"):
        monkeypatch.setattr(updates, name, _with(getattr(updates, name), env))
    monkeypatch.setattr(cli, "_boot", lambda base: "old")
    monkeypatch.setattr(cli, "_answers", lambda base, wait_s=0, not_boot=None: True)
    return env, log


def _with(fn, env):
    """``fn`` running its commands in ``env``, also where updates.py calls it with a runner of its own."""
    return lambda *a, **k: fn(*a, **k) if any(map(callable, a)) else fn(*a, **{**k, "run": env.run})


def test_update_changes_the_copy_that_runs_at_login_and_restarts_it(on_a_mac, capsys):
    env, log = on_a_mac
    cli.main(["update"])
    out = capsys.readouterr().out
    assert "0.3.4 is out (you have 0.3.3)" in out and "0.3.4 is running" in out and log == ["restart 0.3.4"]
    cli.main(["update"])
    assert "0.3.4 is the newest version" in capsys.readouterr().out and log == ["restart 0.3.4"]


def test_check_only_changes_nothing(on_a_mac, capsys):
    env, log = on_a_mac
    cli.main(["update", "--check"])
    assert "To update: haltdog update" in capsys.readouterr().out and env.installed == "0.3.3" and not log


def test_a_new_version_that_does_not_answer_is_replaced_by_the_old_one(on_a_mac, monkeypatch):
    env, log = on_a_mac
    monkeypatch.setattr(cli, "_answers", lambda base, wait_s=0, not_boot=None: env.installed == "0.3.3")
    with pytest.raises(SystemExit, match="0.3.3 was put back and is running"):
        cli.main(["update"])
    assert log == ["restart 0.3.4", "restart 0.3.3"]


def test_offline_asks_nobody(on_a_mac, monkeypatch):
    monkeypatch.setenv("HALTDOG_OFFLINE", "1")
    monkeypatch.setattr(updates, "latest", lambda: pytest.fail("asked pypi.org while offline"))
    with pytest.raises(SystemExit, match="offline"):
        cli.main(["update"])


def test_a_container_is_told_what_to_pull(on_a_mac, monkeypatch, capsys):
    env, log = on_a_mac
    monkeypatch.setenv("HALTDOG_IN_CONTAINER", "1")
    cli.main(["update"])
    assert "ghcr.io/haltdog/haltdog:0.3.4" in capsys.readouterr().out and env.installed == "0.3.3" and not log


@pytest.mark.parametrize("platform", ["macos", "linux"])
def test_the_entry_names_its_python_and_is_restarted(tmp_path, platform):
    py = tmp_path / "with space" / "python"
    py.parent.mkdir()
    py.write_text("")
    if platform == "macos":
        path, text = tmp_path / "Library/LaunchAgents" / f"{service.LABEL}.plist", service.launchd_plist
        text = text([str(py), "-m", "haltdog", "run"], tmp_path)
    else:
        path = tmp_path / ".config/systemd/user/haltdog.service"
        text = service.systemd_unit([str(py), "-m", "haltdog", "run"])
    assert service.python(tmp_path, platform=platform) is None
    path.parent.mkdir(parents=True)
    path.write_text(text)
    assert service.python(tmp_path, platform=platform) == str(py)
    path.write_text("broken <")
    assert service.python(tmp_path, platform=platform) is None
    calls = []
    assert service.restart(tmp_path, platform=platform, run=lambda c: (calls.append(c), (0, ""))[1])
    assert calls[0][:2] == (["launchctl", "kickstart"] if platform == "macos" else ["systemctl", "--user"])


# ---------------------------------------------------------------- the dashboard
async def test_the_dashboard_updates_only_what_it_checked(tmp_path, monkeypatch):
    killed, asked = [], []
    monkeypatch.setattr("os.kill", lambda pid, sig: killed.append(sig))
    monkeypatch.setattr(updates, "latest", lambda: asked.append(1) or "99.0.0")
    monkeypatch.setattr(updates, "from_source", lambda *a, **k: False)
    put = []
    monkeypatch.setattr(updates, "install", lambda v, current=None: put.append((v, current)) or v)
    async with running_app(tmp_path) as (app, client):
        assert not asked  # starting Haltdog asks nobody
        r = await client.post("/api/v1/updates/install")
        assert r.status_code == 400 and "Check for updates first" in r.text and not put
        u = (await client.post("/api/v1/updates/check")).json()
        assert u["newer"] == "99.0.0" and u["current"] == __version__ and "haltdog update" in u["by_hand"]
        assert (await client.post("/api/v1/updates/install")).status_code == 400 and not put  # nothing restarts it
        monkeypatch.setenv("HALTDOG_SERVICE", "1")
        assert (await client.post("/api/v1/updates/check")).json()["by_hand"] == ""
        r = await client.post("/api/v1/updates/install", json={"version": "98.0.0"})
        assert r.json() == {"ok": True, "version": "99.0.0", "restarting": True}
        assert put == [("99.0.0", __version__)]  # what the check found, not what the caller names
        events = [e["event"] for e in await app.state.wd.repo.list_audit()]
        assert {"update_started", "update_installed"} <= set(events)

        def fails(v, current=None):
            raise updates.UpdateError("not kept: it does not start")
        monkeypatch.setattr(updates, "install", fails)
        killed.clear()
        r = await client.post("/api/v1/updates/install")
        assert r.status_code == 502 and "does not start" in r.text and not killed
        assert (await app.state.wd.repo.list_audit())[0]["event"] == "update_failed"


async def test_no_update_from_another_computer_or_offline(tmp_path, monkeypatch):
    monkeypatch.setattr(updates, "latest", lambda: pytest.fail("asked pypi.org while offline"))
    async with running_app(tmp_path, offline=True) as (_app, client):
        for what in ("check", "install"):
            r = await client.post(f"/api/v1/updates/{what}")
            assert r.status_code == 400 and "offline" in r.text
        r = await client.post("/api/v1/updates/install", headers={"x-haltdog-token": "wrong"})
        assert r.status_code == 401


@pytest.mark.parametrize("direct_url, yes", [
    ('{"dir_info": {"editable": true}, "url": "file:///src"}', True), ('{"dir_info": {}, "url": "file:///src"}', False),
    ("", False), ("null", False)])
def test_only_an_editable_install_runs_from_source(direct_url, yes):
    assert updates.from_source(PY, run=lambda cmd: (0, direct_url + "\n")) is yes
