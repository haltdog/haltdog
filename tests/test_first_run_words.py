"""The first minutes: setup says "is set up" only when it is, works beside a Haltdog started by hand where there is
no service manager, names commands that work here, and keeps the data folder to its owner."""

import json
import os

import pytest

from haltdog import __main__ as cli
from haltdog import brand, config, service


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(tmp_path / "no-tools"))
    monkeypatch.delenv("HALTDOG_DATA_DIR", raising=False)
    monkeypatch.setattr(service, "_platform", lambda: "linux")
    monkeypatch.setattr(service, "_run", lambda cmd: (1, "No such file or directory: 'systemctl'"))
    monkeypatch.setattr(service.install, "__kwdefaults__", {**service.install.__kwdefaults__, "run": service._run})
    return home


def _connected(home) -> bool:
    return "8787" in json.dumps(json.loads((home / ".claude" / "settings.json").read_text()))


def test_not_running_is_not_called_set_up(home, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_answers", lambda base, wait_s=20.0, not_boot=None: False)
    monkeypatch.setattr(cli, "_boot", lambda base: None)
    with pytest.raises(SystemExit) as stop:
        cli.main(["setup"])
    out = capsys.readouterr().out
    assert stop.value.code == 1 and "is not running yet" in out and "is set up" not in out
    assert "start it with `haltdog run`" in out and "from another terminal: haltdog setup" in out
    assert not _connected(home)


def test_without_systemd_one_started_by_hand_will_do(home, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_boot", lambda base: "the one in the other terminal")
    cli.main(["setup"])
    out = capsys.readouterr().out
    assert "is set up on this computer" in out and "systemd did not start it" in out and _connected(home)


def test_wsl_is_told_how_to_get_systemd(home, monkeypatch, tmp_path):
    monkeypatch.setattr(service, "_wsl", lambda: True)
    said = service.install(home, tmp_path / "d", [], run=service._run, platform="linux")
    assert "/etc/wsl.conf" in said and "wsl --shutdown" in said


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_the_data_folder_is_its_owners_alone(home, monkeypatch, tmp_path):
    mine = home / ".haltdog"
    config.own_data_dir(mine)
    assert mine.stat().st_mode & 0o777 == 0o700
    mine.chmod(0o755)  # as earlier setups on a Mac left it
    config.own_data_dir(mine)
    assert mine.stat().st_mode & 0o777 == 0o700
    chosen = tmp_path / "shared"
    chosen.mkdir()
    chosen.chmod(0o755)
    config.own_data_dir(chosen)
    assert chosen.stat().st_mode & 0o777 == 0o755  # HALTDOG_DATA_DIR: theirs to decide


def test_commands_name_npx_only_when_haltdog_is_not_a_command(monkeypatch):
    monkeypatch.setattr(brand.shutil, "which", lambda name: f"/bin/{name}" if name == "npx" else None)
    assert brand.command("setup --undo", {}) == "npx haltdog setup --undo"
    monkeypatch.setattr(brand.shutil, "which", lambda name: f"/bin/{name}")
    assert brand.command("setup --undo", {}) == "haltdog setup --undo"
    assert brand.command("run", {"npm_execpath": "/x/npm-cli.js"}) == "npx haltdog run"


@pytest.mark.parametrize(("where", "args", "opens"), [
    ("at the screen", [], True), ("at the screen", ["--no-open"], False), ("over ssh or in a script", [], False)])
def test_the_first_setup_ends_in_the_dashboard(home, monkeypatch, capsys, where, args, opens):
    import webbrowser

    opened = []
    monkeypatch.setattr(cli, "_boot", lambda base: "running")
    monkeypatch.setattr(cli, "_at_the_screen", lambda: where == "at the screen")
    monkeypatch.setattr(cli, "_unlock_link", lambda settings: "http://127.0.0.1:8787/unlock?t=once")
    monkeypatch.setattr(webbrowser, "open", lambda url: opened.append(url) or True)
    cli.main(["setup", *args])
    out = capsys.readouterr().out
    assert opened == (["http://127.0.0.1:8787/unlock?t=once"] if opens else [])
    assert ("Opening the Haltdog dashboard" in out) is opens and "t=once" not in out and "See your agents: " in out
    cli.main(["setup", *args])  # run again, to update it say: no window
    assert len(opened) == opens


def test_a_script_or_ssh_is_not_at_the_screen(monkeypatch):
    class Terminal:
        def isatty(self):
            return True

    monkeypatch.setattr(cli.sys, "stdin", Terminal())
    monkeypatch.setattr(cli.sys, "stdout", Terminal())
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    assert cli._at_the_screen()
    monkeypatch.setenv("SSH_CONNECTION", "10.0.0.2 1 10.0.0.1 22")
    assert not cli._at_the_screen()
    monkeypatch.delenv("SSH_CONNECTION")
    monkeypatch.setattr(cli.sys, "platform", "linux")
    for var in ("DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(var, raising=False)
    assert not cli._at_the_screen()  # a server
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    assert cli._at_the_screen()
