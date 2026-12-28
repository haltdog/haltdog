"""The first start sets the computer up by itself: who gets it and who doesn't, a tool that fails its test signal goes
back at once, settings in folders of their own are found, and containers and WSL are only listed."""

import json
import os
from pathlib import Path

import pytest

import haltdog.__main__ as cli
from haltdog import connections, discover, running, service, wire


@pytest.fixture
def at_home(tmp_path, monkeypatch):
    """Somebody at a computer with nothing of Haltdog on it yet."""
    for var in [k for k in os.environ if k.startswith("HALTDOG_")]:
        monkeypatch.delenv(var)
    for _, var in wire.FOLDERS.values():
        if var:
            monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr(cli, "_at_the_screen", lambda: True)
    monkeypatch.setattr(wire, "temporary_install", lambda: False)
    monkeypatch.setattr(service, "installed", lambda home: False)
    monkeypatch.setattr("haltdog.doctor.port_state", lambda host, port: None)
    monkeypatch.setattr(running, "folders", lambda variables: {})
    real = Path.exists
    monkeypatch.setattr(Path, "exists", lambda self, **k: False if str(self) == "/.dockerenv" else real(self, **k))
    return tmp_path


@pytest.fixture
def ran(monkeypatch):
    out = []
    monkeypatch.setattr(cli, "_run", lambda args: out.append("run"))
    monkeypatch.setattr(cli, "_setup", lambda args: out.append(("setup", args.lan, args.undo)))
    return out


def test_the_first_start_sets_everything_up(at_home, ran, capsys):
    cli.main(["run"])
    cli.main(["run", "--lan"])
    assert ran == [("setup", False, False), ("setup", True, False)]
    assert "First start on this computer" in capsys.readouterr().out


@pytest.mark.parametrize("args", [["--no-setup"], ["--port", "9000"], ["--host", "0.0.0.0"], ["--shadow"], ["--service"]])
def test_a_start_with_wishes_of_its_own_only_runs(at_home, ran, args):
    cli.main(["run", *args])
    assert ran == ["run"]


@pytest.mark.parametrize("why", ["script", "database", "undone", "variable", "installed", "answering", "uvx", "off"])
def test_a_computer_that_is_not_new_only_runs(at_home, ran, monkeypatch, why):
    data = at_home / ".haltdog"
    data.mkdir()
    if why == "script":
        monkeypatch.setattr(cli, "_at_the_screen", lambda: False)
    if why == "database":
        (data / "haltdog.db").write_text("")
    if why == "undone":
        (data / wire.MANIFEST).write_text("[]")
    if why == "variable":
        monkeypatch.setenv("HALTDOG_DATA_DIR", str(data))
    if why == "installed":
        monkeypatch.setattr(service, "installed", lambda home: True)
    if why == "answering":
        monkeypatch.setattr("haltdog.doctor.port_state", lambda host, port: {"version": "1"})
    if why == "uvx":
        monkeypatch.setattr(wire, "temporary_install", lambda: True)
    if why == "off":
        (data / "haltdog.yaml").write_text("auto_connect: false\n")
    cli.main(["run"])
    assert ran == ["run"]


def test_when_it_cannot_start_by_itself_it_runs_in_the_window(at_home, monkeypatch, capsys):
    out = []
    monkeypatch.setattr(cli, "_run", lambda args: out.append("run"))
    monkeypatch.setattr(service, "install", lambda *a, **k: "No systemd here")
    monkeypatch.setattr(service, "uninstall", lambda home: out.append("uninstalled") or "")
    monkeypatch.setattr(cli, "_answers", lambda *a, **k: False)
    monkeypatch.setattr(cli, "_boot", lambda base: None)
    (at_home / ".claude").mkdir()
    cli.main(["run"])
    assert out == ["uninstalled", "run"] and not (at_home / ".claude" / "settings.json").exists()
    assert "no agent's settings were changed" in capsys.readouterr().out


# ---------------------------------------------------------------- a tool that fails its test goes back at once
@pytest.fixture
def two_tools(at_home, monkeypatch):
    (at_home / ".claude").mkdir()
    (at_home / ".claude" / "settings.json").write_text('{"model": "opus"}')
    (at_home / ".cursor").mkdir()
    monkeypatch.setattr(service, "install", lambda *a, **k: "Starts at login")
    monkeypatch.setattr(cli, "_answers", lambda *a, **k: True)
    monkeypatch.setattr(cli, "_boot", lambda base: "1")
    monkeypatch.setattr(cli, "_cut_off", lambda *a: [])
    monkeypatch.setattr("webbrowser.open", lambda url: True)
    return at_home


def test_setup_puts_back_only_the_tool_that_fails(two_tools, monkeypatch, capsys):
    monkeypatch.setattr(connections, "verify", lambda d, h, tools: {"Claude Code": "It said no."})
    cli.main(["setup", "--no-open"])
    said = capsys.readouterr().out
    assert (two_tools / ".claude" / "settings.json").read_text() == '{"model": "opus"}'
    assert "haltdog" in (two_tools / ".cursor" / "hooks.json").read_text().lower()
    assert "Claude Code: the test failed, so its settings are as they were" in said and "It said no." in said
    left = json.loads((two_tools / ".haltdog" / wire.MANIFEST).read_text())
    assert {r["tool"] for r in left} == {"Cursor"}


def test_nothing_is_tested_while_nothing_answers(two_tools, monkeypatch):
    monkeypatch.setattr(cli, "_boot", lambda base: None)
    monkeypatch.setattr(connections, "verify", lambda *a: pytest.fail("no test without a Haltdog"))
    cli.main(["setup", "--no-service", "--no-open"])
    assert "ANTHROPIC_BASE_URL" in (two_tools / ".claude" / "settings.json").read_text()


@pytest.mark.real_signal
def test_the_real_signal_finds_a_dead_address(at_home):
    (at_home / ".codex").mkdir()
    (at_home / ".codex" / "config.toml").write_text('model = "x"\n')
    data = at_home / ".haltdog"
    w = wire.Wiring(at_home, data, "http://127.0.0.1:9")  # nobody listens on 9
    w.run(["codex"])
    assert "Codex CLI" in connections.take_back_what_fails(data, at_home, w.changes)
    assert (at_home / ".codex" / "config.toml").read_text() == 'model = "x"\n'
    assert not (at_home / ".codex" / ".env").exists() and not (data / wire.MANIFEST).exists()


def test_what_someone_changed_meanwhile_is_not_overwritten(at_home):
    (at_home / ".claude").mkdir()
    w = wire.Wiring(at_home, at_home / ".haltdog", "http://127.0.0.1:8787")
    w.run(["claude-code"])
    f = at_home / ".claude" / "settings.json"
    f.write_text(f.read_text() + "\n")
    assert wire.revert(at_home / ".haltdog", w.changes) == []
    assert "ANTHROPIC_BASE_URL" in f.read_text() and (at_home / ".haltdog" / wire.MANIFEST).exists()


# ---------------------------------------------------------------- folders of their own
def test_the_folder_a_variable_names_is_used(at_home, monkeypatch):
    own = at_home / "work" / "claude"
    own.mkdir(parents=True)
    assert wire.folder_of("claude-code", at_home) == at_home / ".claude"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "~/work/claude")
    assert wire.folder_of("claude-code", at_home) == own and "claude-code" in wire.detect(at_home)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(at_home / "gone"))
    assert wire.folder_of("claude-code", at_home) == at_home / ".claude"


def test_the_shell_profile_counts_for_a_program_started_at_login(at_home):
    (at_home / "codex-home").mkdir()
    (at_home / ".zshrc").write_text('export CODEX_HOME="$HOME/codex-home"\n')
    assert wire.folder_of("codex", at_home) == at_home / "codex-home"


def test_a_running_agents_second_folder_is_connected_and_undone(at_home, monkeypatch):
    main, second, app = at_home / ".claude", at_home / ".claude-work", at_home / "Library" / "App" / "claude"
    for d in (main, second, app):
        d.mkdir(parents=True)
    monkeypatch.setattr(running, "folders", lambda v: {"CLAUDE_CONFIG_DIR": {str(main), str(second), str(app), "/etc"}})
    assert wire.other_folders(at_home) == {"claude-code": [second]}
    data = at_home / ".haltdog"
    wire.Wiring(at_home, data, "http://127.0.0.1:8787").run()
    assert "ANTHROPIC_BASE_URL" in (second / "settings.json").read_text() and not (app / "settings.json").exists()
    wire.undo(data)
    assert not (second / "settings.json").exists() and not (main / "settings.json").exists()


def test_a_second_folder_seen_later_is_connected_once(at_home, monkeypatch):
    (at_home / ".claude").mkdir()
    data, base = at_home / ".haltdog", "http://127.0.0.1:8787"
    wire.Wiring(at_home, data, base).run()
    second = at_home / "client-a"
    second.mkdir()
    monkeypatch.setattr(running, "folders", lambda v: {"CLAUDE_CONFIG_DIR": {str(second)}})
    monkeypatch.setattr("haltdog.selfcheck._runnable", lambda command: True)
    assert discover.pending(data, at_home, base)
    assert str(second) in discover.connect(data, at_home, base)["Claude Code"]
    assert not discover.pending(data, at_home, base)


def test_only_the_named_variables_leave_an_environment():
    linux = "KEY=sk-secret\0CLAUDE_CONFIG_DIR=/home/a/my claude\0PATH=/bin\0"
    mac = "claude --x KEY=sk-secret CLAUDE_CONFIG_DIR=/Users/a/my claude PATH=/bin"
    assert running._named(linux, ["CLAUDE_CONFIG_DIR", "CODEX_HOME"]) == {"CLAUDE_CONFIG_DIR": "/home/a/my claude"}
    assert running._named(mac, ["CLAUDE_CONFIG_DIR"]) == {"CLAUDE_CONFIG_DIR": "/Users/a/my claude"}
    assert running._named("MY_CODEX_HOME=/x\0", ["CODEX_HOME"]) == {}


# ---------------------------------------------------------------- containers and WSL
def test_containers_and_wsl_are_listed_and_never_entered(monkeypatch):
    asked = []

    def out(cmd, encoding="utf-8"):
        asked.append(cmd[1:])
        return "gateway\topenclaw/openclaw:1.2@sha256:ab\ndb\tpostgres:16\n"

    monkeypatch.setattr(running.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(running, "_out", out)
    assert running.boxes() == [{"kind": "docker", "name": "gateway", "image": "openclaw/openclaw:1.2", "running": True}]
    assert [a[0] for a in asked] == ["ps"]
    wsl = "\ufeff  NAME                   STATE           VERSION\r\n* Ubuntu                 Running         2\r\n" \
          "  Haltdog-Ubuntu         Stopped         2\r\n  docker-desktop         Running         2\r\n"
    assert [(b["name"], b["running"]) for b in running.parse_wsl(wsl)] == [("Ubuntu", True), ("Haltdog-Ubuntu", False)]


def test_a_computer_that_joined_another_one_is_not_taken_over(at_home, ran):
    """Its agents go through the other computer's Haltdog, also when it had none yet and nothing was changed."""
    from haltdog import helper

    helper.remember(at_home / ".haltdog", "http://192.168.1.5:8787", "Mini", "a.b")
    cli.main(["run"])
    assert ran == ["run"]
