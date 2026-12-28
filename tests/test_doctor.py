"""haltdog doctor: read-only readiness checks."""

import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from haltdog.doctor import FAIL, INFO, OK, WARN, run_checks


def _by_name(checks):
    return {c.name: c for c in checks}


def _free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_fresh_machine_has_no_failures(tmp_path):
    port = _free_port()
    checks = run_checks({"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PORT": str(port)}, online=False)
    c = _by_name(checks)
    assert c["Data folder"].status == OK
    assert c["Database"].status == OK and "created on first start" in c["Database"].detail
    assert c["Server"].status == WARN  # not running yet
    assert c["Alerts"].status == WARN  # nobody would be told
    assert not [x for x in checks if x.status == FAIL]


def test_broken_config_is_a_failure(tmp_path):
    (tmp_path / "haltdog.yaml").write_text("port: [not, a, number]\n")
    checks = run_checks({"HALTDOG_DATA_DIR": str(tmp_path)}, online=False)
    assert checks[-1].name == "Settings" and checks[-1].status == FAIL


def test_corrupt_database_is_reported(tmp_path):
    (tmp_path / "haltdog.db").write_bytes(b"this is not sqlite" * 100)
    c = _by_name(run_checks({"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PORT": str(_free_port())}, online=False))
    assert c["Database"].status == FAIL


def test_healthy_database_and_running_server(tmp_path):
    con = sqlite3.connect(tmp_path / "haltdog.db")
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("create table t(x)")
    con.commit()
    con.close()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            b = json.dumps({"ok": True, "name": "Haltdog", "version": "9.9.9"}).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        env = {"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PORT": str(srv.server_address[1]),
               "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{srv.server_address[1]}/anthropic",
               "OPENAI_BASE_URL": "https://api.openai.com/v1"}
        c = _by_name(run_checks(env, online=False))
    finally:
        srv.shutdown()
    assert c["Database"].status == OK and "wal" in c["Database"].detail.lower()
    assert c["Server"].status == OK and "9.9.9" in c["Server"].detail
    assert c["Claude Code / Anthropic SDK"].status == OK
    assert c["OpenAI SDK"].status == WARN and "bypasses" in c["OpenAI SDK"].detail


def test_port_taken_by_something_else(tmp_path):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    try:
        c = _by_name(run_checks({"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PORT": str(s.getsockname()[1])},
                                online=False))
    finally:
        s.close()
    assert c["Server"].status == FAIL


def test_exposed_host_warns(tmp_path):
    c = _by_name(run_checks({"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_HOST": "0.0.0.0",
                             "HALTDOG_PORT": str(_free_port())}, online=False))
    assert c["Network exposure"].status == WARN


def test_upstream_reachability(tmp_path):
    port = _free_port()  # nothing listens there
    (tmp_path / "haltdog.yaml").write_text(
        f"providers:\n  ollama:\n    base_url: http://127.0.0.1:{port}\n    protocol: openai\n    label: Local\n")
    checks = run_checks({"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PORT": str(_free_port())}, online=True)
    c = _by_name(checks)
    # D4B2-P2-01: Ollama is optional, so it is a note, without the connection error's name
    assert c["Upstream ollama"].status == INFO and "not running (optional" in c["Upstream ollama"].detail
    assert "Error" not in c["Upstream ollama"].detail


def test_doctor_changes_nothing(tmp_path):
    target = tmp_path / "not-yet"
    run_checks({"HALTDOG_DATA_DIR": str(target), "HALTDOG_PORT": str(_free_port())}, online=False)
    assert not target.exists()


def test_app_creates_an_owner_only_data_folder(tmp_path):
    import os
    import stat

    from haltdog.app import create_app
    from haltdog.config import load_settings

    target = tmp_path / "fresh"
    create_app(load_settings(env={}, data_dir=target, telegram_poll=False))
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o700


def test_doctor_reports_tracing_only_when_configured(tmp_path):
    from haltdog.doctor import run_checks
    base = {"HALTDOG_DATA_DIR": str(tmp_path)}
    assert not any(c.name.startswith("Tracing") for c in run_checks(base, online=False))
    on = run_checks({**base, "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318"}, online=False)
    t = next(c for c in on if c.name.startswith("Tracing"))
    assert t.status == "ok" and t.detail.endswith("/v1/traces")
    off = run_checks({**base, "HALTDOG_OFFLINE": "1", "OTEL_EXPORTER_OTLP_ENDPOINT": "https://otel.example.com"},
                     online=False)
    assert next(c for c in off if c.name.startswith("Tracing")).status == "warn"


def test_settings_saved_on_the_dashboard_are_shown(tmp_path):
    """Alerts set on the Alerts page and the mode chosen on Rules live in the database, not haltdog.yaml."""
    con = sqlite3.connect(tmp_path / "haltdog.db")
    con.execute("create table settings(key text primary key, value text)")
    con.executemany("insert into settings values (?, ?)", [
        ("mode", json.dumps("shadow")),
        ("webhook_url", json.dumps("https://hooks.example.org/x")),
        ("global_pause", json.dumps({"reason": "all agents paused", "by": "dashboard", "since_ms": 1})),
    ])
    con.commit()
    con.close()
    c = _by_name(run_checks({"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PORT": str(_free_port())}, online=False))
    assert c["Alerts"].status == OK and "webhook" in c["Alerts"].detail
    assert c["Mode"].detail.startswith("Watch only")
    assert c["Pause"].status == WARN and "all agents paused" in c["Pause"].detail


def test_database_without_settings_table_is_fine(tmp_path):
    con = sqlite3.connect(tmp_path / "haltdog.db")
    con.execute("create table t(x)")
    con.commit()
    con.close()
    c = _by_name(run_checks({"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PORT": str(_free_port())}, online=False))
    assert c["Alerts"].status == WARN and "Pause" not in c


def test_claude_code_hook_is_reported(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.chdir(tmp_path)
    env = {"HALTDOG_DATA_DIR": str(tmp_path / "d"), "HALTDOG_PORT": str(_free_port()), "HOME": str(home)}
    assert "Claude Code hook" not in _by_name(run_checks(env, online=False))  # no Claude Code here
    (home / ".claude").mkdir(parents=True)
    assert _by_name(run_checks(env, online=False))["Claude Code hook"].status == "info"
    exe = tmp_path / "bin" / "haltdog"
    exe.parent.mkdir()
    exe.write_text("#!/bin/sh\n")
    hook = {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": f"{exe} hook"}]}]}}
    (home / ".claude" / "settings.json").write_text(json.dumps(hook))
    assert _by_name(run_checks(env, online=False))["Claude Code hook"].status == OK
    hook["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = f"{tmp_path}/gone/haltdog hook"
    (home / ".claude" / "settings.json").write_text(json.dumps(hook))
    c = _by_name(run_checks(env, online=False))["Claude Code hook"]
    assert c.status == WARN and "not found" in c.detail
    (home / ".claude" / "settings.json").write_text("{not json")
    assert _by_name(run_checks(env, online=False))["Claude Code hook"].status == WARN


def test_start_says_what_to_do_when_the_data_folder_cannot_be_written(tmp_path, monkeypatch):
    import errno

    from haltdog import doctor

    assert doctor.data_dir_problem(tmp_path / "new" / "data") is None and (tmp_path / "new" / "data").is_dir()
    blocker = tmp_path / "file"
    blocker.write_text("x")
    msg = doctor.data_dir_problem(blocker)
    assert msg.startswith("Haltdog cannot write to its data folder") and "HALTDOG_DATA_DIR" in msg

    def read_only(*a, **k):
        raise OSError(errno.EROFS, "Read-only file system")
    monkeypatch.setattr(doctor.tempfile, "NamedTemporaryFile", read_only)
    assert "Mount a writable volume" in doctor.data_dir_problem(tmp_path)
    monkeypatch.setattr(doctor.Path, "exists", lambda self: str(self) == "/.dockerenv" or self == tmp_path)

    def denied(*a, **k):
        raise OSError(errno.EACCES, "Permission denied")
    monkeypatch.setattr(doctor.tempfile, "NamedTemporaryFile", denied)
    assert "chown -R" in doctor.data_dir_problem(tmp_path)


def test_cursor_and_copilot_hooks_and_wsl_are_reported(tmp_path, monkeypatch):
    from haltdog import doctor

    home = tmp_path / "home"
    monkeypatch.chdir(tmp_path)
    env = {"HALTDOG_DATA_DIR": str(tmp_path / "d"), "HALTDOG_PORT": str(_free_port()), "HOME": str(home)}
    monkeypatch.setattr(doctor, "in_wsl", lambda env: False)
    names = _by_name(run_checks(env, online=False))
    assert "Cursor hook" not in names and "Copilot CLI hook" not in names and "WSL" not in names
    (home / ".cursor").mkdir(parents=True)
    (home / ".copilot" / "hooks").mkdir(parents=True)
    names = _by_name(run_checks(env, online=False))
    assert names["Cursor hook"].status == "info" and names["Copilot CLI hook"].status == "info"
    (home / ".cursor" / "hooks.json").write_text(json.dumps(
        {"version": 1, "hooks": {"beforeShellExecution": [{"command": "haltdog hook", "timeout": 10}]}}))
    (home / ".copilot" / "hooks" / "haltdog.json").write_text(json.dumps(
        {"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "/usr/local/bin/haltdog hook"}]}}))
    names = _by_name(run_checks(env, online=False))
    assert names["Cursor hook"].status == OK and names["Copilot CLI hook"].status == OK
    monkeypatch.setattr(doctor, "in_wsl", lambda env: True)
    assert "localhost forwarding" in _by_name(run_checks(env, online=False))["WSL"].detail
    assert doctor.in_wsl({"WSL_DISTRO_NAME": "Haltdog-Ubuntu"})
    c = doctor._reach("ollama", "http://127.0.0.1:1", {})
    assert c.status == INFO and "OLLAMA_HOST" in c.detail  # optional (D4B2-P2-01), with the WSL hint
    c = doctor._reach("openai", "http://127.0.0.1:1", {})
    assert c.status == WARN and "mirrored" in c.fix


def test_doctor_runs_the_self_check_without_fixing_anything(tmp_path):
    from haltdog import wire

    home, data = tmp_path / "home", tmp_path / "data"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(json.dumps({"permissions": {}}))
    wire.Wiring(home, data, "http://127.0.0.1:8787").run(["claude-code"])
    f = home / ".claude" / "settings.json"
    d = json.loads(f.read_text())
    d["env"].pop("ANTHROPIC_BASE_URL")
    f.write_text(json.dumps(d))
    before = f.read_text()
    c = _by_name(run_checks({"HALTDOG_DATA_DIR": str(data), "HOME": str(home), "HALTDOG_PORT": str(_free_port())},
                            online=False))
    assert c["Guard self-test"].status == OK and "refused 4" in c["Guard self-test"].detail
    assert c["Connected: Claude Code"].status == WARN and "address was taken out" in c["Connected: Claude Code"].detail
    assert "Connect again" in c["Connected: Claude Code"].fix
    assert f.read_text() == before  # read-only


def test_stopped_while_agents_are_connected_is_a_failure_with_the_way_back(tmp_path, monkeypatch):
    import haltdog.doctor as doctor

    (tmp_path / "wired.json").write_text(json.dumps([{"tool": "Claude Code", "file": "/x"},
                                                     {"tool": "Codex CLI", "file": "/y"},
                                                     {"tool": "Claude Code", "file": "/x"}]))
    monkeypatch.setattr(doctor, "_service_installed", lambda: True)
    server = _by_name(run_checks({"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PORT": str(_free_port())},
                                 online=False))["Server"]
    assert server.status == FAIL
    assert "Claude Code, Codex CLI are connected to it" in server.detail
    assert "service install" in server.fix and "setup --undo" in server.fix

    monkeypatch.setattr(doctor, "_service_installed", lambda: False)
    (tmp_path / "wired.json").unlink()
    server = _by_name(run_checks({"HALTDOG_DATA_DIR": str(tmp_path), "HALTDOG_PORT": str(_free_port())},
                                 online=False))["Server"]
    assert server.status == WARN and "haltdog run" in server.fix


# ------------------------------------------------------------- the one thing to do first, and exit codes for scripts
def _args(**kw):
    import argparse
    return argparse.Namespace(**{"offline": True, "json": False, "strict": False, **kw})


def _checks(*rows):
    from haltdog.doctor import Check
    return [Check(name, status, "detail", fix) for name, status, fix in rows]


def test_the_next_step_is_the_first_problem_else_the_first_warning_with_a_fix(monkeypatch, capsys):
    from haltdog import doctor
    rows = _checks(("Alerts", WARN, "Connect Telegram."), ("Odd", FAIL, ""), ("Database", FAIL, "Free some space."))
    monkeypatch.setattr(doctor, "run_checks", lambda online: rows)
    assert doctor.main(_args()) == 1
    assert capsys.readouterr().out.rstrip().endswith("Next step (Database): Free some space.")
    doctor.main(_args(json=True))
    said = json.loads(capsys.readouterr().out)
    assert [c["name"] for c in said if c["next_step"]] == ["Database"]
    assert set(said[0]) == {"name", "status", "detail", "fix", "next_step"}  # still a list, one key more
    assert doctor.next_step(rows[:1]).name == "Alerts"


def test_no_next_step_when_all_is_well(monkeypatch, capsys):
    from haltdog import doctor
    monkeypatch.setattr(doctor, "run_checks", lambda online: _checks(("Python", OK, ""), ("Mode", INFO, "x")))
    assert doctor.main(_args()) == 0 and "Next step" not in capsys.readouterr().out


def test_exit_codes_for_scripts_and_the_default_ones_unchanged():
    from haltdog.doctor import exit_code
    good, warn, bad = _checks(("a", OK, "")), _checks(("a", WARN, "")), _checks(("a", WARN, ""), ("b", FAIL, ""))
    assert [exit_code(c) for c in (good, warn, bad)] == [0, 0, 1]
    assert [exit_code(c, strict=True) for c in (good, warn, bad)] == [0, 1, 2]
