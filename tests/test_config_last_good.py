"""A typo in haltdog.yaml doesn't stop the service (and every agent connected to it) any more."""

from __future__ import annotations

from pathlib import Path
import os

import pytest
from helpers import running_app

from haltdog import __main__ as cli
from haltdog.config import LAST_GOOD, load_settings_for_service

pytestmark = pytest.mark.anyio


def _env(tmp_path):
    return {"HALTDOG_DATA_DIR": str(tmp_path)}


def test_a_working_file_is_kept_and_used_when_a_later_edit_breaks_it(tmp_path):
    cfg = tmp_path / "haltdog.yaml"
    cfg.write_text("mode: shadow\nport: 8899\n")
    os.chmod(cfg, 0o600)
    s = load_settings_for_service(_env(tmp_path))
    assert s.mode == "shadow" and s.config_problem == ""
    good = tmp_path / ("haltdog.yaml" + LAST_GOOD)
    assert good.read_text() == cfg.read_text() and (good.stat().st_mode & 0o777) == 0o600

    cfg.write_text("mode: shadow\nport: 8899\nproviders:\n  anthropic: [sk-ant-secret-value\n")
    s = load_settings_for_service(_env(tmp_path))
    assert s.mode == "shadow" and s.port == 8899  # the last file that worked
    assert "last settings that worked" in s.config_problem and "line 5" in s.config_problem
    assert "sk-ant" not in s.config_problem  # the broken line may hold a key: only where it is
    assert good.read_text() == "mode: shadow\nport: 8899\n"  # a broken file never replaces the good one


def test_without_a_good_file_it_runs_on_the_defaults(tmp_path):
    (tmp_path / "haltdog.yaml").write_text("mode: enforc\n")
    s = load_settings_for_service(_env(tmp_path))
    assert s.mode == "enforce" and "default settings" in s.config_problem
    assert "mode" in s.config_problem and "enforc'" not in s.config_problem


def test_a_broken_environment_still_stops_it_with_the_reason(tmp_path):
    with pytest.raises(ValueError):
        load_settings_for_service({**_env(tmp_path), "HALTDOG_PORT": "eighty"})


def test_run_by_hand_still_refuses_a_broken_file_and_says_why(tmp_path, monkeypatch):
    (tmp_path / "haltdog.yaml").write_text("providers: [\n")
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("HALTDOG_SERVICE", raising=False)
    with pytest.raises(SystemExit) as stop:
        cli.main(["run"])
    assert "check haltdog.yaml" in str(stop.value)  # a YAML error used to end in a traceback


async def test_the_overview_says_what_was_wrong(tmp_path):
    async with running_app(tmp_path, config_problem="x.yaml could not be read (bad), so Haltdog runs on the "
                                                    "default settings.") as (_app, client):
        ov = (await client.get("/api/v1/overview")).json()
    assert "could not be read" in ov["config_problem"]
    async with running_app(tmp_path) as (_app, client):
        assert (await client.get("/api/v1/overview")).json()["config_problem"] is None


def test_windows_logon_task_runs_in_service_mode(tmp_path):
    from haltdog import service

    tasks = []

    def run(cmd):
        if "/XML" in cmd:
            tasks.append(Path(cmd[-1]).read_text(encoding="utf-16"))
        return 0, ""

    service.install(tmp_path, tmp_path / "data", [], run=run, platform="windows")
    assert " run --service</Arguments>" in tasks[0]


def test_run_service_flag_takes_the_service_path(monkeypatch):
    import haltdog.config as config

    def picked(**_):
        raise SystemExit("service path")

    monkeypatch.delenv("HALTDOG_SERVICE", raising=False)
    monkeypatch.setattr(config, "load_settings_for_service", picked)
    with pytest.raises(SystemExit, match="service path"):
        cli.main(["run", "--service"])
