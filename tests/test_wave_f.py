"""Wave F (Round 3): R3-01 coverage map and simple home."""

import json
from pathlib import Path

import pytest

from haltdog import api as api_mod
from haltdog import doctor, selfcheck, wire
from helpers import running_app

pytestmark = pytest.mark.anyio

BASE = "http://127.0.0.1:8787"
STATIC = Path(__file__).resolve().parents[1] / "src" / "haltdog" / "dashboard" / "static"


def _home(tmp_path, folders):
    home = tmp_path / "home"
    for f in folders:
        (home / f).mkdir(parents=True, exist_ok=True)
    return home


# ---------------------------------------------------------------------------------------------- R3-01
def test_r301_three_columns_with_a_fix_for_each_gap(tmp_path):
    home, data = _home(tmp_path, [".claude", ".cursor", ".codex", ".copilot"]), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(["claude-code", "cursor", "copilot"])
    cov = selfcheck.coverage(data, home, seen=["support-bot", "Claude Code"])
    cols = cov["columns"]
    assert [c["tool"] for c in cols["through_proxy"]] == ["Claude Code", "support-bot"]
    assert [c["tool"] for c in cols["commands_only"]] == ["Cursor", "Copilot CLI"]
    gaps = {c["tool"]: c for c in cols["not_protected"]}
    assert set(gaps) == {"Codex CLI", "Cursor", "Copilot CLI"}
    assert gaps["Codex CLI"]["action"] == "connect" and "setup" in gaps["Codex CLI"]["fix"]
    assert "Composer" in gaps["Cursor"]["what"] and "Claude Code or Codex" in gaps["Cursor"]["fix"]
    assert gaps["Cursor"]["action"] is None  # nothing to connect: it cannot be routed
    assert not cov["ok"] and cov["summary"] == "2 through Haltdog, 2 commands only, 3 not protected"


def test_r301_a_broken_connection_moves_to_not_protected(tmp_path):
    home, data = _home(tmp_path, [".claude"]), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(["claude-code"])
    s = json.loads((home / ".claude" / "settings.json").read_text())
    s["env"].pop("ANTHROPIC_BASE_URL")
    (home / ".claude" / "settings.json").write_text(json.dumps(s))
    cols = selfcheck.coverage(data, home)["columns"]
    assert cols["through_proxy"] == [] and cols["not_protected"][0]["action"] == "reconnect"


def test_r301_nothing_installed_is_an_empty_map(tmp_path):
    cov = selfcheck.coverage(tmp_path / "data", _home(tmp_path, []))
    assert cov["ok"] and not any(cov["columns"].values())


def test_r301_doctor_prints_the_coverage_map(tmp_path):
    home, data = _home(tmp_path, [".claude", ".cursor"]), tmp_path / "data"
    wire.Wiring(home, data, BASE).run(["claude-code", "cursor"])

    class S:
        data_dir = data

    checks = {c.name: c for c in doctor._coverage(S(), {"HOME": str(home)})}  # noqa: SLF001
    assert "Claude Code" in checks["Through Haltdog"].detail
    assert "Cursor" in checks["Commands only"].detail
    gap = checks["Not protected: Cursor"]
    assert gap.status == doctor.INFO and "Composer" in gap.detail and gap.fix


async def test_r301_coverage_endpoint(tmp_path, monkeypatch):
    home = _home(tmp_path, [".claude", ".cursor"])
    async with running_app(tmp_path / "data") as (app, client):
        wire.Wiring(home, tmp_path / "data", BASE).run(["claude-code", "cursor"])
        app.state.wd.selfcheck_home = home
        app.state.wd.cost_today["bot-1"] = 0.5
        monkeypatch.setattr(api_mod, "is_this_computer", lambda host: True)
        r = (await client.get("/api/v1/coverage")).json()
        assert r["this_computer"] and {c["tool"] for c in r["columns"]["through_proxy"]} == {"Claude Code", "bot-1"}
        assert r["columns"]["commands_only"][0]["tool"] == "Cursor"
        monkeypatch.setattr(api_mod, "is_this_computer", lambda host: False)
        r = (await client.get("/api/v1/coverage")).json()
        assert not r["this_computer"] and r["columns"]["commands_only"] == []  # another computer's files are not read
        assert [c["tool"] for c in r["columns"]["through_proxy"]] == ["bot-1"]


def test_r301_setup_says_what_cursor_leaves_out():
    src = (Path(__file__).resolve().parents[1] / "src" / "haltdog" / "__main__.py").read_text()
    assert "Its own chat and \"\n                         \"Composer model traffic goes from Cursor's servers" in src or \
        "Composer model traffic goes from Cursor's servers" in src


def test_r301_the_simple_home_folds_advanced_parts_and_remembers():
    js = (STATIC / "app.js").read_text()
    assert 'localStorage.getItem("hd-home-advanced") === "1"' in js
    for href in ("/providers", "/reports", "/api/docs"):
        assert f'#side a[href="{href}"]' in js
    assert 'data-act="panic"' in js and "loadCoverage()" in js and 'api("/coverage")' in js
    assert ".cov-list" in (STATIC / "app.css").read_text()
