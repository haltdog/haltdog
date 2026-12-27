"""Connect an agent tool from the dashboard (no Terminal line): POST /api/v1/connections/connect."""

import json
from pathlib import Path

import pytest

from haltdog import wire
from helpers import running_app

pytestmark = pytest.mark.anyio


def _home(tmp_path):
    home = tmp_path / "home"
    for d in (".claude", ".codex"):
        (home / d).mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"allow": ["Bash(ls:*)"]}}))
    return home


async def test_connect_from_the_dashboard_then_undo(tmp_path):
    home = _home(tmp_path)
    async with running_app(tmp_path / "hd") as (app, client):
        wd = app.state.wd
        wd.selfcheck_home = home
        before = (await client.get("/api/v1/connections")).json()
        assert {t["tool"]: t["status"] for t in before["tools"]}["Claude Code"] == "not_connected"
        r = await client.post("/api/v1/connections/connect", json={"tool": "Claude Code"})
        assert r.status_code == 200, r.text
        assert r.json()["changed"] and r.json()["tool"] == "Claude Code"
        settings = json.loads((home / ".claude/settings.json").read_text())
        assert settings["env"]["ANTHROPIC_BASE_URL"].startswith("http://127.0.0.1:")
        assert settings["permissions"] == {"allow": ["Bash(ls:*)"]}  # the person's own settings stay
        after = (await client.get("/api/v1/connections")).json()
        assert {t["tool"]: t["status"] for t in after["tools"]}["Claude Code"] == "connected"
        cov = (await client.get("/api/v1/coverage")).json()["columns"]
        assert "Claude Code" in {c["tool"] for c in cov["through_proxy"]}
        assert "Claude Code" not in {c["tool"] for c in cov["not_protected"]}
        log = await wd.repo.list_audit(limit=20)
        assert any(e["event"] == "agent_connected" and e["detail"]["tool"] == "Claude Code" for e in log)
        wire.undo(Path(wd.settings.data_dir))
        assert "ANTHROPIC_BASE_URL" not in (home / ".claude/settings.json").read_text()


async def test_unknown_tool_and_other_computers_are_refused(tmp_path):
    home = _home(tmp_path)
    async with running_app(tmp_path / "hd") as (app, client):
        app.state.wd.selfcheck_home = home
        r = await client.post("/api/v1/connections/connect", json={"tool": "Notepad"})
        assert r.status_code == 400
        import httpx
        remote = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("192.168.0.50", 5000)),
                                   base_url="http://hd", headers={"x-haltdog-token": app.state.api_token})
        async with remote:
            r = await remote.post("/api/v1/connections/connect", json={"tool": "Claude Code"})
        assert r.status_code == 403
        assert "ANTHROPIC_BASE_URL" not in (home / ".claude/settings.json").read_text()
