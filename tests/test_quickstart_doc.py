"""docs/quickstart-30s.md, followed as it is written: its commands run, the loop is stopped, undo puts the files back."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from haltdog import __main__ as cli
from haltdog import service

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "quickstart-30s.md").read_text(encoding="utf-8")


def _run(monkeypatch, capsys, command: str, *more: str) -> str:
    words = command.split()
    assert words[:2] == ["npx", "haltdog"]
    monkeypatch.setattr(sys, "argv", ["haltdog", *words[2:], *more])
    cli.main()
    return capsys.readouterr().out


def test_the_quickstart_does_what_it_says(tmp_path, monkeypatch, capsys):
    commands = re.findall(r"```bash\n(.+)\n```", DOC)
    assert commands == ["npx haltdog setup", "npx haltdog demo loop", "npx haltdog setup --undo"]
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".cursor").mkdir()
    settings = home / ".claude" / "settings.json"
    settings.write_text(json.dumps({"model": "opus", "env": {"MINE": "1"}}, indent=2) + "\n")
    before = settings.read_bytes()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(home / ".haltdog"))
    for var in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(service, "uninstall", lambda _home: "No longer starts at login.")  # not this computer's own

    said = _run(monkeypatch, capsys, commands[0], "--no-service", "--no-open")
    assert "Claude Code:" in said and "Cursor:" in said
    wired = json.loads(settings.read_text())
    assert wired["env"]["ANTHROPIC_BASE_URL"].startswith("http://127.0.0.1:") and wired["env"]["MINE"] == "1"

    said = _run(monkeypatch, capsys, commands[1], "--seconds", "4")
    assert "STOPPED by Haltdog" in said and "Without Haltdog: $" in said and re.search(r"in [\d.]+ ms", said)

    _run(monkeypatch, capsys, commands[2])
    assert settings.read_bytes() == before and not (home / ".cursor" / "hooks.json").exists()


def test_what_the_documents_link_to_is_there():
    for name in ("quickstart-30s.md", "demo-60s.md"):
        text = (ROOT / "docs" / name).read_text(encoding="utf-8")
        for link in re.findall(r"\]\((?!https?:)([^)#]+)", text):
            assert (ROOT / "docs" / link).exists(), f"{name}: {link}"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for path in re.findall(r"haltdog/haltdog/(?:blob/)?main/([\w./-]+)", readme):
        assert (ROOT / path).exists(), path
    app = (ROOT / "src/haltdog/dashboard/static/app.js").read_text(encoding="utf-8")
    assert "Send test signal" in app
    film = (ROOT / "scripts/demo/record.mjs").read_text(encoding="utf-8")
    assert "The same simulated agent, twice. One second here is one minute." in film
