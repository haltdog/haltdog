"""Edges of `haltdog setup`, `--undo` and `join` met on real computers (2026-12-24, before installing on the
owner's Mac): settings the person changed after setup survive an undo, hooks of their own are never touched,
unusual files are left alone rather than broken, and a second setup with a new address is undone in one go."""

import json

import pytest

from haltdog import wire

BASE = "http://192.168.0.33:8787"


def _claude(home, data):
    (home / ".claude").mkdir(parents=True, exist_ok=True)
    (home / ".claude" / "settings.json").write_text(json.dumps(data, indent=2))


def _read(home):
    return json.loads((home / ".claude" / "settings.json").read_text())


# a Claude Code settings file like the owner's: an OpenAI address of its own and two hooks already there
MINE = {"env": {"OPENAI_BASE_URL": "http://127.0.0.1:9000/v1", "OPENAI_API_KEY": "local"},
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "~/bin/guard.sh"}]}],
                  "SessionStart": [{"hooks": [{"type": "command", "command": "~/bin/hello.sh"}]}]},
        "permissions": {"allow": ["Bash(ls:*)"]}}


def test_existing_hooks_and_settings_are_kept(tmp_path):
    home, data = tmp_path / "home", tmp_path / "data"
    _claude(home, MINE)
    wire.Wiring(home, data, BASE).run(["claude-code"])
    s = _read(home)
    assert s["env"]["OPENAI_BASE_URL"] == "http://127.0.0.1:9000/v1"  # theirs, untouched
    assert s["env"]["ANTHROPIC_BASE_URL"] == f"{BASE}/anthropic"
    start = s["hooks"]["SessionStart"]  # theirs first and untouched; ours says when Haltdog isn't answering
    assert start[0] == MINE["hooks"]["SessionStart"][0] and start[1]["hooks"][0]["command"].endswith("haltdog hook")
    pre = s["hooks"]["PreToolUse"]
    assert pre[0] == MINE["hooks"]["PreToolUse"][0] and "haltdog" in pre[1]["hooks"][0]["command"]
    assert s["permissions"] == MINE["permissions"]
    wire.undo(data)
    assert _read(home) == MINE


def test_undo_keeps_what_the_person_changed_after_setup(tmp_path):
    home, data = tmp_path / "home", tmp_path / "data"
    _claude(home, MINE)
    wire.Wiring(home, data, BASE, machine="macbook").run(["claude-code"])
    s = _read(home)
    s["permissions"]["allow"].append("Bash(npm test:*)")  # the person allows a command a week later
    s["model"] = "opus"
    s["hooks"]["PreToolUse"].append({"matcher": "Edit", "hooks": [{"type": "command", "command": "fmt"}]})
    (home / ".claude" / "settings.json").write_text(json.dumps(s, indent=2))
    done = wire.undo(data)
    assert any("your later changes kept" in d for d in done), done
    after = _read(home)
    assert after["permissions"]["allow"] == ["Bash(ls:*)", "Bash(npm test:*)"] and after["model"] == "opus"
    assert "ANTHROPIC_BASE_URL" not in after["env"] and "ANTHROPIC_CUSTOM_HEADERS" not in after["env"]
    assert after["env"]["OPENAI_BASE_URL"] == "http://127.0.0.1:9000/v1"
    cmds = [h["command"] for e in after["hooks"]["PreToolUse"] for h in e["hooks"]]
    assert cmds == ["~/bin/guard.sh", "fmt"]  # theirs, old and new; Haltdog's gone
    assert list((data / "backups").glob("undo-*/**/.claude/settings.json"))  # the file as it was before the undo


def test_undo_puts_back_an_address_the_person_had_before(tmp_path):
    home, data = tmp_path / "home", tmp_path / "data"
    _claude(home, {"env": {"ANTHROPIC_BASE_URL": "https://gateway.example.com"}})
    wire.Wiring(home, data, BASE).run(["claude-code"])
    s = _read(home)
    s["theme"] = "dark"
    (home / ".claude" / "settings.json").write_text(json.dumps(s))
    wire.undo(data)
    after = _read(home)
    assert after["env"]["ANTHROPIC_BASE_URL"] == "https://gateway.example.com" and after["theme"] == "dark"
    assert "hooks" not in after


def test_an_address_the_person_changed_themselves_is_theirs(tmp_path):
    home, data = tmp_path / "home", tmp_path / "data"
    _claude(home, {})
    wire.Wiring(home, data, BASE).run(["claude-code"])
    s = _read(home)
    s["env"]["ANTHROPIC_BASE_URL"] = "https://their-own-gateway.example.com"
    (home / ".claude" / "settings.json").write_text(json.dumps(s))
    wire.undo(data)
    assert _read(home)["env"]["ANTHROPIC_BASE_URL"] == "https://their-own-gateway.example.com"


def test_setup_twice_with_a_new_address_is_undone_in_one_go(tmp_path):
    home, data = tmp_path / "home", tmp_path / "data"
    _claude(home, MINE)
    (home / ".openclaw").mkdir()
    (home / ".openclaw" / ".env").write_text("ANTHROPIC_API_KEY=sk-x\n")
    before = {p: p.read_text() for p in home.rglob("*") if p.is_file()}
    wire.Wiring(home, data, BASE).run(["claude-code", "openclaw"])
    wire.Wiring(home, data, "http://192.168.0.40:8787").run(["claude-code", "openclaw"])  # the hub moved
    assert "192.168.0.40" in (home / ".openclaw" / ".env").read_text()
    wire.undo(data)
    assert {p: p.read_text() for p in home.rglob("*") if p.is_file()} == before


def test_codex_and_openclaw_lines_added_later_are_kept(tmp_path):
    home, data = tmp_path / "home", tmp_path / "data"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text('model = "gpt-5"\n')
    (home / ".openclaw").mkdir()
    (home / ".openclaw" / ".env").write_text("export ANTHROPIC_BASE_URL=https://api.anthropic.com\n")
    wire.Wiring(home, data, BASE).run(["codex", "openclaw"])
    with (home / ".codex" / "config.toml").open("a") as f:
        f.write('\n[profiles.deep]\nmodel = "gpt-5-pro"\n')
    with (home / ".openclaw" / ".env").open("a") as f:
        f.write("TELEGRAM_BOT_TOKEN=x\n")
    wire.undo(data)
    codex = (home / ".codex" / "config.toml").read_text()
    assert "openai_base_url" not in codex and '[profiles.deep]' in codex and codex.startswith('model = "gpt-5"')
    env = (home / ".openclaw" / ".env").read_text()
    assert "export ANTHROPIC_BASE_URL=https://api.anthropic.com" in env and "TELEGRAM_BOT_TOKEN=x" in env
    assert BASE not in env and "OPENAI_BASE_URL" not in env


def test_cursor_hooks_of_its_own_survive_undo(tmp_path):
    home, data = tmp_path / "home", tmp_path / "data"
    (home / ".cursor").mkdir(parents=True)
    wire.Wiring(home, data, BASE).run(["cursor"])
    hooks = json.loads((home / ".cursor" / "hooks.json").read_text())
    hooks["hooks"]["afterFileEdit"] = [{"command": "./format.sh"}]
    (home / ".cursor" / "hooks.json").write_text(json.dumps(hooks))
    wire.undo(data)
    after = json.loads((home / ".cursor" / "hooks.json").read_text())
    assert after["hooks"] == {"afterFileEdit": [{"command": "./format.sh"}]}


def test_a_file_haltdog_alone_wrote_is_removed_on_undo_even_if_edited(tmp_path):
    home, data = tmp_path / "home", tmp_path / "data"
    (home / ".copilot").mkdir(parents=True)
    wire.Wiring(home, data, BASE).run(["copilot"])
    f = home / ".copilot" / "hooks" / "haltdog.json"
    f.write_text(f.read_text().replace("10", "20"))
    wire.undo(data)
    assert not f.exists()


def test_a_settings_file_broken_after_setup_is_left_for_the_person(tmp_path):
    home, data = tmp_path / "home", tmp_path / "data"
    _claude(home, {})
    wire.Wiring(home, data, BASE).run(["claude-code"])
    (home / ".claude" / "settings.json").write_text("{ broken")
    done = wire.undo(data)
    assert (home / ".claude" / "settings.json").read_text() == "{ broken"
    assert any("left as it is" in d or "could not restore" in d for d in done)


@pytest.mark.parametrize("bad", ['{"env": "not a mapping"}', "[1, 2]", '{"hooks": []}'])
def test_odd_settings_files_are_not_broken(tmp_path, bad):
    home, data = tmp_path / "home", tmp_path / "data"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(bad)
    w = wire.Wiring(home, data, BASE)
    w.run(["claude-code"])
    text = (home / ".claude" / "settings.json").read_text()
    if text != bad:
        json.loads(text)  # anything written is still valid JSON
    wire.undo(data)
    assert (home / ".claude" / "settings.json").read_text() == bad


def test_an_old_record_without_checksums_still_undoes(tmp_path):
    home, data = tmp_path / "home", tmp_path / "data"
    _claude(home, MINE)
    wire.Wiring(home, data, BASE).run(["claude-code"])
    rec = json.loads((data / wire.MANIFEST).read_text())
    for c in rec:
        c.pop("sha"), c.pop("base")
    (data / wire.MANIFEST).write_text(json.dumps(rec))  # as 0.2.0 wrote it
    wire.undo(data)
    assert _read(home) == MINE


def test_undo_with_nothing_recorded(tmp_path):
    assert wire.undo(tmp_path) == []
    (tmp_path / wire.MANIFEST).write_text("{}")
    assert wire.undo(tmp_path) == []


def test_join_that_finds_nothing_says_how_to_go_on(monkeypatch, tmp_path):
    import argparse

    from haltdog import __main__ as cli
    from haltdog import join

    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(join, "find", lambda port=8787, timeout=0.6: [])
    with pytest.raises(SystemExit) as e:
        cli._join(argparse.Namespace(undo=False, url=None, port=8787))
    assert "setup --lan" in str(e.value) and "join 192.168.1.20" in str(e.value)
    assert "Local Network" in cli._none_found("darwin") and "Local Network" not in cli._none_found("linux")


def test_join_with_a_bare_address_adds_the_port(monkeypatch, tmp_path):
    import argparse

    from haltdog import __main__ as cli
    from haltdog import join

    seen = []
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(join, "probe", lambda url, timeout=0.6: seen.append(url))
    with pytest.raises(SystemExit) as e:
        cli._join(argparse.Namespace(undo=False, url="192.168.0.33", port=8787))
    assert seen == ["http://192.168.0.33:8787"] and "this computer can reach" in str(e.value)
