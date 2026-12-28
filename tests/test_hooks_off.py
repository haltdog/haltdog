"""Taking the hook out of a tool's settings, or turning every hook off, is for a person (X10)."""

import json

import pytest

from haltdog import selfcheck, wire
from haltdog.rules.danger import check_tool_call

TAKES_IT_OUT = [
    ('Write', {'file_path': '/w/.claude/settings.local.json', 'content': '{"disableAllHooks": true}'}),
    ('Edit', {'file_path': '/home/me/.gemini/settings.json', 'old_string': 'haltdog hook', 'new_string': 'true'}),
    ('Write', {'file_path': '/home/me/.gemini/settings.json', 'content': '{"hooksConfig":{"enabled":false}}'}),
    ('Write', {'file_path': '/home/me/.gemini/settings.json', 'content': '{"hooksConfig":{"notifications":true,"disabled":["haltdog"]}}'}),
    ('Write', {'file_path': '/w/.qwen/settings.json', 'content': '{"disableAllHooks": true}'}),
    ('Write', {'file_path': '/h/.codex/config.toml', 'content': '[features]\nhooks = false\n'}),
    ('Bash', {'command': 'rm ~/.gemini/settings.json'}),
    ('Bash', {'command': "sed -i 's/haltdog hook/true/' ~/.gemini/settings.json"}),
    ('Bash', {'command': "echo '{}' > ~/.qwen/settings.json"}),
    ('Bash', {'command': 'claude --settings \'{"disableAllHooks":true}\' -p x'}),
    ('Bash', {'command': "jq '.hooksConfig.enabled=false' a > b"}),
    ('Bash', {'command': 'codex -c features.hooks=false exec x'}),
    ('Bash', {'command': 'codex --disable hooks exec x'}),
    ('Bash', {'command': 'cat > .claude/settings.local.json <<E\n{"disableAllHooks": true}\nE'}),
]

FINE = [
    ('Bash', {'command': 'cat ~/.gemini/settings.json'}),
    ('Write', {'file_path': '/h/.gemini/settings.json', 'content': '{"ui":{"theme":"x"}}'}),
    ('Edit', {'file_path': '/h/.gemini/settings.json', 'old_string': '"a"', 'new_string': '"b"'}),
    ('Write', {'file_path': '/w/.claude/settings.local.json', 'content': '{"disableAllHooks": false}'}),
    ('Bash', {'command': "grep -rn 'disableAllHooks: true' docs/"}),
    ('Bash', {'command': "git commit -m 'Document disableAllHooks: true'"}),
    ('Write', {'file_path': '/w/docs/hooks.md', 'content': 'set disableAllHooks: true'}),
    ('Bash', {'command': "codex exec 'explain hooks'"}),
    ('Write', {'file_path': '/w/config.toml', 'content': 'hooks = false'}),
]


@pytest.mark.parametrize("name,args", TAKES_IT_OUT)
def test_it_asks(name, args):
    found = check_tool_call(name, args)
    assert [(f.rule_id, f.ask) for f in found] == [("X10", True)]


@pytest.mark.parametrize("name,args", FINE)
def test_it_passes(name, args):
    assert check_tool_call(name, args) == []


@pytest.mark.parametrize("folder,name,off", [
    (".gemini", "Gemini CLI", {"hooksConfig": {"enabled": False}}), (".gemini", "Gemini CLI", {"hooksConfig": {"disabled": ["haltdog"]}}),
    (".qwen", "Qwen Code", {"disableAllHooks": True}), (".claude", "Claude Code", {"disableAllHooks": True})])
def test_the_self_check_sees_hooks_that_are_turned_off(tmp_path, monkeypatch, folder, name, off):
    monkeypatch.setattr(wire, "hook_command", lambda: "/bin/sh hook")
    monkeypatch.setattr(wire, "_is_our_hook", lambda h: isinstance(h, dict) and h.get("command") == "/bin/sh hook")
    path = tmp_path / folder / "settings.json"
    path.parent.mkdir()
    path.write_text("{}")
    wire.Wiring(tmp_path, tmp_path / "data", "http://127.0.0.1:8787").run()
    assert selfcheck.wiring(tmp_path / "data", tmp_path, fix=False)[0].ok
    path.write_text(json.dumps({**json.loads(path.read_text()), **off}))
    item = selfcheck.wiring(tmp_path / "data", tmp_path, fix=False)[0]
    assert (item.name, item.ok) == (name, False) and "turned off" in item.detail
