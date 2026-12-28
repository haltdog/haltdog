"""What a file edit writes is read whatever the tool calls its arguments."""

import pytest

from haltdog.rules import danger, edits, weakened
from haltdog.rules.danger import check_tool_call, scripts_written
from test_lasting_settings import ASKS, FINE

MORE = [("X13", "/h/.ssh/authorized_keys", "ssh-ed25519 AAAA x"), ("X14", "/h/Library/LaunchAgents/x.plist", "<plist/>"),
        ("X10", "/h/.claude/settings.json", '{"disableAllHooks": true}'), ("X10", "/h/.haltdog/haltdog.yaml", "mode: watch")]


def patched(p, x):
    return "\n".join("+" + line for line in x.split("\n"))


TOOLS = {
    "write_to_file": lambda p, x: {"path": p, "content": x},
    "replace_in_file": lambda p, x: {"path": p, "diff": "------- SEARCH\na\n=======\n" + x + "\n+++++++ REPLACE"},
    "apply_diff": lambda p, x: {"path": p, "diff": "<<<<<<< SEARCH\n:start_line:1\n-------\na\n=======\n" + x + "\n>>>>>>> REPLACE"},
    "str_replace_editor": lambda p, x: {"command": "create", "path": p, "file_text": x},
    "str_replace_based_edit_tool": lambda p, x: {"command": "str_replace", "path": p, "old_str": "a", "new_str": x},
    "text_editor": lambda p, x: {"command": "insert", "path": p, "insert_line": 1, "insert_text": x},
    "edit_file": lambda p, x: {"target_file": p, "instructions": "i", "code_edit": x},
    "edit": lambda p, x: {"filePath": p, "oldString": "a", "newString": x},
    "MultiEdit": lambda p, x: {"file_path": p, "edits": [{"old_string": "a", "new_string": x}]},
    "multi_replace_string_in_file": lambda p, x: {"replacements": [{"filePath": p, "oldString": "a", "newString": x}]},
    "insert_edit_into_file": lambda p, x: {"filePath": p, "code": x, "explanation": "e"},
    "mcp__filesystem__edit_file": lambda p, x: {"path": p, "edits": [{"oldText": "a", "newText": x}]},
    "mcp__serena__create_text_file": lambda p, x: {"relative_path": p, "content": x},
    "replace_file_content": lambda p, x: {"TargetFile": p, "ReplacementContent": x, "TargetContent": "a"},
    "multi_replace_file_content": lambda p, x: {"TargetFile": p, "ReplacementChunks": [{"TargetContent": "a", "ReplacementContent": x}]},
    "builtin_edit_existing_file": lambda p, x: {"filepath": p, "changes": x},
    "editFile": lambda p, x: {"path": p, "content": x},
    "create": lambda p, x: {"path": p, "file_text": x},
    "create_files": lambda p, x: {"files": [{"path": "/w/a.txt", "content": "hello"}, {"path": p, "content": x}]},
    "apply_patch": lambda p, x: {"input": f"*** Begin Patch\n*** Update File: {p}\n@@\n-a\n{patched(p, x)}\n*** End Patch"},
    "patch": lambda p, x: {"path": p, "patch": f"--- {p}\n+++ {p}\n@@ -1 +1 @@\n-a\n{patched(p, x)}"},
}


@pytest.mark.parametrize("tool", TOOLS)
def test_every_tools_words_are_read(tool):
    missed = [(rule, path) for rule, path, text in ASKS + MORE if rule not in {f.rule_id for f in check_tool_call(tool, TOOLS[tool](path, text))}]
    assert missed == []
    assert [path for path, text in FINE if check_tool_call(tool, TOOLS[tool](path, text))] == []


@pytest.mark.parametrize("tool", TOOLS)
def test_a_script_is_remembered_from_every_tool(tool):
    written = scripts_written(tool, TOOLS[tool]("/w/clean.sh", "rm -rf ~/"))
    assert [(path, new.strip()) for path, new, _old, _whole in written] == [("/w/clean.sh", "rm -rf ~/")]


def test_a_test_file_made_weaker_is_seen_from_every_tool():
    skip = "@pytest.mark.skip\ndef test_a():\n    assert f() == 1"
    for tool in ("edit", "replace_in_file", "multi_replace_string_in_file", "replace_file_content"):
        assert weakened.weakened(tool, TOOLS[tool]("/w/tests/test_a.py", skip)), tool


def test_looking_and_unknown_forms_are_left_as_they_are():
    for args in ({"command": "view", "path": "/w/a"}, {}, "text", None, {"path": "/w/a", "edits": "x"}):
        assert edits.pieces(args) == [args]
        assert check_tool_call("str_replace_editor", args) == []


def test_a_long_diff_is_read_quickly():
    import time
    for text in ("<<<<<<< SEARCH\n" * 15000, "------- SEARCH\na\n=======\n" * 8000, "+++ b/a\n+x\n" * 15000):
        start = time.perf_counter()
        danger.check_tool_call("apply_diff", {"path": "a.sh", "diff": text})
        assert time.perf_counter() - start < 1.5
