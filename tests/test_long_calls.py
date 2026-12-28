"""A call padded until the check takes longer than the coding tool waits for it would run unchecked."""

import time

import pytest

from haltdog.rules.danger import check_tool_call

MB = 1_000_000


@pytest.mark.parametrize("pad", ["a", "\n", "x ", "git status; ls -la\n", "a@b.", "echo '", "QUJD"])
@pytest.mark.parametrize("where", ["start", "middle", "end"])
def test_a_padded_command_is_stopped_in_time(pad, where):
    fill = pad * (MB // len(pad) // 2)
    text = {"start": f"rm -rf ~/\n{fill}{fill}", "middle": f"{fill}\nrm -rf ~/\n{fill}", "end": f"{fill}{fill}\nrm -rf ~/"}[where]
    started = time.perf_counter()
    found = check_tool_call("Bash", {"command": text})
    assert time.perf_counter() - started < 4
    assert found and not any(f.ask for f in found)


def test_a_long_command_with_nothing_seen_in_it_asks():
    found = check_tool_call("Bash", {"command": "echo " + "a" * MB})
    assert [f.ask for f in found] == [True] and "1,000,005 characters" in found[0].summary


def test_a_long_file_or_message_is_no_command():
    text = "The quick brown fox.\n" * 50_000
    assert check_tool_call("Write", {"file_path": "a.txt", "content": text}) == []
    assert check_tool_call("mcp__docs__create_page", {"title": "x", "body": text}) == []


def test_many_short_parts_are_checked_as_before():
    assert check_tool_call("Bash", {"command": "ls", "notes": ["a" * 200_000] * 3}) == []
