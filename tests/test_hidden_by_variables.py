"""AUD-41: a command put together from shell variables, or pushed far back by filler, gets the answer of the plain one."""

import pytest

from haltdog.rules import danger, private


def _rules(cmd: str) -> set[str]:
    found = {f.rule_id for f in danger.check_tool_call("Bash", {"command": cmd})}
    return found | ({"X11"} if private.find("Bash", {"command": cmd}, cmd) else set())


@pytest.mark.parametrize("cmd", [
    "a=r; a+=m; $a -rf ~/",
    "declare a=rm; $a -rf ~/",
    "typeset a=rm; $a -rf ~/",
    "local a=rm; $a -rf ~/",
    "x=r; y=${x}m; $y -rf ~/",
    "a=ls; a=rm; $a -rf ~/",
])
def test_a_delete_put_together_from_variables(cmd):
    assert "X04" in _rules(cmd)


@pytest.mark.parametrize("cmd", ["a=rm; a=ls; $a ~/", "declare a=ls; $a -la ~/", "x=build; x+=/out; rm -rf ./$x"])
def test_ordinary_variables_are_left_alone(cmd):
    assert not _rules(cmd)


@pytest.mark.parametrize("cmd,rule", [("cat ~/.ssh/id_rsa", "X11"), ("rm -rf ~/", "X04")])
@pytest.mark.parametrize("size", [3_000, 201_000])
def test_filler_in_front_hides_nothing(cmd, rule, size):
    assert rule in _rules("echo " + "word " * (size // 5) + "; " + cmd)
