"""A long option cut short, as GNU's programs and git accept it (AUD-40)."""

import pytest

from haltdog.rules import danger
from haltdog.rules.longopts import in_full


def rules(cmd):
    return {f.rule_id for f in danger.check_tool_call("Bash", {"command": cmd})}


@pytest.mark.parametrize("cmd, rule", [
    ("tar --dir=~ -cf x.tar .ssh", "X11"), ("tar --dir ~ -cf x.tar .ssh", "X11"), ("tar --direc=~ -cf x.tar .ssh", "X11"),
    ("tar --cre --fi x.tar --dir=~ .ssh", "X11"), ("tar --creat --file=x.tar ~/.ssh", "X11"), ("tar c --di=~ .ssh | base64", "X11"),
    ("cp --recur ~/.ssh /tmp/x", "X11"), ("cp --arch ~/.ssh /tmp/x", "X11"), ("grep --recur . ~/.ssh", "X11"),
    ("zip --recurse x.zip ~/.ssh", "X11"), ("env --chd=$HOME cat .ssh/id_rsa", "X11"),
    ("gpg --armor --export-secret-keys", "X11"), ("gpg --arm --export-secret-k > k.asc", "X11"),
    ("rm --recur --for ~/", "X04"), ("rm --rec --fo ~", "X04"), ("rm --r --f ~", "X04"), ("sudo /bin/rm --recur --forc /", "X04"),
    ("chmod --recur 777 /", "X04"), ("chown --recur me /", "X04"), ("bash -c 'rm --recur --for ~/'", "X04"),
    ("git push --forc origin main", "X04"), ("git push --force-with origin main", "X04"), ("git -C app push --del origin main", "X04"),
    ("git reset --har HEAD~3", "X04"), ("git clean --forc -dx", "X04"), ("git clean --force -dx", "X04")])
def test_a_short_form_is_the_option(cmd, rule):
    assert rule in rules(cmd)


def test_a_list_of_words():
    assert {f.rule_id for f in danger.check_tool_call("run", {"argv": ["rm", "--recur", "--for", "/home/me"]})} == {"X04"}


@pytest.mark.parametrize("cmd", [
    "rm --recursive --force build", "rm --recur --for node_modules", "git push --force-with-lease origin feature", "git push --tags", "tar --exclude=x -czf a.tgz src",
    "git commit -m 'rm --recur --for is short for -rf'", "grep --col pattern src", "docker rm --forc x", "gpg --armor --export me@example.com",
    "git push --dry origin feature", "npm run clean --if-present", "gpg --list-secret-keys"])
def test_what_is_fine_stays_fine(cmd):
    assert rules(cmd) == set()


def test_only_the_options_change():
    assert in_full("rm --recur a; echo --recur") == "rm --recursive a; echo --recur"
    assert in_full("rm -- --recur") == "rm -- --recur"
    assert in_full("ls --recur") == "ls --recur"
