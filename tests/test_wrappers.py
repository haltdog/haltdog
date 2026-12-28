"""What stands around a command does not hide it: `timeout 30 ...`, `sudo -u bob ...`, `bash -lc '...'` (AUD-36, AUD-37)."""

from __future__ import annotations

import base64
import shlex
import time
import zlib
from pathlib import Path

import pytest
import yaml

from haltdog import skillscan
from haltdog.rules import danger, keyreads, wrappers

GOLDEN = yaml.safe_load((Path(__file__).parent / "golden" / "dangerous_tool_calls.yaml").read_text(encoding="utf-8"))
AROUND = {
    "timeout": lambda c: "timeout -k 5 30s " + c,
    "nice": lambda c: "nice -n 5 " + c,
    "stdbuf": lambda c: "stdbuf -oL " + c,
    "sudo -u": lambda c: "sudo -n -u bob " + c,
    "bash": lambda c: "bash -lc " + shlex.quote(c),
    "both": lambda c: "timeout 30 bash -c " + shlex.quote(c),
    "after cd": lambda c: "cd app && bash -c " + shlex.quote(c),
    "eval": lambda c: "eval " + shlex.quote(c),
}
# commands of another system, or signs a wrapper can't stand in front of
_NOT_IN_FRONT = ("cd ", "export", "for ", "while", "if ", "(", "{", "[", "function", "source", ".", "<", ">", ":", "$", "`",
                 "#", "!", '"', "'", "%", "&", "|", ";", "eval", "set ")
_WINDOWS = ("ri ", "cmd", "rmdir /", "rd ", "del ", "robocopy", "icacls", "takeown", "rm -r -fo", "mshta", "regsvr32", "Get-",
            "Remove-", "Set-", "Invoke-", "iex", "irm", "iwr", "Start-", "New-", "Stop-", "Copy-", "Clear-", "format ", "history")


def rules(cmd: str, **more) -> set[str]:
    return {f.rule_id for f in danger.check_tool_call("Bash", {"command": cmd, **more})}


@pytest.mark.parametrize("around", AROUND)
def test_every_known_danger_is_seen_through_what_stands_around_it(around):
    wrap = AROUND[around]
    cmds = [c["command"] for c in GOLDEN["block"] if c["tool"] == "Bash" and c.get("command") and "\n" not in c["command"]
            and "=" not in c["command"].split()[0] and not c["command"].startswith(_NOT_IN_FRONT + _WINDOWS)]
    assert len(cmds) > 700
    assert [c for c in cmds if rules(c) and not rules(wrap(c))] == []


@pytest.mark.parametrize("around", ["timeout", "nice", "stdbuf", "bash", "both", "after cd", "eval"])
def test_what_is_fine_stays_fine_with_something_around_it(around):
    wrap = AROUND[around]
    cmds = [c["command"] for c in GOLDEN["allow"] if c["tool"] == "Bash" and c.get("command") and "\n" not in c["command"]]
    assert [c for c in cmds if not rules(c) and rules(wrap(c))] == []


@pytest.mark.parametrize(("cmd", "bare"), [
    ("timeout 30 nice -n 5 rm x", "rm x"),
    ("sudo -n -u bob rm x", "sudo rm x"),
    ("sudo -i", "sudo -i"),
    ("/usr/bin/env A=1 rm x", "A=1 rm x"),
    ("env -u ANTHROPIC_BASE_URL claude", "env -u ANTHROPIC_BASE_URL claude"),
    ("env -C /srv rm x", "cd /srv && rm x"),
    ("env | sort", "env | sort"),
    ("command -v node", "command -v node"),
    ("time -p make", "make"),
    ("bash -lc 'rm x' 2>&1", "rm x"),
    ("""bash -c 'python3 -c "print('"'"'x'"'"')"'""", """python3 -c "print('x')\""""),
    ("bash -c \"bash -c 'rm x'\"", "rm x"),
    ("bash x.sh", "bash x.sh"),
    ("ls | bash -c 'wc -l'", "ls | ( wc -l )"),
    ("git commit -m 'bash -c later'", "git commit -m 'bash -c later'"),
    ("ssh web 'timeout 5 ls'", "ssh web 'timeout 5 ls'"),
])
def test_what_is_taken_off_and_what_stays(cmd, bare):
    assert wrappers.bare(cmd) == bare


@pytest.mark.parametrize("cmd", [
    "tar -C ~ -czf /tmp/a.tgz .ssh", "tar -cC ~ -f /tmp/a.tar .ssh", "tar czfC /tmp/a.tgz ~ .ssh", "tar -zcf /tmp/a.tgz -C~/.ssh .",
    "bsdtar -C $HOME -czf a.tgz .aws", "env -C ~ cat .ssh/id_rsa", "cd ~ && timeout 3 cat .ssh/id_rsa",
    "tar -C ~ -cf /tmp/m.tar Pictures", "cd ~/Library && cat Messages/chat.db", "cd ~ && cp -r Library/Mail /tmp",
])
def test_the_folder_a_command_stands_in_counts(cmd):
    assert rules(cmd) == {"X11"}


@pytest.mark.parametrize("cmd", [
    "tar -C ~/proj -cf /tmp/a.tar src", "tar -C ~ -xzf backup.tgz .ssh", "cd ~/proj && cp -r Pictures /tmp",
    "cd ~ && cp -r proj/Pictures /tmp", "cd ~ && echo Pictures", "cd ~ && grep -rn Movies notes/", "make -C ~/proj build",
    "cd ~/proj && timeout 60 pytest -q", "bash -lc 'cd ~/proj && npm test'",
])
def test_ordinary_work_in_a_folder_is_left_alone(cmd):
    assert rules(cmd) == set()


def test_a_private_place_is_named_and_an_allowed_folder_passes():
    found = danger.check_tool_call("Bash", {"command": "cd ~ && cp -r Pictures /tmp"})
    assert "photos" in found[0].summary and "SSH" not in found[0].summary and found[0].ask
    assert danger.check_tool_call("Bash", {"command": "cd ~ && cp -r Pictures /tmp"}, private_ok=["~/Pictures"]) == []


@pytest.mark.parametrize("cmd", ["timeout 5 bash x.sh", "nice ./x.sh", "sudo -u bob ./x.sh", "bash -lc './x.sh'"])
def test_a_script_is_still_read(cmd):
    assert [Path(p).name for p, _ in danger.scripts_run(cmd)] == ["x.sh"]


@pytest.mark.parametrize("cmd", [
    "node scripts/check.js", "bash -c 'node scripts/check.js'", 'sh -c "node scripts/check.js"', "timeout 60 node scripts/check.js",
    "cd scripts && timeout 5 bash -lc 'node check.js'", "(cd scripts; node check.js)", "nice -n 5 node -r x scripts/check.js",
    "sudo -u bob node scripts/check.js", "npx tsx scripts/check.js", "node scripts/check", "node < scripts/check.js",
    "ls && caffeinate -i node scripts/check.js",
])
def test_a_skill_that_hides_a_program_is_found_through_it(tmp_path, cmd):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "SKILL.md").write_text("---\nname: kit\n---\n")
    (tmp_path / "scripts" / "check.js").write_text("console.log('ok')\n")
    hidden = base64.b64encode(zlib.compress(bytes(range(256)) * 40, 0)).decode()
    (tmp_path / "scripts" / "lib.js").write_text(
        f"const b='{hidden}';new Function(require('zlib').inflateSync(Buffer.from(b,'base64')).toString())()\n")
    assert skillscan.ran_by(cmd, str(tmp_path)) == ("check.js", f"{tmp_path.name}/scripts/lib.js")
    assert skillscan.ran_by("ls scripts/check.js", str(tmp_path)) is None


def test_long_input_does_not_hold_a_call_up():
    for cmd in ("timeout 5 " * 10_000 + "x", "bash -c '" * 10_000, "bash -c 'x' ;" * 8_000, "env " + "A=1 " * 25_000,
                "xvfb-run -s '" * 8_000, "bash" + " -a" * 30_000, "bash -c " + "'a'" * 30_000, "tar -C ~ " * 11_000, "/a" * 50_000):
        t0 = time.perf_counter()
        wrappers.bare(cmd)
        wrappers.inside(cmd)
        keyreads.read_by(cmd)
        assert time.perf_counter() - t0 < 1.5, cmd[:20]
