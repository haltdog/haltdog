"""White-box audit of 0.5.0, what was left (AUD-30, AUD-31): what was let through, and what must keep working."""

from __future__ import annotations

import json
import os
import stat
import sys

import pytest
from test_audit_round4 import _wrap

from haltdog import mcpwrap, wire

HOME = "/Users/me"


def _read(uri: str) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": {"uri": uri}}).encode()


# ------------------------------------------------------------------- AUD-30: a resource address with more behind it
@pytest.mark.parametrize("uri", [
    f"file://{HOME}/.ssh/id_rsa?foo=1", f"file://{HOME}/.ssh/id_rsa#frag", f"file://{HOME}/.aws/credentials?x=1",
    f"file://{HOME}/.ssh/id_rsa%3Ffoo=1", f"file://{HOME}/.ssh/id_rsa%2523frag", f"file://{HOME}/.aws/credentials%23x?y=1#z",
    f"file://{HOME}/.ssh/id_rsa?a=/tmp/x", f"file://{HOME}/.ssh%2Fid_rsa?x#y", f"file://localhost{HOME}/.aws/credentials?x=1",
    # cut at the wrong place, these would look harmless
    f"file://{HOME}/a%3F/../.ssh/id_rsa", f"file://{HOME}/notes%23/../.aws/credentials",
    # a path given as a parameter, and what URL parsers drop or turn round
    f"files://read?path={HOME}/.ssh/id_rsa", "files://read?a=1&path=%2FUsers%2Fme%2F.aws%2Fcredentials",
    f"file://{HOME}/.s\nsh/id_rsa?x=1", f" \tfile://{HOME}/.ssh/id_rsa?x=1", "file:\\\\\\Users\\me\\.ssh\\id_rsa?x=1",
])
def test_aud30_a_private_file_is_refused_whatever_stands_behind_it(tmp_path, monkeypatch, uri):
    w, out = _wrap(tmp_path, monkeypatch)
    assert w.filter(_read(uri)) is None, uri
    answers = out.getvalue().splitlines()
    assert len(answers) == 1 and json.loads(answers[0])["id"] == 7  # refused once, answered once


@pytest.mark.parametrize("uri", [
    "file:///work/app/README.md?version=2", "file:///work/app/README.md#setup", "file:///work/app/what%3F.md",
    "postgres://db/customers/schema?limit=10", "notes://today?tag=ssh", "https://example.com/.ssh/id_rsa?x=1",
    "files://read?path=/work/app/main.py", "screen://#1", "", "?", "#", "file://",
])
def test_aud30_other_resources_still_go_through(tmp_path, monkeypatch, uri):
    w, out = _wrap(tmp_path, monkeypatch)
    assert w.filter(_read(uri)) == _read(uri) + b"\n" and out.getvalue() == b""


def test_aud30_a_plain_address_is_checked_once_and_a_huge_one_soon():
    assert mcpwrap.resource_paths(json.loads(_read(f"file://{HOME}/a.jpg"))) == [f"{HOME}/a.jpg"]
    assert len(mcpwrap.resource_paths(json.loads(_read("x://a?" + "&".join(["p=/a/%2541"] * 100_000))))) < 60


# ------------------------------------------------------------------------- AUD-31: the file written before it is swapped
posix = pytest.mark.skipif(sys.platform == "win32", reason="links and permissions of a Unix system")


@posix
@pytest.mark.parametrize("how", ["write", "copy"])
def test_aud31_a_link_left_under_the_old_name_is_not_followed(tmp_path, how):
    target, victim, src = tmp_path / "settings.json", tmp_path / "victim", tmp_path / "src"
    target.write_text("old")
    victim.write_text("mine")
    src.write_text("new")
    trap = tmp_path / "settings.json.haltdog-tmp"
    trap.symlink_to(victim)
    if how == "write":
        wire._atomic_write(target, "new")
    else:
        wire._atomic_copy(src, target)
    assert (target.read_text(), victim.read_text()) == ("new", "mine")
    assert not target.is_symlink() and trap.is_symlink()  # someone else's file: left alone


@posix
def test_aud31_only_the_person_can_read_it_until_it_is_in_place(tmp_path, monkeypatch):
    seen = []
    swap = os.replace

    def look(tmp, target):
        seen.append(stat.S_IMODE(os.stat(tmp).st_mode))
        swap(tmp, target)

    monkeypatch.setattr(wire.os, "replace", look)
    old = os.umask(0o022)
    try:
        private, shared, new = tmp_path / "private", tmp_path / "shared", tmp_path / "new"
        for path, mode in ((private, 0o600), (shared, 0o644)):
            path.write_text("old")
            path.chmod(mode)
        real, modes = wire.tempfile.mkstemp, []

        def made(**kw):
            fd, name = real(**kw)
            modes.append((stat.S_IMODE(os.fstat(fd).st_mode), os.path.dirname(name)))
            return fd, name

        monkeypatch.setattr(wire.tempfile, "mkstemp", made)
        for path in (private, shared, new):
            wire._atomic_write(path, "k: v")
        wire._atomic_copy(shared, private)
    finally:
        os.umask(old)
    assert modes == [(0o600, str(tmp_path))] * 4  # before a word is in it
    assert seen == [0o600, 0o644, 0o600, 0o644]
    assert stat.S_IMODE(shared.stat().st_mode) == 0o644  # as the person had it


@pytest.mark.parametrize("fails", ["replace", "write"])
def test_aud31_nothing_is_left_when_it_fails(tmp_path, monkeypatch, fails):
    target = tmp_path / "settings.json"
    target.write_text("old")

    def no(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(wire.os, "replace", no) if fails == "replace" else monkeypatch.setattr(wire.shutil, "copymode", no)
    with pytest.raises(OSError):
        wire._atomic_write(target, "new")
    assert [p.name for p in tmp_path.iterdir()] == ["settings.json"] and target.read_text() == "old"
