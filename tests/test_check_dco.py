"""The DCO check for pull requests: every non-merge commit is signed off by its author."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_dco.py"
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _check(repo, base):
    return subprocess.run([sys.executable, str(SCRIPT), base, "HEAD"], cwd=repo, capture_output=True, text=True)


def test_unsigned_commits_are_named_and_signed_ones_pass(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.name", "Ada Lovelace")
    _git(tmp_path, "config", "user.email", "ada@example.com")
    (tmp_path / "a").write_text("1")
    _git(tmp_path, "add", "a")
    _git(tmp_path, "commit", "-q", "-m", "base")
    base = _git(tmp_path, "rev-parse", "HEAD")
    (tmp_path / "a").write_text("2")
    _git(tmp_path, "commit", "-q", "-a", "-s", "-m", "signed")
    assert _check(tmp_path, base).returncode == 0
    (tmp_path / "a").write_text("3")
    _git(tmp_path, "commit", "-q", "-a", "-m", "not signed\n\nSigned-off-by: Someone Else <x@example.com>")
    r = _check(tmp_path, base)
    assert r.returncode == 1 and "Signed-off-by: Ada Lovelace <ada@example.com>" in r.stdout
    assert r.stdout.count("needs:") == 1
