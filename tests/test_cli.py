"""The command line must not crash on terminals that cannot show Unicode (common on Windows)."""

import os
import subprocess
import sys


def test_demo_survives_a_legacy_code_page():
    env = dict(os.environ, PYTHONIOENCODING="cp1252")
    r = subprocess.run([sys.executable, "-m", "haltdog", "demo", "loop", "--seconds", "1"],
                       capture_output=True, env=env, timeout=120)
    assert r.returncode == 0, r.stderr.decode("cp1252", "replace")[-800:]
    assert b"With Haltdog" in r.stdout


def test_version_flag():
    r = subprocess.run([sys.executable, "-m", "haltdog", "--version"], capture_output=True, timeout=60)
    assert r.returncode == 0 and b"Haltdog" in r.stdout
