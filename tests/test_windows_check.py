"""scripts/windows_check.py is run by hand on real Windows computers and by GitHub's: keep it running elsewhere too."""
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "scripts" / "windows_check.py"


def test_it_runs_and_says_what_it_left_out(tmp_path):
    out = tmp_path / "r.json"
    p = subprocess.run([sys.executable, str(SCRIPT), "--out", str(out), "--no-task"], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    said = json.loads(out.read_text(encoding="utf-8"))
    assert said["failed"] == 0 and any(r["check"] == "logon task" and r["ok"] is None for r in said["rows"])

