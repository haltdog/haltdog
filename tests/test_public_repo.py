"""Company papers and paid code live in a private repository; nothing of theirs may land in this public one."""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PRIVATE = ("dataroom", "data-room", "marketing", "enterprise", "chrome-mv3", "haltdog_pro")


def test_no_folder_or_file_of_the_private_repository_is_here():
    listed = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True)
    if listed.returncode or not listed.stdout.strip():
        pytest.skip("not a git checkout")
    found = [f for f in listed.stdout.splitlines()
             if any(part.split(".")[0].lower() in PRIVATE for part in f.split("/"))]
    assert found == []
