"""The Docker image installs requirements.lock.txt with --no-deps: a dependency missing there is missing in the image."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_the_docker_image_gets_every_dependency():
    wanted = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    lock = (ROOT / "requirements.lock.txt").read_text(encoding="utf-8")
    have = {re.sub(r"[-_.]+", "-", n).lower(): v for n, v in re.findall(r"^([A-Za-z0-9._-]+)==(\S+)", lock, re.M)}
    for dep in wanted:
        name = re.sub(r"[-_.]+", "-", re.match(r"[A-Za-z0-9._-]+", dep).group(0)).lower()
        assert name in have, f"{name} is not in requirements.lock.txt: run `make lock`"
    uv = {p["name"]: p.get("version") for p in tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]}
    assert {n: uv.get(n) for n in have} == have  # the versions that were tested
