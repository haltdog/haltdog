"""Turning on Haltdog Pro from its license key, with nothing for the customer to type in a terminal.

The key is kept where Haltdog Pro looks for it, then (only when Pro is not installed yet) Pro is downloaded from
haltdog.com and installed next to Haltdog. This is the one time Haltdog itself contacts haltdog.com, and only
because the person asked for it; the key goes in the body of an HTTPS request, never in an address."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path

from . import __version__, brand

KEY_FILE = "pro-license.txt"
URL = "https://haltdog.com/api/pro/download"
_KEY = re.compile(r"HDPRO-[A-Za-z0-9_-]{20,3000}\.[A-Za-z0-9_-]{40,200}")
_WHEEL = re.compile(r"haltdog_pro-[0-9][\w.+-]{0,40}-py3-none-any\.whl")

Fetch = Callable[[str, bytes], tuple[int, dict[str, str], bytes]]
Runner = Callable[[list[str]], tuple[int, str]]


class ProError(Exception):
    """Something the person can act on, in plain words."""


def installed() -> bool:
    return importlib.util.find_spec("haltdog_pro") is not None


def clean_key(key: str) -> str:
    key = "".join((key or "").split())
    if not _KEY.fullmatch(key):
        raise ProError("That is not a Haltdog Pro license key. Copy it again from the page shown after checkout.")
    return key


def save_key(data_dir: Path, key: str) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / KEY_FILE
    tmp = path.with_name(KEY_FILE + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key + "\n")
    os.replace(tmp, path)


def _fetch(url: str, body: bytes) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "content-type": "application/json", "user-agent": f"{brand.SLUG}/{__version__} pro-install"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(50_000_000)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read(4096)


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return p.returncode, (p.stdout + p.stderr)[-2000:]


def _pip_commands(wheel: Path) -> list[list[str]]:
    """Ways to install into the Python Haltdog runs on: pip if it has one, else uv (uv tool installs have no pip)."""
    py = sys.executable
    cmds = [[py, "-m", "pip", "install", "--disable-pip-version-check", "--quiet", str(wheel)]]
    uv = shutil.which("uv")
    if uv:
        cmds.append([uv, "pip", "install", "--quiet", "--python", py, str(wheel)])
    cmds.append([py, "-m", "ensurepip", "--upgrade"])  # then pip again
    cmds.append(cmds[0])
    return cmds


def install(key: str, data_dir: Path, *, url: str | None = None, fetch: Fetch = _fetch, run: Runner = _run,
            have_pro: Callable[[], bool] = installed) -> str:
    """Keep the key, and install Pro if it is not there yet. Returns what happened, in one sentence."""
    key = clean_key(key)
    save_key(data_dir, key)
    if have_pro():
        return "Your license key is saved."
    url = url or os.environ.get(f"{brand.ENV_PREFIX}PRO_URL", URL)
    body = json.dumps({"key": key, "haltdog": __version__,
                       "python": f"{sys.version_info.major}.{sys.version_info.minor}"}).encode()
    try:
        status, headers, data = fetch(url, body)
    except OSError as exc:
        raise ProError(f"Could not reach haltdog.com to download Haltdog Pro ({exc.__class__.__name__}). "
                       "Check the internet connection and try again.") from exc
    if status != 200:
        try:
            why = json.loads(data).get("error", "")
        except (ValueError, AttributeError):
            why = ""
        raise ProError(why or f"haltdog.com did not give Haltdog Pro (HTTP {status}). Try again later.")
    name = re.search(r'filename="?([^";]+)"?', headers.get("content-disposition", ""))
    name_s = Path(name.group(1)).name if name else ""
    if not _WHEEL.fullmatch(name_s):
        raise ProError("The download was not a Haltdog Pro package. Try again later.")
    folder = data_dir / "downloads"
    folder.mkdir(parents=True, exist_ok=True)
    wheel = folder / name_s
    wheel.write_bytes(data)
    try:
        with zipfile.ZipFile(wheel) as z:
            if not any(n.startswith("haltdog_pro/") for n in z.namelist()):
                raise zipfile.BadZipFile("no haltdog_pro")
    except zipfile.BadZipFile as exc:
        wheel.unlink(missing_ok=True)
        raise ProError("The download was damaged. Try again.") from exc
    last = ""
    for cmd in _pip_commands(wheel):
        code, out = run(cmd)
        if code == 0 and "ensurepip" not in cmd:
            return "Haltdog Pro is installed and your license key is saved."
        last = out
    raise ProError(f"Haltdog Pro downloaded but did not install: {last.strip().splitlines()[-1][:200] if last.strip() else 'no installer'}. "
                   f"Install it by hand: {sys.executable} -m pip install {wheel}")


def under_service() -> bool:
    """Started at login by `haltdog setup` (launchd or systemd), which starts it again when it exits."""
    return os.environ.get(f"{brand.ENV_PREFIX}SERVICE") == "1"
