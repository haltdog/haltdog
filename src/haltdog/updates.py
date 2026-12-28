"""Bring this Haltdog up to date: `haltdog update`, or Settings > Updates in the dashboard.

Haltdog never looks for updates by itself. It asks pypi.org only when a person runs the command or presses the
button, sending nothing but the request itself.

An update must not take a computer's agents offline, so after the new version is installed it is loaded once in a
separate process; one that does not load is replaced by the version that ran before, and only then is Haltdog
restarted."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

from . import __version__, brand, net

INDEX = f"https://pypi.org/pypi/{brand.SLUG}/json"
NOTES = f"https://github.com/{brand.SLUG}/{brand.SLUG}/releases/tag/v{{version}}"
_FINAL = re.compile(r"\d{1,5}\.\d{1,5}\.\d{1,5}")

Fetch = Callable[[str], bytes]
Runner = Callable[[list[str]], tuple[int, str]]


class UpdateError(Exception):
    """Something the person can act on, in plain words."""


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


def newer(candidate: str, current: str) -> bool:
    """A released X.Y.Z above ``current``. Pre-releases and anything unreadable never count."""
    if not _FINAL.fullmatch(candidate or ""):
        return False
    base = re.match(r"\d+\.\d+\.\d+", current or "")
    return base is not None and _key(candidate) > _key(base.group(0))


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"accept": "application/json", "user-agent": brand.SLUG})
    with urllib.request.urlopen(req, timeout=10, context=net.ssl_context()) as r:
        return r.read(20_000_000)


def latest(fetch: Fetch = _fetch) -> str:
    """The newest released version on pypi.org that has not been withdrawn (yanked)."""
    try:
        data = json.loads(fetch(INDEX))
    except (OSError, urllib.error.URLError) as exc:
        raise UpdateError(f"Could not reach pypi.org to look for a newer version ({exc.__class__.__name__}). Check "
                          f"the internet connection and try again.") from exc
    except ValueError as exc:
        raise UpdateError("pypi.org sent an answer that could not be read. Try again later.") from exc
    releases = data.get("releases") if isinstance(data, dict) else None
    good = [v for v, files in (releases or {}).items()
            if _FINAL.fullmatch(v) and isinstance(files, list)
            and any(isinstance(f, dict) and not f.get("yanked") for f in files)]
    if not good:
        raise UpdateError("pypi.org lists no released version. Try again later.")
    return max(good, key=_key)


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=600)
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)
    return p.returncode, (p.stdout + p.stderr)[-2000:]


def version_of(python: str, run: Runner = _run) -> str | None:
    """The Haltdog version installed for ``python``, or None. -I: nothing from the current folder is imported."""
    code, out = run([python, "-I", "-c", f"import importlib.metadata as m; print(m.version('{brand.SLUG}'))"])
    last = out.strip().splitlines()[-1].strip() if out.strip() else ""
    return last if code == 0 and re.match(r"\d+\.\d+\.\d+", last) else None


def _loads(python: str, run: Runner) -> tuple[bool, str]:
    """The installed version starts far enough to serve: its command answers and the whole app is imported, each in
    a process of its own. Only these two names are used, because the version asked is newer than this code."""
    for args in (["-m", brand.SLUG, "--version"], ["-c", f"import {brand.SLUG}.app"]):
        code, out = run([python, "-I", *args])
        if code != 0:
            return False, out
    return True, ""


def _put(python: str, version: str, run: Runner) -> tuple[bool, str]:
    spec = f"{brand.SLUG}=={version}"
    flags = ["--only-binary", brand.SLUG]
    pip = [python, "-m", "pip", "install", "--disable-pip-version-check", "--quiet", *flags, spec]
    cmds = [pip]
    uv = shutil.which("uv")
    if uv:
        cmds.append([uv, "pip", "install", "--quiet", *flags, "--python", python, spec])
    cmds += [[python, "-m", "ensurepip", "--upgrade"], pip]  # a uv tool install has no pip until this
    last = ""
    for cmd in cmds:
        code, out = run(cmd)
        if code == 0 and "ensurepip" not in cmd:
            return True, ""
        last = out or last
    return False, last


def _last_line(text: str) -> str:
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    return lines[-1][:200] if lines else "no reason given"


def install(version: str, *, python: str | None = None, current: str | None = None, run: Runner = _run) -> str:
    """Install ``version`` for ``python`` and check that it loads; on any failure the version before is put back.
    Returns the version now installed. Nothing is restarted here."""
    python = python or sys.executable
    before = current or version_of(python, run) or __version__
    if not newer(version, before):
        raise UpdateError(f"{brand.NAME} {before} is already the newest.")
    ok, out = _put(python, version, run)
    why = "" if ok else f"it did not install ({_last_line(out)})"
    if ok and version_of(python, run) != version:
        ok, why = False, "the installer said it was done, but the version did not change"
    if ok:
        ok, out = _loads(python, run)
        why = "" if ok else f"it does not start on this computer ({_last_line(out)})"
    if ok:
        _mark_runtime(python, version)
        return version
    if version_of(python, run) == before and _loads(python, run)[0]:
        raise UpdateError(f"{brand.NAME} {version} was not installed: {why}. {before} is unchanged and keeps running.")
    if _FINAL.fullmatch(before) and _put(python, before, run)[0] and _loads(python, run)[0]:
        raise UpdateError(f"{brand.NAME} {version} was not kept: {why}. {before} was put back and keeps running.")
    raise UpdateError(f"{brand.NAME} {version} was not installed: {why}, and {before} could not be put back. The "
                      f"{brand.NAME} running now keeps running until it is restarted; before that, install it again: "
                      f"{python} -m pip install {brand.SLUG}=={before}")


def put_back(version: str, *, python: str | None = None, run: Runner = _run) -> bool:
    """Install the version that ran before again, after a newer one that did not answer once started."""
    python = python or sys.executable
    done = bool(_FINAL.fullmatch(version)) and _put(python, version, run)[0] and _loads(python, run)[0]
    if done:
        _mark_runtime(python, version)
    return done


def _mark_runtime(python: str, version: str) -> None:
    """The copy `npx haltdog setup` keeps names its version in .installed, which the npx launcher reads."""
    marker = Path(python).parent.parent / ".installed"
    try:
        if marker.is_file() and marker.read_text(encoding="utf-8").startswith(f"{brand.SLUG}=="):
            marker.write_text(f"{brand.SLUG}=={version}\n", encoding="utf-8")
    except OSError:
        pass


def from_source(python: str | None = None, run: Runner = _run) -> bool:
    """Runs from a folder of source code (pip install -e): updated with git, never from pypi.org."""
    code, out = run([python or sys.executable, "-I", "-c",
                     f"import importlib.metadata as m; print(m.distribution('{brand.SLUG}').read_text("
                     f"'direct_url.json') or '')"])
    try:
        return code == 0 and bool(json.loads(out)["dir_info"]["editable"])
    except (ValueError, KeyError, TypeError):
        return False


def by_hand(version: str, *, container: bool = False, source: bool = False, temporary: bool = False) -> str:
    """Why Haltdog does not update this copy itself, and the line that does; "" when it can."""
    if container:
        return (f"This {brand.NAME} runs in a container: pull ghcr.io/{brand.SLUG}/{brand.SLUG}:{version} and start "
                f"the container again on the same data volume.")
    if source:
        return f"This {brand.NAME} runs from its source code: update it with git pull."
    if temporary:
        return f"This copy is made new for each run: use npx {brand.SLUG}@{version} (or uvx {brand.SLUG}@{version})."
    return ""
