"""Turning on Haltdog Pro from its license key, with nothing for the customer to type in a terminal.

The key is kept where Haltdog Pro looks for it, then (only when Pro is not installed yet) Pro is downloaded from
haltdog.com and installed next to Haltdog. This is the one time Haltdog itself contacts haltdog.com, and only
because the person asked for it; the key goes in the body of an HTTPS request, never in an address."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import ipaddress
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
from urllib.parse import urlsplit

from . import __version__, brand, ed25519, net

KEY_FILE = "pro-license.txt"
URL = "https://haltdog.com/api/pro/download"
_KEY = re.compile(r"HDPRO-[A-Za-z0-9_-]{20,3000}\.[A-Za-z0-9_-]{40,200}")
_WHEEL = re.compile(r"haltdog_pro-[0-9][\w.+-]{0,40}-py3-none-any\.whl")

# D4B1-P1-10: two kinds of signing key, kept apart.
# - License keys are signed online, at purchase, by haltdog.com (the PRO_SIGNING_KEY secret); the same list as
#   haltdog_pro.license.PUBLIC_KEYS.
# - The Pro package should be signed offline when it is built, by a key that never sits on a server, so that a stolen
#   online key cannot ship code that Haltdog installs (docs/pro-wheel-signing.md). None is made yet: until one is
#   listed here, a download signed by the license key is accepted, as 0.3.x did; once one is, only it is.
LICENSE_PUBLIC_KEYS = {"k1": "k0QzKokOtFjLhoyYs8FEt0IjYl3hmb5OpEHf60iq8wI"}
WHEEL_PUBLIC_KEYS: dict[str, str] = {}
PUBLIC_KEYS = LICENSE_PUBLIC_KEYS  # the older name
SIGNED = b"haltdog-pro-wheel:v1\n"  # what is signed: this, the file name, a newline, its SHA-256 in hex
# What the Pro package needs that Haltdog does not bring. Installed by name, from PyPI, only when missing: the
# package itself goes in with --no-deps, so nothing its metadata names is fetched on its say-so (D4B1-P1-10).
PRO_DEPENDENCIES = ("cryptography>=42",)
_DEP_MODULES = {"cryptography>=42": "cryptography"}


def wheel_keys() -> dict[str, str]:
    """The keys a downloaded Pro package may be signed with."""
    return dict(WHEEL_PUBLIC_KEYS) if WHEEL_PUBLIC_KEYS else dict(LICENSE_PUBLIC_KEYS)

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


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def secure_url(url: str) -> bool:
    """HTTPS, or plain HTTP to this computer only (a test server): the key and the package never cross a
    network in the clear."""
    parts = urlsplit(url)
    return parts.scheme == "https" or (parts.scheme == "http" and _loopback(parts.hostname or ""))


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not secure_url(newurl):
            raise urllib.error.URLError(f"refused a redirect to {urlsplit(newurl).scheme}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch(url: str, body: bytes) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "content-type": "application/json", "user-agent": f"{brand.SLUG}/{__version__} pro-install"})
    try:
        https = urllib.request.HTTPSHandler(context=net.ssl_context())
        with urllib.request.build_opener(_HttpsOnlyRedirects(), https).open(req, timeout=60) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(50_000_000)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read(4096)


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return p.returncode, (p.stdout + p.stderr)[-2000:]


def _pip_commands(wheel: Path | str, *, deps: bool = False) -> list[list[str]]:
    """Ways to install into the Python Haltdog runs on: pip if it has one, else uv (uv tool installs have no pip).
    The Pro package goes in with --no-deps; its few needs are installed by name (``deps``), as wheels only."""
    py = sys.executable
    extra = ["--only-binary", ":all:"] if deps else ["--no-deps"]
    cmds = [[py, "-m", "pip", "install", "--disable-pip-version-check", "--quiet", *extra, str(wheel)]]
    uv = shutil.which("uv")
    if uv:
        cmds.append([uv, "pip", "install", "--quiet", *extra, "--python", py, str(wheel)])
    cmds.append([py, "-m", "ensurepip", "--upgrade"])  # then pip again
    cmds.append(cmds[0])
    return cmds


def _missing_dependencies() -> list[str]:
    return [req for req in PRO_DEPENDENCIES if importlib.util.find_spec(_DEP_MODULES.get(req, req)) is None]


def _install_one(target: str, run: Runner, *, deps: bool = False) -> tuple[bool, str]:
    last = ""
    for cmd in _pip_commands(target, deps=deps):
        code, out = run(cmd)
        if code == 0 and "ensurepip" not in cmd:
            return True, ""
        last = out
    return False, last


def _unb64(text: str) -> bytes:
    text = text.strip()
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def signed_by_haltdog(name: str, data: bytes, headers: dict[str, str], keys: dict[str, str] | None = None) -> bool:
    """The package's SHA-256 matches what haltdog.com says it sent, and haltdog.com's signing key signed that
    name and hash (x-haltdog-sha256, x-haltdog-signature: <key id>.<signature>)."""
    digest = hashlib.sha256(data).hexdigest()
    if headers.get("x-haltdog-sha256", "").strip().lower() != digest:
        return False
    kid, _, sig = headers.get("x-haltdog-signature", "").strip().partition(".")
    pub = (keys if keys is not None else wheel_keys()).get(kid)
    if not pub or not sig:
        return False
    try:
        return ed25519.verify(_unb64(pub), SIGNED + name.encode() + b"\n" + digest.encode(), _unb64(sig))
    except (ValueError, TypeError):
        return False


def install(key: str, data_dir: Path, *, url: str | None = None, fetch: Fetch = _fetch, run: Runner = _run,
            have_pro: Callable[[], bool] = installed, keys: dict[str, str] | None = None) -> str:
    """Keep the key, and install Pro if it is not there yet. Returns what happened, in one sentence."""
    key = clean_key(key)
    save_key(data_dir, key)
    if have_pro():
        return "Your license key is saved."
    url = url or os.environ.get(f"{brand.ENV_PREFIX}PRO_URL", URL)
    if not secure_url(url):
        raise ProError("Haltdog Pro is only downloaded over HTTPS. Check the address in HALTDOG_PRO_URL.")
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
    if not signed_by_haltdog(name_s, data, headers, keys):
        raise ProError("The download was not signed by Haltdog, so it was not installed. Try again later; if it "
                       "keeps happening, something between this computer and haltdog.com changed it.")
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
    for need in _missing_dependencies():
        ok, last = _install_one(need, run, deps=True)
        if not ok:
            raise ProError(f"Haltdog Pro needs {need}, which did not install: "
                           f"{last.strip().splitlines()[-1][:200] if last.strip() else 'no installer'}. "
                           f"Install it by hand: {sys.executable} -m pip install '{need}'")
    ok, last = _install_one(str(wheel), run)
    if ok:
        return "Haltdog Pro is installed and your license key is saved."
    raise ProError(f"Haltdog Pro downloaded but did not install: {last.strip().splitlines()[-1][:200] if last.strip() else 'no installer'}. "
                   f"Install it by hand: {sys.executable} -m pip install --no-deps {wheel}")


def under_service() -> bool:
    """Started at login by `haltdog setup` (launchd or systemd), which starts it again when it exits."""
    return os.environ.get(f"{brand.ENV_PREFIX}SERVICE") == "1"
