"""Connect another computer from the hub's dashboard with one click, over SSH.

Only when a person presses the button for that one computer, and only with what is already there: a key or agent this
computer's user can log in with, and a host key it already knows. No password is asked for or tried, no key is made or
copied, and an unknown host key is refused, not accepted. There it runs `haltdog join` for this hub, with an invite
code that lets in one computer; the code goes over standard input, not into a command line of this computer."""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path

from . import __version__, brand
from .rules.mask import mask_part

log = logging.getLogger("haltdog")

NO_ANSWER = "It did not answer over SSH. It may be asleep, or remote login is off."
RUN_S = 420  # a computer with neither uv nor Python gets one first
_WORD = re.compile(r"[A-Za-z0-9_][\w.@-]{0,200}")
Runner = Callable[[list[str], str], tuple[int, str]]

_OPTIONS = ["-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=6",
            "-o", "ServerAliveInterval=15", "-o", "PreferredAuthentications=publickey",
            "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no"]


def _run(cmd: list[str], text: str) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, input=text.encode(), capture_output=True, timeout=RUN_S,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return 124, "It took too long."
    except OSError as e:
        return 127, str(e)
    return p.returncode, (p.stdout + b"\n" + p.stderr).decode("utf-8", "replace")[-20_000:]


def names_for(ip: str, name: str, home: Path, run: Runner = _run, also: Sequence[str] = ()) -> list[str]:
    """What to call the computer: first the names in the person's own SSH settings that lead to it (they carry the
    user name and key), then its address and its .local name. Not the bare name: a device can call itself what it
    likes, and that could be the name of a server elsewhere. ``also``: its other addresses."""
    ssh = shutil.which("ssh") or "ssh"
    local = f"{name}.local" if name and _WORD.fullmatch(name) and "." not in name and "@" not in name else ""
    same = {ip.lower(), *also, *([local.lower()] if local else [])}
    out: list[str] = []
    try:
        text = (home / ".ssh" / "config").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    hosts = [h for m in re.finditer(r"^\s*Host[ \t=]+(.+)$", text, re.M | re.I) for h in m[1].split()]
    for alias in dict.fromkeys(h for h in hosts if _WORD.fullmatch(h)):
        if len(out) >= 5:
            break
        code, said = run([ssh, "-G", alias], "")  # prints the settings, connects to nobody
        host = re.search(r"^hostname (\S+)$", said, re.M | re.I)
        if code == 0 and host and host[1].lower() in same:
            out.append(alias)
    return list(dict.fromkeys([*out, ip, *also, *([local] if local else [])]))


def script(windows: bool, url: str, code: str, here: bool = False) -> str:
    """``here``: a person runs it in a window of their own on that computer (joinpage.py), not over SSH."""
    spec = f"{brand.SLUG}@{__version__}"
    pip = f"{brand.SLUG}=={__version__}"
    if windows and here:
        return (f"$ErrorActionPreference = 'Continue'\n"
                f"$env:Path += \";$HOME\\.local\\bin\"\n"
                f"if (-not (Get-Command npx -ErrorAction SilentlyContinue) -and -not (Get-Command uv -ErrorAction SilentlyContinue)) "
                f"{{ irm https://astral.sh/uv/install.ps1 | iex }}\n"
                f"if (Get-Command npx -ErrorAction SilentlyContinue) {{ npx.cmd -y {spec} join {url} --invite {code} }} "
                f"else {{ uv tool install --quiet --force {pip}; "
                f"& (Join-Path (uv tool dir --bin) '{brand.SLUG}.exe') join {url} --invite {code} }}\n")
    if windows:
        # on one line: PowerShell runs what it reads from there line by line, so an "elseif" on the next one is an error
        return (f"$ErrorActionPreference = 'Continue'; "
                f"if (Get-Command npx -ErrorAction SilentlyContinue) {{ npx -y {spec} join {url} --invite {code} }} "
                f"elseif (Get-Command uv -ErrorAction SilentlyContinue) {{ uv tool install --quiet --force {pip}; "
                f"& (Join-Path (uv tool dir --bin) '{brand.SLUG}.exe') join {url} --invite {code} }} "
                f"else {{ Write-Output 'haltdog-needs-npx'; exit 3 }}; exit $LASTEXITCODE\n")
    # a computer with neither gets uv, in that user's own folder: it was asked for with the button
    return (f'PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$HOME/.volta/bin"; export PATH\n'
            f'for d in "$HOME"/.nvm/versions/node/*/bin; do [ -d "$d" ] && PATH="$PATH:$d"; done\n'
            f"if ! command -v npx >/dev/null 2>&1 && ! command -v uv >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then "
            f"curl -LsSf https://astral.sh/uv/install.sh </dev/null | sh >/dev/null 2>&1; fi\n"
            f"if command -v npx >/dev/null 2>&1; then npx -y {spec} join {url} --invite {code} </dev/null\n"
            f"elif command -v uv >/dev/null 2>&1; then uv tool install --quiet --force {pip} </dev/null && "
            f'"$(uv tool dir --bin)/{brand.SLUG}" join {url} --invite {code} </dev/null\n'
            f"else echo haltdog-needs-npx; exit 3; fi\n")


def why(code: int, said: str) -> str:
    """What went wrong, in words a person can act on."""
    low = said.lower()
    if "haltdog-needs-npx" in low:
        return "That computer has no Node.js (npx) and could not get uv, so nothing could be installed there."
    if f"has a {brand.NAME} of its own".lower() in low:
        return (f"That computer has a {brand.NAME} of its own, and its agents go through that one. Nothing was changed. To "
                f"send them here instead, run `{brand.SLUG} setup --undo` there first.")
    if code == 127:
        return "There is no ssh program on this computer."
    if "host key verification failed" in low or "no matching host key" in low or "host key is known" in low:
        return ("This computer has never logged in there over SSH, so it can't be sure that it is the right one. Log in "
                "there once by hand, or run the line on that computer.")
    if "permission denied" in low:
        return "That computer does not accept an SSH key of this computer's user. No password was tried."
    if any(w in low for w in ("timed out", "refused", "no route", "could not resolve", "unreachable")):
        return NO_ANSWER
    if any(w in low for w in ("closed by remote host", "connection reset", "broken pipe", "not responding")) or (
            code == 255 and "connection to" in low and "closed" in low):
        return "The connection broke off before the end. Press Connect again."
    if code == 124:
        return "It took too long."
    return "The set-up there stopped before the end."


def connect(ip: str, name: str, windows: bool, url: str, code: str, home: Path, run: Runner = _run,
            also: Sequence[str] = ()) -> tuple[bool, str]:
    """(connected, what to tell the person)."""
    ssh = shutil.which("ssh") or "ssh"
    text = script(windows, url, code)
    shell = ["powershell", "-NoProfile", "-NonInteractive", "-Command", "-"] if windows else ["sh", "-s"]
    said = NO_ANSWER
    for host in names_for(ip, name, home, run, also):
        got, out = run([ssh, *_OPTIONS, "--", host, *shell], text)
        out = out.replace(code, "…")
        if got == 0 and re.search(rf"joined {re.escape(brand.NAME)}", out):
            return True, ""
        log.info("connecting %s over SSH ended with %s: %s", host, got, mask_part(out[-600:], out[-3000:]))
        if said == NO_ANSWER:  # of several names for it, the one that did answer says what is wrong
            said = why(got, out)
        if got != 255:  # logged in: another name for the same computer would do no better
            break
    return False, said
