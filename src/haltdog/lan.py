"""Other computers on the network (`haltdog run --lan`): agents on them call through this Haltdog, and the
dashboard asks them for a password. This computer never needs one.

Nobody has to pick the password: one is made the first time, kept in the data folder (owner only), printed when
Haltdog starts and shown on this computer's dashboard (Settings), where a new one can be made.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import time
from pathlib import Path
from typing import Any

COOKIE = "haltdog_lan"
COOKIE_DAYS = 30
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i: read aloud or typed from a phone
# Without a password from another computer: agents' calls, finding this Haltdog and joining it
OPEN_PATHS = ("/healthz", "/api/v1/hello", "/api/v1/join", "/api/v1/machines/report", "/api/v1/machines/prove",
              "/api/v1/machines/paused", "/login", "/favicon.ico",
              "/join", "/join/sh", "/join/ps", "/join/state")  # what joinpage.py says there depends on the address


def is_this_computer(host: str | None) -> bool:
    if not host:
        return True  # in-process callers (tests, the demo) have no address
    if host in ("localhost", "testclient"):
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _new_password() -> str:
    return "-".join("".join(secrets.choice(_ALPHABET) for _ in range(4)) for _ in range(3))


class LanAccess:
    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / "lan.json"
        self._failures: dict[str, list[float]] = {}
        data = self._load()
        if not data.get("password") or not data.get("secret"):
            data = self.new_password()
        self.password: str = data["password"]
        self.secret: bytes = bytes.fromhex(data["secret"])

    def _load(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def new_password(self) -> dict[str, Any]:
        """A new password; everyone signed in on another computer signs in again."""
        data = {"password": _new_password(), "secret": secrets.token_hex(32), "created_ms": int(time.time() * 1000)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, self.path)
        self.password, self.secret = data["password"], bytes.fromhex(data["secret"])
        return data

    def _sign(self, expires: int) -> str:
        return hmac.new(self.secret, str(expires).encode(), hashlib.sha256).hexdigest()

    def cookie_value(self) -> str:
        expires = int(time.time()) + COOKIE_DAYS * 86_400
        return f"{expires}.{self._sign(expires)}"

    def cookie_ok(self, value: str | None) -> bool:
        if not value or "." not in value:
            return False
        expires, _, sig = value.partition(".")
        try:
            when = int(expires)
        except ValueError:
            return False
        return when > time.time() and hmac.compare_digest(sig, self._sign(when))

    def check(self, password: str, client: str) -> bool:
        """The password, with at most 10 wrong tries per address in 10 minutes."""
        now = time.time()
        tries = [t for t in self._failures.get(client, []) if 0 <= now - t < 600]
        if len(tries) >= 10:
            self._failures[client] = tries
            return False
        given = "".join((password or "").lower().split())
        ok = hmac.compare_digest(given.replace("-", ""), self.password.replace("-", ""))
        if not ok:
            tries.append(now)
            self._failures[client] = tries
            if len(self._failures) > 10_000:
                self._failures.clear()
        return ok


_NOT_THE_LAN = re.compile(r"(?i)^(lo|docker|br-|bridge|veth|virbr|vmnet|vnic|utun|tun|tap|wg|tailscale|zt|ppp|ipsec|gif|stf|awdl|llw|ap\d|cni|flannel)")


def address_towards(ip: str) -> str:
    """This computer's own address on the way to ``ip`` (no packet is sent), or ""."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((ip, 9))
            return s.getsockname()[0]
    except OSError:
        return ""


def _interface_addresses() -> list[str]:
    """One address of each network card, on Linux and macOS: with a VPN on, the way out is not the local network."""
    try:
        import fcntl  # noqa: PLC0415 - not on Windows, where the computer's name leads to all of them

        ask = {"linux": 0x8915, "darwin": 0xC0206921}[sys.platform]  # SIOCGIFADDR
        names = [n for _, n in socket.if_nameindex() if not _NOT_THE_LAN.match(n)]
    except (ImportError, KeyError, OSError):
        return []
    out = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for name in names:
            try:
                got = fcntl.ioctl(s.fileno(), ask, name.encode()[:15].ljust(40, b"\0"))
            except OSError:  # it has no address now
                continue
            out.append(socket.inet_ntoa(got[20:24]))
    return out


def lan_addresses() -> list[str]:
    """This computer's addresses on the local network (no packet is sent)."""
    found: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # TEST-NET-1: picks the outgoing interface, sends nothing
            found.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in found and not ipaddress.ip_address(ip).is_loopback:
                found.append(ip)
    except OSError:
        pass
    for ip in _interface_addresses():
        a = ipaddress.ip_address(ip)
        if ip not in found and not a.is_loopback and not a.is_link_local:
            found.append(ip)
    return found


def login_page(error: str = "", nxt: str = "/", lang: str = "en") -> str:
    from html import escape

    from . import brand
    from .lang import words
    msg = f'<p class="err">{escape(words(error, lang))}</p>' if error else ""
    ask = words(f"Enter the password shown in Settings on the computer {brand.NAME} runs on.", lang)
    return f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{brand.NAME} · {words("Sign in", lang)}</title><style>
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#F4F6FA;font:16px -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#1B2433}}
form{{background:#fff;border:1px solid #E3E8F0;border-radius:20px;padding:32px;width:min(360px,90vw);box-shadow:0 8px 30px rgba(20,30,50,.08)}}
h1{{font-size:22px;margin:0 0 6px}}p{{color:#5B6577;margin:0 0 18px;line-height:1.45}}
input{{width:100%;box-sizing:border-box;font:inherit;padding:12px 14px;border:1px solid #CBD3E0;border-radius:12px;margin-bottom:14px}}
button{{width:100%;font:inherit;font-weight:600;padding:12px;border:0;border-radius:12px;background:#1B2433;color:#fff;cursor:pointer}}
.err{{color:#C4271D}}</style></head><body><form method="post" action="/login">
<h1>{brand.NAME}</h1><p>{ask}</p>{msg}
<input type="hidden" name="next" value="{escape(nxt)}">
<input name="password" type="password" autocomplete="current-password" placeholder="xxxx-xxxx-xxxx" autofocus required aria-label="{words("Password", lang)}">
<button type="submit">{words("Sign in", lang)}</button></form></body></html>"""
