"""How Haltdog reaches the internet from this computer.

On a company network that can mean a proxy, and a certificate the company added to its computers to read the traffic.
Agents already work there, so Haltdog follows the same settings: the proxy of the terminal `haltdog setup` ran in (the
service that starts at login gets nothing from a terminal, so they are saved for it), and the certificates this computer
trusts. Calls to this computer itself never go to a proxy."""

from __future__ import annotations

import contextlib
import functools
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

FILE = "network.json"
LOOPBACK = ("127.0.0.1", "localhost", "::1")
_PROXIES = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY")
_CERTS = ("SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")

# for an address on this computer or the local network
direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _get(env: Mapping[str, str], var: str) -> str:
    return (env.get(var.lower()) or env.get(var) or "").strip()  # the small spelling first, like curl and Python


def proxied(env: Mapping[str, str]) -> str | None:
    """The proxy that ``env`` names, as host:port (never the name and password it may hold), or None."""
    for var in _PROXIES:
        value = _get(env, var)
        if value:
            parts = urlsplit(value if "://" in value else f"http://{value}")
            with contextlib.suppress(ValueError):
                return f"{parts.hostname or 'proxy'}{f':{parts.port}' if parts.port else ''}"
            return parts.hostname or "proxy"
    return None


def no_proxy_hosts(value: str) -> list[str]:
    return [h for h in re.split(r"[,\s]+", value or "") if h]


def bypassed(host: str, value: str) -> bool:
    """``value`` (a NO_PROXY) keeps calls to ``host`` away from the proxy: named itself, by a suffix or by a range."""
    for h in no_proxy_hosts(value):
        name = h.lower().lstrip("*").lstrip(".")
        if h == "*" or host == h.strip("[]") or name and (host == name or host.endswith(f".{name}")):
            return True
        with contextlib.suppress(ValueError):
            if "/" in h and ipaddress.ip_address(host) in ipaddress.ip_network(h, strict=False):
                return True
    return False


def no_proxy_for(url: str, env: Mapping[str, str], own: Mapping[str, str] | None = None) -> str | None:
    """The NO_PROXY a program needs so that its calls to ``url`` go straight there: what it has now and that host. None
    when it uses no proxy or gets there already. ``own``: variables in the program's own settings, which win."""
    own = own or {}
    if not proxied({**env, **own}):
        return None
    now, host = _get(own, "NO_PROXY") or _get(env, "NO_PROXY"), urlsplit(url).hostname or ""
    if bypassed(host, now):
        return None
    sep = "," if "," in now or not re.search(r"\s", now) else " "  # both are in use
    return sep.join([*filter(None, [now.strip(",")]), host, *(["localhost"] if host == "127.0.0.1" else [])])


# ---------------------------------------------------------------- for the service that starts at login
def save(data_dir: Path, env: Mapping[str, str] | None = None) -> None:
    """Keep this terminal's proxy and certificate settings for the service; a proxy address can hold a password, so
    the file is the person's alone. A terminal with none of them clears what an earlier one left."""
    env = os.environ if env is None else env
    found = {v: _get(env, v) for v in (*_PROXIES, "NO_PROXY")} if proxied(env) else {}
    found |= {v: env[v] for v in _CERTS if env.get(v) and os.access(env[v], os.R_OK)}
    path = Path(data_dir) / FILE
    found = {k: v for k, v in found.items() if v}
    if not found:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f"{FILE}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(found, f, indent=2)
    os.replace(tmp, path)


def load(data_dir: Path) -> None:
    """Take over the saved settings, except where this process was given its own."""
    try:
        saved = json.loads((Path(data_dir) / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(saved, dict):
        return
    own_proxy = proxied(os.environ) is not None
    for var in (*_PROXIES, "NO_PROXY", *_CERTS):
        value = saved.get(var)
        if isinstance(value, str) and value and not _get(os.environ, var) and not (own_proxy and var not in _CERTS):
            os.environ[var] = value


# ---------------------------------------------------------------- certificates and clients
@functools.lru_cache(maxsize=1)
def ssl_context() -> ssl.SSLContext:
    """The certificates this computer trusts and the ones Haltdog brings, together (pip does the same). SSL_CERT_FILE
    or SSL_CERT_DIR names the only ones to trust, as it does for curl and OpenSSL."""
    import certifi

    only = {"cafile": os.environ.get("SSL_CERT_FILE") or None, "capath": os.environ.get("SSL_CERT_DIR") or None}
    if any(only.values()):
        with contextlib.suppress(OSError):  # a file that is gone: go on as if it was not set
            ctx = ssl.create_default_context(**only)
            ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT  # Python 3.13+ refuses many companies' own certificates
            return ctx
    try:
        import truststore

        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except Exception:  # noqa: BLE001 - a system it does not know
        ctx = ssl.create_default_context()
    for path in (certifi.where(), *(os.environ.get(v) for v in _CERTS[2:])):
        if path:
            with contextlib.suppress(OSError, ssl.SSLError):
                ctx.load_verify_locations(path)
    return ctx


@functools.lru_cache(maxsize=1)
def keep_alive() -> tuple[tuple[int, int, int], ...]:
    """Socket options for a connection that says nothing for minutes, as the model makers' own libraries set them: a
    router does not forget it while the model thinks, and one that died (the laptop slept, the network changed) is
    noticed in about 90 seconds instead of ten minutes. Only the options this system takes."""
    tcp = socket.IPPROTO_TCP
    wanted = [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]
    idle = getattr(socket, "TCP_KEEPIDLE", None) or getattr(socket, "TCP_KEEPALIVE", None)  # the second: macOS
    for opt, value in ((idle, 30), (getattr(socket, "TCP_KEEPINTVL", None), 10), (getattr(socket, "TCP_KEEPCNT", None), 6),
                       (getattr(socket, "TCP_USER_TIMEOUT", None), 90_000),  # Linux: data nobody acknowledges
                       (0x80 if sys.platform == "darwin" else None, 90)):  # macOS: TCP_RXT_CONNDROPTIME, the same
        if opt is not None:
            wanted.append((tcp, opt, value))
    taken = []
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        for o in wanted:
            with contextlib.suppress(OSError):
                s.setsockopt(*o)
                taken.append(o)
    return tuple(taken)


def client(**kw: Any):
    """An httpx client that follows this computer's proxy and certificates, and reaches this computer directly."""
    import httpx

    here = {f"all://{f'[{h}]' if ':' in h else h}": None for h in (*LOOPBACK, "host.docker.internal")}
    c = httpx.AsyncClient(verify=ssl_context(), mounts={**here, **kw.pop("mounts", {})}, **kw)
    # httpx takes socket options only with a transport of one's own, and then no longer follows the proxy settings
    for transport in (c._transport, *c._mounts.values()):  # noqa: SLF001
        pool = getattr(transport, "_pool", None)
        if hasattr(pool, "_socket_options"):
            pool._socket_options = keep_alive()  # noqa: SLF001
    return c


# ---------------------------------------------------------------- when it does not work
def explain(exc: BaseException, url: str) -> str:
    """Why ``url`` could not be reached, for a person."""
    host = urlsplit(url).hostname or url
    chain, seen = [], exc
    while seen is not None and len(chain) < 8:
        chain.append(f"{type(seen).__name__} {seen}")
        seen = seen.__cause__ or seen.__context__
    text = " ".join(chain).lower()
    via = None if host in LOOPBACK or bypassed(host, _get(os.environ, "NO_PROXY")) else proxied(os.environ)
    if "metadata service" in text:
        return (f"{host} leads to a cloud's metadata service, which hands out this machine's own keys, and not to a "
                f"model. Nothing was sent")
    if "certificate" in text:
        return (f"this computer does not trust the certificate that came back for {host}. On a company network, ask IT "
                f"for its root certificate and add it to this computer")
    if via and ("407" in text or "proxy authentication" in text):
        return f"the proxy {via} wants a sign-in. Put its name and password in HTTPS_PROXY and run setup again"
    if via:
        return (f"it goes through the proxy {via}, which did not let it through or did not answer. If this computer is "
                f"on another network now, run setup again from a terminal there")
    if any(w in text for w in ("name or service", "nodename nor servname", "getaddrinfo", "name resolution",
                               "no address associated")):
        return f"{host} could not be looked up. Is this computer online?"
    if "timeout" in text:
        return f"{host} did not answer in time"
    if "refused" in text:
        return f"nothing answers at {urlsplit(url).netloc or host}. Is it running?" if host in LOOPBACK else \
            f"{host} refused the connection"
    return f"the connection to {host} failed. On a company network, run setup from a terminal where its proxy is set"
