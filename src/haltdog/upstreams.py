"""The address an agent already used, kept when `haltdog setup` puts Haltdog in between.

Many people point Claude Code, Codex or OpenClaw at another address than the model maker's: their company's gateway, or
GLM, Kimi, DeepSeek and others with a compatible API. Each such address becomes a provider of its own on this computer,
so Haltdog sends the agent's calls, with the key they carry, exactly where they went before."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from .config import ProviderConfig, Settings

FILE = "upstreams.json"
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
_OWN_MODELS = {11434, 1234}  # the ports of Ollama and LM Studio: models on this computer, with no bill
# On this computer only ports that model servers and gateways use are taken over by themselves (AUD-27): Ollama, LM
# Studio, LiteLLM, vLLM, llama.cpp, Claude Code Router, Jan and SGLang. Any other goes under `providers` by hand.
MODEL_PORTS = _OWN_MODELS | {4000, 8000, 8080, 3456, 1337, 30000}
# Where clouds hand out a machine's own keys, besides the link-local addresses
_METADATA = {"metadata", "metadata.google.internal", "metadata.azure.internal", "instance-data",
             "instance-data.ec2.internal", "100.100.100.200", "168.63.129.16", "192.0.0.192", "fd00:ec2::254"}
# The same as addresses, for the one a call really reached (AWS, Azure, Google, Alibaba, Oracle, Tencent)
_KEY_SERVERS = {i for i in _METADATA if i[0].isdigit() or ":" in i} | {
    "169.254.169.254", "169.254.170.2", "169.254.170.23", "169.254.0.23", "fd00:ec2::23", "fd20:ce::254"}


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address a host name spells, also as 2852039166, 0xa9fea9fe, 127.1 or an IPv4 inside an IPv6."""
    host = host.strip("[]").rstrip(".").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"(?i)(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", host):
            return None
        try:
            return ipaddress.IPv4Address(socket.inet_aton(host))
        except (OSError, ValueError):
            return None
    if isinstance(ip, ipaddress.IPv6Address):
        inner = ip.ipv4_mapped or ip.sixtofour
        if inner is None and ip in ipaddress.ip_network("64:ff9b::/96"):
            inner = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        return inner or ip
    return ip


def on_this_computer(host: str) -> bool:
    name, ip = host.lower().rstrip("."), _ip(host)
    return name == "localhost" or name.endswith(".localhost") or bool(ip and ip.is_loopback)


def never(host: str) -> bool:
    """An address no model answers at, and that a proxy must not reach: a cloud's metadata service, link-local,
    0.0.0.0, multicast (AUD-27)."""
    ip = _ip(host)
    if host.lower().rstrip(".") in _METADATA or (ip is not None and str(ip) in _METADATA):
        return True
    return ip is not None and (ip.is_link_local or ip.is_unspecified or ip.is_multicast
                               or (ip.version == 4 and ip.is_reserved))


def hands_out_keys(address: str) -> bool:
    """Whether this address, which a provider's name led to, is a cloud's metadata service. Other link-local ones are
    fine there: two computers joined by a cable have them."""
    ip = _ip(address)
    return ip is not None and str(ip) in _KEY_SERVERS


def is_metadata(host: str) -> bool:
    """The same for a host as a call spells it: a name, an address, or an address written as a number."""
    return host.lower().rstrip(".") in _METADATA or hands_out_keys(host)


def _plain(url: str) -> str:
    parts = urlsplit(url.strip())
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"


def keepable(url: str) -> bool:
    """A plain web address. One with a password or a query in it is not taken over: Haltdog shows its providers'
    addresses, and could not send the query on. Nor is one where no model is (``never``), or another port of this
    computer than a model server's."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return False
    host = parts.hostname or ""
    if never(host) or (on_this_computer(host) and port not in MODEL_PORTS):
        return False
    return (parts.scheme.lower() in ("http", "https") and bool(parts.hostname) and "@" not in parts.netloc
            and not parts.query and not parts.fragment and not re.search(r"[\s$<>{}\"']", url.strip()))


def load(data_dir: Path) -> dict[str, ProviderConfig]:
    from .config import ProviderConfig

    try:
        rows = json.loads((Path(data_dir) / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out = {}
    for name, row in rows.items() if isinstance(rows, dict) else ():
        try:
            p = ProviderConfig.model_validate(row)
            if not never(urlsplit(p.base_url).hostname or ""):  # kept by an older version, or written in by hand
                out[name] = p
        except ValueError:
            continue
    return out


def find(url: str, protocol: str, providers: Mapping[str, ProviderConfig]) -> str | None:
    """The route of a provider that already has this address: "/openai/v1" for https://api.openai.com/v1."""
    url = _plain(url)
    for name, p in providers.items():
        base = _plain(p.base_url)
        if p.protocol == protocol and url in (base, f"{base}/v1"):
            return f"/{name}{url[len(base):]}"
    return None


def keep(data_dir: Path, url: str, protocol: str, providers: Mapping[str, ProviderConfig]) -> str:
    """The route for ``url``: a provider that has it, else a new one named after its host."""
    from .config import ProviderConfig

    route = find(url, protocol, providers)
    if route:
        return route
    url = _plain(url)
    base = url.removesuffix("/v1")  # so the paths Haltdog sees are the usual /v1/...
    parts = urlsplit(base)
    name = re.sub(r"[^a-z0-9]+", "-", parts.netloc).strip("-")
    if "-" not in name:
        name = f"to-{name}"  # one word could be the name of a page of Haltdog's
    n, free = 1, name
    while free in providers:
        n += 1
        free = f"{name}-{n}"
    kept = load(data_dir)
    kept[free] = ProviderConfig(base_url=base, protocol=protocol, label=parts.netloc,  # type: ignore[arg-type]
                                local=parts.hostname in LOOPBACK and parts.port in _OWN_MODELS)
    path = Path(data_dir) / FILE
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f"{FILE}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps({k: v.model_dump() for k, v in kept.items()}, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return f"/{free}{url[len(base):]}"


def original(route: str, providers: Mapping[str, ProviderConfig]) -> str | None:
    """The address behind a route: https://api.openai.com/v1 for "/openai/v1"."""
    name, _, rest = route.strip("/").partition("/")
    p = providers.get(name)
    return p.base_url.rstrip("/") + (f"/{rest}" if rest else "") if p else None


class Kept:
    """The addresses `setup` keeps while this Haltdog is running: it writes them from another process."""

    def __init__(self, settings: Settings, prefixes: set[str]) -> None:
        self.settings, self.prefixes = settings, prefixes
        self.path = Path(settings.data_dir) / FILE
        self.seen = self._stamp()
        self.only_here = self._local(load(self.path.parent))

    @staticmethod
    def _local(kept: Mapping[str, ProviderConfig]) -> set[str]:
        """The kept addresses that are on this computer: other computers of the network can't call them through
        Haltdog, as they can't without it (AUD-27)."""
        return {name for name, p in kept.items() if on_this_computer(urlsplit(p.base_url).hostname or "")}

    def refuses(self, path: str) -> bool:
        """Whether this path, called from another computer, goes to an address kept for this one alone."""
        m = re.match(r"/+(?:as/+[^/]+/+(?:project/+[^/]+/+)?)?([^/]+)", path)
        return bool(m and m.group(1) in self.only_here)

    def _stamp(self) -> int:
        try:
            return self.path.stat().st_mtime_ns
        except OSError:
            return 0

    def refresh(self) -> None:
        stamp = self._stamp()
        if stamp == self.seen:
            return
        self.seen = stamp
        kept = load(self.path.parent)
        self.only_here |= self._local(kept)
        for name, p in kept.items():
            self.settings.providers.setdefault(name, p)
            self.prefixes.add(name)
