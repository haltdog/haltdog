"""`haltdog join`: a new computer (say a Mac mini set up for agents) finds the Haltdog on the network and points
its agents at it. Nobody types an address: it asks every computer on the local network (port 8787) once."""

from __future__ import annotations

import ipaddress
import json
import socket
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from . import __version__, brand
from .lan import lan_addresses

_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # the local network, never a proxy


def probe(base: str, timeout: float = 0.6) -> dict[str, Any] | None:
    try:
        with _NO_PROXY.open(f"{base.rstrip('/')}/api/v1/hello", timeout=timeout) as r:
            info = json.loads(r.read(4096).decode("utf-8", "replace"))
    except (OSError, ValueError):
        return None
    return info if isinstance(info, dict) and info.get("app") == brand.SLUG else None


def candidates(port: int) -> list[str]:
    mine = set(lan_addresses())
    out = []
    for ip in mine:
        try:
            net = ipaddress.ip_network(f"{ip}/24", strict=False)
        except ValueError:
            continue
        out += [f"http://{h}:{port}" for h in net.hosts() if str(h) not in mine]
    return out


def find(port: int = 8787, timeout: float = 0.6) -> list[tuple[str, dict[str, Any]]]:
    """Haltdogs on the local network that let other computers in (`--lan`), nearest first."""
    urls = candidates(port)
    if not urls:
        return []
    with ThreadPoolExecutor(max_workers=64) as pool:
        found = list(zip(urls, pool.map(lambda u: probe(u, timeout), urls)))
    return [(u, i) for u, i in found if i and i.get("lan")]


def register(base: str, machine: str, agents: list[str], timeout: float = 5.0, password: str = "") -> dict[str, Any]:
    body = json.dumps({"machine": machine, "agents": agents, **({"password": password} if password else {})}).encode()
    req = urllib.request.Request(f"{base.rstrip('/')}/api/v1/join", data=body, method="POST",
                                 headers={"content-type": "application/json",
                                          "user-agent": f"{brand.SLUG}-join/{__version__}"})
    with _NO_PROXY.open(req, timeout=timeout) as r:
        return json.loads(r.read(65536).decode("utf-8", "replace"))


def machine_name() -> str:
    name = socket.gethostname().split(".")[0]
    return name or "computer"
