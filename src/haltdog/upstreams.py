"""The address an agent already used, kept when `haltdog setup` puts Haltdog in between.

Many people point Claude Code, Codex or OpenClaw at another address than the model maker's: their company's gateway, or
GLM, Kimi, DeepSeek and others with a compatible API. Each such address becomes a provider of its own on this computer,
so Haltdog sends the agent's calls, with the key they carry, exactly where they went before."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from .config import ProviderConfig, Settings

FILE = "upstreams.json"
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
_OWN_MODELS = {11434, 1234}  # the ports of Ollama and LM Studio: models on this computer, with no bill


def _plain(url: str) -> str:
    parts = urlsplit(url.strip())
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"


def keepable(url: str) -> bool:
    """A plain web address. One with a password or a query in it is not taken over: Haltdog shows its providers'
    addresses, and could not send the query on."""
    try:
        parts = urlsplit(url.strip())
        parts.port  # noqa: B018 - raises for a port that is not one
    except ValueError:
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
            out[name] = ProviderConfig.model_validate(row)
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
        for name, p in load(self.path.parent).items():
            self.settings.providers.setdefault(name, p)
            self.prefixes.add(name)
