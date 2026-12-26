"""Where a call to a provider really went (AUD-27)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import httpx

from ..upstreams import hands_out_keys


class NotAModel(httpx.ConnectError):
    """The provider's name led to a server that hands out this machine's keys."""


async def reached(event: str, info: Mapping[str, Any]) -> None:
    """Hang up when a call's connection is to a cloud's metadata service, before anything is sent. The name in the
    settings can look like any other and point there, or begin to later, so the address it reached is what counts.
    Given to each request as its ``trace``, which httpx calls at every step of a connection."""
    if not event.endswith("connect_tcp.complete"):
        return
    stream = info.get("return_value")
    addr = stream.get_extra_info("server_addr") if stream is not None else None
    if isinstance(addr, tuple) and addr and hands_out_keys(str(addr[0])):
        await stream.aclose()
        raise NotAModel("this name leads to a metadata service")
