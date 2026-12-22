"""Second layer of fail-open: reach the provider directly when Haltdog itself is not running.

Haltdog already fails open inside the proxy (a rule bug never blocks traffic). This covers the case
where the proxy process is gone (stopped, crashed, out of memory): before an agent starts, check in
150 ms whether Haltdog answers, and if not, talk to the provider directly instead of failing.

Opt-in, because while Haltdog is down nothing is watched or stopped. Standard library only, so the
function can also be copied into an agent that does not install Haltdog::

    from haltdog.failopen import pick_base_url
    client = anthropic.Anthropic(base_url=pick_base_url("http://127.0.0.1:8787/anthropic",
                                                        "https://api.anthropic.com"))

For command-line agents, ``eval "$(haltdog env --fail-open)"`` does the same with environment variables.
"""

from __future__ import annotations

import socket
import sys
from urllib.parse import urlsplit

CONNECT_TIMEOUT_S = 0.15


def proxy_up(url: str, timeout: float = CONNECT_TIMEOUT_S) -> bool:
    """True when something accepts TCP connections at the URL's host and port within ``timeout``."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        with socket.create_connection((parts.hostname or "127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def pick_base_url(proxy_url: str, direct_url: str, timeout: float = CONNECT_TIMEOUT_S, *, warn: bool = True) -> str:
    """``proxy_url`` when Haltdog answers, otherwise ``direct_url`` (with one line on stderr saying so)."""
    if proxy_up(proxy_url, timeout):
        return proxy_url
    if warn:
        print(f"haltdog: not reachable at {proxy_url}; going direct to {direct_url} (nothing is watched)",
              file=sys.stderr)
    return direct_url
