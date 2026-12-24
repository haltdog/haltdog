"""Second layer of fail-open: reach the provider directly when Haltdog itself is not running.

Haltdog already fails open inside the proxy (a rule bug never blocks traffic). This covers the case
where the proxy process is gone (stopped, crashed, out of memory) or hangs: before an agent starts, check
whether Haltdog answers its health check (150 ms to connect, 500 ms to answer), and if not, talk to the
provider directly instead of failing.

Opt-in, because while Haltdog is down nothing is watched or stopped. Standard library only, so the
function can also be copied into an agent that does not install Haltdog::

    from haltdog.failopen import pick_base_url
    client = anthropic.Anthropic(base_url=pick_base_url("http://127.0.0.1:8787/anthropic",
                                                        "https://api.anthropic.com"))

For an agent that runs for hours, ``Switch`` also goes direct when Haltdog stops while it runs, and back
once Haltdog answers again (D3-P1-10). With an SDK built on httpx::

    from haltdog.failopen import Switch
    switch = Switch("http://127.0.0.1:8787/anthropic", "https://api.anthropic.com")
    client = anthropic.Anthropic(base_url=switch.proxy_url, http_client=httpx.Client(transport=switch.transport()))

For command-line agents, ``eval "$(haltdog env --fail-open)"`` does the same with environment variables.
"""

from __future__ import annotations

import asyncio
import http.client
import json
import socket
import sys
import threading
import time
from typing import Any
from urllib.parse import urlsplit

CONNECT_TIMEOUT_S = 0.15
ANSWER_TIMEOUT_S = 0.5
RECHECK_S = 10.0


def proxy_up(url: str, timeout: float = CONNECT_TIMEOUT_S) -> bool:
    """True when something accepts TCP connections at the URL's host and port within ``timeout``."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        with socket.create_connection((parts.hostname or "127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def healthy(url: str, timeout: float = CONNECT_TIMEOUT_S, answer_timeout: float = ANSWER_TIMEOUT_S) -> bool:
    """True when Haltdog itself answers ``/healthz`` at the URL's host and port: a port that is open but held by a
    hung Haltdog or by another program does not count."""
    if not proxy_up(url, timeout):
        return False
    parts = urlsplit(url)
    cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    conn = cls(parts.hostname or "127.0.0.1", parts.port, timeout=answer_timeout)
    try:
        conn.request("GET", "/healthz", headers={"accept": "application/json"})
        resp = conn.getresponse()
        if resp.status != 200:
            return False
        data = json.loads(resp.read(4096) or b"{}")
        return isinstance(data, dict) and data.get("ok") is True
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def pick_base_url(proxy_url: str, direct_url: str, timeout: float = CONNECT_TIMEOUT_S, *, warn: bool = True,
                  check: str = "health") -> str:
    """``proxy_url`` when Haltdog answers, otherwise ``direct_url`` (with one line on stderr saying so).
    ``check="port"`` only checks that the port is open, as before 0.3.2."""
    up = proxy_up(proxy_url, timeout) if check == "port" else healthy(proxy_url, timeout)
    if up:
        return proxy_url
    if warn:
        print(f"haltdog: not reachable at {proxy_url}; going direct to {direct_url} (nothing is watched)",
              file=sys.stderr)
    return direct_url


class Switch:
    """Haltdog or the provider directly, decided again while the agent runs: a call that cannot connect to
    Haltdog goes direct at once (it was never sent, so nothing is sent twice), and Haltdog is tried again after
    ``recheck_s`` seconds. Thread-safe; the check costs nothing between rechecks."""

    def __init__(self, proxy_url: str, direct_url: str, recheck_s: float = RECHECK_S, *, warn: bool = True) -> None:
        self.proxy_url = proxy_url.rstrip("/")
        self.direct_url = direct_url.rstrip("/")
        self.recheck_s = recheck_s
        self.warn = warn
        self._lock = threading.Lock()
        self._down_until = 0.0
        self._checked = False

    def base_url(self) -> str:
        """Where the next call should go."""
        with self._lock:
            if self._checked and self._down_until == 0.0:
                return self.proxy_url  # up: a call that can't connect says so through went_down()
            if self._checked and time.monotonic() < self._down_until:
                return self.direct_url
        up = healthy(self.proxy_url)  # first use, or the recheck after Haltdog was down
        if up:
            with self._lock:
                was_down = self._checked and self._down_until > 0
                self._checked, self._down_until = True, 0.0
            if was_down and self.warn:
                print(f"haltdog: back at {self.proxy_url}; calls are watched again", file=sys.stderr)
            return self.proxy_url
        self.went_down()
        return self.direct_url

    def check_due(self) -> bool:
        """True when the next base_url() checks Haltdog's health (up to 650 ms)."""
        with self._lock:
            return not self._checked or (self._down_until > 0.0 and time.monotonic() >= self._down_until)

    def went_down(self) -> None:
        """Haltdog did not take a call: go direct until the next recheck."""
        with self._lock:
            first = not self._checked or self._down_until == 0.0
            self._checked = True
            self._down_until = time.monotonic() + self.recheck_s
        if first and self.warn:
            print(f"haltdog: not reachable at {self.proxy_url}; going direct to {self.direct_url} "
                  f"(nothing is watched; trying again every {self.recheck_s:g} s)", file=sys.stderr)

    def direct(self, url: str) -> str | None:
        """The same call's address at the provider, or None when ``url`` is not under the Haltdog address."""
        if url == self.proxy_url or url.startswith(self.proxy_url + "/") or url.startswith(self.proxy_url + "?"):
            return self.direct_url + url[len(self.proxy_url):]
        return None

    def transport(self, inner: Any = None, *, async_: bool = False) -> Any:
        """An httpx transport that sends each call to Haltdog or, while it is down, to the provider. Needs httpx
        (every major AI SDK already uses it)."""
        import httpx

        switch = self

        def _direct(request: httpx.Request) -> httpx.Request | None:
            moved = switch.direct(str(request.url))
            if moved is None:
                return None
            headers = [(k, v) for k, v in request.headers.multi_items()
                       if k.lower() != "host" and not k.lower().startswith("x-haltdog-")]  # names stay private
            return httpx.Request(request.method, moved, headers=headers, stream=request.stream,
                                 extensions=request.extensions)

        if async_:
            base = inner or httpx.AsyncHTTPTransport()

            class _Async(httpx.AsyncBaseTransport):
                async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                    where = await asyncio.to_thread(switch.base_url) if switch.check_due() else switch.base_url()
                    if where == switch.direct_url:
                        return await base.handle_async_request(_direct(request) or request)
                    try:
                        return await base.handle_async_request(request)
                    except httpx.ConnectError:
                        moved = _direct(request)
                        if moved is None:
                            raise
                        switch.went_down()
                        return await base.handle_async_request(moved)

                async def aclose(self) -> None:
                    await base.aclose()

            return _Async()

        base = inner or httpx.HTTPTransport()

        class _Sync(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                if switch.base_url() == switch.direct_url:
                    return base.handle_request(_direct(request) or request)
                try:
                    return base.handle_request(request)
                except httpx.ConnectError:
                    moved = _direct(request)
                    if moved is None:
                        raise
                    switch.went_down()
                    return base.handle_request(moved)

            def close(self) -> None:
                base.close()

        return _Sync()
