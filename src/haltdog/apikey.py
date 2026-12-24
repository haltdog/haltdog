"""Who may use Haltdog's API.

The dashboard needs no login on this computer, so any program here could post to ``/api/v1`` to resume a paused
task, allow a held call or raise a budget: an agent included (audit AUD-04), or read every task and alert. Both
now need a key (D3-P0-01):

* Scripts and other tools read it from the data folder (``api-token``, readable by its owner only) and send it as
  ``X-Haltdog-Token`` or ``Authorization: Bearer``.
* A browser opening a dashboard page gets a session instead (an HttpOnly, SameSite=Strict cookie that lasts 12
  hours), never the key itself: a script that dresses up as a browser (``Sec-Fetch-Dest: document``) can no longer
  scrape the key from the page. The session is not given to a request that says it is a script (curl, Python,
  Node and the like) or that comes from another site, and it works only for requests from the dashboard's own
  pages.

An agent that reads that file, sends that header or dresses up as a browser is asked about first (X10), like any
other attempt to loosen Haltdog. ``/api/v1/hello`` and ``/api/v1/join``, which other computers use to find their
hub, stay open.
"""

from __future__ import annotations

import hmac
import logging
import os
import re
import secrets
import time
from collections import OrderedDict
from pathlib import Path

from starlette.requests import Request

log = logging.getLogger("haltdog")

FILE = "api-token"
HEADER = "x-haltdog-token"
OPEN_WRITES = frozenset({"/api/v1/join"})
_READS = frozenset({"GET", "HEAD", "OPTIONS"})
OPEN_PATHS = frozenset({"/api/v1/hello", "/api/v1/join"})  # other computers find their hub here
SESSION_COOKIE = "hd_session"
SESSION_S = 12 * 3600
_SESSIONS_KEPT = 1000
# what a request says when a program, not a browser, sends it (a browser never says these)
_SCRIPT_AGENT = re.compile(r"(?i)\b(?:curl|wget|python|aiohttp|httpx|urllib|go-http-client|node-fetch|undici|node|"
                           r"axios|okhttp|java/|libwww|powershell|httpie|insomnia|postman|deno|bun/|ruby|php|perl|"
                           r"rust|reqwest|hyper/|libcurl|headless)\b")


def load_or_make(data_dir: Path) -> str:
    """The key kept in the data folder; made the first time. If the folder cannot be written, a key for this run."""
    path = Path(data_dir) / FILE
    try:
        key = path.read_text(encoding="utf-8").strip()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = secrets.token_urlsafe(32)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(key + "\n")
        os.chmod(path, 0o600)
    except OSError as e:
        log.warning("could not keep the API key in %s (%s); scripts need the key from this run's dashboard", path, e)
    return key


def browser_page(request: Request) -> bool:
    """A browser opening a page, not a script downloading it."""
    return (request.headers.get("sec-fetch-dest", "").lower() == "document"
            or request.headers.get("sec-fetch-mode", "").lower() == "navigate")


def may_start_session(request: Request) -> bool:
    """A person's browser opening a dashboard page: a navigation, typed or from Haltdog's own pages, by something
    that does not say it is a program."""
    if not browser_page(request):
        return False
    if _SCRIPT_AGENT.search(request.headers.get("user-agent", "")) or not request.headers.get("user-agent"):
        return False
    return request.headers.get("sec-fetch-site", "none").lower() in ("none", "same-origin")


def same_origin(request: Request) -> bool:
    """A request from the dashboard's own pages (a browser says where a request comes from)."""
    site = request.headers.get("sec-fetch-site", "").lower()
    if site and site not in ("same-origin", "none"):
        return False
    origin = request.headers.get("origin", "")
    if origin and origin.split("://", 1)[-1].rstrip("/").lower() != request.headers.get("host", "").lower():
        return False
    return True


class Sessions:
    """Dashboard sessions of browsers on this computer (and signed-in ones on the network): random, in memory,
    12 hours each. A restart ends them; the page starts a new one when it is opened again."""

    def __init__(self) -> None:
        self._live: OrderedDict[str, float] = OrderedDict()

    def start(self) -> str:
        now = time.time()
        while self._live and (len(self._live) >= _SESSIONS_KEPT or next(iter(self._live.values())) < now):
            self._live.popitem(last=False)
        sid = secrets.token_urlsafe(32)
        self._live[sid] = now + SESSION_S
        return sid

    def ok(self, sid: str | None) -> bool:
        if not sid:
            return False
        until = self._live.get(sid)
        if until is None:
            return False
        if until < time.time():
            self._live.pop(sid, None)
            return False
        return True


def given(request: Request) -> str:
    key = request.headers.get(HEADER, "")
    if not key:
        auth = request.headers.get("authorization", "")
        if auth[:7].lower() == "bearer ":
            key = auth[7:].strip()
    return key


def write_refused(request: Request, key: str, sessions: Sessions | None = None, signed_in: bool = False) -> bool:
    """A use of Haltdog's API (a change, or a read) without the key or a dashboard session. ``signed_in``: a
    browser on the network signed in with the LAN password, which may read."""
    if request.method.upper() == "OPTIONS" or signed_in and request.method.upper() in _READS:
        return False
    path = request.url.path
    if not path.startswith("/api/") or path in OPEN_PATHS:
        return False
    sent = given(request)
    if sent and hmac.compare_digest(sent.encode(), key.encode()):
        return False
    if sessions is not None and sessions.ok(request.cookies.get(SESSION_COOKIE)) and same_origin(request):
        return False
    return True
