"""Who may use Haltdog's API.

The dashboard needs no login on this computer, so any program here could post to ``/api/v1`` to resume a paused
task, allow a held call or raise a budget: an agent included (audit AUD-04), or read every task and alert. Both
now need a key (D3-P0-01):

* Scripts and other tools read it from the data folder (``api-token``, readable by its owner only) and send it as
  ``X-Haltdog-Token`` or ``Authorization: Bearer``.
* A browser opening a dashboard page on this computer gets a session instead (an HttpOnly, SameSite=Strict cookie),
  never the key itself. That session only lets the page read (D4B1-P0-01): a program here can dress up as a
  browser (``Sec-Fetch-Dest: document`` and a browser's User-Agent) just as well, so the headers a request sends
  are never enough to change anything. Changes need a session unlocked by a one-time link (``haltdog open`` makes
  one and opens it in the browser; it lasts 10 minutes and works once) or by pasting the key into the dashboard.
  An unlocked session lasts 30 days and is kept, hashed, in the data folder, so a restart does not lock it again.
* A browser on another computer (``--lan``) never gets a session (D4B1-P0-02): signed in with the LAN password it
  may read; changes from there need the key.
* No session is given to a request that says it is a script (curl, Python, Node and the like) or that comes from
  another site, and a session works only for requests from the dashboard's own pages.

An agent that reads that file, sends that header or dresses up as a browser is asked about first (X10), like any
other attempt to loosen Haltdog. ``/api/v1/hello`` and ``/api/v1/join``, which other computers use to find their
hub, stay open.
"""

from __future__ import annotations

import hashlib
import hmac
import json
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
# helper.py: a computer that joined reports with a key of its own
OPEN_WRITES = frozenset({"/api/v1/join", "/api/v1/machines/report", "/api/v1/machines/prove",
                         "/api/v1/machines/paused"})
_READS = frozenset({"GET", "HEAD", "OPTIONS"})
OPEN_PATHS = frozenset({"/api/v1/hello", *OPEN_WRITES})  # other computers find their hub here
SESSION_COOKIE = "hd_session"
SESSION_S = 12 * 3600  # a session that may only read
WRITE_SESSION_S = 30 * 86_400  # one unlocked by a one-time link or the key
LINK_S = 600  # a one-time unlock link
SESSIONS_FILE = "sessions.json"  # unlocked sessions, hashed
_SESSIONS_KEPT = 1000
READ, WRITE = "read", "write"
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


def same_origin(request: Request, public_origin: str = "") -> bool:
    """A request from the dashboard's own pages (a browser says where a request comes from). D4B2-P1-07: behind a
    reverse proxy that rewrites Host to 127.0.0.1:<port>, the browser's Origin is HALTDOG_PUBLIC_URL's address."""
    site = request.headers.get("sec-fetch-site", "").lower()
    if site and site not in ("same-origin", "none"):
        return False
    origin = request.headers.get("origin", "")
    if origin and origin.split("://", 1)[-1].rstrip("/").lower() not in \
            {request.headers.get("host", "").lower(), (public_origin or "").lower()} - {""}:
        return False
    return True


def https(request: Request) -> bool:
    """The browser reached the dashboard over HTTPS: directly, or through a reverse proxy that says so
    (X-Forwarded-Proto). Cookies are then marked Secure (D4B2-P1-07). Not from HALTDOG_PUBLIC_URL alone: the same
    dashboard is still opened over plain http on this computer, where a Secure cookie would be dropped."""
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return request.url.scheme == "https" or proto == "https"


class Sessions:
    """Dashboard sessions of browsers on this computer: random, each one view-only (12 hours, in memory) or unlocked
    for changes (30 days, kept hashed in the data folder so a restart does not lock it). One-time unlock links are
    in memory: 10 minutes, one use."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self._live: OrderedDict[str, tuple[float, str]] = OrderedDict()  # sha256(session) -> (until, scope)
        self._links: OrderedDict[str, float] = OrderedDict()  # sha256(link code) -> until
        self._file = Path(data_dir) / SESSIONS_FILE if data_dir is not None else None
        self._load()

    @staticmethod
    def _h(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()

    def _load(self) -> None:
        if self._file is None:
            return
        try:
            rows = json.loads(self._file.read_text(encoding="utf-8"))
            now = time.time()
            for h, until in rows.items():
                if isinstance(h, str) and len(h) == 64 and float(until) > now:
                    self._live[h] = (float(until), WRITE)
        except (OSError, ValueError, TypeError, AttributeError):
            pass

    def _save(self) -> None:
        if self._file is None:
            return
        rows = {h: until for h, (until, scope) in self._live.items() if scope == WRITE}
        try:
            fd = os.open(self._file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(rows, f)
        except OSError as e:
            log.warning("could not keep the unlocked dashboard sessions in %s (%s)", self._file, e)

    def _trim(self) -> None:
        now = time.time()
        for h in [h for h, (until, _s) in self._live.items() if until < now]:
            self._live.pop(h, None)
        while len(self._live) >= _SESSIONS_KEPT:
            self._live.popitem(last=False)

    def start(self, scope: str = READ) -> str:
        self._trim()
        sid = secrets.token_urlsafe(32)
        self._live[self._h(sid)] = (time.time() + (WRITE_SESSION_S if scope == WRITE else SESSION_S), scope)
        if scope == WRITE:
            self._save()
        return sid

    def scope(self, sid: str | None) -> str | None:
        """READ or WRITE for a live session, None for none."""
        if not sid:
            return None
        h = self._h(sid)
        row = self._live.get(h)
        if row is None:
            return None
        if row[0] < time.time():
            self._live.pop(h, None)
            return None
        return row[1]

    def ok(self, sid: str | None, write: bool = False) -> bool:
        s = self.scope(sid)
        return s == WRITE if write else s is not None

    def unlock(self, sid: str | None) -> str:
        """The session given changes: the same one when it is live (it now lasts 30 days), else a new one."""
        if sid and self.scope(sid) is not None:
            self._live[self._h(sid)] = (time.time() + WRITE_SESSION_S, WRITE)
            self._save()
            return sid
        return self.start(WRITE)

    def end(self, sid: str | None) -> None:
        if sid and self._live.pop(self._h(sid), None) is not None:
            self._save()

    def make_link(self) -> str:
        """A one-time code for /unlock: 10 minutes, one use."""
        now = time.time()
        while self._links and (len(self._links) >= 100 or next(iter(self._links.values())) < now):
            self._links.popitem(last=False)
        code = secrets.token_urlsafe(32)
        self._links[self._h(code)] = now + LINK_S
        return code

    def redeem(self, code: str | None) -> bool:
        if not code or len(code) > 200:
            return False
        until = self._links.pop(self._h(code), None)
        return until is not None and until >= time.time()


def given(request: Request) -> str:
    key = request.headers.get(HEADER, "")
    if not key:
        auth = request.headers.get("authorization", "")
        if auth[:7].lower() == "bearer ":
            key = auth[7:].strip()
    return key


UNLOCK_PATHS = frozenset({"/api/v1/session/unlock"})  # a view-only session sends the key here to unlock itself


def key_ok(request: Request, key: str) -> bool:
    sent = given(request)
    return bool(sent) and hmac.compare_digest(sent.encode(), key.encode())


def refusal(request: Request, key: str, sessions: Sessions | None = None, signed_in: bool = False,
            public_origin: str = "") -> str | None:
    """Why a use of Haltdog's API is refused, or None. "api_key_needed": no key and no session; "unlock_needed": a
    view-only session asked for a change. ``signed_in``: a browser on the network signed in with the LAN password,
    which may read."""
    method = request.method.upper()
    if method == "OPTIONS" or signed_in and method in _READS:
        return None
    path = request.url.path
    if not path.startswith("/api/") or path in OPEN_PATHS:
        return None
    if key_ok(request, key):
        return None
    if sessions is not None and same_origin(request, public_origin):
        scope = sessions.scope(request.cookies.get(SESSION_COOKIE))
        if scope == WRITE or scope == READ and (method in _READS or path in UNLOCK_PATHS):
            return None
        if scope == READ:
            return "unlock_needed"
    return "api_key_needed"


def write_refused(request: Request, key: str, sessions: Sessions | None = None, signed_in: bool = False,
                  public_origin: str = "") -> bool:
    return refusal(request, key, sessions, signed_in, public_origin) is not None
