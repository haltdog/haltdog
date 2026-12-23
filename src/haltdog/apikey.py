"""Who may change Haltdog through its API.

The dashboard needs no login on this computer, so any program here could post to ``/api/v1`` to resume a paused
task, allow a held call or raise a budget: an agent included (audit AUD-04). Changes now need a key:

* The dashboard's pages carry it, but only when a browser opens them as a page (``Sec-Fetch-Dest: document``).
  A script that downloads the page gets it without the key.
* Scripts and other tools read it from the data folder (``api-token``, readable by its owner only) and send it as
  ``X-Haltdog-Token`` or ``Authorization: Bearer``.

An agent that reads that file, or sends that header, is asked about first (X10), like any other attempt to loosen
Haltdog. Reading (GET) needs no key, and neither does ``/api/v1/join``, which other computers use to find their hub.
"""

from __future__ import annotations

import hmac
import logging
import os
import secrets
from pathlib import Path

from starlette.requests import Request

log = logging.getLogger("haltdog")

FILE = "api-token"
HEADER = "x-haltdog-token"
OPEN_WRITES = frozenset({"/api/v1/join"})
_READS = frozenset({"GET", "HEAD", "OPTIONS"})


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


def given(request: Request) -> str:
    key = request.headers.get(HEADER, "")
    if not key:
        auth = request.headers.get("authorization", "")
        if auth[:7].lower() == "bearer ":
            key = auth[7:].strip()
    return key


def write_refused(request: Request, key: str) -> bool:
    """A change to Haltdog through its API without the key."""
    if request.method.upper() in _READS:
        return False
    path = request.url.path
    if not path.startswith("/api/") or path in OPEN_WRITES:
        return False
    sent = given(request)
    return not (sent and hmac.compare_digest(sent.encode(), key.encode()))
