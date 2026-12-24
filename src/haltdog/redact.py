"""Alert channel secrets never reach a log line, an error message or the alert history (D3B-P1-01).

A Telegram bot token sits in every Bot API address (``https://api.telegram.org/bot<TOKEN>/sendMessage``), so any
error that names the address (a failed send, a poll that timed out, httpx's own request log) printed the token;
anyone with it can read and send as the bot. Webhook addresses (Slack, Discord) carry their secret in the path.
"""

from __future__ import annotations

import logging
import re
import threading

_TG_URL = re.compile(r"/bot\d{5,12}:[A-Za-z0-9_-]{20,}")
_TG_TOKEN = re.compile(r"(?<![A-Za-z0-9_])\d{5,12}:[A-Za-z0-9_-]{30,}(?![A-Za-z0-9_-])")
_QUERY_SECRET = re.compile(r"([?&](?:key|api_key|apikey|access_token|token|secret)=)[^&\s\"']+", re.I)

_known: set[str] = set()
_lock = threading.Lock()


def remember(*values: str | None) -> None:
    """Secrets set up on this computer (the bot token, a webhook's address and secret): always masked."""
    with _lock:
        for v in values:
            v = (v or "").strip()
            if len(v) >= 8:
                _known.add(v)
                if "://" in v:  # a webhook address: its path is the secret, the host may be named
                    head, _, path = v.partition("://")[2].partition("/")
                    if len(path) >= 8:
                        _known.add(path)


def redact(text: object, *values: str | None) -> str:
    out = str(text)
    with _lock:
        known = sorted({*_known, *(v.strip() for v in values if v and len(v.strip()) >= 8)}, key=len, reverse=True)
    for v in known:
        if v in out:
            out = out.replace(v, "<SECRET>")
    out = _TG_URL.sub("/bot<TOKEN>", out)
    out = _TG_TOKEN.sub("<TOKEN>", out)
    return _QUERY_SECRET.sub(r"\1•••", out)


_installed = False


def install() -> None:
    """Every log record, from any logger and with its traceback, is masked as it is made."""
    global _installed
    with _lock:
        if _installed:
            return
        _installed = True
    previous = logging.getLogRecordFactory()

    def factory(*args, **kwargs):  # type: ignore[no-untyped-def]
        record = previous(*args, **kwargs)
        try:
            msg = record.getMessage()
            clean = redact(msg)
            if clean != msg:
                record.msg, record.args = clean, ()
            if record.exc_info and record.exc_info[1] is not None:
                text = logging.Formatter().formatException(record.exc_info)
                clean = redact(text)
                if clean != text:
                    record.exc_text = clean
        except Exception:  # noqa: BLE001 - never break logging
            pass
        return record

    logging.setLogRecordFactory(factory)
