"""Runs the app, and stops in seconds when it is told to. An open dashboard holds a live event stream that never ends
by itself, and uvicorn waits for every open answer: without this a restart hung for as long as a browser tab was open."""

from __future__ import annotations

import logging

import uvicorn
from fastapi import FastAPI

GRACE_S = 8  # for model calls being answered. Docker kills after 10 s, launchd after 20 s: leave time to write them down


class Server(uvicorn.Server):
    async def shutdown(self, sockets=None) -> None:
        wd = getattr(getattr(self.config.app, "state", None), "wd", None)
        if wd is not None:
            wd.end_streams()
        await super().shutdown(sockets=sockets)


def _own_business(record: logging.LogRecord) -> bool:
    """Not uvicorn's advice to install a WebSocket library: app.py answers those calls (Codex tries one first)."""
    return not str(record.msg).startswith(("Unsupported upgrade", "No supported WebSocket library"))


def more_files() -> None:
    """Room for many calls at once. A call takes two open files (the agent's connection and the provider's), and a Mac
    gives a program that starts at login 256: from about 120 calls at the same time on, new ones failed."""
    try:
        import resource  # noqa: PLC0415 - not on Windows, which has no such limit
    except ImportError:
        return
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    for want in (8192, 4096, 1024):
        want = want if hard == resource.RLIM_INFINITY else min(want, hard)
        if soft == resource.RLIM_INFINITY or soft >= want:
            return
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
            return
        except (OSError, ValueError):  # macOS says no above a limit of its own
            continue


def serve(app: FastAPI, host: str, port: int) -> bool:
    """Until SIGTERM or Ctrl+C. False when it could not start."""
    more_files()
    server = Server(uvicorn.Config(app, host=host, port=port, log_level="warning", proxy_headers=False,
                                   server_header=False, timeout_graceful_shutdown=GRACE_S))
    logging.getLogger("uvicorn.error").addFilter(_own_business)
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    return server.started
