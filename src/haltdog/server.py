"""Runs the app, and stops in seconds when it is told to. An open dashboard holds a live event stream that never ends
by itself, and uvicorn waits for every open answer: without this a restart hung for as long as a browser tab was open."""

from __future__ import annotations

import uvicorn
from fastapi import FastAPI

GRACE_S = 8  # for model calls being answered. Docker kills after 10 s, launchd after 20 s: leave time to write them down


class Server(uvicorn.Server):
    async def shutdown(self, sockets=None) -> None:
        wd = getattr(getattr(self.config.app, "state", None), "wd", None)
        if wd is not None:
            wd.end_streams()
        await super().shutdown(sockets=sockets)


def serve(app: FastAPI, host: str, port: int) -> bool:
    """Until SIGTERM or Ctrl+C. False when it could not start."""
    server = Server(uvicorn.Config(app, host=host, port=port, log_level="warning", proxy_headers=False,
                                   server_header=False, timeout_graceful_shutdown=GRACE_S))
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    return server.started
