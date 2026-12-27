"""An open dashboard kept a stopping Haltdog running (its live event stream never ends), so every restart hung: the
update button, `haltdog setup` again, the login service. Agents had no Haltdog to talk to in the meantime."""

import asyncio
import os
import signal
import socket
import subprocess
import sys
import time

import httpx
import pytest
from fastapi import FastAPI

from haltdog import server

pytestmark = pytest.mark.anyio


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _up(base: str) -> None:
    async with httpx.AsyncClient(trust_env=False) as c:
        for _ in range(300):
            try:
                if (await c.get(f"{base}/healthz")).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.1)
    raise AssertionError("did not start")


@pytest.mark.skipif(sys.platform == "win32", reason="no SIGTERM")
async def test_an_open_dashboard_does_not_hold_up_a_stop(tmp_path):
    port = _port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("HALTDOG_")}
    p = subprocess.Popen([sys.executable, "-m", "haltdog", "run", "--port", str(port)], stdout=subprocess.DEVNULL,
                         stderr=subprocess.PIPE, env={**env, "HALTDOG_DATA_DIR": str(tmp_path), "HOME": str(tmp_path)})
    try:
        await _up(f"http://127.0.0.1:{port}")
        async with httpx.AsyncClient(trust_env=False, timeout=30) as c:
            key = {"x-haltdog-token": (tmp_path / "api-token").read_text().strip()}
            async with c.stream("GET", f"http://127.0.0.1:{port}/api/v1/events", headers=key) as r:
                body = r.aiter_bytes()
                assert b"connected" in await anext(body)
                start = time.monotonic()
                p.send_signal(signal.SIGTERM)
                async for _ in body:
                    pass  # ends cleanly: the page connects again
                await asyncio.to_thread(p.wait, 20)
        assert time.monotonic() - start < server.GRACE_S - 3
        assert b"timeout graceful shutdown" not in p.stderr.read()
    finally:
        p.kill()
        p.wait()
        p.stderr.close()


async def test_a_call_being_answered_is_finished_but_not_waited_for_forever(monkeypatch):
    monkeypatch.setattr(server, "GRACE_S", 2)
    app = FastAPI()

    @app.get("/healthz")
    async def healthz():
        return {}

    @app.get("/wait/{seconds}")
    async def wait(seconds: float):
        await asyncio.sleep(seconds)
        return "answered"

    port, made = _port(), []
    run = server.Server.run
    monkeypatch.setattr(server.Server, "run", lambda self, *a: made.append(self) or run(self, *a))
    task = asyncio.create_task(asyncio.to_thread(server.serve, app, "127.0.0.1", port))
    base = f"http://127.0.0.1:{port}"
    await _up(base)
    async with httpx.AsyncClient(trust_env=False, timeout=30) as c:
        quick, endless = asyncio.create_task(c.get(f"{base}/wait/1")), asyncio.create_task(c.get(f"{base}/wait/60"))
        await asyncio.sleep(0.4)
        start = time.monotonic()
        made[0].should_exit = True
        assert (await quick).json() == "answered"
        assert await asyncio.wait_for(task, 10) is True and time.monotonic() - start < 6
        with pytest.raises(httpx.HTTPError):
            (await endless).raise_for_status()


async def test_a_full_queue_still_ends(tmp_path):
    from helpers import running_app
    async with running_app(tmp_path) as (app, _client):
        wd = app.state.wd
        q = wd.subscribe()
        for i in range(300):
            wd.publish({"type": "x", "n": i})
        wd.end_streams()
        assert [q.get_nowait() for _ in range(q.qsize())][-1] is None
