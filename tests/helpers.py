from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Callable

import httpx

from haltdog.app import create_app
from haltdog.config import load_settings

FIXTURES = Path(__file__).parent / "fixtures"


def sse(events: list[tuple[str | None, Any]]) -> bytes:
    out = []
    for name, data in events:
        payload = data if isinstance(data, str) else json.dumps(data)
        out.append((f"event: {name}\n" if name else "") + f"data: {payload}\n\n")
    return "".join(out).encode()


class Upstream:
    """Scriptable fake upstream. ``handler(request) -> httpx.Response``; records every request."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)


@asynccontextmanager
async def running_app(tmp_path: Path, upstream: Upstream | None = None, alert_handler=None, **overrides: Any):
    overrides.setdefault("retry_slowdown_s", 0)  # tests that retry a stop on purpose turn it on
    settings = load_settings(env={}, data_dir=tmp_path, telegram_poll=False, **overrides)
    transport = httpx.MockTransport(upstream) if upstream else None
    alert_transport = httpx.MockTransport(alert_handler) if alert_handler else None
    app = create_app(settings, upstream_transport=transport, alert_transport=alert_transport)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://hd",
                                     headers={"x-haltdog-token": app.state.api_token}) as client:
            yield app, client


def anthropic_body(messages: list[dict[str, Any]] | None = None, stream: bool = False, **kw: Any) -> dict[str, Any]:
    return {"model": kw.pop("model", "claude-sonnet-5-6"), "max_tokens": 1024,
            "messages": messages or [{"role": "user", "content": "hi"}], "stream": stream, **kw}


def anthropic_json(content: list[dict[str, Any]], usage: dict[str, int] | None = None, stop: str = "end_turn") -> dict[str, Any]:
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-6", "content": content,
            "stop_reason": stop, "stop_sequence": None,
            "usage": usage or {"input_tokens": 100, "output_tokens": 20, "cache_creation_input_tokens": 0,
                               "cache_read_input_tokens": 0}}
