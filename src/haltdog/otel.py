"""Optional OpenTelemetry export: one span per model call, OTLP over HTTP/JSON, no extra dependencies.

Off unless you set the standard variables::

    OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318      # or ..._TRACES_ENDPOINT=<full /v1/traces URL>
    OTEL_EXPORTER_OTLP_HEADERS=Authorization=Basic%20...    # optional, comma-separated key=value
    OTEL_SERVICE_NAME=haltdog                               # optional

Spans follow the OpenTelemetry GenAI semantic conventions (``gen_ai.*``); Haltdog's own fields are under
``haltdog.*``. All calls of one task share a trace. Spans carry numbers, names and rule ids only: never
prompt or reply text. Any collector that speaks OTLP/HTTP works (Jaeger, Grafana Tempo, Honeycomb,
Langfuse, Phoenix ...). Export never slows or breaks traffic: spans wait in a bounded buffer and are
dropped if the collector is down.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import secrets
import time
from collections import deque
from typing import Any
from urllib.parse import unquote, urlparse

import httpx

from . import __version__

log = logging.getLogger("haltdog.otel")

PROVIDER_NAMES = {"anthropic": "anthropic", "openai": "openai", "gemini": "gcp.gemini", "deepseek": "deepseek",
                  "ollama": "ollama"}
_LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}


def _traces_url(env: dict[str, str]) -> str:
    if env.get("OTEL_SDK_DISABLED", "").lower() == "true":
        return ""
    if env.get("OTEL_EXPORTER_OTLP_PROTOCOL", "http/json") not in ("http/json", "http/protobuf", ""):
        log.warning("OTLP protocol %s is not supported; Haltdog exports OTLP/HTTP JSON only",
                    env.get("OTEL_EXPORTER_OTLP_PROTOCOL"))
        return ""
    url = env.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
    if url:
        return url
    base = env.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    return base.rstrip("/") + "/v1/traces" if base else ""


def _headers(raw: str) -> dict[str, str]:
    out = {"content-type": "application/json"}
    for part in raw.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            out[unquote(k.strip())] = unquote(v.strip())
    return out


def _attr(key: str, value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, bool):
        v: dict[str, Any] = {"boolValue": value}
    elif isinstance(value, int):
        v = {"intValue": str(value)}
    elif isinstance(value, float):
        v = {"doubleValue": value}
    elif isinstance(value, (list, tuple)):
        v = {"arrayValue": {"values": [{"stringValue": str(x)} for x in value]}}
    else:
        v = {"stringValue": str(value)}
    return {"key": key, "value": v}


def trace_id_for(session_id: str) -> str:
    """Every call of one task lands in the same trace."""
    return hashlib.sha256(f"haltdog|{session_id}".encode()).hexdigest()[:32]


class OtlpExporter:
    def __init__(self, url: str, headers: dict[str, str], client: httpx.AsyncClient | None = None,
                 service_name: str = "haltdog", interval_s: float = 2.0, max_spans: int = 5000) -> None:
        self.url = url
        self.headers = headers
        self.client = client or httpx.AsyncClient(timeout=5.0)
        self._owns_client = client is None
        self.service_name = service_name
        self.interval_s = interval_s
        self.buffer: deque[dict[str, Any]] = deque(maxlen=max_spans)
        self.dropped = 0
        self.sent = 0
        self._task: asyncio.Task | None = None

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None, *, offline: bool = False,
                 client: httpx.AsyncClient | None = None) -> OtlpExporter | None:
        env = dict(os.environ if env is None else env)
        url = _traces_url(env)
        if not url:
            return None
        host = urlparse(url).hostname or ""
        if offline and host not in _LOOPBACK:
            log.warning("offline mode: not exporting traces to %s (only a collector on this machine is allowed)", host)
            return None
        headers = _headers(env.get("OTEL_EXPORTER_OTLP_TRACES_HEADERS") or env.get("OTEL_EXPORTER_OTLP_HEADERS") or "")
        return cls(url, headers, client, service_name=env.get("OTEL_SERVICE_NAME") or "haltdog")

    # ------------------------------------------------------------------ spans
    def add_call(self, *, session_id: str, agent: str, provider: str, request_model: str | None,
                 response_model: str | None, start_s: float, end_s: float, status: int, stop_reason: str | None,
                 input_tokens: int, output_tokens: int, cache_read_tokens: int, cache_write_tokens: int,
                 cost_usd: float, estimated: bool, light: str, signals: list[str], stopped: bool,
                 project: str | None = None, error: str | None = None) -> None:
        model = response_model or request_model or "unknown"
        attrs = [
            _attr("gen_ai.operation.name", "chat"),
            _attr("gen_ai.provider.name", PROVIDER_NAMES.get(provider, provider)),
            _attr("gen_ai.request.model", request_model),
            _attr("gen_ai.response.model", response_model),
            _attr("gen_ai.response.finish_reasons", [stop_reason] if stop_reason else None),
            _attr("gen_ai.usage.input_tokens", input_tokens + cache_read_tokens + cache_write_tokens),
            _attr("gen_ai.usage.output_tokens", output_tokens),
            _attr("gen_ai.conversation.id", session_id),
            _attr("gen_ai.agent.name", agent),
            _attr("http.response.status_code", status),
            _attr("error.type", error),
            _attr("haltdog.provider", provider),
            _attr("haltdog.project", project),
            _attr("haltdog.usage.cache_read_tokens", cache_read_tokens),
            _attr("haltdog.usage.cache_write_tokens", cache_write_tokens),
            _attr("haltdog.cost_usd", round(float(cost_usd), 8)),
            _attr("haltdog.cost_estimated", estimated),
            _attr("haltdog.light", light),
            _attr("haltdog.signals", signals or None),
            _attr("haltdog.stopped", stopped),
        ]
        span = {
            "traceId": trace_id_for(session_id),
            "spanId": secrets.token_hex(8),
            "name": f"chat {model}",
            "kind": 3,  # CLIENT
            "startTimeUnixNano": str(int(start_s * 1e9)),
            "endTimeUnixNano": str(int(end_s * 1e9)),
            "attributes": [a for a in attrs if a is not None],
            "status": {"code": 2, "message": error or f"HTTP {status}"} if (status >= 400 or error) else {"code": 0},
        }
        if len(self.buffer) == self.buffer.maxlen:
            self.dropped += 1
        self.buffer.append(span)

    def payload(self, spans: list[dict[str, Any]]) -> dict[str, Any]:
        resource = [a for a in (_attr("service.name", self.service_name), _attr("service.version", __version__),
                                _attr("telemetry.sdk.name", "haltdog")) if a]
        return {"resourceSpans": [{"resource": {"attributes": resource},
                                   "scopeSpans": [{"scope": {"name": "haltdog", "version": __version__},
                                                   "spans": spans}]}]}

    # ------------------------------------------------------------------ export loop
    async def flush(self) -> bool:
        if not self.buffer:
            return True
        spans = [self.buffer.popleft() for _ in range(min(len(self.buffer), 512))]
        try:
            r = await self.client.post(self.url, json=self.payload(spans), headers=self.headers)
            ok = r.status_code < 300
        except httpx.HTTPError as exc:
            log.debug("OTLP export failed: %s", exc)
            ok = False
        if ok:
            self.sent += len(spans)
        else:
            self.dropped += len(spans)  # never retry into a growing backlog
        return ok

    async def _run(self) -> None:
        while True:
            await asyncio.sleep(self.interval_s)
            try:
                while self.buffer and await self.flush():
                    pass
            except Exception:  # never let telemetry take anything down
                log.exception("OTLP export loop error")

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None
        try:
            await asyncio.wait_for(self.flush(), timeout=3)
        except Exception:
            pass
        if self._owns_client:
            await self.client.aclose()


def now_s() -> float:
    return time.time()
