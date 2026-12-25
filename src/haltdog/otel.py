"""Optional OpenTelemetry export: one span per model call, OTLP over HTTP, no extra dependencies.

Off unless you set the standard variables::

    OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318      # or ..._TRACES_ENDPOINT=<full /v1/traces URL>
    OTEL_EXPORTER_OTLP_HEADERS=Authorization=Basic%20...    # optional, comma-separated key=value
    OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf               # the default; http/json also works, grpc does not
    OTEL_SERVICE_NAME=haltdog                               # optional

Binary protobuf is the OTLP default and every collector reads it; some (Arize Phoenix among them) read
nothing else, so JSON is sent only when you ask for http/json.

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
import re
import secrets
import struct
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


def _protocol(env: dict[str, str]) -> str:
    value = (env.get("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL") or env.get("OTEL_EXPORTER_OTLP_PROTOCOL") or "").strip()
    return value.lower() or "http/protobuf"


def _traces_url(env: dict[str, str]) -> str:
    if env.get("OTEL_SDK_DISABLED", "").lower() == "true":
        return ""
    if _protocol(env) not in ("http/json", "http/protobuf"):
        log.warning("OTLP protocol %s is not supported; Haltdog exports OTLP over HTTP (http/protobuf or "
                    "http/json)", _protocol(env))
        return ""
    url = env.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
    if url:
        return url
    base = env.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    return base.rstrip("/") + "/v1/traces" if base else ""


def _headers(raw: str, protocol: str = "http/json") -> dict[str, str]:
    out: dict[str, str] = {}
    for part in raw.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            key = unquote(k.strip())
            if key.lower() != "content-type":  # the body decides it
                out[key] = unquote(v.strip())
    out["content-type"] = "application/x-protobuf" if protocol == "http/protobuf" else "application/json"
    return out


# --------------------------------------------------------------------------- protobuf, by hand
# The OTLP trace messages Haltdog sends, field numbers from opentelemetry/proto/{collector/trace/v1,trace/v1,
# common/v1,resource/v1}. Built from the same dicts as the JSON body, so both say the same.
def _varint(n: int) -> bytes:
    n &= (1 << 64) - 1  # negative int64 as ten bytes, as protobuf does
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _len(field: int, data: bytes) -> bytes:
    return _varint(field << 3 | 2) + _varint(len(data)) + data


def _str(field: int, value: str) -> bytes:
    return _len(field, value.encode("utf-8")) if value else b""


def _int(field: int, value: int) -> bytes:
    return _varint(field << 3) + _varint(value) if value else b""


def _fixed64(field: int, value: int) -> bytes:
    return _varint(field << 3 | 1) + struct.pack("<Q", value)


def _pb_any(value: dict[str, Any]) -> bytes:
    if "stringValue" in value:
        return _len(1, value["stringValue"].encode("utf-8"))
    if "boolValue" in value:
        return _varint(2 << 3) + _varint(1 if value["boolValue"] else 0)
    if "intValue" in value:
        return _varint(3 << 3) + _varint(int(value["intValue"]))
    if "doubleValue" in value:
        return _varint(4 << 3 | 1) + struct.pack("<d", float(value["doubleValue"]))
    if "arrayValue" in value:
        return _len(5, b"".join(_len(1, _pb_any(v)) for v in value["arrayValue"].get("values", [])))
    return b""


def _pb_attrs(field: int, attrs: list[dict[str, Any]]) -> bytes:
    return b"".join(_len(field, _str(1, a["key"]) + _len(2, _pb_any(a["value"]))) for a in attrs)


def _pb_span(span: dict[str, Any]) -> bytes:
    status = span.get("status") or {}
    return b"".join([
        _len(1, bytes.fromhex(span["traceId"])),
        _len(2, bytes.fromhex(span["spanId"])),
        _len(4, bytes.fromhex(span["parentSpanId"])) if span.get("parentSpanId") else b"",
        _str(5, span["name"]),
        _int(6, int(span.get("kind", 0))),
        _fixed64(7, int(span["startTimeUnixNano"])),
        _fixed64(8, int(span["endTimeUnixNano"])),
        _pb_attrs(9, span.get("attributes", [])),
        _len(15, _str(2, status.get("message", "")) + _int(3, int(status.get("code", 0)))) if status else b"",
    ])


def protobuf_payload(payload: dict[str, Any]) -> bytes:
    """An ExportTraceServiceRequest, from the OTLP/JSON form of the same request."""
    out = bytearray()
    for rs in payload.get("resourceSpans", []):
        body = _len(1, _pb_attrs(1, rs.get("resource", {}).get("attributes", [])))
        for ss in rs.get("scopeSpans", []):
            scope = ss.get("scope", {})
            body += _len(2, _len(1, _str(1, scope.get("name", "")) + _str(2, scope.get("version", "")))
                         + b"".join(_len(2, _pb_span(s)) for s in ss.get("spans", [])))
        out += _len(1, body)
    return bytes(out)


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


_TRACEPARENT = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")


def parse_traceparent(value: str | None) -> tuple[str, str] | None:
    """W3C trace context (D3-P2-01): (trace id, parent span id) from a `traceparent` header, or None. All-zero ids
    are invalid by the spec."""
    m = _TRACEPARENT.match((value or "").strip().lower())
    if not m or m.group(1) == "0" * 32 or m.group(2) == "0" * 16:
        return None
    return m.group(1), m.group(2)


def trace_id_for(session_id: str) -> str:
    """Every call of one task lands in the same trace."""
    return hashlib.sha256(f"haltdog|{session_id}".encode()).hexdigest()[:32]


class OtlpExporter:
    def __init__(self, url: str, headers: dict[str, str], client: httpx.AsyncClient | None = None,
                 service_name: str = "haltdog", interval_s: float = 2.0, max_spans: int = 5000,
                 protocol: str = "http/json") -> None:
        self.url = url
        self.protocol = protocol
        self.headers = {**{k: v for k, v in headers.items() if k.lower() != "content-type"},
                        "content-type": "application/x-protobuf" if protocol == "http/protobuf" else "application/json"}
        self.client = client or httpx.AsyncClient(timeout=5.0)
        self._owns_client = client is None
        self.service_name = service_name
        self.interval_s = interval_s
        self.buffer: deque[dict[str, Any]] = deque(maxlen=max_spans)
        self.dropped = 0
        self.sent = 0
        self._task: asyncio.Task | None = None
        # D3-P1-04: a collector that refuses us (wrong key 401/403, wrong path 404) is not asked again every two
        # seconds: exports pause for a while, doubling up to an hour, and the reason is logged once per pause.
        self.refused_status = 0
        self.paused_until = 0.0
        self._pause_s = 0.0
        # D3-P1-05: offline mode turned on while Haltdog runs stops export to a collector on another machine
        self.offline_check: Any = None  # a callable: is offline mode on now?
        self._offline_said = False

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
        protocol = _protocol(env)
        headers = _headers(env.get("OTEL_EXPORTER_OTLP_TRACES_HEADERS") or env.get("OTEL_EXPORTER_OTLP_HEADERS") or "",
                           protocol)
        return cls(url, headers, client, service_name=env.get("OTEL_SERVICE_NAME") or "haltdog", protocol=protocol)

    # ------------------------------------------------------------------ spans
    def add_call(self, *, session_id: str, agent: str, provider: str, request_model: str | None,
                 response_model: str | None, start_s: float, end_s: float, status: int, stop_reason: str | None,
                 input_tokens: int, output_tokens: int, cache_read_tokens: int, cache_write_tokens: int,
                 cost_usd: float, estimated: bool, light: str, signals: list[str], stopped: bool,
                 project: str | None = None, error: str | None = None, traceparent: str | None = None,
                 rule_id: str | None = None, disposition: str | None = None, reason: str | None = None) -> None:
        model = response_model or request_model or "unknown"
        parent = parse_traceparent(traceparent)  # the agent's own trace: Haltdog's span joins it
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
            _attr("haltdog.rule_id", rule_id),  # R3-03: an answer withheld or cut is an ERROR span saying why
            _attr("haltdog.disposition", disposition),
            _attr("haltdog.reason", reason),
        ]
        span = {
            "traceId": parent[0] if parent else trace_id_for(session_id),
            "spanId": secrets.token_hex(8),
            **({"parentSpanId": parent[1]} if parent else {}),
            "name": f"chat {model}",
            "kind": 3,  # CLIENT
            "startTimeUnixNano": str(int(start_s * 1e9)),
            "endTimeUnixNano": str(int(end_s * 1e9)),
            "attributes": [a for a in attrs if a is not None],
            "status": {"code": 2, "message": error or f"HTTP {status}"} if (status >= 400 or error) else
            {"code": 2, "message": f"{disposition}: {reason}"} if disposition else {"code": 0},
        }
        self._keep(span)

    def add_block(self, *, session_id: str, agent: str, provider: str, request_model: str | None, start_s: float,
                  end_s: float, status: int, rule_id: str, disposition: str, reason: str,
                  project: str | None = None, traceparent: str | None = None) -> None:
        """A call refused before it reached the provider (R3-03): an ERROR span, so a trace backend shows it."""
        parent = parse_traceparent(traceparent)
        attrs = [
            _attr("gen_ai.operation.name", "chat"),
            _attr("gen_ai.provider.name", PROVIDER_NAMES.get(provider, provider)),
            _attr("gen_ai.request.model", request_model),
            _attr("gen_ai.conversation.id", session_id),
            _attr("gen_ai.agent.name", agent),
            _attr("http.response.status_code", status),
            _attr("error.type", reason),
            _attr("haltdog.provider", provider),
            _attr("haltdog.project", project),
            _attr("haltdog.rule_id", rule_id),
            _attr("haltdog.disposition", disposition),
            _attr("haltdog.reason", reason),
            _attr("haltdog.stopped", True),
        ]
        self._keep({
            "traceId": parent[0] if parent else trace_id_for(session_id),
            "spanId": secrets.token_hex(8),
            **({"parentSpanId": parent[1]} if parent else {}),
            "name": f"chat {request_model or 'unknown'}",
            "kind": 3,  # CLIENT
            "startTimeUnixNano": str(int(start_s * 1e9)),
            "endTimeUnixNano": str(int(max(end_s, start_s) * 1e9)),
            "attributes": [a for a in attrs if a is not None],
            "status": {"code": 2, "message": f"{disposition}: {reason}"},
        })

    def _keep(self, span: dict[str, Any]) -> None:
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
    REFUSED = (401, 403, 404, 405)
    PAUSE_FIRST_S = 60.0
    PAUSE_MAX_S = 3600.0

    def paused(self, now: float | None = None) -> bool:
        return (now if now is not None else time.monotonic()) < self.paused_until

    def _refused(self, status: int) -> None:
        self._pause_s = min(self.PAUSE_MAX_S, self._pause_s * 2 if self._pause_s else self.PAUSE_FIRST_S)
        self.paused_until = time.monotonic() + self._pause_s
        if status != self.refused_status:
            why = "check OTEL_EXPORTER_OTLP_HEADERS (the key)" if status in (401, 403) else \
                "check OTEL_EXPORTER_OTLP_ENDPOINT (the address)"
            log.warning("the trace collector at %s refused Haltdog (HTTP %s): %s. Trace export pauses for %.0f s "
                        "and tries again; agents are not affected.", self.url, status, why, self._pause_s)
        self.refused_status = status

    async def _post(self, payload: dict[str, Any]) -> httpx.Response:
        if self.protocol == "http/protobuf":
            return await self.client.post(self.url, content=protobuf_payload(payload), headers=self.headers)
        return await self.client.post(self.url, json=payload, headers=self.headers)

    async def preflight(self) -> int:
        """An empty export at start: a collector that refuses the key is found before any span is lost. Returns the
        HTTP status (0 when unreachable; that is not a refusal, the collector may start later)."""
        if self.blocked_offline():
            return 0
        try:
            r = await self._post({"resourceSpans": []})
        except httpx.HTTPError as exc:
            log.debug("OTLP pre-flight failed: %s", exc)
            return 0
        if r.status_code in self.REFUSED:
            self._refused(r.status_code)
        return r.status_code

    def blocked_offline(self) -> bool:
        try:
            on = bool(self.offline_check and self.offline_check())
        except Exception:  # noqa: BLE001 - cannot tell: do not send
            on = True
        if not on:
            self._offline_said = False
            return False
        if (urlparse(self.url).hostname or "") in _LOOPBACK:
            return False
        if not self._offline_said:
            log.warning("offline mode: trace export to %s stopped (only a collector on this machine is allowed)",
                        urlparse(self.url).hostname)
            self._offline_said = True
        return True

    async def flush(self) -> bool:
        if not self.buffer:
            return True
        if self.blocked_offline():
            self.dropped += len(self.buffer)  # not kept: offline mode means it is never sent
            self.buffer.clear()
            return False
        if self.paused():
            return False  # the spans wait in the buffer (the oldest drop first when it is full)
        spans = [self.buffer.popleft() for _ in range(min(len(self.buffer), 512))]
        status = 0
        try:
            r = await self._post(self.payload(spans))
            status = r.status_code
            ok = status < 300
        except httpx.HTTPError as exc:
            log.debug("OTLP export failed: %s", exc)
            ok = False
        if ok:
            self.sent += len(spans)
            self.refused_status, self._pause_s = 0, 0.0
        elif status in self.REFUSED:
            self._refused(status)
            self.dropped += len(spans)
        else:
            self.dropped += len(spans)  # never retry into a growing backlog
        return ok

    async def _run(self) -> None:
        try:
            await self.preflight()
        except Exception:  # never let telemetry take anything down
            log.exception("OTLP pre-flight error")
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
        try:  # D3B-P1-04: every span left, 512 at a time, within the same 3 seconds
            async def _all() -> None:
                while self.buffer and await self.flush():
                    pass
            await asyncio.wait_for(_all(), timeout=3)
        except Exception:
            pass
        if self._owns_client:
            await self.client.aclose()


def now_s() -> float:
    return time.time()
