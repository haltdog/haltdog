"""Security events for a SIEM (R3-03): every call Haltdog refused, written where a security team reads it.

One event per refusal: a call refused before it reached the provider (403, or 429 while calls finish), a command
or file read a hook denied, and an answer cut off while it was coming in. Three places to send them:

- a JSON Lines file, ``data_dir/events/security-YYYYMMDD.jsonl`` (UTC date), for any SIEM agent to tail (Free);
- OTLP logs to the OpenTelemetry collector Haltdog already sends traces to (``OTEL_EXPORTER_OTLP_LOGS_ENDPOINT``
  or ``OTEL_EXPORTER_OTLP_ENDPOINT`` + ``/v1/logs``) (Pro);
- CEF over syslog, UDP or TCP, for ArcSight, QRadar, Sentinel and the like (Enterprise; Team when it is sold).

Off by default (``security_events: true`` turns it on). In offline mode only the file is written. An event holds
what was refused and why, never the prompt, the command or the data: the reason is Haltdog's own sentence, masked.
Sending never gets in an agent's way: a full queue drops the oldest events and counts them.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import time
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from . import __version__, brand, net
from .otel import _attr, _headers, trace_id_for
from .rules.mask import mask

log = logging.getLogger("haltdog.events")

DISPOSITIONS = ("blocked", "denied", "cut")
SINK_PLAN = {"file": "free", "otlp": "pro", "syslog": "team"}
_PLAN_RANK = {"free": 0, "pro": 1, "team": 2, "enterprise": 3}
_MAX_QUEUE = 5000
EVENTS_DIR = "events"

# How bad each refusal is, on CEF's 0-10 scale: data or a key kept from a model, or a destructive command, is
# high; a refusal by an agent or machine list is medium; a pause or a spent budget is low.
_HIGH_CODES = {"credential_leak", "personal_data", "dangerous_tool_call"}
_MEDIUM_CODES = {"machine_blocked", "unknown_agent", "unknown_project", "user_stop", "watchdog_unavailable"}
_HIGH_RULES = {"X01", "X02", "X06", "X09", "X11", "X13", "X14"}


def severity(rule_id: str | None, reason: str) -> int:
    if reason in _HIGH_CODES or (rule_id or "") in _HIGH_RULES or (rule_id or "").startswith("D"):
        return 8
    if reason in _MEDIUM_CODES or (rule_id or "").startswith(("X", "U")):
        return 6
    return 4


def severity_text(level: int) -> str:
    return "high" if level >= 8 else "medium" if level >= 6 else "low"


def make_event(*, disposition: str, rule_id: str | None, reason: str, name: str, agent: str = "",
               session: str = "", project: str | None = None, provider: str = "", tool: str = "",
               source: str = "proxy", repeats: int = 0, at: float | None = None) -> dict[str, Any]:
    """One security event. ``reason`` is the machine-readable code (credential_leak, dangerous_tool_call,
    budget_exhausted ...); ``name`` the one-line sentence a person reads, masked here again."""
    at = time.time() if at is None else at
    level = severity(rule_id, reason)
    ev: dict[str, Any] = {
        "time": datetime.fromtimestamp(at, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "ts_ms": int(at * 1000), "event": "haltdog.security", "disposition": disposition,
        "rule_id": rule_id or reason, "reason": reason, "name": mask(" ".join(str(name).split()), limit=300),
        "severity": level, "severity_text": severity_text(level), "source": source, "agent": agent[:120],
        "session": session[:120], "project": project or "", "provider": provider, "tool": tool[:120],
        "product": brand.NAME, "version": __version__,
    }
    if repeats:
        ev["repeats"] = int(repeats)
    return ev


# --------------------------------------------------------------------------- CEF
def _cef_head(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_ext(value: Any) -> str:
    return (str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n"))


def cef(ev: dict[str, Any]) -> str:
    """``CEF:0|Haltdog|haltdog|<version>|<rule_id>|<name>|<severity>|<extensions>``"""
    head = "|".join(_cef_head(v) for v in ("CEF:0", brand.NAME, brand.SLUG, ev.get("version", __version__),
                                           ev["rule_id"], ev["name"][:128], ev["severity"]))
    ext = [("rt", ev["ts_ms"]), ("act", ev["disposition"]), ("reason", ev["reason"]), ("cat", ev["source"]),
           ("suser", ev.get("agent"))]
    for n, label in enumerate(("session", "project", "provider", "tool"), start=1):
        if ev.get(label):  # a custom string's label only with its value
            ext += [(f"cs{n}Label", label), (f"cs{n}", ev[label])]
    ext += [("cnt", ev.get("repeats") or None), ("msg", ev["name"])]
    return head + "|" + " ".join(f"{k}={_cef_ext(v)}" for k, v in ext if v not in (None, ""))


def syslog_line(ev: dict[str, Any], hostname: str | None = None) -> bytes:
    """RFC 3164 framing (facility log audit, 13): ``<PRI>Mmm dd hh:mm:ss host haltdog: CEF:0|...``"""
    sev = 3 if ev["severity"] >= 8 else 4 if ev["severity"] >= 6 else 5  # err / warning / notice
    stamp = datetime.fromtimestamp(ev["ts_ms"] / 1000, UTC).strftime("%b %d %H:%M:%S")
    if stamp[4] == "0":  # the day is padded with a space, not a zero
        stamp = stamp[:4] + " " + stamp[5:]
    host = (hostname or socket.gethostname() or "-").split(".")[0][:64] or "-"
    return f"<{13 * 8 + sev}>{stamp} {host} {brand.SLUG}: {cef(ev)}".encode()


# --------------------------------------------------------------------------- OTLP logs
def _logs_url(env: dict[str, str]) -> str:
    if env.get("OTEL_SDK_DISABLED", "").lower() == "true":
        return ""
    url = env.get("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "")
    if url:
        return url
    base = env.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    return base.rstrip("/") + "/v1/logs" if base else ""


def otlp_record(ev: dict[str, Any]) -> dict[str, Any]:
    level = ev["severity"]
    attrs = [_attr("event.name", ev["event"]), _attr("haltdog.rule_id", ev["rule_id"]),
             _attr("haltdog.disposition", ev["disposition"]), _attr("haltdog.reason", ev["reason"]),
             _attr("haltdog.severity", ev["severity_text"]), _attr("haltdog.source", ev["source"]),
             _attr("gen_ai.agent.name", ev.get("agent") or None), _attr("gen_ai.conversation.id", ev.get("session") or None),
             _attr("haltdog.project", ev.get("project") or None), _attr("haltdog.provider", ev.get("provider") or None),
             _attr("haltdog.tool", ev.get("tool") or None), _attr("haltdog.repeats", ev.get("repeats"))]
    rec: dict[str, Any] = {
        "timeUnixNano": str(ev["ts_ms"] * 1_000_000), "observedTimeUnixNano": str(time.time_ns()),
        "severityNumber": 17 if level >= 6 else 13, "severityText": "ERROR" if level >= 6 else "WARN",
        "body": {"stringValue": ev["name"]}, "attributes": [a for a in attrs if a is not None],
    }
    if ev.get("session"):
        rec["traceId"] = trace_id_for(ev["session"])  # the same trace as the call's span
    return rec


def otlp_payload(records: list[dict[str, Any]]) -> dict[str, Any]:
    resource = [a for a in (_attr("service.name", "haltdog"), _attr("service.version", __version__)) if a]
    return {"resourceLogs": [{"resource": {"attributes": resource},
                              "scopeLogs": [{"scope": {"name": "haltdog.security", "version": __version__},
                                             "logRecords": records}]}]}


# --------------------------------------------------------------------------- the sink
def plan_from_addons(addons: list[Any]) -> str:
    """The plan a licensed add-on says is in force ('free' without one)."""
    best = "free"
    for a in addons or []:
        try:
            st = a.status()
        except Exception:
            log.debug("add-on status failed", exc_info=True)
            continue
        plan = str(st.get("plan") or "").strip().lower() if st.get("licensed") else ""
        if _PLAN_RANK.get(plan, -1) > _PLAN_RANK[best]:
            best = plan
    return best


def parse_syslog(value: str) -> tuple[str, int] | None:
    value = (value or "").strip()
    if not value:
        return None
    host, sep, port = value.rpartition(":")
    if not sep:
        return value, 514
    host = host.strip("[]")
    try:
        p = int(port)
    except ValueError:
        return None
    return (host, p) if host and 0 < p < 65536 else None


def mark_hook_events(data_dir: Path, on: bool) -> None:
    """The hook (a separate program) reports its denials only while security events are on: data_dir/events/hook.on."""
    mark = Path(data_dir) / EVENTS_DIR / "hook.on"
    try:
        if on:
            mark.parent.mkdir(parents=True, exist_ok=True)
            mark.touch()
        elif mark.exists():
            mark.unlink()
    except OSError:
        log.debug("could not set %s", mark, exc_info=True)


class EventSink:
    """Writes every event to the file at once, and queues it for the collector and syslog (sent every second)."""

    def __init__(self, data_dir: Path, *, file: bool = True, otlp: bool = False, syslog: str = "",
                 syslog_protocol: str = "udp", env: dict[str, str] | None = None,
                 offline: Callable[[], bool] = lambda: False, plan: Callable[[], str] = lambda: "free",
                 client: httpx.AsyncClient | None = None, interval_s: float = 1.0) -> None:
        env = dict(os.environ if env is None else env)
        self.dir = Path(data_dir) / EVENTS_DIR
        self.file = file
        self.otlp_url = _logs_url(env) if otlp else ""
        self.otlp_headers = _headers(env.get("OTEL_EXPORTER_OTLP_LOGS_HEADERS") or env.get("OTEL_EXPORTER_OTLP_HEADERS")
                                     or "", "http/json")
        self.syslog = parse_syslog(syslog)
        self.syslog_protocol = "tcp" if str(syslog_protocol).lower() == "tcp" else "udp"
        if syslog and self.syslog is None:
            log.warning("security_events_syslog %r is not host:port; CEF over syslog is off", syslog)
        if otlp and not self.otlp_url:
            log.warning("security_events_otlp is on but no OTLP endpoint is set (OTEL_EXPORTER_OTLP_ENDPOINT); "
                        "security events go to the file only")
        self.offline = offline
        self.plan = plan
        self.client = client
        self._owns_client = client is None
        self.interval_s = interval_s
        self.queue: deque[dict[str, Any]] = deque(maxlen=_MAX_QUEUE)
        self.stats = {"written": 0, "sent_otlp": 0, "sent_syslog": 0, "dropped": 0, "failed": 0}
        self._said: set[str] = set()
        self._task: asyncio.Task | None = None
        self._plan_cache: tuple[float, str] = (float("-inf"), "free")  # the clock starts at 0 when the computer does

    # ------------------------------------------------------------------ what may be sent
    def _plan(self) -> str:
        at, plan = self._plan_cache
        if time.monotonic() - at > 60:
            try:
                plan = str(self.plan() or "free").lower()
            except Exception:  # noqa: BLE001
                plan = "free"
            self._plan_cache = (time.monotonic(), plan)
        return plan

    def _say_once(self, key: str, msg: str, *args: Any) -> None:
        if key not in self._said:
            self._said.add(key)
            log.warning(msg, *args)

    def allowed(self, sink: str) -> bool:
        if _PLAN_RANK.get(self._plan(), 0) < _PLAN_RANK[SINK_PLAN[sink]]:
            self._say_once(f"plan-{sink}", "security events over %s need Haltdog %s; writing the file only",
                           "OTLP" if sink == "otlp" else "syslog (CEF)", SINK_PLAN[sink].title())
            return False
        try:
            off = bool(self.offline())
        except Exception:  # noqa: BLE001 - cannot tell: do not send
            off = True
        if off:
            self._say_once(f"offline-{sink}", "offline mode: security events are written to the file only")
            return False
        self._said.discard(f"offline-{sink}")
        return True

    def status(self) -> dict[str, Any]:
        sinks = {"file": str(self.dir) if self.file else None,
                 "otlp": self.otlp_url or None, "syslog": f"{self.syslog[0]}:{self.syslog[1]}/{self.syslog_protocol}"
                 if self.syslog else None}
        return {"sinks": sinks, "plan": self._plan(),
                "sending": {k: bool(v) and (k == "file" or self.allowed(k)) for k, v in sinks.items()},
                "needs": {k: SINK_PLAN[k] for k in ("otlp", "syslog") if sinks[k]}, **self.stats}

    # ------------------------------------------------------------------ emit
    def path_for(self, ts_ms: int) -> Path:
        return self.dir / f"security-{datetime.fromtimestamp(ts_ms / 1000, UTC):%Y%m%d}.jsonl"

    def emit(self, ev: dict[str, Any]) -> None:
        """Never raises: a security event that cannot be written is counted and logged, the call goes on."""
        try:
            if self.file:
                self._write(ev)
            if (self.otlp_url or self.syslog) and len(self.queue) == self.queue.maxlen:
                self.stats["dropped"] += 1
            if self.otlp_url or self.syslog:
                self.queue.append(ev)
        except Exception:
            self.stats["failed"] += 1
            log.debug("security event not written", exc_info=True)

    def _write(self, ev: dict[str, Any]) -> None:
        path = self.path_for(ev["ts_ms"])
        if not self.dir.is_dir():
            self.dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.dir, 0o700)
            except OSError:
                pass
        new = not path.exists()
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n")
        if new:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        self.stats["written"] += 1

    # ------------------------------------------------------------------ send
    async def flush(self) -> None:
        if not self.queue:
            return
        batch = [self.queue.popleft() for _ in range(min(len(self.queue), 500))]
        if self.otlp_url and self.allowed("otlp"):
            await self._send_otlp(batch)
        if self.syslog and self.allowed("syslog"):
            await self._send_syslog(batch)

    async def _send_otlp(self, batch: list[dict[str, Any]]) -> None:
        if self.client is None:
            self.client = net.client(timeout=5.0)
        try:
            r = await self.client.post(self.otlp_url, json=otlp_payload([otlp_record(e) for e in batch]),
                                       headers=self.otlp_headers)
            if r.status_code < 300:
                self.stats["sent_otlp"] += len(batch)
                return
            self._say_once(f"otlp-{r.status_code}", "the OTLP collector at %s refused security events (HTTP %s)",
                           self.otlp_url, r.status_code)
        except httpx.HTTPError as exc:
            log.debug("security events to OTLP failed: %s", exc)
        self.stats["failed"] += len(batch)

    async def _send_syslog(self, batch: list[dict[str, Any]]) -> None:
        assert self.syslog is not None
        host, port = self.syslog
        lines = [syslog_line(e) for e in batch]
        try:
            if self.syslog_protocol == "tcp":
                _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=5)
                try:
                    writer.write(b"".join(line + b"\n" for line in lines))  # newline framing (RFC 6587)
                    await asyncio.wait_for(writer.drain(), timeout=5)
                finally:
                    writer.close()
            else:
                loop = asyncio.get_running_loop()
                infos = await loop.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
                family, _, _, _, addr = infos[0]
                with socket.socket(family, socket.SOCK_DGRAM) as s:
                    s.setblocking(False)
                    for line in lines:
                        s.sendto(line[:65000], addr)
            self.stats["sent_syslog"] += len(batch)
        except (OSError, TimeoutError) as exc:
            self._say_once("syslog-fail", "security events to syslog %s:%s failed: %s", host, port, exc)
            self.stats["failed"] += len(batch)

    async def _run(self) -> None:
        while True:
            await asyncio.sleep(self.interval_s)
            try:
                while self.queue:
                    await self.flush()
            except asyncio.CancelledError:
                raise
            except Exception:  # never let events take anything down
                log.exception("security event loop error")

    def start(self) -> None:
        if self._task is None and (self.otlp_url or self.syslog):
            self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None
        try:
            async def _all() -> None:
                while self.queue:
                    await self.flush()
            await asyncio.wait_for(_all(), timeout=3)
        except Exception:
            log.debug("security events not all sent at stop", exc_info=True)
        if self._owns_client and self.client is not None:
            await self.client.aclose()
