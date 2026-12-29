"""Application factory: one process serves the proxy, the API, the dashboard and the demo."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import logging
import re
import secrets
import time
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from sqlalchemy.exc import DBAPIError

from . import __version__, apikey, brand, joinpage, net, redact
from .config import ProviderConfig, Settings, load_settings, own_data_dir
from .core import Watchdog
from .demo.fake_upstream import create_fake_app
from .demo.runner import DemoController
from .addons import TAKEN, AddonContext
from .addons import load as load_addons
from .invites import Invites
from .lan import COOKIE, COOKIE_DAYS, OPEN_PATHS, LanAccess, is_this_computer, login_page
from .lang import page_language
from .eventsink import EventSink, mark_hook_events, plan_from_addons
from .otel import OtlpExporter
from .upstreams import Kept
from .proxy.forward import Forwarder
from .store import SqlRepository

log = logging.getLogger("haltdog")
UPSTREAM_CONNECTIONS = 500  # open connections to providers at once

# Tells this run apart from the one before it: `setup` restarts Haltdog and waits for the new one to answer.
BOOT = secrets.token_hex(6)

RESERVED = {"api", "static", "healthz", "sessions", "agents", "rules", "providers", "alerts", "reports", "demo",
            "connect", "plan", "settings", "audit", "favicon.ico", "docs", "openapi.json", "redoc", "office", "login",
            "as", "pro", "join"}

DEMO_PROVIDERS = {
    "demo-anthropic": ProviderConfig(base_url="http://demo-upstream", protocol="anthropic", label="Demo (Anthropic format)"),
    "demo-openai": ProviderConfig(base_url="http://demo-upstream", protocol="openai", label="Demo (OpenAI format)"),
}


class RedactSecretsInLogs(logging.Filter):
    """Keys in URLs (Gemini's ?key=, tokens) never reach a log line, whatever level the host app logs at."""

    _QUERY_SECRET = re.compile(r"([?&](?:key|api_key|apikey|access_token|token)=)[^&\s\"']+", re.I)

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001 - never break logging
            return True
        clean = redact.redact(self._QUERY_SECRET.sub(r"\1•••", msg))
        if clean != msg:
            record.msg, record.args = clean, ()
        return True


def _redact_logs(settings: Settings | None = None) -> None:
    redact.install()  # every logger, haltdog.core and add-ons too, and tracebacks (D3B-P1-01)
    if settings is not None:
        redact.remember(settings.telegram_bot_token, settings.webhook_url, settings.webhook_secret, settings.ai_help_secret)
    f = RedactSecretsInLogs()
    for name in ("httpx", "httpcore", "uvicorn.access", "uvicorn.error", "haltdog"):
        lg = logging.getLogger(name)
        if not any(isinstance(x, RedactSecretsInLogs) for x in lg.filters):
            lg.addFilter(f)


_LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa")
_EXTENSIONS = ("chrome-extension://", "moz-extension://", "safari-web-extension://")


class LocalGuard:
    """The dashboard and its API have no login: they trust whoever can reach them. Two browser tricks could
    reach them from a web page anyway, so they are refused (agents' proxy traffic is never affected):

    * DNS rebinding: a site whose name points at 127.0.0.1 reads the API. Refused unless the Host is an IP
      address, localhost, a single-label or local-network name, or the host of HALTDOG_PUBLIC_URL.
    * Cross-site requests: a page posting to the API (pause, resume, approve, settings). A request with an
      Origin header must come from the dashboard's own address.
    """

    def __init__(self, settings: Settings, proxy_prefixes: set[str]) -> None:
        self.proxy_prefixes = proxy_prefixes
        self.public_host = (urlsplit(settings.public_url).hostname or "").lower() if settings.public_url else ""
        # a reverse proxy often rewrites Host to 127.0.0.1:<port>, while the browser's Origin is the public address
        self.public_origin = urlsplit(settings.public_url).netloc.lower() if settings.public_url else ""

    @staticmethod
    def _hostname(host: str) -> str:
        host = host.strip().lower()
        if host.startswith("["):
            return host[1:host.find("]")] if "]" in host else host
        return host.rsplit(":", 1)[0] if host.count(":") == 1 else host

    def host_ok(self, host: str) -> bool:
        name = self._hostname(host)
        if not name or name == "localhost" or name == self.public_host or "." not in name:
            return True
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            return name.endswith(_LOCAL_SUFFIXES)

    def refuse(self, request: Request, open_path: bool = False) -> str | None:
        """Why this request is refused, or None. ``open_path``: an add-on's address that a browser extension may use."""
        first = request.url.path.lstrip("/").split("/", 1)[0]
        if first in self.proxy_prefixes or first in ("healthz", "as"):
            return None  # agents, often in containers, reach the proxy under many names (/as/<agent>/ too, D4B1-P1-12)
        host = request.headers.get("host", "")
        if not self.host_ok(host):
            return (f"{brand.NAME} does not answer to '{self._hostname(host)}'. Open it at http://127.0.0.1:<port>, "
                    f"or set HALTDOG_PUBLIC_URL to the address you use.")
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if open_path and (origin or "").startswith(_EXTENSIONS):
                return None
            netloc = urlsplit(origin).netloc.lower() if origin else ""
            if origin is not None and (origin == "null" or netloc not in {host.lower(), self.public_origin} - {""}):
                return f"{brand.NAME} refused a request from another site ({origin})."
        return None


OPEN_BODY = 64 * 1024  # what anyone on the network may send without a password (join, sign in, a helper's report)
API_BODY = 32 * 1024 * 1024


class _TooLarge(Exception):
    pass


def _at_most(receive: Any, most: int) -> Any:
    """``receive`` that ends a body sent in pieces, with no length given, once it is over ``most``."""
    got = 0

    async def counted() -> Any:
        nonlocal got
        message = await receive()
        got += len(message.get("body") or b"") if message["type"] == "http.request" else 0
        if got > most:
            raise _TooLarge
        return message

    return counted


def create_app(settings: Settings | None = None, *, upstream_transport: httpx.AsyncBaseTransport | None = None,
               alert_transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    settings = settings or load_settings()
    _redact_logs(settings)
    own_data_dir(settings.data_dir)
    for name in settings.providers:
        if name in RESERVED:
            raise ValueError(f"provider name '{name}' is reserved")

    fake_app = create_fake_app(latency=(0.05, 0.25)) if settings.demo else None
    addon_ctx = AddonContext(None, settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        repo = SqlRepository(settings.resolved_database_url)
        repo.audit_head = settings.data_dir / "audit-head.json"
        alert_client = httpx.AsyncClient(transport=alert_transport) if alert_transport else None
        wd = Watchdog(settings, repo, alert_client=alert_client)
        wd.extra_channels = addon_ctx.channel_factories
        await wd.start()
        for hook in addon_ctx.start_hooks:
            try:
                await hook(wd)
            except Exception:
                log.warning("an add-on failed to start", exc_info=True)
        wd.otel = OtlpExporter.from_env(offline=settings.offline)
        if wd.otel is not None:
            wd.otel.offline_check = lambda: wd.settings.offline
            wd.otel.start()
            log.info("exporting traces to %s", wd.otel.url)
        if settings.security_events:
            wd.events = EventSink(settings.data_dir, file=settings.security_events_file,
                                  otlp=settings.security_events_otlp, syslog=settings.security_events_syslog,
                                  syslog_protocol=settings.security_events_syslog_protocol,
                                  offline=lambda: wd.settings.offline,
                                  plan=lambda: plan_from_addons(getattr(app.state, "addons", [])))
            wd.events.start()
            log.info("security events: %s", ", ".join(k for k, v in wd.events.status()["sinks"].items() if v))
        mark_hook_events(settings.data_dir, settings.security_events)
        # D4B1-P1-03: hundreds of agents streaming at once; a call that finds every connection in use waits at most
        # POOL_WAIT_S (5 s) and is then told the provider is busy (D3-P1-10)
        limits = httpx.Limits(max_connections=UPSTREAM_CONNECTIONS, max_keepalive_connections=100)
        upstream = httpx.AsyncClient(transport=upstream_transport, limits=limits, http2=False) \
            if upstream_transport else net.client(limits=limits)
        extra: dict[str, httpx.AsyncClient] = {}
        demo_upstream_client = None
        if fake_app is not None:
            demo_upstream_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=fake_app),
                                                     base_url="http://demo-upstream")
            for name in DEMO_PROVIDERS:
                extra[name] = demo_upstream_client
        app.state.wd = wd
        app.state.settings = settings
        app.state.forwarder = Forwarder(wd, upstream, extra)
        self_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://haltdog.local")
        if demo_upstream_client is not None:
            async def after_kill(session_id: str) -> dict[str, Any]:
                await wd.drain()
                sigs = await repo.list_signals(session_id=session_id, limit=20)
                acts = await repo.list_actions(session_id=session_id, limit=20)
                act = next((a for a in acts if a["kind"] in ("pause", "block") and a["by"] == "rule"), None)
                stop = next((s for s in sigs if act and s["rule_id"] == act["rule_id"]
                             and s["disposition"] in ("paused", "blocked")), None)
                sess = await repo.get_session(session_id) or {}
                # the answer that held the refused command was paid for too: the same figures as the task's own page
                paid = {"cost": round(float(sess["cost_usd"] or 0), 2), "steps": int(sess["steps"] or 0),
                        "tokens": sum(int(sess.get(k) or 0) for k in ("input_tokens", "output_tokens", "cache_read_tokens",
                                                                       "cache_write_tokens"))} if sess else {}
                return {
                    **paid, "rule_id": stop and stop["rule_id"], "label": stop and stop["label"],
                    "summary": stop and stop["summary"], "signal_id": stop and stop["id"],
                    "kill_ms": act and act["latency_ms"], "saved_usd": act and act["saved_usd"],
                }
            app.state.demo = DemoController(wd.publish, self_client, demo_upstream_client, after_kill)
        else:
            app.state.demo = None
        try:
            yield
        finally:
            if app.state.demo and app.state.demo.running:
                app.state.demo.task.cancel()
                # let it finish before the database closes, or a cancelled read can wait on a closed connection
                await asyncio.gather(app.state.demo.task, return_exceptions=True)
            await self_client.aclose()
            await upstream.aclose()
            if demo_upstream_client:
                await demo_upstream_client.aclose()
            if alert_client:
                await alert_client.aclose()
            if wd.otel is not None:
                await wd.otel.stop()
            if wd.events is not None:
                await wd.events.stop()
            for hook in addon_ctx.stop_hooks:
                try:
                    await hook(wd)
                except Exception:
                    log.warning("an add-on failed to stop", exc_info=True)
            await wd.stop()

    app = FastAPI(title=f"{brand.NAME}", version=__version__, lifespan=lifespan, docs_url=None,
                  redoc_url=None, openapi_url="/api/openapi.json")

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        """Whether Haltdog answers, its version, and an id that changes each time it starts. Needs no key."""
        return {"ok": True, "name": brand.NAME, "version": __version__, "boot": BOOT}

    from .api import router as api_router
    from .dashboard.routes import add_pages, mount_dashboard, page_headers

    app.include_router(api_router)
    mount_dashboard(app)
    addon_ctx.app = app
    TAKEN.update(RESERVED - {"pro"})  # /pro is kept for Haltdog Pro's own page and files
    app.state.addons = load_addons(addon_ctx)  # before the proxy routes, so an add-on's own routes are reached
    add_pages(app, addon_ctx.pages, addon_ctx.scripts)

    guard = LocalGuard(settings, set(settings.providers) | (set(DEMO_PROVIDERS) if settings.demo else set()))
    kept = Kept(settings, guard.proxy_prefixes)
    lan = LanAccess(settings.data_dir) if settings.lan else None
    app.state.lan = lan
    app.state.invites = Invites(settings.data_dir)  # R2-05: team invite codes, an alternative to the LAN password
    app.state.offers = joinpage.Offers(app.state.invites)
    api_key = apikey.load_or_make(settings.data_dir)
    app.state.api_token = api_key
    sessions = apikey.Sessions(settings.data_dir)
    app.state.browser_sessions = sessions

    def local_only(request: Request) -> Response | None:
        """The answer for a request Haltdog does not take, or None to go on."""
        if request.url.path.lstrip("/").split("/", 1)[0] not in guard.proxy_prefixes:
            kept.refresh()
        open_path = request.method == "POST" and request.url.path in addon_ctx.open_paths
        why = guard.refuse(request, open_path)
        if why:
            return PlainTextResponse(why, status_code=403)
        if open_path:
            return None  # the add-on checks who is calling
        if kept.only_here and kept.refuses(request.url.path) and not is_this_computer(
                request.client.host if request.client else None):
            return PlainTextResponse("This address is for agents on the computer that runs Haltdog only. Add it under "
                                     "`providers` in haltdog.yaml there to share it.", status_code=403)
        if lan is not None and not is_this_computer(request.client.host if request.client else None):
            path = request.url.path
            first = path.lstrip("/").split("/", 1)[0]
            if not (first in guard.proxy_prefixes or first == "as" or path in OPEN_PATHS
                    or lan.cookie_ok(request.cookies.get(COOKIE))):
                if path.startswith("/api/") or request.method not in ("GET", "HEAD"):
                    return JSONResponse({"detail": "Sign in first: open this address in a browser."}, status_code=401)
                return RedirectResponse(f"/login?next={quote(path)}", status_code=303)
        signed_in = lan is not None and lan.cookie_ok(request.cookies.get(COOKIE))
        why = apikey.refusal(request, api_key, sessions, signed_in, public_origin=guard.public_origin)
        if why == "unlock_needed":
            return JSONResponse({"detail": f"This browser can look but not change anything yet. Run `{brand.SLUG} "
                                           f"open` in a terminal on this computer, or paste the key kept in "
                                           f"{apikey.FILE} in the data folder.", "code": "unlock_needed"},
                                status_code=401)
        if why is not None:
            return JSONResponse({"detail": f"{brand.NAME} only answers its dashboard. Reload the page in your "
                                           f"browser; a script sends the key kept in {apikey.FILE} in the data "
                                           f"folder as {apikey.HEADER}.", "code": "api_key_needed"},
                                status_code=401)
        return None

    class LocalOnly:
        """Plain ASGI, so a proxied answer goes straight out: Starlette's http middleware passed every response,
        chunk by chunk, through a second task (D3-P1-10)."""

        def __init__(self, inner: Any) -> None:
            self.inner = inner

        async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
            if scope["type"] == "http":
                refused = local_only(Request(scope))
                most = _body_limit(scope["path"])
                said = Request(scope).headers.get("content-length") or ""
                if refused is None and most and said.isdecimal() and int(said) > most:
                    refused = too_large()
                if refused is not None:
                    await refused(scope, receive, send)
                    return
                if most:
                    try:
                        await self.inner(scope, _at_most(receive, most), send)
                    except _TooLarge:
                        await too_large()(scope, receive, send)
                    return
            await self.inner(scope, receive, send)

    def too_large() -> Response:
        return JSONResponse({"detail": "This request is too large."}, status_code=413, headers={"connection": "close"})

    def _body_limit(path: str) -> int:
        """Bytes a request to Haltdog itself may hold, or 0. Agents' calls (long conversations, pictures) have none."""
        if path in OPEN_PATHS or path in apikey.OPEN_PATHS:
            return OPEN_BODY
        return API_BODY if path.startswith("/api/") else 0

    app.add_middleware(LocalOnly)

    @app.exception_handler(RequestValidationError)
    async def not_as_expected(_request: Request, exc: RequestValidationError) -> JSONResponse:
        """What is wrong with a request, without sending back what was in it: that may be a password or a key."""
        return JSONResponse({"detail": [{k: e[k] for k in ("type", "loc", "msg") if k in e} for e in exc.errors()]},
                            status_code=422)

    @app.exception_handler(DBAPIError)
    @app.exception_handler(ConnectionError)
    async def no_database(_request: Request, exc: Exception) -> JSONResponse:
        """The history can't be read now (a Postgres server that is down). The proxy does not need it for a call."""
        log.warning("a page could not read the database: %s", str(getattr(exc, "orig", None) or exc)[:200])
        return JSONResponse({"detail": f"{brand.NAME} can't reach its database. Limits, stops and alerts keep working."},
                            status_code=503, headers={"retry-after": "5"})

    def _next(value: str) -> str:
        return value if value.startswith("/") and not value.startswith("//") and "\\" not in value else "/"

    def _language(request: Request) -> str:
        return page_language(request.app.state.wd.settings.language, request.headers.get("accept-language"))

    @app.get("/login", include_in_schema=False)
    async def login_form(request: Request, next: str = "/"):  # noqa: A002 - the query parameter's name
        if lan is None or is_this_computer(request.client.host if request.client else None):
            return RedirectResponse(_next(next), status_code=303)
        return HTMLResponse(login_page(nxt=_next(next), lang=_language(request)), headers=page_headers())

    def _joining(request: Request) -> tuple[str, dict[str, Any] | None]:
        ip = request.client.host if request.client else ""
        return ip, app.state.offers.at(ip) if lan is not None else None

    @app.get("/join", include_in_schema=False)
    async def join_here(request: Request):
        """For the browser of a computer whose Connect button was pressed here (joinpage.py)."""
        if is_this_computer(request.client.host if request.client else None):
            return RedirectResponse("/office#computers", status_code=303)
        ip, row = _joining(request)
        lang, nonce = _language(request), secrets.token_urlsafe(16)
        if row is not None:
            row["lang"] = lang
        return HTMLResponse(joinpage.page(row, app.state.offers.state(ip), request.headers.get("host", ""),
                                          request.headers.get("user-agent", ""), lang, nonce),
                            headers={**page_headers(nonce), "cache-control": "no-store"})

    @app.get("/join/sh", include_in_schema=False)
    @app.get("/join/ps", include_in_schema=False)
    async def join_script(request: Request):
        text = joinpage.script(request.url.path.endswith("ps"), request.headers.get("host", ""), _joining(request)[1])
        return PlainTextResponse(text, headers={"cache-control": "no-store"})

    @app.get("/join/state", include_in_schema=False)
    async def join_state(request: Request):
        return JSONResponse({"state": app.state.offers.state(_joining(request)[0])}, headers={"cache-control": "no-store"})

    @app.post("/login", include_in_schema=False)
    async def login(request: Request):
        if lan is None:
            return RedirectResponse("/", status_code=303)
        form = parse_qs((await request.body())[:4096].decode("utf-8", "replace"))
        nxt = _next((form.get("next") or ["/"])[0])
        client = request.client.host if request.client else ""
        if not lan.check((form.get("password") or [""])[0], client):
            return HTMLResponse(login_page("That is not the password, or there were too many tries. "
                                           "Wait a few minutes and try again.", nxt, _language(request)), status_code=401,
                                headers=page_headers())
        resp = RedirectResponse(nxt, status_code=303)
        resp.set_cookie(COOKIE, lan.cookie_value(), max_age=COOKIE_DAYS * 86_400, httponly=True, samesite="strict",
                        secure=apikey.https(request))
        await request.app.state.wd.repo.audit("dashboard", "signed_in", {"address": client})
        return resp

    def _session_cookie(resp: Response, sid: str, request: Request) -> None:
        resp.set_cookie(apikey.SESSION_COOKIE, sid, max_age=apikey.WRITE_SESSION_S, httponly=True, samesite="strict",
                        secure=apikey.https(request), path="/")

    @app.get("/unlock", include_in_schema=False)
    async def unlock_link(request: Request, code: str = "", next: str = "/"):  # noqa: A002
        """The one-time link `haltdog open` opens (D4B1-P0-01): this browser may make changes for 30 days."""
        here = is_this_computer(request.client.host if request.client else None)
        if not here or not sessions.redeem(code):
            return HTMLResponse(f"<!doctype html><meta charset=utf-8><title>{brand.NAME}</title><p>This link has been "
                                f"used or is too old. Run <code>{brand.SLUG} open</code> again on the computer "
                                f"{brand.NAME} runs on.</p><p><a href=\"/\">Open the dashboard</a></p>", status_code=403,
                                headers=page_headers())
        resp = RedirectResponse(_next(next), status_code=303)
        _session_cookie(resp, sessions.unlock(request.cookies.get(apikey.SESSION_COOKIE)), request)
        await request.app.state.wd.repo.audit("dashboard", "browser_unlocked", {"by": "link"})
        return resp

    @app.post("/api/v1/unlock-link", include_in_schema=False)
    async def make_unlock_link(request: Request):
        """For `haltdog open`, which sends the key: a one-time link that unlocks the browser it is opened in."""
        if not apikey.key_ok(request, api_key):
            return JSONResponse({"detail": "Only a program with the key may make an unlock link.",
                                 "code": "api_key_needed"}, status_code=401)
        return {"url": f"{settings.dashboard_url.rstrip('/')}/unlock?code={sessions.make_link()}",
                "expires_s": apikey.LINK_S}

    @app.post("/api/v1/session/unlock", include_in_schema=False)
    async def unlock_with_key(request: Request):
        """The dashboard's own page sends the key a person pasted: its view-only session may make changes."""
        try:
            body = json.loads((await request.body())[:4096] or b"{}")
        except ValueError:
            body = {}
        sent = str(body.get("key") or "") if isinstance(body, dict) else ""
        if not sent or not hmac.compare_digest(sent.strip().encode(), api_key.encode()):
            return JSONResponse({"detail": "That is not the key.", "code": "wrong_key"}, status_code=403)
        resp = JSONResponse({"ok": True, "scope": apikey.WRITE})
        _session_cookie(resp, sessions.unlock(request.cookies.get(apikey.SESSION_COOKIE)), request)
        await request.app.state.wd.repo.audit("dashboard", "browser_unlocked", {"by": "key"})
        return resp

    @app.get("/api/v1/session", include_in_schema=False)
    async def session_scope(request: Request):
        """What this browser may do: "write", "read" (view only), or "key" for a program that sent the key."""
        if apikey.key_ok(request, api_key):
            return {"scope": "key"}
        return {"scope": sessions.scope(request.cookies.get(apikey.SESSION_COOKIE)) or "read"}

    @app.api_route("/as/{agent}/project/{project}/{provider}/{path:path}",
                   methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], include_in_schema=False)
    async def proxy_as_project(agent: str, project: str, provider: str, path: str, request: Request):
        """R2-05: the agent and the client project in the address, for tools that send neither header:
        http://127.0.0.1:8787/as/OpenClaw/project/acme-site/anthropic. Headers the tool does send win,
        but a pause of the agent or project in the address holds all the same."""
        if "project" in settings.providers and provider not in settings.providers:
            # a provider really called "project": this is /as/<agent>/project/<path...>
            return await proxy_as(agent, "project", f"{project}/{provider}/{path}", request)
        name = f"{brand.HEADER_PREFIX}project".encode()
        if not any(k == name for k, _ in request.scope["headers"]):
            request.scope["headers"] = [*request.scope["headers"], (name, project[:100].encode("utf-8", "replace"))]
            request.__dict__.pop("_headers", None)
        else:
            request.scope.setdefault("haltdog.address", {})[name.decode()] = project[:100]
        return await proxy_as(agent, provider, path, request)

    @app.api_route("/as/{agent}/{provider}/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                   include_in_schema=False)
    async def proxy_as(agent: str, provider: str, path: str, request: Request):
        """The agent's name in the address, for tools that cannot send headers (OpenClaw, Codex CLI, Aider):
        http://127.0.0.1:8787/as/OpenClaw/anthropic. A header the tool does send wins."""
        name = f"{brand.HEADER_PREFIX}agent".encode()
        if not any(k == name for k, _ in request.scope["headers"]):
            request.scope["headers"] = [*request.scope["headers"], (name, agent[:100].encode("utf-8", "replace"))]
            request.__dict__.pop("_headers", None)  # Starlette keeps the headers it already read
        else:
            request.scope.setdefault("haltdog.address", {})[name.decode()] = agent[:100]
        answer = await proxy(provider, path, request)
        if request.method == "POST":  # a list of models says nothing about the calls that matter
            request.app.state.wd.tool_called(agent, answer.status_code)
        return answer

    @app.api_route("/{provider}/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                   include_in_schema=False)
    async def proxy(provider: str, path: str, request: Request):
        cfg = settings.providers.get(provider)
        if cfg is None and settings.demo:
            cfg = DEMO_PROVIDERS.get(provider)
        if cfg is None and provider in RESERVED:  # /api/v1/<typo>: not a provider, so don't answer as if it were
            return JSONResponse({"error": {"type": "not_found", "message": f"{brand.NAME} has no address "
                                           f"/{provider}/{path[:200]}. The API is listed at /api/docs."}},
                                status_code=404)
        if cfg is None:
            return JSONResponse({"error": {"message": f"Unknown provider '{provider}'. "
                                           f"Use one of: {', '.join(settings.providers)}"}}, status_code=404)
        if request.headers.get("upgrade", "").lower() == "websocket":
            # Codex tries a WebSocket first; told 426 it uses HTTP at once, which Haltdog checks. Any other answer
            # makes it try the WebSocket again and again before each session
            return JSONResponse({"error": {"type": "upgrade_required", "message": f"{brand.NAME} takes calls over "
                                           f"HTTP, not WebSocket."}}, status_code=426)
        if request.headers.get(f"{brand.HEADER_PREFIX}test") == "signal":
            # R1-04: the dashboard's test signal, sent to the address an agent tool calls. Answered here: nothing
            # goes to the provider and nothing is spent.
            who = (request.headers.get(f"{brand.HEADER_PREFIX}agent") or provider)[:100]
            request.app.state.wd.test_signals[who] = time.time()
            return JSONResponse({"ok": True, "name": brand.NAME, "version": __version__, "provider": provider,
                                 "message": f"{brand.NAME} received this test signal. Nothing was sent to the "
                                            f"provider."}, headers={f"{brand.HEADER_PREFIX}test": "ok"})
        return await request.app.state.forwarder.handle(request, provider, cfg, path)

    return app
