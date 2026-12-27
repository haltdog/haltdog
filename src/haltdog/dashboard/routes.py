"""Dashboard pages. Each page is a thin server-rendered shell; app.js fills it from the JSON API
and keeps it live over Server-Sent Events."""

from __future__ import annotations

import secrets
from html import escape
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__, apikey, brand
from ..lan import is_this_computer
from ..lang import ENGLISH, page_language, reads_chinese, words
from .apidocs import reference

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=str(HERE / "templates"))

NAV = [
    {"key": "overview", "href": "/", "icon": "grid", "label": "Command center"},
    {"key": "office", "href": "/office", "icon": "office", "label": "Agent office"},
    {"key": "sessions", "href": "/sessions", "icon": "tasks", "label": "Tasks"},
    {"key": "agents", "href": "/agents", "icon": "users", "label": "Agents"},
    {"key": "rules", "href": "/rules", "icon": "shield", "label": "Rules & modes"},
    {"key": "policy", "href": "/policy", "icon": "sliders", "label": "Policy history"},
    {"key": "providers", "href": "/providers", "icon": "activity", "label": "Provider health"},
    "-",
    {"key": "alerts", "href": "/alerts", "icon": "bell", "label": "Alerts"},
    {"key": "reports", "href": "/reports", "icon": "chart", "label": "Report cards"},
    {"key": "demo", "href": "/demo", "icon": "play", "label": "Live demo"},
    {"key": "connect", "href": "/connect", "icon": "plug", "label": "Connect an agent"},
    "-",
    {"key": "plan", "href": "/plan", "icon": "card", "label": "Plan"},
    {"key": "settings", "href": "/settings", "icon": "sliders", "label": "Settings"},
]

PAGES = {
    "overview": "Command center",
    "office": "Agent office",
    "sessions": "Tasks",
    "session": "Task detail",
    "agents": "Agents",
    "rules": "Rules & modes",
    "policy": "Policy history",
    "providers": "Provider health",
    "alerts": "Alerts",
    "reports": "Report cards",
    "demo": "Live demo",
    "connect": "Connect an agent",
    "plan": "Plan",
    "settings": "Settings",
}


def page_headers(nonce: str = "") -> dict[str, str]:
    """For our own pages. Agents choose much of the text shown here (their names, commands and answers), so a missed
    escape must still never run as a script; nothing is loaded from outside; and no site may frame the dashboard to
    have its buttons clicked."""
    scripts = "'self'" + (f" 'nonce-{nonce}'" if nonce else "")
    return {"content-security-policy": f"default-src 'self'; script-src {scripts}; style-src 'self' 'unsafe-inline'; "
                                       "img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; "
                                       "form-action 'self'; frame-ancestors 'none'",
            "x-frame-options": "DENY", "x-content-type-options": "nosniff", "referrer-policy": "same-origin"}


def _from_elsewhere(path: str, lang: str = ENGLISH) -> str:
    href = path if path.startswith("/") and not path.startswith("//") else "/"
    return (f"<!doctype html><html lang={lang}><meta charset=utf-8><meta name=viewport content=\"width=device-width\">"
            f"<title>{brand.NAME}</title><body style=\"font:16px system-ui;margin:15vh auto;max-width:28em;"
            f"text-align:center\"><p>{words('You followed a link from another app.', lang)}</p><p><a href=\"{escape(href)}\" "
            f"style=\"display:inline-block;padding:.7em 1.4em;border-radius:.6em;background:#111;color:#fff;"
            f"text-decoration:none\">{words(f'Open the {brand.NAME} dashboard', lang)}</a></p></body></html>")


def mount_dashboard(app: FastAPI) -> None:
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    def render(request: Request, page: str, item_id: str | None = None) -> HTMLResponse:
        extra = getattr(request.app.state, "addon_pages", [])
        nav = NAV if not extra else [*NAV[:-3], *extra, *NAV[-3:]]  # add-on pages sit above Plan and Settings
        title = PAGES.get(page) or next((p["label"] for p in extra if p["key"] == page), page)
        nonce = secrets.token_urlsafe(16)
        accept, setting = request.headers.get("accept-language"), request.app.state.wd.settings.language
        lang = page_language(setting, accept)
        switch = ENGLISH if lang != ENGLISH else reads_chinese(accept)  # what the top bar's language button turns to
        resp = templates.TemplateResponse(request, "base.html", headers=page_headers(nonce), context={
            "nonce": nonce, "lang": lang, "switch": switch,
            "page": "sessions" if page == "session" else page, "view": page, "title": title, "nav": nav,
            "brand": brand, "version": __version__, "item_id": item_id,
            "addon_scripts": getattr(request.app.state, "addon_scripts", []),
            "api_token": "",  # never in the page (D3-P0-01): the browser gets a session cookie instead
        })
        sessions = getattr(request.app.state, "browser_sessions", None)
        here = is_this_computer(request.client.host if request.client else None)
        if sessions is not None and here and not sessions.ok(request.cookies.get(apikey.SESSION_COOKIE)):
            if apikey.may_start_session(request):
                # view only (D4B1-P0-01): headers a program can send as well never unlock changes
                resp.set_cookie(apikey.SESSION_COOKIE, sessions.start(apikey.READ), max_age=apikey.SESSION_S,
                                httponly=True, samesite="strict", path="/",
                                secure=apikey.https(request))
            elif apikey.browser_page(request) and request.headers.get("sec-fetch-site", "").lower() in (
                    "cross-site", "same-site"):
                # D4B1-P1-05: a link in an alert email or chat opens the page from another site, where the browser
                # sends no SameSite=Strict cookie and no session can start; one click from here is a same-site visit
                return HTMLResponse(_from_elsewhere(request.url.path, lang), status_code=200, headers=page_headers())
        return resp

    app.state.dashboard_render = render

    @app.get("/api/docs", response_class=HTMLResponse, include_in_schema=False)
    async def api_docs(request: Request):
        nonce = secrets.token_urlsafe(16)
        return templates.TemplateResponse(request, "api.html", headers=page_headers(nonce), context={
            "nonce": nonce, "brand": brand, "version": __version__, "groups": reference(app.openapi()),
            "base": str(request.base_url).rstrip("/")})

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def overview(request: Request):
        return render(request, "overview")

    @app.get("/sessions", response_class=HTMLResponse, include_in_schema=False)
    async def sessions(request: Request):
        return render(request, "sessions")

    @app.get("/sessions/{session_id}", response_class=HTMLResponse, include_in_schema=False)
    async def session(request: Request, session_id: str):
        return render(request, "session", session_id)

    for key in ("office", "agents", "rules", "policy", "providers", "alerts", "reports", "demo", "connect", "plan", "settings"):
        def make(k: str):
            async def handler(request: Request):
                return render(request, k)
            handler.__name__ = f"page_{k}"
            return handler
        app.add_api_route(f"/{key}", make(key), methods=["GET"], response_class=HTMLResponse, include_in_schema=False)


def add_pages(app: FastAPI, pages: list[dict[str, str]], scripts: list[str]) -> None:
    """Add-on pages: a sidebar entry and an address each; the add-on's script draws them."""
    app.state.addon_pages = list(pages)
    app.state.addon_scripts = list(scripts)
    render = app.state.dashboard_render
    for page in pages:
        def make(k: str):
            async def handler(request: Request):
                return render(request, k)
            handler.__name__ = f"addon_page_{k.replace('-', '_')}"
            return handler
        app.add_api_route(page["href"], make(page["key"]), methods=["GET"], response_class=HTMLResponse,
                          include_in_schema=False)
