"""Dashboard pages. Each page is a thin server-rendered shell; app.js fills it from the JSON API
and keeps it live over Server-Sent Events."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__, apikey, brand

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=str(HERE / "templates"))

NAV = [
    {"key": "overview", "href": "/", "icon": "grid", "label": "Command center"},
    {"key": "office", "href": "/office", "icon": "office", "label": "Agent office"},
    {"key": "sessions", "href": "/sessions", "icon": "tasks", "label": "Tasks"},
    {"key": "agents", "href": "/agents", "icon": "users", "label": "Agents"},
    {"key": "rules", "href": "/rules", "icon": "shield", "label": "Rules & modes"},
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
    "providers": "Provider health",
    "alerts": "Alerts",
    "reports": "Report cards",
    "demo": "Live demo",
    "connect": "Connect an agent",
    "plan": "Plan",
    "settings": "Settings",
}


def mount_dashboard(app: FastAPI) -> None:
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    def render(request: Request, page: str, item_id: str | None = None) -> HTMLResponse:
        extra = getattr(request.app.state, "addon_pages", [])
        nav = NAV if not extra else [*NAV[:-3], *extra, *NAV[-3:]]  # add-on pages sit above Plan and Settings
        title = PAGES.get(page) or next((p["label"] for p in extra if p["key"] == page), page)
        resp = templates.TemplateResponse(request, "base.html", {
            "page": "sessions" if page == "session" else page, "view": page, "title": title, "nav": nav,
            "brand": brand, "version": __version__, "item_id": item_id,
            "addon_scripts": getattr(request.app.state, "addon_scripts", []),
            "api_token": "",  # never in the page (D3-P0-01): the browser gets a session cookie instead
        })
        sessions = getattr(request.app.state, "browser_sessions", None)
        if sessions is not None and not sessions.ok(request.cookies.get(apikey.SESSION_COOKIE)) \
                and apikey.may_start_session(request):
            resp.set_cookie(apikey.SESSION_COOKIE, sessions.start(), max_age=apikey.SESSION_S, httponly=True,
                            samesite="strict", secure=request.url.scheme == "https", path="/")
        return resp

    app.state.dashboard_render = render

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def overview(request: Request):
        return render(request, "overview")

    @app.get("/sessions", response_class=HTMLResponse, include_in_schema=False)
    async def sessions(request: Request):
        return render(request, "sessions")

    @app.get("/sessions/{session_id}", response_class=HTMLResponse, include_in_schema=False)
    async def session(request: Request, session_id: str):
        return render(request, "session", session_id)

    for key in ("office", "agents", "rules", "providers", "alerts", "reports", "demo", "connect", "plan", "settings"):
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
