"""Dashboard pages. Each page is a thin server-rendered shell; app.js fills it from the JSON API
and keeps it live over Server-Sent Events."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__, brand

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
        return templates.TemplateResponse(request, "base.html", {
            "page": "sessions" if page == "session" else page, "view": page, "title": PAGES[page], "nav": NAV,
            "brand": brand, "version": __version__, "item_id": item_id,
        })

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
