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
    {"key": "overview", "href": "/", "icon": "◉", "label": "Command center"},
    {"key": "sessions", "href": "/sessions", "icon": "≡", "label": "Tasks"},
    {"key": "agents", "href": "/agents", "icon": "☺", "label": "Agents"},
    {"key": "rules", "href": "/rules", "icon": "⚙", "label": "Rules & modes"},
    {"key": "providers", "href": "/providers", "icon": "⇄", "label": "Provider health"},
    "-",
    {"key": "alerts", "href": "/alerts", "icon": "✆", "label": "Alerts"},
    {"key": "reports", "href": "/reports", "icon": "▤", "label": "Report cards"},
    {"key": "demo", "href": "/demo", "icon": "▶", "label": "Live demo"},
    {"key": "connect", "href": "/connect", "icon": "⌁", "label": "Connect an agent"},
    "-",
    {"key": "plan", "href": "/plan", "icon": "★", "label": "Plan"},
    {"key": "settings", "href": "/settings", "icon": "☰", "label": "Settings"},
]

PAGES = {
    "overview": ("Command center", "Red, yellow, green: which agents need you right now"),
    "sessions": ("Tasks", "Every agent task the watchdog has seen"),
    "session": ("Task", "Step-by-step trace with the evidence behind each signal"),
    "agents": ("Agents", "Budgets, loop limits and modes per agent"),
    "rules": ("Rules & modes", "What the watchdog catches, and what it does about it"),
    "providers": ("Provider health", "Time to first token, speed, rate limits and errors per provider"),
    "alerts": ("Alerts", "Telegram and webhook alerts, with one-tap pause and resume"),
    "reports": ("Report cards", "De-identified cards you can share, plus exports"),
    "demo": ("Live demo", "The same runaway agent, with and without the kill switch"),
    "connect": ("Connect an agent", "Change one line, the base URL, and your agent is covered"),
    "plan": ("Plan", "Your plan and what's coming"),
    "settings": ("Settings", "Privacy, safety defaults, data and audit log"),
}


def mount_dashboard(app: FastAPI) -> None:
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    def render(request: Request, page: str, item_id: str | None = None) -> HTMLResponse:
        title, subtitle = PAGES[page]
        return templates.TemplateResponse(request, f"{page}.html", {
            "page": "sessions" if page == "session" else page, "title": title, "subtitle": subtitle, "nav": NAV,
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

    for key in ("agents", "rules", "providers", "alerts", "reports", "demo", "connect", "plan", "settings"):
        def make(k: str):
            async def handler(request: Request):
                return render(request, k)
            handler.__name__ = f"page_{k}"
            return handler
        app.add_api_route(f"/{key}", make(key), methods=["GET"], response_class=HTMLResponse, include_in_schema=False)
