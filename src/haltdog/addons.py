"""Add-ons: packages installed next to Haltdog (Haltdog Pro is one) that add alert channels, API routes and
background jobs. Haltdog itself stays whole without them, and a broken add-on never stops it from starting:
the guard keeps running and Settings shows what went wrong.

An add-on is an entry point in the group ``haltdog.addons`` that names an object (a module is fine) with

    name: str                      # shown in the dashboard
    version: str
    def setup(ctx: AddonContext) -> None
    def status() -> dict           # optional: {"licensed": True, "plan": "Pro", "to": "...", "features": [...]}

``setup`` runs once while the app is built, before the proxy routes, so its routes under ``/api/v1/addons/<name>``
or ``/pro`` are reached. ``HALTDOG_ADDONS=off`` loads none.

A start hook gets the Watchdog. To tighten limits for a while (Pro's night mode), append to
``wd.guard_adjusters`` a function ``(agent_id, guardrails) -> None`` that changes the guardrails in place, and to
``wd.timeout_adjusters`` one that maps the configured alert timeout in minutes to the one in force. Each is called
for every call, so it must be quick; an exception in one leaves the limits as they were. Haltdog keeps only
what tightens: a budget that would grow stays as it was and one set to 0 (which means no budget) becomes
US$0.0001; an alert timeout that would grow, or become 0 (never), stays as it was.

Three more lists on the Watchdog let an add-on add controls of its own. None can loosen one of Haltdog's:

- ``wd.key_checks``: ``(provider, credentials) -> KeyUse | None``, asked before a call goes on. ``credentials`` are the
  keys the client sent. A ``KeyUse`` refuses the call, or puts the provider's key in the place of the client's and
  says which project and agent the call belongs to, whatever the client says. An exception refuses the call: a key
  only the add-on knows must not go out to a provider.
- ``wd.shared_budgets``: ``(ctx) -> [SharedBudget]``, daily budgets over several agents or projects this call counts
  toward. ``wd.spend_listeners`` hear what each call cost: ``(ctx, usd)``. Calls on their way count too.
- ``wd.approval_checks``: ``(approval) -> str``, asked when a person presses Allow once. A reason means that press is
  not enough yet (a second person has to agree, say); "" lets it through. An exception counts as a reason.
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from importlib import metadata
from typing import Any

from . import brand

log = logging.getLogger(__name__)
GROUP = f"{brand.SLUG}.addons"
_KEY = re.compile(r"[a-z][a-z0-9-]{1,30}")
_OPEN = re.compile(r"/api/v1/addons(?:/[a-z0-9][a-z0-9_-]*){2,6}")
TAKEN: set[str] = set()  # Haltdog's own addresses; app.py fills it


@dataclass(frozen=True)
class KeyUse:
    """What to do with a call that carries a key an add-on knows (``wd.key_checks``)."""

    refuse: str = ""  # why the call is not sent; the agent reads it
    provider_key: str = field(default="", repr=False)  # sent to the provider instead of what the client sent
    project: str = ""
    agent: str = ""


@dataclass(frozen=True)
class SharedBudget:
    """A daily budget (UTC, or the day set in Settings) that several agents or projects spend from together."""

    key: str  # the same key is the same budget
    label: str  # how the refusal names it: "client Acme"
    spent_usd: float
    budget_usd: float


@dataclass
class AddonContext:
    app: Any
    settings: Any
    channel_factories: list[Callable[[Any], Any]] = field(default_factory=list)
    start_hooks: list[Callable[[Any], Awaitable[None]]] = field(default_factory=list)
    stop_hooks: list[Callable[[Any], Awaitable[None]]] = field(default_factory=list)
    pages: list[dict[str, str]] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    open_paths: list[str] = field(default_factory=list)

    def add_page(self, key: str, label: str, icon: str = "card") -> None:
        """A dashboard page at ``/<key>`` in the sidebar; a script added with ``add_script`` draws it by setting
        ``window.HD.addonPages[key] = async (ui) => ...`` (``ui`` holds the dashboard's own helpers)."""
        if not _KEY.fullmatch(key) or key in getattr(self.settings, "providers", {}) or key in TAKEN:
            raise ValueError(f"an add-on page cannot use the address /{key}")
        self.pages.append({"key": key, "href": f"/{key}", "icon": icon, "label": label[:40]})

    def add_script(self, url: str) -> None:
        """A script the dashboard loads before its own (served by the add-on, under /pro/ say)."""
        if not url.startswith("/") or url.startswith("//"):
            raise ValueError("add-on scripts are served by Haltdog itself: give a path such as /pro/static/pro.js")
        self.scripts.append(url)

    def add_open_path(self, path: str) -> None:
        """An address of the add-on's own that takes a POST from another computer on the network, or from a browser
        extension, with neither a sign-in nor Haltdog's API key. Haltdog lets every such call through to it, so the
        add-on itself checks who is calling (by a team invite code, say)."""
        if not _OPEN.fullmatch(path):
            raise ValueError("an add-on can open only its own addresses, under /api/v1/addons/")
        self.open_paths.append(path)

    def add_channel(self, factory: Callable[[Any], Any]) -> None:
        """``factory(wd)`` returns an alert channel (``name``, ``async send(alert) -> (ok, detail)``, and optionally
        ``wants(alert) -> bool`` to skip some kinds) or None when it is not set up. It is asked again for every
        alert, so new settings apply at once."""
        self.channel_factories.append(factory)

    def on_start(self, hook: Callable[[Any], Awaitable[None]]) -> None:
        self.start_hooks.append(hook)

    def on_stop(self, hook: Callable[[Any], Awaitable[None]]) -> None:
        self.stop_hooks.append(hook)


@dataclass
class Loaded:
    name: str
    version: str = ""
    obj: Any = None
    error: str = ""

    def status(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "version": self.version, "ok": not self.error}
        if self.error:
            out["error"] = self.error
            return out
        fn = getattr(self.obj, "status", None)
        if callable(fn):
            try:
                extra = fn()
                if isinstance(extra, dict):
                    out.update({k: v for k, v in extra.items() if k not in ("name", "version", "ok")})
            except Exception as exc:  # an add-on's own bug: shown, never raised
                out["error"] = f"status failed: {exc.__class__.__name__}"
        return out


def _entry_points() -> list[Any]:
    try:
        return list(metadata.entry_points(group=GROUP))
    except Exception:  # broken package metadata on this computer
        log.warning("could not read installed add-ons", exc_info=True)
        return []


def load(ctx: AddonContext, env: dict[str, str] | None = None) -> list[Loaded]:
    env = os.environ if env is None else env
    if str(env.get(f"{brand.ENV_PREFIX}ADDONS", "")).strip().lower() in ("off", "0", "false", "no"):
        return []
    loaded: list[Loaded] = []
    for ep in _entry_points():
        name = str(getattr(ep, "name", "add-on"))
        try:
            obj = ep.load()
            item = Loaded(str(getattr(obj, "name", name)), str(getattr(obj, "version", "")), obj)
            setup = getattr(obj, "setup", None)
            if callable(setup):
                lists = (ctx.channel_factories, ctx.start_hooks, ctx.stop_hooks, ctx.pages, ctx.scripts,
                         ctx.open_paths)
                before = [len(x) for x in lists]
                try:
                    setup(ctx)
                except Exception:
                    for x, n in zip(lists, before):  # leave nothing half-registered behind
                        del x[n:]
                    raise
        except Exception as exc:
            log.warning("add-on %s did not load: %s", name, exc, exc_info=True)
            item = Loaded(name, error=f"did not load: {exc.__class__.__name__}: {str(exc)[:200]}")
        else:
            log.info("add-on %s %s loaded", item.name, item.version)
        loaded.append(item)
    return loaded
