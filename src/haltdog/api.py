"""JSON API used by the dashboard (and by anyone scripting the watchdog)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from . import __version__, adapt, apikey, auditlog, brand, discover, entitlements, net, pausewatch, pricing, selfcheck, wire
from .alerts.channels import Alert, TelegramChannel
from .config import LIMITS, check_limit
from .core import SETTING_KEYS, Watchdog, clean_name, masked_url, slug
from .lan import address_towards, is_this_computer, lan_addresses
from .lang import LANGUAGES
from .office import office, this_computer
from .money import fmt as money_fmt
from .report.card import SIZES as CARD_SIZES
from .report.card import incident_card_svg, is_demo, summary_card_svg, summary_numbers, without_demo
from .report.words import LANGS as CARD_LANGS
from .report.share import badge_svg, incident_post, week_post
from .report.statement import FOUNDER_USD, month_days, month_statement, statement_csv
from .report.tips import compute as savings_tips
from .report.weekly import safe_name
from .rules.engine import DEFAULT_OFF, RULES, guardrails_from
from .rules.mask import mask
from .invites import looks_like_invite
from .store import PRESET_TOOL, day_of, now_ms

router = APIRouter(prefix="/api/v1")


def wd_of(request: Request) -> Watchdog:
    return request.app.state.wd


def _days(n: int) -> list[str]:
    today = datetime.now(timezone.utc).date()
    return [(today - timedelta(days=i)).isoformat() for i in range(n - 1, -1, -1)]


async def overview_data(wd: Watchdog) -> dict[str, Any]:
    repo = wd.repo
    today = day_of(now_ms())
    meter = await repo.meter_for(today)
    since = now_ms() - 86_400_000
    sessions = await repo.list_sessions(since_ms=since, limit=500)
    signals = await repo.list_signals(since_ms=since, limit=300)
    actions = await repo.list_actions(since_ms=since, limit=300)
    lights = {"green": 0, "yellow": 0, "red": 0}
    for s in sessions:
        lights[s["light"]] = lights.get(s["light"], 0) + 1
    agents = {}
    for s in sessions:
        a = agents.setdefault(s["actor_id"], {"actor_id": s["actor_id"], "name": wd.actor_names.get(s["actor_id"], s["actor_id"]),
                                               "sessions": 0, "cost_usd": 0.0, "light": "green", "saved_usd": 0.0})
        a["sessions"] += 1
        a["cost_usd"] += s["cost_usd"]
        a["saved_usd"] += s["saved_usd"]
        order = {"green": 0, "yellow": 1, "red": 2}
        if order[s["light"]] > order[a["light"]]:
            a["light"] = s["light"]
    for aid, a in agents.items():
        a["paused"] = aid in wd.paused_actors
        a["cost_usd"] = round(a["cost_usd"], 4)
    stops = [a for a in actions if a["kind"] in ("pause", "block") and a["by"] == "rule"]
    kill_ms = sorted(a["latency_ms"] for a in stops if a.get("latency_ms") is not None)
    series = await repo.meter_range(_days(7))
    label_counts: dict[str, int] = {}
    for s in signals:
        label_counts[s["label"]] = label_counts.get(s["label"], 0) + 1
    incidents = []
    for s in signals:
        if s["severity"] == "info" and not s["suspected"]:
            continue
        incidents.append({**s, "agent": wd.actor_names.get(s.get("actor_id") or "", s.get("actor_id")),
                          "rule_name": RULES.get(s["rule_id"], {}).get("name", s["rule_id"])})
    needs = _group_needs(wd, incidents, {s["id"]: s for s in sessions})
    return {
        "name": brand.NAME,
        "mode": wd.settings.mode,
        "global_pause": wd.global_pause is not None,
        "pause_misses": pausewatch.missed(wd) if wd.global_pause is not None else [],
        "today": {
            "requests": int(meter.get("requests") or 0),
            "cost_usd": round(float(meter.get("cost_usd") or 0), 4),
            "blocked": int(meter.get("blocked") or 0),
            "stops": len(stops),
            "saved_usd": round(float(meter.get("saved_usd") or 0), 2),
            "tokens": int(meter.get("input_tokens") or 0) + int(meter.get("output_tokens") or 0),
        },
        "lights": lights,
        "agents": sorted(agents.values(), key=lambda a: ({"red": 0, "yellow": 1, "green": 2}[a["light"]], -a["cost_usd"])),
        "incidents": incidents[:30],
        "needs": needs,
        "running": sum(1 for s in sessions if s["status"] == "active" and s["id"] not in wd.paused_sessions),
        "labels": label_counts,
        "paused_sessions": [{"session_id": k, "reason": v.reason, "by": v.by, "since_ms": v.since_ms,
                             "agent": wd.actor_names.get(wd.session_actor.get(k, ""), "")}
                            for k, v in wd.paused_sessions.items()],
        "paused_agents": [{"actor_id": k, "name": wd.actor_names.get(k, k), "reason": v.reason} for k, v in wd.paused_actors.items()],
        "providers": provider_health(wd),
        "kill_ms_median": kill_ms[len(kill_ms) // 2] if kill_ms else None,
        "series": series,
        "alerts_configured": bool(wd.channels()),
        "selfcheck_problems": [i.name for i in (wd.selfcheck.items if wd.selfcheck else []) if not i.ok],
        "config_problem": wd.settings.config_problem or None,
        "storage_problem": wd.storage_problem() or (f"{brand.NAME}'s database could not be read when it started (damaged by a power cut or a "
                            f"full disk?). It was kept as {kept.name} and a new one was started, so earlier history "
                            f"is not shown here." if (kept := getattr(wd.repo, "recovered_from", None)) else None),
        "proxy_overhead_ms": round(wd.stats["gate_ms_total"] / wd.stats["requests"], 2) if wd.stats["requests"] else None,
        "rule_ms_max": round(wd.stats["rule_ms_max"], 3),
        "fail_open_count": wd.stats["fail_open"],
        "upgrade_hint": await _upgrade_hint(wd, len(stops)),
    }


_HINT_PRO = ("Haltdog Pro adds alerts in Slack, Microsoft Teams, Discord and email, night mode, a monthly report of "
             "spend and savings, and an audit pack, on your own computer.")


async def _upgrade_hint(wd: Watchdog, stops_today: int) -> dict[str, Any] | None:
    """R1-01: one quiet, dismissible note about Pro, only after Haltdog has shown what it is worth: its first stop,
    about US$19 saved, or alerts already sent to a team webhook. Never while Pro is on."""
    if entitlements.current_plan().get("plan") != "free":
        return None
    cached = getattr(wd, "_hint_totals", None)
    if cached is None or time.time() - cached[0] > 300:
        try:
            days = await wd.repo.meter_range(_days(90))
        except Exception:  # noqa: BLE001 - a hint is never worth an error
            return None
        cached = (time.time(), sum(float(d.get("saved_usd") or 0) for d in days),
                  sum(int(d.get("blocked") or 0) for d in days))
        wd._hint_totals = cached  # noqa: SLF001
    _at, saved, blocked = cached
    if saved >= 19:
        return {"reason": "saved", "title": f"{brand.NAME} has saved you about {money_fmt(saved, wd.settings.currency, wd.settings.aud_per_usd, 0)} so far.", "text": _HINT_PRO}
    if blocked or stops_today:
        return {"reason": "first_stop", "title": f"{brand.NAME} has stopped its first runaway call.", "text": _HINT_PRO}
    if wd.settings.webhook_url:
        return {"reason": "team_alerts", "title": "Your alerts go to a webhook.",
                "text": "Haltdog Pro sends them to Slack, Microsoft Teams, Discord and email by itself, with a "
                        "monthly report and an audit pack for your team."}
    return None


STOP_DISPOSITIONS = ("paused", "blocked")


def _group_needs(wd: Watchdog, incidents: list[dict[str, Any]], sessions: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """One entry per task (session), newest first, so four alerts about the same loop read as one item."""
    groups: dict[str, dict[str, Any]] = {}
    for sig in incidents:  # newest first
        sid = sig["session_id"]
        g = groups.get(sid)
        if g is None:
            sess = sessions.get(sid) or {}
            g = groups[sid] = {
                "session_id": sid, "title": sess.get("title") or "", "agent": sig.get("agent") or "",
                "actor_id": sig.get("actor_id"), "cost_usd": round(float(sess.get("cost_usd") or 0), 4),
                "saved_usd": round(float(sess.get("saved_usd") or 0), 2), "light": sess.get("light", "yellow"),
                "status": sess.get("status", "active"), "paused": sid in wd.paused_sessions,
                "last_ms": sig["created_ms"], "signals": [],
            }
        g["signals"].append(sig)
    out = []
    for g in groups.values():
        sigs = list(reversed(g["signals"]))  # oldest first inside one task
        seen: set[str] = set()
        for s in sigs:
            s["repeat"] = s["rule_id"] in seen
            seen.add(s["rule_id"])
        g["signals"] = sigs
        lead = next((s for s in sigs if s["disposition"] in STOP_DISPOSITIONS), None) \
            or next((s for s in sigs if s["severity"] == "critical"), None) or sigs[-1]
        g["lead"] = lead
        g["stopped"] = any(s["disposition"] in STOP_DISPOSITIONS for s in sigs)
        out.append(g)
    order = {"red": 0, "yellow": 1, "green": 2}
    out.sort(key=lambda g: (not g["paused"], order.get(g["light"], 1), -g["last_ms"]))
    return out[:12]


@router.get("/overview")
async def overview(request: Request) -> dict[str, Any]:
    """The Command center's numbers: today's spend, calls and stops, what waits for a person, each agent."""
    return await overview_data(wd_of(request))


@router.get("/sessions")
async def sessions(request: Request, light: str | None = None, status: str | None = None, agent: str | None = None,
                   project: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    """Tasks, newest first. light is red, yellow or green."""
    wd = wd_of(request)
    rows = await wd.repo.list_sessions(light=light, status=status, actor_id=agent, project=project,
                                       limit=min(limit, 500))
    for r in rows:
        r["agent"] = wd.actor_names.get(r["actor_id"], r["actor_id"])
        r["paused"] = r["id"] in wd.paused_sessions
    return rows


@router.get("/sessions/{session_id}")
async def session_detail(session_id: str, request: Request) -> dict[str, Any]:
    """One task: its steps, alerts and spend."""
    wd = wd_of(request)
    s = await wd.repo.get_session(session_id)
    if not s:
        raise HTTPException(404, "session not found")
    s["agent"] = wd.actor_names.get(s["actor_id"], s["actor_id"])
    s["paused"] = session_id in wd.paused_sessions
    s["pause"] = wd.paused_sessions[session_id].__dict__ if s["paused"] else None
    sigs = await wd.repo.list_signals(session_id=session_id)
    for g in sigs:
        g["rule_name"] = RULES.get(g["rule_id"], {}).get("name", g["rule_id"])
    return {"session": s, "steps": await wd.repo.list_steps(session_id), "signals": sigs,
            "actions": await wd.repo.list_actions(session_id=session_id)}


class ResumeBody(BaseModel):
    steps: int = 10


@router.post("/sessions/{session_id}/pause")
async def pause_session(session_id: str, request: Request) -> dict[str, Any]:
    """Stop one task: its next call is refused."""
    await wd_of(request).pause_session(session_id, "dashboard")
    return {"ok": True}


@router.post("/sessions/{session_id}/resume")
async def resume_session(session_id: str, request: Request, body: ResumeBody | None = None) -> dict[str, Any]:
    """Let a stopped task go on, with `steps` calls before a loop rule may stop it again."""
    await wd_of(request).resume_session(session_id, "dashboard", extend_steps=(body.steps if body else 10))
    return {"ok": True}


@router.get("/hello")
async def hello(request: Request) -> dict[str, Any]:
    """How `haltdog join` on another computer recognises this Haltdog (no password needed)."""
    s = wd_of(request).settings
    return {"app": brand.SLUG, "version": __version__, "name": this_computer(), "lan": bool(s.lan)}


class JoinIn(BaseModel):
    machine: str = ""
    agents: list[str] = []
    password: str = ""  # the LAN password (Settings > Other computers); needed from another computer (D3-P1-09)
    invite: str = ""  # R2-05: or a team invite code (HD-XXXX-XXXX-XXXX), also accepted in password


@router.post("/join")
async def join(body: JoinIn, request: Request) -> dict[str, Any]:
    """Another computer's `haltdog join`: it gets a place in the agent office at once (no password, nothing for
    a person to approve; a notice says so and the office can block it)."""
    wd = wd_of(request)
    client = request.client.host if request.client else ""
    lan = getattr(request.app.state, "lan", None)
    # D4B1-P2-04: joining adds or renames a machine in the office, so it always needs the key or, from another
    # computer on a --lan hub, the password shown on this computer. A program here with neither (an agent) could
    # otherwise put a made-up machine in the office, and so could a container reaching the hub without --lan.
    if not apikey.key_ok(request, getattr(request.app.state, "api_token", "")):
        if lan is None:
            raise HTTPException(401, f"Other computers can join only a {brand.NAME} started with --lan. On this "
                                     f"computer nothing needs joining: its agents are already in the office.")
        if is_this_computer(client):
            raise HTTPException(401, "This computer runs the hub, so its agents are already in the office. Run "
                                     "join on the other computer.")
        # D3-P1-09: anyone on the network could otherwise add or rename machines in the office. Agents' calls
        # still work without it; only joining asks for the password shown on this computer.
        given = body.invite or body.password or request.headers.get("x-haltdog-lan-password", "")
        invites = getattr(request.app.state, "invites", None)
        if given and invites is not None and looks_like_invite(given):
            row, why = invites.use(given, client, client, slug(clean_name(body.machine)) if body.machine else "")
            if row is None:
                raise HTTPException(401, why)
            await wd.repo.audit("join", "invite_used", {"invite": row["id"], "label": row.get("label", ""),
                                                       "address": client})
        elif not given or not lan.check(given, client):
            raise HTTPException(401, "This Haltdog asks for its password to join: it is shown on that computer in "
                                     "Settings > Other computers. Run join again with --password, or with the "
                                     "invite code your team sent you.")
    key = wd.join_machine(client, body.machine, [str(a)[:40] for a in body.agents[:20]])
    own = "" if is_this_computer(client) else await wd.helpers.welcome(client, body.machine)
    return {"ok": True, "machine": key, **({"key": own} if own else {}), "name": this_computer(), "office": f"{wd.dashboard_link()}/office"}


class ToolCountIn(BaseModel):
    name: str = Field(max_length=80)
    count: int = Field(ge=0, le=9999)


class ReportIn(BaseModel):
    key: str = Field(max_length=200)
    agents: int = Field(0, ge=0, le=9999)
    tools: list[ToolCountIn] = Field([], max_length=60)
    since: dict[str, int] = Field({}, max_length=60)
    direct: dict[str, int] = Field({}, max_length=60)
    checked: dict[str, int] = Field({}, max_length=60)
    connected: list[str] = Field([], max_length=40)
    new: list[str] = Field([], max_length=40)
    version: str = Field("", max_length=40)
    gone: bool = False


@router.post("/machines/report")
async def machine_report(body: ReportIn, request: Request) -> dict[str, Any]:
    """A computer that joined says which AI agents run on it (names and numbers), with the key it got when it joined.
    The answer is only ok: a hub never tells another computer to do something."""
    wd = wd_of(request)
    client = request.client.host if request.client else ""
    got = wd.helpers.find(body.key)
    if got is None:
        raise HTTPException(401, "This key is not known here. Run `haltdog join` on that computer again.")
    kid, row = got
    if any(m.get("status") == "blocked" for m in wd.helpers.machines(row)):
        raise HTTPException(403, "This computer is blocked here.")
    if body.gone:
        await wd.helpers.gone(kid)
    else:
        await wd.helpers.heard(kid, client, body.model_dump())
    return {"ok": True}


class ProveIn(BaseModel):
    id: str = Field(max_length=40)
    nonce: str = Field(min_length=16, max_length=100)
    host: str = Field(max_length=100)


@router.post("/machines/prove")
async def prove_hub(body: ProveIn, request: Request) -> dict[str, Any]:
    """This is the Haltdog a computer joined, shown by the key it got then: asked before its agents are pointed at a
    new address of this one."""
    got = wd_of(request).helpers.prove(body.id, body.nonce, body.host,
                                      [*lan_addresses(), (request.scope.get("server") or ("",))[0]])
    if got is None:
        raise HTTPException(404, "not the one you joined")
    return {"proof": got}


@router.post("/machines/paused")
async def paused_there(body: ProveIn, request: Request) -> dict[str, str]:
    """What is paused for the agents of a computer that joined, asked by its helper every few seconds."""
    got = pausewatch.answer(wd_of(request), body.id, body.nonce, body.host,
                            [*lan_addresses(), (request.scope.get("server") or ("",))[0]])
    if got is None:
        raise HTTPException(404, "not the one you joined")
    return got


@router.get("/lan")
async def lan_info(request: Request) -> dict[str, Any]:
    """Other computers: whether they can use this Haltdog, at which addresses, and (on this computer only) the
    dashboard password they need."""
    wd = wd_of(request)
    lan = getattr(request.app.state, "lan", None)
    here = is_this_computer(request.client.host if request.client else None)
    port = wd.settings.port
    return {"on": lan is not None, "port": port, "addresses": [f"http://{ip}:{port}" for ip in lan_addresses()],
            "password": lan.password if lan is not None and here else None, "join": "npx haltdog join"}


@router.get("/selfcheck")
async def get_selfcheck(request: Request) -> dict[str, Any]:
    """The last self-check: the guard, and each agent `haltdog setup` connected on this computer."""
    wd = wd_of(request)
    report = wd.selfcheck or await wd.run_selfcheck()
    out = report.public()
    if problem := wd.storage_problem():
        out["ok"] = False
        out["items"].insert(0, {"name": "History", "ok": False, "detail": problem, "fix": None, "fixed": None})
    return out


@router.get("/ai-help")
async def ai_help(request: Request) -> dict[str, Any]:
    """The tools on this computer that Haltdog connected without code for them, how, and the AI model that may help."""
    wd = wd_of(request)
    if not is_this_computer(request.client.host if request.client else None):
        return {"this_computer": False, "tools": []}
    found = await asyncio.to_thread(wd._ai_model)  # noqa: SLF001
    known = adapt.state(Path(wd.settings.data_dir))
    here = await asyncio.to_thread(discover.others, wd.selfcheck_home or Path.home())
    names = [n for n, _ in here if n in adapt.FILES]
    hooked = set(selfcheck._manifest(Path(wd.settings.data_dir))) & set(wire.HOOK_EVENTS)  # noqa: SLF001
    return {"this_computer": True, "mode": wd.settings.ai_help, "model": found[0] if found else "",
            "busy": bool(wd._adapting and wd._adapting.is_alive()),  # noqa: SLF001
            "tools": [{"tool": n, "commands": n in hooked, **{k: (known.get(n) or {}).get(k) or "" for k in ("state", "by", "why", "model", "at_ms")}}
                      for n in names]}


@router.post("/ai-help/{tool}/{do}")
async def ai_help_tool(tool: str, do: str, request: Request) -> dict[str, Any]:
    """Take one of these tools out again (undo), or try it now (connect)."""
    wd = wd_of(request)
    if tool not in adapt.FILES or do not in ("undo", "connect"):
        raise HTTPException(404, "no such tool")
    if do == "undo":
        wd.adapt_watch.waiting.pop(tool, None)
        if not await asyncio.to_thread(adapt.put_back, Path(wd.settings.data_dir), tool, "out"):
            raise HTTPException(409, f"{tool} is not connected.")
        await wd.repo.audit("dashboard", "tool_adapted", {"tool": tool, "state": "out"})
    elif (adapt.state(Path(wd.settings.data_dir)).get(tool) or {}).get("state") in ("waiting", "works"):
        raise HTTPException(409, f"{tool} is connected already.")
    elif not wd.adapt_tools(tool):
        raise HTTPException(409, "Another tool is being connected now. Try again in a few minutes.")
    return {"ok": True}


@router.get("/coverage")
async def get_coverage(request: Request) -> dict[str, Any]:
    """R3-01: the coverage map: each agent tool here through Haltdog, commands only, or not protected."""
    wd = wd_of(request)
    here = is_this_computer(request.client.host if request.client else None)
    seen = sorted({wd.actor_names.get(a, a) for a in wd.cost_today if a})[:50]
    if not here:  # another computer sees only what came through the proxy
        return {"this_computer": False, "ok": True, "summary": "",
                "columns": {"through_proxy": [{"tool": n, "what": "model calls (seen today)", "detail": "", "fix": None}
                                              for n in seen], "commands_only": [], "not_protected": []}}
    out = await asyncio.to_thread(selfcheck.coverage, Path(wd.settings.data_dir), wd.selfcheck_home, seen)
    await wd.finder.look_here()
    selfcheck.note_direct(out, wd.finder.here().get("direct") or {})
    return {"this_computer": True, **out}


@router.post("/selfcheck")
async def run_selfcheck(request: Request) -> dict[str, Any]:
    """Run the self-check now: the guard, and each agent connected on this computer."""
    return (await wd_of(request).run_selfcheck(by="dashboard")).public()


@router.get("/connections")
async def get_connections(request: Request) -> dict[str, Any]:
    """R1-04: the agent tools on this computer, whether each goes through Haltdog, and its last test signal."""
    from . import connections

    wd = wd_of(request)
    here = is_this_computer(request.client.host if request.client else None)
    items = await asyncio.to_thread(connections.tools, Path(wd.settings.data_dir), wd.selfcheck_home) if here else []
    for it in items:
        it["last_test"] = wd.connection_tests.get(it["tool"])
        it["signal_at"] = wd.test_signals.get(it["tool"])
    return {"this_computer": here, "tools": items, "auto_connect": wd.settings.auto_connect}


class ConnectionTestIn(BaseModel):
    tool: str


@router.post("/connections/test")
async def test_connection(body: ConnectionTestIn, request: Request) -> dict[str, Any]:
    """Send a test signal the way the tool reaches Haltdog (its address, its hook). No AI provider is called."""
    from . import connections

    if not is_this_computer(request.client.host if request.client else None):
        raise HTTPException(403, "test the agents on the computer Haltdog runs on")
    wd = wd_of(request)
    result = await connections.test(Path(wd.settings.data_dir), wd.selfcheck_home, body.tool[:40])
    wd.connection_tests[body.tool[:40]] = result
    return result


class ConnectIn(BaseModel):
    tool: str
    model_calls: bool | None = None  # Claude Code: False has only its commands checked; None keeps the last choice


@router.post("/connections/connect")
async def connect_agent(body: ConnectIn, request: Request) -> dict[str, Any]:
    """Connect an agent tool on this computer to Haltdog from the dashboard, as `haltdog setup` does: its settings
    file is changed (a copy kept in the data folder) and `haltdog setup --undo` puts it back. For Claude Code,
    ``model_calls`` false keeps its commands checked and lets its model calls go direct, so Remote Control works."""
    if not is_this_computer(request.client.host if request.client else None):
        raise HTTPException(403, "connect agents on the computer Haltdog runs on")
    if body.model_calls is not None and body.tool != "Claude Code":
        raise HTTPException(400, "only Claude Code can be connected for its commands alone")
    tool = body.tool[:40]
    slug = selfcheck.SLUG_OF.get(tool)
    if slug is None:
        raise HTTPException(400, f"{brand.NAME} does not know how to connect {tool!r}")
    wd = wd_of(request)
    home = wd.selfcheck_home or Path.home()
    w = wire.Wiring(home, Path(wd.settings.data_dir), f"http://127.0.0.1:{wd.settings.port}",
                    providers=dict(wd.settings.providers))
    if body.model_calls is not None:
        w.mode = wire.THROUGH if body.model_calls else wire.COMMANDS
    changes = await asyncio.to_thread(w.run, [slug])
    notes = [n for n in w.notes if not n.startswith("Ollama")]
    if not changes and notes:
        raise HTTPException(400, " ".join(notes)[:300])
    await wd.repo.audit("dashboard", "agent_connected", {"tool": tool, "changed": [c.what for c in changes][:10]})
    report = await wd.run_selfcheck(by="dashboard")
    return {"tool": tool, "changed": [c.what for c in changes], "notes": notes + w.tips, "selfcheck": report.public()}


class ReconnectIn(BaseModel):
    tool: str


@router.post("/selfcheck/reconnect")
async def reconnect_agent(body: ReconnectIn, request: Request) -> dict[str, Any]:
    """Connect an agent on this computer to Haltdog again, as setup did (its settings file is changed)."""
    from . import selfcheck

    if not is_this_computer(request.client.host if request.client else None):
        raise HTTPException(403, "connect agents again on the computer Haltdog runs on")
    wd = wd_of(request)
    problems = await asyncio.to_thread(selfcheck.reconnect, Path(wd.settings.data_dir), body.tool[:40],
                                       wd.selfcheck_home)
    if problems:
        raise HTTPException(400, " ".join(problems)[:300])
    await wd.repo.audit("dashboard", "agent_reconnected", {"tool": body.tool[:40]})
    return (await wd.run_selfcheck(by="dashboard")).public()


@router.post("/lan/password")
async def lan_new_password(request: Request) -> dict[str, Any]:
    """Make a new dashboard password for other computers. Those signed in must sign in again."""
    lan = getattr(request.app.state, "lan", None)
    if lan is None:
        raise HTTPException(400, "other computers are off: start Haltdog with --lan")
    if not is_this_computer(request.client.host if request.client else None):
        raise HTTPException(403, "make a new password on the computer Haltdog runs on")
    lan.new_password()
    await wd_of(request).repo.audit("dashboard", "lan_password_changed", {})
    return {"password": lan.password}


class ProKeyIn(BaseModel):
    key: str


@router.post("/pro/install")
async def pro_install(body: ProKeyIn, request: Request) -> dict[str, Any]:
    """Turn on Haltdog Pro from its license key: keep the key and, if Pro is not installed yet, download and
    install it. When Haltdog runs as a service it restarts itself so Pro loads; otherwise the person restarts it."""
    import signal

    from . import proinstall

    wd = wd_of(request)
    extra: dict[str, Any] = {}
    if wd.settings.offline:
        # D4B1-P2-03: offline means no host but the providers and alert channels; the key is kept, nothing fetched
        def have_pro() -> bool:
            if proinstall.installed():
                return True
            raise proinstall.ProError(
                f"{brand.NAME} is set to offline, so it does not download Haltdog Pro from haltdog.com. Your key is "
                f"saved. Install the Pro package by hand ({sys.executable} -m pip install --no-deps <the file>), or "
                f"turn offline off for a moment, then turn Pro on again.")
        extra["have_pro"] = have_pro
    try:
        said = await asyncio.to_thread(proinstall.install, body.key[:4096], wd.settings.data_dir, **extra)
    except proinstall.ProError as exc:
        raise HTTPException(400, str(exc)) from exc
    loaded = any(a.name == "Haltdog Pro" and not a.error for a in getattr(request.app.state, "addons", []))
    await wd.repo.audit("dashboard", "pro_key_added", {"already_installed": loaded})
    restart = not loaded and proinstall.under_service() and hasattr(signal, "SIGTERM")
    if restart:
        asyncio.get_running_loop().call_later(1.0, os.kill, os.getpid(), signal.SIGTERM)
    return {"ok": True, "said": said, "loaded": loaded, "restarting": restart,
            "next": "" if loaded or restart else f"Restart {brand.NAME} to turn Pro on."}


async def _update_state(request: Request, version: str | None) -> dict[str, Any]:
    """What Settings > Updates shows: the newest version found, and whether Haltdog can put it in by itself."""
    from . import proinstall, updates

    new = version if version and updates.newer(version, __version__) else None
    hand = ""
    if new:
        hand = updates.by_hand(new, container=os.environ.get(f"{brand.ENV_PREFIX}IN_CONTAINER") == "1",
                               source=await asyncio.to_thread(updates.from_source), temporary=wire.temporary_install())
        if not hand and not proinstall.under_service():
            hand = f"{brand.NAME} was not started at login by setup, so run `{brand.SLUG} update` in a terminal."
    return {"current": __version__, "newer": new, "checked": version is not None, "by_hand": hand,
            "notes": updates.NOTES.format(version=new) if new else ""}


@router.post("/updates/check")
async def check_updates(request: Request) -> dict[str, Any]:
    """Ask pypi.org for the newest version. Only ever done when a person presses the button or runs `haltdog update`."""
    from . import updates

    wd = wd_of(request)
    if wd.settings.offline:
        raise HTTPException(400, f"{brand.NAME} is set to offline, so it does not ask pypi.org. Turn offline off for a "
                                 f"moment to look for a newer version.")
    try:
        request.app.state.latest_version = await asyncio.to_thread(updates.latest)
    except updates.UpdateError as exc:
        raise HTTPException(502, str(exc)) from exc
    return await _update_state(request, request.app.state.latest_version)


@router.post("/updates/install")
async def install_update(request: Request) -> dict[str, Any]:
    """Install the version the last check found, and restart. The caller never names a version: only a released one,
    newer than this, from pypi.org. A version that does not load is taken out again and nothing restarts."""
    import signal

    from . import updates

    if not is_this_computer(request.client.host if request.client else None):
        raise HTTPException(403, f"update {brand.NAME} on the computer it runs on")
    wd = wd_of(request)
    if wd.settings.offline:
        raise HTTPException(400, f"{brand.NAME} is set to offline, so it does not download anything.")
    state = await _update_state(request, getattr(request.app.state, "latest_version", None))
    if not state["newer"]:
        raise HTTPException(400, "Check for updates first: no newer version is known.")
    if state["by_hand"]:
        raise HTTPException(400, state["by_hand"])
    if getattr(request.app.state, "updating", False):
        raise HTTPException(409, "An update is already being installed.")
    request.app.state.updating = True
    try:
        await wd.repo.audit("dashboard", "update_started", {"from": __version__, "to": state["newer"]})
        await asyncio.to_thread(updates.install, state["newer"], current=__version__)
    except updates.UpdateError as exc:
        await wd.repo.audit("haltdog", "update_failed", {"to": state["newer"], "why": str(exc)[:300]})
        raise HTTPException(502, str(exc)) from exc
    finally:
        request.app.state.updating = False
    await wd.repo.audit("haltdog", "update_installed", {"from": __version__, "to": state["newer"]})
    asyncio.get_running_loop().call_later(1.0, os.kill, os.getpid(), signal.SIGTERM)
    return {"ok": True, "version": state["newer"], "restarting": True}


@router.get("/policy")
async def policy_now(request: Request) -> dict[str, Any]:
    """R3-05: the policy in force, as `haltdog policy export` writes it (no tokens, secrets or addresses)."""
    from . import policy
    wd = wd_of(request)
    return policy.snapshot(wd.settings, wd.rule_configs, await wd.repo.list_actors(), at_ms=now_ms())


@router.get("/policy/timeline")
async def policy_timeline(request: Request, limit: int = 200) -> dict[str, Any]:
    """R3-05, read-only: every change to settings, rules and agent limits in the hash-chained audit log, newest
    first, each marked loosened, tightened or changed, with who made it."""
    from . import policy
    wd = wd_of(request)
    rows = await wd.repo.audit_rows(None)
    items = policy.timeline(rows, max(1, min(limit, 1000)))
    now = policy.snapshot(wd.settings, wd.rule_configs, await wd.repo.list_actors())
    return {"fingerprint": now["fingerprint"], "items": items,
            "loosened": sum(1 for i in items if i["direction"] == "loosened"),
            "tightened": sum(1 for i in items if i["direction"] == "tightened")}


@router.get("/events/status")
async def security_events_status(request: Request) -> dict[str, Any]:
    """R3-03: where security events go (file, OTLP logs, CEF over syslog), what is held back and the counts."""
    wd = request.app.state.wd
    if wd.events is None:
        return {"on": False, "how": "Set security_events: true in haltdog.yaml (or HALTDOG_SECURITY_EVENTS=1)."}
    return {"on": True, **wd.events.status()}


@router.get("/addons")
async def addons_view(request: Request) -> list[dict[str, Any]]:
    """Installed add-ons (Haltdog Pro): name, version, whether they loaded, and what they report."""
    return [a.status() for a in getattr(request.app.state, "addons", [])]


@router.get("/office")
async def office_view(request: Request) -> dict[str, Any]:
    """The agent office: each agent's desk on its machine, and what it is doing now."""
    wd = wd_of(request)
    await wd.finder.look_here()
    found = wd.finder.view()
    out = await office(wd, found)
    out["coverage"] = _coverage(request)
    out["found"] = found
    return out


@router.get("/computers")
async def computers(request: Request) -> dict[str, Any]:
    """The AI agents running on this computer (here), and the computers found on the local network (--lan): the work
    computers, whether their agents go through this Haltdog, and the other devices."""
    await wd_of(request).finder.look_here()
    return wd_of(request).finder.view()


@router.post("/computers/look")
async def look_for_computers(request: Request) -> dict[str, Any]:
    """Look round the local network now, instead of waiting for the next half hour (10 to 20 seconds)."""
    finder = wd_of(request).finder
    if not finder.on:
        raise HTTPException(400, f"This {brand.NAME} does not look for computers: it needs --lan and find_computers on.")
    await finder.look()
    return finder.view()


@router.post("/computers/{key}/connect")
async def connect_computer(key: str, request: Request) -> dict[str, Any]:
    """Log in to a found computer with this computer's own SSH key and run `haltdog join` there, because a person asked
    for that one. It goes on by itself: `connecting` in GET /computers says how it went."""
    wd = wd_of(request)
    invites = getattr(request.app.state, "invites", None)
    if not wd.finder.on or invites is None:
        raise HTTPException(400, f"Other computers can join only a {brand.NAME} started with --lan.")
    row = wd.finder.rows.get(key)
    if row is None or not row.get("ip") or not row.get("ssh"):
        raise HTTPException(404, "That computer is not on the network now, or does not let anyone log in over SSH.")
    if not wd.finder.connect(key, invites):
        raise HTTPException(409, "It is being connected already.")
    return {"ok": True}


@router.post("/computers/{key}/offer")
async def offer_to_computer(key: str, request: Request) -> dict[str, Any]:
    """Let one found computer join by itself for half an hour: it opens `url` in its own browser and follows the page."""
    wd = wd_of(request)
    if getattr(request.app.state, "lan", None) is None:
        raise HTTPException(400, f"Other computers can join only a {brand.NAME} started with --lan.")
    row = wd.finder.rows.get(key)
    if row is None or not row.get("ip"):
        raise HTTPException(404, "That computer is not on the network now.")
    here = address_towards(row["ip"]) or next(iter(lan_addresses()), "")  # first: a refusal leaves no invite behind (AUD-62)
    if not here:
        raise HTTPException(409, "This computer has no address on the network right now. Connect it to the network and try again.")
    try:
        offer = request.app.state.offers.make(row.get("name") or row["ip"], [row["ip"], *row.get("also", [])])
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    await wd.repo.audit("dashboard", "invite_created", {"invite": offer["invite"], "label": row.get("name") or row["ip"],
                                                        "seats": 1, "days": 1})
    return {"ok": True, "url": f"http://{here}:{wd.settings.port}/join", "code": offer["code"], "invite": offer["invite"]}


class ComputerIn(BaseModel):
    mark: str = ""  # work | other | "" (what the look says)


@router.put("/computers/{key}")
async def mark_computer(key: str, body: ComputerIn, request: Request) -> dict[str, Any]:
    """Say that a found device is a work computer (work), is not (other), or leave it to Haltdog (empty)."""
    if body.mark not in ("", "work", "other"):
        raise HTTPException(400, "mark must be work, other or empty")
    if not await wd_of(request).finder.mark(key, body.mark):
        raise HTTPException(404, "no such computer")
    return {"ok": True}


ACTIVE_S = 3600  # a computer that called within the hour counts as active


def _coverage(request: Request) -> dict[str, Any]:
    """R2-05: how much of the team goes through this Haltdog: computers expected (the places of open invite codes,
    or the computers seen), joined, and active within the hour."""
    wd = wd_of(request)
    now = now_ms()
    seen: dict[str, int] = {}  # one computer can have two rows: its address (join) and its name (its agents' calls)
    for k, m in wd.machines.items():
        if k != "local" and m.get("status") != "blocked":
            where = m.get("ip") or k
            seen[where] = max(seen.get(where, 0), int(m.get("last_seen_ms") or 0))
    active = sum(1 for last in seen.values() if now - last <= ACTIVE_S * 1000)
    invites = getattr(request.app.state, "invites", None)
    expected = max(invites.seats_open() if invites else 0, len(seen))
    return {"expected": expected, "joined": len(seen), "active": active,
            "label": f"{active}/{expected} active" if expected else ""}


class InviteIn(BaseModel):
    label: str = ""
    seats: int = 5
    days: int = 14


@router.get("/invites")
async def list_invites(request: Request) -> dict[str, Any]:
    """R2-05: the team's invite codes (never the codes themselves, which are shown once)."""
    inv = request.app.state.invites
    return {"invites": inv.list(), "lan": getattr(request.app.state, "lan", None) is not None,
            "coverage": _coverage(request)}


@router.post("/invites")
async def create_invite(body: InviteIn, request: Request) -> dict[str, Any]:
    """A code that lets `seats` computers join this Haltdog (started with --lan) for `days` days."""
    try:
        code, row = request.app.state.invites.create(body.label, body.seats, body.days)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    await wd_of(request).repo.audit("dashboard", "invite_created", {"invite": row["id"], "label": row["label"],
                                                                     "seats": row["seats"], "days": body.days})
    return {"ok": True, "code": code, "invite": row, "join": f"npx haltdog join --invite {code}"}


@router.delete("/invites/{invite_id}")
async def revoke_invite(invite_id: str, request: Request, keep_machines: bool = False) -> dict[str, Any]:
    """Withdraw a code: nobody else joins with it, and the computers that did are blocked (unless keep_machines)."""
    wd = wd_of(request)
    inv = request.app.state.invites
    raw = next((r for r in inv.rows if r["id"] == invite_id), None)
    row = inv.revoke(invite_id)
    if row is None or raw is None:
        raise HTTPException(404, "No such invite code.")
    blocked = []
    if not keep_machines:
        for key, ip in inv.office_keys(raw):
            if await wd.block_machine(key, ip, "dashboard"):
                blocked.append(key)
    await wd.repo.audit("dashboard", "invite_withdrawn", {"invite": invite_id, "blocked": blocked})
    return {"ok": True, "invite": row, "blocked": blocked}


@router.get("/protect-preview")
async def protect_preview(request: Request, days: int = 7) -> dict[str, Any]:
    """R2-05: before switching from Watch only to Protect, what Protect would have stopped in the last days: the
    proxy's and the hook's Watch-only records, by rule and by agent. Rules and agents set to Watch only on their
    own stay so, and are counted apart."""
    wd = wd_of(request)
    days = max(1, min(30, int(days)))
    sigs = await wd.repo.list_signals(since_ms=now_ms() - days * 86_400_000, limit=20_000)
    by_rule: dict[str, dict[str, Any]] = {}
    by_agent: dict[str, int] = {}
    guards: dict[str, Any] = {}
    names: dict[str, Any] | None = None
    stays = hook = 0
    for s in sigs:
        if s.get("disposition") != "shadow":
            continue
        actor, rid = s.get("actor_id") or "", s.get("rule_id") or ""
        if actor not in guards:  # what this agent's rules would be with Protect as the setting for everyone
            g = guardrails_from(wd.settings, wd.actor_cfg.get(actor), wd.rule_configs, "enforce")
            for trial in wd.trial_rules:
                g.rule_modes.setdefault(trial, "shadow")
            guards[actor] = g
        if (guards[actor].rule_modes.get(rid) or guards[actor].mode) != "enforce":
            stays += 1
            continue
        hook += s.get("source") == "hook"
        if names is None:
            names = {a["id"]: a.get("name") for a in await wd.repo.list_actors()}
        name = wd.actor_names.get(actor) or names.get(actor) or actor or "unknown"
        r = by_rule.setdefault(rid, {"rule_id": rid, "name": RULES.get(rid, {}).get("name", rid), "count": 0,
                                     "agents": {}, "sample": ""})
        r["count"] += 1
        r["agents"][name] = r["agents"].get(name, 0) + 1
        if not r["sample"] and wd.settings.record_level >= 1:
            r["sample"] = mask(s.get("summary") or "", limit=160)
        by_agent[name] = by_agent.get(name, 0) + 1
    rules_out = sorted(by_rule.values(), key=lambda r: -r["count"])
    for r in rules_out:
        r["agents"] = sorted(({"agent": k, "count": v} for k, v in r["agents"].items()), key=lambda x: -x["count"])
    return {"days": days, "would_stop": sum(by_agent.values()), "stays_watch_only": stays, "from_hook": hook,
            "by_rule": rules_out,
            "by_agent": sorted(({"agent": k, "count": v} for k, v in by_agent.items()), key=lambda x: -x["count"])}


class MachineIn(BaseModel):
    status: str | None = None  # known | blocked
    name: str | None = None


@router.put("/machines/{key}")
async def put_machine(key: str, body: MachineIn, request: Request) -> dict[str, Any]:
    """Name a computer, or block one (status known or blocked): calls from it are refused."""
    if body.status is not None and body.status not in ("known", "blocked"):
        raise HTTPException(400, "status must be known or blocked")
    if key == "local" and body.status == "blocked":
        raise HTTPException(400, "this computer cannot be blocked; pause its agents instead")
    if not await wd_of(request).set_machine(key, "dashboard", status=body.status, name=body.name):
        raise HTTPException(404, "no such machine")
    return {"ok": True}


@router.get("/agents")
async def agents(request: Request) -> list[dict[str, Any]]:
    """Every agent seen: spend, calls and stops today, its settings, and whether it is paused."""
    wd = wd_of(request)
    rows = await wd.repo.list_actors()
    meters = await wd.repo.meter_by_actor(day_of(now_ms()))
    zero = {"requests": 0, "cost_usd": 0.0, "blocked": 0, "saved_usd": 0.0}
    for r in rows:
        m = meters.get(r["id"]) or zero
        r["today"] = {k: m.get(k) for k in ("requests", "cost_usd", "blocked", "saved_usd")}
        r["paused"] = r["id"] in wd.paused_actors
        held = [h for (a, _p), h in wd.said.items() if a == r["id"] and h.live()]
        r["instruction"] = ({"quote": mask(held[-1].quote, limit=160) if wd.settings.record_level >= 1 else "",
                             "kinds": sorted({k for h in held for k in h.kinds})} if held else None)
        g = wd.guardrails_for(r["id"])
        r["effective"] = {"mode": g.mode, "daily_budget_usd": g.daily_budget_usd, "burst_cost_usd": g.burst_cost_usd,
                          "drift_steps": g.drift_steps, "loop_repeat": g.loop_repeat,
                          "spend_per_minute_usd": g.spend_per_minute_usd, "max_steps_per_session": g.max_steps_per_session,
                          "max_tokens_per_session": g.max_tokens_per_session, "tokens_per_minute": g.tokens_per_minute,
                          "requests_per_minute": g.requests_per_minute,
                          "allowed_domains": sorted(g.allowed_domains), "customer_reply": g.customer_reply,
                          "customer_daily_budget_usd": g.customer_daily_budget_usd,
                          "guarded_tools": sorted(g.guarded_tools), "personal_id_action": g.personal_id_action,
                          "opt_in_rules_on": sorted(DEFAULT_OFF - g.disabled_rules)}
    return rows


_HOST = re.compile(r"(?:\*\.)?[a-z0-9](?:[a-z0-9\-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,62}[a-z0-9])?)*")


def _domains(value: Any) -> list[str]:
    """Host names (a list, or text split by commas or spaces): `api.mycorp.com`, `mycorp.com` (and its
    subdomains). A pasted URL is cut to its host; `*.` in front is the same as the bare domain."""
    items = re.split(r"[\s,]+", value) if isinstance(value, str) else value
    if not isinstance(items, list):
        raise HTTPException(400, "allowed_domains must be a list of host names")
    out: list[str] = []
    for d in items:
        d = str(d).strip().lower()
        d = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", d).split("/", 1)[0].split(":", 1)[0].strip(".")
        if not d:
            continue
        if len(d) > 253 or not _HOST.fullmatch(d):
            raise HTTPException(400, f"not a host name: {d[:100]!r}")
        d = d.removeprefix("*.")
        if d not in out:
            out.append(d)
    if len(out) > 100:
        raise HTTPException(400, "allowed_domains holds at most 100 hosts")
    return out


def _name_patterns(key: str, value: Any) -> list[str]:
    """Agent or project names (a list, or comma-separated text), * and ? as wildcards; at most 200."""
    items = value.split(",") if isinstance(value, str) else value
    if not isinstance(items, list):
        raise HTTPException(400, f"{key} must be a list of names")
    out: list[str] = []
    for n in items:
        n = " ".join(str(n).split())
        if not n:
            continue
        if len(n) > 100 or any(ord(c) < 32 for c in n):
            raise HTTPException(400, f"not a name: {n[:100]!r}")
        if n.strip("*? ") == "":
            raise HTTPException(400, f"{key}: a pattern must name something; leave it empty to allow every name")
        if n not in out:
            out.append(n)
    if len(out) > 200:
        raise HTTPException(400, f"{key} holds at most 200 names")
    return out


def _tool_patterns(value: Any) -> list[str]:
    """A list (or comma-separated text) of tool-name patterns: letters, digits, _ - . : / and * ? wildcards."""
    items = value.split(",") if isinstance(value, str) else value
    if not isinstance(items, list):
        raise HTTPException(400, "guarded_tools must be a list of tool names")
    out = []
    for t in items:
        t = str(t).strip()
        if not t:
            continue
        if len(t) > 100 or not re.fullmatch(r"[A-Za-z0-9_\-.:/*?\[\]]+", t):
            raise HTTPException(400, f"not a tool name or pattern: {t[:100]!r}")
        if t.strip("*?") == "":
            raise HTTPException(400, "a pattern must name a tool; * alone would stop every tool call")
        out.append(t)
    if len(out) > 100:
        raise HTTPException(400, "guarded_tools holds at most 100 names")
    return sorted(set(out))


class AgentConfig(BaseModel):
    mode: str | None = None
    daily_budget_usd: float | None = None
    burst_cost_usd: float | None = None
    drift_steps: int | None = None
    loop_repeat: int | None = None
    spend_per_minute_usd: float | None = None
    max_steps_per_session: int | None = None
    max_tokens_per_session: int | None = None
    tokens_per_minute: int | None = None
    requests_per_minute: int | None = None
    allowed_domains: list[str] | None = None
    disabled_rules: list[str] | None = None
    enabled_rules: list[str] | None = None  # opt-in rules (DEFAULT_OFF) turned on for this agent only
    customer_reply: str | None = None
    customer_daily_budget_usd: float | None = None
    guarded_tools: list[str] | None = None
    personal_id_action: str | None = None  # X09: refuse | replace


CUSTOMER_REPLY_MAX = 1000


def _number(key: str, value: Any) -> float | int:
    """A guard-rail number from a form or JSON, checked against config.LIMITS; HTTP 400 when it is not one."""
    try:
        return check_limit(key, value)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


def _url(key: str, value: Any) -> str:
    text = str(value or "").strip()
    if text and (not re.match(r"^https?://[^\s/?#]+", text, re.I) or len(text) > 2000):
        raise HTTPException(400, f"{key} must be an http:// or https:// address")
    return text


async def _known_agent(request: Request, actor_id: str) -> None:
    """A typo in a script must not get {"ok": true}: the change would live in memory only and be lost."""
    wd = wd_of(request)
    if actor_id not in wd.known_actors and await wd.repo.get_actor(actor_id) is None \
            and not await wd.calling_agent(actor_id):
        raise HTTPException(404, f"No agent called {actor_id[:80]!r} has connected yet. "
                                 "It appears on the Agents page after its first call.")


class NewAgent(AgentConfig):
    name: str


PRESETS_MAX = 200  # agents added before their first call that have not called yet


@router.post("/agents")
async def add_agent(body: NewAgent, request: Request) -> dict[str, Any]:
    """R2-03: set an agent up before its first call (say, a support bot's customer reply and budget per customer).
    Its calls are matched by the name they send in x-haltdog-agent, or by /as/<id>/ in the address."""
    wd = wd_of(request)
    name = clean_name(body.name)[:80]
    if not name:
        raise HTTPException(400, "Give the agent a name: the one its calls will send in x-haltdog-agent.")
    actor_id = slug(name)
    if await wd.repo.get_actor(actor_id) is None:
        waiting = sum(1 for a in await wd.repo.list_actors() if a.get("tool") == PRESET_TOOL)
        if waiting >= PRESETS_MAX:
            raise HTTPException(400, f"{PRESETS_MAX} agents are already waiting for their first call. "
                                     "Remove some, or let them connect first.")
    cfg = _clean_agent_config(body.model_dump(exclude={"name"}))
    actor_id = await wd.preset_agent(name, cfg)
    return {"ok": True, "id": actor_id, "name": name, "config": wd.actor_cfg.get(actor_id, {}),
            "header": f"{brand.HEADER_PREFIX}agent: {name}", "path": f"/as/{actor_id}/"}


@router.put("/agents/{actor_id}/config")
async def agent_config(actor_id: str, body: AgentConfig, request: Request) -> dict[str, Any]:
    """Set one agent's own limits. Anything left out follows Settings."""
    await _known_agent(request, actor_id)
    cfg = _clean_agent_config(body.model_dump())
    await wd_of(request).update_actor_config(actor_id, cfg)
    return {"ok": True, "config": cfg}


def _clean_agent_config(raw: dict[str, Any]) -> dict[str, Any]:
    """An agent's settings from the agent sheet or the API, checked; HTTP 400 for a value that can't be used."""
    cfg = {k: v for k, v in raw.items() if v not in (None, "", "inherit")}
    if cfg.get("mode") and cfg["mode"] not in ("shadow", "enforce"):
        raise HTTPException(400, "mode must be shadow or enforce")
    if cfg.get("personal_id_action") and cfg["personal_id_action"] not in ("refuse", "replace"):
        raise HTTPException(400, "personal_id_action must be refuse or replace")
    for k in [k for k in cfg if k in LIMITS]:
        cfg[k] = _number(k, cfg[k])
    if "customer_reply" in cfg:
        cfg["customer_reply"] = cfg["customer_reply"].strip()
        if len(cfg["customer_reply"]) > CUSTOMER_REPLY_MAX:
            raise HTTPException(400, f"customer_reply is limited to {CUSTOMER_REPLY_MAX} characters")
        if not cfg["customer_reply"]:
            del cfg["customer_reply"]
    if "guarded_tools" in cfg:
        cfg["guarded_tools"] = _tool_patterns(cfg["guarded_tools"])
        if not cfg["guarded_tools"]:
            del cfg["guarded_tools"]
    if "allowed_domains" in cfg:
        cfg["allowed_domains"] = _domains(cfg["allowed_domains"])
        if not cfg["allowed_domains"]:
            del cfg["allowed_domains"]
    for key, allowed in (("enabled_rules", DEFAULT_OFF), ("disabled_rules", RULES)):
        if key in cfg:
            bad = [r for r in cfg[key] if r not in allowed]
            if bad:
                raise HTTPException(400, f"{key} can only name {', '.join(sorted(allowed))}; not {', '.join(bad)}")
            cfg[key] = sorted(set(cfg[key]))
            if not cfg[key]:
                del cfg[key]
    return cfg


@router.post("/agents/{actor_id}/pause")
async def pause_agent(actor_id: str, request: Request) -> dict[str, Any]:
    """Stop every task of one agent until it is resumed."""
    wd = wd_of(request)
    tool, _, place = actor_id.removeprefix("hook-").partition("@")
    place = place or "local"
    if actor_id.startswith("hook-") and tool in wd.HOOK_TOOLS and place in wd.machines and await wd.repo.get_actor(actor_id) is None:
        # known by its commands only: no call of it has made a row yet
        await wd.repo.upsert_actor(actor_id, wd.HOOK_TOOLS[tool], tool=tool)
        await wd.repo.update_actor(actor_id, machine=place)
        wd.actor_names[actor_id], wd.actor_machine[actor_id] = wd.HOOK_TOOLS[tool], place
    await _known_agent(request, actor_id)
    await wd_of(request).pause_actor(actor_id, "dashboard")
    return {"ok": True}


@router.post("/agents/{actor_id}/resume")
async def resume_agent(actor_id: str, request: Request) -> dict[str, Any]:
    """Let a paused agent go on."""
    await _known_agent(request, actor_id)
    await wd_of(request).resume_actor(actor_id, "dashboard")
    return {"ok": True}


@router.delete("/agents/{actor_id}/instruction")
async def clear_instruction(actor_id: str, request: Request, project: str | None = None) -> dict[str, Any]:
    """End the person's standing instruction for an agent ("don't delete until I say", U02): its calls go again."""
    await _known_agent(request, actor_id)
    wd = wd_of(request)
    cleared = wd.clear_instruction(actor_id, project)
    if cleared:
        await wd.repo.audit("dashboard", "instruction_cleared", {"agent": actor_id, "project": project})
    return {"ok": True, "cleared": cleared}


@router.get("/rules")
async def rules(request: Request) -> list[dict[str, Any]]:
    """Every rule: what it catches, whether it is on, its mode, and how often it fired in the last 7 days."""
    wd = wd_of(request)
    cfgs = wd.rule_configs
    since = now_ms() - 7 * 86_400_000
    sigs = await wd.repo.list_signals(since_ms=since, limit=5000)
    # calls refused at the gate before they were sent (X09) are not signals; count them too
    refused = [a["rule_id"] for a in await wd.repo.list_actions(since_ms=since, limit=5000)
               if a["kind"] == "reject" and a.get("rule_id") == "X09"]
    out = []
    for rid, meta in RULES.items():
        c = cfgs.get(rid, {})
        fired = [s for s in sigs if s["rule_id"] == rid]
        on = c.get("enabled", rid not in DEFAULT_OFF)
        if rid == "X09" and getattr(wd.settings, "personal_id_action", "refuse") == "replace":
            on = True  # D3-P1-08: choosing placeholders turns X09 on while that choice stands (guardrails_from)
        out.append({"rule_id": rid, **meta, "enabled": on, "mode": c.get("mode", "inherit"),
                    "fired_7d": len(fired) + refused.count(rid),
                    "false_alarms": sum(1 for s in fired if s.get("feedback") == "incorrect"),
                    "confirmed": sum(1 for s in fired if s.get("feedback") == "correct")})
    return out


@router.get("/rules/pack")
async def rules_pack(request: Request) -> dict[str, Any]:
    """What changed in the rules since the last upgrade, and the rules that watch before they stop anything."""
    from .rules import pack as rule_pack

    wd = wd_of(request)
    state = wd.rule_pack or {}
    hits = await wd.rule_pack_hits()
    now = now_ms()

    def newer(v: str) -> tuple[int, ...]:
        return tuple(int(x) for x in re.findall(r"\d+", v)[:3])

    prev = newer(state.get("previous") or "0")
    notes = [{"version": v, "notes": n} for v, n in sorted(rule_pack.NOTES.items(), key=lambda kv: newer(kv[0]), reverse=True)
             if newer(v) > prev and newer(v) <= newer(state.get("version") or __version__)]
    trials = []
    for rid, tr in sorted((state.get("trials") or {}).items(), key=lambda kv: -int(kv[1].get("since_ms") or 0)):
        if tr.get("status") not in rule_pack.WATCHING or rid in wd.rule_configs:
            continue
        meta = RULES.get(rid, {})
        trials.append({"rule_id": rid, "name": meta.get("name", rid), "desc": meta.get("desc", ""),
                       "status": tr["status"], "hits": hits.get(rid, 0), "since_ms": tr.get("since_ms"),
                       "days_left": max(0, -(-(int(tr.get("until_ms") or 0) - now) // 86_400_000))})
    return {"version": state.get("version") or __version__,
            "previous": "" if state.get("previous_unknown") else state.get("previous") or "",
            "trial_days": rule_pack.TRIAL_DAYS, "notes": notes if state.get("previous") else [], "trials": trials}


class RuleBody(BaseModel):
    enabled: bool = True
    mode: str = "inherit"


@router.put("/rules/{rule_id}")
async def set_rule(rule_id: str, body: RuleBody, request: Request) -> dict[str, Any]:
    """Turn a rule on or off, or give it its own mode: inherit, shadow (record), alert or enforce (stop)."""
    if rule_id not in RULES:
        raise HTTPException(404, "unknown rule")
    if body.mode not in ("inherit", "shadow", "alert", "enforce"):
        raise HTTPException(400, "bad mode")
    await wd_of(request).set_rule(rule_id, body.enabled, body.mode)
    return {"ok": True}


class ModeBody(BaseModel):
    mode: str


@router.post("/mode")
async def set_mode(body: ModeBody, request: Request) -> dict[str, Any]:
    """Watch only (shadow) or Protect (enforce), for everything."""
    if body.mode not in ("shadow", "enforce"):
        raise HTTPException(400, "mode must be shadow or enforce")
    await wd_of(request).set_mode(body.mode)
    return {"ok": True, "mode": body.mode}


class PanicBody(BaseModel):
    on: bool


@router.post("/panic")
async def panic(body: PanicBody, request: Request) -> dict[str, Any]:
    """Stop every agent (on: true), or let them go on (on: false)."""
    await wd_of(request).set_global_pause(body.on, "dashboard")
    return {"ok": True, "on": body.on}


def provider_health(wd: Any) -> list[dict[str, Any]]:
    """Provider health, with the models Haltdog is holding calls for after failures in a row (H2) marked."""
    rows = wd.health.snapshot()
    paused = {(b["provider"], b["model"]): b for b in wd.breaker.snapshot()}
    for row in rows:
        b = paused.get((row["provider"], row["model"]))
        if b is not None:
            row["paused_s"] = max(1.0, b["seconds_left"])
            row["light"] = "red"
    return rows


@router.get("/providers")
async def providers(request: Request) -> dict[str, Any]:
    """The AI providers calls go to, and how each has answered lately."""
    wd = wd_of(request)
    configured = [{"name": n, "base_url": p.base_url, "protocol": p.protocol, "label": p.label}
                  for n, p in wd.settings.providers.items()]
    health = provider_health(wd)
    for h in health:
        cfg = wd.settings.providers.get(h["provider"])
        local = bool(cfg and cfg.local) or h["provider"] == "ollama"
        h["price"] = "local" if local else pricing.source(h.get("model"), wd.price_extra)
    return {"health": health, "configured": configured, "prices_as_of": pricing.PRICES_AS_OF}


@router.get("/providers/{name}/reach")
async def reach_provider(name: str, request: Request) -> dict[str, Any]:
    """Whether Haltdog reaches this provider from where it runs, and why not. Sends no key and no content."""
    cfg = wd_of(request).settings.providers.get(name)
    if cfg is None:
        raise HTTPException(404, f"there is no provider {name!r}")
    if wd_of(request).settings.offline and not cfg.local:
        return {"ok": None, "why": f"{brand.NAME} is set to offline, so this was not tried"}
    try:
        await request.app.state.forwarder.client.get(cfg.base_url, timeout=8.0)
    except httpx.HTTPError as exc:
        return {"ok": False, "why": net.explain(exc, cfg.base_url)}
    return {"ok": True, "why": None}


def _settings_view(wd: Watchdog) -> dict[str, Any]:
    s = wd.settings
    out = {k: getattr(s, k) for k in SETTING_KEYS if hasattr(s, k)}
    out["telegram_bot_token"] = ("•••" + s.telegram_bot_token[-4:]) if s.telegram_bot_token else ""
    out["webhook_secret"] = "•••" if s.webhook_secret else ""
    out["ai_help_secret"] = "•••" if s.ai_help_secret else ""
    out["webhook_url"] = masked_url(s.webhook_url)
    out["database"] = "postgres" if s.resolved_database_url.startswith("postgresql") else "sqlite"
    out["data_dir"] = str(s.data_dir)
    out["storage_bytes"] = None  # filled by get_settings; kept out of PUT replies to stay cheap
    out["version"] = __version__
    out["plan"] = entitlements.current_plan()
    out["plan_features"] = entitlements.PLAN_FEATURES
    out["plan_prices"] = entitlements.PLAN_PRICES_USD
    return out


@router.get("/settings")
async def get_settings(request: Request) -> dict[str, Any]:
    """Every setting in force. Tokens and secrets are masked."""
    wd = wd_of(request)
    out = _settings_view(wd)
    out["storage_bytes"] = await wd.repo.storage_bytes()
    return out


@router.put("/settings")
async def put_settings(body: dict[str, Any], request: Request) -> dict[str, Any]:
    """Change settings: send only the ones to change, by the names GET /api/v1/settings uses."""
    wd = wd_of(request)
    clean: dict[str, Any] = {}
    for k, v in body.items():
        if k not in SETTING_KEYS or k == "global_pause":
            continue
        if isinstance(v, str) and "•••" in v:
            continue  # unchanged masked secret (a webhook address is shown as https://host/•••abcd)
        current = getattr(wd.settings, k, None)
        if isinstance(current, bool):
            v = v if isinstance(v, bool) else str(v).lower() in ("1", "true", "on", "yes")
        elif k in LIMITS:
            v = _number(k, v)
        elif k in ("public_url", "webhook_url", "ai_help_url"):
            v = _url(k, v)
        elif isinstance(current, str):
            v = "" if v is None else str(v).strip()
        clean[k] = v
    if "mode" in clean and clean["mode"] not in ("shadow", "enforce"):
        raise HTTPException(400, "mode must be shadow or enforce")
    if "language" in clean and clean["language"] not in LANGUAGES:
        raise HTTPException(400, "language must be auto, en, zh-Hant or zh-Hans")
    if "ai_help" in clean and clean["ai_help"] not in ("local", "cloud", "off"):
        raise HTTPException(400, "ai_help must be local, cloud or off")
    if "currency" in clean and clean["currency"] not in ("USD", "AUD"):
        raise HTTPException(400, "currency must be USD or AUD")
    if clean.get("timezone"):
        try:
            from zoneinfo import ZoneInfo
            ZoneInfo(str(clean["timezone"]))
        except Exception:  # noqa: BLE001
            raise HTTPException(400, "timezone must be a time zone name such as Australia/Sydney, or empty for UTC") from None
    if "personal_id_action" in clean and clean["personal_id_action"] not in ("refuse", "replace"):
        raise HTTPException(400, "personal_id_action must be refuse or replace")
    if "personal_id_media" in clean and clean["personal_id_media"] not in ("warn", "refuse"):
        raise HTTPException(400, "personal_id_media must be warn or refuse")
    if "guarded_tools" in clean:
        clean["guarded_tools"] = _tool_patterns(clean["guarded_tools"])
    if "allowed_domains" in clean:
        clean["allowed_domains"] = _domains(clean["allowed_domains"])
    if "private_folders_ok" in clean:
        clean["private_folders_ok"] = _folders(clean["private_folders_ok"])
    if "share_hide_words" in clean:
        clean["share_hide_words"] = _hide_words(clean["share_hide_words"])
    for key in ("allowed_agents", "allowed_projects"):
        if key in clean:
            clean[key] = _name_patterns(key, clean[key])
    if "project_budgets" in clean:
        try:
            clean["project_budgets"] = {str(k)[:100]: _number("project_daily_budget_usd", v)
                                        for k, v in dict(clean["project_budgets"]).items()}
        except (TypeError, ValueError):
            raise HTTPException(400, "project_budgets must map project names to dollar amounts") from None
    await wd.update_settings(clean)
    return _settings_view(wd)


def _hide_words(value: Any) -> list[str]:
    """Safe-Share: words taken out of agent names on shared cards (client brands), comma-separated or a list."""
    items = value.split(",") if isinstance(value, str) else value if isinstance(value, list) else None
    if items is None:
        raise HTTPException(400, "share_hide_words must be a list of words")
    words = list(dict.fromkeys(str(w).strip() for w in items if str(w).strip()))
    if len(words) > 100 or any(len(w) > 80 for w in words):
        raise HTTPException(400, "share_hide_words holds at most 100 words of up to 80 characters")
    return words


def _folders(value: Any) -> list[str]:
    """X11: private folders agents may read: paths (~/Pictures/Export) or "*", at most 50."""
    items = re.split(r"[\n,]+", value) if isinstance(value, str) else value
    if not isinstance(items, list):
        raise HTTPException(400, "private_folders_ok must be a list of folders")
    out = [str(x).strip().strip("'\"") for x in items if str(x).strip()]
    if len(out) > 50 or any(len(x) > 300 or "\x00" in x for x in out):
        raise HTTPException(400, "private_folders_ok holds at most 50 folders of up to 300 characters")
    return out


class ProjectBudget(BaseModel):
    daily_budget_usd: float | None = None  # None = follow the default project budget


@router.get("/projects")
async def list_projects(request: Request) -> list[dict[str, Any]]:
    """Projects seen in the last 7 days (x-haltdog-project), with today's spend, budget and pause state."""
    wd = wd_of(request)
    names = set(wd.cost_today_project) | set(wd.paused_projects) | set(wd.settings.project_budgets or {})
    names |= set(await wd.repo.projects_since(now_ms() - 7 * 86_400_000))
    out = []
    for n in sorted(names, key=str.lower):
        p = wd.paused_projects.get(n)
        out.append({"name": n, "cost_today_usd": round(wd.cost_today_project.get(n, 0.0), 6),
                    "daily_budget_usd": wd.project_budget(n), "own_budget": n in (wd.settings.project_budgets or {}),
                    "paused": p is not None, "pause_reason": p.reason if p else None})
    return out


@router.post("/projects/{name:path}/pause")
async def pause_project(name: str, request: Request) -> dict[str, Any]:
    """Stop every task of one project until it is resumed."""
    await wd_of(request).pause_project(name, "dashboard")
    return {"ok": True}


@router.post("/projects/{name:path}/resume")
async def resume_project(name: str, request: Request) -> dict[str, Any]:
    """Let a paused project go on."""
    await wd_of(request).resume_project(name, "dashboard")
    return {"ok": True}


@router.put("/projects/{name:path}")
async def set_project_budget(name: str, body: ProjectBudget, request: Request) -> dict[str, Any]:
    """Set a project's daily budget in US dollars. 0 is no limit, null follows the default."""
    usd = None if body.daily_budget_usd is None else _number("project_daily_budget_usd", body.daily_budget_usd)
    await wd_of(request).set_project_budget(name, usd, "dashboard")
    return {"ok": True}


class ApprovalAnswer(BaseModel):
    allow: bool


@router.get("/approvals")
async def list_approvals(request: Request) -> dict[str, Any]:
    """Dangerous tool calls on hold for a person, oldest first."""
    wd = wd_of(request)
    items = sorted((a.view() for a in wd.approvals.values()), key=lambda a: a["created_ms"])
    return {"enabled": wd.approvals_on(), "wait_s": wd.settings.approval_wait_s, "pending": items}


@router.post("/approvals/{approval_id}")
async def answer_approval(approval_id: str, body: ApprovalAnswer, request: Request) -> dict[str, Any]:
    """Allow a held call once, or deny it. Single use: a second answer, or one after it expired, gets 409."""
    wd = wd_of(request)
    res = wd.decide_approval(approval_id, body.allow, "dashboard")
    if res == "wants":
        raise HTTPException(409, wd.approvals[approval_id].wants)
    if res == "unseen":
        raise HTTPException(409, "A held call is too long to show in full, so it can only be denied.")
    if res != "ok":
        raise HTTPException(409, "This request has expired or was already answered.")
    return {"ok": True, "allowed": body.allow}


@router.post("/alerts/test")
async def test_alert(request: Request) -> dict[str, Any]:
    """Send a test alert to every channel that is set up."""
    wd = wd_of(request)
    if not wd.channels():
        raise HTTPException(400, "No alert channel configured yet")
    results = await wd.send_alert(Alert(kind="test", agent="Demo agent", label="stuck_in_loop", rule_id="W03",
                                        rule_name="Tool retry loop", summary="This is a test. Your phone is connected.",
                                        session_id="test", signal_id=None, spent_usd=3.2, saved_usd=46.8, kill_ms=0.4,
                                        dashboard_url=wd.settings.dashboard_url))
    return {"results": [{"channel": c, "ok": ok, "detail": d} for c, ok, d in results]}


class DetectBody(BaseModel):
    token: str | None = None


@router.post("/alerts/telegram/detect")
async def telegram_detect(body: DetectBody, request: Request) -> dict[str, Any]:
    """Find the chat that last messaged the bot, so nobody has to look up a chat id by hand."""
    wd = wd_of(request)
    token = (body.token or "").strip()
    if not token or token.startswith("•••"):
        token = wd.settings.telegram_bot_token
    if not token:
        raise HTTPException(400, "Paste the bot token from @BotFather first")
    if token == wd.settings.telegram_bot_token and wd.settings.telegram_chat_id:
        return {"chat_id": wd.settings.telegram_chat_id, "title": "already connected"}
    tg = TelegramChannel(wd._alert_client, token, "", wd.settings.telegram_api_base)
    try:
        updates = await tg.get_updates(offset=0, timeout=0)
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(502, f"Could not reach Telegram ({type(exc).__name__})")
    for upd in reversed(updates):
        msg = upd.get("message") or (upd.get("callback_query") or {}).get("message") or {}
        chat = msg.get("chat") or {}
        if chat.get("id") is not None:
            title = chat.get("title") or " ".join(x for x in (chat.get("first_name"), chat.get("last_name")) if x) \
                or chat.get("username") or str(chat["id"])
            return {"chat_id": str(chat["id"]), "title": title}
    return {"chat_id": None, "title": None}


@router.get("/alerts/log")
async def alerts_log(request: Request) -> list[dict[str, Any]]:
    """The last 100 alerts, and whether each was delivered."""
    return await wd_of(request).repo.list_alert_logs(100)


class FeedbackBody(BaseModel):
    value: str | None


@router.post("/signals/{signal_id}/feedback")
async def feedback(signal_id: str, body: FeedbackBody, request: Request) -> dict[str, Any]:
    """Say whether a stop was right: correct, incorrect, or null to take it back."""
    if body.value not in (None, "correct", "incorrect"):
        raise HTTPException(400, "value must be correct, incorrect or null")
    await wd_of(request).feedback(signal_id, body.value, "dashboard")
    return {"ok": True}


@router.get("/audit")
async def audit(request: Request) -> dict[str, Any]:
    """The last 200 audit records, and whether the chain of hashes is unbroken."""
    repo = wd_of(request).repo
    entries = await repo.list_audit(200)
    last = max(entries, key=lambda e: e["seq"]) if entries else None
    for e in entries:  # written before 0.5.2, when a new webhook's whole address was kept; the record itself stays
        url = (e.get("detail") or {}).get("webhook_url")
        if isinstance(url, str) and "•••" not in url:
            e["detail"] = {**e["detail"], "webhook_url": masked_url(url)}
    # D4B2-P1-09: the last record, to check an export on another computer with `audit verify --head`
    head = {"seq": last["seq"], "hash": last.get("hash")} if last and last.get("hash") else None
    return {"valid": await repo.verify_audit_chain(), "entries": entries, "head": head}


@router.get("/audit/export")
async def audit_export(request: Request, format: str = "csv", days: int = 0, project: str = "") -> Response:
    """The audit log with every record's SHA-256 chain hash, for an auditor. days=0 is the whole log;
    check a file offline with `haltdog audit verify FILE`. Records hold no prompt text. project=NAME keeps only the
    records that name that project (for a client's auditor, D3-P1-09); each one still checks out on its own."""
    if format not in ("csv", "json", "bundle"):
        raise HTTPException(400, "format must be csv, json or bundle; for a PDF, take the bundle, open its summary.html in a browser and print it")
    if not 0 <= days <= 3650:
        raise HTTPException(400, "days must be between 0 and 3650")
    if format == "bundle":  # R3-04: the evidence bundle (ZIP) for an auditor
        if project.strip():
            raise HTTPException(400, "an evidence bundle covers the whole log; leave out project")
        from .report.bundle import make as make_bundle
        data = await make_bundle(wd_of(request), days)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
        return Response(data, media_type="application/zip", headers={
            "content-disposition": f'attachment; filename="{brand.SLUG}-evidence-{stamp}.zip"'})
    project = project.strip()[:100]
    rows = await wd_of(request).repo.audit_rows(now_ms() - days * 86_400_000 if days else None)
    check = auditlog.verify_rows(rows)  # the whole log (or slice) is checked before anything is left out
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    selection = None
    if project:
        whole = rows[-1] if rows else None
        rows = [r for r in rows if _names_project(r.get("detail"), project)]
        selection = {"project": project, "log_last_seq": whole["seq"] if whole else None,
                     "log_last_hash": whole["hash"] if whole else None}
    name = f"{brand.SLUG}-audit-{slug_name(project) + '-' if project else ''}{stamp}.{format}"
    headers = {"content-disposition": f'attachment; filename="{name}"',
               brand.HEADER_PREFIX + "chain": "intact" if check.ok else f"broken-at-{check.bad_seq}"}
    key = auditlog.audit_key(wd_of(request).settings.data_dir, create=True)  # signs the end line (D4B2-P1-09)
    if format == "csv":
        return Response(auditlog.to_csv(rows, selection, key), media_type="text/csv; charset=utf-8", headers=headers)
    data = {"exported_at": int(time.time()), "product": brand.NAME, "version": __version__, "days": days,
            "chain": check.as_dict(), "entries": rows, "end": auditlog.sign_end(auditlog.end_of(rows, selection), key)}
    if project:
        data["project"] = project
    return JSONResponse(data, headers=headers)


def _names_project(detail: Any, project: str) -> bool:
    """An audit record about this project: its detail names it (project, or a list of projects)."""
    if not isinstance(detail, dict):
        return False
    want = project.casefold()
    for key in ("project", "projects"):
        v = detail.get(key)
        if isinstance(v, str) and v.casefold() == want:
            return True
        if isinstance(v, list) and any(isinstance(x, str) and x.casefold() == want for x in v):
            return True
    return False


def slug_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-")[:40] or "project"


@router.get("/events")
async def events(request: Request) -> StreamingResponse:
    """A live stream (Server-Sent Events) of what happens. It ends when Haltdog stops; connect again."""
    wd = wd_of(request)
    q = wd.subscribe()

    async def gen():
        try:
            yield b": connected\n\n"
            while not wd.stopping and not await request.is_disconnected():
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15)
                    if ev is None:  # stopping
                        break
                    yield f"data: {json.dumps(ev, default=str)}\n\n".encode()
                except asyncio.TimeoutError:
                    yield b": keep-alive\n\n"
        finally:
            wd.unsubscribe(q)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"cache-control": "no-cache"})


class DemoBody(BaseModel):
    scenario: str = "loop"
    seconds: float = 30.0
    step_delay: float = 0.5


@router.post("/demo/start")
async def demo_start(request: Request, body: DemoBody | None = None) -> dict[str, Any]:
    """Play the demo with simulated agents: loop, burn, chatter, danger or healthy. Costs nothing."""
    body = body or DemoBody()  # a bare POST runs the default loop scenario
    demo = request.app.state.demo
    if demo is None:
        raise HTTPException(400, "Demo mode is off (HALTDOG_DEMO=0)")
    run_id = demo.start(body.scenario, seconds=max(5.0, min(body.seconds, 120.0)), step_delay=max(0.05, body.step_delay))
    return {"ok": True, "run_id": run_id}


@router.get("/demo/last")
async def demo_last(request: Request) -> dict[str, Any]:
    """The last demo's result."""
    demo = request.app.state.demo
    return {"running": bool(demo and demo.running), "summary": demo.last if demo else {}, "log": demo.log if demo else []}


def _card_size(size: str) -> str:
    if size not in CARD_SIZES:
        raise HTTPException(400, f"size must be one of {', '.join(CARD_SIZES)}")
    return size


def _card_lang(lang: str) -> str:
    if lang not in CARD_LANGS:
        raise HTTPException(400, f"lang must be one of {', '.join(CARD_LANGS)}")
    return lang


def _picture(svg: str, name: str = "", **headers: str) -> Response:
    """An SVG can hold scripts: opened by itself, this one may not run any."""
    if name:
        headers["content-disposition"] = f'inline; filename="{brand.SLUG}-{name}.svg"'
    return Response(svg, media_type="image/svg+xml", headers={
        "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
        "x-content-type-options": "nosniff", **headers})


@router.get("/reports/incident/{signal_id}.svg")
async def incident_card(signal_id: str, request: Request, show_agent: bool = False, size: str = "link",
                        lang: str = "en") -> Response:
    """One stop as a picture to share. No prompts, commands or paths."""
    wd = wd_of(request)
    sig = await wd.repo.get_signal(signal_id)
    if not sig:
        raise HTTPException(404, "signal not found")
    sess = await wd.repo.get_session(sig["session_id"]) or {}
    acts = await wd.repo.list_actions(session_id=sig["session_id"], limit=50)
    stop = next((a for a in acts if a["kind"] in ("pause", "block") and a.get("rule_id") == sig["rule_id"]), None)
    # Safe-Share: a shown name loses client brands (project names, Settings > Words to hide) and ids
    name = safe_name(wd.actor_names.get(sess.get("actor_id", ""), ""), wd.share_hide()) if show_agent else None
    svg = incident_card_svg(sig, sess, stop, agent_name=name or None,
                            rule_name=RULES.get(sig["rule_id"], {}).get("name", sig["rule_id"]),
                            size=_card_size(size), lang=_card_lang(lang))
    return _picture(svg, f"incident-{signal_id}")


def _share_hint() -> dict[str, Any] | None:
    """R3-02: the R1-01 note, once, after a Free user shares a card (the dashboard keeps the 14-day rule)."""
    if entitlements.current_plan().get("plan") != "free":
        return None
    return {"reason": "share", "title": "Shared.",
            "text": "Haltdog Pro sends a monthly report like this to your team on the 1st, with Slack, Microsoft "
                    "Teams, Discord and email alerts and an audit pack your auditor can check offline."}


async def _real_days(wd: Watchdog, days: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The last days' figures and stops, without the built-in demo's."""
    since = now_ms() - days * 86_400_000
    rows, sigs = await wd.repo.meter_range(_days(days)), await wd.repo.list_signals(since_ms=since, limit=5000)
    demos = [s for s in await wd.repo.list_sessions(since_ms=since, limit=5000) if is_demo(s)]
    return without_demo(rows, sigs, demos) if demos else (rows, sigs)


@router.get("/reports/summary")
async def summary_numbers_route(request: Request, days: int = 7, lang: str = "en") -> dict[str, Any]:
    """The weekly summary card's numbers, for its share text (D3B-P1-07), and the post text to copy (R3-02)."""
    wd = wd_of(request)
    days = max(1, min(days, 90))
    rows, sigs = await _real_days(wd, days)
    numbers = summary_numbers(rows, sigs)
    return {"days": days, **numbers, "post_text": week_post(numbers, days, _card_lang(lang)), "pro_hint": _share_hint()}


@router.get("/reports/incident/{signal_id}/post")
async def incident_post_route(signal_id: str, request: Request, lang: str = "en") -> dict[str, Any]:
    """R3-02: words to post next to a caught-in-the-act card: no agent, project, task or client name."""
    wd = wd_of(request)
    sig = await wd.repo.get_signal(signal_id)
    if not sig:
        raise HTTPException(404, "signal not found")
    acts = await wd.repo.list_actions(session_id=sig["session_id"], limit=50)
    stop = next((a for a in acts if a["kind"] in ("pause", "block") and a.get("rule_id") == sig["rule_id"]), None)
    rule = RULES.get(sig["rule_id"], {}).get("name", sig["rule_id"])
    demo = is_demo(await wd.repo.get_session(sig["session_id"]) or {})
    return {"text": incident_post(sig, rule, (stop or {}).get("latency_ms"), _card_lang(lang), demo), "pro_hint": _share_hint()}


@router.get("/reports/badge.svg")
async def report_badge(request: Request, days: int = 30) -> Response:
    """R3-02: a README badge, ``haltdog | 12 stops · US$340 saved (30 d)``. Numbers only."""
    wd = wd_of(request)
    days = max(1, min(days, 90))
    rows, sigs = await _real_days(wd, days)
    n = summary_numbers(rows, sigs)
    return _picture(badge_svg(int(n["stops"]), float(n["saved_usd"]), days), "badge", **{"cache-control": "max-age=300"})


@router.get("/reports/summary.svg")
async def summary_card(request: Request, days: int = 7, size: str = "link", lang: str = "en") -> Response:
    """The last days as a picture to share. Numbers only."""
    wd = wd_of(request)
    days = max(1, min(days, 90))
    rows, sigs = await _real_days(wd, days)
    return _picture(summary_card_svg(rows, sigs, days, size=_card_size(size), lang=_card_lang(lang)))


@router.get("/reports/weekly")
async def weekly_report(request: Request) -> dict[str, Any]:
    """Weekly agent health: each agent's calls, spend, savings and stops in the last 7 days, with a light and the
    reason, against the week before. Names are the dashboard's own (this page is not shared)."""
    wd = wd_of(request)
    out = await wd.weekly_health()
    out["weekly_report"] = wd.settings.weekly_report
    out["channels"] = len(wd.channels())
    return out


@router.get("/reports/month", response_model=None)
async def month_report(request: Request, month: str = "", format: str = "json") -> dict[str, Any] | Response:
    """Savings month statement: spend, savings (estimate) and the day savings passed the price of Pro."""
    if format not in ("json", "csv"):
        raise HTTPException(400, "format must be json or csv")
    wd = wd_of(request)
    today = datetime.now(timezone.utc).date()
    try:
        days = month_days(month or today.strftime("%Y-%m"), today)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    per_day = [await wd.repo.meter_by_actor(d) for d in days]
    start = int(datetime.fromisoformat(days[0]).replace(tzinfo=timezone.utc).timestamp() * 1000)
    end = start + len(days) * 86_400_000
    sigs = await wd.repo.list_signals(since_ms=start, limit=50_000)
    stops = sum(1 for s in sigs if (s.get("created_ms") or 0) < end and s.get("disposition") in ("paused", "blocked")
                and s.get("rule_id") not in ("U02", "B03"))
    plan = entitlements.current_plan()
    price = float(plan.get("price_usd") or FOUNDER_USD)
    out = month_statement(days[0][:7], days, per_day, dict(wd.actor_names), price_usd=price, stops=stops)
    if format == "csv":
        return Response(statement_csv(out), media_type="text/csv", headers={
            "content-disposition": f'attachment; filename="{brand.SLUG}-statement-{out["month"]}.csv"'})
    out["plan"] = plan.get("plan", "free")
    return out


@router.post("/reports/weekly/send")
async def weekly_send(request: Request) -> dict[str, Any]:
    """Send the weekly agent health report to the alert channels now."""
    wd = wd_of(request)
    if not wd.channels():
        raise HTTPException(409, "Connect Telegram or a webhook on the Alerts page first.")
    return {"sent": await wd.send_weekly(force=True)}


TIPS_TTL_S = 300


@router.get("/tips")
async def tips(request: Request, days: int = 7) -> dict[str, Any]:
    """Savings tips from the last days' calls (read-only, offline). Cached for five minutes."""
    if not 1 <= days <= 90:
        raise HTTPException(400, "days must be between 1 and 90")
    wd = wd_of(request)
    cache = wd.tips_cache
    hit = cache.get(days)
    if hit and time.time() - hit[0] < TIPS_TTL_S:
        return hit[1]
    rows = await wd.repo.step_costs_since(now_ms() - days * 86_400_000)
    stopped = sum(float(d.get("saved_usd") or 0) for d in await wd.repo.meter_range(_days(days)))
    data = savings_tips(rows, days=days, stopped_usd=stopped, extra_prices=wd.price_extra)
    data["as_of_ms"] = now_ms()
    cache[days] = (time.time(), data)
    return data


@router.get("/export")
async def export(request: Request, days: int = 7) -> JSONResponse:
    """Masked export: numbers, signals and actions. Never prompt content."""
    wd = wd_of(request)
    since = now_ms() - days * 86_400_000
    sigs = await wd.repo.list_signals(since_ms=since, limit=10000)
    acts = await wd.repo.list_actions(since_ms=since, limit=10000)
    data = {"exported_at": int(time.time()), "product": brand.NAME, "version": __version__, "days": days,
            "meter": await wd.repo.meter_range(_days(days)), "signals": sigs, "actions": acts}
    return JSONResponse(data, headers={"content-disposition": f'attachment; filename="{brand.SLUG}-export.json"'})
