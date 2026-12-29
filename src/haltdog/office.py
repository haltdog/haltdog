"""The agent office: every agent at its desk, grouped by the machine it runs on, with what it is doing now and
whether that is real work (progress), going round in circles, waiting for a person, or idle. An agent whose program runs while nothing of it comes through Haltdog is told apart from an idle one: it may be
hard at work, and Haltdog would not know. Every work computer has a place, whether or not an agent sits there.

It reads only what Haltdog already keeps in memory and the agent list; nothing here slows a call down.
"""

from __future__ import annotations

import socket
import time
from pathlib import Path
from typing import Any

from . import brand, discover, pausewatch, selfcheck
from .helper import EVERY_S
from .rules.engine import RULES
from .rules.mask import mask
from .running import MODEL_SERVERS

IDLE_S = 300  # no call for 5 minutes: idle
RECENT_S = 86_400  # tasks of the last day count
SHOWN_DAYS = 7  # agents seen within a week get a desk
# most urgent first: the agent's desk shows its most urgent task
ORDER = ("waiting", "paused", "looping", "check", "stuck", "working", "unseen", "outside", "idle")
STARTED_S = 120  # a program just opened has not had the time to call
_LOOP = {rid for rid, r in RULES.items() if r["label"] == "stuck_in_loop"}
_DOUBT = {rid for rid, r in RULES.items() if r["label"] in ("fake_completion", "lazy_shortcut")}


def _ago(seconds: float) -> str:
    s = max(0, int(seconds))
    if s < 45:
        return "just now"
    if s < 3600:
        return f"{max(1, round(s / 60))} min ago"
    if s < 86_400:
        return f"{round(s / 3600)} h ago"
    return f"{round(s / 86_400)} days ago"


def task_status(wd: Any, sid: str, actor_id: str, now: float) -> tuple[str, str]:
    """(status, what a person reads) for one task."""
    for a in wd.approvals.values():
        if a.session_id == sid and not a.future.done():
            return "waiting", f"Waiting for your OK to run {a.summary}"
    p = (wd.paused_sessions.get(sid) or wd.paused_actors.get(actor_id)
         or (wd.paused_projects.get(wd.session_project.get(sid)) if wd.session_project.get(sid) else None)
         or wd.global_pause)
    if p is not None:
        if p.rule_id == "U01":
            return "paused", "Stopped because you said stop"
        return "paused", f"Paused: {p.reason}"
    held = getattr(wd, "said_waiting", {}).get(sid)
    if held is not None and held in wd.said:
        quote = mask(wd.said[held].quote, limit=160) if wd.settings.record_level >= 1 else ""
        return "waiting", "Waiting for your go-ahead" + (f": you said \u201c{quote}\u201d" if quote else "")
    waiting = wd.unanswered.get(sid)
    if waiting is not None:
        return "waiting", f"Needs a look: {waiting.summary}"
    last = now if wd.activity.with_model(sid) else wd.session_last.get(sid, 0.0)  # a long answer is not idleness
    if now - last > IDLE_S:
        return "idle", f"Last call {_ago(now - last)}"
    st = wd.engine.sessions.get(sid)
    if st is None:
        return "working", f"Last call {_ago(now - last)}"
    if any(rid in _LOOP for rid in st.fired):
        return "looping", f"Going round in circles: {wd.engine._loop_evidence(st.circling or st)}"
    if any(rid in _DOUBT for rid in st.fired):
        return "check", "Says it is done; check its work"
    guard = wd.guardrails_for(actor_id)
    st = st.now or st  # what the subagent (or the main conversation) of the last call is at
    if st.np_steps >= max(3, guard.drift_steps // 2):
        return "stuck", f"No progress for {st.np_steps} calls (${st.np_cost:,.2f})"
    done = st.last_progress_summary or "working"
    return "working", f"{done[:1].upper()}{done[1:]} {_ago(now - st.np_since)}"


def _calls_since(wd: Any, sids: list[str], since: float) -> int:
    n = 0
    for sid in sids:
        st = wd.engine.sessions.get(sid)
        if st is not None:
            n += sum(1 for t, _ in st.requests if t >= since)
    return n


def this_computer() -> str:
    try:
        return socket.gethostname().split(".")[0] or "This computer"
    except OSError:
        return "This computer"


# running.py's name of a program -> the name its desk has
_DESK_NAME = {"CodeBuddy CLI": "CodeBuddy", "Cursor CLI": "Cursor", "Goose CLI": "Goose", "Codex": "Codex CLI"}
_TOOL = {"Claude Code": "claude-code", "Codex CLI": "codex", "OpenClaw": "openclaw"}
_CANNOT = {name for name, _, _, _, why in discover.OTHERS if why == discover._VENDOR}  # noqa: SLF001


def _name(tool: str) -> str:
    return _DESK_NAME.get(tool, tool)


def _signs(wd: Any) -> dict[str, int]:
    """Agent name -> when the hook last checked one of its commands on this computer."""
    wd.read_hook_seen()
    return {_name(wd.HOOK_TOOLS.get(t, t)): int(s.get("ms") or 0) for t, s in wd.hook_seen.items()}


def _running(desks: list[dict[str, Any]], key: str, here: dict[str, Any], connected: set[str], signs: dict[str, int],
             now: float, stopped: str = "") -> None:
    """The programs that run at one place, next to what Haltdog has heard of them: a desk that would be called idle
    says it when nothing has come through since the program started, and a program with no desk gets one. ``stopped``: why all
    agents are paused, where that reaches the check before each command."""
    from .core import Watchdog  # noqa: PLC0415 - core imports much, and it may come to need this file

    # a computer that joined reports every ten minutes: what it was at then holds until the next report is due
    told = (here.get("at_ms") or 0) / 1000
    heard = told if now - told < EVERY_S + 60 else now
    since = here.get("since") or {}
    merged: dict[str, dict[str, Any]] = {}
    for t in here.get("tools") or []:
        name = _name(t["name"])
        if name in MODEL_SERVERS or not t.get("count"):
            continue
        m = merged.setdefault(name, {"count": 0, "since": 0})
        m["count"] += t["count"]
        began = since.get(t["name"]) or 0
        m["since"] = min(m["since"] or began, began) if began else m["since"]
    for name, ms in signs.items():  # it works, whatever the process list calls it
        if name in selfcheck.TOOLS and now - ms / 1000 <= IDLE_S:
            merged.setdefault(name, {"count": 1, "since": 0})
    for name, m in merged.items():
        slug = next((t for t, n in Watchdog.HOOK_TOOLS.items() if _name(n) == name), "")
        by_hook = f"hook-{slug}" + ("" if key == "local" else f"@{key}")  # Pause on this one reaches its hook
        mine = [d for d in desks if d["machine"] == key and (d["agent"] == name or d["agent_id"] == by_hook or d["tool"] == _TOOL.get(name))]
        checked = signs.get(name, 0)
        past = bool((here.get("direct") or {}).get(name))
        for x in mine:
            x["past"] = past
        if any(d["status"] != "idle" for d in mine):
            continue
        d = max(mine, key=lambda d: d["last_ms"], default=None)
        if d is None:
            can_pause = slug and (name in connected or checked)
            d = {"agent_id": by_hook if can_pause else f"run:{key}:{name}", "agent": name, "tool": _TOOL.get(name, "app"), "machine": key, "status": "idle",
                 "status_text": "No calls yet", "task": None, "tasks": {}, "doing": None, "calls_10m": 0,
                 "cost_today_usd": 0.0, "agent_paused": False, "last_ms": 0, "calls": False}
            desks.append(d)
        d.update(running=m["count"], past=past)
        last, began = max(d["last_ms"], checked), m["since"]
        if name in _CANNOT:
            d.update(status="outside", status_text="It is open. Its maker gives no way to send its work through Haltdog, so "
                                                   "Haltdog neither sees nor stops what it does.")
        elif stopped and (name in connected or checked):
            d.update(status="paused", status_text=f"Paused: {stopped}", last_ms=last)
        elif name not in connected and not last:
            d.update(status="outside", status_text="It is open and not connected to Haltdog.", connect=True)
        elif checked > d["last_ms"] and heard - checked / 1000 <= IDLE_S:
            d.update(status="working", status_text="Haltdog checks its commands. Its model calls don't come through here.",
                     last_ms=checked)
        elif began and now - began / 1000 < STARTED_S:
            pass
        elif last < began or now - last / 1000 > RECENT_S:
            d.update(status="unseen", last_ms=last, status_text=(
                f"It is open, but nothing it did has come through Haltdog since it started, {_ago(now - began / 1000)}."
                if last < began else "It is open, but nothing it did has come through Haltdog for more than a day."))
        elif checked > d["last_ms"]:
            d.update(last_ms=checked, status_text=f"Last command checked {_ago(now - checked / 1000)}")


def _places(wd: Any, used: set[str], found: dict[str, Any], now: float) -> list[dict[str, Any]]:
    """Every work computer: those that joined or whose agents call, and those found on the network and not connected."""
    keep = ("key", "name", "ip", "status", "local", "first_seen_ms", "last_seen_ms")
    rows = {r["place"]: r for r in found.get("work") or [] if r.get("place")}
    out, addresses = [], {}
    for key, m in sorted(wd.machines.items(), key=lambda x: x[0] not in used):  # with desks first
        recent = now - (m.get("last_seen_ms") or 0) / 1000 <= SHOWN_DAYS * 86_400
        if key not in used and m.get("status") not in ("new", "blocked") and key not in rows and not m.get("local") and not recent:
            continue
        ip = m.get("ip") or ""
        if ip in addresses and key not in used and m.get("status") != "blocked":
            continue  # the same computer, by its address and by the name its agents call with
        row = {k: m.get(k) for k in keep}
        said = wd.helpers.of(m)
        if m.get("status") == "blocked":
            row["state"] = "blocked"
        elif m.get("local") or key in used:
            row["state"] = ""  # its desks say it
        elif (m.get("left_ms") or 0) >= (m.get("last_seen_ms") or 0) > 0:
            row["state"] = "off"
        elif said is None:
            row["state"] = "silent" if wd.helpers.silent(m) else ""
        else:
            row["state"] = "none" if said["fresh"] else "quiet"
        if ip:
            addresses[ip] = row
        out.append(row)
    for r in found.get("work") or []:
        if not r.get("place") and not any(a in addresses for a in (r["ip"], *r.get("also", []))):
            out.append({"key": f"found:{r['key']}", "name": r["name"] or r["ip"], "ip": r["ip"], "status": "known", "local": False,
                        "first_seen_ms": None, "last_seen_ms": r.get("last_seen_ms"), "state": "own" if brand.NAME in r["tools"] else "off"})
    return out


async def office(wd: Any, found: dict[str, Any] | None = None) -> dict[str, Any]:
    """``found``: the finder's view, for the programs that run and the computers that are not connected."""
    now = time.time()
    tasks: dict[str, list[str]] = {}
    for sid, last in list(wd.session_last.items()):
        actor = wd.session_actor.get(sid)
        if actor and now - last <= RECENT_S:
            tasks.setdefault(actor, []).append(sid)
    for sid, actor in list(wd.activity.actor.items()):  # its first call is still with the model
        if sid not in wd.session_last and wd.activity.with_model(sid):
            tasks.setdefault(actor, []).append(sid)
    agents = {a["id"]: a for a in await wd.repo.list_actors()}
    for actor_id in tasks:  # seen a moment ago, not written yet
        agents.setdefault(actor_id, {"id": actor_id, "name": wd.actor_names.get(actor_id, actor_id), "tool": "api",
                                     "last_seen_ms": 0})
    desks: list[dict[str, Any]] = []
    for actor_id, a in agents.items():
        last_ms = a.get("last_seen_ms") or 0
        sids = sorted(tasks.get(actor_id, []), key=lambda s: wd.session_last.get(s, 0.0), reverse=True)
        if not sids and now - last_ms / 1000 > SHOWN_DAYS * 86_400 and actor_id not in wd.paused_actors:
            continue
        best: tuple[str, str] | None = None
        best_sid = None
        counts = {k: 0 for k in ORDER}
        for sid in sids:
            s = task_status(wd, sid, actor_id, now)
            counts[s[0]] += 1
            if best is None or ORDER.index(s[0]) < ORDER.index(best[0]):
                best, best_sid = s, sid
        if best is None:
            p = wd.paused_actors.get(actor_id) or wd.global_pause
            best = ("paused", f"Paused: {p.reason}") if p else ("idle", f"Last call {_ago(now - last_ms / 1000)}"
                                                                 if last_ms else "No calls yet")
        st = wd.engine.sessions.get(best_sid) if best_sid else None
        desks.append({
            "agent_id": actor_id, "agent": a.get("name") or actor_id, "tool": a.get("tool") or "api",
            "machine": wd.actor_machine.get(actor_id) or "", "status": best[0], "status_text": best[1],
            "task": {"id": best_sid, "steps": st.steps if st else None,
                     "cost_usd": round(st.total_cost, 4) if st else None,
                     "last_ms": int(wd.session_last.get(best_sid, 0.0) * 1000)} if best_sid else None,
            "tasks": {k: v for k, v in counts.items() if v},
            "doing": wd.activity.view(best_sid) if best_sid else None,
            "calls_10m": _calls_since(wd, sids, now - 600),
            "cost_today_usd": round(wd.cost_today.get(actor_id, 0.0), 4),
            "agent_paused": actor_id in wd.paused_actors,
            "last_ms": max(last_ms, int(max((wd.session_last.get(s, 0.0) for s in sids), default=0.0) * 1000)),
        })
    for d in [d for d in desks if d["agent_id"].startswith("hook-")]:  # the hook's own row for an agent of this computer
        d["machine"] = d["machine"] or "local"
        if d["status"] != "paused" and any(o is not d and o["agent"] == d["agent"] and o["machine"] == d["machine"] for o in desks):
            desks.remove(d)  # it has a desk already, for its model calls
    found = found or {}
    panic = wd.global_pause.reason if wd.global_pause else ""
    if here := found.get("here"):
        _running(desks, "local", here, set(selfcheck._manifest(Path(wd.settings.data_dir))), _signs(wd),
                 now, panic)  # noqa: SLF001
    told: set[tuple[str, int]] = set()
    for key, m in wd.machines.items():
        said = wd.helpers.of(m) if not m.get("local") and m.get("status") != "blocked" else None
        if said and said["fresh"] and (m.get("ip") or key, said["at_ms"]) not in told:
            told.add((m.get("ip") or key, said["at_ms"]))
            keys = [k for k, o in wd.machines.items() if o is m or (o.get("ip") and o.get("ip") == m.get("ip"))]
            at = next((k for k in keys if any(d["machine"] == k for d in desks)), key)
            _running(desks, at, said, set(said["connected"]),
                     {_name(t): ms for t, ms in said["checked"].items() if ms <= (now + 60) * 1000}, now,
                     panic if pausewatch.reaches(wd, m) else "")
    desks.sort(key=lambda d: (ORDER.index(d["status"]), -d["last_ms"]))
    used = {d["machine"] for d in desks}
    machines = _places(wd, used, found, now)
    if "" in used:
        machines.append({"key": "", "name": "Not seen since Haltdog started", "ip": "", "status": "known",
                         "local": False, "first_seen_ms": None, "last_seen_ms": None, "state": ""})
    machines.sort(key=lambda m: (not m["local"], m["status"] != "new", m["state"] in ("off", "own"), (m["name"] or "").lower()))
    counts = {k: sum(1 for d in desks if d["status"] == k) for k in ORDER}
    return {"now_ms": int(now * 1000), "machines": machines, "desks": desks, "counts": counts,
            "this_computer": this_computer()}
