"""The agent office: every agent at its desk, grouped by the machine it runs on, with what it is doing now and
whether that is real work (progress), going round in circles, waiting for a person, or idle.

It reads only what Haltdog already keeps in memory and the agent list; nothing here slows a call down.
"""

from __future__ import annotations

import socket
import time
from typing import Any

from .rules.engine import RULES
from .rules.mask import mask

IDLE_S = 300  # no call for 5 minutes: idle
RECENT_S = 86_400  # tasks of the last day count
SHOWN_DAYS = 7  # agents seen within a week get a desk
# most urgent first: the agent's desk shows its most urgent task
ORDER = ("waiting", "paused", "looping", "check", "stuck", "working", "idle")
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


async def office(wd: Any) -> dict[str, Any]:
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
    desks.sort(key=lambda d: (ORDER.index(d["status"]), -d["last_ms"]))
    machines = []
    used = {d["machine"] for d in desks}
    for key, m in wd.machines.items():
        if key in used or m.get("status") in ("new", "blocked"):
            machines.append({k: m.get(k) for k in ("key", "name", "ip", "status", "local", "first_seen_ms",
                                                    "last_seen_ms")})
    if "" in used:
        machines.append({"key": "", "name": "Not seen since Haltdog started", "ip": "", "status": "known",
                         "local": False, "first_seen_ms": None, "last_seen_ms": None})
    machines.sort(key=lambda m: (not m["local"], m["status"] != "new", (m["name"] or "").lower()))
    counts = {k: sum(1 for d in desks if d["status"] == k) for k in ORDER}
    return {"now_ms": int(now * 1000), "machines": machines, "desks": desks, "counts": counts,
            "this_computer": this_computer()}
