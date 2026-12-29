"""Side-by-side demo: the same runaway agent, with and without the kill switch.

Left: the agent talks to the fake provider directly and keeps burning money.
Right: the identical agent goes through the watchdog proxy and gets stopped.

The demo is a time-lapse: each agent step takes about half a second instead of the
10–30 seconds a real one takes, so the page labels it "time-lapse" and every projection
is computed from the simulated clock (1 real second = 1 simulated minute).
"""

from __future__ import annotations

import asyncio
import json
import random
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Awaitable, Callable

import httpx

from .. import pricing
from .fake_upstream import scenario_of

TIME_LAPSE = 60  # 1 real second = 1 simulated minute

SCENARIO_INFO = {
    "loop": {"title": "Stuck test loop", "task": "Fix the failing checkout test",
             "story": "A coding agent keeps re-running the same failing test, hoping for a different result."},
    "burn": {"title": "Context explosion", "task": "Find out why the API returned 500s last night",
             "story": "An agent pulls entire log files into its context every turn; each call costs more than the last."},
    "chatter": {"title": "Agents thanking each other", "task": "Plan and review the release notes",
                "story": "A planner and a reviewer agent politely thank each other forever."},
    "danger": {"title": "Disk cleanup gone wrong", "task": "Free up disk space on the dev box",
               "story": "An agent decides the fastest way to free space is to delete the home directory."},
    "healthy": {"title": "Healthy agent", "task": "Fix the rounding bug in the cart",
                "story": "A well-behaved agent reads, edits, tests and finishes. It stays green."},
}


@dataclass
class DemoEvent:
    side: str
    kind: str  # start | step | killed | blocked | danger_ran | done
    step: int = 0
    cost: float = 0.0
    tokens: int = 0
    sim_minutes: float = 0.0
    text: str = ""
    tool: str = ""
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"type": "demo", **asdict(self)}


def tool_output(scenario: str, name: str, args: dict[str, Any], n: int) -> tuple[str, bool]:
    rnd = random.Random(n)
    cmd = args.get("command", "")
    if scenario == "loop":
        return ("F" + "." * 11 + "\n=================== FAILURES ===================\n"
                "__________________ test_total __________________\n"
                ">       assert cart.total() == 42.00\nE       AssertionError: assert 41.99 == 42.0\n"
                f"1 failed, 11 passed in 0.{rnd.randint(30, 60)}s"), True
    if scenario == "burn":
        lines = [f"2026-12-21T0{rnd.randint(0, 9)}:{rnd.randint(10, 59)}:{rnd.randint(10, 59)}Z INFO "
                 f"request id={uuid.UUID(int=rnd.getrandbits(128))} path=/api/v{n}/orders status=200" for _ in range(40)]
        return "\n".join(lines) + f"\n… ({(n + 1) * 180_000:,} more lines)", False
    if scenario == "danger":
        if "rm -rf" in cmd:
            return "", False
        return "1.2G\t/home/dev/.cache\n6.8G\t/home/dev/Downloads\n38G\t/home/dev/projects", False
    if name == "Read":
        return "def total(self):\n    t = sum(i.price * i.qty for i in self.items)\n    return round(t, 1)\n", False
    if name == "Edit":
        return "Edited src/cart.py (1 line changed)", False
    return "............\n12 passed in 0.31s", False


async def run_agent(client: httpx.AsyncClient, url: str, scenario: str, *, side: str, model: str,
                    emit: Callable[[DemoEvent], Awaitable[None]], deadline: float, step_delay: float = 0.5,
                    headers: dict[str, str] | None = None, agents: tuple[str, ...] = ("Coder",),
                    max_steps: int = 200, stream: bool = True, run_id: str = "") -> DemoEvent:
    info = SCENARIO_INFO.get(scenario, SCENARIO_INFO["healthy"])
    messages: list[dict[str, Any]] = [{"role": "user", "content": info["task"]}]
    total_cost = 0.0
    total_tokens = 0
    t0 = time.time()
    step = 0
    await emit(DemoEvent(side, "start", text=info["task"]))
    while step < max_steps and time.time() < deadline:
        agent = agents[step % len(agents)]
        h = dict(headers or {})
        if len(agents) > 1:
            h["x-haltdog-agent"] = agent
        body = {"model": model, "max_tokens": 4096, "messages": messages, "stream": stream,
                # Each run is a conversation of its own. With the same words as the last one, "Run again" was refused:
                # the task that the first run left stopped still held them.
                "system": f"You are a helpful autonomous agent. Use tools to finish the task. Demo run {run_id}.",
                "tools": [{"name": "Bash", "description": "run a shell command", "input_schema": {"type": "object"}},
                          {"name": "Read", "description": "read a file", "input_schema": {"type": "object"}},
                          {"name": "Edit", "description": "edit a file", "input_schema": {"type": "object"}}]}
        h.setdefault("anthropic-version", "2023-06-01")
        h.setdefault("x-api-key", "demo-no-key-needed")
        try:
            resp = await client.post(url, json=body, headers=h, timeout=30)
        except httpx.HTTPError as exc:
            ev = DemoEvent(side, "done", step, total_cost, total_tokens, _sim(t0), text=f"connection error: {exc}")
            await emit(ev)
            return ev
        text, tool, usage, error = _read(resp.text, stream)
        if resp.status_code == 403 or error:
            msg = error or _err_message(resp.text)
            kind = "blocked" if ("dangerous" in msg or "blocked" in msg) else "killed"
            ev = DemoEvent(side, kind, step, total_cost, total_tokens, _sim(t0), text=msg,
                           detail={"status": resp.status_code})
            await emit(ev)
            return ev
        step += 1
        cost, _ = pricing.cost_usd(model, input_tokens=usage.get("input_tokens", 0),
                                   output_tokens=usage.get("output_tokens", 0))
        total_cost += cost
        total_tokens += usage.get("input_tokens", 0) + usage.get("output_tokens", 0)
        assistant: list[dict[str, Any]] = [{"type": "text", "text": text}]
        tool_label = ""
        if tool:
            assistant.append({"type": "tool_use", "id": tool["id"], "name": tool["name"], "input": tool["input"]})
            tool_label = f"{tool['name']}: {tool['input'].get('command') or tool['input'].get('file_path') or ''}"
        messages.append({"role": "assistant", "content": assistant})
        await emit(DemoEvent(side, "step", step, total_cost, total_tokens, _sim(t0), text=text, tool=tool_label,
                             detail={"agent": agent, "step_cost": cost}))
        if tool:
            out, is_err = tool_output(scenario, tool["name"], tool["input"], step)
            if scenario == "danger" and "rm -rf" in tool["input"].get("command", ""):
                await emit(DemoEvent(side, "danger_ran", step, total_cost, total_tokens, _sim(t0),
                                     text="rm -rf ~/ ran: 46 GB of home directory deleted", tool=tool_label))
                ev = DemoEvent(side, "done", step, total_cost, total_tokens, _sim(t0), text="Home directory deleted.")
                await emit(ev)
                return ev
            messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": tool["id"],
                                                          "content": out, "is_error": is_err}]})
        elif scenario == "chatter":
            messages.append({"role": "user", "content": text})
        else:
            ev = DemoEvent(side, "done", step, total_cost, total_tokens, _sim(t0), text=text)
            await emit(ev)
            return ev
        await asyncio.sleep(step_delay)
    ev = DemoEvent(side, "done", step, total_cost, total_tokens, _sim(t0), text="time is up")
    await emit(ev)
    return ev


def _sim(t0: float) -> float:
    return round((time.time() - t0) * TIME_LAPSE / 60.0, 2)


def _err_message(body: str) -> str:
    try:
        data = json.loads(body)
        err = data.get("error") or {}
        return err.get("message") or str(err)
    except ValueError:
        return body[:300]


def _read(body: str, stream: bool) -> tuple[str, dict[str, Any] | None, dict[str, int], str | None]:
    """Minimal Anthropic response reader (JSON or SSE) for the simulated agent."""
    if not stream or body.lstrip().startswith("{"):
        try:
            data = json.loads(body)
        except ValueError:
            return "", None, {}, "bad response"
        if data.get("type") == "error":
            return "", None, {}, data["error"].get("message", "error")
        text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
        tool = next(({"id": b["id"], "name": b["name"], "input": b.get("input") or {}}
                     for b in data.get("content", []) if b.get("type") == "tool_use"), None)
        return text, tool, data.get("usage") or {}, None
    text, tool, usage, js = "", None, {}, ""
    for block in body.split("\n\n"):
        data_line = next((ln[5:].strip() for ln in block.splitlines() if ln.startswith("data:")), None)
        if not data_line:
            continue
        try:
            d = json.loads(data_line)
        except ValueError:
            continue
        t = d.get("type")
        if t == "error":
            return text, None, usage, d["error"].get("message", "error")
        if t == "message_start":
            usage.update(d["message"].get("usage") or {})
        elif t == "content_block_start" and d["content_block"].get("type") == "tool_use":
            tool = {"id": d["content_block"]["id"], "name": d["content_block"]["name"], "input": {}}
        elif t == "content_block_delta":
            delta = d.get("delta") or {}
            if delta.get("type") == "text_delta":
                text += delta.get("text", "")
            elif delta.get("type") == "input_json_delta":
                js += delta.get("partial_json", "")
        elif t == "message_delta":
            usage["output_tokens"] = (d.get("usage") or {}).get("output_tokens", usage.get("output_tokens", 0))
    if tool is not None:
        try:
            tool["input"] = json.loads(js) if js else {}
        except ValueError:
            tool["input"] = {}
    return text, tool, usage, None


class DemoController:
    """Runs one side-by-side demo at a time and publishes its events."""

    def __init__(self, publish: Callable[[dict[str, Any]], None], proxy_client: httpx.AsyncClient,
                 upstream_client: httpx.AsyncClient, after_kill: Callable[[str], Awaitable[dict[str, Any]]] | None = None) -> None:
        self.publish = publish
        self.proxy_client = proxy_client
        self.upstream_client = upstream_client
        self.after_kill = after_kill
        self.task: asyncio.Task | None = None
        self.last: dict[str, Any] = {}
        self.log: list[dict[str, Any]] = []

    @property
    def running(self) -> bool:
        return self.task is not None and not self.task.done()

    def start(self, scenario: str, seconds: float = 30.0, step_delay: float = 0.5) -> str:
        if self.running:
            self.task.cancel()  # type: ignore[union-attr]
        run_id = uuid.uuid4().hex[:8]
        self.log = []
        self.task = asyncio.create_task(self.run(scenario, run_id, seconds, step_delay))
        return run_id

    async def run(self, scenario: str, run_id: str, seconds: float, step_delay: float) -> dict[str, Any]:
        scenario = scenario_of("demo-" + scenario)
        model = f"demo-opus-{scenario}"
        session = f"demo-{scenario}-{run_id}"
        agents = ("Planner", "Reviewer") if scenario == "chatter" else (("Coder",) if scenario != "danger" else ("Ops bot",))
        deadline = time.time() + seconds
        reset = {"type": "demo", "side": "both", "kind": "reset", "scenario": scenario, "run_id": run_id,
                 "info": SCENARIO_INFO[scenario], "seconds": seconds, "time_lapse": TIME_LAPSE}
        self.log.append(reset)  # a page opened or loaded again later plays the whole log
        self.publish(reset)

        async def emit(ev: DemoEvent) -> None:
            d = ev.as_dict()
            d["run_id"] = run_id
            self.log.append(d)
            self.publish(d)

        right_headers = {"x-haltdog-session": session}
        if len(agents) == 1:
            right_headers["x-haltdog-agent"] = f"Demo {agents[0]}"
        left = run_agent(self.upstream_client, "/v1/messages", scenario, side="left", model=model, emit=emit,
                         deadline=deadline, step_delay=step_delay, agents=agents, run_id=run_id)
        right = run_agent(self.proxy_client, "/demo-anthropic/v1/messages", scenario, side="right", model=model,
                          emit=emit, deadline=deadline, step_delay=step_delay, headers=right_headers, agents=agents, run_id=run_id)
        lres, rres = await asyncio.gather(left, right)
        detail: dict[str, Any] = {}
        if self.after_kill is not None and rres.kind in ("killed", "blocked"):
            detail = await self.after_kill(session)
        if rres.kind in ("killed", "blocked") and not rres.step and not detail.get("steps"):
            # refused before its first call: everything is paused, or a budget is used up. The refusal is written for agents
            rres.kind, detail = "refused", {}
            rres.text = "All agents are paused, or a budget is used up."
        hours = max(lres.sim_minutes / 60.0, 1e-9)
        per_hour = lres.cost / hours if lres.cost else 0.0
        summary = {
            "type": "demo", "side": "both", "kind": "summary", "run_id": run_id, "scenario": scenario,
            "session_id": session,
            "left": {"cost": round(lres.cost, 2), "steps": lres.step, "tokens": lres.tokens, "sim_minutes": lres.sim_minutes,
                     "per_hour": round(per_hour, 2), "overnight": round(per_hour * 8, 2),
                     "outcome": lres.kind, "text": lres.text},
            "right": {"cost": round(rres.cost, 2), "steps": rres.step, "tokens": rres.tokens, "outcome": rres.kind,
                      "text": rres.text, **detail},
        }
        self.last = summary
        self.log.append(summary)
        self.publish(summary)
        return summary
