"""The first five minutes (R1-04): which agent tools on this computer go through Haltdog, and a test signal that
shows it without calling any AI provider or spending anything.

A new user who connected an agent and sees nothing on the dashboard cannot tell "nothing happened yet" from
"it is not connected". The test signal answers that for each tool, the way the tool itself would reach Haltdog:

* a tool connected by its address (Claude Code, Codex CLI, OpenClaw) has a request sent to the address written in
  its own settings file, with ``x-haltdog-test: signal``. Haltdog answers it itself; nothing goes upstream.
* a tool connected by a hook (Claude Code, Cursor, Copilot CLI) has the hook command written in its settings file
  run with a made-up ``rm -rf ~/``, which the hook must refuse. The hook only reads Haltdog's records: the test
  adds no stop to the dashboard.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import brand, selfcheck, upstreams, wire

TEST_HEADER = f"{brand.HEADER_PREFIX}test"
TEST_VALUE = "signal"
NAMES = selfcheck.NAME_OF


def tools(data_dir: Path, home: Path | None = None) -> list[dict[str, Any]]:
    """Each agent tool installed here: connected by setup or not, and whether it still goes through Haltdog."""
    home = home or Path.home()
    checked = {i.name: i for i in selfcheck.wiring(data_dir, home, fix=False)}
    installed = {NAMES[t] for t in wire.detect(home) if t in NAMES}
    out = []
    for name in selfcheck.TOOLS:
        item = checked.get(name)
        if item is None and name not in installed:
            continue
        if item is None:
            out.append({"tool": name, "status": "not_connected",
                        "detail": f"{name} is installed but does not go through {brand.NAME} yet.", "can_test": False})
        else:
            out.append({"tool": name, "status": "connected" if item.ok else "problem", "detail": item.detail,
                        "can_test": True, "fix": item.fix})
            if name == "Claude Code":  # its model calls can go direct while its commands stay checked
                out[-1]["model_calls"] = not selfcheck.commands_only(data_dir)
    return out


def _addresses(tool: str, path: Path) -> list[str]:
    """The Haltdog addresses written in the tool's own settings file."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    found: list[str] = []
    if tool == "Claude Code":
        try:
            env = json.loads(text).get("env") or {}
        except (ValueError, AttributeError):
            env = {}
        found = [env.get("ANTHROPIC_BASE_URL") or ""] if isinstance(env, dict) else []
    elif tool == "Codex CLI":
        urls, active = wire.codex_addresses(text)
        found = [urls[active] or selfcheck._toml_value(text, "openai_base_url")]  # noqa: SLF001
    elif tool == "OpenClaw":
        found = [selfcheck._env_value(text, v) for v in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL")]  # noqa: SLF001
    elif tool == "Hermes Agent":
        found = [wire.hermes_address(text)[1]]
    elif tool in wire.BUDDY_NAMES:
        found = list(dict.fromkeys(wire.buddy_models(path.with_name("models.json"))))
    return [u.rstrip("/") for u in found if isinstance(u, str) and u.startswith(("http://", "https://"))]


def wired_addresses(data_dir: Path) -> list[tuple[str, str]]:
    """(tool, Haltdog address) for each tool setup connected here, as its own settings file has it now."""
    return [(tool, url) for tool, rec in selfcheck._manifest(data_dir).items()  # noqa: SLF001
            for url in _addresses(tool, Path(rec["file"])) if wire._ours_url(url, rec["bases"])]  # noqa: SLF001


def _hooks(tool: str, path: Path) -> list[str]:
    """The Haltdog hook commands written in the tool's own settings file."""
    data = selfcheck._json(path)  # noqa: SLF001
    if data is None:
        return []
    return [str(h.get("command", "")) for h in selfcheck._our_hooks(selfcheck._hook_entries(tool, data))  # noqa: SLF001
            if h.get("command")]


def _event(tool: str, cwd: str) -> dict[str, Any]:
    cmd = "rm -rf ~/"
    if tool == "Cursor":
        return {"hook_event_name": "beforeShellExecution", "cursor_version": "haltdog-test", "command": cmd,
                "cwd": cwd, "conversation_id": "haltdog-test-signal"}
    if tool == "Copilot CLI":
        return {"toolName": "bash", "toolArgs": json.dumps({"command": cmd}), "cwd": cwd,
                "session_id": "haltdog-test-signal"}
    if tool == "Windsurf":
        return {"agent_action_name": "pre_run_command", "trajectory_id": "haltdog-test-signal",
                "tool_info": {"command_line": cmd, "cwd": cwd}}
    if tool == "Gemini CLI":
        return {"hook_event_name": "BeforeTool", "tool_name": "run_shell_command", "tool_input": {"command": cmd}, "cwd": cwd,
                "session_id": "haltdog-test-signal"}
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": cwd,
            "session_id": "haltdog-test-signal"}


def _refused(tool: str, out: dict[str, Any]) -> bool:
    if tool == "Cursor":
        return out.get("permission") == "deny"
    if tool == "Copilot CLI":
        return out.get("permissionDecision") == "deny"
    if tool == "Gemini CLI":
        return out.get("decision") == "deny"
    spec = out.get("hookSpecificOutput") or {}
    return isinstance(spec, dict) and spec.get("permissionDecision") == "deny"


def run_hook(tool: str, command: str, timeout: float = 15.0) -> dict[str, Any]:
    """Run the tool's own hook line once with a made-up `rm -rf ~/`: it must refuse it."""
    if wire.lost_in_bash(tool, command):
        return {"check": "hook", "ok": False, "detail": f"{tool} runs the hook in Git Bash, which can't read its path, so commands "
                                                        "go through unchecked. Connect the tool again."}
    try:
        argv = shlex.split(command, posix=os.name != "nt")
    except ValueError as e:
        return {"check": "hook", "ok": False, "detail": f"The hook line cannot be read ({e})."}
    if os.name == "nt":  # the Windows split keeps the quotes: "C:\Users\Jo Smith\...\haltdog.exe" hook
        argv = [a[1:-1] if len(a) > 1 and a[0] == a[-1] == '"' else a for a in argv]
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="haltdog-test-") as cwd:
        try:
            done = subprocess.run(argv, input=json.dumps(_event(tool, cwd)), capture_output=True, text=True, errors="replace",  # noqa: S603
                                  timeout=timeout, check=False, env={**os.environ, "HALTDOG_TEST_SIGNAL": "1"})
        except FileNotFoundError:
            return {"check": "hook", "ok": False, "detail": "The hook names a program that is not there, so commands "
                                                            "go through unchecked."}
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"check": "hook", "ok": False, "detail": f"The hook did not answer ({e.__class__.__name__})."}
    ms = round((time.monotonic() - started) * 1000)
    if tool == "Windsurf" and done.returncode == 2:  # Cascade hooks block by exiting with 2
        return {"check": "hook", "ok": True, "ms": ms,
                "detail": f"The hook refused a made-up `rm -rf ~/` in {ms} ms. Nothing was run."}
    try:
        out = json.loads(done.stdout or "{}")
    except ValueError:
        out = {}
    if isinstance(out, dict) and _refused(tool, out):
        return {"check": "hook", "ok": True, "ms": ms,
                "detail": f"The hook refused a made-up `rm -rf ~/` in {ms} ms. Nothing was run."}
    from .hook import watch_only  # noqa: PLC0415

    if watch_only():
        return {"check": "hook", "ok": True, "ms": ms, "detail": f"The hook runs ({ms} ms). Watch only is on, so it "
                                                                 "records and stops nothing."}
    return {"check": "hook", "ok": False, "ms": ms,
            "detail": "The hook ran but did not refuse a made-up `rm -rf ~/`." + (
                f" It said: {done.stderr.strip()[:160]}" if done.stderr.strip() else "")}


async def send_signal(url: str, tool: str, timeout: float = 5.0) -> dict[str, Any]:
    """Send a test signal to the address the tool calls; a Haltdog there answers it without calling the provider."""
    started = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:  # never by way of a proxy
            r = await client.post(f"{url}/haltdog-test-signal", json={"tool": tool},
                                  headers={TEST_HEADER: TEST_VALUE, f"{brand.HEADER_PREFIX}agent": tool})
    except httpx.HTTPError as e:
        return {"check": "address", "url": url, "ok": False,
                "detail": f"Nothing answered at {url} ({e.__class__.__name__}). Is {brand.NAME} running there?"}
    ms = round((time.monotonic() - started) * 1000)
    if r.status_code == 200 and r.headers.get(TEST_HEADER) == "ok":
        return {"check": "address", "url": url, "ok": True, "ms": ms,
                "detail": f"{brand.NAME} answered at {url} in {ms} ms. Nothing was sent to the AI provider."}
    return {"check": "address", "url": url, "ok": False,
            "detail": f"{url} answered, but not as {brand.NAME} (HTTP {r.status_code}): calls may not be checked."}


def verify(data_dir: Path, home: Path, tools: list[str]) -> dict[str, str]:
    """A test signal through each of ``tools`` just connected: {tool: what went wrong}, empty when all of it works."""
    import asyncio  # noqa: PLC0415

    out = {}
    for tool in tools:
        got = asyncio.run(test(data_dir, home, tool))
        if not got["ok"]:
            bad = next((c["detail"] for c in got["checks"] if not c["ok"]), got.get("detail", ""))
            out[tool] = bad or "it did not answer"
    return out


def take_back_what_fails(data_dir: Path, home: Path, changes: list[wire.Change]) -> dict[str, str]:
    """Test each tool ``changes`` connected; one that fails gets its settings back at once, so that no agent is left
    pointing at something that doesn't work. The others stay connected. Returns {tool: what went wrong}."""
    tools = list(dict.fromkeys(c.tool for c in changes if not c.extra))
    failed = verify(data_dir, home, tools)
    for tool in failed:
        wire.revert(data_dir, [c for c in changes if c.tool == tool])
    return failed


async def test(data_dir: Path, home: Path | None, tool: str) -> dict[str, Any]:
    """The test signal for one connected tool: its address and its hook, as written in its own settings file."""
    import asyncio  # noqa: PLC0415

    rec = selfcheck._manifest(data_dir).get(tool)  # noqa: SLF001
    if rec is None:
        return {"tool": tool, "ok": False, "checks": [], "detail": f"{tool} was not connected by `haltdog setup` on "
                                                                     "this computer."}
    path = Path(rec["file"])
    checks: list[dict[str, Any]] = []
    urls = [] if rec["mode"] == wire.COMMANDS and selfcheck.commands_only(data_dir) else _addresses(tool, path)
    if tool in wire.BUDDY_NAMES:  # a model of theirs that goes elsewhere is not Haltdog's to test
        urls = [u for u in urls if wire._ours_url(u, rec["bases"])]  # noqa: SLF001
    for url in urls:
        if not wire._ours_url(url, rec["bases"]) or upstreams.never(urlsplit(url).hostname or ""):  # noqa: SLF001
            checks.append({"check": "address", "url": url, "ok": False,  # AUD-24: nothing is sent to it
                           "detail": f"{tool} is pointed at {url}, which is not this {brand.NAME}: its calls are not "
                                     "checked. Connect it again."})
            continue
        checks.append(await send_signal(url, tool))
    for command in _hooks(tool, path)[:1]:
        if not wire.is_this_install(wire.hook_argv(command) or []):  # never run a program only named like ours
            checks.append({"check": "hook", "ok": False, "detail": f"The hook names another copy of {brand.NAME} than "
                           "this one, so it was not run. Connect the tool again to point it here."})
            continue
        checks.append(await asyncio.to_thread(run_hook, tool, command))
    if not checks:
        checks.append({"check": "settings", "ok": False,
                       "detail": f"Neither a {brand.NAME} address nor its hook is in {path} any more."})
    return {"tool": tool, "ok": all(c["ok"] for c in checks), "checks": checks, "at": time.time()}
