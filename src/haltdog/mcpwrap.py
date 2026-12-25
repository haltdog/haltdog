"""``haltdog wrap --mcp -- <server command>``: Haltdog's guard in front of a local MCP server (G1).

An MCP client (Claude Desktop, Cursor, Windsurf, VS Code, an agent framework) starts a local MCP server as a
program and talks JSON-RPC to it over stdin and stdout, one message per line. Put ``haltdog wrap --mcp`` in
front of the server's command and every ``tools/call`` is checked by the same guard as ``haltdog hook``
before the server sees it::

    {"mcpServers": {"github": {"command": "haltdog",
        "args": ["wrap", "--mcp", "--name", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"]}}}

A call the guard refuses is answered by Haltdog as a tool error (``isError``), so the model reads why and the
server never runs it. One that needs a person is refused too, saying so, because a server cannot ask you
mid-call. Tools listed in ``guarded_tools`` match as ``mcp__<name>__<tool>``. Watch only records what would
have been refused and lets it through. Everything else (other requests, notifications, the server's answers
and its stderr) passes through unchanged.

Fail-open like the hook: if a call cannot be checked, it goes through. Nothing is sent anywhere; what was
refused reaches the dashboard through the same local file the hook uses.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import uuid
from collections.abc import Callable, Sequence
from typing import Any, BinaryIO

from . import brand, hook

_ASK_TAIL = (" An MCP server cannot ask the user in the middle of a call, so it was not run: ask the user to run it "
             "themselves, or to allow this tool in Haltdog.")


def tool_call(msg: Any) -> tuple[Any, str, Any] | None:
    """(request id, tool name, arguments) when ``msg`` is a ``tools/call`` request, else None."""
    if not isinstance(msg, dict) or msg.get("method") != "tools/call" or "id" not in msg:
        return None
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    name = params.get("name")
    if not isinstance(name, str) or not name:
        return None
    args = params.get("arguments")
    return msg["id"], name, ({} if args is None else args)


def refusal(request_id: Any, text: str) -> dict[str, Any]:
    """The answer to a refused call: a tool result marked as an error, which MCP clients hand to the model."""
    return {"jsonrpc": "2.0", "id": request_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": True}}


class Guard:
    """Checks one MCP server's tool calls with the hook's rules (re-read for every call, as the hook does)."""

    def __init__(self, server: str = "", *, cwd: str | None = None, session: str | None = None) -> None:
        self.server = server
        self.cwd = cwd or os.getcwd()
        self.session = session or f"mcp-{server or 'server'}-{uuid.uuid4().hex[:8]}"
        self.refused = 0

    def tool_name(self, tool: str) -> str:
        return f"mcp__{self.server}__{tool}" if self.server else tool

    def check(self, tool: str, args: Any) -> str | None:
        """The reason to give the model when this call is refused, or None to let it through."""
        event = {"hook_event_name": "PreToolUse", "tool_name": self.tool_name(tool),
                 "tool_input": args if isinstance(args, dict) else {"arguments": args},
                 "session_id": self.session, "cwd": self.cwd}
        try:
            out = hook.decide(event, hook.guarded_patterns(), hook.allowed_domains(), source="mcp")
        except Exception:  # noqa: BLE001 - fail open, as the hook does
            return None
        spec = (out or {}).get("hookSpecificOutput") or {}
        decision, reason = spec.get("permissionDecision"), str(spec.get("permissionDecisionReason") or "")
        if decision == "deny":
            self.refused += 1
            return reason or f"{brand.NAME} blocked this tool call."
        if decision == "ask":
            self.refused += 1
            return reason.replace(" " + hook._ALLOW_IF_MEANT, "") + _ASK_TAIL
        return None


class Wrapper:
    """Runs the server and passes messages both ways, answering refused calls itself."""

    def __init__(self, command: Sequence[str], guard: Guard, *, stdin: BinaryIO, stdout: BinaryIO,
                 env: dict[str, str] | None = None, popen: Callable[..., Any] = subprocess.Popen) -> None:
        if not command:
            raise ValueError("give the MCP server's command after --")
        self.command = list(command)
        self.guard = guard
        self.stdin, self.stdout = stdin, stdout
        self.env = env
        self.popen = popen
        self._out_lock = threading.Lock()
        self.proc: Any = None

    def _write(self, data: bytes) -> None:
        with self._out_lock:
            self.stdout.write(data)
            self.stdout.flush()

    def _answer(self, msg: dict[str, Any]) -> None:
        self._write(json.dumps(msg, ensure_ascii=False).encode("utf-8") + b"\n")

    def _to_server(self, data: bytes) -> None:
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass  # the server has gone; its exit ends the wrapper

    def filter(self, line: bytes) -> bytes | None:
        """What to send on to the server for one line from the client (None: nothing), answering refusals."""
        stripped = line.strip()
        if not stripped:
            return None
        try:
            msg = json.loads(stripped)
        except ValueError:
            return line  # not ours to judge: the server answers it
        if isinstance(msg, list):  # a JSON-RPC batch (MCP before 2025-06-18)
            kept = []
            for item in msg:
                call = tool_call(item)
                reason = self.guard.check(call[1], call[2]) if call else None
                if call and reason is not None:
                    self._answer(refusal(call[0], reason))
                else:
                    kept.append(item)
            return (json.dumps(kept, ensure_ascii=False).encode("utf-8") + b"\n") if kept else None
        call = tool_call(msg)
        if call is None:
            return line if line.endswith(b"\n") else line + b"\n"
        reason = self.guard.check(call[1], call[2])
        if reason is not None:
            self._answer(refusal(call[0], reason))
            return None
        return line if line.endswith(b"\n") else line + b"\n"

    def _pump_client(self) -> None:
        try:
            for line in iter(self.stdin.readline, b""):
                data = self.filter(line)
                if data is not None:
                    self._to_server(data)
        finally:
            try:
                self.proc.stdin.close()  # the client is done: let the server finish and exit
            except OSError:
                pass

    def _pump_server(self) -> None:
        for line in iter(self.proc.stdout.readline, b""):
            self._write(line)

    def run(self) -> int:
        command = list(self.command)
        found = shutil.which(command[0])  # npx.cmd and friends on Windows
        if found:
            command[0] = found
        self.proc = self.popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, env=self.env,
                               bufsize=0)
        out = threading.Thread(target=self._pump_server, name="haltdog-mcp-out", daemon=True)
        inp = threading.Thread(target=self._pump_client, name="haltdog-mcp-in", daemon=True)
        out.start()
        inp.start()
        code = self.proc.wait()
        out.join(timeout=2)
        return int(code)


def config_entry(name: str, command: Sequence[str]) -> dict[str, Any]:
    """The ``mcpServers`` entry that starts ``command`` behind Haltdog."""
    return {name: {"command": brand.SLUG, "args": ["wrap", "--mcp", "--name", name, "--", *command]}}


def main(command: Sequence[str], name: str = "", *, print_config: bool = False) -> int:
    command = list(command[1:]) if command[:1] == ["--"] else list(command)
    if not command:
        sys.stderr.write(f"{brand.SLUG} wrap --mcp: give the MCP server's command after --, for example\n"
                         f"  {brand.SLUG} wrap --mcp --name files -- npx -y @modelcontextprotocol/server-filesystem ~/work\n")
        return 2
    if print_config:
        print(json.dumps({"mcpServers": config_entry(name or "server", command)}, indent=2))
        return 0
    wrapper = Wrapper(command, Guard(name), stdin=sys.stdin.buffer, stdout=sys.stdout.buffer)
    try:
        return wrapper.run()
    except FileNotFoundError:
        sys.stderr.write(f"{brand.SLUG} wrap --mcp: could not start {command[0]!r}: is it installed?\n")
        return 127
    except KeyboardInterrupt:
        return 130
    finally:
        if wrapper.guard.refused:
            sys.stderr.write(f"{brand.NAME}: refused {wrapper.guard.refused} tool call(s) to {name or command[0]}.\n")
