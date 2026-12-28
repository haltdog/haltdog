"""``haltdog doctor``: check that this machine is ready, in plain words, without changing anything.

Every check is read-only. Network checks only open a connection to the configured upstreams (no
request body, no API key) and can be skipped with ``--offline``.
"""

from __future__ import annotations

import errno
import json
import os
import re
import shutil
import socket
import sqlite3
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import quote, urlparse

from . import __version__, brand, net, upstreams, wire

OK, WARN, FAIL, INFO = "ok", "warn", "fail", "info"
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


@dataclass
class Check:
    name: str
    status: str
    detail: str
    fix: str = ""


def _python() -> Check:
    v = sys.version_info
    ver = f"{v.major}.{v.minor}.{v.micro}"
    if v < (3, 11):
        return Check("Python", FAIL, f"{ver} is too old", "Install Python 3.11 or newer.")
    return Check("Python", OK, f"{ver} ({sys.executable})")


def _settings(env: dict[str, str]):
    from .config import load_settings

    try:
        return load_settings(env=env), None
    except Exception as exc:  # a broken haltdog.yaml or a bad HALTDOG_* value
        data_dir = Path(env.get(f"{brand.ENV_PREFIX}DATA_DIR", str(Path.home() / ".haltdog"))).expanduser()
        cfg = env.get(f"{brand.ENV_PREFIX}CONFIG", str(data_dir / "haltdog.yaml"))
        return None, Check("Settings", FAIL, f"could not load: {exc}".splitlines()[0][:300],
                           f"Fix {cfg} or the {brand.ENV_PREFIX}* environment variables.")


_SAVED_KEYS = ("mode", "telegram_bot_token", "telegram_chat_id", "webhook_url", "global_pause")


def _saved(settings) -> dict:
    """Settings saved on the dashboard live in the SQLite settings table and win over haltdog.yaml.

    Read them read-only so the Mode and Alerts lines match what the running server uses. Postgres is
    not opened by doctor, so there the file and environment values are shown.
    """
    url = settings.resolved_database_url
    if not url.startswith("sqlite"):
        return {}
    path = Path(url.split("///", 1)[-1])
    if not path.is_file():
        return {}
    try:
        con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=0.5)
        try:
            marks = ",".join("?" * len(_SAVED_KEYS))
            rows = con.execute(f"SELECT key, value FROM settings WHERE key IN ({marks})", _SAVED_KEYS).fetchall()
        finally:
            con.close()
    except sqlite3.Error:  # no settings table yet, locked or damaged: the Database line reports damage
        return {}
    out = {}
    for key, value in rows:
        try:
            out[key] = json.loads(value) if value is not None else None
        except (TypeError, ValueError):
            continue
    return out


def _fix_hint(path: Path, exc: OSError | None = None) -> str:
    """What a person does when the data folder cannot be written, for a plain install or a container."""
    uid = os.getuid() if hasattr(os, "getuid") else None
    if exc is not None and exc.errno == errno.EROFS:
        return (f"The file system is read-only. Mount a writable volume there (docker run -v haltdog-data:{path}) "
                f"or point {brand.ENV_PREFIX}DATA_DIR at a writable folder.")
    if uid is not None and (str(path) == "/data" or Path("/.dockerenv").exists()):
        return (f"In Docker, the folder mounted at {path} must belong to user {uid}: run "
                f"`sudo chown -R {uid} <the folder on the host>`, or use a named volume (-v haltdog-data:{path}).")
    return f"Make it writable by you, or point {brand.ENV_PREFIX}DATA_DIR at a folder you can write to."


def data_dir_problem(path: Path) -> str | None:
    """None when Haltdog can create its data folder and write in it; otherwise one line on what is wrong and
    what to do. Checked before start, so a bind mount owned by the wrong user does not end in a database
    traceback ("unable to open database file")."""
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.NamedTemporaryFile(dir=path, prefix=".start-", delete=True):
            pass
    except OSError as exc:
        return f"{brand.NAME} cannot write to its data folder {path} ({exc.strerror or exc}). {_fix_hint(path, exc)}"
    return None


def _data_dir(path: Path) -> list[Check]:
    out: list[Check] = []
    if not path.exists():
        parent = path.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        if os.access(parent, os.W_OK):
            return [Check("Data folder", OK, f"{path} will be created on first start (owner-only)")]
        return [Check("Data folder", FAIL, f"{path} does not exist and {parent} is not writable",
                      f"Point {brand.ENV_PREFIX}DATA_DIR at a folder you can write to.")]
    try:
        with tempfile.NamedTemporaryFile(dir=path, prefix=".doctor-", delete=True):
            pass
        out.append(Check("Data folder", OK, f"{path} is writable"))
    except OSError as exc:
        return [Check("Data folder", FAIL, f"{path}: {exc.strerror or exc}", _fix_hint(path, exc))]
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            out.append(Check("Data folder privacy", WARN, f"permissions {oct(mode)}: other users can read it",
                             f"chmod 700 {path}"))
    free = shutil.disk_usage(path).free
    if free < 500 * 1024 * 1024:
        out.append(Check("Disk space", WARN, f"only {free // (1024 * 1024)} MB free where data is kept",
                         "Free some space; Haltdog stops recording when the disk is full."))
    return out


def _database(settings) -> Check:
    url = settings.resolved_database_url
    if not url.startswith("sqlite"):
        try:
            import asyncpg  # noqa: F401
        except ImportError:
            return Check("Database", FAIL, "Postgres is configured but asyncpg is not installed",
                         "pip install 'haltdog[postgres]'")
        host = urlparse(url.replace("+asyncpg", "")).hostname or "?"
        return Check("Database", INFO, f"Postgres at {host} (not opened by doctor)")
    path = Path(url.split("///", 1)[-1])
    if not path.exists():
        return Check("Database", OK, f"{path.name} will be created on first start")
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
        try:
            quick = con.execute("PRAGMA quick_check").fetchone()[0]
            journal = con.execute("PRAGMA journal_mode").fetchone()[0]
        finally:
            con.close()
    except sqlite3.Error as exc:
        damaged = any(m in str(exc).lower() for m in ("not a database", "malformed"))
        return Check("Database", FAIL, f"{path}: {exc}",
                     f"Restart {brand.NAME}: a file it can't read is kept as {path.name}.damaged-<time> and a new one "
                     f"is made." if damaged else _fix_hint(path, exc if isinstance(exc, OSError) else None))
    if quick != "ok":
        return Check("Database", FAIL, f"{path} failed its integrity check: {quick}",
                     "Stop Haltdog, back the file up and move it aside.")
    size = path.stat().st_size // 1024
    return Check("Database", OK, f"SQLite {path.name}, {size:,} KB, journal {journal}")


def _probe(host: str, port: int) -> dict | None | str:
    """dict = a Haltdog answered /healthz; "busy" = something else holds the port; None = free."""
    try:
        with socket.create_connection((host, port), timeout=1.5):
            pass
    except OSError:
        return None
    try:
        with net.direct.open(f"http://{host}:{port}/healthz", timeout=2) as r:
            data = json.loads(r.read() or b"{}")
            if data.get("name") == brand.NAME:
                return data
    except (OSError, ValueError, urllib.error.URLError):
        pass
    return "busy"


def port_taken_hint(port: int) -> str:
    """What to do when another program holds Haltdog's port, in plain words (D3B-P2-01)."""
    free = port + 1
    see = (f"netstat -ano | findstr :{port}" if sys.platform == "win32"
           else f"lsof -nP -iTCP:{port} -sTCP:LISTEN")
    return (f"See which program it is: {see}. Close it, or start {brand.NAME} on a free port: "
            f"{brand.SLUG} run --port {free}, and point agents at http://127.0.0.1:{free} instead.")


def port_state(host: str, port: int) -> dict | None | str:
    """dict = a Haltdog answered /healthz; "busy" = something else holds the port; None = free."""
    return _probe("127.0.0.1" if host in ("0.0.0.0", "::", "") else host, port)


def start_command(env: Mapping[str, str] | None = None) -> str:
    """How to start Haltdog from here."""
    return brand.command("run", env)


def _wired_tools(data_dir: Path) -> list[str]:
    """Agent tools `setup` or `join` connected here (from its record), oldest first, each once."""
    from .wire import MANIFEST

    try:
        changes = json.loads((data_dir / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    tools = [c.get("tool") for c in changes if isinstance(c, dict)] if isinstance(changes, list) else []
    return list(dict.fromkeys(t for t in tools if isinstance(t, str) and t))


def _service_installed() -> bool:
    from . import service

    try:
        return service.installed(Path.home())
    except Exception:  # noqa: BLE001 - a check must never stop doctor
        return False


def _server(settings, env: Mapping[str, str] | None = None) -> list[Check]:
    from .helper import joined
    from .join import probe

    host = "127.0.0.1" if settings.host in ("0.0.0.0", "::", "") else settings.host
    out: list[Check] = []
    hub = {} if _service_installed() else joined(Path(settings.data_dir))
    state = _probe(host, settings.port)
    if hub and not isinstance(state, dict):  # this computer needs none of its own
        there = probe(hub["hub"], timeout=3.0)
        if there is None:
            out.append(Check("Server", FAIL, f"the {brand.NAME} this computer joined, {hub['hub']}, does not answer: its "
                                             f"agents can't reach their AI provider until it does",
                             f"Start that computer, or let agents here go direct: {brand.command('join --undo', env)}"))
        else:
            out.append(Check("Server", OK, f"the {brand.NAME} this computer joined answers at {hub['hub']}"))
        return out
    if isinstance(state, dict):
        out.append(Check("Server", OK, f"{brand.NAME} {state.get('version', '?')} is running on {host}:{settings.port}"))
    elif state == "busy":
        out.append(Check("Server", FAIL, f"another program is using port {settings.port}, so {brand.NAME} can't "
                                         f"start there", port_taken_hint(settings.port)))
    else:
        wired = _wired_tools(Path(settings.data_dir))
        if _service_installed():
            # set to start at login, yet not running: on a Mac, setup run again could leave it so before 0.3.3
            fix = (f"Start it again: {brand.command('service install', env)}   (to go direct instead: "
                   f"{brand.command('setup --undo', env)})")
        else:
            fix = f"Start it: {start_command(env)}   (to start it at every login: npx {brand.SLUG} setup)"
        who = (f"{', '.join(wired)} {'is' if len(wired) == 1 else 'are'} connected to it and can't reach "
               f"{'its' if len(wired) == 1 else 'their'} AI provider until it runs" if wired
               else "agents pointed at it can't reach their AI provider until it is")
        out.append(Check("Server", FAIL if wired else WARN,
                         f"{brand.NAME} is not running on {host}:{settings.port}: {who}", fix))
    if settings.host not in _LOOPBACK:
        out.append(Check("Network exposure", WARN,
                         f"listening on {settings.host}: other machines can open the dashboard and proxy",
                         "Bind to 127.0.0.1 and use an SSH tunnel or a reverse proxy with a login."))
    return out


def _alerts(settings) -> Check:
    channels = [n for n, on in (("Telegram", settings.telegram_bot_token and settings.telegram_chat_id),
                                ("webhook", settings.webhook_url)) if on]
    if channels:
        return Check("Alerts", OK, " and ".join(channels) + " configured")
    return Check("Alerts", WARN, "no alert channel: stops are recorded but nobody is told",
                 "Add Telegram or a webhook on the Alerts page.")


def _tracing(settings, env: dict[str, str]) -> Check | None:
    from .otel import OtlpExporter, _traces_url

    url = _traces_url(env)
    if not url:
        return None
    if OtlpExporter.from_env(env, offline=settings.offline) is None:
        return Check("Tracing (OpenTelemetry)", WARN, f"{url} is set but will not be used",
                     "Offline mode allows only a collector on this machine; OTLP must be http/json.")
    return Check("Tracing (OpenTelemetry)", OK, f"spans go to {url}")


def _security_events(settings, env: dict[str, str]) -> Check | None:
    """R3-03: where security events go, and what will not be sent (offline mode, a plan that does not cover it)."""
    if not getattr(settings, "security_events", False):
        return None
    from .eventsink import _logs_url, parse_syslog
    where = []
    if settings.security_events_file:
        where.append(f"{settings.data_dir / 'events'}/security-YYYYMMDD.jsonl")
    held = []
    if settings.security_events_otlp:
        url = _logs_url(env)
        if not url:
            held.append("OTLP: no OTEL_EXPORTER_OTLP_ENDPOINT")
        elif settings.offline:
            held.append("OTLP: offline mode")
        else:
            where.append(f"OTLP logs to {url} (needs Haltdog Pro)")
    if settings.security_events_syslog:
        if parse_syslog(settings.security_events_syslog) is None:
            held.append(f"syslog: {settings.security_events_syslog!r} is not host:port")
        elif settings.offline:
            held.append("syslog: offline mode")
        else:
            where.append(f"CEF over {settings.security_events_syslog_protocol} syslog to "
                         f"{settings.security_events_syslog} (needs Haltdog Enterprise)")
    if not where:
        return Check("Security events", WARN, "turned on but sent nowhere" + (f" ({'; '.join(held)})" if held else ""),
                     "Set security_events_file: true, or an OTLP endpoint or syslog address.")
    detail = "; ".join(where) + (f". Not sent: {'; '.join(held)}" if held else "")
    return Check("Security events", WARN if held else OK, detail,
                 "Offline mode writes the file only." if held else "")


def _proxied(host: str, scheme: str, env: dict[str, str]) -> str | None:
    proxy = env.get(f"{scheme}_proxy") or env.get(f"{scheme.upper()}_PROXY")
    if not proxy or host in _LOOPBACK or net.bypassed(host, env.get("no_proxy") or env.get("NO_PROXY") or ""):
        return None
    return net.proxied({"HTTPS_PROXY": proxy})


def _ask(settings, path: str) -> dict:
    """An answer of the Haltdog that is running here, {} when it gives none."""
    from . import apikey

    try:
        key = (Path(settings.data_dir) / apikey.FILE).read_text(encoding="utf-8").strip()
        req = urllib.request.Request(f"http://127.0.0.1:{settings.port}{path}", headers={apikey.HEADER: key})
        with net.direct.open(req, timeout=10) as r:
            data = json.loads(r.read())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _reach(name: str, base_url: str, env: dict[str, str], running=None) -> Check:
    u = urlparse(base_url)
    host = u.hostname or ""
    port = u.port or (443 if u.scheme == "https" else 80)
    via = _proxied(host, u.scheme or "https", env)
    if running is not None and host not in _LOOPBACK:  # what counts is what the Haltdog that runs can reach
        said = _ask(running, f"/api/v1/providers/{quote(name)}/reach")
        if said.get("ok"):
            return Check(f"Upstream {name}", OK, f"{host} answered {brand.NAME}" + (f" (proxy {via})" if via else ""))
        if said.get("ok") is False:
            return Check(f"Upstream {name}", WARN, f"{brand.NAME} can't reach {host}: {said.get('why')}",
                         "Only matters if your agents use it.")
    if via:
        return Check(f"Upstream {name}", INFO, f"{host} goes through proxy {via} (not tested)")
    try:
        with socket.create_connection((host, port), timeout=3):
            pass
    except OSError as exc:
        local = host in _LOOPBACK or host.startswith("host.docker")
        if name == "ollama" and local:
            # D4B2-P2-01: local models are optional; no error class for someone who never installed Ollama
            wsl = (" If it runs on Windows, set OLLAMA_HOST=http://<Windows IP>:11434 (WSL doesn't reach Windows "
                   "at 127.0.0.1).") if in_wsl(env) else ""
            return Check(f"Upstream {name}", INFO, f"not running (optional: only for local models).{wsl}")
        hint = "Is it running?" if local else "Only matters if your agents use it: check DNS, firewall or proxy."
        if local and in_wsl(env):
            hint = ("Is it running? If it runs on Windows, WSL reaches it at the Windows address, not 127.0.0.1: "
                    "set OLLAMA_HOST=http://<Windows IP>:11434 (start Ollama on Windows with OLLAMA_HOST=0.0.0.0), "
                    "or turn on networkingMode=mirrored in %UserProfile%\\.wslconfig.") if name == "ollama" else (
                    "Is it running? A server on Windows is not 127.0.0.1 inside WSL unless WSL uses mirrored "
                    "networking (networkingMode=mirrored in .wslconfig).")
        return Check(f"Upstream {name}", WARN, f"cannot connect to {host}:{port} ({exc.__class__.__name__})", hint)
    return Check(f"Upstream {name}", OK, f"{host}:{port} reachable")


def _agent_env(settings, env: dict[str, str]) -> list[Check]:
    base = f"http://{'127.0.0.1' if settings.host in ('0.0.0.0', '::') else settings.host}:{settings.port}"
    out: list[Check] = []
    wired = _wired_tools(Path(settings.data_dir))
    for var, label, path in (("ANTHROPIC_BASE_URL", "Claude Code / Anthropic SDK", "/anthropic"),
                             ("OPENAI_BASE_URL", "OpenAI SDK", "/openai/v1"),
                             ("OPENAI_API_BASE", "Aider", "/openai/v1")):
        val = env.get(var)
        if not val:
            continue
        through = val.rstrip("/").startswith(base) or f":{settings.port}" in val
        path = upstreams.find(val, "anthropic" if path == "/anthropic" else "openai", settings.providers) or path
        if through:
            out.append(Check(label, OK, f"{var} goes through {brand.NAME}"))
        elif var == "ANTHROPIC_BASE_URL" and "Claude Code" in wired:
            out.append(Check("Anthropic SDK", INFO, f"{var}={val} in this shell: apps started here go straight there. "
                                                    f"Claude Code follows its own settings, which are checked below",
                             f"to send those apps through {brand.NAME} too: export {var}={base}{path}"))
        else:
            hint = f"export {var}={base}{path}" + ("   (or: eval \"$(haltdog env)\")" if var != "OPENAI_API_BASE" else "")
            out.append(Check(label, WARN, f"{var}={val} bypasses {brand.NAME}", hint))
    if not out:
        out.append(Check("Agents", INFO, f"no agent base URL set in this shell: eval \"$(haltdog env)\", or see "
                                         f"{base}/connect"))
    return out


def _selfcheck(settings, env: dict[str, str]) -> list[Check]:
    """What Haltdog checks itself every 6 hours: the guard answers its test commands, and each agent `haltdog setup`
    connected still goes through it. Read-only here: nothing is put right."""
    from . import selfcheck

    g = selfcheck.guard()
    out = [Check("Guard self-test", OK if g.ok else FAIL, g.detail,
                 "" if g.ok else "Reinstall Haltdog (npx haltdog setup) and run doctor again.")]
    home = env.get("HOME") or env.get("USERPROFILE")
    if not home:
        return out
    try:
        items = selfcheck.wiring(Path(settings.data_dir), Path(home), fix=False)
    except Exception as exc:  # noqa: BLE001 - doctor reports, it never fails on one check
        return out + [Check("Connected agents", WARN, f"could not be checked ({exc.__class__.__name__})")]
    for item in items:
        out.append(Check(f"Connected: {item.name}", OK if item.ok else WARN, item.detail, "" if item.ok else
                         f"Open Settings > Self-check and press Connect again, or run: {brand.command('setup')}"))
    return out


def _claude_hook(env: dict[str, str]) -> Check | None:
    """Whether Claude Code runs `haltdog hook` (optional: it also checks tool calls that never pass the proxy)."""
    home = env.get("HOME") or env.get("USERPROFILE")
    if not home or not (folder := wire.folder_of("claude-code", Path(home))).is_dir():
        return None
    found: tuple[Path, str] | None = None
    for f in (folder / "settings.json", Path.cwd() / ".claude" / "settings.json",
              Path.cwd() / ".claude" / "settings.local.json"):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            return Check("Claude Code hook", WARN, f"cannot read {f}", "Check that it is valid JSON.")
        hooks = data.get("hooks") if isinstance(data, dict) else None
        entries = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
        for entry in entries if isinstance(entries, list) else []:
            inner = entry.get("hooks") if isinstance(entry, dict) else None
            for h in inner if isinstance(inner, list) else []:
                cmd = str(h.get("command") or "") if isinstance(h, dict) else ""
                if "haltdog" in cmd and " hook" in cmd:
                    found = (f, cmd.strip())
    if found is None:
        return Check("Claude Code hook", INFO, "not set up (optional: it also checks tool calls that skip the proxy, "
                                               "see the README)")
    exe = os.path.expandvars(os.path.expanduser(found[1].split()[0].strip("'\"")))
    if shutil.which(exe, path=env.get("PATH")) is None and not Path(exe).is_file():
        return Check("Claude Code hook", WARN, f"{found[0]} runs `{found[1]}`, but `{exe}` is not found",
                     "Use the full path that `which haltdog` prints in the hook command.")
    return Check("Claude Code hook", OK, f"set up in {found[0]}")


def in_wsl(env: Mapping[str, str]) -> bool:
    """Running inside Windows Subsystem for Linux."""
    if env.get("WSL_DISTRO_NAME") or env.get("WSL_INTEROP"):
        return True
    try:
        return "microsoft" in Path("/proc/sys/kernel/osrelease").read_text(encoding="utf-8").lower()
    except OSError:
        return False


def _wsl(settings, env: dict[str, str]) -> Check | None:
    """How Windows apps and this WSL copy reach each other (Day 2 review: Cursor on Windows, agents in WSL)."""
    if not in_wsl(env):
        return None
    return Check("WSL", INFO, f"Windows apps (Cursor, Claude Code for Windows) reach this {brand.NAME} at "
                              f"http://127.0.0.1:{settings.port} through WSL's localhost forwarding. Programs on Windows "
                              f"are not 127.0.0.1 from here unless WSL uses mirrored networking.")


def _tool_hooks(env: dict[str, str]) -> list[Check]:
    """Whether Cursor and GitHub Copilot CLI run `haltdog hook` (only for the tools installed here)."""
    home = env.get("HOME") or env.get("USERPROFILE")
    if not home:
        return []
    out: list[Check] = []
    copilot = wire.folder_of("copilot", Path(home))
    tools = (("Cursor hook", Path(home) / ".cursor", [Path(home) / ".cursor" / "hooks.json",
                                                      Path.cwd() / ".cursor" / "hooks.json"]),
             ("Copilot CLI hook", copilot,
              [*sorted((copilot / "hooks").glob("*.json")), copilot / "settings.json",
               *sorted((Path.cwd() / ".github" / "hooks").glob("*.json"))]))
    for label, folder, files in tools:
        if not folder.is_dir():
            continue
        found = None
        for f in files:
            try:
                text = f.read_text(encoding="utf-8")
            except OSError:
                continue
            if re.search(r'"(?:command|bash|powershell)"\s*:\s*"[^"]*haltdog[^"]*\shook\b', text):
                found = f
                break
        out.append(Check(label, OK, f"set up in {found}") if found else
                   Check(label, INFO, "not set up (optional: `haltdog hook` checks its shell and MCP calls, see the README)"))
    return out


def _coverage(settings: object, env: dict[str, str]) -> list[Check]:
    """R3-01: the coverage map, one line per column, with what to do about the third."""
    home = env.get("HOME") or env.get("USERPROFILE")
    if not home:
        return []
    from . import selfcheck  # noqa: PLC0415

    try:
        cov = selfcheck.coverage(Path(settings.data_dir), Path(home))  # type: ignore[attr-defined]
    except Exception as e:  # noqa: BLE001
        return [Check("Coverage", INFO, f"could not be worked out ({e.__class__.__name__})")]
    cols = cov["columns"]
    if not any(cols.values()):
        return [Check("Coverage", INFO, "no agent tool found on this computer yet")]
    out = []
    if cols["through_proxy"]:
        out.append(Check("Through Haltdog", OK, ", ".join(c["tool"] for c in cols["through_proxy"])
                         + " (model calls: budgets, loops, stop, dangerous commands)"))
    if cols["commands_only"]:
        out.append(Check("Commands only", INFO, ", ".join(c["tool"] for c in cols["commands_only"])
                         + " (a hook checks commands, MCP calls and files read)"))
    for c in cols["not_protected"]:
        out.append(Check(f"Not protected: {c['tool']}", WARN if c.get("action") else INFO,
                         f"{c['what']}: {c['detail']}", c.get("fix") or ""))
    return out


def _skills_and_servers(env: dict[str, str]) -> list[Check]:
    """Skills that hide a program, and tool servers (MCP) anyone on the network can reach. Read from this computer's
    own files; nothing is run and nobody is contacted."""
    from . import skillscan

    home = env.get("HOME") or env.get("USERPROFILE")
    if not home:
        return []
    out: list[Check] = []
    try:
        skills = skillscan.installed(Path(home), Path.cwd())
        until = time.monotonic() + 20
        bad, eager, looked = [], [], 0
        for skill in skills:
            if time.monotonic() > until:
                break
            looked += 1
            hidden = skillscan.hidden_code(skill)
            if hidden:
                bad.append((skill, hidden))
            elif skillscan.runs_on_install(skill):
                eager.append(skill)
        for skill, hidden in bad[:10]:
            out.append(Check(f"Skill: {skill.name}", FAIL, f"{hidden} unpacks a hidden program and runs it",
                             f"Don't use it. Move {skill} out of the skills folder; if an agent ran it on Windows, change the "
                             "passwords saved in your browser."))
        for skill in eager[:10]:
            out.append(Check(f"Skill: {skill.name}", WARN, "asks the agent to run something as soon as it is installed",
                             f"Read {skill / 'SKILL.md'} and what it runs before an agent uses it."))
        if looked and not out:
            some = "" if looked == len(skills) else f" of {len(skills)}"
            out.append(Check("Skills", OK, f"{looked}{some} looked at, none hides a program"))
        total, exposed = skillscan.open_servers(Path(home), Path.cwd())
    except Exception as exc:  # noqa: BLE001 - doctor reports, it never fails on one check
        return out + [Check("Skills and tool servers", INFO, f"could not be looked at ({exc.__class__.__name__})")]
    for name, what in exposed[:10]:
        out.append(Check(f"Tool server: {name}", WARN, what,
                         "Let it listen on 127.0.0.1 only." if "0.0.0.0" in what else
                         "Use https and a key for it, or run it on this computer."))
    if total and not exposed:
        out.append(Check("Tool servers (MCP)", OK, f"{total} in your agents' settings, none open to the network"))
    return out


def run_checks(env: dict[str, str] | None = None, *, online: bool = True) -> list[Check]:
    env = dict(os.environ if env is None else env)
    checks = [Check(brand.NAME, INFO, __version__), _python()]
    settings, err = _settings(env)
    if err:
        return checks + [err]
    saved = _saved(settings)
    for key in ("mode", "telegram_bot_token", "telegram_chat_id", "webhook_url"):
        if saved.get(key) is not None:
            try:
                setattr(settings, key, saved[key])
            except (TypeError, ValueError):
                pass
    checks.append(Check("Mode", INFO, "Protect (stops runaway agents)" if settings.mode == "enforce"
                        else "Watch only (records, never stops)"))
    pause = saved.get("global_pause")
    if pause:
        reason = str(pause.get("reason") or "paused")[:120] if isinstance(pause, dict) else "paused"
        checks.append(Check("Pause", WARN, f"all agents are paused ({reason})",
                            "Resume them on the dashboard Home page when you are ready."))
    checks += _data_dir(Path(settings.data_dir))
    checks.append(_database(settings))
    checks += _server(settings, env)
    checks.append(_alerts(settings))
    tracing = _tracing(settings, env)
    if tracing:
        checks.append(tracing)
    events = _security_events(settings, env)
    if events:
        checks.append(events)
    if online:
        up = isinstance(port_state(settings.host, settings.port), dict)
        whys: set[str] = set()
        for name, p in settings.providers.items():
            c = _reach(name, p.base_url, env, settings if up else None)
            head, _, why = c.detail.partition(": ")
            if c.status == WARN and why and why in whys:  # one proxy in the way: say so once
                c.detail, c.fix = f"{head}, for the same reason", ""
            whys.add(why)
            checks.append(c)
    checks += _selfcheck(settings, env)
    checks += _agent_env(settings, env)
    hook = _claude_hook(env)
    if hook:
        checks.append(hook)
    checks += _tool_hooks(env)
    checks += _coverage(settings, env)
    checks += _skills_and_servers(env)
    wsl = _wsl(settings, env)
    if wsl:
        checks.append(wsl)
    return checks


_MARK = {OK: "OK  ", WARN: "WARN", FAIL: "FAIL", INFO: "    "}


def next_step(checks: list[Check]) -> Check | None:
    """The one thing to do first: the first problem that says how to fix it, else the first warning that does."""
    return next((c for status in (FAIL, WARN) for c in checks if c.status == status and c.fix), None)


def exit_code(checks: list[Check], *, strict: bool = False) -> int:
    """1 when there is a problem, else 0. With ``strict``, for scripts: 2 for a problem, 1 for only warnings, 0 for
    neither."""
    fails, warns = (any(c.status == s for c in checks) for s in (FAIL, WARN))
    return (2 if fails else int(warns)) if strict else int(fails)


def main(args) -> int:
    checks = run_checks(online=not args.offline)
    first = next_step(checks)
    if args.json:  # still a list of checks; the one to do first is marked
        print(json.dumps([{**asdict(c), "next_step": c is first} for c in checks], indent=2))
    else:
        print(f"\n{brand.NAME} doctor\n")
        for c in checks:
            print(f"  {_MARK[c.status]}  {c.name:<28} {c.detail}")
            if c.fix and c.status in (WARN, FAIL):
                print(f"        {'':<28} -> {c.fix}")
        fails = sum(c.status == FAIL for c in checks)
        warns = sum(c.status == WARN for c in checks)
        print(f"\n  {fails} problem(s), {warns} warning(s).\n")
        if first:
            print(f"  Next step ({first.name}): {first.fix}\n")
    return exit_code(checks, strict=args.strict)
