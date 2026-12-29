"""Command line: ``haltdog run`` starts everything, and sets this computer up the first time; ``haltdog setup`` makes it start at login and points this
computer's agents at it; ``haltdog join`` does the same on another computer, using the Haltdog it finds on the
network; ``haltdog demo`` plays the demo in the terminal; ``haltdog doctor`` checks the machine is ready;
``haltdog env`` points a shell's agents at it."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import tempfile
import textwrap
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from . import __version__, brand, net


def _first_time(args: argparse.Namespace) -> bool:
    """Somebody starts Haltdog on this computer for the first time, plainly (`npx haltdog`), and sits in front of it:
    then it sets everything up by itself. Not for a copy with settings of its own, a second one, a script, a
    container, or a computer where setup has run before (whoever undid it doesn't get it back this way)."""
    if args.no_setup or args.host or args.port or args.shadow or args.service or not _at_the_screen():
        return False
    ours = ("NPX", "PYTHON", "NO_COLOR")  # said to the launcher, not to Haltdog
    if any(k.startswith(brand.ENV_PREFIX) and not k.removeprefix(brand.ENV_PREFIX).startswith(ours) for k in os.environ):
        return False
    from . import helper, service, wire
    from .config import load_settings
    from .doctor import port_state

    if Path("/.dockerenv").exists() or wire.temporary_install():
        return False
    try:
        settings = load_settings()
    except Exception:  # noqa: BLE001 - _run says what is wrong with them
        return False
    data = Path(settings.data_dir)
    if helper.joined(data):  # its agents go through another computer's Haltdog: only a plain `setup` ends that
        return False
    return (settings.auto_connect and not settings.config_problem and not (data / "haltdog.db").exists()
            and not (data / wire.MANIFEST).exists() and port_state(settings.host, settings.port) is None
            and not service.installed(Path.home()))


def _first_run(args: argparse.Namespace) -> bool:
    """Set this computer up without a question: start at login, connect the agents, open the dashboard. False when it
    could not start by itself here: nothing was changed then, and it runs in this window instead."""
    from . import service

    print(f"\n  First start on this computer: {brand.NAME} sets itself up (nothing for you to do; to only run it in "
          f"this window: {brand.command('run --no-setup')}).", flush=True)
    try:
        _setup(argparse.Namespace(undo=False, no_service=False, no_agents=False, no_open=False, lan=args.lan))
    except (SystemExit, OSError) as exc:
        service.uninstall(Path.home())  # so that two copies don't fight over the port
        why = f" ({exc})" if isinstance(exc, OSError) else ""
        print(f"  It could not start by itself{why}, so it runs in this window, and no agent's settings were changed.")
        return False
    return True


def _run(args: argparse.Namespace) -> None:
    import yaml

    from .app import create_app
    from .config import load_settings, load_settings_for_service
    from .server import serve

    overrides = {}
    if getattr(args, "lan", False):
        overrides["lan"] = True
        overrides["host"] = "0.0.0.0"
    if args.host:
        overrides["host"] = args.host
    if args.port:
        overrides["port"] = args.port
    if args.shadow:
        overrides["mode"] = "shadow"
    # started by launchd or systemd (they set the variable) or by Windows' logon task (--service)
    service = os.environ.get(f"{brand.ENV_PREFIX}SERVICE") == "1" or getattr(args, "service", False)
    try:
        settings = (load_settings_for_service if service else load_settings)(**overrides)
    except (ValueError, yaml.YAMLError) as exc:
        sys.exit(f"{brand.NAME}: check haltdog.yaml and HALTDOG_* settings: {exc}")
    if settings.config_problem:
        print(f"{brand.NAME}: {settings.config_problem}", file=sys.stderr)
    if service:
        net.load(settings.data_dir)  # the proxy of the terminal setup ran in; nothing started at login has it
    from .doctor import data_dir_problem, port_state, port_taken_hint
    problem = data_dir_problem(settings.data_dir)
    if problem:
        sys.exit(problem)
    state = port_state(settings.host, settings.port)  # D3B-P2-01: say it plainly instead of a bind error
    end = time.monotonic() + (12.0 if service else 0.0)  # restarted: the copy before this one may still be stopping
    while state is not None and time.monotonic() < end:
        time.sleep(0.5)
        state = port_state(settings.host, settings.port)
    if isinstance(state, dict):
        sys.exit(f"{brand.NAME} {state.get('version', '')} is already running on port {settings.port}: open "
                 f"http://127.0.0.1:{settings.port}/ . To run a second one, add --port {settings.port + 1}.")
    if state == "busy":
        sys.exit(f"{brand.NAME} can't start: another program is using port {settings.port}. "
                 f"{port_taken_hint(settings.port)}")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per proxied request is noise
    here = "127.0.0.1" if settings.host in ("0.0.0.0", "::") else settings.host
    print(f"\n  {brand.NAME} {__version__}  ·  {brand.TAGLINE}")
    print(f"  Dashboard:  http://{here}:{settings.port}/")
    print(f"  Proxy:      http://{here}:{settings.port}/anthropic  ·  /openai/v1  ·  /gemini  ·  /deepseek")
    if settings.lan:
        from .lan import LanAccess, lan_addresses
        addrs = "  ·  ".join(f"http://{ip}:{settings.port}" for ip in lan_addresses()) or "(no network found)"
        print(f"  Network:    {addrs}")
        print(f"              on another computer: npx {brand.SLUG} join   ·   "
              f"dashboard password: {LanAccess(settings.data_dir).password}")
    print(f"  Data:       {settings.data_dir}  ({'Postgres' if settings.database_url.startswith('postgres') else 'SQLite'})")
    print(f"  Mode:       {'Protect' if settings.mode == 'enforce' else 'Watch only (records, never stops)'}\n")
    if not serve(create_app(settings), settings.host, settings.port):
        sys.exit(3)  # uvicorn has said why


def _demo(args: argparse.Namespace) -> None:
    """Play a scenario in the terminal; no server, no API key, nothing written outside a temp dir."""
    import asyncio  # here, not at the top: `haltdog hook` runs on every tool call and must start fast

    from .app import create_app
    from .config import load_settings

    red, green, dim, bold, reset = "\033[31m", "\033[32m", "\033[2m", "\033[1m", "\033[0m"
    if not sys.stdout.isatty():
        red = green = dim = bold = reset = ""

    async def main() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = load_settings(env={}, data_dir=Path(tmp), demo=True, telegram_poll=False)
            app = create_app(settings)
            async with app.router.lifespan_context(app):
                demo = app.state.demo
                done = asyncio.Event()
                q = app.state.wd.subscribe()
                demo.start(args.scenario, seconds=args.seconds, step_delay=0.4)
                print(f"\n{bold}{brand.NAME} demo · {args.scenario}{reset}  {dim}(simulated agent, time-lapse ×60, no API key){reset}\n")
                while not done.is_set():
                    ev = await q.get()
                    if ev.get("type") != "demo":
                        continue
                    side = ev.get("side")
                    kind = ev.get("kind")
                    if kind == "step":
                        tag = f"{red}UNPROTECTED{reset}" if side == "left" else f"{green}WITH {brand.NAME.upper()}{reset}"
                        print(f"  {tag:<28} step {ev['step']:>3}  ${ev['cost']:>8,.2f}  {dim}{ev.get('tool') or ev.get('text')}{reset}")
                    elif kind in ("killed", "blocked") and side == "right":
                        what = re.split(r" (?:A person|Do not|It costs)\b", ev["text"])[0]  # the rest is for the agent
                        lines = textwrap.wrap(what, 88, break_long_words=False, break_on_hyphens=False)
                        print(f"\n  {red}{bold}■ STOPPED by {brand.NAME}{reset}")
                        print("".join(f"    {line}\n" for line in lines))
                    elif kind == "danger_ran":
                        print(f"\n  {red}{bold}💥 {ev['text']}{reset}\n")
                    elif kind == "summary":
                        left, right = ev["left"], ev["right"]
                        print(f"\n{bold}Result{reset}")
                        stopped = right.get("outcome") in ("killed", "blocked")
                        danger = ev["scenario"] == "danger"
                        print(f"  Without {brand.NAME}: ${left['cost']:,.2f} in {left['sim_minutes']:.0f} simulated min"
                              + (", home directory deleted" if danger else
                                 f" → ${left['overnight']:,.0f} over an 8-hour night" if stopped else ", finished"))
                        print(f"  With {brand.NAME}:    ${right['cost']:,.2f}, "
                              + (f"stopped by {right.get('rule_id')} in {right.get('kill_ms') or 0:.2f} ms" if stopped
                                 else "finished, nothing to stop"))
                        saved = max(0.0, left["cost"] - right["cost"])
                        if stopped:
                            print("  The home directory survived.\n" if danger else
                                  f"  ${saved:,.2f} saved in this simulation\n")
                        else:
                            print()
                        done.set()

    asyncio.run(main())


def _never_crash_on_output() -> None:
    """Print ``?`` for characters the terminal cannot show instead of crashing.

    Windows consoles and redirected output often use a legacy code page (cp1252, cp936 ...) that has
    no box-drawing characters or arrows, and ``print`` would raise UnicodeEncodeError.
    """
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "").replace("_", "")
        if encoding in {"utf8", "utf8sig"}:
            continue
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


ENV_ROUTES = {"ANTHROPIC_BASE_URL": "/anthropic", "OPENAI_BASE_URL": "/openai/v1"}


_NAME_OK = re.compile(r"[^A-Za-z0-9 _.@/+-]")


def project_here(start: Path | None = None) -> dict[str, str]:
    """Project (and optional agent name) for the current folder: ``.haltdog.json`` in it or a parent
    folder (``{"project": "...", "agent": "..."}``), else the repository name of its git ``origin``."""
    import configparser
    import json

    here = (start or Path.cwd()).resolve()
    for folder in (here, *here.parents):
        f = folder / ".haltdog.json"
        if f.is_file():
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                data = {}
            out = {k: _NAME_OK.sub("", str(data[k]))[:64].strip() for k in ("project", "agent") if data.get(k)}
            return {k: v for k, v in out.items() if v}
        git = folder / ".git" / "config"
        if git.is_file():
            cp = configparser.ConfigParser(strict=False, interpolation=None)
            try:
                cp.read(git, encoding="utf-8")
                url = cp.get('remote "origin"', "url", fallback="")
            except (OSError, configparser.Error):
                url = ""
            name = re.split(r"[/:]", url.rstrip("/"))[-1].removesuffix(".git") if url else folder.name
            name = _NAME_OK.sub("", name)[:64].strip()
            return {"project": name} if name else {}
    return {}


def _header_lines(existing: str, ours: dict[str, str]) -> str:
    keep = [ln for ln in existing.splitlines() if ln.strip() and not ln.lower().startswith(brand.HEADER_PREFIX)]
    return "\n".join(keep + [f"{brand.HEADER_PREFIX}{k}: {v}" for k, v in ours.items()])


def env_lines(base: str, shell: str, *, fail_open: bool, project: dict[str, str] | None = None,
              existing_headers: str = "", small: str = "") -> list[str]:
    """Shell lines that point agents at Haltdog, or (fail-open, proxy down) clear them so agents go direct.
    ``project`` adds Claude Code's ANTHROPIC_CUSTOM_HEADERS so its calls carry the project (and agent) name, ``small``
    names the model of its small background work (wire.SMALL_CLAUDE)."""
    from . import wire
    from .failopen import healthy

    base = base.rstrip("/").replace("//0.0.0.0:", "//127.0.0.1:").replace("//[::]:", "//127.0.0.1:")
    up = not fail_open or healthy(base)  # an open port held by a hung Haltdog doesn't count (D3-P1-10)
    out = []
    if project or brand.HEADER_PREFIX in existing_headers.lower():
        headers = _header_lines(existing_headers, project if up and project else {})
        if shell == "cmd":
            headers = headers.splitlines()[-1] if headers else ""  # cmd cannot hold a newline
        if shell == "powershell":
            ps = headers.replace("`", "``").replace('"', '`"').replace("$", "`$").replace("\n", "`n")
            out.append(f'$env:ANTHROPIC_CUSTOM_HEADERS = "{ps}"' if headers
                       else "Remove-Item Env:ANTHROPIC_CUSTOM_HEADERS -ErrorAction SilentlyContinue")
        elif shell == "cmd":
            out.append(f'set "ANTHROPIC_CUSTOM_HEADERS={headers}"')
        else:
            sh = headers.replace("'", "'\\''")
            out.append(f"export ANTHROPIC_CUSTOM_HEADERS='{sh}'" if headers else "unset ANTHROPIC_CUSTOM_HEADERS")
    no_proxy = net.no_proxy_for(base, os.environ) if up else None  # a company's proxy can't reach this computer
    if no_proxy:
        for var in ("NO_PROXY", *(["no_proxy"] if os.environ.get("no_proxy") and shell == "sh" else [])):
            out.append(f"$env:{var} = '{no_proxy}'" if shell == "powershell" else f'set "{var}={no_proxy}"'
                       if shell == "cmd" else f"export {var}='{no_proxy}'")
    if small and up:
        out.append({"powershell": f'$env:{wire.SMALL_VAR} = "{small}"', "cmd": f"set {wire.SMALL_VAR}={small}"}.get(
            shell, f"export {wire.SMALL_VAR}={small}"))
    for var, route in ENV_ROUTES.items():
        if shell == "powershell":
            out.append(f'$env:{var} = "{base}{route}"' if up else f"Remove-Item Env:{var} -ErrorAction SilentlyContinue")
        elif shell == "cmd":
            out.append(f"set {var}={base}{route}" if up else f"set {var}=")
        else:
            out.append(f"export {var}={base}{route}" if up else f"unset {var}")
    if not up:
        print(f"{brand.SLUG}: not reachable at {base}; agents will go direct (nothing is watched)", file=sys.stderr)
    return out


def _unlock_link(settings: Any) -> str:
    """A one-time address that opens the dashboard unlocked for changes, made with the key in the data folder."""
    from . import apikey

    key = (Path(settings.data_dir) / apikey.FILE).read_text(encoding="utf-8").strip()
    req = urllib.request.Request(f"{settings.dashboard_url.rstrip('/')}/api/v1/unlock-link", data=b"{}", method="POST",
                                 headers={apikey.HEADER: key, "content-type": "application/json"})
    with net.direct.open(req, timeout=5) as resp:  # our own address, never by way of a proxy
        return json.loads(resp.read())["url"]


def _at_the_screen() -> bool:
    """Someone typed this at the computer itself, where a browser can open: not a script, not over SSH."""
    if not (sys.stdin and sys.stdin.isatty() and sys.stdout.isatty()) or os.environ.get("SSH_CONNECTION"):
        return False
    return sys.platform in ("darwin", "win32") or bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _open(args: argparse.Namespace) -> None:
    """Open the dashboard unlocked for changes (D4B1-P0-01): a one-time link, made with the key in the data folder,
    goes straight to the browser and is not printed (unless --print), so nothing else here sees it."""
    import webbrowser

    from . import apikey
    from .config import load_settings

    settings = load_settings()
    if not os.access(Path(settings.data_dir) / apikey.FILE, os.R_OK):
        print(f"Could not read {apikey.FILE} in {settings.data_dir}. Is {brand.NAME} set up on this computer?",
              file=sys.stderr)
        sys.exit(1)
    url = settings.dashboard_url.rstrip("/")
    try:
        link = _unlock_link(settings)
    except (OSError, ValueError, KeyError) as e:
        print(f"{brand.NAME} is not answering at {url} ({e}). Start it with `{brand.SLUG} run`.", file=sys.stderr)
        sys.exit(1)
    if args.print or not webbrowser.open(link):
        print(link)
        print("Open this link in a browser on this computer within 10 minutes. It works once.", file=sys.stderr)
        return
    print(f"Opened the {brand.NAME} dashboard. This browser can make changes for 30 days.")


def _env(args: argparse.Namespace) -> None:
    from .config import load_settings

    shell = args.shell or ("powershell" if os.name == "nt" else "sh")
    project = {} if args.no_project else project_here()
    if args.project:
        project["project"] = _NAME_OK.sub("", args.project)[:64].strip()
    from . import wire

    settings = load_settings()
    small = {}
    if not args.url:  # another computer's Haltdog may send Claude's calls somewhere else than to Anthropic
        w = wire.Wiring(Path.home(), settings.data_dir, settings.dashboard_url, providers=dict(settings.providers))
        small = w.small_model({**os.environ, "ANTHROPIC_BASE_URL": w.url("/anthropic")})
    print("\n".join(env_lines(args.url or settings.dashboard_url, shell, fail_open=args.fail_open,
                              project=project, existing_headers=os.environ.get("ANTHROPIC_CUSTOM_HEADERS", ""),
                              small=small.get(wire.SMALL_VAR, ""))))


def _report(title: str, lines: list[str]) -> None:
    print(f"\n  {title}")
    for line in lines:
        print(f"  · {line}")
    print()


_TEMPORARY_NOTE = (f"This copy of {brand.NAME} may be cleared later; for hooks that last, install it: "
                   f"`uv tool install {brand.SLUG}` or `pipx install {brand.SLUG}` (npx does this by itself).")


def _boot(base: str) -> str | None:
    """Which Haltdog answers at ``base`` now: its start id, "" for one too old to say, None when none answers."""
    try:
        with net.direct.open(f"{base}/healthz", timeout=2) as r:
            if r.status != 200:
                return None
            body = json.loads(r.read() or b"{}")
    except (OSError, ValueError):
        return None
    return str(body.get("boot") or "") if isinstance(body, dict) else ""


def _answers(base: str, wait_s: float = 20.0, not_boot: str | None = None) -> bool:
    """Wait for the service that was just started to answer. ``not_boot``: the Haltdog that answered before it was
    restarted, which can still answer for a moment while it stops and must not count as the new one."""
    end = time.monotonic() + wait_s
    while True:
        boot = _boot(base)
        if boot is not None and (not_boot is None or (boot and boot != not_boot)):
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(0.5)


def _cut_off(base: str, settings: Any) -> list[str]:
    """What to say when the Haltdog that just started can't reach a provider the agents here now go through it for."""
    from . import apikey, connections, upstreams
    from .rules.mask import sentence

    names: dict[str, list[str]] = {}
    for tool, url in connections.wired_addresses(Path(settings.data_dir)):
        path = re.sub(r"^/as/[^/]+", "", urlsplit(url).path)
        names.setdefault(path.strip("/").split("/")[0], []).append(tool)
    try:
        key = (Path(settings.data_dir) / apikey.FILE).read_text(encoding="utf-8").strip()
    except OSError:
        return []
    out = []
    providers = {**settings.providers, **upstreams.load(settings.data_dir)}
    for name, tools in names.items():
        req = urllib.request.Request(f"{base}/api/v1/providers/{quote(name)}/reach", headers={apikey.HEADER: key})
        try:
            with net.direct.open(req, timeout=10) as r:
                said = json.loads(r.read())
        except (OSError, ValueError):
            continue
        if said.get("ok") is False:
            host = urlsplit(providers[name].base_url).netloc if name in providers else name
            out.append(f"{brand.NAME} can't reach {host} right now: {sentence(str(said.get('why')))} Until it "
                       f"does, {' and '.join(dict.fromkeys(tools))} can't either. To let them go direct meanwhile: "
                       f"{brand.command('setup --undo')}")
    return out


def _tested(data_dir: Path, home: Path, changes: list[Any], base: str) -> dict[str, str]:
    """A test signal through each agent just connected; one that fails has its settings back when this returns."""
    from . import connections

    if not changes or _boot(base) is None:  # nothing answers yet (--no-service): there is nothing to test against
        return {}
    return connections.take_back_what_fails(Path(data_dir), home, changes)


def _put_back(failed: dict[str, str]) -> list[str]:
    return [f"{tool}: the test failed, so its settings are as they were and it works as before, without "
            f"{brand.NAME}. {why}" for tool, why in failed.items()]


def _setup(args: argparse.Namespace) -> None:
    """This computer: start at login, and every agent installed here goes through Haltdog. Nothing to edit."""
    from . import helper, service, wire
    from .config import load_settings, own_data_dir

    settings = load_settings()
    home = Path.home()
    own_data_dir(settings.data_dir)
    if helper.joined(settings.data_dir) and not args.no_agents:  # from now on this computer has a Haltdog of its own
        if service.installed(home, helper=True):
            service.uninstall(home, helper=True)
        helper.leave(settings.data_dir)
    if args.undo:
        lines = [service.uninstall(home)] + (wire.undo(settings.data_dir) or ["no agent settings to put back"])
        _report(f"{brand.NAME} is off for this computer's agents.", lines)
        return
    first = not (settings.data_dir / wire.MANIFEST).exists()
    lines = [_TEMPORARY_NOTE] if wire.temporary_install() else []
    base = f"http://127.0.0.1:{settings.port}"
    up = True
    if not args.no_service:
        before = _boot(base)  # a Haltdog already running here: setup run again, or an upgrade
        net.save(settings.data_dir)
        said = service.install(home, settings.data_dir, ["--lan"] if args.lan else [])
        lines.append(said)
        if net.proxied(os.environ):
            lines.append(f"Goes out through the proxy {net.proxied(os.environ)}, as this terminal does.")
        started = said.startswith("Starts")
        # not started (no systemd, say): one that was started by hand will do
        up = _answers(base, not_boot=before) if started else _answers(base, wait_s=3.0)
        if not up:
            log = settings.data_dir / "haltdog.log"
            lines.append(f"{brand.NAME} did not answer at {base} yet, so no agent was changed (they would lose "
                         f"their models)." + (f" Its log: {log}." if log.exists() else f" Its log: `journalctl --user "
                         f"-u {brand.SLUG}`." if started and sys.platform == "linux" else "")
                         + (" Run setup again once it runs." if started else ""))
            if started and before is not None:
                lines.append(f"Another {brand.NAME} was already answering there. If you started it yourself "
                             f"(`{brand.SLUG} run`), stop it, then run setup again.")
            if not started:
                lines.append(f"Then, while it runs, connect the agents from another terminal: {brand.command('setup')}")
            _report(f"{brand.NAME} is not running yet, so this computer is not set up.", lines)
            sys.exit(1)
    if not args.no_agents and up:
        w = wire.Wiring(home, settings.data_dir, base, providers=dict(settings.providers))
        changes = w.run()
        failed = _tested(settings.data_dir, home, changes, base)
        lines += [f"{c.tool}: {c.what}" for c in changes if c.tool not in failed] + _put_back(failed) + w.notes + w.tips
        if not changes and not w.notes:
            lines.append("No agent settings needed changing (already set up, or no known agent installed yet).")
        # R3-01: say plainly what a hook-only tool leaves out, so nobody thinks Cursor's chat has a budget
        if "Cursor" not in failed and wire.folder_of("cursor", home).is_dir():
            lines.append("Cursor: its commands, MCP calls and the files it reads are checked. Its own chat and "
                         "Composer model traffic goes from Cursor's servers, not through Haltdog, so budgets and "
                         "loop stops don't cover it. `haltdog doctor` shows the full coverage map.")
        if up and not (settings.data_dir / wire.AUTO_FILE).exists():  # from now on by itself, also for other tools
            settings.data_dir.mkdir(parents=True, exist_ok=True)
            (settings.data_dir / wire.AUTO_FILE).write_text("[]\n", encoding="utf-8")
        lines += _cut_off(base, settings)
    if args.no_service and _boot(base) is None:
        up = False
        lines.insert(0, f"Not running yet, and it won't start at login (--no-service). Start it now and keep it "
                        f"running: {brand.command('run')}" + ("" if args.no_agents else ". Until then the agents "
                        "connected to it can't reach their models."))
    if args.lan:
        from .lan import LanAccess, lan_addresses
        addrs = ", ".join(f"http://{ip}:{settings.port}" for ip in lan_addresses())
        lines.append(f"Other computers can use it at {addrs or 'this computer'}: on each, run `npx {brand.SLUG} join`.")
        lines.append(f"Dashboard password for other computers: {LanAccess(settings.data_dir).password}")
    lines.append(f"See your agents: {brand.command('open')}   ·   undo all: {brand.command('setup --undo')}")
    _report(f"{brand.NAME} is set up on this computer.", lines)
    if first and up and not args.no_open and _at_the_screen():  # the page only opens while it runs
        import contextlib
        import webbrowser

        with contextlib.suppress(OSError, ValueError, KeyError):  # setup is done either way
            if webbrowser.open(_unlock_link(settings)):
                print(f"  Opening the {brand.NAME} dashboard in your browser.\n")


def _none_found(platform: str) -> str:
    mac = ("\n  On a Mac, the first search may need your OK: if it asked to find devices on your local network, "
           "allow it (System Settings > Privacy & Security > Local Network) and run this again."
           if platform == "darwin" else "")
    return (f"  No {brand.NAME} found on this network. On the computer that runs it, start it with "
            f"`{brand.SLUG} setup --lan` (or `{brand.SLUG} run --lan`), then run this again. Or give its "
            f"address: `{brand.SLUG} join 192.168.1.20` (shown on that computer in Settings > Other computers).{mac}")


def _join(args: argparse.Namespace) -> None:
    """Another computer: find the Haltdog on the network and send this computer's agents through it."""
    from . import helper, join, selfcheck, service, wire
    from .config import load_settings, own_data_dir

    settings = load_settings()
    own_data_dir(settings.data_dir)  # copies of the agents' settings go there, with their keys
    if args.undo:
        lines = []
        if service.installed(Path.home(), helper=True):
            service.uninstall(Path.home(), helper=True)
            lines.append("The helper that stayed here is gone: it no longer starts when you log in.")
        helper.leave(settings.data_dir)
        _report("This computer's agents go direct again.", lines + (wire.undo(settings.data_dir) or ["nothing to put back"]))
        return
    own = any(urlsplit(b).hostname in ("127.0.0.1", "localhost")
              for r in selfcheck._manifest(settings.data_dir).values() for b in r["bases"])  # noqa: SLF001
    if service.installed(Path.home()) or own and not helper.joined(settings.data_dir):
        # moved over without a word, they would lose its budgets and pauses, and an undo would leave them with neither
        sys.exit(f"  This computer has a {brand.NAME} of its own, and its agents go through that one. Nothing was changed. "
                 f"To send them to the other computer's instead, run `{brand.command('setup --undo')}` here first, then "
                 f"join again.")
    url = (args.url or "").rstrip("/")
    if url and "://" not in url:
        url = f"http://{url}" + ("" if ":" in url else ":8787")
    if not url:
        print(f"  Looking for {brand.NAME} on your network…", flush=True)
        found = join.find(args.port)
        if not found:
            sys.exit(_none_found(sys.platform))
        url, info = found[0]
        if len(found) > 1:
            print(f"  Found {len(found)}; using {info.get('name')} at {url} (choose another: {brand.SLUG} join URL)")
    elif join.probe(url) is None:
        sys.exit(f"  {url} is not a {brand.NAME} that this computer can reach.")
    home = Path.home()
    tools = wire.detect(home)
    name = join.machine_name()
    if wire.temporary_install():
        print(f"  {_TEMPORARY_NOTE}")
    invite = getattr(args, "invite", "") or ""
    password = invite or getattr(args, "password", "") or os.environ.get(f"{brand.ENV_PREFIX}LAN_PASSWORD", "")
    try:
        reply = join.register(url, name, tools, password=password)
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            sys.exit(f"  {url} said no ({exc.code}).")
        if invite:  # R2-05: the hub says why the code did not work (withdrawn, expired, every place taken)
            try:
                why = json.loads(exc.read().decode("utf-8", "replace")).get("detail") or ""
            except (OSError, ValueError, AttributeError):
                why = ""
            sys.exit(f"  {why or 'That invite code did not work.'} Ask whoever sent it for a new one.")
        if password or not sys.stdin.isatty():  # D3-P1-09: the hub asks for its LAN password
            sys.exit(f"  {url} needs its password: it is shown on that computer in Settings > Other computers. "
                     f"Run `{brand.SLUG} join {url} --password xxxx-xxxx-xxxx`.")
        import getpass
        password = getpass.getpass("  Password shown on that computer in Settings > Other computers: ")
        try:
            reply = join.register(url, name, tools, password=password)
        except urllib.error.HTTPError:
            sys.exit("  That password did not work. Check it in Settings > Other computers on that computer.")
        except (OSError, ValueError) as exc2:
            sys.exit(f"  {url} did not answer ({exc2}).")
    except (OSError, ValueError) as exc:
        sys.exit(f"  {url} did not answer ({exc}).")
    w = wire.Wiring(home, settings.data_dir, url, machine=name)
    changes = w.run(tools)
    failed = _tested(settings.data_dir, home, changes, url)
    lines = [f"{c.tool}: {c.what}" for c in changes if c.tool not in failed] + _put_back(failed) + w.notes + w.tips
    helper.remember(settings.data_dir, url, name, str(reply.get("key") or ""))
    stays = False
    if not args.no_service and not wire.temporary_install():
        extra = [] if settings.data_dir == load_settings(env={}).data_dir else ["--data-dir", str(settings.data_dir)]
        said = service.install(home, settings.data_dir, extra, helper=True)
        stays = said.startswith("Starts")
        lines.append("From now on this works by itself: every 10 minutes a small helper here connects agents installed "
                     "since and tells that computer how many run here (names and numbers only)." if stays else
                     f"The helper that connects agents installed later could not start by itself. {said}")
    if not tools:
        lines.append("No agent found here yet." + ("" if stays else " Run this again after installing one, or point it "
                     f"at {url}/anthropic or {url}/openai/v1."))
    lines.append(f"Watch them in the agent office: {reply.get('office') or url + '/office'} "
                 f"(on {reply.get('name') or 'that computer'})")
    lines.append(f"While that computer is off or asleep, agents here cannot reach their models. "
                 f"Undo: {brand.command('join --undo')}")
    _report(f"{name} joined {brand.NAME} at {url}.", lines)


def _pro(args: argparse.Namespace) -> None:
    """Haltdog Pro: keep the license key and install Pro next to Haltdog (once)."""
    from . import proinstall
    from .config import load_settings

    settings = load_settings()
    if args.action == "status":
        key = (settings.data_dir / proinstall.KEY_FILE).exists()
        print(f"  Haltdog Pro: {'installed' if proinstall.installed() else 'not installed'}; "
              f"license key {'saved' if key else 'not added yet'}.")
        return
    key = args.key or (input("  License key (shown after checkout): ") if sys.stdin.isatty() else "")
    try:
        said = proinstall.install(key, settings.data_dir)
    except proinstall.ProError as exc:
        sys.exit(f"  {exc}")
    print(f"  {said} Restart {brand.NAME} to turn Pro on (`{brand.SLUG} setup` restarts it at login by itself).")


def _service(args: argparse.Namespace) -> None:
    from . import service
    from .config import load_settings_for_service

    home = Path.home()
    if args.action == "install":
        settings = load_settings_for_service()  # a typo in haltdog.yaml must not stop the way back
        lan = args.lan or service.has_lan(home)  # installing again (doctor's fix) keeps other computers' access
        base = f"http://127.0.0.1:{settings.port}"
        before = _boot(base)
        net.save(settings.data_dir)
        said = service.install(home, settings.data_dir, ["--lan"] if lan else [])
        print(said)
        if said.startswith("Starts"):
            if _answers(base, not_boot=before):
                print(f"{brand.NAME} answers at {base}" + (" (other computers too)." if lan else "."))
            else:
                print(f"{brand.NAME} did not answer at {base} yet. Its log: {settings.data_dir / 'haltdog.log'}"
                      + (f". Another {brand.NAME} was already answering there; if you started it yourself "
                         f"(`{brand.SLUG} run`), stop it." if before is not None else ""))
    elif args.action == "uninstall":
        print(service.uninstall(home))
    else:
        print("installed" if service.installed(home) else "not installed")


def _update(args: argparse.Namespace) -> None:
    """Install the newest released version where Haltdog runs from, restart it, and go back if it does not answer."""
    from . import service, updates, wire
    from .config import load_settings_for_service

    settings = load_settings_for_service()
    if settings.offline:
        sys.exit(f"{brand.NAME} is set to offline, so it does not ask pypi.org for a newer version. Turn offline off "
                 f"for a moment, or install the package by hand.")
    home = Path.home()
    own = service.installed(home)
    python = (service.python(home) if own else service.python(home, helper=True)) or sys.executable
    current = updates.version_of(python) or __version__
    try:
        version = updates.latest()
        if not updates.newer(version, current):
            print(f"{brand.NAME} {current} is the newest version.")
            return
        print(f"{brand.NAME} {version} is out (you have {current}). What changed: {updates.NOTES.format(version=version)}")
        hand = updates.by_hand(version, container=os.environ.get(f"{brand.ENV_PREFIX}IN_CONTAINER") == "1",
                               source=updates.from_source(python), temporary=not own and wire.temporary_install())
        if hand or args.check:
            print(hand or f"To update: {brand.command('update')}")
            return
        print("Installing it...")
        updates.install(version, python=python, current=current)
    except updates.UpdateError as exc:
        sys.exit(str(exc))
    if service.installed(home, helper=True):
        service.restart(home, helper=True)
    if not own:
        print(f"{brand.NAME} {version} is installed. If `{brand.SLUG} run` is open somewhere, stop it and start it again.")
        return
    base = f"http://127.0.0.1:{settings.port}"
    before = _boot(base)
    if service.restart(home) and _answers(base, wait_s=40.0, not_boot=before):
        print(f"{brand.NAME} {version} is running at {base}.")
        return
    log = settings.data_dir / "haltdog.log"
    if updates.put_back(current, python=python) and service.restart(home) and _answers(base, wait_s=40.0):
        sys.exit(f"{brand.NAME} {version} did not answer at {base} after the update, so {current} was put back and is "
                 f"running. The log says why: {log}")
    sys.exit(f"{brand.NAME} does not answer at {base} after the update. Its log: {log}. Start it again with "
             f"`{brand.command('service install')}`, or let the agents go direct with "
             f"`{brand.command('setup --undo')}`.")


# What people type for something Haltdog calls by another name
_OTHER_NAMES = {
    "status": "doctor", "check": "doctor", "health": "doctor", "diagnose": "doctor",
    "undo": "setup --undo", "uninstall": "setup --undo", "remove": "setup --undo", "disable": "setup --undo",
    "install": "setup", "init": "setup", "enable": "setup", "connect": "setup",
    "start": "run", "serve": "run", "server": "run", "up": "run",
    "upgrade": "update", "dashboard": "open", "ui": "open", "web": "open", "login": "open", "version": "--version",
}


def _unknown_command(word: str, known: list[str]) -> str:
    """What to say when there is no such command: the one that was probably meant, and where all of them are."""
    import difflib

    low = word.lower()
    meant = _OTHER_NAMES.get(low) or next(iter(difflib.get_close_matches(low, [*known, *_OTHER_NAMES], n=1)), None)
    meant = _OTHER_NAMES.get(meant or "", meant)
    said = f"There is no `{brand.command(word[:40])}`."
    if meant:
        said += f" Did you mean `{brand.command(meant)}`?"
    return f"{said}\nAll commands: `{brand.command('--help')}`"


def main(argv: list[str] | None = None) -> None:
    _never_crash_on_output()
    p = argparse.ArgumentParser(prog=brand.SLUG, description=f"{brand.NAME}: {brand.TAGLINE}")
    p.add_argument("--version", action="version", version=f"{brand.NAME} {__version__}")
    sub = p.add_subparsers(dest="cmd")
    r = sub.add_parser("run", help="start proxy + dashboard")
    r.add_argument("--host")
    r.add_argument("--port", type=int)
    r.add_argument("--shadow", action="store_true", help="observe only: record what would have been stopped")
    r.add_argument("--lan", action="store_true",
                   help="let agents on other computers on this network call through it (dashboard asks them for a password)")
    r.add_argument("--no-setup", action="store_true", help="the first time: only run it in this window, change nothing "
                   "on this computer (else it starts at login and connects the agents installed here)")
    r.add_argument("--service", action="store_true", help=argparse.SUPPRESS)  # Windows' logon task: no env to set
    st = sub.add_parser("setup", help="start at login and send this computer's agents through Haltdog")
    st.add_argument("--lan", action="store_true", help="also let other computers on this network use it")
    st.add_argument("--no-service", action="store_true", help="do not make it start at login")
    st.add_argument("--no-agents", action="store_true", help="do not change any agent's settings")
    st.add_argument("--no-open", action="store_true", help="do not open the dashboard at the end (the first time)")
    st.add_argument("--undo", action="store_true", help="put every agent setting back and stop starting at login")
    jo = sub.add_parser("join", help="send this computer's agents through the Haltdog found on your network")
    jo.add_argument("url", nargs="?", help="its address, if it cannot be found (http://192.168.0.10:8787)")
    jo.add_argument("--password", default="", help="the LAN password shown on the Haltdog computer "
                    "(Settings > Other computers); asked for when needed")
    jo.add_argument("--invite", default="", help="a team invite code (HD-XXXX-XXXX-XXXX) instead of the password")
    jo.add_argument("--port", type=int, default=8787)
    jo.add_argument("--no-service", action="store_true", help="leave no helper here that connects agents installed later")
    jo.add_argument("--undo", action="store_true", help="agents here go direct again")
    he = sub.add_parser("helper", help="on a computer that joined: connect new agents and report how many run here "
                                       "(join starts it by itself)")
    he.add_argument("--once", action="store_true", help="one round, then stop")
    he.add_argument("--data-dir", help=argparse.SUPPRESS)
    sv = sub.add_parser("service", help="start Haltdog at login (launchd, systemd or Task Scheduler)")
    sv.add_argument("action", choices=["install", "uninstall", "status"])
    sv.add_argument("--lan", action="store_true")
    up = sub.add_parser("update", help="install the newest version and restart Haltdog")
    up.add_argument("--check", action="store_true", help="only say whether there is one")
    pr = sub.add_parser("pro", help="turn on Haltdog Pro from its license key")
    pr.add_argument("action", choices=["install", "status"])
    pr.add_argument("key", nargs="?", help="the key shown after checkout (HDPRO-...)")
    d = sub.add_parser("demo", help="play the side-by-side demo in this terminal")
    d.add_argument("scenario", nargs="?", default="loop", choices=["loop", "burn", "chatter", "danger", "healthy"])
    d.add_argument("--seconds", type=float, default=20.0)
    doc = sub.add_parser("doctor", help="check this machine is ready (read-only)")
    doc.add_argument("--offline", action="store_true", help="skip the connection test to each upstream")
    doc.add_argument("--json", action="store_true", help="machine-readable output")
    doc.add_argument("--strict", action="store_true",
                     help="for scripts: exit with 2 for a problem, 1 for only warnings, 0 for neither")
    sub.add_parser("hook", help="hook for Claude Code, Cursor and Copilot CLI: deny dangerous tool calls (JSON on stdin)")
    au = sub.add_parser("audit", help="check an exported audit log file offline")
    au_sub = au.add_subparsers(dest="audit_cmd", required=True)
    av = au_sub.add_parser("verify", help="recompute the SHA-256 hash chain of an audit export (CSV or JSON)")
    av.add_argument("file")
    av.add_argument("--json", action="store_true", help="machine-readable output")
    av.add_argument("--head", metavar="#SEQ:HASH|FILE",
                    help="the last record as the dashboard shows it (Settings > Audit log), or an evidence bundle's "
                         "audit-head.json: the file must hold it")
    av.add_argument("--key", metavar="FILE", help="a copy of the audit-key file of the Haltdog that exported it "
                                                  "(default: this computer's data folder)")
    av.add_argument("--allow-legacy", action="store_true",
                    help="accept a file exported before 0.3.2 (no end line, or one that is not signed)")
    av.add_argument("--allow-no-end", action="store_true", help=argparse.SUPPRESS)
    ab = au_sub.add_parser("bundle", help="make an evidence bundle (ZIP) for an auditor: the audit log, its signed "
                                          "head, the policy, a summary and the controls, with a signed manifest")
    ab.add_argument("--days", type=int, default=30, help="how many days of the audit log (0 = all of it; default 30)")
    ab.add_argument("--out", metavar="FILE.zip", help="where to write it (default haltdog-evidence-YYYYMMDD.zip)")
    po = sub.add_parser("policy", help="policy as code: export what Haltdog enforces, or compare two policies")
    po_sub = po.add_subparsers(dest="policy_cmd", required=True)
    pe = po_sub.add_parser("export", help="print (or write) this computer's policy as JSON, read from its database")
    pe.add_argument("--out", metavar="FILE", help="write it to FILE instead of printing it")
    pd = po_sub.add_parser("diff", help="what changed from policy A to policy B: loosened, tightened or other")
    pd.add_argument("a", help="a policy JSON file, or 'live' for this computer's policy now")
    pd.add_argument("b", help="a policy JSON file, or 'live'")
    pd.add_argument("--json", action="store_true", help="machine-readable output")
    pd.add_argument("--fail-on-loosened", action="store_true",
                    help="exit with 1 when B loosens anything (for a pull request check)")
    op = sub.add_parser("open", help="open the dashboard in your browser, unlocked for changes")
    op.add_argument("--print", action="store_true", help="print the one-time link instead of opening it")
    dbp = sub.add_parser("db", help="database tools: copy Haltdog's database to Postgres")
    db_sub = dbp.add_subparsers(dest="db_cmd", required=True)
    dm = db_sub.add_parser("migrate", help="copy every table to another database (SQLite to Postgres), checking "
                                           "the audit chain on both ends; the target must be empty")
    dm.add_argument("kind", nargs="?", default="sqlite-to-postgres", help="sqlite-to-postgres (the default)")
    dm.add_argument("--to", required=True, help="the target: postgres://user:pass@host/db, or a SQLite file")
    dm.add_argument("--from", dest="source", help="the source (default: this computer's database)")
    dm.add_argument("--json", action="store_true", help="print the report as JSON")
    wr = sub.add_parser("wrap", help="put Haltdog's guard in front of a local MCP server: "
                                    "haltdog wrap --mcp --name NAME -- <server command>")
    wr.add_argument("--mcp", action="store_true", required=True, help="the program is an MCP server (stdio)")
    wr.add_argument("--name", default="", help="the server's name, as in your MCP settings (tools match "
                                                "guarded_tools as mcp__NAME__tool)")
    wr.add_argument("--print-config", action="store_true", help="print the mcpServers entry instead of running it")
    wr.add_argument("server", nargs=argparse.REMAINDER, help="-- then the MCP server's command and its arguments")
    mg = sub.add_parser("migrate", help="move a project from LangSmith, Langfuse, Helicone or LiteLLM: says what "
                                        "changes, and makes the address and header changes with --write")
    mg.add_argument("--from", dest="source", choices=["langsmith", "langfuse", "helicone", "litellm"],
                    help="the tool you are moving from")
    mg.add_argument("path", nargs="?", default=".", help="the project folder (default: this folder)")
    mg.add_argument("--write", action="store_true", help="make the changes (originals kept in "
                                                          ".haltdog-migrate-backup/)")
    mg.add_argument("--undo", action="store_true", help="put back the files the last --write changed")
    mg.add_argument("--url", help="Haltdog's address (default: HALTDOG_URL or this computer's)")
    mg.add_argument("--json", action="store_true", help="print the report as JSON")
    e = sub.add_parser("env", help='print the variables that point agents at Haltdog: eval "$(haltdog env)"')
    e.add_argument("--fail-open", action="store_true",
                   help="if Haltdog is not answering (150 ms), clear them instead so agents go direct")
    e.add_argument("--shell", choices=["sh", "powershell", "cmd"])
    e.add_argument("--url", help="Haltdog's address (default: from settings)")
    e.add_argument("--project", help="project name for Claude Code's calls (default: .haltdog.json or git origin)")
    e.add_argument("--no-project", action="store_true", help="do not add the project header")
    given = sys.argv[1:] if argv is None else argv
    if given and not given[0].startswith("-") and given[0] not in sub.choices:
        if given[0].lower() == "help":
            p.print_help()
            return
        print(_unknown_command(given[0], list(sub.choices)), file=sys.stderr)
        sys.exit(2)
    args = p.parse_args(argv)
    if args.cmd == "env":
        _env(args)
        return
    if args.cmd == "open":
        _open(args)
        return
    if args.cmd == "db":
        from .store.migrate import main as migrate_main

        sys.exit(migrate_main(args))
    if args.cmd == "migrate":
        from .migrate_from import main as move_main

        sys.exit(move_main(args))
    if args.cmd == "wrap":
        from .mcpwrap import main as wrap_main

        sys.exit(wrap_main(args.server, args.name, print_config=args.print_config))
    if args.cmd in ("setup", "join", "service", "pro", "update"):
        {"setup": _setup, "join": _join, "service": _service, "pro": _pro, "update": _update}[args.cmd](args)
        return
    if args.cmd == "helper":
        from .config import load_settings_for_service
        from .helper import main as helper_main

        settings = load_settings_for_service(**({"data_dir": Path(args.data_dir)} if args.data_dir else {}))
        sys.exit(helper_main(Path(settings.data_dir), auto_connect=settings.auto_connect, once=args.once))
    if args.cmd == "hook":
        from .hook import main as hook_main

        sys.exit(hook_main())
    if args.cmd == "policy":
        sys.exit(_policy(args))
    if args.cmd == "audit":
        from .auditlog import main as audit_main

        sys.exit(audit_main(args))
    if args.cmd == "doctor":
        from .doctor import main as doctor_main

        sys.exit(doctor_main(args))
    if args.cmd == "demo":
        _demo(args)
    else:
        if args.cmd is None:
            args = p.parse_args(["run"] + (argv or sys.argv[1:]))
        if _first_time(args) and _first_run(args):
            return
        _run(args)


def _policy(args: argparse.Namespace) -> int:
    """`haltdog policy export` and `haltdog policy diff A B` (R3-05)."""
    import asyncio

    from . import policy
    from .config import load_settings

    def load(where: str) -> dict:
        if where == "live":
            return asyncio.run(policy.live(load_settings()))
        data = json.loads(Path(where).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema") != policy.SCHEMA:
            raise ValueError(f"{where} is not a Haltdog policy export ({policy.SCHEMA})")
        return data

    try:
        if args.policy_cmd == "export":
            text = json.dumps(load("live"), indent=2, ensure_ascii=False, default=str) + "\n"
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
                print(f"Wrote {args.out}")
            else:
                sys.stdout.write(text)
            return 0
        changes = policy.diff(load(args.a), load(args.b))
    except (OSError, ValueError) as exc:
        print(f"Can't read the policy: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(changes, default=str) if args.json else policy.diff_text(changes))
    return 1 if args.fail_on_loosened and any(c["direction"] == "loosened" for c in changes) else 0


if __name__ == "__main__":
    main()
