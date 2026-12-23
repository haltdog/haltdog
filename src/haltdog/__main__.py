"""Command line: ``haltdog run`` starts everything; ``haltdog demo`` plays the demo in the terminal;
``haltdog doctor`` checks the machine is ready; ``haltdog env`` points agents at it."""

from __future__ import annotations

import argparse
import logging
import os
import re
import sys
import tempfile
from pathlib import Path

from . import __version__, brand


def _run(args: argparse.Namespace) -> None:
    import uvicorn

    from .app import create_app
    from .config import load_settings

    overrides = {}
    if args.host:
        overrides["host"] = args.host
    if args.port:
        overrides["port"] = args.port
    if args.shadow:
        overrides["mode"] = "shadow"
    try:
        settings = load_settings(**overrides)
    except ValueError as exc:
        sys.exit(f"{brand.NAME}: check haltdog.yaml and HALTDOG_* settings: {exc}")
    from .doctor import data_dir_problem
    problem = data_dir_problem(settings.data_dir)
    if problem:
        sys.exit(problem)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per proxied request is noise
    print(f"\n  {brand.NAME} {__version__}  ·  {brand.TAGLINE}")
    print(f"  Dashboard:  http://{settings.host}:{settings.port}/")
    print(f"  Proxy:      http://{settings.host}:{settings.port}/anthropic  ·  /openai/v1  ·  /gemini  ·  /deepseek")
    print(f"  Data:       {settings.data_dir}  ({'Postgres' if settings.database_url.startswith('postgres') else 'SQLite'})")
    print(f"  Mode:       {'Protect' if settings.mode == 'enforce' else 'Watch only (records, never stops)'}\n")
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_level="warning",
                proxy_headers=False, server_header=False)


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
                        print(f"\n  {red}{bold}■ STOPPED by {brand.NAME}{reset}  {ev['text'][:140]}\n")
                    elif kind == "danger_ran":
                        print(f"\n  {red}{bold}💥 {ev['text']}{reset}\n")
                    elif kind == "summary":
                        left, right = ev["left"], ev["right"]
                        print(f"\n{bold}Result{reset}")
                        print(f"  Without {brand.NAME}: ${left['cost']:,.2f} in {left['sim_minutes']:.0f} simulated min "
                              f"→ ${left['overnight']:,.0f} over an 8-hour night")
                        print(f"  With {brand.NAME}:    ${right['cost']:,.2f}, stopped by {right.get('rule_id')} "
                              f"in {right.get('kill_ms') or 0:.2f} ms · saved (est.) ${right.get('saved_usd') or 0:,.2f}\n")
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
              existing_headers: str = "") -> list[str]:
    """Shell lines that point agents at Haltdog, or (fail-open, proxy down) clear them so agents go direct.
    ``project`` adds Claude Code's ANTHROPIC_CUSTOM_HEADERS so its calls carry the project (and agent) name."""
    from .failopen import proxy_up

    base = base.rstrip("/").replace("//0.0.0.0:", "//127.0.0.1:").replace("//[::]:", "//127.0.0.1:")
    up = not fail_open or proxy_up(base)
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


def _env(args: argparse.Namespace) -> None:
    from .config import load_settings

    shell = args.shell or ("powershell" if os.name == "nt" else "sh")
    project = {} if args.no_project else project_here()
    if args.project:
        project["project"] = _NAME_OK.sub("", args.project)[:64].strip()
    print("\n".join(env_lines(args.url or load_settings().dashboard_url, shell, fail_open=args.fail_open,
                              project=project, existing_headers=os.environ.get("ANTHROPIC_CUSTOM_HEADERS", ""))))


def main(argv: list[str] | None = None) -> None:
    _never_crash_on_output()
    p = argparse.ArgumentParser(prog=brand.SLUG, description=f"{brand.NAME}: {brand.TAGLINE}")
    p.add_argument("--version", action="version", version=f"{brand.NAME} {__version__}")
    sub = p.add_subparsers(dest="cmd")
    r = sub.add_parser("run", help="start proxy + dashboard")
    r.add_argument("--host")
    r.add_argument("--port", type=int)
    r.add_argument("--shadow", action="store_true", help="observe only: record what would have been stopped")
    d = sub.add_parser("demo", help="play the side-by-side demo in this terminal")
    d.add_argument("scenario", nargs="?", default="loop", choices=["loop", "burn", "chatter", "danger", "healthy"])
    d.add_argument("--seconds", type=float, default=20.0)
    doc = sub.add_parser("doctor", help="check this machine is ready (read-only)")
    doc.add_argument("--offline", action="store_true", help="skip the connection test to each upstream")
    doc.add_argument("--json", action="store_true", help="machine-readable output")
    sub.add_parser("hook", help="hook for Claude Code, Cursor and Copilot CLI: deny dangerous tool calls (JSON on stdin)")
    au = sub.add_parser("audit", help="check an exported audit log file offline")
    au_sub = au.add_subparsers(dest="audit_cmd", required=True)
    av = au_sub.add_parser("verify", help="recompute the SHA-256 hash chain of an audit export (CSV or JSON)")
    av.add_argument("file")
    av.add_argument("--json", action="store_true", help="machine-readable output")
    e = sub.add_parser("env", help='print the variables that point agents at Haltdog: eval "$(haltdog env)"')
    e.add_argument("--fail-open", action="store_true",
                   help="if Haltdog is not answering (150 ms), clear them instead so agents go direct")
    e.add_argument("--shell", choices=["sh", "powershell", "cmd"])
    e.add_argument("--url", help="Haltdog's address (default: from settings)")
    e.add_argument("--project", help="project name for Claude Code's calls (default: .haltdog.json or git origin)")
    e.add_argument("--no-project", action="store_true", help="do not add the project header")
    args = p.parse_args(argv)
    if args.cmd == "env":
        _env(args)
        return
    if args.cmd == "hook":
        from .hook import main as hook_main

        sys.exit(hook_main())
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
        _run(args)


if __name__ == "__main__":
    main()
