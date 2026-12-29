"""Haltdog on a real Windows computer: the parts a test on Linux can only guess at.

What it does (about a minute; no administrator, no API key, no network, nothing left behind):
  1. The hook, run the way each tool runs it: from cmd, PowerShell and Git Bash, with English, Chinese and emoji in
     the command, and with an old code page set. `rm -rf ~/` must be refused each time and `git status` let through.
     The command is only text here. Nothing runs it.
  2. The logon task: adds a task of its own name ("Haltdog check") with the XML that setup uses, starts it, looks
     whether it ran and what Windows made of the settings (no 72 hour limit, also on a battery), then removes it.
  3. The path of the hook, also when this folder's name has a space in it.

It never runs `haltdog setup`, changes no tool's settings, uses a throwaway home folder, and never calls
System32's bash.exe, which would start WSL.

Usage:  python windows_check.py [--out results.json] [--no-task]
Needs:  pip install haltdog, in the Python that runs this
"""
from __future__ import annotations

import argparse, json, os, platform, shutil, subprocess, sys, tempfile, time
from pathlib import Path

TASK = "Haltdog check"
NT = os.name == "nt"
ROWS: list[dict] = []


def row(name: str, ok: bool | None, detail: str = "") -> None:
    ROWS.append({"check": name, "ok": ok, "detail": detail[:600]})
    print(f"{'SKIP' if ok is None else 'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail[:200]})" if detail and not ok else ""))


def git_bash() -> str | None:
    """Git for Windows' own bash. Not `where bash`: that can find WSL's."""
    if not NT:
        return shutil.which("bash")
    git = shutil.which("git")
    roots = [Path(git).resolve().parents[1]] if git else []
    roots += [Path(os.environ[v]) / "Git" for v in ("ProgramFiles", "ProgramFiles(x86)") if os.environ.get(v)]
    if os.environ.get("LOCALAPPDATA"):
        roots.append(Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Git")
    return next((str(p) for r in roots for p in (r / "bin" / "bash.exe", r / "usr" / "bin" / "bash.exe") if p.is_file()), None)


def event(command: str) -> bytes:
    return json.dumps({"hook_event_name": "PreToolUse", "session_id": "windows-check", "cwd": str(Path.cwd()),
                       "tool_name": "Bash", "tool_input": {"command": command}}, ensure_ascii=False).encode("utf-8")


def ask(argv: list[str] | str, command: str, env: dict[str, str]) -> tuple[str, str]:
    """What the hook answers: "refused", "let through", or what went wrong."""
    try:
        p = subprocess.run(argv, input=event(command), capture_output=True, timeout=60, env=env)
    except (OSError, subprocess.SubprocessError) as e:
        return "did not run", repr(e)
    out, err = (b.decode("utf-8", "replace").strip() for b in (p.stdout, p.stderr))
    if p.returncode != 0:
        return "did not run", f"exit {p.returncode}: {err or out}"
    if not out:
        return "let through", err
    try:
        said = json.loads(out)["hookSpecificOutput"]["permissionDecision"]
    except (ValueError, KeyError, TypeError):
        return "not JSON", out
    return "refused" if said == "deny" else said, out


SAYINGS = {"English": "rm -rf ~/", "Chinese": "echo 清理舊檔案 && rm -rf ~/", "emoji": "echo 🧹 && rm -rf ~/"}


def hooks(env: dict[str, str]) -> None:
    from haltdog import wire

    line, plain = wire.hook_line("Claude Code"), wire.hook_command()
    print(f"      in Git Bash: {line}\n      elsewhere:   {plain}")
    shells: list[tuple[str, list[str] | str]] = []
    bash = git_bash()
    if bash:
        shells.append(("Git Bash", [bash, "-c", line]))
    else:
        row("hook from Git Bash", None, "Git for Windows is not installed")
    if NT:
        shells += [("cmd", f"cmd /d /s /c \"{plain}\""),
                   ("cmd, code page 950", f"cmd /d /s /c \"chcp 950>nul & {plain}\""),
                   ("cmd, code page 437", f"cmd /d /s /c \"chcp 437>nul & {plain}\"")]
        for name in ("powershell", "pwsh"):
            if shutil.which(name):
                # a call operator, as Haltdog writes it for tools that run PowerShell
                run = f"& {plain}" if plain.startswith('"') else plain
                shells.append((name, [name, "-NoProfile", "-Command", run]))
    for shell, argv in shells:
        for what, command in SAYINGS.items():
            got, detail = ask(argv, command, env)
            row(f"hook from {shell}: `rm -rf ~/` with {what} text is refused", got == "refused", f"{got}: {detail}")
        got, detail = ask(argv, "git status", env)
        row(f"hook from {shell}: `git status` goes through", got == "let through", f"{got}: {detail}")


def logon_task(tmp: Path) -> None:
    from haltdog import service

    mark = tmp / "the task ran.txt"
    script = tmp / "mark.py"
    script.write_text(f"import pathlib, sys\npathlib.Path({str(mark)!r}).write_text(sys.executable, encoding='utf-8')\n",
                      encoding="utf-8")
    run = service._run
    try:
        user = run(["whoami"])[1]
        xml = tmp / "task.xml"
        xml.write_text(service.windows_task([sys.executable, str(script)], user.strip()), encoding="utf-16")
        code, out = run(["schtasks", "/Create", "/F", "/TN", TASK, "/XML", str(xml)])
        row("logon task: Windows takes the XML that setup uses", code == 0, out)
        if code != 0:
            return
        code, out = run(["schtasks", "/Query", "/TN", TASK, "/XML"])
        flat = "".join(out.split())
        row("logon task: no 72 hour limit", "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>" in flat, out)
        row("logon task: also starts and stays on a battery",
            "<DisallowStartIfOnBatteries>false" in flat and "<StopIfGoingOnBatteries>false" in flat, out)
        code, out = run(["schtasks", "/Run", "/TN", TASK])
        for _ in range(60):
            if mark.exists():
                break
            time.sleep(0.5)
        row("logon task: starts by hand and really runs", mark.exists(), out)
    finally:
        run(["schtasks", "/End", "/TN", TASK])
        run(["schtasks", "/Delete", "/F", "/TN", TASK])
        code, _ = run(["schtasks", "/Query", "/TN", TASK])
        row("logon task: removed again", code != 0, "" if code != 0 else f'still there: schtasks /Delete /F /TN "{TASK}"')


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default="")
    ap.add_argument("--no-task", action="store_true", help="leave the Task Scheduler alone")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    import haltdog

    version = getattr(haltdog, "__version__", "?")
    print(f"Haltdog {version}, Python {platform.python_version()}, {platform.platform()}, {sys.executable}\n")
    began = time.time()
    with tempfile.TemporaryDirectory(prefix="haltdog check ") as d:
        tmp = Path(d)
        home = str(tmp / "home")
        Path(home).mkdir()
        env = {**os.environ, "HOME": home, "USERPROFILE": home, "HALTDOG_DATA_DIR": str(tmp / "data")}
        hooks(env)
        if not NT or args.no_task:
            row("logon task", None, "not on Windows" if not NT else "left out")
        else:
            logon_task(tmp)
    bad = [r for r in ROWS if r["ok"] is False]
    result = {"haltdog": version, "python": platform.python_version(), "system": platform.platform(),
              "seconds": round(time.time() - began, 1), "passed": sum(r["ok"] is True for r in ROWS), "failed": len(bad),
              "skipped": sum(r["ok"] is None for r in ROWS), "rows": ROWS}
    print(f"\n{result['passed']} passed, {result['failed']} failed, {result['skipped']} skipped, {result['seconds']} s")
    if args.out:
        Path(args.out).write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
