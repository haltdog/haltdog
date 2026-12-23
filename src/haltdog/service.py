"""Start Haltdog when the person logs in, and keep it running, without them setting anything up:
a LaunchAgent on macOS, a systemd user service on Linux, a logon task on Windows."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Callable
from xml.sax.saxutils import escape

from . import brand

LABEL = f"com.{brand.SLUG}.agent"
Runner = Callable[[list[str]], tuple[int, str]]


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def command(extra: list[str]) -> list[str]:
    """This Python running `haltdog run`: works the same for pip, pipx, uv and npx installs."""
    return [sys.executable, "-m", brand.SLUG, "run", *extra]


def _platform() -> str:
    if sys.platform == "darwin":
        return "macos"
    if os.name == "nt":
        return "windows"
    return "linux"


def launchd_plist(cmd: list[str], data_dir: Path) -> str:
    args = "".join(f"\n    <string>{escape(a)}</string>" for a in cmd)
    log = escape(str(data_dir / "haltdog.log"))
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>{args}
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HALTDOG_SERVICE</key>
    <string>1</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"""


def systemd_unit(cmd: list[str]) -> str:
    def q(a: str) -> str:
        return '"' + a.replace("\\", "\\\\").replace('"', '\\"') + '"' if any(c in a for c in ' "\\') else a
    return f"""[Unit]
Description={brand.NAME}: {brand.TAGLINE}
After=network-online.target

[Service]
ExecStart={" ".join(q(a) for a in cmd)}
Environment=HALTDOG_SERVICE=1
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
"""


def install(home: Path, data_dir: Path, extra: list[str], *, run: Runner = _run, platform: str | None = None) -> str:
    """Install and start the service; returns what was done, in one sentence."""
    platform = platform or _platform()
    cmd = command(extra)
    if platform == "macos":
        path = home / "Library" / "LaunchAgents" / f"{LABEL}.plist"
        path.parent.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        uid = str(os.getuid()) if hasattr(os, "getuid") else "501"
        run(["launchctl", "bootout", f"gui/{uid}/{LABEL}"])  # an older copy, if any
        path.write_text(launchd_plist(cmd, data_dir), encoding="utf-8")
        code, out = run(["launchctl", "bootstrap", f"gui/{uid}", str(path)])
        if code != 0:
            code, out = run(["launchctl", "load", "-w", str(path)])
        if code != 0:
            return f"Wrote {path}, but launchd did not start it: {out[:200]}"
        return f"Starts when you log in and restarts if it stops (launchd: {path.name})."
    if platform == "linux":
        path = home / ".config" / "systemd" / "user" / f"{brand.SLUG}.service"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(systemd_unit(cmd), encoding="utf-8")
        for step in (["systemctl", "--user", "daemon-reload"],
                     ["systemctl", "--user", "enable", "--now", f"{brand.SLUG}.service"]):
            code, out = run(step)
            if code != 0:
                return (f"Wrote {path}, but systemd did not start it ({out[:160]}). Without systemd, start it with "
                        f"`{brand.SLUG} run`.")
        run(["loginctl", "enable-linger", os.environ.get("USER", "")])  # keep running after logout, if allowed
        return f"Starts with your login and restarts if it stops (systemd user service {path.name})."
    if platform == "windows":
        tr = subprocess.list2cmdline(cmd)
        code, out = run(["schtasks", "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED", "/TN", brand.NAME, "/TR", tr])
        if code != 0:
            return f"Windows did not add the logon task: {out[:200]}"
        run(["schtasks", "/Run", "/TN", brand.NAME])
        return f"Starts when you sign in to Windows (Task Scheduler: {brand.NAME})."
    return "This system has no service manager Haltdog knows; start it with `haltdog run`."


def uninstall(home: Path, *, run: Runner = _run, platform: str | None = None) -> str:
    platform = platform or _platform()
    if platform == "macos":
        path = home / "Library" / "LaunchAgents" / f"{LABEL}.plist"
        uid = str(os.getuid()) if hasattr(os, "getuid") else "501"
        run(["launchctl", "bootout", f"gui/{uid}/{LABEL}"])
        path.unlink(missing_ok=True)
        return "Removed: it no longer starts when you log in."
    if platform == "linux":
        run(["systemctl", "--user", "disable", "--now", f"{brand.SLUG}.service"])
        (home / ".config" / "systemd" / "user" / f"{brand.SLUG}.service").unlink(missing_ok=True)
        run(["systemctl", "--user", "daemon-reload"])
        return "Removed: it no longer starts with your login."
    if platform == "windows":
        run(["schtasks", "/End", "/TN", brand.NAME])
        run(["schtasks", "/Delete", "/F", "/TN", brand.NAME])
        return "Removed: it no longer starts when you sign in."
    return "Nothing to remove."


def installed(home: Path, *, run: Runner = _run, platform: str | None = None) -> bool:
    platform = platform or _platform()
    if platform == "macos":
        return (home / "Library" / "LaunchAgents" / f"{LABEL}.plist").exists()
    if platform == "linux":
        return (home / ".config" / "systemd" / "user" / f"{brand.SLUG}.service").exists()
    if platform == "windows":
        return run(["schtasks", "/Query", "/TN", brand.NAME])[0] == 0
    return False
