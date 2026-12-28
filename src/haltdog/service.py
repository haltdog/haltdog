"""Start Haltdog when the person logs in, and keep it running, without them setting anything up:
a LaunchAgent on macOS, a systemd user service on Linux, a logon task on Windows."""

from __future__ import annotations

import os
import plistlib
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable
from xml.parsers.expat import ExpatError
from xml.sax.saxutils import escape

from . import brand

LABEL = f"com.{brand.SLUG}.agent"
HELPER = f"com.{brand.SLUG}.helper"  # on a computer that joined another one's Haltdog (helper.py): an entry of its own
Runner = Callable[[list[str]], tuple[int, str]]
Sleeper = Callable[[float], None]


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=30)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def command(extra: list[str], helper: bool = False) -> list[str]:
    """This Python running `haltdog run`: works the same for pip, pipx, uv and npx installs."""
    return [sys.executable, "-m", brand.SLUG, "helper" if helper else "run", *extra]


def _names(helper: bool) -> tuple[str, str, str]:
    """What the entry is called: for launchd, for systemd, for Windows' Task Scheduler."""
    return ((HELPER, f"{brand.SLUG}-helper.service", f"{brand.NAME} helper") if helper else
            (LABEL, f"{brand.SLUG}.service", brand.NAME))


def _platform() -> str:
    if sys.platform == "darwin":
        return "macos"
    if os.name == "nt":
        return "windows"
    return "linux"


def _loaded(run: Runner, target: str) -> bool:
    """launchd has Haltdog's job in the person's login session (running, or about to be restarted). `print` names
    the session itself, so this also holds when setup runs over SSH, where `launchctl list` looks elsewhere."""
    return run(["launchctl", "print", target])[0] == 0


def _wait(done: Callable[[], bool], sleep: Sleeper, seconds: float, step: float = 0.25) -> bool:
    for _ in range(int(seconds / step)):
        if done():
            return True
        sleep(step)
    return done()


def _wsl() -> bool:
    return hasattr(os, "uname") and "microsoft" in os.uname().release.lower()


def launchd_plist(cmd: list[str], data_dir: Path, helper: bool = False) -> str:
    args = "".join(f"\n    <string>{escape(a)}</string>" for a in cmd)
    log = escape(str(data_dir / ("helper.log" if helper else "haltdog.log")))
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{_names(helper)[0]}</string>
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


def windows_task(cmd: list[str], user: str) -> str:
    """The logon task in full. What `schtasks /Create` leaves out of one it makes itself: Windows ends such a task after
    72 hours, and does not start it on a laptop that runs on its battery. Agents would lose their models then."""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>{escape(user)}</UserId></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{escape(user)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>255</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{escape(cmd[0])}</Command><Arguments>{escape(subprocess.list2cmdline(cmd[1:]))}</Arguments></Exec>
  </Actions>
</Task>
"""


def _add_windows_task(cmd: list[str], data_dir: Path, task: str, run: Runner) -> tuple[int, str]:
    code, user = run(["whoami"])  # not %USERDOMAIN%, which is wrong in an SSH session
    if code != 0 or "\\" not in user:
        user = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}"
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = data_dir / "logon-task.xml"
    path.write_text(windows_task(cmd, user.strip()), encoding="utf-16")
    try:
        code, out = run(["schtasks", "/Create", "/F", "/TN", task, "/XML", str(path)])
    finally:
        path.unlink(missing_ok=True)
    if code == 0:
        return code, out
    return run(["schtasks", "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED", "/TN", task, "/TR",
                subprocess.list2cmdline(cmd)])


def install(home: Path, data_dir: Path, extra: list[str], *, run: Runner = _run, platform: str | None = None,
            sleep: Sleeper = time.sleep, helper: bool = False) -> str:
    """Install and start the service; returns what was done, in one sentence."""
    platform = platform or _platform()
    label, unit, task = _names(helper)
    cmd = command(extra, helper)
    if platform == "macos":
        path = home / "Library" / "LaunchAgents" / f"{label}.plist"
        path.parent.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        uid = str(os.getuid()) if hasattr(os, "getuid") else "501"
        domain = f"gui/{uid}"
        target = f"{domain}/{label}"
        path.write_text(launchd_plist(cmd, data_dir, helper), encoding="utf-8")
        code, out, tried = 1, "", False
        for attempt in range(5):
            if attempt:
                sleep(1.0)
            if _loaded(run, target):  # an older copy: setup run again, or an upgrade
                run(["launchctl", "bootout", target])
                # bootout can return while the old copy is still stopping; bootstrapping meanwhile fails ("5:
                # Input/output error"), which left the computer with no Haltdog while its agents pointed at it
                if not _wait(lambda: not _loaded(run, target), sleep, 10.0):
                    continue
            tried = True
            code, out = run(["launchctl", "bootstrap", domain, str(path)])
            if code == 0:
                break
        if not tried:
            return (f"The {brand.NAME} already running did not stop, so the new one was not started. Restart it "
                    f"with: launchctl kickstart -k {target}")
        if code != 0 and not _loaded(run, target):
            run(["launchctl", "load", "-w", str(path)])  # older macOS; it says 0 even when it loads nothing
        if code != 0 and not _loaded(run, target):
            return (f"Wrote {path}, but launchd did not start it ({out[:160] or 'no reason given'}). Start it with: "
                    f"launchctl bootstrap {domain} {path}")
        return f"Starts when you log in and restarts if it stops (launchd: {path.name})."
    if platform == "linux":
        path = home / ".config" / "systemd" / "user" / unit
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(systemd_unit(cmd), encoding="utf-8")
        # restart, not `enable --now`: that leaves a copy already running as it was (an old version, without --lan)
        for step in (["systemctl", "--user", "daemon-reload"],
                     ["systemctl", "--user", "enable", unit],
                     ["systemctl", "--user", "restart", unit]):
            code, out = run(step)
            if code != 0:
                wsl = (" On WSL, systemd starts it for you: put `[boot]` and `systemd=true` in /etc/wsl.conf, run "
                       "`wsl --shutdown` in Windows, then run setup again." if _wsl() else "")
                return (f"Wrote {path}, but systemd did not start it ({out[:160]}). Without systemd, start it with "
                        f"`{brand.command('helper' if helper else 'run')}`.{wsl}")
        run(["loginctl", "enable-linger", os.environ.get("USER", "")])  # keep running after logout, if allowed
        return f"Starts with your login and restarts if it stops (systemd user service {path.name})."
    if platform == "windows":
        code, out = _add_windows_task(cmd if helper else [*cmd, "--service"], data_dir, task, run)
        if code != 0:
            return f"Windows did not add the logon task: {out[:200]}"
        run(["schtasks", "/End", "/TN", task])  # /Run does nothing while an older copy runs
        run(["schtasks", "/Run", "/TN", task])
        return f"Starts when you sign in to Windows (Task Scheduler: {task})."
    return f"This system has no service manager {brand.NAME} knows; start it with `{brand.command('run')}`."


def uninstall(home: Path, *, run: Runner = _run, platform: str | None = None, helper: bool = False) -> str:
    platform = platform or _platform()
    label, unit, task = _names(helper)
    if platform == "macos":
        path = home / "Library" / "LaunchAgents" / f"{label}.plist"
        uid = str(os.getuid()) if hasattr(os, "getuid") else "501"
        run(["launchctl", "bootout", f"gui/{uid}/{label}"])
        path.unlink(missing_ok=True)
        return "Removed: it no longer starts when you log in."
    if platform == "linux":
        run(["systemctl", "--user", "disable", "--now", unit])
        (home / ".config" / "systemd" / "user" / unit).unlink(missing_ok=True)
        run(["systemctl", "--user", "daemon-reload"])
        return "Removed: it no longer starts with your login."
    if platform == "windows":
        run(["schtasks", "/End", "/TN", task])
        run(["schtasks", "/Delete", "/F", "/TN", task])
        return "Removed: it no longer starts when you sign in."
    return "Nothing to remove."


def has_lan(home: Path, *, platform: str | None = None, helper: bool = False) -> bool:
    """The start-at-login entry already runs with --lan (so installing it again without the flag keeps it)."""
    platform = platform or _platform()
    label, unit, task = _names(helper)
    try:
        if platform == "macos":
            text = (home / "Library" / "LaunchAgents" / f"{label}.plist").read_text(encoding="utf-8")
            return "<string>--lan</string>" in text
        if platform == "linux":
            text = (home / ".config" / "systemd" / "user" / unit).read_text(encoding="utf-8")
            return any(ln.startswith("ExecStart=") and " --lan" in ln for ln in text.splitlines())
    except OSError:
        return False
    return False


def python(home: Path, *, platform: str | None = None, helper: bool = False) -> str | None:
    """The Python the start-at-login entry runs Haltdog with: the copy an update has to change."""
    platform = platform or _platform()
    label, unit, task = _names(helper)
    try:
        if platform == "macos":
            path = home / "Library" / "LaunchAgents" / f"{label}.plist"
            words = plistlib.loads(path.read_bytes()).get("ProgramArguments") or []
        elif platform == "linux":
            text = (home / ".config" / "systemd" / "user" / unit).read_text(encoding="utf-8")
            line = next((ln for ln in text.splitlines() if ln.startswith("ExecStart=")), "")
            words = shlex.split(line.removeprefix("ExecStart="))
        else:
            return None
    except (OSError, ValueError, AttributeError, plistlib.InvalidFileException, ExpatError):
        return None
    return str(words[0]) if words and Path(str(words[0])).is_file() else None


def restart(home: Path, *, run: Runner = _run, platform: str | None = None, helper: bool = False) -> bool:
    """Stop the running copy and start it again from the same entry, for a new version in the same place."""
    platform = platform or _platform()
    label, unit, task = _names(helper)
    if platform == "macos":
        domain = f"gui/{os.getuid() if hasattr(os, 'getuid') else 501}"
        if run(["launchctl", "kickstart", "-k", f"{domain}/{label}"])[0] == 0:
            return True
        path = home / "Library" / "LaunchAgents" / f"{label}.plist"  # not loaded: start it
        return run(["launchctl", "bootstrap", domain, str(path)])[0] == 0
    if platform == "linux":
        return run(["systemctl", "--user", "restart", unit])[0] == 0
    if platform == "windows":
        run(["schtasks", "/End", "/TN", task])
        return run(["schtasks", "/Run", "/TN", task])[0] == 0
    return False


def installed(home: Path, *, run: Runner = _run, platform: str | None = None, helper: bool = False) -> bool:
    platform = platform or _platform()
    label, unit, task = _names(helper)
    if platform == "macos":
        return (home / "Library" / "LaunchAgents" / f"{label}.plist").exists()
    if platform == "linux":
        return (home / ".config" / "systemd" / "user" / unit).exists()
    if platform == "windows":
        return run(["schtasks", "/Query", "/TN", task])[0] == 0
    return False
