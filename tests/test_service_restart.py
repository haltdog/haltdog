"""Running `haltdog setup` again (or upgrading) on a Mac where Haltdog already runs.

launchd's `bootout` can return while the old copy is still stopping. Bootstrapping during that time fails
("Bootstrap failed: 5: Input/output error"), and `launchctl load` then exits 0 without loading anything, so
setup said "Starts when you log in" while no Haltdog ran and the agents it had just wired pointed at nothing.
Seen on a MacBook with 0.3.2 on 2026-12-25.
"""

from __future__ import annotations

import pytest

from haltdog import __main__ as cli
from haltdog import service

pytestmark = pytest.mark.anyio


class Launchd:
    """A launchd that keeps the old job for a few checks after `bootout`, refuses to bootstrap meanwhile, and whose
    `load` always says 0."""

    def __init__(self, loaded: bool, stopping_checks: int = 3, bootstrap_works: bool = True):
        self.loaded = loaded
        self.stopping = 0
        self.stopping_checks = stopping_checks
        self.bootstrap_works = bootstrap_works
        self.calls: list[list[str]] = []
        self.slept = 0.0

    def run(self, cmd: list[str]) -> tuple[int, str]:
        self.calls.append(cmd)
        verb = cmd[1]
        if verb == "print":
            if self.stopping:
                self.stopping -= 1
                if not self.stopping:
                    self.loaded = False
                return 0, ""
            return (0, "") if self.loaded else (113, 'Could not find service "com.haltdog.agent" in domain')
        if verb == "bootout":
            if self.loaded and not self.stopping:
                self.stopping = self.stopping_checks
            return 0, ""
        if verb == "bootstrap":
            if self.stopping or self.loaded or not self.bootstrap_works:
                return 5, "Bootstrap failed: 5: Input/output error"
            self.loaded = True
            return 0, ""
        if verb == "load":
            return 0, "Load failed: 5: Input/output error"  # and loads nothing
        return 0, ""

    def sleep(self, seconds: float) -> None:
        self.slept += seconds


def _install(tmp_path, launchd: Launchd) -> str:
    return service.install(tmp_path, tmp_path / "data", ["--lan"], run=launchd.run, platform="macos",
                           sleep=launchd.sleep)


def test_setup_again_waits_for_the_old_copy_to_stop_before_starting_the_new_one(tmp_path):
    launchd = Launchd(loaded=True, stopping_checks=4)
    said = _install(tmp_path, launchd)
    assert said.startswith("Starts when you log in")
    assert launchd.loaded
    verbs = [c[1] for c in launchd.calls]
    assert verbs.index("bootout") < verbs.index("bootstrap")
    first_bootstrap = verbs.index("bootstrap")
    assert launchd.calls[first_bootstrap - 1][1] == "print"  # only once launchd no longer had the old copy
    assert ["launchctl", "bootstrap"] == launchd.calls[first_bootstrap][:2]
    assert 0 < launchd.slept < 10


def test_a_launchd_that_never_takes_the_job_is_reported_not_called_a_success(tmp_path):
    launchd = Launchd(loaded=False, bootstrap_works=False)
    said = _install(tmp_path, launchd)
    assert "did not start it" in said and "Starts when you log in" not in said
    assert "launchctl bootstrap gui/" in said  # the line that starts it by hand
    assert any(c[1] == "load" for c in launchd.calls)  # older macOS still gets its try
    assert (tmp_path / "Library" / "LaunchAgents" / f"{service.LABEL}.plist").exists()


def test_first_install_does_not_boot_anything_out(tmp_path):
    launchd = Launchd(loaded=False)
    assert _install(tmp_path, launchd).startswith("Starts when you log in")
    assert not any(c[1] == "bootout" for c in launchd.calls)
    assert launchd.slept == 0


def test_an_old_copy_that_takes_long_to_stop_is_waited_for_again(tmp_path):
    # still listed after the first 10 s wait: no bootstrap while it is, and one once it is gone
    launchd = Launchd(loaded=True, stopping_checks=45)
    assert _install(tmp_path, launchd).startswith("Starts when you log in")
    assert launchd.loaded and sum(c[1] == "bootstrap" for c in launchd.calls) == 1
    assert 10 < launchd.slept < 25


def test_setup_waits_for_the_new_haltdog_not_the_one_still_stopping(monkeypatch):
    answers = iter(["old1", "old1", None, "new2"])
    monkeypatch.setattr(cli, "_boot", lambda base: next(answers))
    monkeypatch.setattr("time.sleep", lambda s: None)
    assert cli._answers("http://127.0.0.1:1", wait_s=5, not_boot="old1")


def test_an_older_haltdog_that_does_not_say_its_boot_never_counts_as_the_new_one(monkeypatch):
    monkeypatch.setattr(cli, "_boot", lambda base: "")
    clock = iter(range(0, 1000))
    monkeypatch.setattr("time.monotonic", lambda: next(clock))
    monkeypatch.setattr("time.sleep", lambda s: None)
    assert not cli._answers("http://127.0.0.1:1", wait_s=3, not_boot="")
    monkeypatch.setattr(cli, "_boot", lambda base: None)
    assert not cli._answers("http://127.0.0.1:1", wait_s=3)


def test_nothing_running_before_means_any_answer_counts(monkeypatch):
    monkeypatch.setattr(cli, "_boot", lambda base: "")
    assert cli._answers("http://127.0.0.1:1", wait_s=1, not_boot=None)


async def test_healthz_says_which_run_answers(tmp_path):
    from helpers import running_app

    from haltdog.app import BOOT

    async with running_app(tmp_path) as (_app, client):
        body = (await client.get("/healthz")).json()
    assert body["ok"] is True and body["boot"] == BOOT and len(BOOT) == 12


def test_setup_says_so_when_the_haltdog_already_running_holds_the_port(monkeypatch, tmp_path, capsys):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path / "data"))
    seen = {}
    monkeypatch.setattr(service, "install", lambda *a, **k: "Starts when you log in.")
    monkeypatch.setattr(cli, "_boot", lambda base: "a1b2c3d4e5f6")

    def answers(base, wait_s=20.0, not_boot=None):
        seen["not_boot"] = not_boot
        return False

    monkeypatch.setattr(cli, "_answers", answers)
    with pytest.raises(SystemExit):
        cli.main(["setup"])
    out = capsys.readouterr().out
    assert seen["not_boot"] == "a1b2c3d4e5f6"  # the copy that answered before the restart doesn't count
    assert "no agent was changed" in out and "Another Haltdog was already answering" in out
    assert "ANTHROPIC_BASE_URL" not in (home / ".claude" / "settings.json").read_text()


def test_an_old_copy_that_never_stops_is_said_plainly(tmp_path):
    launchd = Launchd(loaded=True, stopping_checks=10_000)
    said = _install(tmp_path, launchd)
    assert "did not stop" in said and "launchctl kickstart -k gui/" in said
    assert not any(c[1] == "bootstrap" for c in launchd.calls)


def test_service_install_keeps_lan_and_waits_for_the_new_run(monkeypatch, tmp_path, capsys):
    home = tmp_path / "home"
    plist = home / "Library" / "LaunchAgents" / f"{service.LABEL}.plist"
    plist.parent.mkdir(parents=True)
    plist.write_text(service.launchd_plist(["/py", "-m", "haltdog", "run", "--lan"], tmp_path))
    assert service.has_lan(home, platform="macos")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path / "data"))
    seen = {}
    monkeypatch.setattr(service, "has_lan", lambda h: True)
    monkeypatch.setattr(service, "install", lambda h, d, extra: seen.setdefault("extra", extra) and
                        "Starts when you log in and restarts if it stops (launchd: x).")
    monkeypatch.setattr(cli, "_boot", lambda base: "old")
    monkeypatch.setattr(cli, "_answers", lambda base, wait_s=20.0, not_boot=None: seen.setdefault("nb", not_boot))
    cli.main(["service", "install"])
    out = capsys.readouterr().out
    assert seen["extra"] == ["--lan"] and seen["nb"] == "old"
    assert "answers at http://127.0.0.1:8787 (other computers too)." in out


def test_has_lan_is_false_without_an_entry(tmp_path):
    assert not service.has_lan(tmp_path, platform="macos") and not service.has_lan(tmp_path, platform="linux")


# ---------------------------------------------------------------- Linux and Windows: a copy already running
class Systemd:
    """`enable --now` and `start` do nothing to a unit that runs already."""

    def __init__(self, running: str = ""):
        self.running, self.runs = running, 0

    def run(self, cmd: list[str]) -> tuple[int, str]:
        if cmd[:2] == ["systemctl", "--user"]:
            if cmd[2] in ("restart", "start") or "--now" in cmd:
                if cmd[2] == "restart" or not self.running:
                    self.runs += 1
                    self.running = "new"
        return 0, ""


class TaskScheduler:
    """`/Run` does nothing while the task runs (its default for a second copy)."""

    def __init__(self, running: str = ""):
        self.running, self.runs = running, 0

    def run(self, cmd: list[str]) -> tuple[int, str]:
        if "/End" in cmd:
            if not self.running:
                return 1, "ERROR: There is no running instance of the task."
            self.running = ""
        if "/Run" in cmd and not self.running:
            self.running, self.runs = "new", self.runs + 1
        return 0, ""


@pytest.mark.parametrize("before", ["", "old"])
@pytest.mark.parametrize("platform, manager", [("linux", Systemd), ("windows", TaskScheduler)])
def test_setup_again_runs_the_new_version(tmp_path, platform, manager, before):
    m = manager(before)
    said = service.install(tmp_path, tmp_path / "data", ["--lan"], run=m.run, platform=platform, sleep=lambda s: None)
    assert said.startswith("Starts") and m.running == "new" and m.runs == 1


@pytest.mark.parametrize("as_service", [True, False])
def test_the_new_copy_waits_for_the_old_one_to_let_go_of_the_port(tmp_path, monkeypatch, as_service):
    from haltdog import doctor, server
    states = [{"version": "0.3.2"}, {"version": "0.3.2"}, None]
    served = []
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("HALTDOG_SERVICE", "1" if as_service else "")
    monkeypatch.setattr(doctor, "port_state", lambda host, port: states.pop(0))
    monkeypatch.setattr(server, "serve", lambda app, host, port: served.append(port) or True)
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)
    if as_service:
        cli.main(["run"])
        assert served and not states
    else:  # started by hand: say at once that one runs already
        with pytest.raises(SystemExit, match="already running on port"):
            cli.main(["run"])
        assert not served
