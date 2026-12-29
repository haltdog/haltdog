"""A computer that ran `haltdog join` once needs nobody any more: a small program of Haltdog's stays on it.

Every 10 minutes it connects agent tools installed there since (discover.py, tested and taken back when they fail),
tells the hub how many AI agents run there (names and numbers, never a command line), and finds the hub again when the
router gave that another address. It listens on no port and takes no orders: the hub answers "ok" and nothing more. One
thing the hub can do there is hold agents back: Panic and pauses reach them (pausewatch.py).

Joining gives each computer a key of its own (``joined.json``, readable by its owner only; the hub keeps its hash). It
signs the reports, and by it the hub proves who it is before any agent is pointed at a new address, so that another
program on the network that answers like a Haltdog gets nobody's calls."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import __version__, brand, connections, discover, hook, join, running, selfcheck, wire
from .net import direct

log = logging.getLogger("haltdog")

FILE = "joined.json"
EVERY_S = 600
SEARCH_S = 3600  # a hub that is off for the night is looked for once an hour, not every ten minutes
FRESH_MS = 25 * 60_000  # two reports missed: what the last one said may no longer hold
SETTING = "helpers"
MOST = 500
REPORT, PROVE = "/api/v1/machines/report", "/api/v1/machines/prove"


# ---------------------------------------------------------------- on the computer that joined
def remember(data_dir: Path, hub: str, machine: str, key: str) -> None:
    Path(data_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
    target = Path(data_dir) / FILE
    tmp = target.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"hub": hub.rstrip("/"), "machine": machine, "key": key}, f)
    os.replace(tmp, target)


def joined(data_dir: Path) -> dict[str, str]:
    """{"hub", "machine", "key"}, or {} on a computer that has not joined."""
    try:
        data = json.loads((Path(data_dir) / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: str(data.get(k) or "") for k in ("hub", "machine", "key")} if isinstance(data, dict) and data.get("hub") else {}


def core_name(tool: str) -> str:
    """The name of the tool that ``haltdog hook`` calls "claude", "codebuddy" and so on."""
    from .core import Watchdog  # noqa: PLC0415 - core imports this file

    return Watchdog.HOOK_TOOLS.get(tool, tool)


def _post(url: str, body: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
        "content-type": "application/json", "user-agent": f"{brand.SLUG}-helper/{__version__}"})
    with direct.open(req, timeout=timeout) as r:
        data = json.loads(r.read(65536).decode("utf-8", "replace"))
    return data if isinstance(data, dict) else {}


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def proof(secret_hash: str, nonce: str, host: str) -> str:
    return hmac.new(secret_hash.encode(), f"{nonce}|{host}".encode(), hashlib.sha256).hexdigest()


def is_hub(url: str, key: str) -> bool:
    """The Haltdog this computer joined answers at ``url``. The address is part of the proof, so that a program there
    can't fetch it from the real one."""
    if join.probe(url, timeout=2.0) is None:
        return False
    kid, _, secret = key.partition(".")
    if not secret:  # an older hub gives no key
        return True
    nonce, host = secrets.token_hex(16), urlsplit(url).hostname or ""
    try:
        said = _post(url.rstrip("/") + PROVE, {"id": kid, "nonce": nonce, "host": host}).get("proof")
    except (OSError, ValueError):
        return False
    return hmac.compare_digest(str(said or ""), proof(_hash(secret), nonce, host))


class Helper:
    def __init__(self, data_dir: Path, home: Path, *, auto_connect: bool = True) -> None:
        self.data_dir, self.home, self.auto_connect = Path(data_dir), home, auto_connect
        self.missed = 0
        self.searched = float("-inf")

    def once(self) -> str:
        """One round. Returns what came of it, for the log: "", "no hub", "moved", "told"."""
        me = joined(self.data_dir)
        if not me:
            return ""
        out = "told"
        if not is_hub(me["hub"], me["key"]):
            self.missed += 1
            new = self._search(me) if self.missed > 1 else ""
            if not new:
                return "no hub"
            me["hub"], out = new, "moved"
        self.missed = 0
        done: dict[str, str] = {}
        if self.auto_connect:
            try:
                done = discover.connect(self.data_dir, self.home, me["hub"], machine=me["machine"], asked=True)
            except Exception as e:  # noqa: BLE001 - the report still goes out
                log.warning("connecting new agent tools failed: %r", e)
        for tool, what in done.items():
            log.info("%s: %s", tool, what)
        if me["key"]:
            self.report(me, done)
        return out

    def report(self, me: dict[str, str], done: dict[str, str]) -> None:
        now = running.running()
        try:
            _post(me["hub"] + REPORT, {
                "key": me["key"], "agents": now["agents"], "tools": now["tools"], "since": now.get("since") or {},
                "direct": now.get("direct") or {},
                "checked": {core_name(t): s["ms"] for t, s in hook.seen(self.data_dir).items()},
                "connected": sorted(selfcheck._manifest(self.data_dir)),  # noqa: SLF001
                "new": sorted(done), "version": __version__})
        except urllib.error.HTTPError as e:
            log.warning("the hub at %s said no (%s): run `%s join` here again", me["hub"], e.code, brand.SLUG)
        except (OSError, ValueError) as e:
            log.warning("the hub at %s did not take the report: %r", me["hub"], e)

    def _search(self, me: dict[str, str]) -> str:
        """The hub at another address of this network: agents here are pointed there. Only with a key, which it must
        prove to know."""
        if "." not in me["key"] or time.monotonic() - self.searched < SEARCH_S:
            return ""
        self.searched = time.monotonic()
        port = urlsplit(me["hub"]).port or 8787
        url = next((u for u, _ in join.find(port) if u != me["hub"] and is_hub(u, me["key"])), "")
        if not url:
            return ""
        log.info("the hub moved from %s to %s", me["hub"], url)
        tools = [slug for slug, name in selfcheck.NAME_OF.items() if name in selfcheck._manifest(self.data_dir)]  # noqa: SLF001
        seconds = wire.second_folders(self.data_dir, self.home)
        w = wire.Wiring(self.home, self.data_dir, url, machine=me["machine"])
        w.auto = True
        w.run(tools)
        connections.take_back_what_fails(self.data_dir, self.home, w.changes)
        for slug, folder in seconds:
            again = wire.Wiring(self.home, self.data_dir, url, machine=me["machine"])
            again.auto = True
            again.connect_folder(slug, folder)
        remember(self.data_dir, url, me["machine"], me["key"])
        return url


def main(data_dir: Path, *, auto_connect: bool = True, once: bool = False) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from . import pausewatch  # it imports this file

    h = Helper(data_dir, Path.home(), auto_connect=auto_connect)
    last = None
    if not once:
        pausewatch.watch(Path(data_dir))
    while True:
        try:
            now = h.once()
            if now != last:
                log.info({"": "this computer has not joined a hub", "no hub": "the hub does not answer now",
                          "moved": "found the hub at its new address", "told": "the hub knows what runs here"}[now])
            last = now
        except Exception as e:  # noqa: BLE001 - try again next time
            log.warning("this round failed: %r", e)
        if once:
            return 0
        time.sleep(EVERY_S)


def leave(data_dir: Path) -> None:
    """`join --undo`: the hub forgets what this computer reported, if it can be told."""
    me = joined(data_dir)
    if me.get("key"):
        try:
            _post(me["hub"] + REPORT, {"key": me["key"], "gone": True}, timeout=3.0)
        except (OSError, ValueError):
            pass
    (Path(data_dir) / FILE).unlink(missing_ok=True)
    (Path(data_dir) / "hook-paused.json").unlink(missing_ok=True)  # nobody would lift the hub's pause here any more


# ---------------------------------------------------------------- on the hub
class Helpers:
    """What the computers that joined last said about themselves."""

    def __init__(self, wd: Any) -> None:
        self.wd = wd
        self.rows: dict[str, dict[str, Any]] = {}
        self.asked: dict[str, float] = {}  # when each last asked what is paused (pausewatch.py)

    def load(self, value: Any) -> None:
        if isinstance(value, dict):
            self.rows = {str(k): dict(v) for k, v in value.items() if isinstance(v, dict) and v.get("hash")}

    async def save(self) -> None:
        await self.wd.repo.set_settings({SETTING: self.rows})

    async def welcome(self, ip: str, name: str) -> str:
        """A computer joined: its key. An older one for the same computer (same name, same address) ends."""
        from .core import clean_name  # noqa: PLC0415 - core imports this file

        name = clean_name(name)[:80]
        for k in [k for k, r in self.rows.items() if r["ip"] == ip and r["name"] == name]:
            del self.rows[k]
        while len(self.rows) >= MOST:
            del self.rows[min(self.rows, key=lambda k: self.rows[k].get("at_ms") or 0)]
        kid, secret = secrets.token_hex(8), secrets.token_urlsafe(32)
        self.rows[kid] = {"hash": _hash(secret), "ip": ip, "name": name, "agents": 0, "tools": [], "connected": [],
                          "at_ms": 0, "version": ""}
        await self.save()
        return f"{kid}.{secret}"

    def find(self, key: str) -> tuple[str, dict[str, Any]] | None:
        kid, _, secret = key.partition(".")
        r = self.rows.get(kid)
        given = _hash(secret)
        return (kid, r) if r is not None and hmac.compare_digest(given, r["hash"]) else None

    def prove(self, kid: str, nonce: str, host: str, own: list[str]) -> str | None:
        """Only for an address that is this computer's own: a proof for another one would let whoever is there pass for
        this Haltdog."""
        r = self.rows.get(kid)
        return proof(r["hash"], nonce, host) if r is not None and host in own else None

    def machines(self, r: dict[str, Any]) -> list[dict[str, Any]]:
        """Its places in the office: under the name its agents' calls carry, and under its address."""
        from .core import slug  # noqa: PLC0415

        found = [self.wd.machines.get(k) for k in (slug(r["name"]) if r["name"] else "", r["ip"]) if k]
        return [m for m in found if m is not None and not m.get("local")]

    async def heard(self, kid: str, ip: str, said: dict[str, Any]) -> None:
        from .core import clean_name  # noqa: PLC0415

        r = self.rows[kid]
        before = (r["ip"], r["agents"], r["tools"], r["connected"])
        r.update(ip=ip, agents=said["agents"], version=clean_name(said["version"])[:20],
                 tools=[{"name": clean_name(t["name"])[:40], "count": t["count"]} for t in said["tools"]],
                 **{k: {clean_name(t)[:40]: n for t, n in list((said.get(k) or {}).items())[:60]} for k in ("since", "direct", "checked")},
                 connected=[clean_name(t)[:40] for t in said["connected"]], at_ms=int(time.time() * 1000))
        at = self.machines(r)
        if not at:
            self.wd.join_machine(ip, r["name"], r["connected"])
            at = self.machines(r)
        for m in at:
            m["last_seen_ms"] = r["at_ms"]
            m["ip"] = ip
        await self.save()
        if said["new"]:
            await self.wd.repo.audit("helper", "agent_connected", {
                "machine": r["name"] or ip, "tools": [clean_name(t)[:40] for t in said["new"]]})
        if before != (r["ip"], r["agents"], r["tools"], r["connected"]):
            self.wd.publish({"type": "computers"})

    async def gone(self, kid: str) -> None:
        for m in self.machines(self.rows[kid]):  # until it is heard of again, it is not shown as going through Haltdog
            m["left_ms"] = max(int(time.time() * 1000), m.get("last_seen_ms") or 0)
        await self.wd._save_machines()  # noqa: SLF001
        del self.rows[kid]
        await self.save()
        self.wd.publish({"type": "computers"})

    def of(self, machine: dict[str, Any] | None) -> dict[str, Any] | None:
        """What the computer at this place in the office said last: {"agents", "tools", "at_ms", "fresh"}."""
        if machine is None:
            return None
        mine = [r for r in self.rows.values() if r["at_ms"] and any(m is machine for m in self.machines(r))]
        return self.public(max(mine, key=lambda r: r["at_ms"])) if mine else None

    def silent(self, machine: dict[str, Any] | None) -> bool:
        """A helper was given its key when that computer joined and has never reported since."""
        mine = [r for r in self.rows.values() if machine is not None and any(m is machine for m in self.machines(r))]
        return bool(mine) and not any(r["at_ms"] for r in mine)

    @staticmethod
    def public(r: dict[str, Any]) -> dict[str, Any]:
        return {"agents": r["agents"], "tools": r["tools"], "connected": r["connected"], "at_ms": r["at_ms"],
                **{k: r.get(k) or {} for k in ("since", "direct", "checked")}, "fresh": time.time() * 1000 - r["at_ms"] < FRESH_MS}
