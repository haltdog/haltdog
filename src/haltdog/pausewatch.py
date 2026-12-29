"""Panic on the hub reaches the computers that joined it.

An agent that uses its own model never passes the hub: only the check before each command (hook.py) sees it, on its own
computer. So the helper there asks the hub every few seconds what is paused, and leaves the answer where the hook reads
it. The hub can only hold agents back this way. It cannot start, change or read anything on another computer.

The answer is signed with the key the computer got when it joined, for this question and this address, so a program on
the network that answers in the hub's place can neither pause agents nor let paused ones go on. When the hub does not
answer, what it said last holds."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
import urllib.error
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import helper
from .hook import PAUSED_FILE

log = logging.getLogger("haltdog")

PATH = "/api/v1/machines/paused"
EVERY_S = 5
OLD_HUB_S = 300  # a hub from before 0.5.4 does not know the question
REACHED_S = 30  # the hub heard the question from a computer this recently: a pause gets there


def signed(secret_hash: str, nonce: str, host: str, state: str) -> str:
    return hmac.new(secret_hash.encode(), f"paused|{nonce}|{host}|{state}".encode(), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- on the computer that joined
def write(data_dir: Path, state: dict[str, Any]) -> None:
    """For the hook: the file is there only while something is paused."""
    path = Path(data_dir) / PAUSED_FILE
    if not (state.get("all") or state.get("tools") or state.get("tasks")):
        path.unlink(missing_ok=True)
        return
    text = json.dumps(state)
    try:
        if path.read_text(encoding="utf-8") == text:
            return
    except (OSError, ValueError):
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def ask(data_dir: Path) -> float:
    """Ask once. Returns how many seconds to wait before the next time."""
    me = helper.joined(data_dir)
    kid, _, secret = me.get("key", "").partition(".")
    if not secret:
        return OLD_HUB_S
    nonce, host = secrets.token_hex(16), urlsplit(me["hub"]).hostname or ""
    try:
        said = helper._post(me["hub"] + PATH, {"id": kid, "nonce": nonce, "host": host}, timeout=4.0)  # noqa: SLF001
    except urllib.error.HTTPError as e:
        return EVERY_S if e.code >= 500 else OLD_HUB_S
    except (OSError, ValueError):
        return EVERY_S
    state = said.get("state")
    good = signed(helper._hash(secret), nonce, host, state if isinstance(state, str) else "")  # noqa: SLF001
    if not isinstance(state, str) or not hmac.compare_digest(str(said.get("proof") or ""), good):
        return EVERY_S
    try:
        paused = json.loads(state)
        write(data_dir, {"all": paused.get("all"), "tools": paused.get("tools") or {}, "url": me["hub"]})
    except (OSError, ValueError, AttributeError) as e:
        log.warning("what the hub paused could not be written down: %r", e)
    return EVERY_S


def watch(data_dir: Path) -> threading.Thread:
    """Beside the helper's own rounds, which are minutes apart."""
    def loop() -> None:
        while True:
            try:
                wait = ask(data_dir)
            except Exception as e:  # noqa: BLE001 - ask again
                log.debug("asking the hub what is paused failed: %r", e)
                wait = EVERY_S
            time.sleep(wait)

    t = threading.Thread(target=loop, name="pausewatch", daemon=True)
    t.start()
    return t


# ---------------------------------------------------------------- on the hub
def answer(wd: Any, kid: str, nonce: str, host: str, own: list[str]) -> dict[str, str] | None:
    """What is paused for that computer. None for a computer that is not known, or an address that is not ours."""
    r = wd.helpers.rows.get(kid)
    if r is None or host not in own:
        return None
    wd.helpers.asked[kid] = time.time()
    state = json.dumps(wd.hook_pause(wd.helpers.machines(r)))
    return {"state": state, "proof": signed(r["hash"], nonce, host, state)}


def reaches(wd: Any, machine: dict[str, Any]) -> bool:
    """The helper on the computer at this place in the office asked a moment ago, so a pause holds there."""
    return any(time.time() - wd.helpers.asked.get(kid, 0.0) <= REACHED_S and any(m is machine for m in wd.helpers.machines(r))
               for kid, r in wd.helpers.rows.items())


def missed(wd: Any) -> list[str]:
    """Computers a pause does not reach now: their Haltdog is older, or its helper is not running. Agents there that
    call their model through the hub are stopped all the same."""
    now, out = time.time(), []
    for kid, r in wd.helpers.rows.items():
        if now - wd.helpers.asked.get(kid, 0.0) <= REACHED_S:
            continue
        if r.get("at_ms") and now - r["at_ms"] / 1000 > 86_400:
            continue  # off for a day or more; it asks as soon as it is back
        out.append(r["name"] or r["ip"])
    return sorted(set(out))
