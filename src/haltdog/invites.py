"""Team invite codes (R2-05): a small team without device management joins its computers to one Haltdog.

An invite code is an alternative to the LAN password for `haltdog join` on a hub started with --lan: it lets a set
number of computers join, until a date, and can be withdrawn; withdrawing it blocks the computers that joined with it.
Only a SHA-256 hash of each code is kept (data_dir/invites.json, mode 0600); the code itself is shown once.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

FILE = "invites.json"
_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"  # no 0/O, 1/I/L
PREFIX = "HD-"
MAX_SEATS = 100
MAX_DAYS = 90
MAX_INVITES = 200
_TRIES = 10  # wrong codes per address in 10 minutes


def _now_ms() -> int:
    return int(time.time() * 1000)


def normalize(code: str) -> str:
    """The code as typed, without spaces or dashes and in capitals: "hd-7kq2 m9xa" is HD7KQ2M9XA."""
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def looks_like_invite(code: str) -> bool:
    n = normalize(code)
    return n.startswith("HD") and len(n) == 2 + 12 and all(c in _ALPHABET for c in n[2:])


def _hash(code: str) -> str:
    return hashlib.sha256(("haltdog-invite:" + normalize(code)).encode()).hexdigest()


class Invites:
    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / FILE
        self._failures: dict[str, list[float]] = {}
        self.rows: list[dict[str, Any]] = self._load()

    def _load(self) -> list[dict[str, Any]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        rows = data.get("invites") if isinstance(data, dict) else None
        return [r for r in rows if isinstance(r, dict) and r.get("hash")] if isinstance(rows, list) else []

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"invites": self.rows}, f)
        os.replace(tmp, self.path)

    @staticmethod
    def public(row: dict[str, Any], now_ms: int | None = None) -> dict[str, Any]:
        now_ms = now_ms or _now_ms()
        used = len(row.get("machines") or [])
        state = "withdrawn" if row.get("revoked_ms") else "expired" if row["expires_ms"] <= now_ms \
            else "full" if used >= row["seats"] else "open"
        return {"id": row["id"], "label": row.get("label", ""), "seats": row["seats"], "used": used,
                "machines": list(row.get("machines") or []), "created_ms": row["created_ms"],
                "expires_ms": row["expires_ms"], "revoked_ms": row.get("revoked_ms"), "state": state,
                "hint": row.get("hint", "")}

    def list(self) -> list[dict[str, Any]]:
        now = _now_ms()
        return [self.public(r, now) for r in sorted(self.rows, key=lambda r: -r["created_ms"])]

    def create(self, label: str, seats: int, days: int) -> tuple[str, dict[str, Any]]:
        if not 1 <= seats <= MAX_SEATS:
            raise ValueError(f"seats must be 1 to {MAX_SEATS}")
        if not 1 <= days <= MAX_DAYS:
            raise ValueError(f"days must be 1 to {MAX_DAYS}")
        live = [r for r in self.rows if not r.get("revoked_ms") and r["expires_ms"] > _now_ms()]
        if len(live) >= MAX_INVITES:
            raise ValueError(f"{MAX_INVITES} invite codes are open already; withdraw some first")
        body = "".join(secrets.choice(_ALPHABET) for _ in range(12))
        code = PREFIX + "-".join(body[i:i + 4] for i in range(0, 12, 4))
        now = _now_ms()
        row = {"id": "inv_" + secrets.token_hex(6), "hash": _hash(code), "label": " ".join(label.split())[:80],
               "seats": int(seats), "machines": [], "created_ms": now, "expires_ms": now + int(days) * 86_400_000,
               "hint": code[-4:]}
        self.rows.append(row)
        self._save()
        return code, self.public(row, now)

    def revoke(self, invite_id: str) -> dict[str, Any] | None:
        for r in self.rows:
            if r["id"] == invite_id:
                if not r.get("revoked_ms"):
                    r["revoked_ms"] = _now_ms()
                    self._save()
                return self.public(r)
        return None

    def use(self, code: str, machine: str, client: str, name_key: str = "") -> tuple[dict[str, Any] | None, str]:
        """A computer joining with a code: the invite, or None and why not. `machine` is its address (one place
        each); `name_key` is the office key its agents' calls carry (x-haltdog-machine), kept so withdrawing the
        code blocks those too. Wrong codes count toward a limit per address, so a code can't be guessed by trying."""
        now = time.time()
        tries = [t for t in self._failures.get(client, []) if 0 <= now - t < 600]
        if len(tries) >= _TRIES:
            self._failures[client] = tries
            return None, "Too many wrong codes from this computer. Wait 10 minutes."
        h = _hash(code)
        row = next((r for r in self.rows if secrets.compare_digest(r["hash"], h)), None)
        if row is None:
            tries.append(now)
            self._failures[client] = tries
            if len(self._failures) > 10_000:
                self._failures.clear()
            return None, "That invite code is not known here."
        state = self.public(row)["state"]
        machines = row.setdefault("machines", [])
        if machine in machines and state in ("open", "full"):
            if name_key and row.setdefault("names", {}).get(machine) != name_key:
                row["names"][machine] = name_key
                self._save()
            return row, ""  # the same computer joining again
        if state != "open":
            return None, {"withdrawn": "That invite code was withdrawn.", "expired": "That invite code has expired.",
                          "full": "Every place of that invite code is taken."}[state]
        machines.append(machine)
        if name_key:
            row.setdefault("names", {})[machine] = name_key
        self._save()
        return row, ""

    @staticmethod
    def office_keys(row: dict[str, Any]) -> list[tuple[str, str]]:
        """(office key, address) of every computer that joined with this code: by address, and by the name its
        agents' calls carry."""
        out: list[tuple[str, str]] = []
        for ip in row.get("machines") or []:
            out.append((ip, ip))
            name = (row.get("names") or {}).get(ip)
            if name and name != ip:
                out.append((name, ip))
        return out

    def seats_open(self) -> int:
        """Places of open codes, used or not: how many computers the team expects."""
        now = _now_ms()
        return sum(r["seats"] for r in self.rows if not r.get("revoked_ms") and r["expires_ms"] > now)
