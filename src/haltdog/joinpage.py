"""Connect another computer without carrying anything to it: the page that computer opens in its own browser.

A person presses Connect for one found computer on the hub's dashboard. For half an hour, that computer's address (and
no other) may then open ``http://<hub>/join``: the page there has one short line to copy, on the computer it is meant
for. The line fetches a small script from this hub that brings what is missing (uv, which needs no password), runs
`haltdog join` with an invite code for one computer, and is of no use a second time. Any other address, or this one
when nobody pressed Connect, gets a page that says what to press, and no code.

The hub is reached over plain http, as `haltdog join` itself does: whoever can change traffic on the local network in
that half hour can change the script too. On a network with people you don't trust, use the line in the dashboard."""

from __future__ import annotations

import re
import time
from html import escape
from typing import Any

from . import brand, sshjoin
from .lang import words

OPEN_S = 1800
_ALLOW = "If this Mac asks to find devices on the local network, press Allow: that is how it reaches the main computer."
_ADDRESS = re.compile(r"[A-Za-z0-9.-]{1,253}(:\d{1,5})?|\[[0-9A-Fa-f:.]{2,45}\](:\d{1,5})?")


class Offers:
    """Which computer may join by itself now. In memory only: a restart ends them all."""

    def __init__(self, invites: Any) -> None:
        self.invites = invites
        self.rows: list[dict[str, Any]] = []

    def _end(self, row: dict[str, Any]) -> None:
        self.rows.remove(row)
        if not self._used(row):  # a code that was used is left: taking it back is for blocking a computer
            self.invites.revoke(row["invite"])

    def _used(self, row: dict[str, Any]) -> bool:
        return any(r["id"] == row["invite"] and r.get("machines") for r in self.invites.rows)

    def make(self, name: str, addresses: list[str]) -> dict[str, Any]:
        for r in [r for r in self.rows if set(r["ips"]) & set(addresses) or r["until"] < time.time()]:
            self._end(r)
        code, invite = self.invites.create(name[:80], 1, 1)
        row = {"ips": list(addresses), "code": code, "invite": invite["id"], "until": time.time() + OPEN_S, "lang": "en"}
        self.rows.append(row)
        return row

    def at(self, ip: str) -> dict[str, Any] | None:
        row = next((r for r in self.rows if ip in r["ips"]), None)
        if row is not None and row["until"] < time.time():
            self._end(row)
            return None
        return row

    def state(self, ip: str) -> str:
        row = self.at(ip)
        return "none" if row is None else "joined" if self._used(row) else "open"


def script(windows: bool, hub: str, row: dict[str, Any] | None) -> str:
    """What the line runs. ``hub``: the address that computer reached this one at."""
    if row is None or not _ADDRESS.fullmatch(hub):
        said = f"{brand.NAME}: press Connect beside this computer on the main computer first, then try again."
        return f"Write-Host '{said}'\n" if windows else f"echo '{said}'\nexit 1\n"
    text = sshjoin.script(windows, f"http://{hub}", row["code"], here=True)
    if windows:
        return text
    done = words("Done. You can close this window.", row["lang"])
    failed = words("It did not work. Take a photo of this window and show it to whoever runs the main computer.", row["lang"])
    # one function, called on the last line: a script cut off on its way does nothing
    return (f"haltdog_join() {{\n(\n{text})\nif [ $? -eq 0 ]; then echo; echo '{done}'; "
            f"else echo; echo '{failed}'; fi\n}}\nhaltdog_join\n")


def page(row: dict[str, Any] | None, state: str, hub: str, agent: str, lang: str, nonce: str) -> str:
    def w(text: str) -> str:
        return escape(words(text, lang))

    windows = "windows" in agent.lower()
    mac = "mac os" in agent.lower() and "mobile" not in agent.lower()
    if state == "joined":
        body = f"<h1>{w('This computer is connected')}</h1><p>{w('You can close this page.')}</p>"
    elif row is None or not _ADDRESS.fullmatch(hub):
        body = (f"<h1>{w('One press is missing')}</h1><p>{w('On the main computer, open Work computers and press Connect beside this computer. This page goes on by itself.')}</p>")  # noqa: E501
    else:
        line = f"irm http://{hub}/join/ps | iex" if windows else f"curl -fsS http://{hub}/join/sh | sh"
        how = ("Press the Windows key, type PowerShell and press Enter." if windows else
               "Press Command and the space bar, type Terminal and press Enter." if mac else "Open a terminal.")
        paste = ("Click in the window that opened, press Control and V, then Enter." if windows else
                 "Click in the window that opened, press Command and V, then Enter." if mac else
                 "Paste it there and press Enter.")
        only = (f"<p class=n>{w('This connects the AI agents that run in Windows itself. Those in WSL or Docker are left alone.')}</p>"
                if windows else "")
        body = (f"<h1>{w('Connect this computer')}</h1>{only}<ol><li><button id=c data-line=\"{escape(line)}\" "
                f"data-done=\"{w('Copied')}\">{w('Press here to copy')}</button><code>{escape(line)}</code></li>"
                f"<li>{w(how)}</li><li>{w(paste)}</li></ol>"
                f"{('<p class=n>' + w(_ALLOW) + '</p>') if mac else ''}<p class=n>{w('It takes a minute or two and asks for no password. This page tells you when it is done.')}</p>")
    # copying must work on a page without https, where the clipboard interface is not there
    script_ = """const b=document.getElementById('c');if(b){b.onclick=()=>{const t=document.createElement('textarea');
t.value=b.dataset.line;document.body.append(t);t.select();const ok=document.execCommand('copy');t.remove();
if(ok)b.textContent=b.dataset.done;};}
const s=document.body.dataset.state;if(s!=='joined')setInterval(async()=>{try{const r=await fetch('/join/state');
if((await r.json()).state!==s)location.reload();}catch(e){}},3000);"""
    return f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{brand.NAME}</title><style>
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#F4F6FA;font:18px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#1B2433}}
main{{background:#fff;border:1px solid #E3E8F0;border-radius:20px;padding:36px;width:min(560px,90vw);box-sizing:border-box;box-shadow:0 8px 30px rgba(20,30,50,.08)}}
h1{{font-size:26px;margin:0 0 14px}}ol{{padding-left:1.3em;margin:0}}li{{margin:0 0 18px;padding-left:6px}}
button{{font:inherit;font-weight:600;padding:12px 20px;border:0;border-radius:12px;background:#1B2433;color:#fff;cursor:pointer}}
code{{display:block;margin-top:10px;font-size:14px;color:#5B6577;overflow-wrap:anywhere}}.n{{color:#5B6577;font-size:16px;margin:0 0 14px}}
</style></head><body data-state="{state}"><main>{body}</main><script nonce="{nonce}">{script_}</script></body></html>"""
