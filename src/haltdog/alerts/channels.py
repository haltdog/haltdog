"""Alert channels: Telegram (with Pause / Resume / +10 steps buttons) and a signed webhook.

Telegram is called over its official HTTP API with httpx; no third-party bot library
(python-telegram-bot is LGPL, which we keep out of the dependency tree).
Alerts carry the agent name, the signal and the money; never prompt content.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import time
from dataclasses import dataclass
from typing import Any

import httpx

from .. import brand
from ..redact import redact

log = logging.getLogger("haltdog.alerts")


@dataclass
class Alert:
    kind: str  # paused | blocked | shadow | alerted | test | resumed | approval | refused (one call, nothing sent)
    agent: str
    label: str
    rule_id: str
    rule_name: str
    summary: str
    session_id: str
    signal_id: str | None
    spent_usd: float
    saved_usd: float
    kill_ms: float | None
    dashboard_url: str
    project: str | None = None
    approval_id: str | None = None  # kind "approval": single-use id for Allow once / Deny
    approval_whole: bool = True  # kind "approval": every held call is in the summary in full
    approval_wants: str = ""  # kind "approval": why Allow once is not enough here (an add-on wants more people)
    expires_s: int | None = None
    currency: str = "USD"  # how the person reads money (display only; webhooks always carry US$)
    aud_per_usd: float = 1.0
    reset_at: str = "midnight UTC"  # when daily budgets start again (Settings > Time zone)
    customer_reply: str = ""  # what the agent's users are told while it is stopped (support bots)
    pause_after_min: int = 0  # kind "alerted": nobody answering within this many minutes pauses the task
    report: dict[str, Any] | None = None  # kind "weekly": the weekly health report

    def money(self, usd: float) -> str:
        if self.currency == "AUD":
            return f"A${usd * self.aud_per_usd:,.2f}"
        return f"${usd:,.2f}"  # same as money.fmt

    @property
    def budget_stop(self) -> bool:
        return self.rule_id in ("B01", "B06")

    @property
    def everyone_stopped(self) -> bool:
        """B06: the total for all agents is spent, so every agent is stopped, not just this one (D4B1-P1-04)."""
        return self.rule_id == "B06" and self.kind in ("paused", "blocked")

    @property
    def held_for(self) -> str:
        """What a refusal held when it did not stop the task: "instruction" (U02, the user's own "not until I say":
        the agent asks them, the task goes on) or "customer" (B03, one customer of a support bot); else ""."""
        if self.kind not in ("paused", "blocked"):
            return ""
        return {"U02": "instruction", "B03": "customer"}.get(self.rule_id, "")

    @property
    def title(self) -> str:
        if self.held_for == "instruction":
            return "✋ An agent waits for a go-ahead"
        if self.held_for == "customer":
            return "💸 A customer reached their daily budget"
        if self.everyone_stopped:
            return f"🛑 {brand.NAME} stopped every agent: today's total budget is spent"
        return {
            "paused": f"🛑 {brand.NAME} stopped an agent",
            "blocked": f"⛔ {brand.NAME} blocked a dangerous action",
            "shadow": "👀 Watch only: would have stopped an agent",
            "alerted": "⚠️ Agent needs a look",
            "test": f"✅ {brand.NAME} test alert",
            "resumed": "▶️ Agent resumed",
            "approval": f"✋ {brand.NAME} needs your OK",
            "refused": f"🔒 {brand.NAME} kept personal data from a model",
            "machine": "🖥 A new machine is using your agents' guard",
            "computers": "🖥 Computers found on your network",
            "selfcheck": f"🩺 {brand.NAME}'s self-check found a problem",
            "weekly": f"📊 {brand.NAME} weekly agent health",
        }.get(self.kind, brand.NAME)

    def as_dict(self) -> dict[str, Any]:
        return {
            "event": {"machine": "machine.new", "computers": "computers.found",
                      "selfcheck": "selfcheck.problem",
                      "weekly": "report.weekly"}.get(self.kind, f"signal.{self.kind}"),
            "agent": self.agent,
            "signal": self.label,
            "rule_id": self.rule_id,
            "rule": self.rule_name,
            "summary": self.summary,
            "session_id": self.session_id,
            "signal_id": self.signal_id,
            "spent_usd": round(self.spent_usd, 4),
            "saved_usd_estimate": round(self.saved_usd, 2),
            "kill_ms": self.kill_ms,
            "dashboard_url": self.dashboard_url,
            "project": self.project,
            "approval_id": self.approval_id,
            "expires_s": self.expires_s,
            "customer_reply": bool(self.customer_reply),  # its users get the agent's customer reply meanwhile
            "pause_after_min": self.pause_after_min or None,
            "held": self.held_for or None,  # instruction | customer: refused, but the task was not stopped
            "ts": int(time.time()),
            **({"report": self.report} if self.report is not None else {}),
        }


class TelegramError(httpx.HTTPError):
    """A Bot API call failed; the message never holds the bot token."""


class TelegramChannel:
    def __init__(self, client: httpx.AsyncClient, token: str, chat_id: str, api_base: str) -> None:
        self.client = client
        self.token = token
        self.chat_id = str(chat_id)
        self.api_base = api_base.rstrip("/")

    def _url(self, method: str) -> str:
        return f"{self.api_base}/bot{self.token}/{method}"

    APPROVAL_SHOWN = 3500  # Telegram takes 4,096 characters a message; the rest of the card needs the other ~600

    @staticmethod
    def approval_fits(alert: Alert) -> bool:
        """Every held call fits on the card in full, so Allow once may be offered there (D3B-P0-01)."""
        return alert.approval_whole and not alert.approval_wants and len(html.escape(alert.summary)) <= TelegramChannel.APPROVAL_SHOWN

    @staticmethod
    def render(alert: Alert) -> tuple[str, dict[str, Any] | None]:
        e = html.escape
        if alert.kind == "approval" and alert.approval_id:
            lines = [f"<b>{e(alert.title)}</b>", ""]
            if alert.project:
                lines.append(f"Project: <b>{e(alert.project)}</b>")
            aid = alert.approval_id
            if TelegramChannel.approval_fits(alert):
                lines += [f"Agent: <b>{e(alert.agent)}</b>", f"Wants to run: {e(alert.summary)}", "",
                          f"It is on hold. If nobody answers within {alert.expires_s or 30} seconds, it is not run."]
                return "\n".join(lines), {"inline_keyboard": [[
                    {"text": "✅ Allow once", "callback_data": f"hd:al:{aid}"},
                    {"text": "❌ Deny", "callback_data": f"hd:dn:{aid}"}]]}
            if alert.approval_wants:
                shown = alert.summary[:600] + ("…" if len(alert.summary) > 600 else "")
                lines += [f"Agent: <b>{e(alert.agent)}</b>", f"Wants to run: {e(shown)}", "",
                          f"{e(alert.approval_wants)} If that doesn't happen within {alert.expires_s or 30} seconds, "
                          "it is not run."]
                return "\n".join(lines), {"inline_keyboard": [[{"text": "❌ Deny", "callback_data": f"hd:dn:{aid}"}]]}
            # too long to show here whole: what is cut could be the one order nobody would allow, so it can only
            # be denied here; the dashboard shows every call
            head = alert.summary[:600]
            lines += [f"Agent: <b>{e(alert.agent)}</b>", f"Wants to run: {e(head)}…", "",
                      "⚠️ This is too long to show here in full, so it can only be allowed in the dashboard, where "
                      f"every call is shown. If nobody answers within {alert.expires_s or 30} seconds, it is not run."]
            if alert.dashboard_url.startswith("https://"):
                lines.append(f'<a href="{e(alert.dashboard_url)}">Read it all in the dashboard</a>')
            return "\n".join(lines), {"inline_keyboard": [[{"text": "❌ Deny", "callback_data": f"hd:dn:{aid}"}]]}
        if alert.kind == "machine":
            lines = [f"<b>{e(alert.title)}</b>", "", e(alert.summary), f"First agent: <b>{e(alert.agent)}</b>", "",
                     "It works as usual. If you do not know this machine, block it in the agent office."]
            if alert.dashboard_url.startswith("https://"):
                lines.append(f'<a href="{e(alert.dashboard_url)}">Open the agent office</a>')
            return "\n".join(lines), None
        if alert.kind == "computers":
            lines = [f"<b>{e(alert.title)}</b>", "", e(alert.summary), "",
                     "Nothing was changed on them. The agent office has the line that connects each one."]
            if alert.dashboard_url.startswith("https://"):
                lines.append(f'<a href="{e(alert.dashboard_url)}">Open the agent office</a>')
            return "\n".join(lines), None
        if alert.kind == "weekly":
            r = alert.report or {}
            span = f"{r.get('first_day', '')} to {r.get('last_day', '')}" if r.get("first_day") else "Last 7 days"
            lines = [f"<b>{e(alert.title)}</b>", e(span), "", e(alert.summary)]
            if alert.dashboard_url.startswith("https://"):
                lines += ["", f'<a href="{e(alert.dashboard_url)}">Open the report</a>']
            return "\n".join(lines), None
        if alert.kind == "selfcheck":
            lines = [f"<b>{e(alert.title)}</b>", "", e(alert.summary), "",
                     "Agents may be running without the kill switch. Open Settings > Self-check to connect them again."]
            if alert.dashboard_url.startswith("https://"):
                lines.append(f'<a href="{e(alert.dashboard_url)}">Open Settings</a>')
            return "\n".join(lines), None
        if alert.kind == "refused":
            lines = [f"<b>{e(alert.title)}</b>", ""]
            if alert.project:
                lines.append(f"Project: <b>{e(alert.project)}</b>")
            lines += [f"Agent: <b>{e(alert.agent)}</b>", f"What happened: {e(alert.summary)}", "",
                      "✅ Nothing was sent. The agent was told to remove or mask it and send again; "
                      "it keeps working otherwise."]
            if alert.dashboard_url.startswith("https://"):
                lines.append(f'<a href="{e(alert.dashboard_url)}">Open in dashboard</a>')
            return "\n".join(lines), None
        stopped = alert.kind in ("paused", "blocked") and not alert.held_for
        lines = [f"<b>{e(alert.title)}</b>", ""]
        if alert.project:
            lines.append(f"Project: <b>{e(alert.project)}</b>")
        if alert.everyone_stopped:
            lines.append(f"Who: <b>every agent</b> (the last call came from {e(alert.agent)})")
        else:
            lines.append(f"Agent: <b>{e(alert.agent)}</b>")
        lines += [f"What happened: {e(alert.summary)}",
                  f"Signal: <code>{e(alert.label)}</code> · {e(alert.rule_name)}"]
        money = f"Burned so far: {alert.money(alert.spent_usd)}"
        if alert.saved_usd:
            money += f" · Saved (est.): <b>{alert.money(alert.saved_usd)}</b>"
        lines.append(money)
        if alert.kill_ms is not None and stopped:
            lines.append(f"Stopped in {alert.kill_ms:.1f} ms")
        quote = alert.customer_reply if len(alert.customer_reply) <= 140 else alert.customer_reply[:139] + "…"
        if alert.held_for == "instruction":
            lines.append("")
            lines.append("✅ Nothing was run, and the task was not stopped: the agent was told to ask the user first.")
            lines.append("Next: Let it go ahead if the user has said yes, or leave it held.")
        elif alert.held_for == "customer":
            lines.append("")
            lines.append(f"✅ Only this customer is refused until {alert.reset_at}. The bot keeps answering everyone else.")
            if alert.customer_reply:
                lines.append(f"💬 This customer gets your reply: “{e(quote)}”")
            lines.append("Next: nothing, unless this was a real customer. Their budget is in the agent's settings.")
        elif alert.everyone_stopped:
            lines.append("")
            lines.append(f"✅ Every agent is stopped until {alert.reset_at}, so nothing more is spent. "
                         f"You can go back to sleep.")
            if alert.customer_reply:
                lines.append(f"💬 Its users get your reply meanwhile: “{e(quote)}”")
            lines.append("Next: add to today's total if the work must go on, or leave it.")
        elif stopped:
            lines.append("")
            lines.append("✅ Already stopped. It stays stopped until you resume it, so you can go back to sleep.")
            if alert.customer_reply:
                lines.append(f"💬 Its users get your reply meanwhile: “{e(quote)}”")
            lines.append("Next: Resume if it was doing real work, or leave it.")
        elif alert.kind == "alerted" and alert.pause_after_min:
            lines.append("")
            lines.append(f"⏳ If nobody answers within {alert.pause_after_min} minutes and it keeps going, "
                         f"{brand.NAME} pauses it. Any button below counts as an answer.")
        if alert.dashboard_url.startswith("https://"):
            lines.append(f'<a href="{e(alert.dashboard_url)}">Open in dashboard</a>')
        markup = None
        if alert.signal_id and alert.kind in ("paused", "blocked", "alerted", "shadow"):
            sid = alert.signal_id
            row = []
            if alert.held_for == "instruction":
                return "\n".join(lines), {"inline_keyboard": [
                    [{"text": "✅ Let it go ahead", "callback_data": f"hd:go:{sid}"}],
                    [{"text": "🔒 Keep holding", "callback_data": f"hd:k:{sid}"},
                     {"text": "👎 False alarm", "callback_data": f"hd:no:{sid}"}]]}
            if alert.held_for == "customer":
                return "\n".join(lines), {"inline_keyboard": [[
                    {"text": "👍 Right call", "callback_data": f"hd:ok:{sid}"},
                    {"text": "👎 False alarm", "callback_data": f"hd:no:{sid}"}]]}
            if alert.everyone_stopped:
                ten = "$10" if alert.currency == "USD" else "US$10"
                row.append({"text": f"➕ {ten} to today's total", "callback_data": f"hd:g:{sid}"})
                feedback = [{"text": "🔒 Keep stopped", "callback_data": f"hd:k:{sid}"},
                            {"text": "👎 False alarm", "callback_data": f"hd:no:{sid}"}]
            elif stopped:
                row.append({"text": "▶️ Resume", "callback_data": f"hd:r:{sid}"})
                if alert.budget_stop:
                    row.append({"text": "➕ $5 today" if alert.currency == "USD" else "➕ US$5 today",
                                "callback_data": f"hd:b:{sid}"})
                else:
                    row.append({"text": "➕ 10 steps", "callback_data": f"hd:x:{sid}"})
                feedback = [{"text": "🔒 Keep stopped", "callback_data": f"hd:k:{sid}"},
                            {"text": "👎 False alarm", "callback_data": f"hd:no:{sid}"}]
            else:
                row.append({"text": "⏸ Pause now", "callback_data": f"hd:p:{sid}"})
                feedback = [{"text": "👍 Right call", "callback_data": f"hd:ok:{sid}"},
                            {"text": "👎 False alarm", "callback_data": f"hd:no:{sid}"}]
            markup = {"inline_keyboard": [row, feedback]}
        return "\n".join(lines), markup

    async def send(self, alert: Alert) -> tuple[bool, str]:
        text, markup = self.render(alert)
        payload: dict[str, Any] = {"chat_id": self.chat_id, "text": text, "parse_mode": "HTML",
                                   "disable_web_page_preview": True}
        if markup:
            payload["reply_markup"] = markup
        return await self.call("sendMessage", payload)

    async def send_text(self, text: str) -> tuple[bool, str]:
        return await self.call("sendMessage", {"chat_id": self.chat_id, "text": text, "parse_mode": "HTML"})

    async def call(self, method: str, payload: dict[str, Any], timeout: float = 10.0) -> tuple[bool, str]:
        try:
            r = await self.client.post(self._url(method), json=payload, timeout=timeout)
            ok = r.status_code == 200 and r.json().get("ok", False)
            return ok, "ok" if ok else f"HTTP {r.status_code}: {r.text[:200]}"
        except (httpx.HTTPError, ValueError) as exc:  # the error may name the address, token and all
            return False, f"{type(exc).__name__}: {redact(exc, self.token)}"

    async def get_updates(self, offset: int, timeout: int = 25) -> list[dict[str, Any]]:
        try:
            r = await self.client.post(self._url("getUpdates"),
                                       json={"offset": offset, "timeout": timeout,
                                             "allowed_updates": ["callback_query", "message"]},
                                       timeout=timeout + 10)
        except httpx.HTTPError as exc:
            raise TelegramError(f"{type(exc).__name__}: {redact(exc, self.token)}") from None
        data = r.json()
        return data.get("result", []) if data.get("ok") else []


def sign_webhook(secret: str, body: bytes, ts: int | None = None) -> str:
    ts = ts or int(time.time())
    mac = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={ts},v1={mac}"


def verify_webhook(secret: str, body: bytes, header: str, tolerance_s: int = 300) -> bool:
    try:
        parts = dict(p.split("=", 1) for p in header.split(","))
        ts = int(parts["t"])
    except (ValueError, KeyError):
        return False
    if abs(time.time() - ts) > tolerance_s:
        return False
    expected = sign_webhook(secret, body, ts).split("v1=")[1]
    return hmac.compare_digest(expected, parts.get("v1", ""))


class WebhookChannel:
    def __init__(self, client: httpx.AsyncClient, url: str, secret: str = "") -> None:
        self.client = client
        self.url = url
        self.secret = secret

    async def send(self, alert: Alert) -> tuple[bool, str]:
        body = json.dumps(alert.as_dict(), separators=(",", ":")).encode()
        headers = {"content-type": "application/json", "user-agent": f"{brand.NAME}-webhook/1"}
        if self.secret:
            headers["x-haltdog-signature"] = sign_webhook(self.secret, body)
        try:
            r = await self.client.post(self.url, content=body, headers=headers, timeout=10)
            ok = 200 <= r.status_code < 300
            return ok, "ok" if ok else f"HTTP {r.status_code}"
        except httpx.HTTPError as exc:  # the address of a Slack or Discord webhook is its secret
            return False, f"{type(exc).__name__}: {redact(exc, self.url, self.secret)}"
