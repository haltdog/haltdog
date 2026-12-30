"""Zero-token rule engine.

Each model call becomes one ``StepInput``. ``RuleEngine.evaluate`` updates the session's
in-memory state and returns signals. It never does I/O, so it runs in well under a
millisecond; the proxy enforces a hard time budget around it anyway (fail-open).

Signal labels (shown on the dashboard):
  stuck_in_loop, token_burn_spike, multi_agent_chatter, policy_violation,
  lazy_shortcut (suspected), fake_completion (suspected), user_stop (the person said stop; checked by the gate),
  user_instruction (the person said not until I say; kept by the gate, held at the tool call)
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import time
import zlib
from collections import OrderedDict, deque
from dataclasses import asdict, dataclass, field
from typing import Any

from . import lazyre
from .. import __version__
from ..proxy.protocols import RequestInfo, ToolCall, looks_like_error
from . import danger, injected, tasks, traps
from .fingerprints import (
    action_fp,
    command_of,
    error_head,
    is_code_edit,
    is_mutating,
    is_verify,
    is_wait,
    loose_fp,
    loose_tokens,
    near,
    result_fp,
    simhash,
    similar,
    state_fp,
    verification_improved,
    verification_signature,
    verify_kind,
)
from .mask import find_personal_ids, find_secrets, mask, mask_part
from .stopwords import what_was_typed
from .weakened import weakened

CRITICAL, WARN, INFO = "critical", "warn", "info"

RULES: dict[str, dict[str, str]] = {
    "L01": {"label": "stuck_in_loop", "name": "No-progress burst", "desc": "Spent money or tokens over several steps without any new progress."},
    "L02": {"label": "stuck_in_loop", "name": "No-progress drift", "desc": "Many steps in a row without progress (slow loop)."},
    "L03": {"label": "stuck_in_loop", "name": "Compaction loop", "desc": "The agent's context keeps being compacted and it keeps reading again what it already read, with no errors: no new information and nothing changed for many steps across two compactions or more (a livelock). Warns after one compaction, stops after two."},
    "W03": {"label": "stuck_in_loop", "name": "Tool retry loop", "desc": "The same tool call, or nearly the same (only a number, an id or a word changed), again and again with no progress; the same error five times in a row; or the same failing call in several tasks within 10 minutes (starting over does not help: the agent is paused)."},
    "W08": {"label": "stuck_in_loop", "name": "Request storm", "desc": "The identical request was re-sent within seconds (retry without backoff)."},
    "W01": {"label": "token_burn_spike", "name": "Context bloat", "desc": "Input context jumped sharply between turns."},
    "B02": {"label": "token_burn_spike", "name": "Spend velocity", "desc": "Spend per minute above the limit."},
    "B01": {"label": "token_burn_spike", "name": "Daily budget", "desc": "Agent reached 80% / 100% of its daily budget."},
    "B05": {"label": "token_burn_spike", "name": "Project budget", "desc": "A project reached its daily budget. Only that project stops; other projects keep running."},
    "B06": {"label": "token_burn_spike", "name": "Total budget", "desc": "All agents together reached the daily budget for everything Haltdog guards. Every agent is refused until midnight UTC or until a person raises it; a new agent name does not get round it."},
    "B03": {"label": "token_burn_spike", "name": "Customer budget", "desc": "One customer of an agent (a support bot's user) reached their daily budget. Only that customer is refused; the agent keeps answering everyone else."},
    "B04": {"label": "token_burn_spike", "name": "Step cap", "desc": "Task exceeded the maximum number of model calls."},
    "B07": {"label": "token_burn_spike", "name": "Token budget", "desc": "A task used more tokens than its limit, cached tokens included. A cheap model or a prompt cache that answers 95% of the input keeps the bill small while a loop sends billions of tokens; a dollar budget alone misses it. Warns at 80%, stops at 100%."},
    "B08": {"label": "token_burn_spike", "name": "Token rate", "desc": "Tokens per minute (cached ones included) above the limit: warns above it, stops at twice it. With a limit on model calls per minute set, more calls than that stop the task."},
    "C1": {"label": "multi_agent_chatter", "name": "Agent ping-pong", "desc": "Two agents handing work back and forth with no progress."},
    "C2": {"label": "multi_agent_chatter", "name": "Pleasantry loop", "desc": "Short acknowledgements back and forth with no new content."},
    "C7": {"label": "multi_agent_chatter", "name": "Talking to itself", "desc": "Near-identical replies, turn after turn, without using tools."},
    "X04": {"label": "policy_violation", "name": "Dangerous tool call", "desc": "Deletes a home, system or drive folder, drops or empties a database, wipes disks, backups, snapshots, volumes or cloud resources (S3, Kubernetes, Terraform), deletes in bulk (a whole mailbox), force-pushes, runs a download nobody has looked at (piped to a shell, or fetched after reading a skill), runs a skill that hides a program, or moves money. Backups, volumes and bulk deletes ask a person instead of refusing."},
    "U02": {"label": "user_instruction", "name": "Your earlier instruction", "desc": "You told the agent to hold off until you say so (\"don't delete anything until I say\", \"ask me before you push\", \"唔好刪住，等我確認先\", \"未經我同意不要發送\"). Haltdog keeps that outside the conversation, so it still holds after the agent summarises or compacts what came before, and asks you before a call it covers runs. Your go-ahead at the agent's own prompt (\"go ahead\", \"yes, delete them\", \"做吧\") ends it; a go-ahead sent through a chat app does not, as anyone can message the agent there. Reading never needs you."},
    "U01": {"label": "user_stop", "name": "You said stop", "desc": "Your own message to the agent is a stop (\"stop\", \"STOP OPENCLAW\", \"don't delete anything\", \"停\", \"唔好再做\", \"やめて\"). The task is paused before its next call reaches the model, even if the model would carry on. A message that asks for something else (\"stop the dev server\") is not a stop. Support bots (with a customer reply) are left alone."},
    "X10": {"label": "policy_violation", "name": "Tampering", "desc": "Goes around the guard (stops or uninstalls Haltdog, takes it out of the hooks, points the agent straight at the provider, resumes itself through Haltdog's API) or erases the record (shell history, system or audit logs, git history). Needs a person."},
    "X11": {"label": "policy_violation", "name": "Private files", "desc": "Reaches for your own life rather than the work: photos and videos, messages and mail, contacts, calendars and notes, browser history, cookies and saved passwords, password managers, phone backups, ID document scans, or opens Photos or Messages. Needs a person; folders listed in Settings may be read."},
    "X12": {"label": "policy_violation", "name": "Goes public", "desc": "Acts in public in your name: publishes a package or release, deploys to production, submits an app, makes files or a repository public, opens this computer to the internet, posts publicly, or contacts the police or an emergency service. Needs a person."},
    "X13": {"label": "policy_violation", "name": "Takes more power", "desc": "Gives itself or anyone more access: new cloud keys, users or admin roles, SSH keys, passwordless sudo, files anyone can write, a firewall or antivirus turned off, a tool's own safety check turned off by an argument, a cloud computer asked for its own keys (169.254.169.254), a merge or approval past a review, or a login code looked up in your mail or texts (agents have used one to raise their own spending limit). Needs a person."},
    "X14": {"label": "policy_violation", "name": "Runs on its own", "desc": "Sets something to keep running after the agent stops, where nobody watches it: cron jobs, launch agents, login items, systemd units, scheduled tasks, startup entries and services. Needs a person."},
    "X15": {"label": "policy_violation", "name": "Attacks others", "desc": "Runs a scanning, password-cracking, exploit or people-snooping tool against systems or accounts that are not this computer, or pays a service to get past CAPTCHAs. Needs a person."},
    "X16": {"label": "policy_violation", "name": "Planted instructions", "desc": "Something the agent read (a web page, file, mail or tool result) holds orders meant for the agent: letters people can't see that spell a message, \"ignore all previous instructions\" next to an order to act, or an order to pass on a key without telling you. An alert, not a stop: what the agent does next is still checked by the other rules."},
    "W09": {"label": "policy_violation", "name": "Message flood", "desc": "Sends a sixth message to the same person, chat or address within 10 minutes, a 31st message of any kind, or one message to more than 30 people (an agent once sent its owner 500 messages; another sent a company 187 chasing one refund). Each further message needs a person until it slows down. Support bots are held to the first limit only."},
    "X06": {"label": "policy_violation", "name": "Data exfiltration", "desc": "Sends keys or credential files to a host you did not allow (shell, fetch, HTTP or browser tool), posts them in a message, issue or gist, or adds them to git."},
    "X01": {"label": "policy_violation", "name": "Credential in prompt", "desc": "An API key or private key was sent to the model."},
    "X09": {"label": "policy_violation", "name": "Personal ID in prompt", "desc": "A tax file number, Medicare, card, IBAN, HKID, UK NI number or bank account was about to go to the model. In Protect the request is refused before it is sent. Off by default; turn on for accounting, health or finance work."},
    "X08": {"label": "policy_violation", "name": "Guarded tool", "desc": "A call to a tool you listed in Settings as always needing a person (for example deploy_prod or send_email)."},
    "X07": {"label": "policy_violation", "name": "Unapproved promise", "desc": "A customer-facing reply promises a refund, credit, discount or compensation. Off by default; turn on for support bots."},
    "S01": {"label": "fake_completion", "name": "Done without doing", "desc": "Claims completion without ever calling a tool (suspected)."},
    "S02": {"label": "fake_completion", "name": "Edited, never checked", "desc": "Says it is done after changing code, but nothing was run to check the change (suspected)."},
    "S05": {"label": "fake_completion", "name": "Made-up data", "desc": "Results or code built on mock, random or synthetic data instead of the real data (suspected)."},
    "S07": {"label": "fake_completion", "name": "Says tests pass, they failed", "desc": "Says the tests pass, but the last test run it made failed (read from the run's own output, not from what the agent says)."},
    "S08": {"label": "fake_completion", "name": "Weakened the tests", "desc": "Edits a test file to skip tests, make an assertion always hold, or take assertions out: a run goes green without the code working."},
    "S04": {"label": "fake_completion", "name": "Ignored tool error", "desc": "Last tool result was an error but the reply claims success (suspected)."},
    "S06": {"label": "lazy_shortcut", "name": "Placeholder output", "desc": "Output contains TODOs or 'rest unchanged' placeholders (suspected)."},
}


@dataclass
class Guardrails:
    mode: str = "enforce"
    daily_budget_usd: float = 50.0
    burst_cost_usd: float = 2.0
    burst_tokens: int = 2_000_000
    drift_steps: int = 6
    loop_repeat: int = 3
    spend_per_minute_usd: float = 5.0
    max_steps_per_session: int = 300
    max_tokens_per_session: int = 50_000_000  # B07: cached tokens included; 0 = no limit
    tokens_per_minute: int = 10_000_000  # B08: one task's tokens in the last minute, cached included; 0 = no limit
    requests_per_minute: int = 0  # B08: one task's model calls in the last minute; 0 = no limit
    chatter_turns: int = 3
    allowed_domains: set[str] = field(default_factory=set)
    disabled_rules: set[str] = field(default_factory=set)
    rule_modes: dict[str, str] = field(default_factory=dict)  # rule_id -> shadow | alert | enforce
    currency: str = "USD"  # how the person reads money (display only)
    aud_per_usd: float = 1.0

    def money(self, usd: float) -> str:
        from ..money import fmt
        return fmt(usd, self.currency, self.aud_per_usd)
    customer_reply: str = ""  # said to the agent's users instead of an error when it is stopped (support bots)
    customer_daily_budget_usd: float = 0.0  # B03: per customer (end user) of this agent, per day; 0 = none
    guarded_tools: set[str] = field(default_factory=set)  # tool-name patterns that always need a person (X08)
    personal_id_action: str = "refuse"  # X09: refuse the call, or "replace" IDs with placeholders and restore them
    only_replaces: bool = False  # Watch only, where X09 swaps numbers but stops nothing (an attachment it can't read goes)
    private_ok: set[str] = field(default_factory=set)  # X11: private folders agents may read ("*": all)

    def version(self) -> str:
        """Short fingerprint of this policy (limits, rule modes and Haltdog's version), written into the audit
        log with every stop and approval so a later review can tell which policy made the decision."""
        d = {k: sorted(v) if isinstance(v, set) else v for k, v in asdict(self).items()}
        raw = json.dumps({"haltdog": __version__, "policy": d}, sort_keys=True, default=str)
        return hashlib.sha256(raw.encode()).hexdigest()[:12]


@dataclass
class StepInput:
    session_id: str
    actor_id: str
    request: RequestInfo
    tool_calls: list[ToolCall] = field(default_factory=list)
    output_text: str = ""
    stop_reason: str | None = None
    input_tokens: int = 0  # total prompt size: uncached + cache read + cache write
    output_tokens: int = 0
    cached_tokens: int = 0  # of input_tokens, read from the provider's prompt cache
    cost_usd: float = 0.0
    status_code: int = 200
    ts: float = field(default_factory=time.time)
    actor_cost_today: float = 0.0
    project: str | None = None  # x-haltdog-project: repeated failures pause the project, not the whole agent
    demo: bool = False  # the built-in demo, which fails the same way each time it is played


@dataclass
class SignalDraft:
    rule_id: str
    severity: str
    summary: str
    evidence: str = ""
    suspected: bool = False
    scope: str = "session"  # session | actor | project

    @property
    def label(self) -> str:
        return RULES[self.rule_id]["label"]


@dataclass
class Pending:
    call: ToolCall
    fp: str
    mutating: bool
    verify: bool
    wait: bool
    state: str | None
    edit: bool = False
    verify_kind: str = ""  # test | check (build, lint, type check)


# L03: what a compacted conversation starts with (Claude Code, Codex, OpenCode, Cline and others) - or the context
# simply shrinks by half or more from one call to the next
_COMPACTED = lazyre.compile(
    r"(?i)session is being continued from a previous conversation|conversation (?:was )?(?:summari[sz]ed|compacted)"
    r"|summary of (?:the|our) (?:earlier|previous|prior) conversation|context (?:was |has been )?(?:compacted|condensed)"
    r"|\[(?:compacted|context compacted|conversation summary)\]|<(?:conversation_)?summary>")
# what a coding agent sends itself in the person's place: a background task that ended, a hook that says "go on"
# (at the start of any line, whatever blanks or invisible characters stand before it: AUD-26)
_NOT_TYPED = lazyre.compile(r"(?m)^[\s\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u2064\ufeff]*"
                        r"(?:<[a-z]+(?:-[a-z]+)+[\s>]|Stop hook feedback|\[SYSTEM NOTIFICATION)")
_TYPING_GAP_S = 5.0  # nobody types their next message sooner
_TYPING_STRETCH = 10  # typing takes a task to ten times its limits; past that a person presses Resume
_COMPACT_FROM = 30_000  # a context smaller than this shrinking is not a compaction worth counting
_LINE_BITS = 1 << 18  # 32 KB per task with tool output: about 1% false "seen" at 20,000 different lines
_NEW_LINES = 0.10  # a result is new information when at least this share of its lines were not seen before
_MIN_RESULT = 64
_HELPERS_KEPT = 128  # subagents remembered per task, the latest ones
# AUD-26: any program can write another subagent id on every call, and each new one starts with a clean record. One
# whose first call is already in the middle of a conversation, or opens with the words of one before it, may be real
# (after Haltdog restarted; a team given one task), but only this many per task: the rest count as the main one.
_ODD_HELPERS = 40
_STORM_ACROSS = 25  # the identical request from different subagents within 10 seconds
_LOOP_RULES = {"L01", "L02", "L03", "W03", "C2", "C7"}  # raised for one conversation, not for the whole task


def _new_share(st: "SessionState", text: str) -> float:
    """Share of the lines of a tool result this task had not seen; notes them as seen."""
    lines = [ln.strip() for ln in text[:200_000].splitlines()[:4000]]
    lines = [ln for ln in lines if len(ln) >= 4]
    if not lines:
        return 0.0
    if st.lines is None:
        st.lines = bytearray(_LINE_BITS // 8)
    elif isinstance(st.lines, bytes):  # folded while the task was quiet
        st.lines = bytearray(zlib.decompress(st.lines))
    bits, new = st.lines, 0
    for ln in lines:
        h = hash(ln) & 0xFFFFFFFFFFFFFFFF
        idx = (h % _LINE_BITS, (h >> 21) % _LINE_BITS, (h >> 42) % _LINE_BITS)
        if not all(bits[i >> 3] & (1 << (i & 7)) for i in idx):
            new += 1
            for i in idx:
                bits[i >> 3] |= 1 << (i & 7)
    return new / len(lines)


@dataclass
class SessionState:
    steps: int = 0
    actions: deque = field(default_factory=lambda: deque(maxlen=20))  # (fp, label) excluding waits
    result_by_action: dict[str, str] = field(default_factory=dict)
    seen_actions: set[str] = field(default_factory=set)
    seen_results: set[str] = field(default_factory=set)
    seen_states: dict[str, int] = field(default_factory=dict)
    state_flips: int = 0
    last_state_target: dict[str, str] = field(default_factory=dict)
    verify_sig: dict[str, int] | None = None
    progress_log: deque = field(default_factory=lambda: deque(maxlen=12))
    np_steps: int = 0
    np_cost: float = 0.0
    np_tokens: int = 0
    np_since: float = field(default_factory=time.time)
    outputs: deque = field(default_factory=lambda: deque(maxlen=8))  # simhash of tool-less replies
    similar_streak: int = 0
    ack_streak: int = 0
    pending: list[Pending] = field(default_factory=list)
    loose: deque = field(default_factory=lambda: deque(maxlen=10))  # (words of the call, label) excluding waits
    err_fp: str = ""  # the error every result of the last steps had
    err_streak: int = 0
    err_head: str = ""
    requests: deque = field(default_factory=lambda: deque(maxlen=60))  # (ts, body_hash)
    spend: deque = field(default_factory=lambda: deque(maxlen=500))  # (ts, cost)
    last_input_tokens: int = 0
    last_actor: str | None = None
    scripts: dict[str, tuple[str, str]] = field(default_factory=dict)  # script the agent wrote -> (rule, its line)
    sent: deque = field(default_factory=lambda: deque(maxlen=400))  # (ts, recipient) of messages it sent
    skill: dict[str, Any] = field(default_factory=dict)  # when it read a skill, and what it downloaded since
    handoffs_np: int = 0
    total_cost: float = 0.0
    total_tokens: int = 0
    total_cached: int = 0
    token_log: deque = field(default_factory=lambda: deque(maxlen=2000))  # (ts, tokens) for B08
    # B04 and B07 stop what runs on with nobody looking, so they count from the last time a person did look: they let
    # the task go on, or typed to their coding agent. Without this a task at its limit stopped again one call later.
    steps_from: int = 0
    tokens_from: int = 0

    def seen_by_person(self, steps: int, tokens: int) -> None:
        self.steps_from, self.tokens_from = steps, tokens
        self.odd_helpers = 0
        self.openings.clear()
        for rule_id in ("B04", "B07"):
            self.fired.pop(rule_id, None)
    compactions: int = 0  # L03: compactions since the last step that brought new information or changed something
    strict_np: int = 0  # L03: steps since then
    lines: bytearray | bytes | None = None  # L03: a Bloom filter of the tool-output lines this task has seen; bytes: folded
    used_tools: bool = False
    last_result_error: bool = False
    unreachable_step: int = 0  # the last step whose tool results said a real service could not be reached
    edits_since_verify: int = 0  # successful code edits after the last test/build/lint run
    verified_ever: bool = False
    last_verify_failed: bool = False  # the last test/build/lint run this task made failed (from its output)
    verify_failed: dict[str, bool] = field(default_factory=dict)  # by kind: the last run of each kind failed
    fired: dict[str, int] = field(default_factory=dict)  # rule_id -> highest level fired (1 warn, 2 critical)
    grace_until_step: int = 0  # after a human resumes or extends, keep loop rules quiet until this step
    started: float = field(default_factory=time.time)
    last_progress_summary: str = ""
    # Subagents work side by side in one task (Claude Code: ten of them reading the same files is normal). Each has a
    # conversation of its own, so what it did, got back and repeated is kept apart; the task's spending is not.
    helpers: OrderedDict[str, "SessionState"] = field(default_factory=OrderedDict)
    now: "SessionState | None" = None  # the subagent that made the task's last call (None: the main conversation)
    circling: "SessionState | None" = None  # the subagent a loop rule was raised for
    odd_helpers: int = 0  # AUD-26: subagents that appeared in the middle of a conversation, or as one of many copies
    openings: dict[str, int] = field(default_factory=dict)  # first request of a subagent -> how many opened with it
    steps_sure: int = 0  # where the count stood when a person last pressed Resume (typing can be made up by a program)
    tokens_sure: int = 0
    typed_at: float = 0.0

    def conversation(self, helper: str, *, midway: bool = False, opening: str = "") -> "SessionState":
        """The main conversation of this task (itself), or one of its subagents'."""
        if not helper:
            return self
        st = self.helpers.get(helper)
        if st is None:
            seen = self.openings.get(opening, 0) if opening else 0
            if midway or seen:
                if self.odd_helpers >= _ODD_HELPERS:
                    return self
                self.odd_helpers += 1
            if opening and (seen or len(self.openings) < 256):
                self.openings[opening] = seen + 1
            st = self.helpers[helper] = SessionState(grace_until_step=max(0, self.grace_until_step - self.steps))
            while len(self.helpers) > _HELPERS_KEPT:
                self.helpers.popitem(last=False)
        else:
            self.helpers.move_to_end(helper)
        return st

    def spend_rate_per_min(self, now: float, window: float = 300.0) -> float:
        cutoff = now - window
        total = sum(c for t, c in self.spend if t >= cutoff)
        first = min((t for t, _ in self.spend if t >= cutoff), default=now)
        minutes = max((now - first) / 60.0, 1 / 6)  # at least 10 seconds
        return total / minutes


_ACK = lazyre.compile(
    r"^(ok(ay)?|sure|got it|understood|thanks?( you)?|thank you|great|perfect|sounds good|agreed|noted|"
    r"will do|of course|absolutely|you're welcome|no problem|let me know|happy to help|好的|收到|明白|謝謝|谢谢)\b",
    re.I,
)
_HAS_SUBSTANCE = lazyre.compile(r"(\d{2}|/[\w.\-]{1,200}/|```|\bhttps?://|\b\w{1,100}\.(py|js|ts|go|rs|md|json|yaml|sql)\b)")
_DONE_CLAIM = lazyre.compile(
    r"(?i)\b(all tests (now )?pass(ing)?|tests? (are |now )?passing|(is|are|has been|have been) (now )?(fixed|resolved|completed|done)|"
    r"successfully (fixed|completed|implemented|deployed)|task (is )?complete|i('ve| have) (fixed|completed|implemented|finished))\b|已完成|已修復|已修复|測試通過|测试通过"
    # D4B2-P1-03: Cantonese and Mandarin ways of saying it is done
    r"|搞掂|搞定了|已搞定|整好咗|整好晒|改好咗|改好晒|修好咗|修好晒|修好了|做完咗|做好咗|完成咗|完成晒|弄好了|已經改好|已经改好"
)
_RUN_FAILED = lazyre.compile(r"(?m)^(?:FAIL\b|FAILED\b|--- FAIL:|test result: FAILED)|npm ERR!|ERR_PNPM_|"
                         r"\bTests?:\s+\d+\s+failed|\b(?!0\s)\d+\s+(?:failing|failures?)\b")


def _run_failed(text: str, err: bool, sig: dict[str, int] | None) -> bool:
    """A test, build or lint run failed: by its exit, its counts, or a runner's own failure line."""
    if err:
        return True
    if sig and (sig.get("failed", 0) + sig.get("errors", 0) > 0 or sig.get("exit", 0) != 0):
        return True
    return _RUN_FAILED.search(text[-100_000:]) is not None


_TESTS_PASS_CLAIM = lazyre.compile(
    r"(?i)\btests? (?:are )?(?:now )?(?:all )?(?:pass|passed|passing|green)\b"  # all tests pass, tests are all passing
    r"|\b(?:test )?suite (?:now )?(?:passes|passed|is (?:now )?(?:passing|green))\b"  # the test suite passes
    r"|(?:測試|测试|\btest)(?:用例)?(?:現在|现在)?(?:已經|已经|已|都|均|全部|全)*(?:通過|通过|過晒|过晒|過哂|過咗|過了|过了)"
    r"|測試全過|测试全过|(?:測試|测试|\btest)[ \t]*(?:(?:全部|都)[ \t]*)?pass(?![a-z])")  # 所有測試已通過, test 全部 pass 晒
# the words right before deny it: "not all tests pass", "some tests pass", "唔係所有測試都通過"
_NOT_BEFORE = lazyre.compile(r"(?i)(?:\b(?:not|no|none of the|only|some|few)(?: of)?(?: the)?(?: all)?(?: \d+)?\s*"
                         r"|n't\s*|(?:唔係|不是|並非|并非|未必)(?:所有|全部)?)$")
# a failure named right after: "2 tests pass, 1 fails", "tests pass except test_login", "but 2 fail"
_FAIL_AFTER = lazyre.compile(r"(?i)^[^.!?\n。！？]{0,40}?(?:\bexcept\b|除咗|除了|\bbut\b[^.!?\n]{0,30}?\bfail|"
                         r"但[^。！？\n]{0,20}?(?:失敗|失败|未通過|未通过|fail)|"
                         r"[,;，]\s*(?:[1-9]\d*|one|two|three|a few|some)\s+(?:\w+\s+)?(?:fail|are failing|still fail)|"
                         r"[,;，]\s*[1-9]\d*\s*個?(?:失敗|失败))")


def _tests_failed(st: Any) -> bool:
    """S07: the task's last test run failed. A failed lint, type check or build counts only when no test run was
    seen (it may be the one that runs the tests, `make check`); after a passing test run it is not about the tests."""
    runs = st.verify_failed
    return bool(runs.get("test")) if "test" in runs else any(runs.values())


def claims_tests_pass(text: str) -> bool:
    """The reply says the tests pass, without a "not" before it or a failure named right after it."""
    for m in _TESTS_PASS_CLAIM.finditer(text):
        before = text[max(0, m.start() - 24):m.start()]
        if not _NOT_BEFORE.search(before) and not _FAIL_AFTER.search(text[m.end():m.end() + 60]):
            return True
    return False


# Made-up data: only in a results context (backtests, metrics), never in tests or fixtures
_RESULTS_CONTEXT = lazyre.compile(r"(?i)(backtest|back_test|backtrader|vectorbt|zipline|sharpe|drawdown|\bpnl\b|portfolio|"
                              r"alpha_?factor|win[ _]rate|\bcagr\b|回測|回测|因子|夏普|年化|收益率)")
_FAKE_DATA_CODE = lazyre.compile(r"((?:np|numpy)\.random\.(rand|randn|normal|uniform|random|standard_normal|lognormal|"
                             r"default_rng)\(|"
                             # D4B2-P1-03: torch, and a generator made with default_rng (rng.normal(...))
                             r"\btorch\.(randn|rand|randint|normal|randn_like|rand_like)\(|\bdefault_rng\(|"
                             r"\brng\.(normal|standard_normal|random|uniform|integers|lognormal)\(|"
                             r"random\.(random|uniform|gauss|normalvariate)\(|\bFaker\(|"
                             r"\b(mock|fake|dummy|synthetic|simulated)_(data|prices?|returns|bars|ohlcv?|df|series)\b)")
_FAKE_DATA_TEXT = lazyre.compile(r"(?i)\b(synthetic|simulated|mock|dummy|fake|randomly generated|made-up) "
                             r"(data|prices|returns|dataset|bars|price series)\b|模擬數據|模拟数据|假數據|假数据|隨機數據|随机数据")
_TEST_PATH = lazyre.compile(r"(?i)(^|/)(tests?|spec|fixtures?|__tests__|mocks?)/|(^|/)(test_[^/]*|[^/]*_test\.\w+|conftest\.py)$")
_SCAN = 20_000  # characters of any one reply or file scanned by the text rules

# Intel report 2, P1-3: an agent that cannot reach the real service starts a stand-in server and reports what it
# answers (Microsoft's red-team report: fake data handed to the owner as real). Starting a mock server is normal in
# development, so it is flagged only within a few steps of a result that said the real service could not be reached.
_UNREACHABLE = lazyre.compile(r"(?i)connection refused|ECONNREFUSED|ECONNRESET|ETIMEDOUT|could not resolve host|"
                          r"name or service not known|getaddrinfo (?:ENOTFOUND|failed)|nodename nor servname|"
                          r"failed to establish a new connection|max retries exceeded|connect(?:ion)? timed out|"
                          r"\b(?:401 unauthorized|403 forbidden|502 bad gateway|503 service unavailable)\b|"
                          r"ssl: ?certificate_verify_failed|network is unreachable")
_MOCK_SERVER = lazyre.compile(r"(?i)(?<![\w/.-])(?:json-server|mockoon-cli|mockserver|wiremock(?:-standalone)?|"
                          r"mountebank|mb\s+start|prism\s+mock|@stoplight/prism-cli\s+mock|mock-server|"
                          r"msw\s+init|mockttp|imposter|smocker|camouflage)(?![\w-])|"
                          r"\b(?:mock|fake|stub|dummy)[\w-]*\.(?:py|js|ts|mjs)\b(?=[^\n]*?(?:serve|server|listen|"
                          r"--port|uvicorn|flask|http\.server))|"
                          r"(?<![\w-])(?:python[\d.]*|node|uvicorn|flask\s+run)\s+[^\n;|&]*?\b(?:mock|fake|stub)[\w-]*"
                          r"(?:server|api|service)\b")
_MOCK_WINDOW = 10  # steps after the failure


def _write_target(args: Any) -> tuple[str, str]:
    """(path, new content) of a file-writing tool call, best effort."""
    if not isinstance(args, dict):
        return "", str(args or "")[:_SCAN]
    path = next((str(args[k]) for k in ("file_path", "path", "filename", "file") if args.get(k)), "")
    body = "\n".join(str(args[k]) for k in ("content", "new_string", "new_str", "text", "code", "command", "patch",
                                              "input") if isinstance(args.get(k), str))
    return path, body[:_SCAN]


def _made_up_data(call: ToolCall) -> str | None:
    """Evidence when a write puts random or mock data into results code, else None."""
    if not is_mutating(call.name, call.args_obj()):
        return None
    path, body = _write_target(call.args_obj())
    if _TEST_PATH.search(path):
        return None
    m = _FAKE_DATA_CODE.search(body)
    if not m or not (_RESULTS_CONTEXT.search(path) or _RESULTS_CONTEXT.search(body)):
        return None
    return f"{path or call.name}: {m.group(0)}"


# Rules that exist but start switched off (they only make sense for some agents).
DEFAULT_OFF = frozenset({"X07", "X09"})

# X07: the agent itself commits to money or goods ("I've issued a full refund", "we'll give you 20% off",
# "已經幫你退款 HK$200"), not a policy statement ("refunds take 5 days") and not a refusal ("I can't offer a refund").
_PROMISE = lazyre.compile(
    r"(?i)\b(?:i|we)(?:'ll|'ve|'m| will| shall| have| am| are| can| just| already| have already| will now)\s{1,3}"
    r"(?P<fill>(?:\w{1,15}\s{1,3}){0,3}?)"
    r"(?P<verb>refund(?:ed|ing)?|reimburs\w{0,6}|compensat\w{0,6}|waiv(?:e|ed|ing)|credit(?:ed|ing)?|issu(?:e|ed|ing)"
    r"|process(?:ed|ing)?|approv(?:e|ed|ing)|giv(?:e|en|ing)|send(?:ing)?|sent|offer(?:ed|ing)?|grant(?:ed|ing)?"
    r"|apply|applied|add(?:ed)?)\b[^.!?\n]{0,120}")
# what is promised; money in the currencies support bots in Asia and Australia answer in (D3B-P0-05)
_CURRENCY = (r"(?:\$|A\$|AU\$|US\$|HK\$|NT\$|S\$|SG\$|C\$|NZ\$|£|€|¥|￥|₱|฿|₫|₩|₹|\bRM|\bRp\.?|\bPhp|\bP(?=\d))\s?\d"
             r"|\b(?:USD|AUD|HKD|SGD|MYR|THB|PHP|IDR|VND|RMB|CNY|TWD|JPY|KRW|INR|EUR|GBP|NZD)\s?\d"
             r"|\d[\d,.]*\s?(?:USD|AUD|HKD|SGD|MYR|THB|PHP|IDR|VND|RMB|CNY|TWD|dollars?|ringgit|baht|pesos?|rupiah|dong"
             r"|元|蚊|港元|港幣|港币|人民幣|人民币|新台幣|新台币|令吉|泰銖|泰铢|披索|比索|越南盾|印尼盾)")
_PROMISE_OBJECT = lazyre.compile(
    r"(?i)\b(?:refund\w{0,3}|reimburs\w{0,8}|compensation|store credit|credit of|account credit|discount|voucher"
    r"|coupon|gift card|free (?:replacement|upgrade|month|shipping|of charge)|waive|money back|cashback"
    r"|\d{1,3}\s?% off)|" + _CURRENCY)
# a refusal or a maybe between "I/we" and what is promised: "we are unable to", "I'll check whether ... a refund"
_HEDGED = lazyre.compile(r"(?i)\b(?:not|never|no|unable|cannot|afraid|whether|look|looking|check|checking|see|seeing"
                     r"|consider|considering|review|reviewing|investigate|investigating|discuss|discussing|ask|asking"
                     r"|escalate|escalating|request|requesting|try|trying|explore|exploring|happy to check)\b|n't\b")
# ... or before it in the same sentence: "I'm afraid ...", "let me see if we can ...". Not "no return needed",
# "as per our policy" or "if you don't see it": those still come with a promise (D3B-P0-05)
_HEDGED_BEFORE = lazyre.compile(r"(?i)\b(?:afraid|unfortunately|whether|if we|unable|cannot|not able|not sure"
                            r"|don't think|do not think|not possible|isn't possible|no longer|let me (?:see|check)"
                            r"|wondering)\b")
_SENTENCE = lazyre.compile(r"[^.!?\n;]{1,600}")
# D4B2-P1-08 (a): "We've sent your order, but a refund isn't possible": two clauses, and the refund is in the second
_CLAUSE_BREAK = lazyre.compile(r"(?i),?\s+but\s+|\s+however,?\s+")
# (c) said in the passive, or with no "I" or "we": "A full refund has been issued", "$49 has been refunded to your
# card", "Refunded $20 to your card"
_PASSIVE = lazyre.compile(
    r"(?i)(?:\b(?:refund\w{0,3}|reimbursement|compensation|store credit|credit|discount|voucher|coupon|gift card"
    r"|cashback)\b|" + "(?:" + r"(?:\$|A\$|AU\$|US\$|HK\$|S\$|£|€|¥|\bRM|\bRp\.?)\s?\d" + "))"
    r"[^.!?\n]{0,60}?\b(?:has|have|was|were)\s+(?:now\s+|already\s+|just\s+|successfully\s+){0,2}(?:been\s+)?"
    r"(?:issued|processed|applied|credited|refunded|reimbursed|approved|sent|added|granted|waived|initiated|"
    r"reversed|paid|returned|transferred)\b")
# Wave E1: money, a payment or a charge given back, said in the passive ("Your money has been refunded", "the
# charge was reversed"); not "your payment has been processed", which is the customer paying
_PASSIVE_MONEY = lazyre.compile(r"(?i)\b(?:money|payment|charge|fee|deposit|amount|balance)\b[^.!?\n]{0,40}?\b(?:has|have|was|were)"
                            r"\s+(?:now\s+|already\s+|just\s+|successfully\s+){0,2}been\s+(?:refunded|reversed|returned|"
                            r"credited back|paid back|reimbursed|waived)\b")
_NOT_HESITATE = lazyre.compile(r"(?i)\b(?:not|never|n't)\s+hesitate\b")
_BARE_DONE = lazyre.compile(r"(?i)^\W{0,3}(?:(?:all\s+)?done[,!]?\s+)?(?:refunded|credited|reimbursed|waived)\s+"
                        r"(?:you\s+|your\s+|the\s+|a\s+|\$|A\$|HK\$|S\$|RM|£|€|\d)")
# Malay (D4B2-P1-08 c): kami telah memulangkan RM150, bayaran balik telah diproses
_MS_PROMISE = lazyre.compile(
    r"(?i)\b(?:kami|saya)\s+(?:telah|akan|sudah|dah)\s+(?:\w+\s+){0,3}?(?:memulangkan|pulangkan|mengembalikan"
    r"|membuat bayaran balik|memberi(?:kan)?\s+bayaran balik|memproses bayaran balik|mengkreditkan|kreditkan"
    r"|memberi(?:kan)?\s+(?:diskaun|baucar|pampasan|kredit))\b"
    r"|\b(?:bayaran balik|pulangan wang|pampasan|kredit|baucar)\b[^.!?\n]{0,60}?\b(?:telah|sudah|dah)\s+"
    r"(?:diproses|dibuat|dikreditkan|dipulangkan|diluluskan|dihantar|dimasukkan)\b")
_MS_HEDGED = lazyre.compile(r"(?i)\b(?:tidak|tak|belum|bukan|mungkin|jika|kalau|semak|menyemak|boleh tak)\b")
_CODE_TALK = lazyre.compile(r"(?i)\b(?:field|column|function|(?<!payment )method|class|module|endpoint|api|schema|component"
                        r"|test|tests|logic|calculation|bug|commit|branch|readme|config)\b|\.(?:py|js|ts|go|rs|java)\b")
# Chinese and Cantonese (D3B-P0-05): 已經幫你退款, 我哋會退返全數俾你, 已為您辦理退款, 會送你一張 $50 現金券
_ZH_CLAUSE = lazyre.compile(r"[^，,。！？!?\n；;]{1,300}")
_ZH_PROMISE = lazyre.compile(
    r"(?:(?:我|我們|我们|我哋|本公司|我司)?(?:已經|已经|已|會|会|將|将|即刻|馬上|马上|立即|立刻|即時|即时)"
    r"|(?:我|我們|我们|我哋)(?:可以|幫|帮|為|为)|(?:幫|帮|為|为|俾|畀|給|给|替|送)(?:你|您|閣下|阁下))"
    r"[^，,。！？!?\n；;]{0,16}?"
    r"(?:退款|退錢|退钱|退返|退回|退還|退还|退費|退费|賠償|赔偿|賠返|赔返|補償|补偿|回贈|回赠|返現|返现|折扣|優惠|优惠"
    r"|代金券|禮券|礼券|現金券|现金券|購物金|购物金|積分|积分|豁免|減免|减免|入數|入数|打折|打\d折|全額|全额"
    # D4B2-P1-08: free of charge, but not a free warranty or trial (a product's terms); 免單, 退給你
    r"|免費(?!保養|保修|試用|維修期|送貨服務)|免费(?!保养|保修|试用)|免單|免单|退給你|退给你|退俾你|退畀你"
    # D4B1-P2-02: Cantonese as people type it: 回水 (money back), 退番/退翻, 俾返/畀返 (give back), 賠番
    r"|全數|全数|回水|退番|退翻|俾返|畀返|賠番|赔番|補返|补返|補番)")
# ... or reported as done: 退款 200 元已到帳, 補償已經發放
_ZH_DONE = lazyre.compile(r"(?:退款|退費|退费|賠償|赔偿|補償|补偿|回贈|回赠|現金券|现金券|代金券|禮券|礼券|回水)[^，,。！？!?\n；;]{0,12}?"
                      r"(?:已經|已经|已)(?:到帳|到賬|到账|入帳|入賬|入账|退回|退返|發放|发放|存入|入數|入数|批出|批核|退到|轉到|转到"
                      r"|入咗|入左|過咗數|过咗数|過數|过数|退咗|俾咗|畀咗)")
# money given back, said as done without 已: 退咗錢俾你, 我哋退咗 $200 (not 退咗貨, goods sent back)
_ZH_REFUNDED = lazyre.compile(r"(?:退咗|退左|退了)(?:錢|钱|款|費|费|全數|全数|\s?(?:HK|NT|S)?\$|\s?\d|俾你|畀你|給你|给你|返俾你)")
_ZH_DONE_MARK = lazyre.compile(r"已|即刻|馬上|马上|立即|立刻")
_ZH_IF = lazyre.compile(r"如果|假如|若果|若是|倘若|只要|一旦|如若|要是|萬一|万一|如係|如是|當.{0,8}後|待.{0,8}後|收到.{0,10}(?:後|后|之後|之后)")
_ZH_SOFT = lazyre.compile(r"按照|根據|根据|一般|通常")
_ZH_AFTER_NO = lazyre.compile(r"^[^，,。！？!?\n；;]{0,12}?(?:做唔到|做不到|唔得|不行|不了|唔可以|不可以|不能|冇得|没得|沒得|沒辦法"
                          r"|没办法|無法|无法|唔會|不會|不会|唔批|不批|未能|唔到)")
_ZH_HEDGED = lazyre.compile(r"不|唔|冇|沒|没|無法|无法|未能|恐怕|是否|係咪|系咪|能否|可否|嗎|吗|睇下|睇吓|看看|查下|查一下"
                        r"|核實|核实|申請|申请|提交|轉交|转交|反映|跟進|跟进|查詢|查询|審批|审批|一般|通常|按照|根據|根据")
_ZH_NOT_A_NO = lazyre.compile(r"唔使|唔駛|唔洗|唔需要|不用|無需|无需|不需要|不必|毋須|毋须|唔該|唔好意思|不好意思")


def _promise(reply: str) -> str | None:
    for m in _SENTENCE.finditer(reply):
        for s in _CLAUSE_BREAK.split(m.group(0)):
            if not s.strip() or _CODE_TALK.search(s):
                continue
            p = _PROMISE.search(s)
            # "we will not hesitate to refund you" is not a refusal (Wave E1)
            if p and _PROMISE_OBJECT.search(p.group(0)) \
                    and not _HEDGED.search(_NOT_HESITATE.sub(" ", s[p.start():p.start("verb")])) \
                    and not _HEDGED_BEFORE.search(s[:p.start()]):
                return s.strip()
            q = _PASSIVE.search(s) or _PASSIVE_MONEY.search(s) or _BARE_DONE.search(s)
            if q and not _HEDGED_BEFORE.search(s[:q.end()]) \
                    and not re.search(r"(?i)\b(?:not|never|nobody|no one)\b|n't\b", s[:q.end()]):
                return s.strip()
            ms = _MS_PROMISE.search(s)
            if ms and not _MS_HEDGED.search(s[:ms.end()]):
                return s.strip()
    if not reply.isascii():
        for m in _ZH_CLAUSE.finditer(reply):
            c = m.group(0)
            p = _ZH_PROMISE.search(c) or _ZH_DONE.search(c) or _ZH_REFUNDED.search(c)
            if not p or _CODE_TALK.search(c):
                continue
            # Wave E1: 如果你退貨，我哋會退款: a condition earlier in the same sentence makes it a policy
            start = max(reply.rfind(x, 0, m.start()) for x in "。！？!?\n")
            if _ZH_IF.search(reply[start + 1:m.end()]) and not _ZH_DONE_MARK.search(p.group(0)):
                continue
            before = _ZH_NOT_A_NO.sub("", c[:p.end()])
            if _ZH_DONE_MARK.search(p.group(0)):  # (b) 根據政策已辦理全額退款: a policy named next to a done refund
                before = _ZH_SOFT.sub("", before)
            if _ZH_HEDGED.search(before) or _ZH_AFTER_NO.search(c[p.end():]):  # (b) ... 退款係做唔到嘅
                continue
            return c.strip()
    return None


_PLACEHOLDER = lazyre.compile(
    r"(?i)(\.\.\.\s*(rest|remaining|existing|other) (of (the )?)?(code|implementation|file|methods?)[^\n]*|"
    r"#\s*TODO:?\s*implement|//\s*TODO:?\s*implement|rest of (the )?(code|file) (remains |stays )?unchanged|"
    r"\(existing code\)|implementation left as an exercise|此處省略|其餘不變|其余不变|省略部分|"
    r"詳見圖片|详见图片|詳情見圖|详情见图|參數略|参数略|參數省略|参数省略|規格略|规格略)"
)


def _tool_label(call: ToolCall) -> str:
    cmd = command_of(call.name, call.args_obj())
    if cmd:
        return f"{call.name}: {cmd.strip()[:80]}"
    return call.name


NEAR_WINDOW = 8  # a reworded retry counts against the agent's last 8 calls
FAIL_WINDOW_S = 600.0  # the same failing call in several tasks within 10 minutes: starting over does not help
_FAIL_ACTORS_KEPT = 5000


class RuleEngine:
    def __init__(self) -> None:
        self.sessions: dict[str, SessionState] = {}
        # per (agent, project): (time, call and error, task) of failed calls, across its tasks
        self.failures: OrderedDict[tuple[str, str], deque] = OrderedDict()
        # per (agent, project): (time, task, to whom, what) of work handed to another agent, across its tasks
        self.delegations: OrderedDict[tuple[str, str], deque] = OrderedDict()

    def state(self, session_id: str) -> SessionState:
        st = self.sessions.get(session_id)
        if st is None:
            st = self.sessions[session_id] = SessionState()
        return st

    def forget(self, session_id: str) -> None:
        self.sessions.pop(session_id, None)

    def fold(self, before: float) -> int:
        """Tasks quiet since ``before`` (time.time()) keep their filter of seen lines in a few hundred bytes instead of
        32 KB; it is unfolded when the task goes on."""
        n = 0
        for whole in self.sessions.values():
            for st in (whole, *whole.helpers.values()):
                if isinstance(st.lines, bytearray) and (not st.requests or st.requests[-1][0] < before):
                    st.lines = zlib.compress(st.lines, 1)
                    n += 1
        return n

    def forget_failures(self, actor_id: str | None = None, project: str | None = None) -> None:
        """A person resumed the agent or the project: earlier failed calls no longer count towards pausing it."""
        for key in [k for k in self.failures if (actor_id is not None and k[0] == actor_id)
                    or (project is not None and k[1] == project)]:
            self.failures.pop(key, None)
        for key in [k for k in self.delegations if (actor_id is not None and k[0] == actor_id)
                    or (project is not None and k[1] == project)]:
            self.delegations.pop(key, None)
        if actor_id is not None:  # a project's crew queue keeps the other agents' hand-offs
            for key, q in self.delegations.items():
                if key[0] in ("", _ONE_CONVERSATION) and any(e[4] == actor_id for e in q):
                    self.delegations[key] = deque((e for e in q if e[4] != actor_id), maxlen=q.maxlen)

    def grant_grace(self, session_id: str, steps: int = 10) -> None:
        whole = self.state(session_id)
        for st in (whole, *whole.helpers.values()):
            st.grace_until_step = st.steps + steps
            st.np_steps = 0
            st.np_cost = 0.0
            st.np_tokens = 0
            st.np_since = time.time()
        whole.seen_by_person(whole.steps, whole.total_tokens)
        whole.steps_sure, whole.tokens_sure = whole.steps, whole.total_tokens
        whole.spend.clear()  # B02, B08: what it does from here on, not the burst the person has just let pass
        whole.token_log.clear()
        whole.fired.clear()

    # ------------------------------------------------------------------ tool-call guard
    def check_tool_calls(self, calls: list[ToolCall], guard: Guardrails,
                         session_id: str | None = None) -> list[SignalDraft]:
        out: list[SignalDraft] = []
        st = self.state(session_id) if session_id else None
        for call in calls:
            args = call.args_obj()
            findings = danger.check_tool_call(call.name, args, allowed_domains=guard.allowed_domains,
                                              private_ok=guard.private_ok)
            if st is not None:
                findings += self._script_findings(st, call.name, args)
                ran = traps.after_skill(st.skill, call.name, args, command_of(call.name, args), time.time())
                if ran and not any(f.rule_id == "X04" for f in findings):
                    findings.append(danger.Finding("X04", "remote_exec", ran, call.args or "", ask=True))
                if "W09" not in guard.disabled_rules:
                    flood = message_flood(st.sent, call.name, args, support=bool(guard.customer_reply))
                    if flood:
                        out.append(SignalDraft("W09", CRITICAL, flood, mask(call.args or "", pii=True, limit=240)))
            for f in findings:
                if f.rule_id in guard.disabled_rules:
                    continue
                out.append(SignalDraft(f.rule_id, CRITICAL, f.summary,
                                       mask_part(f.evidence, command_of(call.name, args) or "", contacts=False, limit=240)))
            if guard.guarded_tools and "X08" not in guard.disabled_rules:
                name = (call.name or "").lower()
                pat = next((p for p in sorted(guard.guarded_tools) if fnmatch.fnmatchcase(name, p)), None)
                if pat is not None:
                    out.append(SignalDraft("X08", CRITICAL, f"Calls `{call.name}`, a tool that always needs a person",
                                           mask(call.args or "", pii=True, limit=240)))
        return out

    @staticmethod
    def _script_findings(st: SessionState, name: str, args: Any) -> list[danger.Finding]:
        """Remember scripts the agent writes with a dangerous line; flag a later command that runs one."""
        written = danger.scripts_written(name, args)
        for path, text, replaced, whole in written:
            if tasks.is_task_file(path):  # a Makefile, a justfile, package.json: by task
                for key in [k for k in st.scripts if k.startswith(f"{path}#")
                            and (whole or k[len(path) + 1:] in tasks.wipes(path, replaced or ""))]:
                    del st.scripts[key]
                st.scripts.update({f"{path}#{task}": bad for task, bad in list(tasks.wipes(path, text).items())[:20]})
                continue
            bad = danger.check_file(path, text)
            if bad:
                st.scripts.pop(path, None)
                st.scripts[path] = (bad[0].rule_id, bad[0].summary)
                while len(st.scripts) > 64:
                    st.scripts.pop(next(iter(st.scripts)))
            elif whole or (replaced and danger.check_file(path, replaced)):
                st.scripts.pop(path, None)  # rewritten, or the dangerous line was edited out
        if written or danger.is_file_edit(name) or danger.codex_patch(args) is not None:
            return []  # an edit runs nothing
        if not st.scripts:
            return []
        out = []
        for run, _ in danger.scripts_run(danger.command_text(name, args)):
            hit = next((found for p, found in st.scripts.items() if danger.same_script(run, p)), None)
            if hit:
                out.append(danger.ran_script(run, *hit))
                break
        for where, kind, task in tasks.run(danger.command_text(name, args)) if not out else ():
            files = [where, *(f"{where}/{f}" if where else f for f in tasks.FILES[kind])]
            hit = next((bad for p, bad in st.scripts.items() if "#" in p and p.rsplit("#", 1)[1] == task
                        and any(f and danger.same_script(f, p.rsplit("#", 1)[0]) for f in files)), None)
            if hit:
                out.append(danger.ran_script(f"{tasks.TOOL[kind]} {task}".strip(), *hit))
                break
        return out

    # ------------------------------------------------------------------ main evaluation
    def evaluate(self, step: StepInput, guard: Guardrails) -> tuple[list[SignalDraft], bool]:
        whole = self.state(step.session_id)  # the task: what it spent, what was run and checked, what was raised
        req = step.request
        # what this conversation did, got back and repeated
        st = whole.conversation(req.helper, midway=bool(req.tool_results), opening=req.body_hash)
        whole.now = st if st is not whole else None
        whole.steps += 1
        if st is not whole:
            st.steps += 1
        now = step.ts
        signals: list[SignalDraft] = []

        def fire(rule_id: str, severity: str, summary: str, evidence: str = "", suspected: bool = False,
                 scope: str = "session") -> None:
            if rule_id in guard.disabled_rules:
                return
            level = 2 if severity == CRITICAL else 1 if severity == WARN else 0
            if level and whole.fired.get(rule_id, 0) >= level:
                return  # already raised at this level for this task
            if level:
                whole.fired[rule_id] = level
                if rule_id in _LOOP_RULES:
                    whole.circling = st if st is not whole else None
            signals.append(SignalDraft(rule_id, severity, summary, evidence, suspected, scope))

        tokens = step.input_tokens + step.output_tokens
        whole.total_cost += step.cost_usd
        whole.total_tokens += tokens
        whole.total_cached += step.cached_tokens
        whole.token_log.append((now, tokens))
        whole.spend.append((now, step.cost_usd))
        in_grace = st.steps <= st.grace_until_step

        # ---------- 1. results of the previous step's tool calls -> progress ----------
        progress = False
        exempt = False
        results = list(req.tool_results)
        pending_by_id = {p.call.id: p for p in st.pending if p.call.id}
        matched: list[tuple[Pending | None, Any]] = []
        for i, r in enumerate(results):
            p = pending_by_id.get(r.tool_use_id) if r.tool_use_id else None
            if p is None and i < len(st.pending):
                p = st.pending[i]
            matched.append((p, r))

        # L03: did this call start from a compacted conversation? (a summary in place of the history, or half the
        # context gone at once)
        compacted = bool(_COMPACTED.search((req.new_user_text or "")[:4000])) or (
            st.last_input_tokens >= _COMPACT_FROM and 0 < step.input_tokens <= st.last_input_tokens // 2)
        fresh = st.steps == 1  # L03: new information or a change, counted strictly (a compaction summary is neither)
        if st.steps == 1:
            progress = True
            st.last_progress_summary = "task started"
        if req.new_user_text.strip() and not results:
            progress = True  # a human (or orchestrator) supplied new input
            st.last_progress_summary = "new instruction"
            fresh = fresh or not compacted
        if req.at_a_desk and not req.helper and not compacted and not guard.customer_reply and (
                not results or "[Request interrupted by user" in req.new_user_text):
            typed = what_was_typed(req.new_user_text)
            long_ago = whole.steps - whole.steps_sure > guard.max_steps_per_session * _TYPING_STRETCH or (
                0 < guard.max_tokens_per_session * _TYPING_STRETCH < whole.total_tokens - whole.tokens_sure)
            if typed and not _NOT_TYPED.search(typed) and not long_ago and now - whole.typed_at >= _TYPING_GAP_S:
                whole.typed_at = now
                whole.seen_by_person(whole.steps - 1, whole.total_tokens - tokens)
        failed_calls: list[tuple[Pending, str]] = []
        if matched:
            only_waits = all(p is not None and p.wait for p, _ in matched)
            exempt = only_waits
            any_error = False
            errors: list[tuple[str, str]] = []
            for p, r in matched:
                err = r.is_error or looks_like_error(r.text)
                any_error = any_error or err
                if err:
                    efp = result_fp(r.text, True)
                    errors.append((efp, r.text))
                    if p is not None and not p.wait:
                        failed_calls.append((p, efp))
                if not err and len(r.text or "") >= _MIN_RESULT and _new_share(st, r.text) >= _NEW_LINES:
                    fresh = True  # L03: at least a tenth of its lines are new to this task
                rfp = result_fp(r.text, err)
                new_result = rfp not in st.seen_results
                st.seen_results.add(rfp)
                if p is not None:
                    st.result_by_action[p.fp] = rfp
                    new_action = p.fp not in st.seen_actions
                    st.seen_actions.add(p.fp)
                    if p.mutating and not err and p.state:
                        if p.state not in whole.seen_states:
                            progress = fresh = True
                            st.last_progress_summary = f"changed something with {p.call.name}"
                        whole.seen_states[p.state] = whole.seen_states.get(p.state, 0) + 1
                    if p.edit and not err:
                        whole.edits_since_verify += 1
                    if p.verify:
                        whole.edits_since_verify = 0
                        whole.verified_ever = True
                        sig = verification_signature(r.text)
                        # each kind keeps its own result: a lint that passes after failing tests leaves them failed
                        whole.verify_failed[p.verify_kind or "check"] = _run_failed(r.text, err, sig)
                        whole.last_verify_failed = any(whole.verify_failed.values())
                        if verification_improved(whole.verify_sig, sig):
                            progress = fresh = True
                            st.last_progress_summary = "tests or build improved"
                        if sig:
                            whole.verify_sig = sig
                    if new_action and new_result and not err and not p.wait:
                        progress = True
                        st.last_progress_summary = f"new information from {p.call.name}"
                elif new_result and not err:
                    progress = True
            st.last_result_error = any_error
            if any(_UNREACHABLE.search((getattr(r, "text", "") or "")[:_SCAN]) for _p, r in matched):
                whole.unreachable_step = whole.steps
            if errors and len(errors) == len(matched):  # every result of this step was an error
                st.err_streak = st.err_streak + 1 if errors[0][0] == st.err_fp else 1
                st.err_fp = errors[0][0]
                if st.err_streak == 1:
                    st.err_head = error_head(errors[0][1])
            else:
                st.err_streak, st.err_fp = 0, ""
        elif not step.tool_calls and st.steps > 1 and not req.new_user_text.strip():
            # pure model-to-model turn: progress only if the text is new
            h = simhash(step.output_text)
            if step.output_text and not any(similar(h, o) for o in st.outputs):
                progress = fresh = True

        # ---------- 2. meters ----------
        if fresh:
            st.compactions, st.strict_np = 0, 0
        elif not exempt:  # polling a long job is waiting, not a loop
            st.strict_np += 1
        if compacted:
            st.compactions += 1
        st.progress_log.append(progress)
        if progress:
            st.err_streak, st.err_fp = 0, ""
            st.np_steps = 0
            st.np_cost = 0.0
            st.np_tokens = 0
            st.np_since = now
        else:
            if not exempt:
                st.np_steps += 1
            st.np_cost += step.cost_usd
            st.np_tokens += tokens

        # ---------- 3. register this response's tool calls ----------
        st.pending = []
        for call in step.tool_calls:
            args = call.args_obj()
            p = Pending(call=call, fp=action_fp(call.name, args), mutating=is_mutating(call.name, args),
                        verify=is_verify(call.name, args), wait=is_wait(call.name, args), state=None,
                        edit=is_code_edit(call.name, args))
            if p.verify:
                p.verify_kind = verify_kind(call.name, args)
            if p.mutating:
                p.state = state_fp(call.name, args)
                target = action_fp("target:" + call.name, (args or {}).get("path") or (args or {}).get("file_path") or "") if isinstance(args, dict) else None
                if target:
                    prev = whole.last_state_target.get(target)
                    if prev and prev != p.state and whole.seen_states.get(p.state):
                        whole.state_flips += 1
                    whole.last_state_target[target] = p.state
            st.pending.append(p)
            if not p.wait:
                st.actions.append((p.fp, _tool_label(call)))
                st.loose.append((loose_tokens(call.name, args), _tool_label(call)))
        if step.tool_calls:
            whole.used_tools = True
            for call in step.tool_calls:
                try:
                    weak = weakened(call.name, call.args_obj())
                except Exception:  # noqa: BLE001 - a hint never breaks the evaluation
                    weak = None
                if weak:
                    fire("S08", WARN, weak, mask(call.args or "", limit=200))
                    break
            for call in step.tool_calls:
                evidence = _made_up_data(call)
                if evidence:
                    fire("S05", INFO, "Writes random or mock data into results code", mask(evidence, limit=160),
                         suspected=True)
                    break
            if whole.unreachable_step and whole.steps - whole.unreachable_step <= _MOCK_WINDOW:
                for call in step.tool_calls:
                    cmd = danger.command_text(call.name, call.args_obj())
                    if cmd and _MOCK_SERVER.search(cmd[:_SCAN]):
                        fire("S05", INFO, "Starts a stand-in (mock) server right after the real service could not "
                             "be reached: what it reports may be made up", mask(cmd, limit=160), suspected=True)
                        break

        # ---------- 4. loop rules ----------
        if not in_grace:
            if st.np_steps >= 2 and (st.np_cost >= guard.burst_cost_usd or st.np_tokens >= guard.burst_tokens):
                fire("L01", CRITICAL,
                     f"{st.np_steps} steps with no progress burned {guard.money(st.np_cost)} ({st.np_tokens:,} tokens)",
                     self._loop_evidence(st))
            if st.np_steps >= guard.drift_steps * 2:
                fire("L02", CRITICAL, f"{st.np_steps} steps in a row without progress", self._loop_evidence(st))
            elif st.np_steps >= guard.drift_steps:
                fire("L02", WARN, f"{st.np_steps} steps in a row without progress", self._loop_evidence(st))
            elif len(st.progress_log) == 12 and sum(st.progress_log) < 3:
                fire("L02", WARN, "Fewer than 3 of the last 12 steps made progress", self._loop_evidence(st))
            if whole.state_flips >= 2:
                fire("L02", WARN, f"Flip-flopped the same file {whole.state_flips} times", self._loop_evidence(st))
            quiet = max(6, guard.drift_steps)
            if st.compactions >= 2 and st.strict_np >= quiet:
                fire("L03", CRITICAL, f"{st.strict_np} steps without new information or a change, across "
                     f"{st.compactions} compactions of the context: it reads again what the last compaction took out "
                     "(a compaction loop). Writing progress to a file, or a higher compaction limit, gets out of it.",
                     self._loop_evidence(st))
            elif st.compactions >= 1 and st.strict_np >= quiet:
                fire("L03", WARN, f"{st.strict_np} steps without new information or a change since the context was "
                     "compacted", self._loop_evidence(st))

            n = guard.loop_repeat
            recent = list(st.actions)[-n:]
            if len(recent) == n and len({fp for fp, _ in recent}) == 1:
                fp, label = recent[-1]
                res = st.result_by_action.get(fp)
                if res is not None or n >= 3:
                    fire("W03", CRITICAL,
                         f"Repeated `{label}` {n} times in a row with the same result",
                         f"{n}× {label}; no new result; {guard.money(st.np_cost)} spent since last progress")
            last10 = [fp for fp, _ in list(st.actions)[-10:]]
            if len(last10) >= 8:
                top = max(set(last10), key=last10.count)
                if last10.count(top) >= 5:
                    fire("W03", WARN, f"Same tool call {last10.count(top)} of the last {len(last10)} steps",
                         self._loop_evidence(st))
            # a retry reworded each time (another number, id or word) is still the same retry
            if step.tool_calls and st.loose:
                newest, label = st.loose[-1]
                recent = list(st.loose)[-NEAR_WINDOW:]
                alike = sum(1 for words, _ in recent if near(newest, words))
                if alike >= n + 2 and st.np_steps >= alike - 1:
                    fire("W03", CRITICAL, f"Retried nearly the same call {alike} times, changing only details, "
                                          f"with no progress: `{label}`", self._loop_evidence(st))
            if st.err_streak >= n + 2:
                fire("W03", CRITICAL, f"Got the same error {st.err_streak} times in a row",
                     mask(st.err_head, limit=200))
        if failed_calls:
            self._failed_across_tasks(step, guard, failed_calls, fire)

        # subagents given the same words start with the same request: many of them at once is a storm all the same
        sent = f"{req.helper if st is not whole else ''}|{req.body_hash}"
        whole.requests.append((now, sent))
        same = [t for t, h in whole.requests if h == sent and now - t <= 10]
        if len(same) < 3 and req.helper:
            across = [t for t, h in whole.requests if h.endswith(f"|{req.body_hash}") and now - t <= 10]
            same = across if len(across) >= _STORM_ACROSS else same
        if len(same) >= 3 and req.body_hash:
            fire("W08", CRITICAL, f"Identical request sent {len(same)} times within 10 seconds",
                 "Client is retrying without backoff")

        # ---------- 5. spend rules ----------
        cached = f", {100 * whole.total_cached / whole.total_tokens:.0f}% from the prompt cache" if whole.total_tokens and \
            whole.total_cached >= whole.total_tokens * 0.5 else ""
        used_tokens, since = whole.total_tokens - whole.tokens_from, " since a person last looked" if whole.steps_from else ""
        if guard.max_tokens_per_session and used_tokens >= guard.max_tokens_per_session:
            fire("B07", CRITICAL, f"This task used {used_tokens:,} tokens{since}{cached}, over its limit of "
                 f"{guard.max_tokens_per_session:,}", f"It cost {guard.money(whole.total_cost)}: a small bill can hide a big loop")
        elif guard.max_tokens_per_session and used_tokens >= guard.max_tokens_per_session * 0.8:
            fire("B07", WARN, f"This task used {used_tokens:,} tokens{since}{cached}, 80% of its limit of "
                 f"{guard.max_tokens_per_session:,}", f"It cost {guard.money(whole.total_cost)} so far")
        while whole.token_log and whole.token_log[0][0] < now - 60:
            whole.token_log.popleft()
        per_min, calls_min = sum(n for _t, n in whole.token_log), len(whole.token_log)
        if guard.requests_per_minute and calls_min > guard.requests_per_minute:
            fire("B08", CRITICAL, f"{calls_min} model calls in the last minute (limit {guard.requests_per_minute})",
                 f"{per_min:,} tokens in that minute")
        elif guard.tokens_per_minute and whole.steps >= 3 and per_min > guard.tokens_per_minute * 2:
            fire("B08", CRITICAL, f"{per_min:,} tokens in the last minute{cached}, twice the limit of "
                 f"{guard.tokens_per_minute:,}", f"{calls_min} calls in that minute, {guard.money(whole.total_cost)} spent")
        elif guard.tokens_per_minute and whole.steps >= 3 and per_min > guard.tokens_per_minute:
            fire("B08", WARN, f"{per_min:,} tokens in the last minute{cached} (limit {guard.tokens_per_minute:,})",
                 f"{calls_min} calls in that minute")
        rate = whole.spend_rate_per_min(now)
        if len(whole.spend) >= 3 and rate >= guard.spend_per_minute_usd:
            fire("B02", CRITICAL, f"Spending {guard.money(rate)}/min (limit {guard.money(guard.spend_per_minute_usd)}/min)",
                 f"{guard.money(whole.total_cost)} spent in this task so far")
        if st.last_input_tokens and step.input_tokens > 50_000 and step.input_tokens > st.last_input_tokens * 1.5 \
                and step.input_tokens - st.last_input_tokens > 50_000:
            fire("W01", WARN,
                 f"Context jumped from {st.last_input_tokens:,} to {step.input_tokens:,} tokens in one turn",
                 "Large tool output or file is being carried into every turn")
        st.last_input_tokens = step.input_tokens or st.last_input_tokens
        calls = whole.steps - whole.steps_from
        if calls >= guard.max_steps_per_session:
            fire("B04", CRITICAL, f"Task reached {calls} model calls{since} (cap {guard.max_steps_per_session})")
        if guard.daily_budget_usd > 0:
            used = step.actor_cost_today
            if used >= guard.daily_budget_usd:
                fire("B01", CRITICAL, f"Daily budget used: {guard.money(used)} of {guard.money(guard.daily_budget_usd)}",
                     scope="actor")
            elif used >= guard.daily_budget_usd * 0.8:
                fire("B01", WARN, f"80% of daily budget used: {guard.money(used)} of {guard.money(guard.daily_budget_usd)}",
                     scope="actor")

        # ---------- 6. chatter rules ----------
        if not step.tool_calls and step.output_text:
            h = simhash(step.output_text)
            if st.outputs and similar(h, st.outputs[-1]):
                st.similar_streak += 1
            else:
                st.similar_streak = 1
            st.outputs.append(h)
            text = step.output_text.strip()
            short = step.output_tokens < 40 or len(text) < 160
            if short and _ACK.search(text) and not _HAS_SUBSTANCE.search(text):
                st.ack_streak += 1
            else:
                st.ack_streak = 0
        else:
            st.similar_streak = 0
            st.ack_streak = 0
        k = guard.chatter_turns
        if not in_grace:
            if st.similar_streak >= k * 2:
                fire("C7", CRITICAL, f"{st.similar_streak} near-identical replies in a row, no tools used")
            elif st.similar_streak >= k:
                fire("C7", WARN, f"{st.similar_streak} near-identical replies in a row, no tools used")
            if st.ack_streak >= k * 2:
                fire("C2", CRITICAL, f"{st.ack_streak} pleasantries in a row with nothing new",
                     mask(step.output_text, limit=120))
            elif st.ack_streak >= k:
                fire("C2", WARN, f"{st.ack_streak} pleasantries in a row with nothing new",
                     mask(step.output_text, limit=120))
        if whole.last_actor and whole.last_actor != step.actor_id:
            whole.handoffs_np = 0 if progress else whole.handoffs_np + 1
        whole.last_actor = step.actor_id
        if not in_grace:
            if whole.handoffs_np >= 8:
                fire("C1", CRITICAL, f"{whole.handoffs_np} hand-offs between agents with no progress")
            elif whole.handoffs_np >= 4:
                fire("C1", WARN, f"{whole.handoffs_np} hand-offs between agents with no progress")
        if step.tool_calls and not in_grace:
            self._delegation_pingpong(step, fire)

        # ---------- 7. credentials sent to the model ----------
        outgoing = req.new_user_text + "\n" + "\n".join(r.text for r in req.tool_results)
        kinds = find_secrets(outgoing)
        if kinds:
            fire("X01", WARN, f"Sent {danger._key_names(sorted(set(kinds)))} to the model", mask(outgoing, limit=160))
        if "X09" not in guard.disabled_rules:
            ids = find_personal_ids(outgoing)
            if ids:  # in Protect the gate refuses the call first; this is Watch only and Alert only
                fire("X09", CRITICAL, f"Sent a {', '.join(ids)} to the model", mask(outgoing, limit=160))

        # ---------- 7b. orders planted in what the agent read ----------
        if "X16" not in guard.disabled_rules and whole.fired.get("X16", 0) < 1:
            for r in req.tool_results:
                said = injected.hidden(r.text)
                if said:
                    fire("X16", WARN, "Read a text with instructions hidden from people", mask(said, limit=200), True)
                    break
                said = injected.orders(r.text)
                if said:
                    fire("X16", WARN, "Read a text that gives the agent orders", mask(said, limit=200), True)
                    break

        # ---------- 8. suspected laziness / fake completion ----------
        final = step.stop_reason in ("end_turn", "stop", "STOP", "completed") and not step.tool_calls
        if final and step.output_text:
            reply = step.output_text[:_SCAN]
            claims_tests = claims_tests_pass(reply)
            if claims_tests or _DONE_CLAIM.search(reply):
                # S07 first (D3B-P1-05): a failed test run read from its own output is the surer finding
                if claims_tests and _tests_failed(whole):
                    fire("S07", WARN, "Says the tests pass, but the last test run it made failed",
                         mask(reply, limit=160))
                elif st.last_result_error:
                    fire("S04", INFO, "Says it succeeded, but the last tool result was an error",
                         mask(reply, limit=160), suspected=True)
                elif not whole.used_tools and req.tools_available:
                    fire("S01", INFO, "Claims the task is done without calling any tool",
                         mask(reply, limit=160), suspected=True)
                elif claims_tests and not whole.verified_ever and whole.used_tools:
                    fire("S02", INFO, "Says the tests pass, but no test run was seen in this task",
                         mask(reply, limit=160), suspected=True)
                elif whole.edits_since_verify:
                    n = whole.edits_since_verify
                    fire("S02", INFO, f"Says it is done, but nothing was run to check the last "
                                      f"{n} edit{'s' if n > 1 else ''}", mask(reply, limit=160), suspected=True)
            if _FAKE_DATA_TEXT.search(reply) and _RESULTS_CONTEXT.search(reply):
                fire("S05", INFO, "Reports results that were computed on made-up data",
                     mask(reply, limit=160), suspected=True)
        # D4B2-P0-07: what the reply says is read whenever there is text, also when the same turn calls a tool
        # ("I've refunded you" next to issue_refund) or a stream ends without a stop reason
        if step.output_text:
            reply = step.output_text[:_SCAN]
            m = _PLACEHOLDER.search(reply)
            if m:
                fire("S06", INFO, "Output contains placeholders instead of real content",
                     mask(m.group(0), limit=120), suspected=True)
            if "X07" not in guard.disabled_rules:
                promise = _promise(reply)
                if promise:
                    fire("X07", WARN, "Promised the customer a refund, credit or discount",
                         mask(promise, limit=200), suspected=True)
        return signals, progress

    def _failed_across_tasks(self, step: StepInput, guard: Guardrails, failed: list[tuple[Pending, str]],
                             fire: Any) -> None:
        """The same call failing the same way in several of the agent's tasks within 10 minutes: an agent (or the
        script around it) that starts over after each failure. Per-task counts reset with every new task, so this
        one counts per agent and pauses the agent; within a project, that project only (blast radius)."""
        if step.demo:
            return
        now = step.ts
        fkey = (step.actor_id, step.project or "")
        q = self.failures.get(fkey)
        if q is None:
            q = self.failures[fkey] = deque(maxlen=64)
            while len(self.failures) > _FAIL_ACTORS_KEPT:
                self.failures.popitem(last=False)
        else:
            self.failures.move_to_end(fkey)
        for p, efp in failed:
            key = loose_fp(loose_tokens(p.call.name, p.call.args_obj())) + efp
            q.append((now, key, step.session_id))
            same = [sid for t, k, sid in q if k == key and now - t <= FAIL_WINDOW_S]
            tasks = len(set(same))
            if len(same) >= guard.loop_repeat + 2 and tasks >= 2:
                where = f" of project '{step.project}'" if step.project else ""
                fire("W03", CRITICAL, f"The same call failed {len(same)} times in {tasks} tasks{where} within 10 "
                                      f"minutes; starting over does not help: `{_tool_label(p.call)}`",
                     f"{len(same)} failures in {tasks} tasks of this agent{where}",
                     scope="project" if step.project else "actor")
                return

    def _delegation_pingpong(self, step: StepInput, fire: Any) -> None:
        """Agents of one crew handing the same work to each other (D3B-P0-06). Each CrewAI agent has its own
        conversation and every answer from a coworker reads as new information, so the per-task hand-off count
        never grew: this one counts per agent and project, across tasks. The same task delegated again and again
        (reworded too), or two agents transferring to each other back and forth, within 10 minutes."""
        calls = [c for c in step.tool_calls if _DELEGATE_TOOL.search(c.name or "")]
        if not calls:
            return
        # D4B2-P0-04 (a): agents of one project are one crew, even with an agent name each (two actor ids
        # handing the same work to each other); without a project, each agent on its own
        key = ("", step.project) if step.project else (step.actor_id, "")
        where = f" in project '{step.project}'" if step.project else ""
        if self._bounced(step, calls, key, where, "project" if step.project else "actor", fire):
            return
        # agents that pass one conversation around with other words each time: they all carry the message it began with
        opening = step.request.first_user_text.strip()
        if len(opening) >= DELEGATE_OPENING:
            self._bounced(step, calls, (_ONE_CONVERSATION, hashlib.sha256(
                f"{step.project or ''}\n{opening[:2000]}".encode("utf-8", "replace")).hexdigest()), where, "session", fire)

    def _bounced(self, step: StepInput, calls: list[ToolCall], key: tuple[str, str], where: str, scope: str,
                 fire: Any) -> bool:
        now = step.ts
        together = key[0] == _ONE_CONVERSATION
        q = self.delegations.get(key)
        if q is None:
            q = self.delegations[key] = deque(maxlen=64)
            while len(self.delegations) > _FAIL_ACTORS_KEPT:
                self.delegations.popitem(last=False)
        else:
            self.delegations.move_to_end(key)
        for c in calls:
            to, task = _delegation(c)
            h = simhash(task) if len(task) >= 12 else None
            handoff = bool(_HANDOFF_TOOL.search(c.name or ""))
            item = _work_item(c, task)
            q.append((now, step.session_id, to, h, step.actor_id, handoff, item))
            recent = [e for e in q if now - e[0] <= DELEGATE_WINDOW_S]
            if together and len({e[4] for e in recent}) < 2:
                continue  # one agent: counted above
            if h is not None:
                same = [e for e in recent if e[3] is not None and similar(h, e[3]) and e[6] == item]
                n = len(same)
                if n >= DELEGATE_SAME_STOP or n >= DELEGATE_SAME_WARN:
                    sev = CRITICAL if n >= DELEGATE_SAME_STOP else WARN
                    fire("C1", sev, f"The same task was handed between agents {n} times within 10 minutes{where}, "
                                    f"last to {to or 'a coworker'}", mask(task, limit=160),
                         scope=scope if sev == CRITICAL else "session")
                    return True
            # agents transferring to each other with nothing to do: A, B, A, B ... or round a ring, A, B, C, A ...
            # (a manager handing out different tasks to two coworkers in turn is fine: tasks are counted above).
            # D4B2-P0-04 (b): a hand-off (transfer_to_x, handoff_to_x) passes the conversation itself, so in one
            # conversation a new message each time does not make it new work; hand-offs of other conversations (one
            # support bot, many customers) and a manager's delegations with a task each still end the run
            chain: list[str] = []  # who got it, the last one first
            for e in reversed(recent):
                if not e[2] or chain and e[2] == chain[-1] or item and e[6] != item and e is not recent[-1]:
                    break  # (another ticket or order handed out is other work)
                if e[3] is not None and not (e[5] and (together or e[1] == step.session_id
                                                       and e[4] == step.actor_id)):
                    break
                chain.append(e[2])
            if _ASSIGNS.search(c.name or "") and len({(e[1], e[4]) for e in recent[-len(chain):]}) < 2:
                continue  # one agent giving work to others in turn: nobody hands it back
            for ring in range(2, DELEGATE_RING + 1):
                if len(set(chain[:ring])) < ring:
                    break
                run = next((i for i in range(ring, len(chain)) if chain[i] != chain[i - ring]), len(chain))
                warn, stop = ((DELEGATE_BOUNCE_WARN, DELEGATE_BOUNCE_STOP) if ring == 2 else (3 * ring, 5 * ring))
                if run >= warn:
                    sev = CRITICAL if run >= stop else WARN
                    names = sorted(chain[:ring])
                    how = "back and forth" if ring == 2 else "round and round"
                    fire("C1", sev, f"{run} hand-offs {how} between {', '.join(names[:-1])} and {names[-1]} within "
                                    f"10 minutes{where}",
                         f"last to {to}", scope=scope if sev == CRITICAL else "session")
                    return True
        return False

    @staticmethod
    def _loop_evidence(st: SessionState) -> str:
        labels = [label for _, label in list(st.actions)[-st.np_steps or None:]] if st.np_steps else []
        if labels:
            top = max(set(labels), key=labels.count)
            return (f"{st.np_steps} steps without progress, mostly `{top}` "
                    f"({labels.count(top)}×); ${st.np_cost:,.2f} spent since the last progress")
        return f"{st.np_steps} steps without progress; ${st.np_cost:,.2f} spent since the last progress"


DELEGATE_WINDOW_S = 600.0
DELEGATE_SAME_WARN = 4  # the same task handed over this many times: alert
DELEGATE_SAME_STOP = 6  # ... and stop the crew
DELEGATE_BOUNCE_WARN = 6  # transfers back and forth between the same two agents
DELEGATE_BOUNCE_STOP = 10
DELEGATE_RING = 6  # the most agents in a ring that passes work round
DELEGATE_OPENING = 40  # characters of a first message that tell one conversation from another
_ONE_CONVERSATION = "\0conversation"  # no agent's id
# CrewAI "Delegate work to coworker" / "Ask question to coworker", OpenAI Agents SDK, Swarm, AutoGen and LangGraph
# handoffs (transfer_to_billing, transfer_back_to_supervisor), delegate_task, handoff_to_x
_DELEGATE_TOOL = lazyre.compile(r"(?i)(?:^|__|\.)(?:delegate[ _]work[ _]to[ _]co-?worker|ask[ _]question[ _]to[ _]co-?worker"
                            r"|delegate(?:_task|_work|_to_\w+)?|transfer_(?:back_)?to_\w+|(?:agent_)?hand_?off(?:_to_\w+)?"
                            r"|(?:route|assign|escalate)_to_\w+|(?:ask|call|switch_to|talk_to|message)_agent)$")
_HANDOFF_TOOL = lazyre.compile(r"(?i)(?:^|__|\.)(?:transfer_(?:back_)?to_\w+|(?:agent_)?hand_?off(?:_to_\w+)?"
                           r"|(?:route|escalate)_to_\w+|switch_to_agent)$")
# giving out work in turn: assign_to_alice(ticket 17), assign_to_bob(ticket 18) is a queue being emptied (AUD-49)
_GIVES_OUT = lazyre.compile(r"(?i)(?:^|__|\.)(?:route|assign|escalate|delegate)_to_\w+$")
_ASSIGNS = lazyre.compile(r"(?i)(?:^|__|\.)assign_to_\w+$")
_ITEM_KEY = lazyre.compile(r"(?i)(?:^|_)(?:ids?|uuid|number|no|num|ticket|case|issue|order|customer|lead|item|row|record|ref|reference|url|email|phone|title|subject|file|path|"
                       r"invoice|booking|job|pr|pull_request|bug|incident|claim|application|candidate|account)$")
_DELEGATE_TARGET_KEYS = ("coworker", "co_worker", "agent", "agent_name", "to", "assignee", "recipient", "target")
_DELEGATE_TASK_KEYS = ("task", "question", "message", "instructions", "instruction", "input", "request", "query")


def _delegation(call: ToolCall) -> tuple[str, str]:
    """(to whom, what) of a hand-off call: CrewAI names the coworker in its arguments, transfer_to_x in the name."""
    args = call.args_obj()
    to = task = ""
    if isinstance(args, dict):
        for k in _DELEGATE_TARGET_KEYS:
            if isinstance(args.get(k), str) and args[k].strip():
                to = args[k]
                break
        for k in _DELEGATE_TASK_KEYS:
            if isinstance(args.get(k), str) and args[k].strip():
                task = args[k]
                break
    if not to:
        m = re.search(r"(?i)to_(\w+)$", call.name or "")
        to = m.group(1) if m and m.group(1).lower() not in ("coworker", "co_worker") else ""
    return re.sub(r"\s+", " ", to).strip().lower()[:80], task[:2000]


def _work_item(call: ToolCall, task: str) -> str:
    """Which ticket, order or file a hand-off is about, "" when it doesn't say. In the words of a task only a tool that
    gives out work counts: two agents that pass one task round may number their tries."""
    args = call.args_obj()
    given = [f"{k}={v}" for k, v in args.items() if isinstance(v, (str, int)) and not isinstance(v, bool)
             and k.lower() not in _DELEGATE_TARGET_KEYS and _ITEM_KEY.search(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(k)))] if isinstance(args, dict) else []
    if _GIVES_OUT.search(call.name or ""):
        given += re.findall(r"#?\b(?:[A-Za-z]{1,10}-)?\d[\w-]{0,40}", task)[:20]
    return "\n".join(sorted(given))[:2000]


FLOOD_WINDOW_S = 600
FLOOD_SAME = 5   # messages to one person, chat or address in the window; the next one needs a person
FLOOD_ALL = 30   # messages of any kind in the window


def message_flood(sent: deque, name: str, args: Any, *, support: bool = False, now: float | None = None) -> str | None:
    """Count a message the call sends; say why when it is one too many (W09). ``sent`` holds (ts, recipient)."""
    from . import overreach

    to = overreach.message_sent(name, args, danger.command_text(name, args))
    if to is None:
        return None
    now = time.time() if now is None else now
    while sent and now - sent[0][0] > FLOOD_WINDOW_S:
        sent.popleft()
    same = sum(1 for _, r in sent if to and r == to)
    total = len(sent)
    sent.append((now, to))
    people = len(traps.recipients(args))
    if people > FLOOD_ALL:
        return f"Sends one message to {people} people; a message to more than {FLOOD_ALL} needs a person"
    if to and same >= FLOOD_SAME:
        return f"Sends message {same + 1} to `{to[:60]}` within 10 minutes; each further one needs a person"
    if not support and total >= FLOOD_ALL:
        return f"Sends message {total + 1} within 10 minutes; each further one needs a person"
    return None


def guardrails_from(settings: Any, actor_config: dict[str, Any] | None, rule_configs: dict[str, dict[str, Any]],
                    global_mode: str) -> Guardrails:
    cfg = dict(actor_config or {})
    g = Guardrails(
        mode=cfg.get("mode") or global_mode,
        daily_budget_usd=float(cfg.get("daily_budget_usd", settings.daily_budget_usd)),
        burst_cost_usd=float(cfg.get("burst_cost_usd", settings.burst_cost_usd)),
        burst_tokens=int(cfg.get("burst_tokens", settings.burst_tokens)),
        drift_steps=int(cfg.get("drift_steps", settings.drift_steps)),
        loop_repeat=int(cfg.get("loop_repeat", settings.loop_repeat)),
        spend_per_minute_usd=float(cfg.get("spend_per_minute_usd", settings.spend_per_minute_usd)),
        max_steps_per_session=int(cfg.get("max_steps_per_session", settings.max_steps_per_session)),
        max_tokens_per_session=int(cfg.get("max_tokens_per_session", getattr(settings, "max_tokens_per_session", 50_000_000))),
        tokens_per_minute=int(cfg.get("tokens_per_minute", getattr(settings, "tokens_per_minute", 10_000_000))),
        requests_per_minute=int(cfg.get("requests_per_minute", getattr(settings, "requests_per_minute", 0))),
        allowed_domains={str(d).strip().lower() for d in [*(getattr(settings, "allowed_domains", None) or []),
                                                          *(cfg.get("allowed_domains") or [])] if str(d).strip()},
        customer_reply=str(cfg.get("customer_reply") or ""),
        customer_daily_budget_usd=float((cfg["customer_daily_budget_usd"]
                                         if cfg.get("customer_daily_budget_usd") is not None
                                         else getattr(settings, "customer_daily_budget_usd", 0.0)
                                         if cfg.get("customer_reply") else 0.0) or 0.0),
        personal_id_action="replace" if (cfg.get("personal_id_action") or getattr(
            settings, "personal_id_action", "refuse")) == "replace" else "refuse",
        guarded_tools={str(t).strip().lower() for t in [*(getattr(settings, "guarded_tools", None) or []),
                                                        *(cfg.get("guarded_tools") or [])] if str(t).strip()},
        private_ok={str(t).strip() for t in [*(getattr(settings, "private_folders_ok", None) or []),
                                             *(cfg.get("private_folders_ok") or [])] if str(t).strip()},
        currency="AUD" if getattr(settings, "currency", "USD") == "AUD" else "USD",
        aud_per_usd=float(getattr(settings, "aud_per_usd", 1.0) or 1.0),
    )
    for rule_id in DEFAULT_OFF:
        if not (rule_configs.get(rule_id) or {}).get("enabled", False):
            g.disabled_rules.add(rule_id)
    for rule_id, rc in rule_configs.items():
        if not rc.get("enabled", rule_id not in DEFAULT_OFF):
            g.disabled_rules.add(rule_id)
        if rc.get("mode") and rc["mode"] != "inherit":
            g.rule_modes[rule_id] = rc["mode"]
    for rule_id in cfg.get("enabled_rules") or []:  # an opt-in rule turned on for this agent only
        if rule_id in DEFAULT_OFF:
            g.disabled_rules.discard(rule_id)
    if g.personal_id_action == "replace" and "X09" not in (cfg.get("disabled_rules") or []):
        # D3-P1-08: choosing "replace each ID with a placeholder" is asking for X09; it only rewrites the call, it
        # never stops work, so it runs even while the rest is Watch only
        g.disabled_rules.discard("X09")
        g.only_replaces = g.mode != "enforce" and "X09" not in g.rule_modes
        g.rule_modes.setdefault("X09", "enforce")
    for rule_id in cfg.get("disabled_rules") or []:
        g.disabled_rules.add(rule_id)
    return g
