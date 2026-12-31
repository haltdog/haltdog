"""Runtime settings.

Order of precedence (highest first):
1. values saved from the dashboard (stored in the database, see ``SettingsService``)
2. environment variables ``HALTDOG_*``
3. ``haltdog.yaml`` in the data directory (or the file named by ``HALTDOG_CONFIG``)
4. defaults below
"""

from __future__ import annotations

import json
import math
import os
import re
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field

from . import brand

Mode = Literal["shadow", "enforce"]


class ProviderConfig(BaseModel):
    """An upstream that the proxy can forward to."""

    base_url: str
    protocol: Literal["anthropic", "openai", "gemini"]
    label: str = ""
    # A model on your own hardware (Ollama, vLLM, LM Studio ...): no per-token bill, so costs are $0 and
    # only the loop, token and danger rules apply. Spend rules cannot fire on made-up prices.
    local: bool = False


DEFAULT_PROVIDERS: dict[str, ProviderConfig] = {
    "anthropic": ProviderConfig(base_url="https://api.anthropic.com", protocol="anthropic", label="Anthropic Claude"),
    "openai": ProviderConfig(base_url="https://api.openai.com", protocol="openai", label="OpenAI"),
    # Codex signed in with a ChatGPT plan: OpenAI takes those calls here, and refuses that sign-in at api.openai.com.
    # A call to "openai" that carries it is sent here by itself (proxy/forward.py).
    "chatgpt": ProviderConfig(base_url="https://chatgpt.com/backend-api/codex", protocol="openai",
                              label="ChatGPT plan (Codex)"),
    "gemini": ProviderConfig(
        base_url="https://generativelanguage.googleapis.com", protocol="gemini", label="Google Gemini"
    ),
    "deepseek": ProviderConfig(base_url="https://api.deepseek.com", protocol="openai", label="DeepSeek"),
    "ollama": ProviderConfig(base_url="http://127.0.0.1:11434", protocol="openai", label="Ollama (local)", local=True),
}


class PriceOverride(BaseModel):
    """US$ per million tokens. Cache prices default to the input price (no cache discount assumed)."""

    input: float = Field(ge=0)
    output: float = Field(ge=0)
    cache_read: float | None = Field(default=None, ge=0)
    cache_write: float | None = Field(default=None, ge=0)
    offpeak_factor: float = Field(default=1.0, gt=0, le=1)


class Settings(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8787
    # Other computers on the network: agents on them call through this Haltdog (`haltdog run --lan` listens on
    # every interface), and its dashboard asks them for the password in Settings. This computer needs none.
    lan: bool = False
    data_dir: Path = Field(default_factory=lambda: Path.home() / ".haltdog")
    # Set only when haltdog.yaml could not be read at start and the service ran on the last file that worked (or the
    # defaults) instead of stopping: what was wrong, for the Overview banner. Never written to a file.
    config_problem: str = ""
    database_url: str = ""  # empty -> sqlite file inside data_dir

    # Kill switch behaviour
    mode: Mode = "enforce"  # "shadow" only records what would have been blocked
    fail_open: bool = True  # internal errors never block traffic
    # Hold a blocked dangerous tool call this many seconds for a person to allow it once (Telegram, dashboard
    # or API). 0 = off: block at once. Nobody answering within the time means it is not run (fail-closed).
    approval_wait_s: int = 0
    # Tools that always need a person, by name (shell-style wildcards, any case), e.g. place_order, transfer_*,
    # drop_database. A call to one is held for Allow once when approval_wait_s is on, otherwise blocked.
    guarded_tools: list[str] = Field(default_factory=list)
    private_folders_ok: list[str] = Field(default_factory=list)  # X11: private folders agents may read, "*" for all
    # hosts your agents may send keys and credential files to (your own APIs); others are X06
    allowed_domains: list[str] = Field(default_factory=list)
    # Safe-Share: words taken out of agent names on report cards others will see (client brands), besides
    # project names, which are always taken out
    share_hide_words: list[str] = Field(default_factory=list)
    # IANA time zone for when daily budgets start again ("Australia/Sydney"); empty = midnight UTC (D3-P1-07)
    timezone: str = ""
    # connect an agent tool installed after `haltdog setup`, and models added to one, without being asked
    auto_connect: bool = True
    # An AI model that helps connect tools Haltdog has no code for (adapt.py): "local" (Ollama or LM Studio on this
    # computer), "cloud" (with the key below; it sees names of settings, never values) or "off"
    ai_help: Literal["local", "cloud", "off"] = "local"
    ai_help_secret: str = ""  # the cloud model's key: Anthropic's, or of the address below
    ai_help_url: str = ""  # another cloud: an address that speaks OpenAI's API
    ai_help_model: str = ""  # needed with ai_help_url
    # with --lan: look every half hour which computers are on the local network and show those that work with agents
    # or could, also when nobody ran anything on them (network.py)
    find_computers: bool = True
    weekly_report: bool = True  # Mondays from 09:00 local time: last week's agent health to the alert channels
    # X09 (personal IDs, opt-in): "refuse" the call, or "replace" each ID with a placeholder such as [TFN_1]
    # before it is sent and put the real value back in the answer. The table stays in memory only.
    personal_id_action: str = "refuse"
    # D4B2-P1-06, AUD-54, AUD-58: images, PDFs, audio and other files are not read for personal IDs: "refuse" keeps such calls from the model
    # while X09 is in Protect, also with placeholders; "warn" lets them go and records it on the task
    personal_id_media: str = "refuse"
    allowed_agents: list[str] = Field(default_factory=list)  # when set, other agent names are refused
    allowed_projects: list[str] = Field(default_factory=list)  # when set, calls must name one of these projects
    # An agent that retries a refused call in a loop: from the 4th refusal of one task in a minute, each answer
    # waits 0.5 s, 1 s, 2 s ... up to this many seconds. 0 = answer at once.
    retry_slowdown_s: float = 8.0
    # A warning that a task is looping or burning money, sent to Telegram or the webhook, that nobody answers
    # within this many minutes while the task keeps going pauses the task. Any answer counts: Right call,
    # False alarm, Pause, Resume. 0 = never. Nothing is paused when no alert channel is set up.
    alert_timeout_min: int = 30
    # Blast radius: a project (x-haltdog-project) can have its own daily budget, so one client's runaway job
    # stops that project only. 0 = no project budget; project_budgets overrides it per project name.
    project_daily_budget_usd: float = 0.0
    # B03: each customer a support bot talks to (OpenAI user/safety_identifier, Anthropic metadata.user_id,
    # x-haltdog-user) may spend this much a day; past it only that customer is refused. 0 = no limit.
    customer_daily_budget_usd: float = 0.0
    # B06: what all agents together may spend a day. Per-agent budgets alone can be got round by sending each call
    # under a new agent name (each new name gets a fresh budget); this one counts every agent. 0 = no limit.
    global_daily_budget_usd: float = 0.0
    project_budgets: dict[str, float] = Field(default_factory=dict)
    # Delete finished tasks (their steps, signals and alert records) older than this many days, once at start
    # and every 6 hours. 0 = keep everything. Paused tasks, daily totals and the audit log are always kept.
    retention_days: int = 0
    language: Literal["auto", "en", "zh-Hant", "zh-Hans"] = "auto"  # of the dashboard; auto = as the browser asks
    currency: Literal["USD", "AUD"] = "USD"  # how the dashboard shows money; limits and prices stay in US$
    aud_per_usd: float = 1.54  # set by the user (no network lookups); 1.54 was the rate on 2026-12-22
    rule_timeout_ms: int = 50  # rule evaluation budget; on timeout we fail open
    upstream_timeout_s: float = 600.0
    # H2: when a provider fails one model this many times in a row (429, 529, a 5xx, or not reached), Haltdog answers
    # that model's calls at once with Retry-After for a short pause (5 s, doubling to a minute) instead of sending
    # them, then lets one call through to try. False = always send.
    upstream_breaker: bool = True
    breaker_failures: int = 5
    # H2: a failing model's calls go to another model instead: {"claude-opus-5-6": "claude-sonnet-5-6"}. Empty = never.
    fallback_models: dict[str, str] = Field(default_factory=dict)
    # OpenAI-style streams only report token usage when the request asks for it. For these providers
    # Haltdog asks on the client's behalf (stream_options.include_usage) and hides the extra usage chunk
    # from clients that did not ask, so costs are exact instead of estimated. Empty list = never touch.
    stream_usage_providers: list[str] = Field(default_factory=lambda: ["openai", "deepseek", "ollama"])  # D3-P2-03

    # Privacy: 0 = numbers and fingerprints only, 1 = + masked evidence snippets, 2 = + full content
    record_level: int = 1
    offline: bool = False  # refuse every outbound host that is not a configured upstream or alert channel
    # Security events for a SIEM (R3-03, eventsink.py): one line per refused call. Off by default.
    security_events: bool = False
    security_events_file: bool = True  # data_dir/events/security-YYYYMMDD.jsonl
    security_events_otlp: bool = False  # OTLP logs to OTEL_EXPORTER_OTLP_ENDPOINT (Pro)
    security_events_syslog: str = ""  # host:port for CEF over syslog (Enterprise)
    security_events_syslog_protocol: str = "udp"  # udp or tcp

    # Default per-agent guard rails (each agent can override them in the dashboard)
    daily_budget_usd: float = 50.0
    burst_cost_usd: float = 2.0
    burst_tokens: int = 2_000_000
    drift_steps: int = 6
    loop_repeat: int = 3
    spend_per_minute_usd: float = 5.0
    max_steps_per_session: int = 300
    max_tokens_per_session: int = 50_000_000  # B07, cached tokens included; 0 = no limit
    tokens_per_minute: int = 10_000_000  # B08, one task; 0 = no limit
    requests_per_minute: int = 0  # B08, one task's model calls; 0 = no limit

    # Alerts
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_api_base: str = "https://api.telegram.org"
    telegram_poll: bool = True  # long-poll button presses; works behind NAT, no public URL needed
    webhook_url: str = ""
    webhook_secret: str = ""
    public_url: str = ""  # used in alert links, e.g. http://127.0.0.1:8787

    providers: dict[str, ProviderConfig] = Field(default_factory=lambda: dict(DEFAULT_PROVIDERS))
    # Model prices that add to or correct the built-in table, matched by model-name prefix like it (longest wins):
    #   pricing: {"gpt-5": {"input": 1.25, "output": 10, "cache_read": 0.125}}
    pricing: dict[str, PriceOverride] = Field(default_factory=dict)

    # Demo mode: mount the fake upstream under /demo and seed nothing else
    demo: bool = True

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return database_url(self.database_url)
        return f"sqlite+aiosqlite:///{(self.data_dir / 'haltdog.db').as_posix()}"

    @property
    def dashboard_url(self) -> str:
        return self.public_url or f"http://{self.host}:{self.port}"


_ENV_CASTS: dict[str, Any] = {
    "port": int,
    "fail_open": lambda v: v.lower() in {"1", "true", "yes", "on"},
    "offline": lambda v: v.lower() in {"1", "true", "yes", "on"},
    "security_events": lambda v: v.lower() in {"1", "true", "yes", "on"},
    "security_events_file": lambda v: v.lower() in {"1", "true", "yes", "on"},
    "security_events_otlp": lambda v: v.lower() in {"1", "true", "yes", "on"},
    "security_events_syslog_protocol": lambda v: "tcp" if v.strip().lower() == "tcp" else "udp",
    "lan": lambda v: v.lower() in {"1", "true", "yes", "on"},
    "telegram_poll": lambda v: v.lower() in {"1", "true", "yes", "on"},
    "demo": lambda v: v.lower() in {"1", "true", "yes", "on"},
    "record_level": int,
    "rule_timeout_ms": int,
    "upstream_timeout_s": float,
    "upstream_breaker": lambda v: v.lower() in {"1", "true", "yes", "on"},
    "breaker_failures": int,
    "daily_budget_usd": float,
    "aud_per_usd": float,
    "approval_wait_s": int,
    "alert_timeout_min": int,
    "retention_days": int,
    "project_daily_budget_usd": float,
    "customer_daily_budget_usd": float,
    "global_daily_budget_usd": float,
    "language": lambda v: {"en": "en", "zh-hant": "zh-Hant", "zh-hans": "zh-Hans"}.get(v.strip().lower(), "auto"),
    "currency": lambda v: "AUD" if v.strip().upper() == "AUD" else "USD",
    "burst_cost_usd": float,
    "burst_tokens": int,
    "drift_steps": int,
    "loop_repeat": int,
    "spend_per_minute_usd": float,
    "max_steps_per_session": int,
    "max_tokens_per_session": int,
    "tokens_per_minute": int,
    "requests_per_minute": int,
    "pricing": json.loads,  # HALTDOG_PRICING='{"gpt-5": {"input": 1.25, "output": 10}}'
    "project_budgets": json.loads,
    "guarded_tools": lambda v: [t.strip() for t in v.split(",") if t.strip()],  # HALTDOG_GUARDED_TOOLS=a,b*
    "private_folders_ok": lambda v: [t.strip() for t in v.split(",") if t.strip()],  # HALTDOG_PRIVATE_FOLDERS_OK
    "allowed_domains": lambda v: [t.strip() for t in re.split(r"[\s,]+", v) if t.strip()],  # HALTDOG_ALLOWED_DOMAINS
    "timezone": lambda v: v.strip(),  # HALTDOG_TIMEZONE
    "share_hide_words": lambda v: [t.strip() for t in v.split(",") if t.strip()],  # HALTDOG_SHARE_HIDE_WORDS
    "personal_id_action": lambda v: "replace" if v.strip().lower() == "replace" else "refuse",
    "personal_id_media": lambda v: "warn" if v.strip().lower() == "warn" else "refuse",  # HALTDOG_PERSONAL_ID_MEDIA
    "allowed_agents": lambda v: [t.strip() for t in v.split(",") if t.strip()],  # HALTDOG_ALLOWED_AGENTS=a,b*
    "allowed_projects": lambda v: [t.strip() for t in v.split(",") if t.strip()],
}


# Ranges for the numbers a person can set: in the dashboard, per agent, in haltdog.yaml or the environment.
# A value outside them would quietly switch a rule off (a negative or NaN budget) or make it fire on every
# call (loop_repeat 0, a step cap of 0). (low, high, whole number?, the dashboard's name for it)
LIMITS: dict[str, tuple[float, float, bool, str]] = {
    "daily_budget_usd": (0, 1e9, False, "Daily budget (US$)"),  # 0 = no daily budget
    "project_daily_budget_usd": (0, 1e9, False, "Project daily budget (US$)"),
    "customer_daily_budget_usd": (0, 1e9, False, "Daily budget per customer of a support bot (US$)"),
    "global_daily_budget_usd": (0, 1e9, False, "Daily budget for all agents together (US$)"),
    "burst_cost_usd": (0.01, 1e9, False, "Stop after wasting (US$)"),
    "spend_per_minute_usd": (0.01, 1e9, False, "Max spend per minute (US$)"),
    "burst_tokens": (1_000, 10_000_000_000, True, "Stop after wasting (tokens)"),
    "drift_steps": (2, 100_000, True, "Steps without progress"),
    "loop_repeat": (2, 1_000, True, "Identical calls in a row"),
    "max_steps_per_session": (1, 10_000_000, True, "Max model calls per task"),
    "max_tokens_per_session": (0, 1e13, True, "Max tokens per task, cached included"),  # 0 = no limit
    "tokens_per_minute": (0, 1e12, True, "Max tokens per minute, cached included"),  # 0 = no limit
    "requests_per_minute": (0, 100_000, True, "Max model calls per minute"),  # 0 = no limit
    "record_level": (0, 2, True, "Record level"),
    "retention_days": (0, 3650, True, "Keep finished tasks (days)"),  # 0 = keep everything
    "approval_wait_s": (0, 300, True, "Ask me before dangerous actions (seconds)"),  # 0 = off
    "aud_per_usd": (0.1, 10, False, "A$ per US$"),
    "retry_slowdown_s": (0, 60, False, "Slow down repeated refusals (seconds)"),  # 0 = off
    "alert_timeout_min": (0, 1440, True, "Pause when nobody answers an alert (minutes)"),  # 0 = never
}


def check_limit(key: str, value: Any) -> float | int:
    """``value`` as a number within LIMITS[key]; ValueError with a reason a person can act on otherwise."""
    low, high, whole, label = LIMITS[key]
    try:
        if isinstance(value, bool):
            raise ValueError
        num = float(value)
        if not math.isfinite(num) or (whole and num != int(num)):
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"{label} ({key}) must be a {'whole ' if whole else ''}number, not {value!r}") from None
    if not low <= num <= high:
        def show(x: float) -> str:
            return f"{x:,.0f}" if x == int(x) else f"{x:g}"
        raise ValueError(f"{label} ({key}) must be between {show(low)} and {show(high)}, not {value!r}")
    return int(num) if whole else num


def ollama_url(value: str, own_port: int) -> str | None:
    """Ollama's own OLLAMA_HOST (host, host:port or a URL) as the Ollama provider's address. 0.0.0.0 (Ollama
    listening everywhere) means this machine. An address that is Haltdog itself (OLLAMA_HOST pointed at the
    proxy so the ollama client goes through it) is ignored: it would send Haltdog's calls back to itself."""
    v = value.strip()
    if not v:
        return None
    if "://" not in v:
        v = "http://" + v
    try:
        u = urlparse(v)
        port = u.port or (443 if u.scheme == "https" else 11434)
    except ValueError:
        return None
    if u.scheme not in ("http", "https"):
        return None
    host = u.hostname or "127.0.0.1"
    if host in ("0.0.0.0", "::"):
        host = "127.0.0.1"
    path = u.path.rstrip("/")
    if path.endswith("/ollama") or (port == own_port and host in ("127.0.0.1", "localhost", "::1")):
        return None
    return f"{u.scheme}://{f'[{host}]' if ':' in host else host}:{port}{path}"


# libpq settings hosts put in their addresses (Neon, Supabase, Heroku, Render): asyncpg takes sslmode as ssl and
# target_session_attrs; the rest (channel_binding, application_name, connect_timeout ...) only matter to libpq
_ASYNCPG_NAMES = {"sslmode": "ssl", "target_session_attrs": "target_session_attrs"}


def database_url(url: str) -> str:
    """The address as SQLAlchemy's async engine needs it (D3B-P1-03): postgres:// and postgresql:// (what hosts
    and `DATABASE_URL` give) use asyncpg, sqlite:/// uses aiosqlite. Addresses that name a driver are kept.
    A host's ``?sslmode=require`` becomes ``ssl=require`` and libpq-only settings are left out: asyncpg refuses
    to connect with them."""
    from urllib.parse import parse_qsl, urlencode

    url = url.strip()
    for bare in ("postgres://", "postgresql://"):
        if url.startswith(bare):
            base, _, query = url[len(bare):].partition("?")
            pairs = [(_ASYNCPG_NAMES[k], v) for k, v in parse_qsl(query, keep_blank_values=True) if k in _ASYNCPG_NAMES]
            return "postgresql+asyncpg://" + base + ("?" + urlencode(pairs) if pairs else "")
    if url.startswith("sqlite://"):
        return "sqlite+aiosqlite://" + url[len("sqlite://"):]
    return url


LAST_GOOD = ".last-good"


def config_path(env: dict[str, str] | None = None) -> Path:
    env = dict(os.environ if env is None else env)
    data_dir = Path(env.get(f"{brand.ENV_PREFIX}DATA_DIR", str(Settings().data_dir))).expanduser()
    return Path(env.get(f"{brand.ENV_PREFIX}CONFIG", str(data_dir / "haltdog.yaml"))).expanduser()


def _say_problem(exc: Exception) -> str:
    """Where and what, without the text of the line: it may hold a key."""
    mark = getattr(exc, "problem_mark", None)
    if isinstance(exc, yaml.YAMLError) and mark is not None:
        text = f"{getattr(exc, 'problem', None) or 'not valid YAML'} at line {mark.line + 1}, column {mark.column + 1}"
    elif hasattr(exc, "errors") and callable(exc.errors):  # pydantic: the field and the rule, not the value
        try:
            text = "; ".join(f"{'.'.join(str(p) for p in e.get('loc', ()))}: {e.get('msg', '')}" for e in exc.errors())
        except Exception:  # noqa: BLE001 - a message is all this is for
            text = type(exc).__name__
    else:
        text = str(exc)
    text = " ".join(text.split())
    return text[:300] + ("…" if len(text) > 300 else "")


def own_data_dir(path: Path) -> None:
    """The data folder holds snippets of prompts and the audit log: only its owner may read it. Earlier versions'
    setup could leave ~/.haltdog readable by the computer's other users. A folder chosen with HALTDOG_DATA_DIR keeps
    the permissions it was given (doctor mentions them)."""
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix" and path == Path.home() / f".{brand.SLUG}":
            st = path.stat()
            if st.st_uid == os.getuid() and st.st_mode & 0o077:
                os.chmod(path, 0o700)
    except (OSError, RuntimeError):
        pass  # the writable check says what is wrong


def load_settings_for_service(env: dict[str, str] | None = None, **overrides: Any) -> Settings:
    """Settings for Haltdog running as a service. A typo in haltdog.yaml must not stop it: launchd or systemd would
    start it again and again, and every agent `setup` connected would lose its models meanwhile. So it runs on the
    last haltdog.yaml that worked (kept as haltdog.yaml.last-good), else on the defaults, and says what was wrong.
    A file that works is kept as the new last-good one."""
    env = dict(os.environ if env is None else env)
    cfg = config_path(env)
    good = cfg.with_name(cfg.name + LAST_GOOD)
    try:
        settings = load_settings(env, **overrides)
    except (ValueError, yaml.YAMLError) as exc:
        problem = _say_problem(exc)
        key = f"{brand.ENV_PREFIX}CONFIG"
        tries = ([(good, "the last settings that worked")] if good.is_file() else []) + [
            (cfg.with_name(cfg.name + ".absent"), "the default settings")]
        for path, what in tries:
            try:
                settings = load_settings({**env, key: str(path)}, **overrides)
            except (ValueError, yaml.YAMLError):
                continue
            return settings.model_copy(update={"config_problem": f"{cfg} could not be read ({problem}), so "
                                                                 f"{brand.NAME} runs on {what}. Fix the file and "
                                                                 f"restart {brand.NAME}."})
        raise
    try:
        if cfg.is_file() and (not good.is_file() or good.read_bytes() != cfg.read_bytes()):
            good.write_bytes(cfg.read_bytes())
            os.chmod(good, cfg.stat().st_mode & 0o777)
    except OSError:
        pass  # a read-only folder: nothing to keep, nothing lost
    return settings


def load_settings(env: dict[str, str] | None = None, **overrides: Any) -> Settings:
    env = dict(os.environ if env is None else env)
    data: dict[str, Any] = {}

    data_dir = Path(env.get(f"{brand.ENV_PREFIX}DATA_DIR", str(Settings().data_dir))).expanduser()
    cfg_path = config_path(env)
    if cfg_path.is_file():
        loaded = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"{cfg_path} must contain a mapping")
        data.update(loaded)

    for field in Settings.model_fields:
        key = f"{brand.ENV_PREFIX}{field.upper()}"
        if key in env and field != "providers":
            raw = env[key]
            data[field] = _ENV_CASTS.get(field, str)(raw)

    # D3B-P1-03: hosts such as Render, Railway, Heroku and Fly hand the database over as DATABASE_URL. Only Haltdog's
    # own image reads it: on a computer that variable may belong to another app, whose database is not Haltdog's.
    if (not data.get("database_url") and env.get(f"{brand.ENV_PREFIX}IN_CONTAINER") == "1"
            and env.get("DATABASE_URL", "").strip()):
        data["database_url"] = env["DATABASE_URL"].strip()

    own = set(data.get("providers") or {})
    from .upstreams import load as kept_upstreams

    kept = kept_upstreams(Path(overrides.get("data_dir") or data.get("data_dir") or data_dir).expanduser())
    if "providers" in data or kept:
        merged = {**DEFAULT_PROVIDERS, **kept}
        for name, value in (data.get("providers") or {}).items():
            merged[name] = ProviderConfig.model_validate(value)
        data["providers"] = merged
    # Ollama's own variable says where Ollama is (in Docker: http://host.docker.internal:11434); a providers
    # entry in haltdog.yaml wins.
    url = ollama_url(env.get("OLLAMA_HOST", ""), int(data.get("port") or Settings.model_fields["port"].default))
    if url and "ollama" not in own:
        providers = dict(data.get("providers") or DEFAULT_PROVIDERS)
        providers["ollama"] = DEFAULT_PROVIDERS["ollama"].model_copy(update={"base_url": url})
        data["providers"] = providers

    data.setdefault("data_dir", data_dir)
    data.update(overrides)
    for key in LIMITS:
        if data.get(key) is not None:
            data[key] = check_limit(key, data[key])
    if isinstance(data.get("project_budgets"), dict):
        data["project_budgets"] = {k: check_limit("project_daily_budget_usd", v) for k, v in data["project_budgets"].items()}
    return Settings.model_validate(data)
