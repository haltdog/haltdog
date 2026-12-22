"""Database tables. Portable between SQLite and Postgres.

Conventions: ids are sortable text (ULID), times are UTC milliseconds (BigInteger),
flexible fields are JSON.
"""

from __future__ import annotations

import os
import time

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
)

metadata = MetaData()

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def now_ms() -> int:
    return int(time.time() * 1000)


def new_id(prefix: str = "") -> str:
    """ULID-style id: 48-bit time + 80 random bits, Crockford base32, lexicographically sortable."""
    value = (now_ms() << 80) | int.from_bytes(os.urandom(10), "big")
    chars = []
    for _ in range(26):
        chars.append(_CROCKFORD[value & 31])
        value >>= 5
    return prefix + "".join(reversed(chars))


actors = Table(
    "actors",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(200), nullable=False),
    Column("tool", String(100), nullable=False, default="api"),
    Column("machine", String(200), nullable=False, default="local"),
    Column("billing", String(20), nullable=False, default="metered"),  # metered | subscription | local
    Column("parent_id", String(64), nullable=True),
    Column("paused", Boolean, nullable=False, default=False),
    Column("pause_reason", Text, nullable=True),
    Column("config", JSON, nullable=False, default=dict),  # per-agent guard rail overrides
    Column("created_ms", BigInteger, nullable=False),
    Column("last_seen_ms", BigInteger, nullable=False),
)

sessions = Table(
    "sessions",
    metadata,
    Column("id", String(80), primary_key=True),
    Column("actor_id", String(64), ForeignKey("actors.id"), nullable=False),
    Column("source", String(20), nullable=False, default="proxy"),
    Column("provider", String(40), nullable=True),
    Column("model", String(120), nullable=True),
    Column("title", Text, nullable=True),
    Column("started_ms", BigInteger, nullable=False),
    Column("last_ms", BigInteger, nullable=False),
    Column("status", String(20), nullable=False, default="active"),  # active | paused | ended
    Column("light", String(10), nullable=False, default="green"),  # green | yellow | red
    Column("steps", Integer, nullable=False, default=0),
    Column("input_tokens", BigInteger, nullable=False, default=0),
    Column("output_tokens", BigInteger, nullable=False, default=0),
    Column("cache_read_tokens", BigInteger, nullable=False, default=0),
    Column("cache_write_tokens", BigInteger, nullable=False, default=0),
    Column("cost_usd", Float, nullable=False, default=0.0),
    Column("equiv_cost", Boolean, nullable=False, default=False),  # True when billed by subscription
    Column("saved_usd", Float, nullable=False, default=0.0),
    Column("meta", JSON, nullable=False, default=dict),
    # Blast-radius tree org -> client -> project -> agent (patch #9/#20). project comes from x-haltdog-project;
    # client_id and org_id are reserved for teams and are empty for now. Added in 0.1.1: see ADDED_COLUMNS.
    Column("project", String(100), nullable=True),
    Column("client_id", String(100), nullable=True),
    Column("org_id", String(64), nullable=True),
)
Index("ix_sessions_last", sessions.c.last_ms)
Index("ix_sessions_actor", sessions.c.actor_id)
Index("ix_sessions_project", sessions.c.project)

# Columns added after a release. create_all() makes new databases whole but never changes an existing table,
# so SqlRepository.init() adds these to databases made by an older version (nullable, so no data is touched).
ADDED_COLUMNS: dict[str, tuple[str, ...]] = {"sessions": ("project", "client_id", "org_id")}

steps = Table(
    "steps",
    metadata,
    Column("id", String(40), primary_key=True),
    Column("session_id", String(80), ForeignKey("sessions.id"), nullable=False),
    Column("seq", Integer, nullable=False),
    Column("kind", String(20), nullable=False, default="model_call"),
    Column("provider", String(40), nullable=True),
    Column("model", String(120), nullable=True),
    Column("status_code", Integer, nullable=True),
    Column("blocked", Boolean, nullable=False, default=False),
    Column("stream", Boolean, nullable=False, default=False),
    Column("input_tokens", Integer, nullable=False, default=0),
    Column("output_tokens", Integer, nullable=False, default=0),
    Column("cache_read_tokens", Integer, nullable=False, default=0),
    Column("cache_write_tokens", Integer, nullable=False, default=0),
    Column("cost_usd", Float, nullable=False, default=0.0),
    Column("estimated", Boolean, nullable=False, default=False),
    Column("latency_ms", Float, nullable=True),
    Column("ttft_ms", Float, nullable=True),
    Column("tokens_per_s", Float, nullable=True),
    Column("rule_ms", Float, nullable=True),
    Column("stop_reason", String(40), nullable=True),
    Column("error_kind", String(40), nullable=True),
    Column("progress", Boolean, nullable=True),
    Column("tool_calls", JSON, nullable=False, default=list),
    Column("fingerprints", JSON, nullable=False, default=dict),
    Column("evidence", JSON, nullable=False, default=dict),
    Column("created_ms", BigInteger, nullable=False),
)
Index("ix_steps_session", steps.c.session_id, steps.c.seq)
Index("ix_steps_created", steps.c.created_ms)

signals = Table(
    "signals",
    metadata,
    Column("id", String(40), primary_key=True),
    Column("session_id", String(80), ForeignKey("sessions.id"), nullable=False),
    Column("step_id", String(40), nullable=True),
    Column("actor_id", String(64), nullable=True),
    Column("label", String(40), nullable=False),
    Column("rule_id", String(20), nullable=False),
    Column("severity", String(10), nullable=False),  # info | warn | critical
    Column("source", String(10), nullable=False, default="rule"),  # rule | audit | human
    Column("suspected", Boolean, nullable=False, default=False),
    Column("summary", Text, nullable=False),
    Column("evidence", Text, nullable=True),
    Column("disposition", String(20), nullable=False, default="logged"),  # logged | alerted | paused | shadow | blocked | also (extra reason for a stop)
    Column("feedback", String(10), nullable=True),  # correct | incorrect
    Column("created_ms", BigInteger, nullable=False),
)
Index("ix_signals_created", signals.c.created_ms)
Index("ix_signals_session", signals.c.session_id)

actions = Table(
    "actions",
    metadata,
    Column("id", String(40), primary_key=True),
    Column("session_id", String(80), nullable=True),
    Column("actor_id", String(64), nullable=True),
    Column("kind", String(20), nullable=False),  # pause | resume | extend | block | shadow_block
    Column("by", String(40), nullable=False),  # rule | dashboard | telegram | api
    Column("reason", Text, nullable=True),
    Column("rule_id", String(20), nullable=True),
    Column("saved_usd", Float, nullable=False, default=0.0),
    Column("latency_ms", Float, nullable=True),
    Column("created_ms", BigInteger, nullable=False),
)
Index("ix_actions_created", actions.c.created_ms)

rules_config = Table(
    "rules_config",
    metadata,
    Column("rule_id", String(20), primary_key=True),
    Column("enabled", Boolean, nullable=False, default=True),
    Column("mode", String(10), nullable=False, default="inherit"),  # inherit | shadow | alert | enforce
    Column("params", JSON, nullable=False, default=dict),
    Column("updated_ms", BigInteger, nullable=False),
)

meter_daily = Table(
    "meter_daily",
    metadata,
    Column("day", String(10), primary_key=True),
    Column("actor_id", String(64), primary_key=True),
    Column("requests", Integer, nullable=False, default=0),
    Column("input_tokens", BigInteger, nullable=False, default=0),
    Column("output_tokens", BigInteger, nullable=False, default=0),
    Column("cost_usd", Float, nullable=False, default=0.0),
    Column("blocked", Integer, nullable=False, default=0),
    Column("saved_usd", Float, nullable=False, default=0.0),
)

audit_log = Table(
    "audit_log",
    metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("ts_ms", BigInteger, nullable=False),
    Column("who", String(40), nullable=False),
    Column("event", String(60), nullable=False),
    Column("detail", JSON, nullable=False, default=dict),
    Column("prev_hash", String(64), nullable=False),
    Column("hash", String(64), nullable=False),
)

settings_kv = Table(
    "settings",
    metadata,
    Column("key", String(80), primary_key=True),
    Column("value", JSON, nullable=True),
    Column("updated_ms", BigInteger, nullable=False),
)

alerts_log = Table(
    "alerts_log",
    metadata,
    Column("id", String(40), primary_key=True),
    Column("channel", String(20), nullable=False),
    Column("signal_id", String(40), nullable=True),
    Column("session_id", String(80), nullable=True),
    Column("ok", Boolean, nullable=False),
    Column("detail", Text, nullable=True),
    Column("created_ms", BigInteger, nullable=False),
)
