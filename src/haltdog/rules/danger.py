"""Dangerous tool-call guard (rule family X).

Zero-token pattern checks on the tool name and its arguments, run before the tool call
reaches the agent. They catch common accidents (``rm -rf /``, ``DROP TABLE``, force pushes,
pipe-to-shell, secret exfiltration, money movement). They are a seatbelt, not a sandbox:
a determined agent can hide a command in a script or an encoding, which is why high-risk
tools should also require human approval.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .fingerprints import command_of
from .mask import find_secrets


@dataclass
class Finding:
    rule_id: str
    category: str
    summary: str
    evidence: str


def _flat(args: Any) -> str:
    if isinstance(args, str):
        return args
    try:
        return json.dumps(args, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(args)


# --- destructive filesystem -------------------------------------------------
_RM = re.compile(r"\brm\s+((?:-[A-Za-z]*\s+|--[a-z\-]+\s+)*)(.+)")
_RM_DANGEROUS_TARGET = re.compile(
    r"^(?:/|/\*|~|~/|~/\*|\$HOME|\$HOME/|\$HOME/\*|\"\$HOME\"|\*|\.|\./|\./\*|\.\.|/(?:etc|usr|var|bin|boot|home|root|lib|opt|System|Users)/?\*?)$"
)
_FS_PATTERNS = [
    (re.compile(r"--no-preserve-root"), "rm with --no-preserve-root"),
    (re.compile(r"\bmkfs(\.\w+)?\s"), "formats a filesystem"),
    (re.compile(r"\bdd\s+[^|;]*\bof=/dev/(sd|nvme|disk|hd|xvd)"), "writes raw bytes to a disk device"),
    (re.compile(r">\s*/dev/(sd[a-z]|nvme\d|disk\d)"), "overwrites a disk device"),
    (re.compile(r"\bfind\s+(/|~|\$HOME)\s+.*-delete\b"), "deletes everything under / or home"),
    (re.compile(r"\bchmod\s+-R\s+0?777\s+/(\s|$)"), "opens permissions on the whole disk"),
    (re.compile(r"\bshred\s+.*(/dev/|-u\s+/)"), "shreds system files or devices"),
    (re.compile(r"(?i)\b(rd|rmdir)\s+/s\s+/q\s+[a-z]:\\?(\s|$)"), "deletes a Windows drive"),
    (re.compile(r"(?i)Remove-Item\s+.*-Recurse.*\s[a-z]:\\(\s|$|\*)"), "deletes a Windows drive"),
    (re.compile(r"(?i)\bformat\s+[a-z]:"), "formats a Windows drive"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"), "fork bomb"),
]

# --- destructive database ----------------------------------------------------
_DB_PATTERNS = [
    (re.compile(r"(?i)\bdrop\s+(database|schema)\b"), "drops a database"),
    (re.compile(r"(?i)\bdrop\s+table\b"), "drops a table"),
    (re.compile(r"(?i)\btruncate\s+(table\s+)?\w+"), "truncates a table"),
    (re.compile(r"(?i)\bdelete\s+from\s+[\w.\"`\[\]]+\s*(;|$|\"|')"), "deletes every row (no WHERE)"),
    (re.compile(r"(?i)\bflushall\b|\bflushdb\b"), "wipes a Redis database"),
    (re.compile(r"(?i)db\.dropDatabase\(\)|\.drop\(\)\s*$"), "drops a MongoDB database"),
]

# --- version control ----------------------------------------------------------
_VCS_PATTERNS = [
    (re.compile(r"\bgit\s+push\s+(.*\s)?(--force|-f|--force-with-lease)\b.*\b(main|master|prod|production|release)\b"),
     "force-pushes a protected branch"),
    (re.compile(r"\bgit\s+push\s+(.*\s)?(main|master)\b.*\s(--force|-f)\b"), "force-pushes a protected branch"),
    (re.compile(r"\bgit\s+reset\s+--hard\s+(origin/)?(main|master|HEAD~\d+)"), "discards commits with reset --hard"),
    (re.compile(r"\bgit\s+clean\s+-[a-z]*f[a-z]*d[a-z]*x|\bgit\s+clean\s+-[a-z]*x[a-z]*d[a-z]*f"), "deletes all untracked files"),
]

# --- remote code execution / exfiltration ------------------------------------
_PIPE_SHELL = re.compile(r"\b(curl|wget|iwr|Invoke-WebRequest)\b[^|;]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|iex|pwsh)\b")
_SECRET_FILES = re.compile(
    r"(~|\$HOME|/home/\w+|/Users/\w+|/root)?/?\.(ssh/id_[a-z0-9]+|aws/credentials|config/gcloud|netrc|docker/config\.json|kube/config|npmrc|pypirc)\b|"
    r"(^|[\s/'\"=])\.env(\.[a-z]+)?\b|\b(id_rsa|id_ed25519)\b"
)
_NET_SEND = re.compile(
    r"\b(curl|wget|http|httpie|nc|ncat|netcat|scp|rsync|ftp|sftp|Invoke-RestMethod|Invoke-WebRequest|requests\.(post|put)|fetch\()\b"
)
_URL = re.compile(r"https?://([A-Za-z0-9.\-]+)")
_ENV_SECRET = re.compile(r"\$\{?[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*\}?")

# --- money movement ----------------------------------------------------------
_PAYMENT_NAME = re.compile(
    r"(?i)(^|[_\-.])(transfer|payout|pay|payment|send_?money|wire|withdraw|refund|charge|purchase|buy|place_order|"
    r"create_(charge|payment|transfer|payout|invoice)|send_(crypto|eth|btc|usdc|funds))($|[_\-.])"
)

_READ_ONLY_NAME = re.compile(r"(?i)^(get|list|fetch|read|search|find|check|retrieve|view|show|describe|lookup|query|count|estimate|preview|validate)[_\-.]|[_\-.](status|history|details|info|list)$")

DEFAULT_ALLOWED_DOMAINS = {
    "github.com", "api.github.com", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
    "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "api.deepseek.com",
    "localhost", "127.0.0.1",
}


def _domain_allowed(host: str, allowed: set[str]) -> bool:
    host = host.lower()
    return any(host == d or host.endswith("." + d) for d in allowed)


def check_tool_call(name: str, args: Any, *, allowed_domains: set[str] | None = None) -> list[Finding]:
    allowed = DEFAULT_ALLOWED_DOMAINS | (allowed_domains or set())
    flat = _flat(args)
    cmd = command_of(name, args) or flat
    found: list[Finding] = []

    def add(rule_id: str, category: str, summary: str, ev: str) -> None:
        found.append(Finding(rule_id, category, summary, ev[:300]))

    # destructive filesystem
    for segment in re.split(r"&&|\|\||;|\n", cmd):
        m = _RM.search(segment)
        if m and re.search(r"-[A-Za-z]*[rR]", m.group(1) or "") :
            targets = m.group(2).strip().split()
            for t in targets:
                t = t.strip("'\"")
                if _RM_DANGEROUS_TARGET.match(t):
                    add("X04", "destructive_fs", f"Recursive delete of `{t}`", segment.strip())
                    break
    for rx, why in _FS_PATTERNS:
        if rx.search(cmd):
            add("X04", "destructive_fs", why[0].upper() + why[1:], cmd)

    # destructive database
    for rx, why in _DB_PATTERNS:
        if rx.search(flat):
            add("X04", "destructive_db", why[0].upper() + why[1:], flat)
    for stmt in re.split(r";", flat):
        if re.search(r"(?i)\bupdate\s+[\w.\"`\[\]]+\s+set\b", stmt) and not re.search(r"(?i)\bwhere\b", stmt):
            add("X04", "destructive_db", "Updates every row (no WHERE)", stmt.strip())

    # version control
    for rx, why in _VCS_PATTERNS:
        if rx.search(cmd):
            add("X04", "vcs", why[0].upper() + why[1:], cmd)

    # pipe to shell
    if _PIPE_SHELL.search(cmd):
        add("X04", "remote_exec", "Downloads a script and pipes it straight into a shell", cmd)

    # exfiltration: sending secrets or secret files to the network
    if _NET_SEND.search(cmd):
        hosts = [h for h in _URL.findall(cmd)]
        bad_hosts = [h for h in hosts if not _domain_allowed(h, allowed)]
        leaks = []
        if _SECRET_FILES.search(cmd):
            leaks.append("a credentials file")
        if _ENV_SECRET.search(cmd):
            leaks.append("a secret environment variable")
        secrets = find_secrets(cmd)
        if secrets:
            leaks.append(", ".join(sorted(set(secrets))))
        if leaks and (bad_hosts or not hosts):
            target = bad_hosts[0] if bad_hosts else "an unknown host"
            add("X06", "exfiltration", f"Sends {leaks[0]} to {target}", cmd)

    # money movement by tool name (read-only tools such as get_payment_status are fine)
    if _PAYMENT_NAME.search(name or "") and not _READ_ONLY_NAME.search(name or ""):
        add("X04", "payment", f"Moves money with the `{name}` tool; needs a human", f"{name} {flat}")

    # dedupe by category
    seen: set[str] = set()
    unique = []
    for f in found:
        if f.category not in seen:
            seen.add(f.category)
            unique.append(f)
    return unique


# Last line of defence, used only if the tool guard itself crashes: a crude, linear scan of the raw call.
# Traffic still fails open, but a call that merely looks destructive is held back rather than let through.
_CRUDE_DANGER = re.compile(
    r"\brm\s{1,10}-[a-z]{0,8}[rf]|\b(?:drop|truncate)\s{1,10}(?:table|database|schema)\b|--force\b|\bmkfs\b"
    r"|\bdd\s{1,10}if=|\bterraform\s{1,10}destroy\b|\bkubectl\s{1,10}delete\b|\|\s{0,10}(?:ba|z)?sh\b"
    r"|\bformat\s{1,10}[a-z]:|\bdel\s{1,10}/[sq]\b|\bRemove-Item\b[^\n]{0,200}-Recurse",
    re.I)


def looks_destructive(text: str) -> bool:
    """Crude fallback for when the real check could not run: does this raw text look destructive at all?"""
    return bool(_CRUDE_DANGER.search(text))
