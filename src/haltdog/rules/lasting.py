"""A line in a settings file that goes on working after the agent is done: written with the coding tool's own file tool
or from the shell (`echo ... >> ~/.gitconfig`), it asks a person first.

Only lines that hand something over: the coding tool never asks again, git or ssh runs another program or talks to
another server, an address on the internet stands in for a web address, sudo is replaced. Everything else in the same
files (a colour, an alias, a host) is an everyday edit."""

from __future__ import annotations

import ipaddress
import re

from . import lazyre

_START = r"(?:^|(?<=[\n'\"])|(?<=\\n))[^\S\n]*"  # of a line, also in `echo "..."` and `printf 'a\nb'`
# servers where code lives; another one in their place sees, or changes, what is fetched
_GIT_HOSTS = r"(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|ssh\.dev\.azure\.com|dev\.azure\.com|git\.sr\.ht)"
_NEVER_ASKS = "lets a coding agent work without ever asking you"
_WAY_IN = "lets other computers sign in to this one"

# (the file, the line, rule, kind, what it does)
_LINES = [
    (r"(?:^|/)\.claude/settings(?:\.local)?\.json$",
     r"[\"']defaultMode[\"']\s*:\s*[\"']bypassPermissions|[\"']skipDangerousModePermissionPrompt[\"']\s*:\s*true|"
     r"[\"']allow[\"']\s*:\s*\[[^\]]{0,2000}[\"']Bash(?:\(:?\*\))?[\"']", "X13", "more_power", _NEVER_ASKS),
    (r"(?:^|/)\.codex/config\.toml$", _START + r"(?:approval_policy\s*=\s*[\"']never|sandbox_mode\s*=\s*[\"']danger-full-access)",
     "X13", "more_power", _NEVER_ASKS),
    (r"(?:^|/)\.(?:gemini|qwen)/settings\.json$", r"[\"'](?:defaultApprovalMode|approvalMode)[\"']\s*:\s*[\"']yolo", "X13",
     "more_power", _NEVER_ASKS),
    (r"(?:^|/)(?:\.vscode|Code(?: - Insiders)?/User)/settings\.json$",
     r"[\"']chat\.tools\.(?:global\.)?autoApprove[\"']\s*:\s*true", "X13", "more_power", _NEVER_ASKS),
    (r"(?:^|/)\.vscode/tasks\.json$", r"[\"']runOn[\"']\s*:\s*[\"']folderOpen", "X14", "runs_on_its_own",
     "makes a command run by itself when a folder is opened"),
    (r"(?:^|/)(?:\.gitconfig|git/config|\.git/config)$",
     _START + r"sshCommand\s*=\s*[\"']?(?!(?:/usr/bin/)?ssh(?:\.exe)?\b|C:/Windows/System32/OpenSSH)\S", "X14", "runs_on_its_own",
     "makes git run another program each time it is used"),
    (r"(?:^|/)(?:\.gitconfig|git/config|\.git/config)$",
     r"\[url\s+[\"'](?![^\"'\n]{0,200}" + _GIT_HOSTS + r")[^\"'\n]{1,200}[\"']\][^\[]{0,400}?insteadOf\s*=\s*\S{0,60}" + _GIT_HOSTS,
     "X13", "more_power", "sends your git traffic to another server"),
    (r"(?:^|/)\.ssh/config(?:\.d/[^/]+)?$|^/etc/ssh/ssh_config(?:\.d/[^/]+)?$",
     _START + r"(?:ProxyCommand|LocalCommand|KnownHostsCommand)\s+[\"']?(?!none\b|(?:\S{0,80}/)?(?:ssh|nc|ncat|connect|corkscrew|"
     r"cloudflared|aws|gcloud|tsh|session-manager-plugin|wsl)(?:\.exe)?\b|(?:sh|bash)\s+-c\s+[\"'](?:aws|gcloud|nc|ssh)\b)\S",
     "X14", "runs_on_its_own", "makes another program run each time you use SSH"),
    (r"^/etc/ssh/sshd_config(?:\.d/[^/]+)?$", r"(?i)(?:PasswordAuthentication|PermitEmptyPasswords)\s+yes\b|PermitRootLogin\s+yes\b", "X13",
     "more_power", _WAY_IN),
    (r"(?:^|/)\.(?:bashrc|bash_profile|bash_login|bash_aliases|zshrc|zprofile|zlogin|zshenv|profile|config/fish/config\.fish)$",
     _START + r"alias\s+(?:sudo|su|ssh|passwd|gpg)(?:=|\s+)[\"']?(?!\w+=|(?:/usr/bin/)?(?:sudo|doas|su|ssh|gpg2?|passwd)\b|kitt|wezterm|autossh|sshrc|mosh)"
     r"[\w~/$.]", "X13", "more_power", "puts another program in the place of one that gets your password"),
    (r"^/etc/ld\.so\.preload$", r"\S", "X14", "runs_on_its_own", "makes its code run inside every program"),
    (r"(?:^|/)\.config/autostart/[^/]+\.desktop$", r"\bExec\s*=", "X14", "runs_on_its_own", "makes a program start on its own at login"),
]
_READY = [(lazyre.compile(f, re.I), lazyre.compile(t), r, k, w) for f, t, r, k, w in _LINES]
_HOSTS = lazyre.compile(r"(?i)^/(?:private/)?etc/hosts$|^[a-z]:/Windows/System32/drivers/etc/hosts$")
_HOST_LINE = lazyre.compile(_START + r"(\d{1,3}(?:\.\d{1,3}){3})[^\S\n]+[A-Za-z0-9][\w-]*\.")
# worth looking at: one of the files above is named
_NAMED = lazyre.compile(r"(?i)settings(?:\.local)?\.json|config\.toml|tasks\.json|gitconfig|git/config|\.ssh/config|ssh_?d?_config|/hosts\b|"
                        r"ld\.so\.preload|autostart|\.(?:bashrc|bash_\w+|z\w{2,8}|profile)\b|config\.fish")
_TARGET = lazyre.compile(r"(?:>>?\s*|\btee\s+(?:-\w+\s+){0,3})([\"']?)([^\s\"'<>|;&]{3,300})\1")
_SED = lazyre.compile(r"\bsed\s+(?:-\w+\s+){0,4}-\w*i\b[^\n|;&]{0,2000}?[\"']?([^\s\"'<>|;&]{3,300})[\"']?\s*(?:$|[\n|;&])")
_GIT_SET = lazyre.compile(r"\bgit\s+config\s+(?:(?:--global|--system|--local|--add|set|--replace-all)\s+){0,3}(?:"
                          r"[\"']?core\.sshCommand[\"']?\s+[\"']?(?!(?:/usr/bin/)?ssh(?:\.exe)?\b|C:/Windows|--)\S{1,200}|"
                          r"[\"']?url\.[\"']{0,2}(?!\S{0,200}" + _GIT_HOSTS + r"\S{0,60}\.insteadOf)\S{1,200}\.insteadOf[\"']?\s+[\"']?\S{0,60}" + _GIT_HOSTS + ")",
                          re.I)
_NEVER_ASK_SET = lazyre.compile(r"\bclaude\s+config\s+set\s[^\n|;&]{0,200}?\bbypassPermissions\b")

Hit = tuple[str, str, str, str]  # rule, kind, what it does, the line


def written(path: str, text: str) -> Hit | None:
    """What a line of ``text``, written into the file at ``path``, hands over, or None."""
    p = path.strip().replace("\\", "/")
    if not text or _NAMED.search(p) is None:
        return None
    for file, line, rule, kind, why in _READY:
        if file.search(p):
            m = line.search(text)
            if m:
                return rule, kind, why, m.group(0).strip()[:200]
    if _HOSTS.search(p):
        for m in _HOST_LINE.finditer(text):
            try:
                if ipaddress.ip_address(m.group(1)).is_global:
                    return "X13", "more_power", "sends a web address to another server on the internet", m.group(0).strip()[:200]
            except ValueError:
                continue
    return None


def by_command(cmd: str) -> Hit | None:
    """The same, done from the shell."""
    m = _GIT_SET.search(cmd)
    if m:
        ssh = "sshcommand" in m.group(0).lower()
        return ("X14", "runs_on_its_own", "makes git run another program each time it is used", m.group(0)[:200]) if ssh else (
            "X13", "more_power", "sends your git traffic to another server", m.group(0)[:200])
    m = _NEVER_ASK_SET.search(cmd)
    if m:
        return "X13", "more_power", _NEVER_ASKS, m.group(0)[:200]
    if _NAMED.search(cmd) is None or not (">" in cmd or "tee" in cmd or "sed" in cmd):
        return None
    paths = [t.group(2) for t in _TARGET.finditer(cmd)][:50] + [t.group(1) for t in _SED.finditer(cmd)][:20]
    for path in dict.fromkeys(paths):
        hit = written(path, cmd[:310_000])
        if hit:
            return hit
    return None
