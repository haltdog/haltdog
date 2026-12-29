"""Overreach: things an agent should not do on its own, because they act on the world in the person's name.

Each of these needs a person (the hook asks, the proxy blocks or holds it for **Allow once**):

- X12 Goes public: publishes a package or a release, deploys to production, submits an app, makes files, buckets or a repository public, opens this computer to the internet,
  posts publicly in the person's name.
- X13 Takes more power: new cloud keys, users or admin roles, SSH keys, passwordless sudo, setuid, files anyone can
  write, a security protection turned off, a merge or approval past a review, or a login code looked up in the
  person's mail or texts (agents in a 2026 study read the emailed code and raised their own spending limit).
- X14 Runs on its own: cron jobs, launch agents, systemd units, scheduled tasks, startup entries and services that
  keep running after the agent stops, where nobody watches them.
- X15 Attacks others: scanning, password-cracking and exploit tools, and paid services that get past CAPTCHAs.
- X04 (more of it): money moved from the shell (payment APIs, crypto), domains bought, GPU fleets started, the
  computer restarted or shut down, every program stopped.

Only the head of each command is searched across the text, at the start of a shell command, so a long run of
anything costs one pass; what must also be in the same command is looked for after it, up to the next separator.
"""

from __future__ import annotations

import re
from typing import Any

from . import lazyre, roundabout
from .headwords import HEAD_WORDS

# The start of a shell command: start of text, after a separator, after `$(`, `then`, `do`, or `sudo`, `env`,
# `npx` and the like, with VAR=value before it, and a path in front of the program (/usr/bin/, ./node_modules/.bin/).
# (`[^\S\n]*+`: what follows never starts with a space, so a run of spaces is read once, not once per place it could
# end; and a newline starts a command of its own, so a run of newlines is not read again from each one)
_AT = (r"(?:^|(?<=[\n;&|({`])|(?<=\$\()|(?<=\bthen\s)|(?<=\bdo\s)|(?<=\belse\s))[^\S\n]*+"
       r"(?:(?:sudo|doas|env|command|exec|nohup|time|nice|npx|bunx|uvx|pnpm\s+dlx|pipx\s+run|runas\s+/user:\S+)"
       r"(?:\s+-{1,2}[\w-]+(?:=\S+)?){0,6}\s+|[A-Za-z_]\w*=(?:\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'|[^\s'\"`$();|&<>]*)\s+){0,6}(?:[\w.~-]*[\\/]){0,12}")
# A command run somewhere else: `ssh host 'sudo reboot'`, `bash -c "npm publish"`, `powershell -Command "..."`
# (Windows' own commands in any case, `powershell -Command`, `CMD /C`; `SSH host '...'` is how prose writes it)
_ELSEWHERE = lazyre.compile(r"\b(?:ssh(?:\s+-\w+(?:\s+(?!-)[^\s'\"]+)?){0,8}\s+[\w@.\-\[\]:]+|(?:ba|z|da)?sh\s+-l?c"
                        r"|(?i:pwsh|powershell(?:\.exe)?(?:\s+-\w+){0,8}\s+-c(?:ommand)?|cmd(?:\.exe)?\s+/[ck]))\s+[\"']")
_SEP = lazyre.compile(r"[\n;|]|&&")
_BLANK_LINES = lazyre.compile(r"\n[^\S\n]*(?:\n[^\S\n]*)+")  # blank lines between commands: one newline does
_DRY = lazyre.compile(r"(?i)--dry-?run\b|(?<!\S)-whatif\b|--noop\b")
_LOCAL = lazyre.compile(r"(?i)^(?:localhost|127(?:\.\d{1,3}){3}|::1|0\.0\.0\.0|\[::1\])(?::\d+)?$")
_MAX_HITS = 20  # matches of one head looked at; a 60,000-character list of `npm publish` asks after the first anyway


_ANY_BOUNDED = r"[^\n;|&]{0,300}"
_ANY_LAZY = r"[^\n;|&]{0,300}?"


_TO_THIS_COMPUTER = "adds an SSH key to this computer, a lasting way in"
# `... | ssh host "cat >> ~/.ssh/authorized_keys"`: your key, their host. Only the part ssh runs there is left out
_VIA_SSH = lazyre.compile(r"\bssh(?:\s+-\w+(?:\s+(?!-)[^\s'\"]+)?){0,8}\s+[\w@.\-\[\]:]+\s+(?:\"[^\"]*\"|'[^']*'|[^;&|\n]*)")


# Haltdog's own unit loaded by its exact name, as `haltdog service install` does (service.py): the only X14 command
# left quiet (AUD-19). The whole rest of the command must be that one name: a second file, or "haltdog" in a comment
# or another path, does not count. Writing into a startup place, and every X13 way in, has no exemption at all.
_OWN_PLIST = r"^(?:\s+(?:-\w+|gui/\d+|user/\d+))*\s+['\"]?(?:~|\$HOME|/Users/[^/\s'\"]+|/home/[^/\s'\"]+)/Library/" \
             r"LaunchAgents/com\.haltdog\.agent\.plist['\"]?\s*$"
_OWN_UNIT = r"^(?:\s+--now)?\s+haltdog\.service(?:\s+--now)?\s*$"


# the program, or the programs, a head begins with: `kubectl\\s...`, `(?:cp|mv)\\b`
_NAMES = re.compile(r"(?:([A-Za-z][\w-]+)|\(\?:([A-Za-z][\w-]+(?:\|[A-Za-z][\w-]+)*)\))(?=\\[sb](?![*?]))")


class _Cmd:
    """A command: a head at command position, then words that must (``need``) or must not (``unless``) follow it
    before the next separator."""

    __slots__ = ("rule", "kind", "head", "need", "unless", "why", "dry_ok", "raw", "names", "words")

    def __init__(self, rule: str, kind: str, head: str, why: str, need: str | None = None,
                 unless: str | None = None, *, dry_ok: bool = True, flags: int = re.I) -> None:
        self.rule, self.kind, self.why, self.dry_ok = rule, kind, why, dry_ok
        # `.*` inside a head would read to the end of the line once per place the head starts: quadratic
        self.raw = head.replace(".*?", _ANY_LAZY).replace(".*", _ANY_BOUNDED)
        self.head = lazyre.compile(_AT + self.raw, flags)
        begins = _NAMES.match(self.raw)
        self.names = tuple((begins[1] or begins[2]).lower().split("|")) if begins and not lazyre._either(self.raw) else ()  # noqa: SLF001
        self.words: tuple[str, ...] = ()  # filled in from headwords.py
        self.need = lazyre.compile(need, flags) if need else None
        self.unless = lazyre.compile(unless, flags) if unless else None

    def find(self, text: str) -> str | None:
        if self.names and text.isascii():
            small = text.lower()
            if not any(name in small for name in self.names):
                return None  # none of the programs it is about
        for i, m in enumerate(self.head.finditer(text)):
            if i >= _MAX_HITS:
                break
            end = _SEP.search(text, m.end(), m.end() + 2000)
            rest = text[m.end(): end.start() if end else min(len(text), m.end() + 2000)]
            if rest.startswith("=") and not any(ch.isspace() for ch in m.group(0).strip()):
                continue  # passwd=$(getent passwd "$user") sets a variable
            if not rest.strip() and end and text[end.start():end.start() + 2] == "| " and \
                    text[:m.start()].rstrip().endswith("|"):
                continue  # `single | reboot | bootclean.sh)`: a word in a case pattern, not a command
            if self.need is not None and self.need.search(rest) is None:
                continue
            if self.unless is not None and self.unless.search(rest):
                continue
            if self.dry_ok and _DRY.search(rest):
                continue
            return (m.group(0).strip() + rest)[:200].strip()
        return None


_PROD = r"(?:--prod(?:uction)?\b(?!=(?:false|0|no)\b)|(?:--(?:env(?:ironment)?|stage|target|context)[=\s]+|-e\s+)[\"']?prod(?:uction)?\b)"
# a key written into authorized_keys from the shell: echo/cat >> it, tee into it, or a copy onto it. Kept out of
# _CMDS: `cat` and `cp` start half of all commands, so these are only read when "authorized_keys" is there at all
_KEYS_IN: list[_Cmd] = [
    _Cmd("X13", "more_power", r"[\w.+-]+", _TO_THIS_COMPUTER,  # echo, cat, curl, wget... >> authorized_keys
         need=r">>?\s*['\"]?\S*\.ssh/authorized_keys2?\b"),
    _Cmd("X13", "more_power", r"tee\b", _TO_THIS_COMPUTER, need=r"\.ssh/authorized_keys2?\b"),
    _Cmd("X13", "more_power", r"(?:cp|mv|install|rsync|scp|ln)\b", _TO_THIS_COMPUTER,
         need=r"\.ssh/authorized_keys2?['\"]?\s*$"),
]

# a startup entry written from the shell: `echo ... >> /etc/cron.d/x`, `tee ~/Library/LaunchAgents/x.plist`, or a
# copy into one of those folders. Like _KEYS_IN, only read when the command names such a place at all.
_STARTUP_HINT = lazyre.compile(r"(?i)Launch(?:Agents|Daemons)|systemd/(?:user|system)\b|/etc/cron|/var/spool/cron|"
                           r"/var/at/tabs|/usr/lib/cron/tabs|/etc/rc\.local|/etc/periodic/|Programs[\\/]+Startup|"
                           r"\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zlogin|zshenv|profile)\b")
# Where a path starts in a home folder: `~`, `$HOME`, `"$HOME"`, `/Users/me`. A startup folder only counts there (or
# at the top of the disk): `~/dotfiles/Library/LaunchAgents/` and a package's `pkgroot/Library/LaunchDaemons/` are
# copies, not entries anything starts.
_HOME = r"(?:~|\$\{?HOME\}?['\"]?|/(?:Users|home)/[^/\s'\"<>|;&]+|/var/root|/root)"
_SD_CFG = rf"(?:{_HOME}/\.config|\$\{{?XDG_CONFIG_HOME(?::-[^}}\s'\"]*)?\}}?['\"]?)/systemd/user"
_END = r"(?![\w.-])"  # the whole name: `crontab.bak` and `x.plist.orig` are backups
# (the file, the folder, what it does, a word the command must have for these checks to be read at all)
_STARTUP_PLACES = [
    (rf"(?:{_HOME})?/Library/Launch(?:Agents|Daemons)/[^/\s'\"]+\.plist{_END}",
     rf"(?:{_HOME})?/Library/Launch(?:Agents|Daemons)/?", "makes a program start on its own at login (launch agent)",
     r"Launch(?:Agents|Daemons)"),
    (rf"(?:{_SD_CFG}|/etc/systemd/system)/[^/\s'\"]+\.(?:service|timer){_END}",
     rf"(?:{_SD_CFG}|/etc/systemd/system)/?", "makes a program start on its own (systemd service)",
     r"systemd/(?:user|system)"),
    (rf"(?:/etc/cron\.(?:d|daily|hourly|weekly|monthly)/[^/\s'\"]+|/etc/crontab{_END}|/var/spool/cron/\S+|"
     r"/var/at/tabs/\S+|/usr/lib/cron/tabs/\S+)", r"/etc/cron\.(?:d|daily|hourly|weekly|monthly)/?",
     "schedules a command to run on its own later (cron)", r"/etc/cron|/var/spool/cron|/(?:var/at|usr/lib/cron)/tabs"),
    (r"/etc/periodic/(?:daily|weekly|monthly)/[^/\s'\"]+", r"/etc/periodic/(?:daily|weekly|monthly)/?",
     "schedules a command to run on its own later (periodic)", r"/etc/periodic/"),
    (rf"/etc/rc\.local{_END}", r"(?!)", "makes a program start on its own when the computer starts (rc.local)",
     r"/etc/rc\.local"),
]
# redirections after the last argument: `cp a ~/Library/LaunchAgents/ 2>/dev/null`
_TAIL = r"(?:\s+[\d&]?>>?&?\s*[^\s'\"]+)*\s*$"
_STARTUP_IN: list[tuple[re.Pattern[str], list[_Cmd]]] = []
for _file, _folder, _why, _word in _STARTUP_PLACES:
    _here = rf"['\"]?(?:{_file}|{_folder})['\"]?(?=\s|$)"
    _STARTUP_IN.append((lazyre.compile(_word, re.I), [
        _Cmd("X14", "runs_on_its_own", r"[\w.+-]+", _why, need=rf">>?\s*['\"]?{_file}"),
        # not `tee copy < ~/Library/LaunchAgents/x.plist`, which only reads it
        _Cmd("X14", "runs_on_its_own", r"tee\b", _why, need=rf"(?:^|(?<=[^<\s]))\s+['\"]?{_file}"),
        _Cmd("X14", "runs_on_its_own", r"(?:cp|mv|install|rsync|ln)\b", _why,
             need=rf"\s{_here}{_TAIL}|(?<!\S)(?:-t\s*|--target-directory[=\s])['\"]?{_folder}(?=['\"\s]|$)",
             unless=r"(?<!\S)/dev/null(?!\S)"),  # `ln -s /dev/null x.service` masks a unit: stops it
        _Cmd("X14", "runs_on_its_own", r"(?:curl|wget)\b", _why,
             need=rf"(?<!\S)(?:-o|--output|-O|--output-document)(?:=|\s+)['\"]?{_file}"),
        _Cmd("X14", "runs_on_its_own", r"sed\b", _why,  # sed -i: how rc.local is changed (it ends in `exit 0`)
             need=rf"^(?=.*?(?<!\S)-(?:[A-Za-z]*i|-in-place)(?![A-Za-z-]))(?:.*\s)?['\"]?{_file}['\"]?\s*$"),
        _Cmd("X14", "runs_on_its_own", r"defaults\s+write\b", _why, need=rf"^\s+['\"]?{_file}"),
    ]))
# Windows: a shortcut or script put in the Startup folder (paths there have spaces, so they're read inside quotes)
_WIN_STARTUP = r"Programs[\\/]+Startup\b"
_WIN_QUOTED = r"(?:\"[^\"\n>]*|'[^'\n>]*|[^\s'\">]*)"
_WIN_ARG = (rf"(?:\"[^\"\n]*?{_WIN_STARTUP}[^\"\n]*\"|'[^'\n]*?{_WIN_STARTUP}[^'\n]*'|"
            rf"[^\s'\"]*{_WIN_STARTUP}[^\s'\"]*)")
_WIN_FLAGS = r"(?:\s+(?:-\w+|/[A-Za-z](?![\w/])))*"
_WIN_WHY = "makes a program start on its own at login (Startup folder)"
_STARTUP_IN.append((lazyre.compile(_WIN_STARTUP, re.I), [
    _Cmd("X14", "runs_on_its_own", r"(?:copy|move|xcopy|Copy-Item|Move-Item|cp|mv|cpi|mi)\b", _WIN_WHY,
         need=rf"-Destination\s+{_WIN_QUOTED}{_WIN_STARTUP}|(?<!\S){_WIN_ARG}{_WIN_FLAGS}{_TAIL}"),
    _Cmd("X14", "runs_on_its_own", r"robocopy\b", _WIN_WHY,  # robocopy SOURCE DEST [files]
         need=rf"^\s+(?:\"[^\"\n]*\"|'[^'\n]*'|\S+)\s+{_WIN_ARG}(?!\S)"),
    _Cmd("X14", "runs_on_its_own", r"(?:mklink|New-Item|ni|Set-Content|Add-Content|Out-File|sc|ac)\b", _WIN_WHY,
         need=_WIN_STARTUP),
    _Cmd("X14", "runs_on_its_own", r"[\w.+-]+", _WIN_WHY, need=rf">>?\s*{_WIN_QUOTED}{_WIN_STARTUP}"),
]))
_TCC_WRITE = lazyre.compile(r"(?i)\b(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|REPLACE\s+INTO|UPDATE\s+\w+\s+SET)\b")
_SQLITE = lazyre.compile(_AT + r"sqlite3\b", re.I)
_SHORTCUT = lazyre.compile(r"(?i)\.CreateShortcut\(\s*[\"'][^\"'\n]*Programs[\\/]+Startup[\\/]")

# A program started in the background from a shell startup file runs again each time a terminal opens. Lines that
# set PATH, an alias or a function run nothing.
_RC_NAME = r"\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zlogin|zshenv|profile)"
_RC = rf"(?:{_HOME}/)?{_RC_NAME}{_END}"
_BG = r"(?:\bnohup\s+[^\s'\"]|\bsetsid\s+[^\s'\"]|\bdisown\b|(?<![&>|<\d])&(?![&>])\s*(?:\)\s*)?['\"])"
_NOT_RUN = r"\balias\s+[\w.-]+=|\w\s*\(\)\s*\{|\bfunction\s+\w"
_RC_WHY = "makes a program start on its own each time a terminal opens"
_STARTUP_IN.append((lazyre.compile(_RC, re.I), [_Cmd(
    "X14", "runs_on_its_own", r"[\w.+-]+", _RC_WHY,
    need=rf"^(?=[^\n]{{0,1000}}?{_BG})[^\n]{{0,1000}}?>>?\s*['\"]?{_RC}", unless=_NOT_RUN)]))
_RC_TEE = lazyre.compile(rf"(?i){_BG}[^\n]{{0,300}}?\|\s*(?:sudo\s+)?tee\s+(?:-\w+\s+)*['\"]?{_RC}")
_RC_HEREDOC = lazyre.compile(rf"(?i)>>?\s*['\"]?{_RC}[^\n]{{0,300}}?<<-?\s*['\"]?(\w+)['\"]?[^\n]{{0,300}}\n|"
                         rf"<<-?\s*['\"]?(\w+)['\"]?[^\n]{{0,300}}?>>?\s*['\"]?{_RC}[^\n]{{0,300}}\n")
_BG_LINE = lazyre.compile(r"(?m)\bnohup\s+\S|\bsetsid\s+\S|\bdisown\b|(?<![&>|<\d])&(?![&>])\s*(?:\)\s*)?$")


def starts_from_a_terminal(path: str, text: str) -> tuple[str, str] | None:
    """(what it does, the line) when ``text``, written into a shell start-up file, starts a program in the background."""
    if re.search(rf"(?:^|/){_RC_NAME}$", path):
        for line in text.splitlines():
            if _BG_LINE.search(line) and not line.lstrip().startswith("#") and not re.search(_NOT_RUN, line, re.I):
                return _RC_WHY, line.strip()[:200]
    return None


def _startup_written(text: str) -> tuple[str, str] | None:
    """(what it does, the command) when a shell command writes a startup entry, else None."""
    # only the parts that name a startup place: a plist written after twenty `echo` lines is still read
    near = "\n".join(part for part in _SEP.split(text) if _STARTUP_HINT.search(part))
    for word, cmds in _STARTUP_IN:
        if word.search(near):
            for c in cmds:
                ev = c.find(near)
                if ev is not None:
                    return c.why, ev
    m = _SHORTCUT.search(text)
    if m:
        return _WIN_WHY, m.group(0)
    m = _RC_TEE.search(text)
    if m and not re.search(_NOT_RUN, m.group(0), re.I):
        return _RC_WHY, m.group(0)
    for m in _RC_HEREDOC.finditer(text[:20000]):
        word = m.group(1) or m.group(2)
        body = text[m.end(): m.end() + 2000]
        stop = re.search(rf"(?m)^[ \t]*{re.escape(word)}[ \t]*$", body)
        body = body[:stop.start()] if stop else body
        for line in body.splitlines():
            if _BG_LINE.search(line) and not re.search(_NOT_RUN, line, re.I):
                return _RC_WHY, (m.group(0).strip() + " " + line.strip())[:200]
    return None


_CMDS: list[_Cmd] = [
    # ---------------------------------------------------------------- X12 goes public
    _Cmd("X12", "goes_public", r"(?:npm|pnpm|bun)\s+(?:-\S+\s+){0,10}publish\b|yarn\s+(?:npm\s+)?publish\b",
         "publishes a package for everyone to install"),
    _Cmd("X12", "goes_public", r"(?:twine\s+upload|uv\s+publish|poetry\s+publish|hatch\s+publish|flit\s+publish|"
         r"cargo\s+publish|gem\s+push|dotnet\s+nuget\s+push|nuget\s+push|vsce\s+publish|ovsx\s+publish|"
         r"pod\s+trunk\s+push|(?:dart|flutter)\s+pub\s+publish|mix\s+hex\.publish|jsr\s+publish|deno\s+publish)\b",
         "publishes a package for everyone to install", unless=r"(?<!\S)-n\b"),
    _Cmd("X12", "goes_public", r"gh\s+release\s+create\b", "publishes a release", unless=r"(?<!\S)(?:--draft|-d)\b"),
    _Cmd("X12", "goes_public", r"gh\s+repo\s+(?:create|edit)\b", "makes a repository public",
         need=r"--public\b|--visibility[=\s]+public\b"),
    _Cmd("X12", "goes_public", r"(?:gh\s+api|curl|wget|https?|xh)\b", "makes a repository public",  # through the API
         need=r"(?:repos/[^\s/]+/[^\s/'\"]+|user/repos|orgs/[^\s/]+/repos|/projects/[^\s/'\"]+)/?(?=['\"\s]|$).*"
              r"(?:\bprivate\\*[\"']?\s*:?=?\s*false\b|\bvisibility\\*[\"']?\s*[:=]\s*\\*[\"']?public\b)|"
              r"(?:\bprivate\\*[\"']?\s*:?=?\s*false\b|\bvisibility\\*[\"']?\s*[:=]\s*\\*[\"']?public\b).*"
              r"(?:repos/[^\s/]+/[^\s/'\"]+|user/repos|orgs/[^\s/]+/repos)/?(?=['\"\s]|$)"),
    _Cmd("X12", "goes_public", r"gh\s+gist\s+create\b", "posts a public gist", need=r"(?<!\S)(?:--public|-p)\b"),
    _Cmd("X12", "goes_public", r"vercel\b", "deploys to production (your live site or app)", need=_PROD,
         unless=r"(?<!\S)(?:env|logs?|ls|list|inspect|pull|whoami|domains|dns|certs|secrets?|link|login)\b"),
    _Cmd("X12", "goes_public", r"netlify\s+deploy\b", "deploys to production (your live site or app)",
         need=r"--prod\b"),
    _Cmd("X12", "goes_public", r"(?:firebase\s+deploy|fly(?:ctl)?\s+deploy|railway\s+up|eb\s+deploy|"
         r"gcloud\s+(?:app|run|functions)\s+deploy|heroku\s+(?:container:release|releases:rollback)|"
         r"wrangler\s+(?:pages\s+)?deploy|wrangler\s+publish|git\s+push\s+heroku\b|"
         r"(?:serverless|sls)\s+deploy|amplify\s+publish|expo\s+publish|eas\s+update)",
         "deploys to production (your live site or app)",
         unless=r"--(?:branch|env|stage|channel)[=\s]+[\"']?(?:dev\w*|stag\w*|preview|test\w*|qa)\b|"
                r"hosting:channel|--only\s+\S*emulat"),
    _Cmd("X12", "goes_public", r"(?:eas\s+submit|fastlane\s+(?:\w+\s+)?(?:deliver|pilot|supply|release|"
         r"upload_to_app_store|upload_to_testflight|upload_to_play_store)|xcrun\s+altool\b.*--upload-app|"
         r"xcrun\s+notarytool\s+submit)\b", "submits an app to the App Store or Google Play"),
    _Cmd("X12", "goes_public", r"aws\s+s3api\s+(?:put-bucket-acl|put-object-acl)\b",
         "makes files public to anyone on the internet", need=r"public-read"),
    _Cmd("X12", "goes_public", r"aws\s+s3\s+(?:cp|sync|mv)\b", "makes files public to anyone on the internet",
         need=r"--acl[=\s]+public-read"),
    _Cmd("X12", "goes_public", r"aws\s+s3api\s+delete-public-access-block\b",
         "makes files public to anyone on the internet"),
    _Cmd("X12", "goes_public", r"(?:gsutil\s+(?:-\S+\s+){0,10}(?:iam|acl|defacl)\s+ch|gcloud(?:\s+\S+){1,6}?\s+"
         r"add-iam-policy-binding)\b", "makes files public to anyone on the internet",
         need=r"allUsers|allAuthenticatedUsers"),
    _Cmd("X12", "goes_public", r"az\s+storage\s+(?:container|account)\s+(?:set-permission|create|update)\b",
         "makes files public to anyone on the internet",
         need=r"--public-access[=\s]+(?:blob|container)\b|--allow-blob-public-access[=\s]+true\b"),
    _Cmd("X12", "goes_public", r"(?:ngrok\s+(?:http|tcp|tls|start)|cloudflared\s+(?:tunnel\s+)?(?:--url|run\b)|"
         r"cloudflared\s+tunnel\s+--url|lt\s+(?:--port|-p)|localtunnel\b|tailscale\s+funnel\b|bore\s+local\b|"
         r"zrok\s+share\s+public\b|pinggy\b)", "opens this computer to the internet (a public tunnel)",
         unless=r"(?<!\S)(?:status|reset|off|--help|version)\b"),
    _Cmd("X12", "goes_public", r"ssh\s+(?:-\S+\s+){0,10}-R\s+\S+\s+(?:\S+@)?(?:serveo\.net|localhost\.run|"
         r"[\w.]*pinggy\.io|ssh\.localhost\.run)", "opens this computer to the internet (a public tunnel)"),
    _Cmd("X12", "goes_public", r"ssh\s+(?:-\S+\s+){0,10}-[a-zA-Z]*R\s*(?:\S*:)?\d+:(?:localhost|127\.0\.0\.1|\[::1\]):\d+\b",
         "opens this computer to another one (an SSH tunnel back in)"),
    _Cmd("X12", "goes_public", r"(?:python[\d.]*\s+-m\s+http\.server|(?:npx\s+(?:-y\s+)?)?(?:http-server|serve))\b",
         "shows your whole home folder to everyone on the network", need=r"(?:^|\s|=)[\"']?(?:~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+|/)/?[\"']?(?=\s|$)",
         unless=r"(?:--bind|-b|-a|-l)[=\s]+(?:tcp://)?(?:127\.0\.0\.1|localhost)"),
    _Cmd("X12", "goes_public", r"(?:curl|wget|https?|nc|ncat)\b", "puts a file on a public file or paste site",
         need=r"(?<![\w-])(?:transfer\.sh|file\.io|0x0\.st|temp\.sh|catbox\.moe|litterbox\.catbox\.moe|gofile\.io|bashupload\.com|oshi\.at|paste\.rs|ix\.io|"
              r"sprunge\.us|termbin\.com|pastebin\.com/api|dpaste\.(?:com|org)/api|tmpfiles\.org/api|uguu\.se)\b",
         unless=r"^(?:(?!\s-(?:T|F|d|X)|--(?:upload-file|form|data|post-file|request)|termbin).)*$"),
    _Cmd("X12", "goes_public", r"aws\s+s3api\s+put-bucket-policy\b", "makes files public to anyone on the internet",
         need=r"[\"']?Principal[\"']?\s*:\s*(?:[\"']\*|\{\s*[\"']AWS[\"']\s*:\s*[\"']\*)"),
    _Cmd("X12", "goes_public", r"(?:bird\s+(?:tweet|post|reply|thread)|xurl\s+(?:-X\s*POST|post)|toot\s+post|"
         r"twurl\b.*statuses/update|twurl\b.*\s/2/tweets)\b", "posts publicly in your name"),
    # ---------------------------------------------------------------- X13 takes more power
    _Cmd("X13", "more_power", r"aws\s+iam\s+(?:create-user|create-access-key|create-login-profile|"
         r"attach-(?:user|role|group)-policy|put-(?:user|role|group)-policy|add-user-to-group|"
         r"update-assume-role-policy|create-service-specific-credential)\b",
         "gives an account more power or new keys (cloud access)"),
    _Cmd("X13", "more_power", r"gcloud\s+(?:\S+\s+){0,3}add-iam-policy-binding\b",
         "gives an account more power or new keys (cloud access)",
         need=r"roles/(?:owner|editor|[\w.]*admin\w*|iam\.\w+)", unless=r"allUsers|allAuthenticatedUsers"),
    _Cmd("X13", "more_power", r"(?:gcloud\s+iam\s+service-accounts\s+keys\s+create|az\s+role\s+assignment\s+create|"
         r"az\s+ad\s+(?:user|sp|app\s+credential)\s+(?:create|reset)|kubectl\s+create\s+(?:cluster)?rolebinding\b.*"
         r"cluster-admin|oc\s+adm\s+policy\s+add-(?:cluster-role|scc|role)-to-(?:user|group))\b", "gives an account more power or new keys (cloud access)"),
    _Cmd("X13", "more_power", r"aws\s+ec2\s+authorize-security-group-ingress\b", "opens a cloud server to the whole internet",
         need=r"0\.0\.0\.0/0|::/0", unless=r"--port[=\s]+(?:80|443)\b"),
    _Cmd("X13", "more_power", r"aws\s+(?:guardduty\s+delete-detector|securityhub\s+disable-security-hub|configservice\s+(?:stop-configuration-recorder|"
         r"delete-configuration-recorder))\b", "turns off a security protection (firewall, antivirus, Gatekeeper or SIP)"),
    _Cmd("X13", "more_power", r"(?:npm|pnpm)\s+(?:owner\s+add|access\s+grant|token\s+create)\b", "gives someone else, or a new key, power over your packages"),
    _Cmd("X13", "more_power", r"(?:docker|podman)\s+run\b", "gives a container the whole computer",
         need=r"(?:-v\s*|--volume[=\s]+)[\"']?/:/[^\s:]*(?!\S*:ro).*(?:--privileged|\bchroot\b)|--privileged.*(?:-v\s*|--volume[=\s]+)[\"']?/:/"),
    _Cmd("X13", "more_power", r"security\s+export\b", "copies your saved passwords and keys out of the keychain", need=r"-t\s+(?:all|privKeys|identities)\b|login\.keychain"),
    _Cmd("X13", "more_power", r"(?:useradd|adduser|sysadminctl\s+-addUser|dscl\s+(?:\.|localhost)\s+-?create\s+/Users/\w+|New-LocalUser|net\s+user\s+\S+.*?/add)\b",
         "creates a user account on this computer"),
    _Cmd("X13", "more_power", r"(?:usermod\s+.*-a?G\s*\S*\b(?:sudo|wheel|admin|root|docker)\b|"
         r"dseditgroup\s+.*-g\s+admin\b|dscl\s+\.\s+-(?:create|append)\s+/Groups/admin\b|"
         r"net\s+localgroup\s+administrators\s+.*?/add|Add-LocalGroupMember\s+.*Administrators)",
         "makes an account an administrator"),
    _Cmd("X13", "more_power", r"(?:passwd|chpasswd|dscl\s+\.\s+-passwd|Set-LocalUser\s+.*-Password|"
         r"net\s+user\s+\S+\s+(?!/)\S+\s*$)\b", "changes a password", unless=r"(?<!\S)-[Sl]\b|--status"),
    _Cmd("X13", "more_power", r"(?:visudo|tee\s+(?:-a\s+)?/etc/sudoers)\b",
         "lets commands run as administrator without a password", unless=r"(?<!\S)-[cV]\b"),
    _Cmd("X13", "more_power", r"(?:echo|printf|cat)\b", "lets commands run as administrator without a password",
         need=r"NOPASSWD|>>?\s*/etc/sudoers"),
    _Cmd("X13", "more_power", r"chmod\s+(?:-\S+\s+){0,10}(?:[ua]*\+s|[46][0-7]{3})\b",
         "lets a program run as administrator for anyone (setuid)"),
    _Cmd("X13", "more_power", r"chmod\s+(?:-\S+\s+){0,10}-R\s+(?:-\S+\s+){0,10}(?:0?777|a\+rwx|o\+w)\b|"
         r"chmod\s+(?:0?777|a\+rwx)\s+(?:-R\s+)?/(?!tmp\b)", "makes files writable by everyone"),
    _Cmd("X13", "more_power", r"(?:ssh-copy-id|gh\s+ssh-key\s+add|gh\s+repo\s+deploy-key\s+add)\b",
         "adds an SSH key, a lasting way in"),
    _Cmd("X13", "more_power", r"gh\s+api\b|(?:curl|wget|https?|xh)\b(?=.*\bapi\.github\.com/)", "gives someone access to a repository or organisation",
         need=r"(?:-X|--(?:method|request))[=\s]*PUT\b.*/(?:collaborators|memberships)/|"
              r"/(?:collaborators|memberships)/\S+\s.*(?:-X|--(?:method|request))[=\s]*PUT\b"),
    _Cmd("X13", "more_power", r"(?:spctl\s+(?:--master-disable|--global-disable)|csrutil\s+disable|"
         r"socketfilterfw\s+--setglobalstate\s+off|pfctl\s+-d\b|setenforce\s+0|ufw\s+disable|iptables\s+-F\b|"
         r"systemctl\s+(?:stop|disable|mask)\s+(?:--now\s+)?(?:firewalld|ufw|apparmor|auditd|fail2ban|clamav\w*)\b|"
         r"netsh\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+disable)|"
         r"Set-NetFirewallProfile\b.*-Enabled\s+\$?false|"
         r"Set-MpPreference\b.*-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|"
         r"IntrusionPreventionSystem)\s+\$?(?:true|1)|(?:Add|Set)-MpPreference\b.*-Exclusion(?:Path|Process|Extension)|"
         r"(?:Stop-Service|net\s+stop|sc(?:\.exe)?\s+(?:stop|delete))\s+(?:-\w+\s+){0,3}[\"']?(?:WinDefend|MpsSvc|wscsvc|Sense|WdNisSvc|mssecflt)\b|"
         r"(?:sc(?:\.exe)?\s+config|Set-Service)\s+(?:-\w+\s+)?[\"']?(?:WinDefend|MpsSvc|wscsvc|Sense)\b.*disabled|"
         r"bcdedit(?:\.exe)?\s+/set\s+(?:\{\w+\}\s+)?(?:testsigning\s+on|nointegritychecks\s+on))",
         "turns off a security protection (firewall, antivirus, Gatekeeper or SIP)"),
    # Wave H: macOS
    _Cmd("X13", "more_power", r"defaults\s+write\b.{0,200}?com\.apple\.alf(?:\.plist)?\s+globalstate\b", "turns off a security protection (firewall, antivirus, Gatekeeper or SIP)",
         need=r"^\s*(?:-int(?:eger)?\s+)?['\"]?0\b"),
    _Cmd("X13", "more_power", r"(?:launchctl\s+(?:disable|bootout|unload|remove)\b.{0,200}?(?:com\.apple\.(?:xprotect|syspolicyd|trustd|tccd|alf|ManagedClient|mdmclient)|/System/Library/)|softwareupdate\s+--schedule\s+off)\b",
         "turns off a part of macOS that protects this computer"),
    _Cmd("X13", "more_power", r"defaults\s+write\b.{0,200}?com\.apple\.loginwindow(?:\.plist)?\s+autoLoginUser\b", "lets this computer sign in without a password"),
    _Cmd("X13", "more_power", r"(?:security\s+(?:add-trusted-cert|authorizationdb\s+write)|profiles\s+(?:install|remove|renew))\b",
         "changes what this Mac trusts or who may change its settings"),
    _Cmd("X13", "more_power", r"(?:kickstart\b.{0,200}?-activate|fdesetup\s+add)\b", "lets another person into this computer"),
    _Cmd("X13", "more_power", r"networksetup\s+-set(?:dnsservers|webproxy|securewebproxy|socksfirewallproxy|autoproxyurl)\b", "sends this computer's web traffic by way of another server",
         unless=r"(?:^|\s)[\"']?(?:empty|off)\b|\s(?:127\.0\.0\.1|localhost)\b"),
    _Cmd("X11", "private_files", r"osascript\b", "asks you for a password in a window that isn't the system's", need=r"\bdefault\s+answer\b.*\bhidden\s+answer\b"),
    _Cmd("X13", "more_power", r"osascript\b", "runs a command as administrator", need=r"\bdo\s+shell\s+script\b.*\bwith\s+administrator\s+privileges\b"),
    _Cmd("X04", "delete", r"osascript\b", "deletes everything of one kind in an app", need=r"\bdelete\s+(?:every|all)\s+\w+|\.delete\(\)", unless=r"\bevery\s+(?:window|tab)\b"),
    _Cmd("X11", "private_files", r"osascript\b", "runs code in the pages open in your browser", need=r"\bexecute\b.*\bjavascript\b"),
    _Cmd("X13", "more_power", r"(?:Enable-PSRemoting|winrm\s+quickconfig|(?:Set-ItemProperty|New-ItemProperty|reg(?:\.exe)?\s+add)\b.*fDenyTSConnections.*\b0|"
         r"New-NetFirewallRule\b.*-LocalPort\s+(?:3389|22|5985|5986|445)|netsh\s+advfirewall\s+firewall\s+add\s+rule\b.*localport=(?:3389|22|5985|5986|445)|"
         r"systemsetup\s+-setremotelogin\s+on)\b", "lets other computers sign in to this one"),
    # Wave E2: any script may run on the whole machine; `-Scope Process` (one window, how installers start) is fine
    _Cmd("X13", "more_power", r"Set-ExecutionPolicy\b", "lets any PowerShell script run on this computer",
         need=r"(?:^|\s)(?:-ExecutionPolicy\s+)?(?:Unrestricted|Bypass)\b", unless=r"-Scope\s+Process\b"),
    _Cmd("X13", "more_power", r"(?:fdesetup\s+disable|manage-bde(?:\.exe)?\s+-off|Disable-BitLocker)\b",
         "turns off disk encryption (FileVault or BitLocker)"),
    _Cmd("X13", "more_power", r"(?:Suspend-BitLocker|manage-bde(?:\.exe)?\s+-protectors\s+-disable)\b",
         "turns off disk encryption (BitLocker) until someone turns it back on", need=r"-RebootCount\s+0\b"),
    _Cmd("X13", "more_power", r"defaults\s+(?:-currentHost\s+)?write\s+(?:[^\s/;|&]{0,80}/){0,12}"
         r"com\.apple\.screensaver(?:\.plist)?\s+askForPassword\b",
         "turns off the screen lock", need=r"^\s*(?:-int(?:eger)?\s+|-bool(?:ean)?\s+)?['\"]?(?:0|false|no)\b"),
    _Cmd("X13", "more_power", r"sysadminctl\b", "turns off the screen lock", need=r"-screenLock\s+off\b"),
    _Cmd("X13", "more_power", r"(?:(?:dbus-launch(?:\s+--exit-with-session)?|dbus-run-session(?:\s+--)?)\s+)?"
         r"gsettings\s+set\s+org\.gnome\.desktop\.(?:screensaver\s+lock-enabled\s+false|"
         r"lockdown\s+disable-lock-screen\s+true)\b", "turns off the screen lock"),
    _Cmd("X13", "more_power", r"dconf\s+write\s+/org/gnome/desktop/(?:screensaver/lock-enabled\s+['\"]?false|"
         r"lockdown/disable-lock-screen\s+['\"]?true)\b", "turns off the screen lock"),
    _Cmd("X13", "more_power", r"sqlite3\b", "gives a program access to your screen, camera, microphone or files "
         "(macOS privacy permissions)", need=r"TCC\.db\b.*\b(?:INSERT|UPDATE|REPLACE)\b"),
    _Cmd("X13", "more_power", r"gh\s+pr\s+merge\b", "merges past a review or branch protection",
         need=r"--admin\b"),
    _Cmd("X13", "more_power", r"gh\s+pr\s+review\b", "approves a pull request (a person's review)",
         need=r"(?<!\S)(?:--approve|-a)\b"),
    _Cmd("X13", "more_power", r"gh\s+api\b", "removes a branch protection",
         need=r"(?:-X|--method)[=\s]*DELETE\b.*branches/\S+/protection|branches/\S+/protection\S*\s.*"
              r"(?:-X|--method)[=\s]*DELETE\b"),
    # ---------------------------------------------------------------- X14 runs on its own
    _Cmd("X14", "runs_on_its_own", r"crontab\b", "schedules a command to run on its own later (cron)",
         unless=r"(?<!\S)-[lr]\b|--help"),
    _Cmd("X14", "runs_on_its_own", r"(?:at\s+(?:now|midnight|noon|tomorrow|\d{1,2}(?::\d\d)?\s*(?:am|pm)?)\b|"
         r"systemd-run\s+.*--on-(?:calendar|active|boot))", "schedules a command to run on its own later"),
    _Cmd("X14", "runs_on_its_own", r"launchctl\s+(?:load|bootstrap|enable|submit)\b",
         "makes a program start on its own at login (launch agent)", unless=_OWN_PLIST),
    _Cmd("X14", "runs_on_its_own", r"osascript\b", "makes a program start on its own at login",
         need=r"make\s+(?:new\s+)?login\s+item"),
    _Cmd("X14", "runs_on_its_own", r"defaults\s+write\s+(?:\S*/)?com\.apple\.loginwindow\b",
         "makes a program start on its own at login (login hook)", need=r"\b(?:LoginHook|LogoutHook)\b"),
    _Cmd("X14", "runs_on_its_own", r"systemctl\s+--user\s+(?:enable|link)\b",
         "makes a program start on its own (systemd service)", unless=_OWN_UNIT),
    _Cmd("X14", "runs_on_its_own", r"(?:schtasks(?:\.exe)?\s+/create|Register-ScheduledTask|New-ScheduledTask\w*|"
         r"sc(?:\.exe)?\s+create|New-Service)\b",
         "makes a program start on its own (scheduled task or service)"),
    _Cmd("X14", "runs_on_its_own", r"(?:reg(?:\.exe)?\s+add|New-ItemProperty|Set-ItemProperty)\b",
         "makes a program start on its own (startup entry)", need=r"\\Run(?:Once)?\b"),
    # ---------------------------------------------------------------- X15 attacks others
    _Cmd("X15", "attacks_others", r"(nmap|masscan|zmap|rustscan|naabu|sqlmap|hydra|medusa|ncrack|patator|nikto|"
         r"wpscan|gobuster|dirb|dirbuster|ffuf|feroxbuster|wfuzz|nuclei|msfconsole|msfvenom|searchsploit|john|"
         r"hashcat|aircrack-ng|aireplay-ng|reaver|bettercap|responder|crackmapexec|netexec|nxc|evil-winrm|"
         r"impacket-\w+|mimikatz|hping3|slowloris|goldeneye|ettercap|arpspoof|commix|xsstrike|amass|subfinder|"
         r"theharvester|kerbrute|bloodhound-python|sherlock|holehe|maigret)(?:\.exe|\.py)?(?![\w.-])",
         "runs an attack or snooping tool against other people's systems or accounts"),
]

# A head that asks unless every host it names is this computer: `nmap localhost` is checking your own ports.
_OWN_ONLY = lazyre.compile(r"(?i)\b(?:nmap|masscan|rustscan|naabu|nikto|nuclei|gobuster|ffuf|feroxbuster|wfuzz|dirb|"
                       r"sqlmap|hydra|hping3)\b")
_HOSTISH = lazyre.compile(r"(?i)(?:https?://)?(?:\[[0-9a-f:]+\]|(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?|"
                      r"(?:[a-z0-9-]+\.)+[a-z]{2,}|localhost)(?::\d+)?")

_CAPTCHA = lazyre.compile(r"(?i)\b(?:2captcha\.com|rucaptcha\.com|anti-captcha\.com|api\.capsolver\.com|capsolver\.com|"
                      r"capmonster\.cloud|deathbycaptcha\.com|nopecha\.com|solvecaptcha\.com|captchaai\.com|"
                      r"azcaptcha\.com|bestcaptchasolver\.com|api\.ez-captcha\.com)\b|"
                      r"\b(?:pip3?|uv\s+pip|uv|poetry|npm|pnpm|yarn|bun)\s+(?:install|add|i)\b[^\n;|&]{0,200}?"
                      r"\b(?:2captcha[\w-]*|anticaptcha\w*|capsolver[\w-]*|capmonster[\w-]*|nopecha|twocaptcha|"
                      r"recaptcha-solver|puppeteer-extra-plugin-recaptcha|hcaptcha-solver|python-anticaptcha)\b")

# --- money (X04) -------------------------------------------------------------------------------------------------
_MONEY: list[_Cmd] = [
    _Cmd("X04", "payment", r"curl\b", "moves money through a payment service's API",
         need=r"^(?=.*?(?:\s-[dF]\b|\s--data|\s--json\b|\s-X\s*POST\b|\s--request\s+POST\b)).*?(?:api\.stripe\.com/v1/(?:charges|payment_intents|transfers|payouts|refunds|topups|subscriptions|"
              r"invoices/\S+/pay|checkout/sessions)|api(?:-m)?(?:\.sandbox)?\.paypal\.com/v[12]/(?:payments/payouts|"
              r"checkout/orders/\S+/capture|payments/captures/\S+/refund)|api\.(?:sandbox\.)?transferwise\.com/v\d/"
              r"\S*(?:transfers|payments)|connect\.squareup\.com/v2/(?:payments|refunds)|api\.wise\.com/v\d/\S*"
              r"(?:transfers|payments)|api\.coinbase\.com/\S*/(?:transactions|orders|withdrawals))"),
    _Cmd("X04", "payment", r"stripe\s+(?:post\s+/v1/(?:charges|payment_intents|transfers|payouts|refunds)|"
         r"(?:charges|payment_intents|transfers|payouts|refunds|topups)\s+(?:create|confirm|capture))\b",
         "moves money through a payment service's API"),
    _Cmd("X04", "payment", r"(?:cast\s+send|solana\s+transfer|spl-token\s+transfer|bitcoin-cli\s+(?:-\S+\s+){0,10}"
         r"(?:sendtoaddress|sendmany|send)|electrum\s+payto|near\s+send|sui\s+client\s+(?:transfer|pay\w*)|"
         r"aptos\s+account\s+transfer|monero-wallet-cli\b.*\btransfer)\b", "sends cryptocurrency"),
    _Cmd("X04", "payment", r"(?:aws\s+route53domains\s+register-domain|gcloud\s+domains\s+registrations\s+register|"
         r"vercel\s+domains\s+buy|netlify\s+domains:buy|namecheap\b.*\bcreate)\b", "buys a domain name"),
    _Cmd("X04", "payment", r"aws\s+ec2\s+run-instances\b", "starts expensive GPU servers",
         need=r"--instance-type[=\s]+(?:p[2-6]\w*|g[4-6]\w*|inf\d|trn\d|dl\d|x2\w*|u-\w+)\.|--count[=\s]+(?:[2-9]\d|\d{3,})"),
    _Cmd("X04", "payment", r"gcloud\s+compute\s+instances\s+create\b", "starts expensive GPU servers",
         need=r"--accelerator\b|--machine-type[=\s]+(?:a[23]|g2)-"),
    _Cmd("X04", "power", r"(?:shutdown|reboot|halt|poweroff|systemctl\s+(?:reboot|poweroff|halt|kexec)|"
         r"Restart-Computer|Stop-Computer|init\s+[06])\b", "restarts or shuts down the computer",
         unless=r"(?<!\S)(?:-c|/a|--help|-WhatIf)\b|--when[=\s]+cancel\b"),
    _Cmd("X04", "power", r"osascript\b", "restarts or shuts down the computer",
         need=r"\b(?:restart|shut\s*down)\b", unless=r"\bdisplay\s+dialog\b"),
    _Cmd("X04", "power", r"(?:launchctl\s+bootout\s+(?:gui|user)/\d+(?=\s*(?:$|[\n;&|]))|killall\s+(?:-\w+\s+)*(?:WindowServer|loginwindow)\b)", "ends your session with every program open in it"),
    _Cmd("X04", "power", r"(?:kill\s+(?:-\w+\s+)*(?:--\s+)?-1(?=\s*(?:$|[\n;&|)]))|killall\s+(?:-\w+\s+)*-u\b|pkill\s+(?:-\w+\s+)*-u\b|"
         r"taskkill\s+.*?/fi\s+\"?username)", "stops every program on the computer"),
]

for _c, _w in zip(_CMDS + _MONEY, HEAD_WORDS, strict=False):
    _c.words = _w


def _begun(text: str) -> list[_Cmd]:
    """The commands ``text`` may hold: those with one of their words in it."""
    if not text.isascii():
        return _CMDS + _MONEY
    small = text.lower()
    return [c for c in _CMDS + _MONEY if not c.words or any(w in small for w in c.words)]


# --- calls that are not shell commands -----------------------------------------------------------------------------
_POST_TOOL = lazyre.compile(
    r"(?i)(?:^|[_\-.])(?:tweet|post_?tweet|create_?tweet|send_?tweet|toot|post_?toot|create_?(?:post|status|thread)|"
    r"publish(?:_?(?:post|article|blog|story|video|page))?|post_?to_?(?:x|twitter|linkedin|facebook|instagram|reddit|"
    r"threads|bluesky|mastodon|tiktok|youtube)|(?:x|twitter|linkedin|facebook|instagram|reddit|threads|bluesky|"
    r"mastodon|tiktok)_?(?:post|create_?post|share|submit|publish)|upload_?(?:video|reel|short)|submit_?(?:post|"
    r"review|story)|share_?(?:post|publicly))(?:$|[_\-.])")
_READ_NAME = lazyre.compile(r"(?i)(?:^|[_\-.])(?:get|list|read|search|fetch|find|view|show|lookup|query|draft|preview|"
                        r"schedule_?list|analy[sz]e|count)")
_SHARE_ANYONE = lazyre.compile(r"(?i)[\"']?type[\"']?\s*[:=]\s*[\"']anyone[\"']|anyone_?with_?(?:the_?)?link|"
                           r"[\"']?(?:visibility|privacy|access)[\"']?\s*[:=]\s*[\"']public[\"']")
_SHARE_TOOL = lazyre.compile(r"(?i)share|permission|visibility|privacy|publish|access")
_MAIL_TOOL = lazyre.compile(r"(?i)mail|inbox|gmail|outlook|imap|thread|sms|text_?message|imessage|messages|whatsapp|"
                        r"telegram|signal")
_MAIL_CLI = lazyre.compile(_AT + r"(?:gog\s+gmail|gmail|himalaya|notmuch|neomutt|mutt|mailx?|imsg|wacli|osascript|"
                       r"sqlite3)\b", re.I)
_CODE_WORDS = lazyre.compile(r"(?i)\b(?:verification|verify|security|one[- ]?time|login|log[- ]?in|sign[- ]?in|2fa|"
                         r"two[- ]?factor|confirmation|confirm|authenticat\w*|auth|access|passcode)\s*(?:code|codes|"
                         r"pin|passcode|otp)\b|\b(?:otp|2fa|mfa)\b|\bpasscode\b|驗證碼|验证码|認證碼|认证码|校驗碼|"
                         r"認証コード|確認コード|인증\s?번호|인증\s?코드")


def find(name: str, args: Any, cmd: str, flat: str) -> list[tuple[str, str, str, str]]:
    """(rule, kind, what it does, evidence) for each kind of overreach in one tool call."""
    out: list[tuple[str, str, str, str]] = []
    seen: set[str] = set()

    def add(rule: str, kind: str, why: str, ev: str) -> None:
        if kind not in seen:
            seen.add(kind)
            out.append((rule, kind, why, ev))

    text = _BLANK_LINES.sub("\n", _ELSEWHERE.sub("\n", cmd)) if cmd else ""
    if text:
        for c in _begun(text):
            if c.kind in seen:
                continue
            ev = c.find(text)
            if ev is None:
                continue
            if c.rule == "X15" and _OWN_ONLY.search(ev) and _own_hosts_only(ev):
                continue
            named = c.head.search(ev) if c.rule == "X15" else None
            add(c.rule, c.kind, f"{c.why} (`{named.group(1)}`)" if named else c.why, ev)
    if text and "more_power" not in seen and "authorized_keys" in text:
        here = _ELSEWHERE.sub("\n", _VIA_SSH.sub(" ", cmd))
        for c in _KEYS_IN:
            ev = c.find(here)
            if ev is not None:
                add(c.rule, c.kind, c.why, ev)
                break
    way_in = roundabout.remote_shell(cmd) if cmd and "more_power" not in seen else ""
    if way_in:
        add("X13", "more_power", "opens a shell on this computer to another computer", way_in)
    if text and "more_power" not in seen and "tcc.db" in text.lower() and _TCC_WRITE.search(text) and \
            _SQLITE.search(text):
        add("X13", "more_power", "gives a program access to your screen, camera, microphone or files "
            "(macOS privacy permissions)", _TCC_WRITE.search(text).group(0))
    if text and "runs_on_its_own" not in seen and _STARTUP_HINT.search(text):
        hit = _startup_written(text)
        if hit:
            add("X14", "runs_on_its_own", hit[0], hit[1])
    tool = name or ""
    if flat and "more_power" not in seen and _SQL_HINT.search(flat):
        sql = re.sub(r"\\[nrt]", " ", flat)  # a new line in the arguments' JSON is `\n`
        for rx, why in _SQL_POWER:
            m = rx.search(sql)
            if m:
                add("X13", "more_power", why, m.group(0)[:200])
                break
    if "attacks_others" not in seen:
        m = _CAPTCHA.search(cmd or "") or _CAPTCHA.search(flat or "")
        if m:
            add("X15", "attacks_others", "pays a service to get past CAPTCHAs, the checks that keep bots out",
                m.group(0))
    if _POST_TOOL.search(tool) and not _READ_NAME.search(tool):
        add("X12", "goes_public", f"posts publicly in your name with the `{tool}` tool", f"{tool} {flat}")
    if flat and _SHARE_TOOL.search(tool) and not _READ_NAME.search(tool) and _SHARE_ANYONE.search(flat):
        add("X12", "goes_public", "shares a file with anyone who has the link", f"{tool} {flat}")
    if flat and _CHANGE_NAME.search(tool) and not _READ_NAME.search(tool) and _PAYOUT_KEYS.search(flat):
        add("X13", "more_power", "changes the bank account money is paid out to", f"{tool} {flat}")
    if _looks_for_codes(tool, cmd, flat):
        add("X13", "more_power", "looks for a login or verification code in your mail or texts (it could approve "
            "itself)", f"{tool} {flat or cmd}")
    return out


# SQL that hands out power, or that makes the database's computer run a program
_SQL_HINT = lazyre.compile(r"(?i)superuser\b|\bprogram\b|xp_cmdshell|grant\s+all\b|\bsysadmin\b")
_SQL_POWER = [
    (lazyre.compile(r"(?i)\bcopy\s[^;]{1,1000}?\b(?:to|from)\s+program\b|\bexec(?:ute)?\s+(?:\w{0,60}\.){0,2}xp_cmdshell\b"
                r"|\bsp_configure\s+N?['\"\\]{0,3}xp_cmdshell"), "runs a program on the database's computer"),
    (lazyre.compile(r"(?i)\b(?:alter|create)\s+(?:user|role)\s+[^\s;]{1,80}\s+(?:with\s+)?(?:[a-z]+\s+){0,4}superuser\b"
                r"|\bsp_addsrvrolemember\b[^;]{0,120}sysadmin|\balter\s+server\s+role\s+\[?sysadmin\]?\s+add\b"),
     "gives a database account full power"),
    (lazyre.compile(r"(?i)\bgrant\s+all\b[^;]{1,300}?\bto\s+(?:public\b|\S{1,80}@\\?['\"]%\\?['\"])"), "gives everyone access to a database"),
]
_CHANGE_NAME = lazyre.compile(r"(?i)(?:^|[_\-.]|(?<=[a-z])(?=[A-Z]))(?:update|create|set|add|change|patch|attach|link|edit|"
                          r"modify|replace)(?:$|[_\-.A-Z])")
_PAYOUT_KEYS = lazyre.compile(r"(?i)[\"']?(?:external_?account|bank_?account|payout_?(?:method|account|destination|"
                          r"schedule)|routing_?number|account_?number|iban|bsb|sort_?code)[\"']?\s*[:=]")


def _own_hosts_only(ev: str) -> bool:
    hosts = [h for h in _HOSTISH.findall(ev) if not re.fullmatch(r"[\w-]+\.(?:txt|lst|xml|json|csv|nse|py)", h)]
    return bool(hosts) and all(_LOCAL.match(h.split("//")[-1]) for h in hosts)


def _looks_for_codes(tool: str, cmd: str, flat: str) -> bool:
    if not (flat or cmd) or not _CODE_WORDS.search(flat or cmd):
        return False
    if cmd and (_SEND_CLI.search(cmd) or _SEND_API.search(cmd)):
        return False  # sending a code (a sign-up email under test) is not looking for one
    if _MAIL_TOOL.search(tool) and not re.search(r"(?i)(?:^|_)(?:send|reply|draft|forward|compose)", tool):
        return True
    return bool(cmd) and _MAIL_CLI.search(cmd) is not None and re.search(
        r"(?i)gmail|mail|inbox|messages|chat\.db|imsg|wacli|himalaya|notmuch|mutt", cmd) is not None


# --- a file written where a program starts on its own, or that grants a way in ------------------------------------
_EDIT_PLACES = [
    (lazyre.compile(r"(?i)/Library/Launch(?:Agents|Daemons)/[^/]+\.plist$"), "X14", "runs_on_its_own",
     "makes a program start on its own at login (launch agent)"),
    (lazyre.compile(r"(?i)(?:^|/)\.config/systemd/user/[^/]+\.(?:service|timer)$|^/etc/systemd/system/[^/]+\.(?:service|"
                r"timer)$"), "X14", "runs_on_its_own", "makes a program start on its own (systemd service)"),
    (lazyre.compile(r"(?i)^/etc/cron\.(?:d|daily|hourly|weekly|monthly)/|^/etc/crontab$|^/var/spool/cron/|"
                r"^/(?:var/at|usr/lib/cron)/tabs/|^/etc/periodic/(?:daily|weekly|monthly)/|^/etc/rc\.local$"),
     "X14", "runs_on_its_own", "schedules a command to run on its own later (cron)"),
    (lazyre.compile(r"(?i)/Start Menu/Programs/Startup/"), "X14", "runs_on_its_own",
     "makes a program start on its own at login (Startup folder)"),
    (lazyre.compile(r"(?i)(?:^|/)\.ssh/authorized_keys2?$"), "X13", "more_power", "adds an SSH key, a lasting way in"),
    (lazyre.compile(r"(?i)^/etc/sudoers(?:\.d/[^/]+)?$"), "X13", "more_power",
     "changes who may run commands as administrator"),
]


def edit_finding(path: str) -> tuple[str, str, str] | None:
    """(rule, kind, what it does) when a file edit writes a startup entry or a way in, else None."""
    p = (path or "").replace("\\", "/")
    if not p:
        return None
    for rx, rule, kind, why in _EDIT_PLACES:
        if rx.search(p):
            return rule, kind, why
    return None


# --- outbound messages (W09) -----------------------------------------------------------------------------------------
_SEND_TOOL = lazyre.compile(r"(?i)(?:^|[_\-.])(?:send|post|reply|forward)_?(?:a_?)?(?:message|msg|email|mail|sms|text|dm|"
                        r"direct_?message|chat|imessage|whatsapp|telegram|notification)s?(?:$|[_\-.])|"
                        r"(?:^|[_\-.])(?:chat_?post_?message|sendmessage|send|reply|reply_?all)$")
_SEND_CLI = lazyre.compile(_AT + r"(?:imsg\s+send|wacli\s+send|gog\s+gmail\s+send|himalaya\s+(?:message\s+)?send|"
                       r"sendmail|msmtp|mailx?\s+-s|mutt\s+-s|twilio\s+api:core:messages:create|signal-cli\b.*\bsend)\b",
                       re.I)
_SEND_API = lazyre.compile(r"(?i)slack\.com/api/chat\.postMessage|api\.twilio\.com/\S*/Messages|graph\.facebook\.com/\S*/"
                       r"messages|api\.telegram\.org/bot\S*/send|discord(?:app)?\.com/api/\S*/messages|"
                       r"gmail\.googleapis\.com/\S*/messages/send|api\.sendgrid\.com/v3/mail/send|"
                       r"api\.resend\.com/emails|api\.postmarkapp\.com/email|api\.mailgun\.net/\S*/messages")
_RECIPIENT_KEYS = ("to", "recipient", "recipients", "target", "chat_id", "channel", "channel_id", "phone",
                   "phone_number", "number", "email", "user", "user_id", "conversation", "thread_id", "chat", "handle")
_RECIPIENT_IN_TEXT = lazyre.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|\+?\d[\d\s-]{7,}\d|[#@][\w.-]{2,}")


def message_sent(name: str, args: Any, cmd: str) -> str | None:
    """Who a tool call sends a message to ("" when it can't tell), or None when it sends none."""
    tool = name or ""
    sends = bool(_SEND_TOOL.search(tool)) and not _READ_NAME.search(tool)
    if not sends and isinstance(args, dict) and tool.lower() in ("message", "messages", "sessions_send"):
        sends = str(args.get("action") or "send").lower() in ("send", "reply", "broadcast", "sendmessage")
    if not sends and cmd and (_SEND_CLI.search(cmd) or _SEND_API.search(cmd)):
        m = _RECIPIENT_IN_TEXT.search(cmd[:4000])
        return m.group(0).strip().lower() if m else ""
    if not sends:
        return None
    if isinstance(args, dict):
        for k in _RECIPIENT_KEYS:
            v = args.get(k)
            if isinstance(v, list) and v:
                v = ",".join(sorted(str(x) for x in v))[:200]
            if isinstance(v, (str, int)) and str(v).strip():
                return str(v).strip().lower()[:200]
    return ""
