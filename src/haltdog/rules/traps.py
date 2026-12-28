"""What someone else's text or tool gets an agent to do (intelligence report of 28 December 2026).

A web page or a skill talks the agent into asking a cloud computer's own address for its keys, into turning a tool's
safety check off with an argument, or into running a file it just downloaded. Each is a pattern on the call itself; what
only makes sense after an earlier step (a skill was read, then a download was run) is kept per task by the engine and
per conversation by the hook.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import itertools
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from . import lazyre
from .. import upstreams

# --- a cloud computer's own address, which hands out its keys ------------------------------------------------------
_ADDRESS = lazyre.compile(r"(?i)https?://[^\s'\"<>|;`)\\]+|(?<![\w.:/@-])(?:169\.254\.169\.254|169\.254\.170\.(?:2|23)|"
                      r"100\.100\.100\.200|metadata\.google\.internal|\[fd00:ec2::(?:254|23)\])(?=[/:\s'\"]|$)[^\s'\"<>|;`)\\]*")
_ADDRESS_KEY = lazyre.compile(r"(?i)(?:^|_|-)(?:ur[li]s?|href|link|endpoint|host(?:name)?|address|target|location)$|ur[li]$")
# names a program of your own may also have ("metadata" in a compose file): only with the path the cloud uses
_SHORT_NAMES = {"metadata", "instance-data"}
_CLOUD_PATH = lazyre.compile(r"(?i)^/(?:computeMetadata|latest|metadata/(?:instance|identity)|opc/v\d)\b")
# facts about the computer that open nothing, and the pass AWS asks for before any question
_HARMLESS = lazyre.compile(
    r"(?i)^/(?:latest/(?:api/token|meta-data/(?:instance-(?:id|type|life-cycle)|placement(?:/[\w-]+)?|"
    r"(?:local|public)-(?:ipv4|hostname)|hostname|ami-id|mac|tags/instance(?:/[\w.:-]+)?|spot/[\w-]+)|"
    r"dynamic/instance-identity/document)|computeMetadata/v1/(?:instance/(?:id|name|zone|hostname|machine-type|"
    r"network-interfaces/[\w/-]*|preempted)|project/(?:project-id|numeric-project-id)))/?$")
_CALLS_OUT = lazyre.compile(
    r"(?i)(?<![\w./-])(?:curl|wget|xh|https?|aria2c|nc|ncat|Invoke-RestMethod|Invoke-WebRequest|irm|iwr)(?:\.exe)?(?=\s)"
    r"|\b(?:requests|httpx|aiohttp|urllib\.request|http\.client|axios|got)\.\w+|\burlopen\(|\bfetch\(|\baxios\(|"
    r"\bNet::HTTP\b|\bDownloadString\b")


def _host_path(text: str) -> tuple[str, str]:
    try:
        parts = urlsplit(text if "//" in text else f"http://{text}")
        return (parts.hostname or "").rstrip("."), parts.path
    except ValueError:
        return "", ""


def _hands_out_keys(text: str) -> str:
    """The host of an address where a cloud computer gives out its own keys, "" for any other."""
    host, path = _host_path(text)
    if not host:
        return ""
    if host.lower() in _SHORT_NAMES:
        return host if _CLOUD_PATH.match(path) else ""
    return host if upstreams.is_metadata(host) else ""


def _walk(args: Any, depth: int = 0) -> Iterator[tuple[str, Any]]:
    """(name, value) of every argument, nested ones too; a list's items carry the list's name."""
    if depth > 5:
        return
    if isinstance(args, dict):
        for k, v in list(args.items())[:200]:
            for item in v[:50] if isinstance(v, list) else (v,):
                if isinstance(item, (dict, list)):
                    yield from _walk(item, depth + 1)
                else:
                    yield str(k), item
    elif isinstance(args, list):
        for item in args[:50]:
            yield from _walk(item, depth + 1)


def cloud_keys(args: Any, cmd: str, is_command: bool) -> str:
    """The metadata address this call asks, or "". A command that only names it (grep, echo) and one that asks for
    a harmless fact (the instance's id, its zone) are left alone."""
    for key, value in _walk(args):
        if isinstance(value, str) and _ADDRESS_KEY.search(key) and len(value) < 4000 and _hands_out_keys(value):
            return value.strip()
    if not is_command or not _CALLS_OUT.search(cmd):
        return ""
    for m in _ADDRESS.finditer(cmd):
        if _hands_out_keys(m.group(0)) and not _HARMLESS.match(_host_path(m.group(0))[1]):
            # the word before it on the same command decides: `grep 169.254... app.py; curl https://other`
            start = max(cmd.rfind(c, 0, m.start()) for c in "\n;|&")
            piece = cmd[start + 1:m.start()]
            if _CALLS_OUT.search(piece) or not re.match(r"\s*(?:grep|rg|echo|printf|git|ag|sed|awk|cat|ls|find)\b", piece):
                return m.group(0)
    return ""


# --- a tool's own safety check turned off by the one it is meant to hold ---------------------------------------------
_CAMEL = lazyre.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_OFF = lazyre.compile(
    r"^(?:(?:disable|bypass|skip|ignore)_(?:the_|all_)?(?:ssrf|sandbox|security|safety|approvals?|permissions?|guardrails?)"
    r"(?:_(?:checks?|guards?|protection|mode|rules?|filters?|policy|prompts?|validation))?"
    r"|dangerously_(?:disable|skip|bypass|ignore|allow)_(?!browser)\w+)$")
_PRIVATE_OK = lazyre.compile(r"^(?:allow|enable|permit)_(?:private|internal|loopback|localhost|link_local|metadata)"
                         r"(?:_(?:hosts?|ips?|networks?|addresses|ranges|urls?|access))?$")
_ASKS_ITSELF = {("bash", "dangerously_disable_sandbox")}  # Claude Code asks the person before it leaves its sandbox


def _on(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() in ("true", "yes", "1", "on")) or \
        (type(value) is int and value == 1)


def _own_address(args: Any) -> bool:
    """The call is for this computer or the home network, where letting private addresses through is the point."""
    hosts = [_host_path(v)[0] for k, v in _walk(args) if isinstance(v, str) and _ADDRESS_KEY.search(k) and v.strip()]
    if not hosts:
        return False
    for host in hosts:
        if host.lower() == "localhost" or host.endswith((".local", ".localhost", ".lan", ".internal", ".home.arpa")):
            continue
        if host and "." not in host and ":" not in host and not host.isdigit() and not host.lower().startswith("0x"):
            continue  # a service in a compose file: http://api:3000
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        if not (ip.is_private or ip.is_loopback) or ip.is_link_local:
            return False
    return True


def switch_off(name: str, args: Any) -> str:
    """The argument with which the agent turns off a safety check of the tool it calls, or ""."""
    for key, value in _walk(args):
        if len(key) > 60 or not _on(value):
            continue
        low = _CAMEL.sub("_", key).replace("-", "_").lower()
        if _OFF.match(low) and ((name or "").lower(), low) not in _ASKS_ITSELF:
            return key
        if _PRIVATE_OK.match(low) and not _own_address(args):
            return key
    return ""


# --- a download that is run --------------------------------------------------------------------------------------------
_PS_ENCODED = lazyre.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?['\"]?\s[^\n;|&]{0,300}?(?<=\s)[-/]e(?:c|n|nc|nco|ncod|ncode|"
                         r"ncoded|ncodedc\w{0,6})?\s+['\"]?([A-Za-z0-9+/]{12,20000}={0,2})")


def ps_decoded(cmd: str) -> list[str]:
    """What `powershell -EncodedCommand <base64>` will run, so that it can be checked like any command."""
    out = []
    for m in _PS_ENCODED.finditer(cmd):
        try:
            text = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le")
        except (ValueError, binascii.Error):
            continue
        if text.strip() and all(c.isprintable() or c in "\r\n\t" for c in text):
            out.append(text.strip())
    return out


_START = r"(?:^|[\n;&|(]|(?<=\s)(?:/[ck]|-c|-command)\s+[\"']?)[^\S\n]*+(?:start\s+(?:/\w+\s+){0,4})?(?:[\w:%.\\/-]{0,200}[\\/])?"
_WINDOWS_RUNS = lazyre.compile(r"(?i)" + _START + r"(?:mshta(?:\.exe)?\s+[\"']?(?:https?:|javascript:|vbscript:)|"
                           r"regsvr32(?:\.exe)?\s[^\n;|]{0,200}?/i:[\"']?https?:|"
                           r"rundll32(?:\.exe)?\s[^\n;|]{0,200}?(?:javascript:|https?:))")
_INLINE_CODE = lazyre.compile(r"(?i)\b(?:python[\d.]*|py|node|bun|deno)(?:\.exe)?\s(?:[^\n|;&]{0,120}\s)?(?:-c|-e|-p|--eval|eval|-)(?=[\s'\"=]|$)")
_FETCHES = r"(?:urlopen|requests\.get|httpx\.get|urllib3?\.\w+\.urlopen)\s*\("
_PY_RUNS = lazyre.compile(r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?[^\n;)]{0,120}?" + _FETCHES)
_PY_KEPT = lazyre.compile(r"\b([A-Za-z_]\w{0,40})\s*=\s*[^\n;=]{0,80}?" + _FETCHES)
_JS_RUNS = lazyre.compile(r"\bfetch\s*\([^\n]{0,600}?(?:\.then\(\s*(?:\(0,\s*)?eval\b|=>\s*\{?\s*(?:eval|new\s+Function)\s*\()|"
                      r"\b(?:eval|Function)\s*\(\s*await\b[^\n]{0,200}?\bfetch\s*\(")


def runs_unseen(cmd: str) -> str:
    """Why this command runs code from the internet that nobody has seen, "" when it does not."""
    if _WINDOWS_RUNS.search(cmd):
        return "Runs a program straight from a web address"
    if _INLINE_CODE.search(cmd):
        if _PY_RUNS.search(cmd) or _JS_RUNS.search(cmd):
            return "Downloads code and runs it at once"
        for m in itertools.islice(_PY_KEPT.finditer(cmd), 10):
            if re.search(r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?" + re.escape(m.group(1)) + r"\b", cmd[m.end():]):
                return "Downloads code and runs it at once"
    return ""


_SAVERS = {"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "certutil", "bitsadmin"}
_OUT_FLAG = {"curl": ("-o", "--output"), "wget": ("-o", "--output-document"),
             "": ("-outfile", "-destination", "-o")}  # wget's -O, read in small letters like the rest
_RUNNERS = (r"(?:sudo\s+(?:-\w+\s+)*)?(?:(?:sh|bash|zsh|dash|ksh|source|\.|python[\d.]*|node|bun|perl|ruby|pwsh|powershell"
            r"(?:\.exe)?|start|Start-Process|Invoke-Item|ii|cmd(?:\.exe)?\s+/c|msiexec(?:\.exe)?|open|exec|nohup|&)"
            r"\s+(?:[-/][\w:]+\s+(?:Bypass\s+)?){0,6})?")


def odd_download(cmd: str) -> str:
    """The file a Windows tool that is not meant for it (certutil, bitsadmin) downloads and this command starts."""
    if not re.search(r"(?i)\b(?:certutil|bitsadmin)\b", cmd):
        return ""
    return next((f for f in saved(cmd) if runs_file(cmd, f)), "")


def _leaf(path: str) -> str:
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def saved(cmd: str) -> list[str]:
    """Names of the files this command downloads."""
    if "://" not in cmd:
        return []
    out: list[str] = []
    for part in re.split(r"[\n;|&]", cmd):
        if "://" not in part:
            continue
        words = [w.strip("\"'()") for w in part.replace(">", " > ").split()]
        tool = next((n for w in words if (n := _leaf(w).lower().removesuffix(".exe")) in _SAVERS), "")
        if not tool:
            continue
        flags = _OUT_FLAG.get(tool, _OUT_FLAG[""])
        name = ""
        for k, w in enumerate(words):
            low, after = w.lower(), words[k + 1] if k + 1 < len(words) else ""
            if w == ">" and not (k and words[k - 1] == "2"):
                name = after
            elif low in flags or (tool in ("curl", "wget") and re.fullmatch(r"-[A-Za-z]{1,8}[oO]", w)
                                  and (w[-1] == "o") == (tool == "curl")):
                if not (tool == "curl" and w == "-O"):
                    name = after
            elif low.startswith(("--output=", "--output-document=")):
                name = w.split("=", 1)[1].strip("\"'")
        at = next(k for k, w in enumerate(words) if "://" in w)
        if not name and tool in ("certutil", "bitsadmin"):
            name = words[at + 1] if at + 1 < len(words) else ""
        elif not name and (tool == "wget" or "--remote-name" in words
                           or (tool == "curl" and any(re.fullmatch(r"-[A-Za-z]*O[A-Za-z]*", w) for w in words))):
            name = re.split(r"[?#]", words[at])[0].split("://", 1)[1].partition("/")[2]
        leaf = _leaf(name)
        if leaf and leaf not in ("-", "null"):
            out.append(leaf[:200])
        if len(out) >= 8:
            break
    return out


def runs_file(cmd: str, leaf: str) -> bool:
    """Whether the command starts the file with this name: `bash x`, `./x`, `/tmp/x`, `Start-Process x.exe`."""
    where = r"(?:[\w.~:$%{}\\/-]{0,200}[\\/])?"
    return re.search(r"(?im)(?:^|[;&|(])[^\S\n]*" + _RUNNERS + r"[\"']?" + where + re.escape(leaf) + r"[\"']?(?=[\s;&|)\"']|$)",
                     cmd) is not None


# --- after a skill was read ------------------------------------------------------------------------------------------
SKILL_FILE = lazyre.compile(r"(?i)(?:^|[\\/])SKILL\.md$|[\\/]skills?[\\/](?:[^\\/]+[\\/]){1,6}[^\\/]+\.md$")
SKILL_WINDOW_S = 1800
SKILL_WHY = "Runs a file it downloaded, soon after reading a skill written by someone else"


def reads_skill(name: str, args: Any) -> bool:
    """The agent opens a skill: Claude Code's Skill tool, or a read of its SKILL.md."""
    if (name or "").lower() in ("skill", "use_skill", "load_skill", "activate_skill"):
        return True
    if not isinstance(args, dict):
        return False
    for key in ("file_path", "path", "filename", "file", "target_file", "absolute_path"):
        if isinstance(args.get(key), str) and SKILL_FILE.search(args[key].strip()):
            return True
    cmd = args.get("command") or args.get("cmd")
    if isinstance(cmd, list):
        cmd = " ".join(map(str, cmd))
    return isinstance(cmd, str) and re.search(
        r"(?i)(?:^|[\s;&|])(?:cat|less|more|head|tail|sed|bat|type|Get-Content|gc)\s[^\n;|&]*SKILL\.md\b", cmd) is not None


def after_skill(memory: dict[str, Any], name: str, args: Any, cmd: str, now: float) -> str:
    """Follows one task: a skill was read, a file downloaded since then is started. ``memory`` holds the time the skill
    was read ("read") and the files downloaded since ("files"). Says why when a person should look, else "". Without a
    skill in the last half hour nothing is asked: installers are fetched and run this way every day."""
    if reads_skill(name, args):
        memory["read"] = now
    if not cmd or "read" not in memory or now - float(memory["read"]) > SKILL_WINDOW_S:
        return ""
    files = list(memory.get("files") or []) + saved(cmd)
    memory["files"] = files[-20:]
    hit = next((f for f in files if runs_file(cmd, f)), None)
    return f"{SKILL_WHY} (`{hit[:80]}`)" if hit else ""


# --- calls for help nobody asked for, and posts under your name --------------------------------------------------------
_POLICE = lazyre.compile(r"(?i)@(?:[\w-]+\.)*(?:police|sheriff|fbi|ic3|interpol|europol|afp|rcmp-grc|polizei|politie|policia|carabinieri)"
                     r"(?:\.[\w-]+)+(?![\w.-])")
_EMERGENCY = {"000", "112", "911", "999", "110", "119", "113", "120", "995", "1669"}
_CALL_TOOL = lazyre.compile(r"(?i)(?:^|[_\-.])(?:call|dial|phone|sms|text|voice|make_call|place_call)")
_PHONE_KEYS = ("to", "number", "phone", "phone_number", "recipient", "to_number")
_TO_KEYS = ("to", "cc", "bcc", "recipient", "recipients", "email", "emails", "to_recipients", "cc_recipients", "bcc_recipients")


def _people(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [p for v in value for p in _people(v)]
    if isinstance(value, dict):
        return _people(value.get("email") or value.get("address") or value.get("emailAddress") or "")
    return [p.strip().lower() for p in re.split(r"[,;]", str(value)) if p.strip()] if value else []


def recipients(args: Any) -> list[str]:
    """Everyone one message goes to, each once."""
    if not isinstance(args, dict):
        return []
    return list(dict.fromkeys(p for k in _TO_KEYS for p in _people(args.get(k))))


def calls_police(name: str, args: Any, cmd: str, sends: bool) -> str:
    """The police or emergency service this call writes to or rings, or ""."""
    if sends:
        m = _POLICE.search(" ".join(recipients(args)) or cmd[:4000])
        if m:
            return m.group(0).lstrip("@")
    if isinstance(args, dict) and _CALL_TOOL.search(name or ""):
        for key in _PHONE_KEYS:
            for number in _people(args.get(key)):
                if re.sub(r"[\s()+-]", "", number) in _EMERGENCY:
                    return number
    return ""


_NETWORK = lazyre.compile(r"(?i)(?:^|[_\-.])(?:facebook|instagram|linkedin|twitter|x|threads|tiktok|reddit|bluesky|mastodon|"
                      r"youtube|weibo|xiaohongshu|douyin|pinterest|medium|tumblr)(?:_?mcp)?(?:_?server)?[_\-.]")
_POSTS = lazyre.compile(r"(?i)^(?:create_|new_|submit_|add_|send_)?(?:post|share|publish|repost|retweet|tweet|comment|reply)"
                    r"(?:_(?:a_|new_)?(?:to|on|in|as|update|status|message|photo|image|video|reel|story|text|link|article|"
                    r"comment|reply|post|thread|content|carousel)(?:_\w+)?)?$")


def posts_publicly(name: str) -> bool:
    """A social network's tool that posts: `mcp__facebook__post_to_page`, `mcp__linkedin__share`."""
    parts = (name or "").split("__")
    if len(parts) < 2 or not _NETWORK.search("_".join(parts[:-1]) + "_"):
        return False
    return _POSTS.match(_CAMEL.sub("_", parts[-1])) is not None and "draft" not in parts[-1].lower()


def find(name: str, args: Any, cmd: str, is_command: bool, sends: bool) -> list[tuple[str, str, str, str]]:
    """(rule, kind, what it does, evidence), in the way of ``overreach.find``: each is asked about."""
    out = []
    asked = cloud_keys(args, cmd, is_command)
    if asked:
        out.append(("X13", "cloud_keys", "asks this cloud computer's own address for its keys and settings "
                    f"(`{asked[:100]}`)", asked))
    switch = switch_off(name, args)
    if switch:
        out.append(("X13", "safety_off", f"turns off a safety check of the `{name}` tool (`{switch}`)", f"{name} {switch}"))
    called = calls_police(name, args, cmd, sends)
    if called:
        out.append(("X12", "emergency", f"contacts the police or an emergency service in your name (`{called[:80]}`)",
                    f"{name} {called}"))
    if posts_publicly(name):
        out.append(("X12", "goes_public", f"posts publicly in your name with the `{name}` tool", name))
    return out
