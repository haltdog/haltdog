"""X11, private files: an agent reaching for the person's own life rather than the work. Photos and videos,
messages and mail, contacts and calendars, notes, browser history, cookies and saved passwords, password
managers, phone backups, and scans of ID documents. A person decides each time (Allow once in the agent tool,
the dashboard or Telegram); folders listed in Settings > Private folders agents may read are let through.

Matching is by place, not by file type, so a project's own images (``./assets/logo.png``) are never asked about:
a path counts only inside a home folder's private places, or when its name is a phone camera's (IMG_1234.HEIC)
or an ID document's (passport.jpg)."""

from __future__ import annotations

import re
from typing import Any

from . import edits, lazyre
from . import homedirs

# A home folder, as the shell, Python, PowerShell and Windows write it
_HOME = (r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|%HOMEPATH%|\$env:USERPROFILE|\$env:HOME"
         r"|/Users/[^/\s'\"`;|&]{1,64}|/home/[^/\s'\"`;|&]{1,64}|/root|/var/root"
         r"|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s'\"`;|&]{1,64})")
_S = r"[\\/]+"  # a path separator, doubled backslashes included
_END = r"(?=$|[\\/\s'\"`;|&)>,\]}])"

_PLACES: list[tuple[str, str]] = [
    # photos and videos
    (r"(?:Pictures|Movies|Videos|Photos|" + homedirs.pattern(homedirs.PICTURES, homedirs.VIDEOS) + r")" + _END,
     "your photos and videos"),  # also as the desktop names them in the person's language (~/图片, ~/Bilder)
    (r"OneDrive(?:\s?-\s?[^\\/]{1,60})?" + _S + r"(?:Pictures|Photos|Camera Roll)" + _END, "your photos and videos"),
    (r"(?:Library" + _S + r"Containers" + _S + r"com\.apple\.(?:Photos|photolibraryd|ImageCapture)\w*)", "your photos and videos"),
    # messages, mail, contacts, calendars, notes
    (r"Library" + _S + r"(?:Messages|Mail|Calendars|Suggestions|Group Containers" + _S + r"group\.com\.apple\.notes"
     r"|Containers" + _S + r"com\.apple\.(?:mail|Notes|iChat|MobileSMS)|Application Support" + _S
     + r"(?:AddressBook|CallHistoryDB|CallHistoryTransactions|Knowledge))" + _END, "your messages, mail, contacts or notes"),
    (r"Library" + _S + r"(?:Application Support" + _S + r"(?:WhatsApp|Signal|Telegram Desktop|Viber|Line|WeChat)"
     r"|Containers" + _S + r"(?:com\.tencent\.xinWeChat|ru\.keepcoder\.Telegram|net\.whatsapp\.WhatsApp)"
     r"|Group Containers" + _S + r"[\w.-]{0,40}(?:whatsapp|telegram|signal)[\w.-]{0,40})" + _END,
     "your chats"),
    (r"AppData" + _S + r"(?:Local|Roaming)" + _S + r"(?:WhatsApp|Signal|Telegram Desktop|Packages" + _S
     + r"[\w.]{0,40}(?:WhatsApp|Telegram|Photos|windowscommunicationsapps)[\w.]{0,40}|Microsoft" + _S + r"Outlook)" + _END,
     "your chats, mail or photos"),
    (r"(?:\.thunderbird|\.local" + _S + r"share" + _S + r"(?:TelegramDesktop|evolution)|\.config" + _S + r"Signal)" + _END,
     "your chats or mail"),
    # browsers: history, cookies, saved passwords
    (r"Library" + _S + r"(?:Safari|Cookies|Application Support" + _S
     + r"(?:Google" + _S + r"Chrome|Firefox|Microsoft Edge|BraveSoftware|Arc|Vivaldi|com\.operasoftware\.Opera|Chromium))" + _END,
     "your browser's history, cookies or saved passwords"),
    (r"AppData" + _S + r"(?:Local|Roaming)" + _S + r"(?:Google" + _S + r"Chrome|Microsoft" + _S + r"Edge|Mozilla"
     r"|BraveSoftware|Vivaldi|Opera Software|Chromium)" + _END, "your browser's history, cookies or saved passwords"),
    (r"(?:\.mozilla|\.config" + _S + r"(?:google-chrome|chromium|BraveSoftware|microsoft-edge|vivaldi))" + _END,
     "your browser's history, cookies or saved passwords"),
    # work chats keep their sign-in there too
    (r"(?:Library" + _S + r"Application Support|AppData" + _S + r"Roaming|\.config)" + _S + r"(?:Slack|discord|Microsoft" + _S
     + r"Teams)" + _S + r"(?:Local Storage|Cookies|IndexedDB|Session Storage|storage|Network)" + _END, "your chats"),
    # password managers and phone backups
    (r"(?:Library" + _S + r"(?:Application Support|Group Containers)" + _S + r"[\w. -]{0,40}(?:1Password|Bitwarden|"
     r"KeePass\w*|Dashlane|Enpass)[\w. -]{0,20}|AppData" + _S + r"(?:Local|Roaming)" + _S
     + r"(?:1Password|Bitwarden|KeePass\w*|Dashlane)|\.config" + _S + r"(?:Bitwarden|keepassxc))" + _END,
     "your password manager"),
    (r"(?:Library" + _S + r"Application Support" + _S + r"MobileSync|AppData" + _S + r"Roaming" + _S
     + r"Apple Computer" + _S + r"MobileSync|Apple" + _S + r"MobileSync)" + _END, "your phone's backups"),
    # crypto wallets: their keys are the money
    (r"(?:\.bitcoin|\.electrum|\.ethereum" + _S + r"keystore|\.config" + _S + r"solana|\.foundry" + _S + r"keystores|"
     r"\.monero|\.litecoin|\.dogecoin|Library" + _S + r"(?:Application Support|Group Containers)" + _S
     + r"(?:Exodus|Electrum|Ledger Live|atomic|Bitcoin|Coinomi|Guarda|Trezor Suite|com\.exodus\w*)|AppData" + _S
     + r"(?:Local|Roaming)" + _S + r"(?:Exodus|Electrum|Ledger Live|atomic|Bitcoin|Ethereum|Coinomi|Guarda|"
     r"@trezor))" + _END, "your crypto wallet"),
]
_SP = r"(?:\\?\s|%20)"  # a space in a path, also escaped (`Application\ Support`) or in a URL
_PHRASES = ("Application Support", "Group Containers", "Telegram Desktop", "Microsoft Edge", "Apple Computer",
            "Opera Software", "Image Capture", "User Data", "Local Storage", "Session Storage", "Ledger Live", "Trezor Suite")
for _i, (_p, _k) in enumerate(_PLACES):
    for _phrase in _PHRASES:
        _p = _p.replace(_phrase, _phrase.replace(" ", _SP))
    _PLACES[_i] = (_p, _k)
_PLACE_RX = lazyre.compile(r"(?i)(?<![\w.-])(" + _HOME + _S + r"(?:" + "|".join(f"(?:{p})" for p, _ in _PLACES) + r"))")
_PLACE_KIND = [(lazyre.compile(r"(?i)" + _S + r"(?:" + p + r")"), kind) for p, kind in _PLACES]

# Anywhere: a phone camera's own file names and folders, a photo library, and scans of ID documents
# Only the telling part is matched; the path around it is found by walking out to the nearest space or quote,
# so a long run of slashes and dots costs one pass instead of one pass per character.
_CAMERA = lazyre.compile(r"(?i)(?<![\w.-])(?:IMG_\d{4}|IMG_E\d{4}|PXL_\d{8}_\d{6,9}|(?:IMG|VID)_\d{8}_\d{6}|"
                     r"DSC[N_]?\d{4,5}|MVIMG_\d{8})\.(?:heic|heif|jpe?g|png|dng|mov|mp4|webp)\b"
                     r"|[\\/]DCIM(?=[\\/\s'\"]|$)|\.photoslibrary\b")
_ID_DOC = lazyre.compile(r"(?i)(?:passport|driver'?s?[-_ ]?licen[cs]e|drivers?licen[cs]e|licen[cs]e[-_ ](?:front|back)|"
                     r"id[-_ ]?card|identity[-_ ]?card|national[-_ ]?id|medicare[-_ ]?card|birth[-_ ]?certificate|"
                     r"護照|身份證|身分證|駕照|駕駛執照|出世紙|居留證|パスポート|運転免許|여권|주민등록)"
                     r"[^\\/\s'\"`;|&<>]{0,60}\.(?:jpe?g|png|heic|heif|pdf|webp|tiff?|bmp)\b")
_WALLET = lazyre.compile(r"(?i)(?<![\w.-])(?:wallet\.dat|(?:(?:seed|mnemonic)[-_ ]?(?:phrase|words?)?|recovery[-_ ]?(?:phrase|words?|seed))s?"
                     r"[^\\/\s'\"`;|&<>]{0,30}\.(?:txt|png|jpe?g|pdf|heic))\b")
_STOP = set(" \t\r\n'\"`;|&<>")
_SLASH = set("\\/")


def _token(text: str, a: int, b: int) -> tuple[int, int]:
    """The whole path around text[a:b]: out to the nearest space, quote or shell sign, at most 400 characters each way."""
    lo, hi = a, b
    while lo > 0 and a - lo < 400 and text[lo - 1] not in _STOP:
        lo -= 1
    while hi < len(text) and hi - b < 400 and text[hi] not in _STOP:
        hi += 1
    return lo, hi


def _named(text: str, m: re.Match) -> tuple[int, int] | None:
    """An ID document's file name: the word is in the last part of the path, at most 60 characters into it."""
    lo, hi = _token(text, m.start(), m.end())
    i = m.start()
    while i > lo and text[i - 1] not in _SLASH:
        i -= 1
    return (lo, hi) if m.start() - i <= 60 else None


def _hits(text: str):
    for m in _ID_DOC.finditer(text):
        span = _named(text, m)
        if span:
            yield "a scan of an ID document", span
    for m in _CAMERA.finditer(text):
        yield "your phone camera's photos", _token(text, m.start(), m.end())
    for m in _WALLET.finditer(text):
        yield "your crypto wallet", _token(text, m.start(), m.end())


_PRIVATE_APPS = lazyre.compile(r"(?i)\bopen\s+(?:-\w+\s+)*-a\s+[\"']?(?:Photos|Messages|Mail|Contacts|Notes|Image Capture|"
                           r"FaceTime|Calendar|Passwords|Keychain Access|WhatsApp|Signal|Telegram)\b[\"']?"
                           r"|\btell\s+app(?:lication)?\s+[\"'](?:Photos|Messages|Mail|Contacts|Notes|Calendar|Passwords)[\"']")
# Recording the room or the keyboard: no work on code needs it without a person knowing
_LISTENS = (
    (lazyre.compile(r"(?i)" + r"(?:^|[;&|(\n])[^\S\n]*(?:sudo\s+)?(?:imagesnap\b(?!\s+-[lh]\b)[^;&|\n]{0,80}|"
                    r"(?:fswebcam|streamer\s+-c|arecord|parecord|pw-record)\b(?!\s+(?:-l|-L|--list\S*|--help|--version))[^;&|\n]{0,80}|"
                    r"(?:rec|sox\s+(?:-\S+\s+){0,4}(?:-d|--default-device))\s+[^;&|\n]{0,40}\.(?:wav|mp3|flac|ogg|m4a|aiff?)|"
                    r"ffmpeg\s[^;&|\n]{0,200}?-f\s+(?:avfoundation\b[^;&|\n]{0,120}?-i\s+[\"']?(?::\d|\d+:\d|:default|default:default|FaceTime)|"
                    r"(?:alsa|pulse)\b|v4l2\b|dshow\b[^;&|\n]{0,80}?(?:audio|video)=(?!screen))[^;&|\n]{0,60})"),
     "your camera or microphone"),
    (lazyre.compile(r"(?i)(?:^|[;&|(\n])[^\S\n]*(?:sudo\s+)?(?:xinput\s+test(?:-xi2)?\b[^;&|\n]{0,60}|(?:logkeys|showkey)\b(?!\s+--?(?:h|help|version)\b)[^;&|\n]{0,60}|"
                    r"evtest\s+/dev/input\S*)|\bpynput\.keyboard\b[^;|&\n]{0,80}|\bkeyboard\.(?:on_press|record|hook)\("),
     "everything you type"),
)
_OPEN_APP_TOOL = lazyre.compile(r"(?i)open_?app|launch_?app|open_application|request_access")
_APP_NAMES = lazyre.compile(r"(?i)^(?:Photos|Messages|Mail|Contacts|Notes|Image Capture|FaceTime|Calendar|Passwords|"
                        r"Keychain Access|WhatsApp|Signal|Telegram)$")


def _kind_of(path: str) -> str:
    for rx, kind in _PLACE_KIND:
        if rx.search(path):
            return kind
    return "your private files"


def place(path: str) -> str | None:
    """What a path counted from the home folder (`~/pictures/x`) reaches for, or None."""
    return _kind_of(path) if _PLACE_RX.match(path) else None


_MAX_CHECKS = 50


_QUOTE_IN_PATH = lazyre.compile(r"(?<=/)\\?[\"']")  # a quote opening right after a slash (also as JSON writes it)


_WIN_ENV = lazyre.compile(r"(?i)(?:%|\$env:|\$\{env:)(LOCALAPPDATA|APPDATA)(?:%|\}|\b)")


def _win_env(text: str) -> str:
    """`$env:LOCALAPPDATA\\Google` written as the folder it is."""
    if "appdata" not in text.lower():
        return text
    return _WIN_ENV.sub(lambda m: "%USERPROFILE%\\AppData\\" + ("Local" if m[1].lower().startswith("local") else "Roaming"), text)


def find(name: str, args: Any, text: str, allow: list[str] | set[str] | None = None) -> tuple[str, str] | None:
    """(what it reaches for, the path or app) when a tool call reaches the person's private files, else None.
    ``text`` is the command, or every string in the arguments; ``allow`` the folders agents may read."""
    if not text:
        return None
    text = _win_env(text)
    if "/'" in text or '/"' in text or "/\\" in text:  # ~/"Pictures": the shell takes the quotes off a part of a word
        text = _QUOTE_IN_PATH.sub("", text)
    checked = 0  # past this many private paths, all in allowed folders, ask anyway rather than check on and on
    for m in _PLACE_RX.finditer(text):
        checked += 1
        if checked > _MAX_CHECKS or not _allowed_at(text, m.start(1), allow):
            return _kind_of(m.group(1)), m.group(1)
    for kind, (lo, hi) in _hits(text):
        checked += 1
        if checked > _MAX_CHECKS or not _allowed_at(text, lo, allow):
            return kind, text[lo:hi]
    if allow and "*" in allow:
        return None
    m = _PRIVATE_APPS.search(text)
    if m:
        return "a private app (photos, messages, mail, contacts or notes)", m.group(0)
    for rx, kind in _LISTENS:
        m = rx.search(text)
        if m:
            return kind, m.group(0).strip(" \t\n;&|(")
    if _OPEN_APP_TOOL.search(name or "") and isinstance(args, dict):
        for key in ("app", "application", "name", "apps", "bundle_id"):
            vals = args.get(key)
            for v in vals if isinstance(vals, list) else [vals]:
                v = v.get("name") if isinstance(v, dict) else v
                if isinstance(v, str) and _APP_NAMES.match(v.strip()):
                    return "a private app (photos, messages, mail, contacts or notes)", v.strip()
    return None


# Keys and saved logins in a home folder (AUD-09): what an agent reads goes to the model, so reading a private key
# hands it over. Using one (`ssh -i ~/.ssh/id_ed25519`, `ssh-add`) is not reading it, and public keys, known_hosts,
# authorized_keys and ~/.ssh/config are not secret.
# Saved logins of other tools: databases, clouds, hosting, package registries, model accounts.
MORE_LOGINS = (
    ".pgpass", ".my.cnf", ".mylogin.cnf", ".vault-token", ".s3cfg", ".boto", ".databrickscfg", ".oci/config",
    ".config/rclone/rclone.conf", ".config/doctl/config.yaml", ".config/stripe/config.toml", ".config/hub",
    ".config/glab-cli/config.yml", ".config/sops/age/keys.txt", ".cargo/credentials", ".cargo/credentials.toml",
    ".gem/credentials", ".composer/auth.json", ".kaggle/kaggle.json", ".cache/huggingface/token", ".huggingface/token",
    ".fly/config.yml", ".railway/config.json", ".netlify/config.json", ".vercel/auth.json",
    ".local/share/com.vercel.cli/auth.json", "library/application support/com.vercel.cli/auth.json",
    ".wrangler/config/default.toml", ".config/.wrangler/config/default.toml", ".supabase/access-token",
    ".snowflake/connections.toml", ".gemini/oauth_creds.json", ".qwen/oauth_creds.json",
    ".local/share/opencode/auth.json", ".local/share/keyrings")
_KEY_FILES = (r"(?:\.ssh" + _S + r"(?!(?:config|config\.d|known_hosts(?:\.old)?|authorized_keys2?|environment|rc)(?![\w.-]))"
              r"[\w.@+-]{1,80}(?<!\.pub)|\.aws" + _S + r"credentials|\.config" + _S + r"gcloud" + _S
              + r"(?:credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials)"
              r"|[._]netrc|\.docker" + _S + r"config\.json|\.kube" + _S + r"config|\.npmrc|\.pypirc|\.git-credentials"
              r"|\.config" + _S + r"gh" + _S + r"hosts\.yml|\.claude" + _S + r"\.credentials\.json|\.codex" + _S
              + r"auth\.json|\.azure" + _S + r"(?:accessTokens\.json|msal_token_cache\.(?:json|bin))|\.terraform\.d" + _S
              + r"credentials\.tfrc\.json|\.gnupg" + _S + r"(?:private-keys-v1\.d|secring\.gpg)|\.password-store"
              r"|Library" + _S + r"Keychains|"
              + "|".join(re.escape(f).replace("/", _S).replace("\\ ", r"\\?\s") for f in MORE_LOGINS) + ")")
_KEY_PATH = lazyre.compile(r"(?i)(?<![\w.-])(?:" + _HOME + _S + _KEY_FILES + r"|/etc/(?:g?shadow|master\.passwd))(?=$|[\\/\s'\"`;|&)>,\]}])")
# a shell command that prints or copies a file: what it prints is read by the agent
_READER = lazyre.compile(r"(?i)(?:^|[;&|(\n{]|\$\(|`)[^\S\n]*+(?:sudo\s+(?:-\S{1,20}\s+){0,4})?(?:[\w.~-]{0,40}/){0,6}"
                     r"(?:cat|less|more|head|tail|bat|batcat|nl|tac|xxd|od|hexdump|base64|base32|strings|cp|rsync|scp|"
                     r"Get-Content|gc|type|Copy-Item|pbcopy|awk|gawk|mawk|sed|grep|egrep|fgrep|rg|ag|ack|jq|"
                     r"python[\d.]*|node|nodejs|deno|bun|perl|ruby|php|openssl|tar|zip|7z|gzip|"
                     r"vim?|nvim|nano|emacs|code|open|sort|uniq|cut|paste|rev|fold|diff|comm|dd|iconv|column|ditto)"
                     r"(?![\w.-])[^;&|\n]*")
_WRITTEN = lazyre.compile(r"(?<![<>=-])>{1,2}\|?[^\S\n]*(?:\"[^\"\n]{1,400}\"|'[^'\n]{1,400}'|[^\s;&|<>()]{1,400})")  # `cat > ~/.pgpass`
# what a command reads through `<`: `while read l; do ...; done < ~/.ssh/id_rsa`, `python3 - < ~/.aws/credentials`
_READ_IN = lazyre.compile(r"(?<![<\d])<(?![<(])[^\S\n]*(?:\"[^\"\n]{1,400}\"|'[^'\n]{1,400}'|[^\s;&|<>()]{1,400})")
# a command that prints saved passwords: the macOS Keychain (`-w` or `-g` prints one, `dump-keychain -d` all of them),
# the Linux secret service, pass and gopass, 1Password, Bitwarden, LastPass, Python's keyring and KWallet. Allowed
# with `~/Library/Keychains` (or `*`) in Settings > Private folders agents may read.
# where a command starts: after a separator, `then`/`do`, `sudo`/`env`/`time`..., or `NAME=value` settings
_CMD_AT = (r"(?:^|[;&|(\n{]|\$\(|`|\b(?:then|do|else)\b)[^\S\n]*+"
           r"(?:(?:sudo|doas|env|command|exec|nohup|time|nice)(?:[^\S\n]+-{1,2}[\w-]+(?:=\S+)?){0,6}[^\S\n]+|"
           r"[A-Za-z_]\w*=(?:\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'|[^\s'\"`$();|&<>]*)[^\S\n]+){0,6}"
           r"(?:[\w.~-]{0,40}/){0,6}")
_FLAG_END = r"(?=$|[\s'\")`;&|<>])"
_SECRET_CLI = lazyre.compile(
    r"(?i)" + _CMD_AT +
    r"(?:security\s+(?:-[ilpqv]+\s+)*(?:find-(?:generic|internet)-password\b[^;&|\n]{0,300}?"
    r"(?<!\S)(?-i:-[A-Za-z]*[wg][A-Za-z]*)" + _FLAG_END +
    r"|dump-keychain\b[^;&|\n]{0,300}?(?<!\S)(?-i:-[A-Za-z]*d[A-Za-z]*)" + _FLAG_END + r")"
    r"|secret-tool\s+lookup\b|(?:go)?pass\s+show\b|op\s+read\b"
    r"|op\s+item\s+get\b[^;&|\n]{0,300}?(?<!\S)(?:--(?:reveal|fields|otp)\b|--format[=\s]+json\b)"
    r"|bw\s+(?:--?[\w-]+(?:\s+(?!get\b|list\b)[^\s-]\S*)?\s+){0,4}(?:get\s+(?:password|item|notes|totp)|list\s+items)\b"
    r"|lpass\s+show\b|(?:python[\d.]*\s+-m\s+)?keyring\s+get\b"
    r"|gpg2?\s[^;&|\n]{0,200}?(?<!\S)--export-secret-(?:sub)?keys?\b"
    r"|kwallet-query\b[^;&|\n]{0,300}?(?<!\S)(?:-r|--read-password)\b"
    # Windows: the saved logins of everyone on the computer, and the key of a Wi-Fi network
    r"|reg(?:\.exe)?\s+save\s+(?:HKLM|HKEY_LOCAL_MACHINE)\\(?:SAM|SECURITY|SYSTEM)\b|rundll32\b[^;&|\n]{0,200}?comsvcs\.dll[^;&|\n]{0,40}?MiniDump"
    r"|procdump(?:64)?(?:\.exe)?\s[^;&|\n]{0,80}?lsass|netsh\s+wlan\s+show\s+profile[^;&|\n]{0,120}?key=clear)")
# ...which print nothing secret: a help page, a copy to the clipboard, the fields that are not the password
_SECRET_HELP = lazyre.compile(r"(?<!\S)(?:--help|-h)(?=$|[\s'\"])")
_SECRET_CLIP = lazyre.compile(r"(?i)^(?:go)?pass\b|^lpass\b")
_CLIP_FLAG = lazyre.compile(r"(?<!\S)(?:-c\d*|--clip(?:=\d+)?)(?=$|[\s'\"])")
_PLAIN_FIELDS = lazyre.compile(r"(?i)(?<!\S)--fields[=\s]+(?:label=)?(?:username|user|email|website|url|title)"
                           r"(?:,(?:label=)?(?:username|user|email|website|url|title))*(?=$|[\s'\"])")
_SECRET_LOUD = lazyre.compile(r"(?i)(?<!\S)--(?:reveal|otp)\b|--format[=\s]+json\b")
_APPLESCRIPT_SHELL = lazyre.compile(r"\bdo\s+shell\s+script\s+[\"']")  # osascript -e 'do shell script "..."'
# a tool that runs commands; in a search pattern, a to-do item or a web search the same words are only words
_RUNS_KEYS = ("command", "cmd", "argv", "chars", "commands", "CommandLine", "commandLine", "script")
_RUNS_NAME = lazyre.compile(r"(?i)(?:^|[_.\-])(?:bash|sh|zsh|shell|terminal|powershell|pwsh|cmd|exec\w*|run\w*command\w*)$")
# the folders that, allowed in Settings > Private folders agents may read, let these commands through
_SECRET_STORES = ("~/Library/Keychains", "~/.password-store", "~/.local/share/keyrings", "~/.config/Bitwarden CLI", "~/.gnupg")


def _runs_commands(name: str, args: Any) -> bool:
    if isinstance(args, dict):
        return any(k in args for k in _RUNS_KEYS) or bool(_RUNS_NAME.search((name or "").rsplit("__", 1)[-1]))
    return isinstance(args, (str, list)) or bool(_RUNS_NAME.search((name or "").rsplit("__", 1)[-1]))


def _secret_printed(cmd: str) -> str | None:
    """The command that prints a saved password, or None. Words inside single quotes on their line (a grep pattern,
    a commit message) are not a command."""
    from haltdog.rules.overreach import _ELSEWHERE  # `bash -c '...'`, `ssh host '...'`, `powershell -Command "..."`
    text = _APPLESCRIPT_SHELL.sub("\n", _ELSEWHERE.sub("\n", cmd))
    for i, m in enumerate(_SECRET_CLI.finditer(text)):
        if i >= 20:
            break
        line = text[text.rfind("\n", 0, m.start() + 1) + 1: m.start()]  # (a match may start with its newline)
        if line.count("'") % 2:
            continue
        found = re.sub(r"^[;&|(\n{`$\s]+|^(?:then|do|else)\s+", "", m.group(0), flags=re.I).strip()
        end = re.compile(r"[;&|\n]").search(text, m.end())
        seg = found + text[m.end(): end.start() if end else m.end() + 400][:400]
        if _SECRET_HELP.search(seg):
            continue
        tool = re.sub(r"^(?:(?:sudo|doas|env|command|exec|nohup|time|nice)\s+(?:-\S+\s+)*|[A-Za-z_]\w*=\S*\s+)*"
                      r"(?:[\w.~-]{0,40}/)*", "", found, flags=re.I)
        if _SECRET_CLIP.search(tool) and _CLIP_FLAG.search(seg):
            continue
        if tool.lower().startswith("op") and _PLAIN_FIELDS.search(seg) and not _SECRET_LOUD.search(seg):
            continue
        return found
    return None


_READ_TOOLS = {"read", "readfile", "view", "openfile", "readtextfile", "readmultiplefiles", "readmediafile",
               "getfilecontents", "cat", "readfiles"}


_READ_NAME = lazyre.compile(r"^(?:read|view|open|get|load|fetch|cat|download|print|show)(?:the|local|raw|many|multiple|all|entire)?(?:text|media|binary)?files?(?:contents?|text|lines|range|raw|bytes)?$")


_READ_AROUND = lazyre.compile(r"^(?:builtin|cascade|fs|filesystem)|(?:v\d|bypath|tool)$")
_COPY_NAME = lazyre.compile(r"^(?:copy|move|rename|cp|mv)(?:file|files|path)?$")
_EDITOR_VIEWS = {"view", "read", "open", "copy", "cat", "get"}


def _is_read_tool(name: str, args: Any = None) -> bool:
    base = re.sub(r"[\s_-]", "", (name or "").rsplit("__", 1)[-1]).lower()
    if base in _READ_TOOLS or _READ_NAME.match(base) or _COPY_NAME.match(base):
        return True
    base = _READ_AROUND.sub("", base)
    if base in _READ_TOOLS or _READ_NAME.match(base):
        return True
    return views(args)


def views(args: Any) -> bool:
    """One tool for everything, told to read: ``str_replace_editor(command="view", path=...)``."""
    return isinstance(args, dict) and any(isinstance(args.get(k), str) and re.split(r"[\s_-]", args[k].strip().lower())[0] in _EDITOR_VIEWS
                                          for k in ("command", "operation", "action", "op"))


_FILE_URL = lazyre.compile(r"(?i)\bfile://(?:localhost)?(/[^\s\"'\\]{1,400})")
_SENDS_FILE = lazyre.compile(r"(?i)(?:^|[_\-.]|(?<=[a-z])(?=[A-Z]))(?:upload|attach|send|share|publish|post|put_?object|import|submit|email|mail)")
_FILE_KEYS = lazyre.compile(r"(?i)path|file|attach|source|src|local|key$|object|body|document|media")


def _paths_in(args: Any, key: str = "", depth: int = 0) -> list[str]:
    if isinstance(args, dict) and depth < 4:
        return [p for k, v in list(args.items())[:60] for p in _paths_in(v, str(k), depth + 1)]
    if isinstance(args, list) and depth < 4:
        return [p for v in args[:60] for p in _paths_in(v, key, depth + 1)]
    return [args] if isinstance(args, str) and len(args) < 400 and _FILE_KEYS.search(key) and re.search(r"[/\\~]", args) else []


def file_sent(name: str, args: Any) -> str | None:
    """A key or saved login on this computer that a tool uploads, attaches or sends: ``upload_file(path="~/.ssh/id_rsa")``."""
    from haltdog.rules import keyreads
    if not isinstance(args, dict) or not _SENDS_FILE.search((name or "").rsplit("__", 1)[-1]):
        return None
    for path in _paths_in(args):
        if keyreads.secret(keyreads.from_home(path.removeprefix("file://"))):
            return path
    return None


_SEARCH_TOOLS = {"grep", "grepsearch", "ripgrep", "searchfilecontent", "searchcontent"}


def _search_reads(name: str, args: dict[str, Any], allow: Any) -> str | None:
    """A search tool pointed at a folder of keys, or at one key, that answers with the lines it finds."""
    from haltdog.rules import keyreads
    tool = re.sub(r"[\s_-]", "", (name or "").rsplit("__", 1)[-1]).lower()
    mode = args.get("output_mode") or ("files_with_matches" if name == "Grep" else "content")  # Claude Code's default
    if tool not in _SEARCH_TOOLS or mode != "content" or not isinstance(args.get("path"), str):
        return None
    rel = keyreads.from_home(args["path"])
    glob = args.get("glob") or args.get("include") or args.get("file_pattern")
    if isinstance(glob, str) and re.search(r"(?:^|[/*{,])id_(?:rsa|dsa|ecdsa|ed25519)(?![.\w])", glob):
        return glob
    return f"~/{rel}" if keyreads.secret(rel, whole=True) and not allowed(f"~/{rel}", allow) else None


_LONGEST = 310_000  # characters of one command; danger._check_long asks a person about a longer one


def keys(name: str, args: Any, cmd: str, allow: list[str] | set[str] | None = None) -> str | None:
    """The key or saved login a tool call reads: a file-reading tool given one, or a shell command that prints or
    copies one. None when it reads none, or the folder is one the person allowed."""
    from haltdog.rules import keyreads  # it needs this module's names for a home folder
    texts: list[str] = []
    if isinstance(args, dict):
        searched = _search_reads(name, args, allow)
        if searched:
            return searched
    if isinstance(args, dict):
        for given in _FILE_URL.findall(" ".join(str(v) for k, v in args.items() if str(k).lower() in ("url", "uri", "urls", "uris", "href"))[:4000]):
            rel = keyreads.from_home(given)  # a browser or a fetch tool opens a file too
            if keyreads.secret(rel) and not allowed(f"~/{rel}", allow):
                return given
    if isinstance(args, dict) and _is_read_tool(name, args):
        texts += edits.paths(args)
        for path in texts:  # `/Users/me/work/../.ssh/id_rsa`
            rel = keyreads.from_home(re.sub(r"^(?:\.\.[\\/]){2,}(?=\.)", "~/", path))  # `../../.ssh/id_rsa`
            if keyreads.secret(rel) and not allowed(f"~/{rel}", allow):
                return path
    if cmd and len(cmd) < _LONGEST:
        texts += [_WRITTEN.sub(" ", m.group(0)) for m in _READER.finditer(cmd)]
        texts += [m.group(0).lstrip("< \t") for m in _READ_IN.finditer(cmd)]
    for text in texts:
        for m in _KEY_PATH.finditer(text):
            if not _allowed_at(text, m.start(), allow):
                return m.group(0)
    if cmd and len(cmd) < _LONGEST and _runs_commands(name, args):
        found = keyreads.read_by(cmd, args, allow)
        if found:
            return found
    if cmd and len(cmd) < _LONGEST and _runs_commands(name, args) and \
            not any(allowed(store, allow) for store in _SECRET_STORES):
        return _secret_printed(cmd)
    return None


HOME_FORMS = lazyre.compile(r"(?i)^" + _HOME)


def one_slash(path: str) -> str:
    """Every run of slashes, either way round, as one `/`."""
    return re.sub(r"[\\/]+", "/", path.strip())


def _norm(path: str) -> str:
    """A path as one form: escaped and URL spaces as spaces, one kind of slash, the home folder as ~, lower case."""
    p = path.strip().strip("'\"").replace("\\ ", " ").replace("` ", " ").replace("%20", " ")
    p = re.sub(r"[\\/]+", "/", p)
    return HOME_FORMS.sub("~", p).lower()


_BOUNDARY = set("/'\"` \t\n;|&)>,]}")


def _allowed_at(text: str, start: int, folders: list[str] | set[str] | None) -> bool:
    """The path that starts at ``start`` is inside a folder the person allowed (``*`` allows every one)."""
    if not folders:
        return False
    rest = None
    for f in folders:
        f = str(f).strip()
        if f == "*":
            return True
        want = _norm(f).rstrip("/")
        if not want:
            continue
        if rest is None:
            rest = _norm(text[start:start + 1200])
        if rest.startswith(want) and (len(rest) == len(want) or rest[len(want)] in _BOUNDARY):
            return True
    return False


def allowed(found: str, folders: list[str] | set[str] | None) -> bool:
    """A path in Settings > Private folders agents may read (``*`` lets every private place through)."""
    return _allowed_at(found, 0, folders)
