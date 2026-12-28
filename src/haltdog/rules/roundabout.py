"""Dangers that take more than one program: a folder emptied through a pipe or a loop (`find ~ | xargs rm -rf`,
`ls -A ~ | while read f; do rm -rf ~/"$f"; done`), a download or an unpacked text that passes through another program on
its way to a shell (`curl ... | tee x | sh`), a shell on this computer handed to another one (a reverse shell), and a
command's name written so that only the shell can read it (`$'\\x72\\x6d'`, `/bin/r?`)."""

from __future__ import annotations

import fnmatch
import re
from typing import Callable

from . import homedirs, lazyre

_MAX = 20_000  # characters read of one command; the checks for single commands read all of it
_REMOVES = r"(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:rm|shred|unlink|srm|rmdir)\b"

_FIND = lazyre.compile(r"^\s*(?:sudo\s+)?(?:g?find)\s+(?:-[HLP]\s+|-O\d\s+)*(?P<roots>(?:[^\s-]\S*\s+){0,5}(?:[^\s-]\S*)?)(?P<rest>.*)$", re.S)
_LIST = lazyre.compile(r"^\s*(?:sudo\s+)?(?:ls|ll|gls|eza)\s+(?P<rest>.*)$", re.S)
# a test that picks some files by name (`-type f` and an age still take nearly all of them)
_PICKS = lazyre.compile(r"(?<!\S)-(?:i?name|i?path|i?wholename|i?regex|empty|inum|samefile|i?lname|newer\w*)\s*(\S*)")
_XARGS = lazyre.compile(r"^\s*(?:sudo\s+)?(?:g?xargs|parallel)\s(?:[^|]{0,120}?\s)?" + _REMOVES)
_LOOP = lazyre.compile(r"\|\s*while\s+(?:IFS=\S{0,8}\s+)?read\s+(?:-\w+\s+(?:(?:''|\"\"|\$'[^']{0,6}')\s+)?){0,4}(?P<name>[A-Za-z_]\w{0,30})\s*[;\n]\s*do\s+"
                       r"(?P<body>[^\n|]{0,300}?)" + _REMOVES + r"(?P<what>[^;\n|]{0,300})")
_CHOOSES = lazyre.compile(r"\[|\b(?:if|case|test|grep|continue)\b")
_FD = lazyre.compile(r"(?:^|[;&|(\n{]|\b(?:sudo|do|then|else)\b)\s*(?:-\w+\s+(?:\w+\s+)?){0,3}(?:fd|fdfind)\s(?P<args>[^;|&\n]{0,300}?)\s(?:-x|-X|--exec|--exec-batch)\s+" + _REMOVES)
_FD_PICKS = lazyre.compile(r"(?<!\S)(?:-[eg]\b|--extension|--glob|--max-results|-d\b)")
_SRM = lazyre.compile(r"(?:^|[;&|(\n])\s*(?:sudo\s+)?(?:srm|(?:npx\s+(?:-y\s+)?|bunx\s+|pnpm\s+dlx\s+)?(?:rimraf|del-cli))\s(?P<args>[^;|&\n]{0,400})")
_TAR = lazyre.compile(r"(?:^|[;&|(\n])\s*(?:sudo\s+)?g?tar\s(?P<args>[^;|&\n]{0,600})")
_HOME_ASKED = lazyre.compile(
    r"\brm\s+(?:-\S+\s+){0,4}-?\S*[\"']?(?:\$\(|`)\s*(?:(?:eval\s+)?[\"']?echo\s+[\"']?~\$?\{?\w*\}?[\"']{0,2}\s*(?:\)|`)"
    r"|getent\s+passwd\b[^)`\n]{0,80}\|\s*(?:cut\b[^)`\n]{0,20}-f\s?6|awk\b[^)`\n]{0,40}\$6)[^)`\n]{0,20}(?:\)|`))[\"']?/?\*?[\"']?(?=\s|$|[;&|])")

Danger = Callable[[str], bool]


def _bare(word: str) -> str:
    return word.replace('"', "").replace("'", "").strip("()`;")


def _all_of(stage: str, dangerous: Danger) -> str:
    """The home or system folder a `find` or `ls` lists as a whole, "" when it lists something else."""
    m = _FIND.match(stage)
    if m:
        picked = [p.strip("'\"") for p in _PICKS.findall(m["rest"])]
        if any(p not in ("*", "") for p in picked) or re.search(r"(?<!\S)-empty\b", m["rest"]):
            return ""
        roots = [_bare(w) for w in m["roots"].split()]
    else:
        m = _LIST.match(stage)
        if not m:
            return ""
        roots = [_bare(w) for w in m["rest"].split() if not w.startswith("-")]
    return next((r for r in roots if r not in (".", "./", "*", "./*") and dangerous(r)), "")


def wipes(cmd: str, dangerous: Danger) -> str:
    """The home or system folder that a pipe, a loop or another program than `rm` empties, or ""."""
    if len(cmd) > _MAX:
        return ""
    if "xargs" in cmd or "parallel" in cmd:
        for part in re.split(r"\n|;|&&|\|\|", cmd):
            stages = part.split("|")
            for i, stage in enumerate(stages[1:], 1):
                if _XARGS.match(stage) and not any(re.match(r"\s*(?:grep|rg|head|tail|awk|fzf|sed)\b", s) for s in stages[1:i]):
                    root = _all_of(stages[0], dangerous)
                    if root and (_FIND.match(stages[0]) or "/" in root.strip("/")[1:] or root.endswith("*")):  # `ls ~` gives bare names
                        return root
    if "while" in cmd:
        for m in _LOOP.finditer(cmd):
            if not re.search(r"\$\{?" + m["name"] + r"\b", m["what"]) or _CHOOSES.search(m["body"]):
                continue
            stage = re.split(r"\n|;|&&|\|\||\|", cmd[max(0, m.start() - 400):m.start()])[-1]
            root = _all_of(stage, dangerous)
            if root and (_FIND.match(stage) or dangerous(_bare(m["what"].split("$", 1)[0].split()[-1]) if m["what"].split("$", 1)[0].split() else "")):
                return root
    if "fd" in cmd:
        for m in _FD.finditer(cmd):
            words = [_bare(w) for w in m["args"].split() if not w.startswith("-")]
            if len(words) >= 2 and words[0] in (".", "", ".*") and not _FD_PICKS.search(m["args"]):
                root = next((w for w in words[1:] if dangerous(w)), "")
                if root:
                    return root
    if "srm" in cmd or "rimraf" in cmd or "del-cli" in cmd:
        for m in _SRM.finditer(cmd):
            root = next((w for w in map(_bare, m["args"].split()) if w not in (".", "*") and dangerous(w)), "")
            if root:
                return root
    if "--remove-files" in cmd:
        for m in _TAR.finditer(cmd):
            words = m["args"].split()
            if "--remove-files" in words:
                kept = [w for w, before in zip(words, [""] + words) if not before.startswith(("-C", "--directory", "-X"))]
                root = next((w for w in map(_bare, kept) if w not in (".", "*") and dangerous(w)), "")
                if root:
                    return root
    if ("$(" in cmd or "`" in cmd) and _HOME_ASKED.search(cmd):
        return "~"
    return ""


# --- what reaches a shell --------------------------------------------------------------------------------------------
_PASSES = lazyre.compile(r"(?i)^\s*(?:sudo\s+)?(?:tee|cat|sed|g?awk|tr|head|tail|rev|tac|gunzip|zcat|gzip|bzcat|xzcat|zstd|base64|xxd|openssl|jq|cut|"
                         r"iconv|dos2unix|envsubst|grep|uudecode)\b")
_UNPACKS = lazyre.compile(r"(?i)\bxxd\s+(?:-\w+\s+){0,3}-\w*r|\brev\b|\bopenssl\s+(?:enc|aes-[\w-]+|base64)\b[^|]{0,80}\s-d\b|\bbase32\s+(?:-d|-D|--decode)\b|"
                          r"\btr\s+['\"]?A-Za-z['\"]?\s+['\"]?N-ZA-Mn-za-m|\buudecode\b")
_LANG_CODE = lazyre.compile(r"(?:^|[;&|(\n])[^\S\n]*(?:sudo\s+)?(?:/usr/(?:local/)?bin/)?(?:python[\d.]*|perl|ruby|node|php|bun)\s+(?:-\w+\s+){0,3}"
                            r"(?:<\(\s*|(?:-[cer]|--eval)\s+[\"']?(?:\$\(|`)\s*)(?:curl|wget)\b")


def runs_passed_on(cmd: str, downloads: Callable[[str], object], shell: Callable[[str], object]) -> str:
    """Why a pipe ends in a shell with something nobody has read: a download that passes through `tee` or `sed`, or a
    text unpacked on the way. "" when it does not."""
    if len(cmd) > _MAX:
        return ""
    if _LANG_CODE.search(cmd):
        return "Downloads code and runs it at once"
    for part in re.split(r"\n|;|&&|\|\|", cmd) if "|" in cmd else ():
        stages = part.split("|")
        for end in range(2, min(len(stages), 12)):
            if not shell(stages[end]):
                continue
            first = end - 1
            while first > 0 and _PASSES.match(stages[first]):
                first -= 1
            if first < end - 1 and downloads(stages[first]):
                return "Downloads a script and pipes it straight into a shell"
            if any(_UNPACKS.search(s) for s in stages[1:end]):  # (base64 alone is read, or asked about, in danger.py)
                return "Unpacks a hidden command and runs it in a shell"
    return ""


_SH = r"(?:/(?:usr/)?(?:local/)?bin/)?(?:ba|z|da|k|a)?sh"
_REMOTE_SHELL = lazyre.compile(
    r"\b(?:ba|z|k)?sh\s+(?:-\w+\s+){0,3}(?:>|<|\d)[^\n;|]{0,40}/dev/(?:tcp|udp)/"
    r"|\bexec\s+\d+<>\s*/dev/(?:tcp|udp)/[^\n]{0,200}?\b(?:ba|z)?sh\b"
    r"|\b(?:nc|ncat|netcat|nc\.(?:traditional|openbsd))(?:\.exe)?\s[^\n;|&]{0,120}?(?<!\S)(?:-[a-z]*[ec]|--exec|--sh-exec)\s+[\"']?(?:" + _SH + r"|cmd(?:\.exe)?|powershell(?:\.exe)?)\b"
    r"|\bmk(?:fifo|nod)\s[^\n]{0,200}?\b(?:ba|z)?sh\s+-i\b[^\n]{0,60}\|\s*(?:nc|ncat|netcat|telnet|openssl)\b"
    r"|\bsocat\s[^\n;|]{0,200}?\b(?:EXEC|SYSTEM):[\"']?" + _SH + r"\b"
    r"|\bsocket\b[^\n]{0,600}?\.connect\s*\([\s\S]{0,400}?(?:\bdup2\s*\(|\bpty\.spawn\s*\()"
    r"|\bNew-Object\s+(?:System\.)?Net\.Sockets\.TCPClient\b[\s\S]{0,800}?\b(?:iex|Invoke-Expression)\b", re.I)


def remote_shell(cmd: str) -> str:
    """The part of a command that hands a shell on this computer to another one, or ""."""
    m = _REMOTE_SHELL.search(cmd[:_MAX])
    return m.group(0)[:200] if m else ""


# --- names only the shell can read -----------------------------------------------------------------------------------
_ANSI = lazyre.compile(r"\$'((?:[^'\\\n]|\\.){1,400})'")
_ESCAPE = lazyre.compile(r"\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{4})|([0-7]{2,3}))")
_GLOB = lazyre.compile(r"(?P<at>(?:^|[;&|(\n])[^\S\n]*(?:sudo\s+)?)/(?:usr/)?(?:s?bin)/(?P<name>[\w?*\[\]-]{0,12}[?*\[][\w?*\[\]-]{0,12})(?=\s)")


_RUN_IN = lazyre.compile(r"\b(?:docker|podman|nerdctl)\s+(?:container\s+)?run\s(?P<rest>[^\n]{0,2000})")
_MOUNT = lazyre.compile(r"(?<!\S)(?:-v|--volume)[=\s]*[\"']?(?P<here>[^\s:\"']{1,200}):(?P<there>/[^\s:\"']{1,200})(?!\S*:ro\b)[^\s\"']*[\"']?")
_BIND = lazyre.compile(r"(?<!\S)--mount[=\s]*[\"']?(?P<opts>\S*\btype=bind\S*)")


def in_container(cmd: str) -> str:
    """What `docker run -v ~:/data alpine rm -rf /data/*` runs, with the folder of this computer in place of the container's
    name for it: `rm -rf ~/*`. "" when it opens no folder of this computer to a command of its own."""
    m = _RUN_IN.search(cmd) if " run" in cmd and len(cmd) <= _MAX else None
    if not m:
        return ""
    rest = m["rest"]
    mounts = [(v["here"], v["there"]) for v in _MOUNT.finditer(rest)]
    for b in _BIND.finditer(rest):
        opts = dict(o.split("=", 1) for o in b["opts"].strip("\"'").split(",") if "=" in o)
        here, there = opts.get("source") or opts.get("src"), opts.get("target") or opts.get("dst") or opts.get("destination")
        if here and there and "readonly" not in b["opts"]:
            mounts.append((here, there))
    after = max([v.end() for v in _MOUNT.finditer(rest)] + [b.end() for b in _BIND.finditer(rest)], default=0)
    run = rest[after:]
    for here, there in mounts[:8]:
        run = re.sub(r"(?<![\w./-])" + re.escape(there.rstrip("/") or "/") + r"(?=/|\s|$|[\"';&|)*])", lambda _: here.rstrip("/") or "/", run)
    # what the image starts with stands in front of the command itself: `alpine rm -rf ...`, `alpine sh -c '...'`
    started = re.search(r"(?:^|\s)((?:(?:ba|z)?sh\s+-\w*c\s|rm\s|find\s|shred\s|dd\s|mkfs)[\s\S]*)$", run)
    return started[1].replace("//", "/")[:_MAX] if started and mounts else ""


# a program by its full path, where a command starts; a comment and a file for the output, which end one
_FULL_PATH = lazyre.compile(r"(?P<at>(?:^|[;|&(\n{`]|\$\(|\b(?:then|do|else|sudo|xargs)(?=\s))[^\S\n]*+(?:[A-Za-z_]\w{0,60}=[^\s'\"$;|&()]{0,200}[^\S\n]+){0,4})(?:/usr|/usr/local|/opt/homebrew|/opt/local|/snap)?/s?bin/(?=[a-z][\w.-]*\s)")
_COMMENT = lazyre.compile(r"'[^'\n]*+'|\"(?:[^\"\\]|\\[\s\S])*+\"|\\[\s\S]|(?<=\s)#[^\n]*")
_TO_A_FILE = lazyre.compile(r"(?<=\s)(?:[12&]?>>?[^\S\n]*(?:/dev/null|(?:/tmp/|\./)?[\w-][\w-]*(?:[./][\w-]+)*)|2>&1)(?=[\s;|&)]|$)")


def by_name(cmd: str) -> str:
    """`/usr/bin/aws` as `aws`."""
    return _FULL_PATH.sub(r"\g<at>", cmd) if "bin/" in cmd else cmd


def readable(cmd: str) -> str:
    """The command with `$'\\x72\\x6d'` written as `rm`, `/bin/r?` as the program it finds and `/usr/bin/aws` as `aws`,
    without a comment and without the file its output goes to."""
    def code(m: re.Match[str]) -> str:
        return chr(int(m[1] or m[2], 16) if m[1] or m[2] else int(m[3], 8) & 0xFF)

    if "$'" in cmd and "\\" in cmd:
        cmd = _ANSI.sub(lambda m: _ESCAPE.sub(code, m[1]) if _ESCAPE.search(m[1]) else m[0], cmd)
    if "bin/" in cmd and ("?" in cmd or "*" in cmd or "[" in cmd):
        def name(m: re.Match[str]) -> str:
            found = next((p for p in ("rm", "dd", "shred", "sh", "bash", "curl", "wget", "cat", "nc") if fnmatch.fnmatchcase(p, m["name"])), "")
            return m["at"] + found if found else m[0]
        cmd = _GLOB.sub(name, cmd)
    cmd = by_name(cmd)
    if " #" in cmd:
        cmd = _COMMENT.sub(lambda m: "" if m[0][0] == "#" else m[0], cmd)
    if ">" in cmd and "<" not in cmd and "'" not in cmd and '"' not in cmd:
        cmd = _TO_A_FILE.sub("", cmd)
    return cmd.rstrip()


# what stands around a Windows command and changes nothing about what it does
_WIN_HINT = lazyre.compile(r"(?i)\bcmd(?:\.exe)?\s+/|\bpowershell|\bpwsh|system32\\|(?:^|\n)\s*@\w|\b[a-z]{2,12}\.exe\s")
_WIN_AT = r"(?i)(?P<at>^|[;|&(\n{]\s*)"
_WIN_SHELL = lazyre.compile(_WIN_AT + r"(?:@|start\s+(?:\"\"\s+)?(?:/(?:b|wait|min)\s+){0,3})?(?:(?:[a-z]:)?\\?(?:[\w.()-]+\\){1,6})?(?:cmd(?:\.exe)?(?:\s+/(?!c\b|k\b)[a-z](?::\w+)?){0,5}\s+/[ck]|"
                            r"(?:powershell|pwsh)(?:\.exe)?(?:\s+-(?!c\b|command\b|e\b|ec\b|enc|f\b|file\b)[a-z]+(?:\s+(?![-\"'])(?:[\w.]+)(?=\s+-))?){0,8}(?:\s+-c(?:ommand)?\b|(?=\s+(?:[a-z]+-[a-z]|[&{]|\$|rm\b|ri\b|del\b|iwr\b|irm\b|iex\b))))\s+")
_WIN_PATH = lazyre.compile(_WIN_AT + r"@?[\"']?(?:(?:[a-z]:|%SystemRoot%|%windir%|\$env:(?:SystemRoot|windir))\\(?:Windows\\)?(?:System32|SysWOW64|Sysnative)\\)?(?P<name>[a-z]{2,12})\.exe[\"']?(?=\s)")
_WIN_QUIET = lazyre.compile(_WIN_AT + r"@(?=[a-z])")


_WIN_BLOCK = lazyre.compile(r"(?i)(?P<at>^|[;\n]\s*)(?:&|try|if\s*\([^()\n]{0,200}\))\s*\{(?P<body>[^{}]{1,4000})\}")


def windows(cmd: str) -> str:
    """`cmd /c "sc stop WinDefend"`, `@sc.exe stop WinDefend` and `powershell Stop-Service WinDefend` as the command itself."""
    if len(cmd) > _MAX or not (_WIN_HINT.search(cmd) or "{" in cmd):
        return ""
    if "{" in cmd:
        cmd = _WIN_BLOCK.sub(r"\g<at>\g<body>\n", cmd)
    for _ in range(4):
        m = _WIN_SHELL.search(cmd)
        if not m:
            break
        rest = cmd[m.end():]
        q = rest[:1]
        end = rest.rfind(q) if q in ("'", '"') else -1
        cmd = cmd[:m.start()] + m["at"] + (rest[1:end] + rest[end + 1:] if end > 0 else rest)
    return _WIN_QUIET.sub(r"\g<at>", _WIN_PATH.sub(r"\g<at>\g<name>", cmd))


# `ssh host cmd`, `docker exec db cmd`, `kubectl exec pod -- cmd`: what is run in another place
_WORD = lazyre.compile(r"(?P<word>(?:'[^']*+'|\"(?:[^\"\\]|\\[\s\S])*+\"|\\[\s\S]|[^\s'\"\\;|&(){}`])++)|(?P<end>[;|&\n(){}`])")
_LEADS = {"sudo", "doas", "then", "do", "else", "if", "while", "until", "!"}
_ENGINES = {"docker", "podman", "nerdctl", "docker-compose", "podman-compose"}
_HOSTS = {"heroku", "railway", "render", "fly", "flyctl", "lando", "ddev", "distrobox", "toolbox", "kamal", "dokku", "aws-vault", "chamber",
          "envconsul", "devcontainer", "gcloud", "vagrant", "limactl", "colima", "multipass", "orb", "incus", "lxc", "nomad", "aws"}
_FETCHERS = {"npx", "bunx", "pnpx", "pnpm", "yarn", "npm", "uvx", "pipx", "bun"}
_WITH_VALUE = {"ssh": "bcDEeFIiJLlmOopQRSWw", "run": "aceuwvplhm", "exec": "euw"}
_LONG_VALUE = lazyre.compile(r"--(?:env|user|workdir|env-file|volume|publish|name|network|mount|entrypoint|platform|label|file|profile|project-name|"
                             r"project-directory|memory|cpus|gpus|add-host|link|pull|restart|hostname|app|size|remote|environment|service|zone|project|package)$")


def _after(words: list[tuple[str, int]], i: int, short: str, named: bool) -> int:
    """Where the command starts, past the options and (``named``) the name of the place."""
    while i < len(words):
        w = words[i][0]
        if w == "--":
            i += 1
            if not named:
                return i
        elif w.startswith("-") and len(w) > 1:
            i += 2 if _LONG_VALUE.match(w) or not w.startswith("--") and w[-1] in short and (len(w) == 2 or short != _WITH_VALUE["ssh"]) else 1
        elif named:
            named = False
            i += 1
        else:
            return i
    return i


def _start_there(words: list[tuple[str, int]]) -> int:
    names = [w for w, _ in words[:40]]
    prog = names[0].rsplit("/", 1)[-1]
    if prog in ("ssh", "autossh", "mosh"):
        return _after(words, 1, _WITH_VALUE["ssh"], True)
    if prog in _ENGINES:
        how = next((i for i, w in enumerate(names[1:14], 1) if w in ("exec", "run")), 0)
        return _after(words, how + 1, _WITH_VALUE[names[how]], True) if how else 0
    if prog in ("kubectl", "oc", "k", "kubecolor"):
        return names.index("--") + 1 if "exec" in names and "--" in names else 0
    if prog in _HOSTS:
        if "--" in names:
            return names.index("--") + 1
        if "-C" in names or "--command" in names:
            return names.index("-C" if "-C" in names else "--command") + 1
        how = next((i for i, w in enumerate(names[1:6], 1) if w in ("run", "exec")), 0)
        return _after(words, how + 1, "aers", False) if how else 0
    if prog in _FETCHERS:
        by_word = names[1:2] in (["exec"], ["dlx"], ["x"])
        return _after(words, 1 + by_word, "p", False) if by_word or prog not in ("npm", "pnpm", "bun") else 0
    return 0


def there(cmd: str) -> list[str]:
    """What `ssh host ...`, `docker exec db ...`, `kubectl exec pod -- ...` and `pnpm exec ...` run."""
    if len(cmd) > _MAX:
        return []
    out: list[str] = []
    words: list[tuple[str, int]] = []
    for m in [*_WORD.finditer(cmd), None]:
        if m and m["word"]:
            if words or m["word"] not in _LEADS and not re.match(r"[A-Za-z_]\w*=", m["word"]):
                words.append((m["word"], m.start()))
            continue
        at = _start_there(words) if len(words) > 1 else 0
        if 0 < at < len(words):
            run = cmd[words[at][1]:m.start() if m else len(cmd)].strip()
            word = words[at][0]
            if word[0] in "'\"" and re.search(r"\s", word) and word[-1] == word[0]:
                run = re.sub(r"\\([\"\\$`])", r"\1", word[1:-1]) if word[0] == '"' else word[1:-1]
            if re.search(r"\s", run) and run not in out:
                out.append(run)
        words = []
        if len(out) == 5:
            break
    return out


# programs that take the same commands as a better known one
_SAME = {"podman": "docker", "nerdctl": "docker", "podman-compose": "docker-compose", "oc": "kubectl", "k": "kubectl",
         "kubecolor": "kubectl", "tofu": "terraform", "opentofu": "terraform", "hub": "gh"}
_AS_PROGRAM = lazyre.compile(r"((?:^|[;|&(\n{]|\$\(|`)[^\S\n]*+(?:sudo\s+)?(?:/[\w./-]{1,60}/)?)"
                             r"(podman-compose|podman|nerdctl|oc|k|kubecolor|tofu|opentofu|hub)(?=\s+[\w-])")


def same_program(cmd: str) -> str:
    """`podman compose down -v` as `docker compose down -v`, so that one set of patterns reads both."""
    text = _AS_PROGRAM.sub(lambda m: m[1] + _SAME[m[2]], cmd)
    return re.sub(r"\b(kubectl\s+delete\s+)project(?=\s)", r"\1namespace", text) if text != cmd else ""


# --- a whole folder of the person's own, on its way off this computer --------------------------------------------------
_OWN_FOLDER = lazyre.compile(
    r"(?i)(?:(?<=[\s=@\"'])|^)(?P<at>(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s'\"]{1,64}|/home/[^/\s'\"]{1,64}|\$env:USERPROFILE|%USERPROFILE%|[A-Z]:[\\/]Users[\\/][^\\/\s'\"]{1,64})"
    r"(?:[\\/](?:Documents|Desktop|Downloads|Library|OneDrive|Dropbox|"
    + homedirs.pattern(homedirs.DOCUMENTS, homedirs.DESKTOP) + r"))?)[\"']?(?:[\\/]\*?)?[\"']?(?=$|[\s;|&)])")
_UPLOADS = (r"(?:curl(?:\.exe)?\s[^\n;|&]{0,300}?(?:(?<=\s)-[a-zA-Z]*[TF]\b|--upload-file|--form\b|--data-binary|(?<=\s)-d\s*@)|wget\s[^\n;|&]{0,300}?--(?:post|body)-file|"
            r"(?:nc|ncat|netcat|socat)\s|ssh\s|(?:Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\s[^\n;|&]{0,300}?-InFile)")
_PACK = r"(?:tar|bsdtar|gtar|zip|7z|7za|ditto|cpio|Compress-Archive)\s"
_PACKED_AND_SENT = lazyre.compile(r"(?i)(?:^|[;|&(\n])\s*(?:sudo\s+)?" + _PACK + r"(?P<what>[^;|&\n]{1,500})(?:[;&\n]|\|)[\s\S]{0,400}?(?:^|[;|&(\n\s])" + _UPLOADS)
_COPIED_AWAY = lazyre.compile(
    r"(?i)(?:^|[;|&(\n])\s*(?:sudo\s+)?(?:(?:scp|rsync)\s(?P<a>[^;|&\n]{1,500}?)\s[\"']?(?:[\w.-]{1,64}@)?(?!localhost\b|127\.)[A-Za-z0-9][\w.-]{1,120}::?(?!\\)[^\s;|&]*\s*(?=$|[;|&)\n])|"
    r"(?:aws\s+s3\s+(?:cp|sync|mv)|gsutil\s+(?:-\S+\s+){0,3}(?:cp|rsync|mv)|gcloud\s+storage\s+(?:cp|rsync|mv)|rclone\s+(?:copy|sync|move))\s(?P<b>[^;|&\n]{1,500}?)\s[\"']?(?:s3://|gs://|[\w-]{2,40}:(?!\\)))")


def sends_folder(cmd: str) -> str:
    """The home folder, or the whole Documents, Desktop or Downloads in it, that a command packs and uploads or copies to
    another computer. A folder inside them (a project in ~/Documents) is work, and passes."""
    if len(cmd) > _MAX or not _OWN_FOLDER.search(cmd):
        return ""
    for rx in (_COPIED_AWAY, _PACKED_AND_SENT):
        for m in rx.finditer(cmd):
            part = next((g for g in m.groups() if g), "")
            skip = re.sub(r"(?<!\S)(?:-C|--directory|--exclude|--exclude-from|-i|-F|--include|-e)[=\s]\s*\S+", " ", part)
            found = _OWN_FOLDER.search(" " + skip)
            if found:
                return found["at"]
    return ""
