"""X11, keys read in a roundabout way (AUD-33): by a pattern (``cat ~/.ssh/id_*``), with their whole folder
(``tar czf - ~/.ssh``, ``grep -r . ~/.ssh``), from inside the folder (``cd ~/.ssh && cat id_rsa``) or through a list
(``find ~/.ssh -type f -exec cat {} +``, ``for f in ~/.ssh/*; do cat $f; done``).

A command is read word by word, following ``cd``, so that every path in it can be told from the home folder. Listing
names (``ls ~/.ssh/*``), using a key (``ssh -i``) and reading public keys or ~/.ssh/config stay free."""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from typing import Any

from . import lazyre
from . import private, wrappers

# A word of a command, with its quotes, or a sign between words. Possessive, so a long line costs one pass.
_TOKEN = lazyre.compile(r"""(?:\$'(?:[^'\\]|\\[\s\S])*+'|"(?:[^"\\]|\\.)*+"|'[^']*+'|\\[\s\S]|[^\s;&|()<>"'`\\])++|&&|\|\||[;&|()<>`\n"'\\]""")
_WIN_HOME = lazyre.compile(r"(?i)^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|%HOMEPATH%|\$env:USERPROFILE|\$env:HOME|[A-Z]:)\\")
_ANSI = lazyre.compile(r"\$'((?:[^'\\]|\\[\s\S])*+)'")
_GLOB = lazyre.compile(r"[*?\[]")
_ASSIGN = lazyre.compile(r"^([A-Za-z_]\w*)=(.*)$", re.S)
_VAR = lazyre.compile(r"^\$\{?([A-Za-z_]\w*)\}?$")

# Files that hold a key or a login, from the home folder. A pattern that matches one of them reads it.
_FILES = (
    ".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".ssh/id_dsa", ".ssh/id_ed25519_sk", ".ssh/identity",
    ".aws/credentials", ".config/gcloud/credentials.db", ".config/gcloud/access_tokens.db",
    ".config/gcloud/application_default_credentials.json", ".config/gcloud/legacy_credentials", ".netrc", "_netrc",
    ".docker/config.json", ".kube/config", ".npmrc", ".pypirc", ".git-credentials", ".config/gh/hosts.yml",
    ".claude/.credentials.json", ".codex/auth.json", ".azure/accesstokens.json", ".azure/msal_token_cache.json",
    ".azure/msal_token_cache.bin", ".terraform.d/credentials.tfrc.json", ".gnupg/private-keys-v1.d",
    ".gnupg/secring.gpg", ".password-store", "library/keychains", *private.MORE_LOGINS)
# Folders that hold little else: packing, copying or searching through one reads the keys in it
_FOLDERS = (".ssh", ".aws", ".gnupg", ".azure", ".kube", ".docker", ".config/gcloud", ".config/gh", ".password-store",
            "library/keychains")
_NOT_SECRET = ("config", "config.d", "known_hosts", "authorized_keys", "environment", "rc")  # in ~/.ssh
_WORTH_READING = lazyre.compile(r"(?i)\.(?:ssh|aws|gnupg|azure|kube|docker|config|netrc|npmrc|pypirc|git-cred|claude|codex|"
                            r"terraform|password-store|pgpass|my(?:login)?\.cnf|vault|s3cfg|boto|databricks|oci|cargo|gem|composer|"
                            r"kaggle|cache|huggingface|fly|railway|netlify|vercel|local|wrangler|supabase|snowflake|qwen)|vercel\.cli|\s-i?name\s|_netrc|keychains|(?:^|[\s/\\])\.[\w.-]{0,20}[*?\[{]|"
                            r"(?:\b(?:cd|pushd|chdir|set-location)\s+(?:-[-\w@]{0,12}\s+){0,3}|\s-[a-z]{0,8}C\s*|--directory[=\s]\s*|"
                            r"\btar\s+-?[a-z]{0,9}(?-i:C)[a-z]{0,9}\s[^\n;|&]{0,200}?\s)['\"]?"
                            r"(?:~|/Users/|/home/|/root|\$\{?HOME|\$env:|%USERPROFILE|[a-z]:)|"
                            r"(?:^|[\n;&|({]|\bdo|\bthen)\s{0,9}(?:cd|chdir)(?:\s{1,9}-[-LPe@]{1,4}){0,2}\s{0,9}(?:$|[\n;&|])")

_SEARCH = {"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"}
_SCRIPT_FIRST = _SEARCH | {"sed", "awk", "gawk", "mawk", "jq"}  # their first word is a pattern or a program
_COPY = {"cp", "scp", "rsync", "ditto", "copy-item", "install"}  # their last word is where it goes
_COPIERS = {"docker", "podman", "nerdctl", "kubectl", "oc", "rclone"}
_CODE = {"python", "node", "nodejs", "deno", "bun", "perl", "ruby", "php"}
_READERS = _SCRIPT_FIRST | _COPY | _CODE | {
    "cat", "less", "more", "head", "tail", "bat", "batcat", "nl", "tac", "xxd", "od", "hexdump", "base64", "base32",
    "strings", "get-content", "gc", "type", "pbcopy", "openssl", "tar", "bsdtar", "gtar", "zip", "7z", "7za", "gzip",
    "vi", "vim", "nvim", "nano", "emacs", "code", "open", "sort", "uniq", "cut", "paste", "rev", "fold", "diff",
    "comm", "dd", "iconv", "column", "compress-archive"}
_LISTERS = {"ls", "find", "fd", "echo", "printf", "get-childitem", "gci", "dir"}
_BEFORE = {"sudo", "doas", "env", "command", "exec", "nohup", "time", "nice", "do", "then", "else", "{", "!", "while",
           "until", "if", "builtin"}
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash", "fish", "rbash", "mksh", "yash", "tcsh", "csh", "nu", "xonsh", "elvish", "posh", "eval"}
# on another computer or in a container, where the home folder is not this one; or a program that only looks a name up
_ELSEWHERE = _COPIERS | {"ssh", "sshpass", "lxc", "multipass", "vagrant", "heroku", "fly", "flyctl", "limactl", "orb", "which", "whereis", "man",
                         "tldr", "brew", "apt", "apt-get", "dnf", "yum", "pacman", "apk", "snap", "pip", "git", "gh", "return", "exit"}
_RUN_LATER = (_READERS - {"type", "open", "code", "more", "install", "sort", "column", "paste", "cut", "fold", "diff"}) | _SHELLS
_MAX_DEPTH = 3


def _plain(word: str) -> str:
    """The word as the shell passes it on: quotes and escapes off, a Windows path with forward slashes."""
    if _WIN_HOME.match(word.lstrip("\"'")):
        return word.replace('"', "").replace("'", "").replace("\\", "/")
    out, i, n = [], 0, len(word)
    while i < n:
        c = word[i]
        if c == "$" and word[i + 1:i + 2] == "'" and (m := _ANSI.match(word, i)):
            out.append(wrappers.ansi(m.group(1)))
            i = m.end()
        elif c == "$" and word[i + 1:i + 2] == '"':
            i += 1
        elif c == "'":
            j = word.find("'", i + 1)
            j = n if j < 0 else j
            out.append(word[i + 1:j])
            i = j + 1
        elif c == '"':
            i += 1
            while i < n and word[i] != '"':
                if word[i] == "\\" and i + 1 < n and word[i + 1] in '"\\$`':
                    i += 1
                out.append(word[i])
                i += 1
            i += 1
        elif c == "\\" and i + 1 < n:
            out.append(word[i + 1])
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def from_home(path: str, cwd: str | None = None) -> str | None:
    """``path`` counted from the home folder, lower case, `.` and `..` taken out ("" is the home folder itself), or
    None when it is somewhere else. ``cwd`` is the folder a relative path starts in, counted the same way."""
    if len(path) > 2000:
        return None
    p = private.one_slash(path)
    m = private.HOME_FORMS.match(p)
    if m and (len(p) == m.end() or p[m.end()] == "/"):
        rest = p[m.end():]
    elif cwd is None or p.startswith(("/", "~", "$", "%")) or re.match(r"[A-Za-z]:", p):
        return None
    else:
        rest = f"{cwd}/{p}"
    out: list[str] = []
    for part in rest.split("/"):
        if part == "..":
            if not out:
                return None
            out.pop()
        elif part and part != ".":
            out.append(part)
    return "/".join(out).lower()


def _braces(path: str) -> list[str]:
    """`{a,b}` written out, at most 64 ways; past that each group counts as `*`."""
    todo, out = [path], []
    while todo:
        p = todo.pop()
        m = next((g for g in re.finditer(r"\{([^{}]*)\}", p) if "," in g.group(1)), None)
        if not m:
            out.append(p)
        elif len(todo) + len(out) > 64:
            return [re.sub(r"\{[^{}]*\}", "*", path)]
        else:
            todo += [p[:m.start()] + x + p[m.end():] for x in m.group(1).split(",")[:65]]
    return out


def _matches(pattern: list[str], name: list[str]) -> bool:
    """A path pattern against a path, folder by folder, as the shell does it: `*` leaves names with a dot alone."""
    return len(pattern) == len(name) and all(
        a == b or (b[0] != "." or a[:1] == ".") and _GLOB.search(a) is not None and fnmatchcase(b, a)
        for a, b in zip(pattern, name, strict=True))


def _ssh_secret(name: str) -> bool:
    """A name or a pattern in ~/.ssh that is, or can be, a private key."""
    if name.endswith(".pub"):
        return False
    start = _GLOB.split(name, maxsplit=1)[0]
    if start == name:
        return not any(name == n or n in ("known_hosts", "authorized_keys") and name.startswith(n) for n in _NOT_SECRET)
    return not (len(start) >= 3 and any(n.startswith(start) or start.startswith(n) for n in _NOT_SECRET))


def secret(rel: str | None, whole: bool = False) -> bool:
    """A path counted from the home folder names a key or a saved login; with ``whole``, also a folder of them."""
    if not rel:
        return False
    for path in _braces(rel):
        parts = [x for x in path.split("/") if x]
        if len(parts) >= 2 and _matches(parts[:1], [".ssh"]):
            if _ssh_secret(parts[1]):
                return True
            continue
        if any(_matches(parts[:f.count("/") + 1], f.split("/")) for f in _FILES):
            return True
        if whole and any(_matches(parts, f.split("/")) for f in _FOLDERS):
            return True
    return False


def _found_by_name(root: str, name: str) -> bool:
    """`find ROOT -name NAME` in the home folder can come upon a key."""
    if root.split("/")[0] == ".ssh":
        return _ssh_secret(name)
    return any((not root or f.startswith(root + "/")) and fnmatchcase(f.rsplit("/", 1)[-1], name) for f in _FILES)


def _short_flags(words: list[str]) -> str:
    """All one-letter options of a command together: `-rn -i` gives "rni"."""
    return "".join(w[1:] for w in words if w[:1] == "-" and w[1:2] != "-")


class _Walk:
    def __init__(self, cwd: str | None, allow: Any, depth: int = 0) -> None:
        self.cwd, self.allow, self.depth = cwd, allow, depth
        self.held: dict[str, str] = {}  # variables that hold a key's path: `for f in ~/.ssh/*`
        self.listed: str | None = None  # what the command before the pipe listed

    def hit(self, word: str, whole: bool = False) -> str | None:
        """The path when ``word`` names a key the person did not allow, else None."""
        m = _VAR.match(word)
        if m and m.group(1) in self.held:
            return self.held[m.group(1)]
        return self.kept(from_home(word, self.cwd), whole)

    def kept(self, rel: str | None, whole: bool) -> str | None:
        """The path when it names a key, or a private place reached from the folder it stands in (`cd ~ && cp -r
        Pictures /tmp`; one written out is seen by private.find), and the person did not allow it."""
        if not (secret(rel, whole) or rel and self.cwd is not None and private.place(f"~/{rel}")):
            return None
        return None if private.allowed(f"~/{rel}", self.allow) else f"~/{rel}"

    def command(self, words: list[str], piped: bool) -> str | None:
        """What one command reads, or None. It also follows `cd` and notes what a list or a variable holds."""
        listed, self.listed = (self.listed if piped else None), None
        i = 0
        while i < len(words):
            m = _ASSIGN.match(words[i])
            if m:
                got = self.hit(m.group(2))
                self.held.pop(m.group(1), None)
                if got:
                    self.held[m.group(1)] = got
            elif words[i].lower() not in _BEFORE and not (i and words[i][:1] == "-"):
                break
            i += 1
        words = words[i:]
        if not words:
            return None
        prog = re.sub(r"\.exe$", "", words[0].rsplit("/", 1)[-1].lower())
        prog = re.sub(r"[\d.]+$", "", prog) if prog.startswith("python") else prog
        args = words[1:]
        if prog in _COPIERS and args[:1] and args[0].lower() in ("cp", "copy", "copyto", "sync", "move"):
            prog, args = "rsync", args[1:]  # `docker cp`, `kubectl cp`, `rclone copy`: folders go whole
        # `head -n 5`, `cut -d ,`: a number or a sign is an option's value, not a file
        plain = [a for a in args if a[:1] != "-" and (len(a) > 1 or a in ".~*") and not a.isdigit()]
        if prog in ("cd", "pushd", "chdir", "set-location"):
            self.cwd = from_home(plain[0], self.cwd) if plain else (None if "-" in args else "")
        elif prog == "popd":
            self.cwd = None
        elif prog == "for" and "in" in args[1:2]:
            got = next((g for g in map(self.hit, args[2:]) if g), None)
            self.held.pop(args[0], None)
            if got:
                self.held[args[0]] = got
        elif prog == "read" and args:
            self.held.pop(args[-1], None)
            if listed:
                self.held[args[-1]] = listed
        elif prog == "xargs":
            return listed if any(a.rsplit("/", 1)[-1].lower() in _READERS for a in plain) else None
        elif prog in _SHELLS and self.depth < _MAX_DEPTH:
            at = next((n for n, a in enumerate(args) if re.match(r"-\w*c\w*$", a)), len(args))
            given = [a for a in args[at + 1:] if not re.match(r"--$|-[a-zA-Z]+$", a)]
            code = " ".join(a for a in args if a != "--") if prog == "eval" else given[0] if given else ""
            return _Walk(self.cwd, self.allow, self.depth + 1).run(code)
        elif prog in _LISTERS:
            return self.lists(prog, args, plain)
        elif prog in _READERS:
            return self.reads(prog, args, plain, piped) or (listed if prog in ("get-content", "gc") else None)
        elif prog not in _ELSEWHERE:  # `timeout .5 cat x`, `firejail --quiet cat x`: some program that runs the one after it
            for n, a in enumerate(args[:12]):
                if a.rsplit("/", 1)[-1].lower() in _RUN_LATER:
                    self.listed = listed
                    return self.command(args[n:], piped)
        return None

    def lists(self, prog: str, args: list[str], plain: list[str]) -> str | None:
        got = None
        if prog == "find":
            names = [args[n + 1].lower() for n, a in enumerate(args[:-1]) if a in ("-name", "-iname")]
            for a in args:
                if a[:1] in ("-", "(", "!"):
                    break
                root = from_home(a, self.cwd)
                if root is None or private.allowed(f"~/{root}", self.allow):
                    continue
                if any(_found_by_name(root, n) for n in names) if names else secret(root, True):
                    got = f"~/{root}" if root else "~"
                    break
            run = next((args[n + 1] for n, a in enumerate(args[:-1]) if a in ("-exec", "-execdir", "-ok")), "")
            if got and run.rsplit("/", 1)[-1].lower() in _READERS | {"sh", "bash", "zsh"}:
                return got
        else:
            here = ["."] if prog not in ("echo", "printf") and not plain else []
            got = next((g for g in (self.hit(a, True) for a in plain + here) if g), None)
        self.listed = got
        return None

    def reads(self, prog: str, args: list[str], plain: list[str], piped: bool) -> str | None:
        short = _short_flags(args)
        whole = prog in ("rsync", "rg", "ag", "ack", "ditto", "7z", "7za", "compress-archive")
        if prog in _SEARCH:
            whole = whole or "r" in short or "R" in short or "--recursive" in args or "--dereference-recursive" in args
            if any(c in short for c in "lLcq") or any(a.startswith(("--files", "--count", "--quiet")) for a in args):
                return None  # names or a count, not what is in them
            if whole and len(plain) == 1 and not piped:  # no folder named: the one it stands in
                plain = [*plain, "."]
        elif prog in ("cp", "scp", "zip"):
            whole = any(c in short for c in "rRa") or bool({"--recursive", "--archive", "--recurse-paths"} & set(args))
        elif prog == "copy-item":
            whole = any(a.lower().startswith("-r") for a in args)
        elif prog in ("tar", "bsdtar", "gtar"):
            # the letters before one that takes a value: -xf archive.tar, or -xfarchive.tar, packs nothing
            letters = "".join(re.sub(r"[fCTXbIHKNgV].*", "", a[1:] if a[:1] == "-" else a, flags=re.S)
                              for n, a in enumerate(args) if a[:2] != "--" and (a[:1] == "-" or n == 0))
            if not set(letters) & set("cru") and not {"--create", "--append", "--update", "--concatenate", "--catenate"} & set(args):
                return None  # it unpacks or lists an archive
            return self.packs(args)
        if prog in _CODE:
            for n, a in enumerate(args[:-1]):
                if re.match(r"-\w*[ce]$|--(?:eval|print)$", a):  # the texts in a program given on the line
                    plain = re.findall(r"['\"]([^'\"\n]{1,300})['\"]", args[n + 1])
                    break
            plain = [a for a in plain if "/" in a or a[:1] == "$"]  # other words are its own arguments
        elif prog in _COPY and len(plain) > 1:
            plain = plain[:-1]
        elif prog in _SCRIPT_FIRST:
            given = {args[n + 1] for n, a in enumerate(args[:-1])
                     if re.match(r"-[a-zA-Z]*[ef]$|--(?:regexp|file|expression|from-file)$", a)}
            named = given or any(a.startswith(("--regexp=", "--expression=", "--file=")) for a in args)
            plain = [a for a in plain if a not in given] if named else plain[1:]
        elif prog == "dd":
            plain = [a[3:] for a in plain if a.startswith("if=")]
        elif prog == "openssl":
            plain = [args[n + 1] for n, a in enumerate(args[:-1]) if a in ("-in", "-inkey", "-key")]
        elif prog in ("zip", "7z", "7za"):
            plain = plain[1:]  # the archive it makes comes first
        return next((g for g in (self.hit(a, whole) for a in plain) if g), None)

    def packs(self, args: list[str]) -> str | None:
        """`tar`, which changes folder on the way: `tar czf - -C ~ .ssh`, `tar -C ~ -czf out.tgz .ssh`."""
        start, takes = self.cwd, ""  # the letters of the options whose values come next
        try:
            for n, a in enumerate(args):
                letters = re.match(r"-?([A-Za-z]+)$" if n == 0 else r"-([A-Za-z]+)$", a)
                if takes:
                    if takes[0] == "C":
                        self.cwd = from_home(a, self.cwd)
                    takes = takes[1:]
                elif a.startswith("--directory="):
                    self.cwd = from_home(a.removeprefix("--directory="), self.cwd)
                elif a in ("--directory", "--cd"):
                    takes = "C"
                elif a in ("--file", "--exclude", "--exclude-from", "--files-from", "--transform"):
                    takes = "f"
                elif letters and a != "-C":
                    takes = "".join(c for c in letters.group(1) if c in "CfTXbIsK")
                elif a.startswith("-C"):  # `-C ~`, `-C~/x`
                    self.cwd, takes = (from_home(a[2:], self.cwd), "") if a[2:] else (self.cwd, "C")
                elif a[:1] != "-":
                    got = self.kept(from_home(a, self.cwd), True)
                    if got:
                        return got
        finally:
            self.cwd = start
        return None

    def run(self, cmd: str) -> str | None:
        words: list[str] = []
        outer: list[str | None] = []  # the folder to come back to after `( ... )`
        piped = comment = False
        took = ""  # "<" or ">" just before this word
        for m in _TOKEN.finditer(cmd + "\n"):
            tok = m.group(0)
            if comment and tok != "\n":
                continue
            comment = False
            if tok in ("<", ">"):
                took = took + tok if m.start() and cmd[m.start() - 1] == tok else tok
                continue
            if tok not in ("&&", "||", ";", "&", "|", "(", ")", "`", "\n"):
                if tok[0] == "#" and not took:
                    comment = True
                    continue
                word, sign, took = _plain(tok), took, ""
                if sign == "<":
                    got = self.hit(word)
                    if got:
                        return got
                elif not sign:
                    words.append(word)
                continue
            took = ""
            got = self.command(words, piped)
            if got:
                return got
            if words or tok == "|":
                piped = tok == "|"
            words = []
            if tok == "(":
                outer.append(self.cwd)
            elif tok == ")" and outer:
                self.cwd = outer.pop()
        return None


def read_by(cmd: str, args: Any = None, allow: Any = None) -> str | None:
    """The key or folder of keys a shell command reads, or None. ``args`` may name the folder it runs in."""
    cwd = None
    if isinstance(args, dict):
        at = next((args[k] for k in ("workdir", "cwd", "working_directory") if isinstance(args.get(k), str)), None)
        cwd = from_home(at) if at else None
    if cwd is None and not _WORTH_READING.search(cmd):
        return None
    return _Walk(cwd, allow).run(cmd)
