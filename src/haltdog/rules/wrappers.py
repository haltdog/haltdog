"""What a command really runs, once the words around it are taken off (AUD-36, AUD-37).

``timeout 30 cat ~/.ssh/id_rsa`` and ``bash -lc 'cat ~/.ssh/id_rsa'`` read the key as surely as ``cat`` does, and a rule
that looks at where a command starts must see ``cat`` there. ``bare`` takes off words that change nothing about what is
done (``timeout``, ``nice``, ``uv run``, ``sudo``'s user...), opens each ``bash -c '...'`` and gives what stands in
``( )``, ``{ }``, a loop or an ``if`` a line of its own. ``inside`` gives the texts that are run from somewhere else in
the command: ``$( )``, ``su -c '...'``, ``tmux send-keys '...'``, ``python3 -c 'os.system("...")'``. Words that do matter
(``sudo`` itself, ``env -u ANTHROPIC_BASE_URL``, ``ssh host``, ``docker run``) stay."""

from __future__ import annotations

import re
from bisect import bisect_right
from itertools import islice

from . import lazyre

_B = r"[^\S\n]"  # a blank on the same line
_AT = (r"(?P<at>^|[;|&(\n{`]|(?<![\w./-])(?:then|do|else|if|elif|while|until|sudo|doas|env(?:" + _B + r"+[A-Za-z_]\w*=[^\s'\"`$();|&<>]*){0,20}|!)(?=" + _B
       + r"))(?P<gap>" + _B + r"*)")
_V = r"(?:'[^'\n]{0,200}'|\"[^\"\n]{0,200}\"|[^\s'\";|&]+)"  # what an option is given
# a time or a count as GNU tools read it: 5, .5, +5, 1e3, 0x10, inf, "5s", ${T:-5}, $((5*60))
_NUM = (r"(?:\$\(\([^()\n]{1,60}\)\)|[\"']?(?:\+?(?:0x[\da-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|inf(?:inity)?)[smhd]?"
        r"|\$\{?\w+(?::?[-=][^{}\s]{0,40})?\}?)[\"']?)(?=\s)")
_WORDS = (
    # GNU tools take a long option by its beginning: --kill 5 is --kill-after 5
    r"g?timeout(?:" + _B + r"+(?:-[fpv]*[ks]" + _B + r"*" + _V + r"|--(?:k[a-z-]*|s[a-z]*)(?:=|" + _B + r"+)" + _V + r"|"
    r"-[fpv]+|--(?:f|p|v)[a-z-]*)){0,8}(?:" + _B + r"+--)?" + _B + r"+" + _NUM,
    r"g?nice(?:" + _B + r"+(?:-n" + _B + r"*[\"']?[-+]?\d+[\"']?|--a[a-z]*(?:=|" + _B + r"+)[\"']?[-+]?\d+[\"']?|--?\+?\d+)){0,8}",
    r"ionice(?:" + _B + r"+(?:-t?[cn]" + _B + r"*[\"']?\w+[\"']?|-t|--ignore|--class(?:data)?(?:=|" + _B + r"+)[\"']?\w+[\"']?)){0,8}",
    r"g?stdbuf(?:" + _B + r"+(?:-[ioe]" + _B + r"*[\"']?\w+[\"']?|--(?:i|o|e)[a-z]*(?:=|" + _B + r"+)[\"']?\w+[\"']?)){1,8}",
    r"(?:nohup|unbuffer(?:" + _B + r"+-p)?|builtin|coproc|noglob|nocorrect|chronic|torsocks|torify|linux(?:32|64)|rlwrap|"
    r"eval(?:" + _B + r"+--)?(?=\s+[\w./~][^\s\\'\"]*(?:\s|$)))",
    r"setsid(?:" + _B + r"+(?:-[cfw]+|--(?:ctty|fork|wait))){0,8}",
    r"caffeinate(?:" + _B + r"+(?:-[dimsu]*[tw]" + _B + r"*\d+|-[dimsu]+)){0,8}",
    r"(?:command|exec)(?:" + _B + r"+(?:-[cl]*a" + _B + r"*" + _V + r"|-[clp]+)){0,8}",  # not `command -v node`, which only looks
    r"time(?:" + _B + r"+(?:-[plavh]+|-[fo]" + _B + r"+(?:'[^'\n]{0,200}'|\"[^\"\n]{0,200}\"|[^\s'\"]+))){0,8}",
    r"xvfb-run(?:" + _B + r"+(?:-[nsef]" + _B + r"*" + _V + r"|-[al]|--[a-z-]+(?:=" + _V + r")?)){0,8}",
    r"arch" + _B + r"+-(?:arm64e?|x86_64)",
    r"(?:setarch|linux32)(?:" + _B + r"+(?:x86_64|i[36]86|aarch64|-[a-zA-Z0-9]+|--[a-z0-9-]+)){1,8}",
    r"taskset(?:" + _B + r"+(?:-a?c|--cpu-list|--all-tasks|-a))*" + _B + r"+[\da-fx,-]+",
    r"flock(?:" + _B + r"+(?:-[wE]" + _B + r"*[\d.]+|--(?:t|w|c)[a-z-]*(?:=|" + _B + r"+)[\d.]+|-[nxseouF]+|--(?:n|s|e|u|o|v)[a-z-]*)){0,8}" + _B
    + r"+(?!-)" + _V + r"(?!" + _B + r"+-c)",
    r"numactl(?:" + _B + r"+(?:-[NmCilpP]" + _B + r"+[\w,-]+|--[a-z]+(?:=[\w,-]+)?)){0,8}",
    r"(?:proxychains4?|firejail)(?:" + _B + r"+(?:-q|-f" + _B + r"+" + _V + r"|--[a-z][\w.-]*(?:=" + _V + r")?)){0,8}",
    r"faketime(?:" + _B + r"+-[fm])*" + _B + r"+" + _V,
    r"valgrind(?:" + _B + r"+-[\w=.-]+){0,8}",
    r"perf" + _B + r"+(?:stat|record|trace)(?:" + _B + r"+(?:-[eopF]" + _B + r"+" + _V + r"|-[\w=.-]+)){0,8}",
    r"nsenter(?:" + _B + r"+(?:-[tSG]" + _B + r"+\d+|-[a-zA-Z]+|--[a-z]+(?:=\S+)?)){0,8}",
    r"setpriv(?:" + _B + r"+--[a-z-]+(?:=\S+)?){0,8}",
    r"chpst(?:" + _B + r"+-[ue/bnmdopfcr]" + _B + r"+" + _V + r"){0,8}",
    r"script" + _B + r"+-q" + _B + r"+/dev/null",
    r"(?:bundle|pnpm|yarn|volta|asdf|rbenv|pyenv|nodenv)" + _B + r"+(?:exec|run|dlx)",
    r"(?:npx" + _B + r"+(?:-y" + _B + r"+)?)?(?:cross-env(?:-shell)?(?:" + _B + r"+[A-Za-z_]\w*=" + _V + r"){1,20}|dotenv(?:-cli)?(?="
    + _B + r"+--" + _B + r"))",
    r"(?:aws-vault|chamber|envchain)" + _B + r"+exec" + _B + r"+[\w./-]+(?=" + _B + r"+--" + _B + r")",
    r"(?:strace|ltrace)(?:" + _B + r"+(?:-[a-zA-Z]*[eopsuPSO]" + _B + r"+[^\s;|&]+|-[a-zA-Z]+(?:=\S+)?|--[a-z-]+(?:=\S+)?)){0,8}",
    r"chrt(?:" + _B + r"+(?:-[a-z]|--[a-z]+)){0,4}" + _B + r"+\d+",
    r"(?:systemd-run|systemd-inhibit|unshare|prlimit|dbus-run-session|pkexec)(?:" + _B + r"+(?:-[pEu]" + _B
    + r"+[^\s;|&]+|--(?:what|who|why|mode|unit|uid|gid)" + _B + r"+(?:'[^'\n]*+'|\"[^\"\n]*+\"|[^\s;|&'\"]+)|"
    r"(?!--on-|--timer)--?[a-zA-Z][\w-]*(?:=[^\s;|&]+)?)){0,12}+(?!" + _B + r"+--?[a-z])",  # one that runs later stays
    r"runuser(?:" + _B + r"+(?:-u" + _B + r"*|--user(?:=|" + _B + r"+))[\w.-]+)",
    r"(?:busybox|toybox)",
    r"uv" + _B + r"+run(?:" + _B + r"+(?:--(?:with|python|env-file|project|directory|extra|group)(?:=|" + _B + r"+)[^\s;|&]+|-p" + _B
    + r"+\S+|--(?:frozen|locked|no-sync|no-project|isolated|quiet|all-extras|no-dev)|-q)){0,8}",
    r"(?:poetry|pipenv|pdm|hatch|rye|pixi)" + _B + r"+run",
    r"direnv" + _B + r"+exec" + _B + r"+[^\s;|&]+",
    r"(?:mise|rtx)" + _B + r"+(?:exec|x)(?:" + _B + r"+[\w./-]+@[\w.-]+){0,6}",
    r"(?:conda|mamba|micromamba)" + _B + r"+run(?:" + _B + r"+(?:-[np]" + _B + r"+[^\s;|&]+|--[a-z-]+)){0,6}",
    r"(?:op|doppler|dotenvx|infisical)" + _B + r"+run(?:" + _B + r"+(?:--?[a-z][\w-]*=[^\s;|&]+|-[a-z]" + _B + r"+[^\s;|&]+)){0,6}(?="
    + _B + r"+--" + _B + r")",
    r"dotenv(?:" + _B + r"+-[ef]" + _B + r"+[^\s;|&]+){0,6}(?=" + _B + r"+--" + _B + r")",
    r"screen(?:" + _B + r"+-(?=[a-zA-Z]*d)[a-zA-Z]+)(?:" + _B + r"+-S)?" + _B + r"+[\w.-]+",
    r"wsl(?:\.exe)?(?:" + _B + r"+(?:-[du]" + _B + r"+[\w.-]+|--cd" + _B + r"+[^\s;|&]+|-e|--exec)){0,6}",
    r"watch(?:" + _B + r"+(?:-n" + _B + r"*[\d.]+|--interval(?:=|" + _B + r"+)[\d.]+|-[dtbegcx]+|--[a-z]+)){0,8}(?!" + _B + r"+['\"])",
)
_WRAPPER = lazyre.compile(_AT + r"(?:/[\w./-]{0,60}/|\\)?(?:" + "|".join(f"(?:{w})" for w in _WORDS) + r")(?:" + _B + r"+--)?" + _B
                      + r"+(?=[^\s;|&)<>-])")
# whose rights it runs with and how it asks, not what it does; `sudo -i` and `-s` open a shell and stay
_SUDO = lazyre.compile(r"(?<![\w./-])(?:sudo|doas)(?:" + _B + r"+(?:-[EnHSkPAbi]*[ughpCUDTRrt]" + _B + r"*" + _V + r"|-[EnHSkPAb]+|"
                   r"--(?:user|group|host|prompt|chdir|chroot|close-from|command-timeout|role|type|other-user)(?:=|" + _B + r"+)" + _V
                   + r"|--(?:non-interactive|set-home|stdin|background|askpass|reset-timestamp|preserve-groups|"
                   r"preserve-env(?:=\S+)?)|--)){1,8}+" + _B + r"+(?=[^\s;|&)<>-])")
_SUDO_S = lazyre.compile(r"(?<![\w./-])(?:sudo|doas)" + _B + r"+(?:-s|--shell)" + _B + r"+(?=[^\s;|&)<>-])")  # `sudo -s cmd` runs it
# `env -i`, `env -u NAME`: not the names that take an agent away from Haltdog, which a rule looks for
_ENV_LESS = lazyre.compile(_AT + r"(?:/usr/bin/)?env(?:" + _B + r"+(?:-i|-|--ignore-environment|-v|--debug|--(?:ignore|default|block)-signal(?:=\w+)?|"
                       r"(?:-u" + _B + r"*|--unset(?:=|" + _B + r"+))"
                       r"(?!\w*(?i:_URL|PROXY|HALTDOG|_BASE|_HOST))\w+)(?=" + _B + r")){0,20}+" + _B + r"+(?=[\w./~\\\"'$])")
_ENV = lazyre.compile(_AT + r"(?:/usr/bin/)?env" + _B + r"+(?=[A-Za-z_]\w*=)")  # `env A=1 cmd` is `A=1 cmd`
_ENV_IN = lazyre.compile(_AT + r"(?:/usr/bin/)?env" + _B + r"+(?:-C" + _B + r"*|--chdir(?:=|" + _B + r"+))(?P<dir>[^\s;|&]+)" + _B
                     + r"+(?=[^\s;|&)<>-])")
_MAYBE = lazyre.compile(r"\b(?:coproc|noglob|nocorrect|chronic|torsocks|torify|linux32|linux64|rlwrap|setarch|numactl|proxychains4?|firejail|"
                    r"faketime|valgrind|perf|nsenter|setpriv|chpst|script|bundle|pnpm|yarn|volta|asdf|rbenv|pyenv|nodenv|npx|cross-env|"
                    r"g?timeout|g?nice|ionice|g?stdbuf|nohup|unbuffer|builtin|setsid|caffeinate|command|exec|time|"
                    r"xvfb-run|arch|taskset|flock|watch|sudo|doas|env|eval|[sl]trace|chrt|systemd-\w+|unshare|prlimit|"
                    r"dbus-run-session|pkexec|runuser|busybox|toybox|uv|run|exec|x|dotenv|screen|wsl)\b")
_SHELLS = r"(?:ba|z|da|k|a|fi|rba|mk|pdk|ya|po|t?c|xon|elvi)?sh(?:\.exe)?|nu"
# the options up to and with `-c`, and those that may still follow it: `-euo pipefail -c`, `+e -c --`, `--rcfile x -lc -e`
_DASH_C = (r"(?:[^\S\n]+(?:[-+][a-zA-Z]*[oO][^\S\n]+\w+|--(?:rcfile|init-file)[=\s][^\s;|&]+|[-+][a-zA-Z]+|--[a-z-]+)){0,8}?"
           r"[^\S\n]+-[a-bd-zA-Z]*c[a-zA-Z]*(?:[^\S\n]+(?:--|-[a-zA-Z]+)){0,4}")
_WORD_NEXT = r"[^\S\n]+(?=\$?['\"]|[^\s'\"\\;|&()<>`]{0,200}[\\'\"])"  # one word that says more than itself
_SHELL = lazyre.compile(r"(?P<at>^|[;|&(\n{`]|\b(?:then|do|else|if|elif|while|until|sudo|!)(?=\s)|(?<=\s)!(?=\s))(?P<gap>[^\S\n]*)"
                    r"(?:[A-Za-z_]\w*=[^\s'\"`$();|&<>]*[^\S\n]+){0,6}"
                    r"(?:(?:(?:\\|(?P<nq>['\"]))?(?:/[\w./-]{0,60}/)?(?:" + _SHELLS + r")(?(nq)(?P=nq))|\"?\$\{?(?:SHELL|BASH)(?::?-[^{}\s]{0,60})?\}?\"?)"
                    + _DASH_C + r"|eval(?:[^\S\n]+--)?)" + _WORD_NEXT)
# a shell started by a program that runs the command it is given (`chroot / sh -c '...'`), whatever that program is
_SHELL_LATER = lazyre.compile(r"(?<=[^\S\n])(?:\\|(?P<nq>['\"]))?(?:/[\w./-]{0,60}/)?(?:" + _SHELLS + r")(?(nq)(?P=nq))" + _DASH_C + _WORD_NEXT)
_ELSEWHERE = lazyre.compile(r"(?i)\b(?:docker|podman|nerdctl|kubectl|oc|lxc|ssh(?!-agent)|sshpass|multipass|vagrant|heroku|flyctl|fly|orb|limactl|colima|"
                        r"echo|printf|grep|rg|man|git|gh)\b")  # in a container, on another computer, or only said
# one word with quotes in it, which may be several quoted parts in a row: 'print('"'"'x'"'"')'
_ANY_SHELL = lazyre.compile(r"sh|eval|SHELL|BASH|\bnu\s")
_QUOTED = lazyre.compile(r"(?:\$'(?:[^'\\]|\\[\s\S])*+'|\$(?=\")|'[^']*+'|\"(?:[^\"\\]|\\[\s\S])*+\"|\\[\s\S]|[^\s'\"\\;|&()<>`])++")
_PART = lazyre.compile(r"\$'((?:[^'\\]|\\[\s\S])*+)'|\$(?=\")|'([^']*+)'|\"((?:[^\"\\]|\\[\s\S])*+)\"|\\([\s\S])|([^'\"\\]++)")
_JOINED = lazyre.compile(r"[^\S\n]*\\\r?\n[^\S\n]*")  # a line that ends in a backslash goes on in the next
# one step through a command: what is quoted, a comment, the text of a <<HERE document, or one sign
_STEP = lazyre.compile(r"'[^']*+'|\"(?:[^\"\\]|\\[\s\S])*+\"|\\[\s\S]|(?<![^\s;|&()])#[^\n]*+|"
                   r"<<-?[^\S\n]*(?P<q>['\"]?)(?P<end>\w+)(?P=q)(?P<rest>[^\n]*+)(?P<body>[\s\S]*?\n[^\S\n]*(?P=end)(?=\s|$)|[\s\S]*+)|"
                   r"[<>$=]\(|\(\(|[(){}]|\|\|?|&&?|;|\n|[A-Za-z0-9_./~-]++|\s|.")
_OPENS = {"then", "do", "else", "{", "("}
_STARTS = _OPENS | {"", ";", "\n", "&&", "||", "&", "|", "!", "if", "elif", "while", "until", "fi", "done", "}", ")", "time"}
_RUNS_NEXT = lazyre.compile(r"[^\S\n]+(?!(?:read|true|false|test|sleep|let)\b|[\[!:(])")  # `until cmd; do`: not a mere test
_GROUP = lazyre.compile(r"(?:^|[;|&\n({]|\b(?:then|do|else))[^\S\n]*[({]|\b(?:then|do|else|if|while|until)\b|\)[^\S\n]*\{")
_PIPED = lazyre.compile(r"(?:\s*\d?>&\d)*[^\S\n]*(?:\|(?!\|)|>\()")
_LATER = lazyre.compile(r"\$\(|`|\$[@*\d{]")  # what it runs is put together by the shell: keep the words around it too
_NOTHING_MORE = lazyre.compile(r"(?:\s|\d?>&\d|\d?>+[^\S\n]*/dev/null)*;?\s*\Z")
_MAX = 310_000


_ESCAPE = lazyre.compile(r"\\(?:x([\da-fA-F]{1,2})|u([\da-fA-F]{1,4})|U([\da-fA-F]{1,8})|([0-7]{1,3})|([\s\S]))")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}


def ansi(text: str) -> str:
    """What stands in ``$'...'``: ``\\x72\\x6d`` is ``rm``."""
    def one(m: re.Match[str]) -> str:
        x, u, long, octal, sign = m.groups()
        if sign is not None:
            return _ESCAPES.get(sign, sign)
        n = int(octal, 8) & 255 if octal else int(x or u or long, 16)
        return chr(n) if n < 0x110000 else ""
    return _ESCAPE.sub(one, text)


def _text(word: str) -> str:
    """The word as the shell hands it on: quotes off."""
    out = []
    for m in _PART.finditer(word):
        dollar, one, two, escaped, plain = m.groups()
        out.append(ansi(dollar) if dollar is not None else one if one is not None else re.sub(r"\\([\"\\$`])", r"\1", two) if two is not None else escaped or plain or "")
    return "".join(out)


def _strip(cmd: str) -> str:
    if not _MAYBE.search(cmd):
        return cmd
    for _ in range(6):  # `sudo -u bob timeout 5 nice -n 5 cat x`
        new = _SUDO.sub("sudo ", _SUDO_S.sub("sudo ", cmd))
        new = _ENV_LESS.sub(r"\g<at>\g<gap>", new)
        new = _ENV_IN.sub(r"\g<at>\g<gap>cd \g<dir> && ", new)
        new = _WRAPPER.sub(r"\g<at>\g<gap>", new)
        new = _ENV.sub(r"\g<at>\g<gap>", new)
        if new == cmd:
            break
        cmd = new
    return cmd


def _open(cmd: str) -> str:
    """What stands in ``( )``, ``{ }``, a loop or an ``if`` on lines of its own, which means the same to the shell and
    lets a rule see where a command starts and ends. Not when it is part of a pipe, which has to be read as one."""
    if not _GROUP.search(cmd):
        return cmd
    out: list[str] = []
    before, stack = "", []  # the last word or sign; for each open ( or {: where it stands in `out`, or -1
    for m in _STEP.finditer(cmd):
        t = m.group(0)
        if t.isspace() and t != "\n":
            out.append(t)
            continue
        start = before in _STARTS
        if t in ("then", "do", "else") and start or t in ("if", "elif", "while", "until") and start and _RUNS_NEXT.match(cmd, m.end()):
            out.append(t + "\n")
        elif t == "(" and (start or before.endswith("()")) or t == "{" and (start or before == ")") and cmd[m.end():m.end() + 1].isspace():
            stack.append(len(out) if before != "|" else -1)
            out.append(t)
        elif t == ")" and before == "(" and out[-1] == "(":  # `name()`
            stack and stack.pop()
            out.append(t)
        elif t in ("(", "((", "$(", "<(", ">(", "=("):
            stack += [-1] * t.count("(")
            out.append(t)
        elif t == ")" or t == "}" and start:
            at = stack.pop() if stack else -1
            if at >= 0 and not _PIPED.match(cmd, m.end()):
                out[at] += "\n"
                t = "\n" + t
            out.append(t)
        else:
            out.append(t)
        before = m.group(0)
    return "".join(out)


def bare(cmd: str) -> str:
    """The command without the words around it that change nothing about what it does, and with each `bash -c '...'`
    written out: the whole command as its text, a part of one on lines of its own, or as `( text )` in a pipe."""
    if len(cmd) > _MAX:
        return cmd
    if "\\\n" in cmd or "\\\r\n" in cmd:
        cmd = _JOINED.sub(" ", cmd)
    for _ in range(4):
        cmd = _strip(cmd)
        out, done = [], 0
        for m in _SHELL.finditer(cmd) if _ANY_SHELL.search(cmd) else ():
            q = _QUOTED.match(cmd, m.end()) if m.start() >= done and m["at"] != "sudo" else None
            text = _text(q.group(0)) if q else ""
            if q is None or not text.strip() or _LATER.search(text):
                continue
            if not cmd[:m.end("gap")].strip() and _NOTHING_MORE.match(cmd, q.end()):
                out, done = [text], len(cmd)
                break
            piped = cmd[q.end():q.end() + 40].lstrip(" \t")[:1] == "|" or cmd[:m.end("at")].endswith("|")
            out += [cmd[done:m.end("gap")], *(("( ", text, "\n)" if "#" in text else " )") if piped else ("\n", text, "\n"))]
            done = q.end()
        if not out:
            break
        cmd = "".join(out) + cmd[done:]
    return _open(cmd)


# a command given as text to something that runs it
_RUNS_TEXT = lazyre.compile(
    r"(?<![\w./-])(?i:"
    r"(?:su|runuser)(?:\s+(?:-s\s+\S+|--shell[=\s]\S+|-[lmp]*|--[a-z-]+|[a-z_][\w.-]*)){0,5}?\s+(?:-[lmp]*c|--command=?)|"
    r"(?:sg\s+[\w-]+(?:\s+-c)?|flock(?:\s+-[\w.]+(?:\s+[\d.]+)?){0,5}\s+[^\s'\"-]\S*\s+-c|watch(?:\s+(?:-n\s*[\d.]+|-[a-z]+|--interval[=\s][\d.]+|--[a-z]+)){0,6}|"
    r"entr(?:\s+-[a-rt-z]+){0,4}\s+-[a-z]*s)|"
    r"(?:xargs|-exec(?:dir)?|-ok(?:dir)?)\b[^;|&\n'\"]{0,120}?\s(?:/[\w./-]{0,60}/)?(?:ba|z|da)?sh\s+-[a-z]*c|"
    r"script(?:\s+-[aefqF]+)*(?:\s+/dev/null)?\s+(?:-[aefqF]*c|--command[=\s]|(?:ba|z)?sh\s+-[a-z]*c)|"
    r"(?:cmd(?:\.exe)?\s+/[ck]\s+)(?:ba|z)?sh\s+-[a-z]*c|env\s+(?:-i\s+)?(?:-[iv]*S|--split-string)[\s=]*|"
    r"(?:powershell|pwsh)(?:\.exe)?(?:\s+-(?!c\b|co|e)[a-zA-Z]+(?:\s+(?!-)[\w.]+)?){0,8}\s+-c(?:ommand)?|cmd(?:\.exe)?\s+/[ckCK]|"
    r"(?:iex|[Ii]nvoke-[Ee]xpression)|[Ss]tart-[Pp]rocess\s+[^;|&\n]{0,80}?-ArgumentList\s+[\"']?-c(?:ommand)?[\"']?\s*,|"
    r"(?:npx|npm\s+(?:exec|x))\s+(?:--?[\w=-]+\s+){0,5}?(?:-c|--call)|nix(?:-shell|\s+develop)\b[^;|&\n'\"]{0,160}?\s(?:--run|--command|-c)|"
    r"nodemon\b[^;|&\n'\"]{0,160}?\s(?:--exec|-x)|(?:hyperfine|concurrently)(?:\s+--?[\w-]+(?:[ =][\w.]+)?){0,8}|"
    r"parallel\b[^;|&\n'\"]{0,120}?\s:::|tmux\s+(?:send(?:-keys)?|new(?:-session|-window)?|neww|splitw|split-window|respawn-pane)"
    r"\b[^;|&\n'\"]{0,120}?|trap|(?:(?:ba|z|da)?sh(?:\s+-[a-z]+|\s+/dev/stdin)*|at\s+[\w:+ ]{1,30}?|batch)\s*<<<)\s*(?=\$?['\"]|\S{0,200}\\)")
# a call in Python, Node, Perl, Ruby or AppleScript that hands a text to a shell
_CALLS_SHELL = lazyre.compile(
    r"\b(?:os\.(?:system|popen)|(?:subprocess\.|sp\.)?(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|"
    r"exec(?:File)?(?:Sync)?|spawn(?:Sync)?|system|popen|shell_exec|passthru|do\s+shell\s+script)\s*\(?\s*[frb]?"
    r"(?P<list>\[?)\s*(?P<text>'(?:[^'\\\n]|\\.)*+'|\"(?:[^\"\\\n]|\\.)*+\"|`[^`]*+`)(?P<more>(?:\s*,\s*\[?\s*(?:'[^'\n]*+'|\"[^\"\n]*+\")){0,40})")
_LITERAL = lazyre.compile(r"'([^'\n]*+)'|\"([^\"\n]*+)\"")
_SCRIPTED = lazyre.compile(r"\b(?:python[\d.]*|pypy3?|ipython3?|py|node|nodejs|tsx|ts-node|bun|deno|perl|ruby|php|osascript|lua|[gm]?awk)\b")
_ECHO_TO_SHELL = lazyre.compile(r"\b(?:echo(?:\s+-[ne]+)?|printf(?:\s+['\"]?%[sb](?:\\n)?['\"]?)?)\s+(?=['\"])")
_TO_SHELL = lazyre.compile(r"\s*(?:\|\s*(?:sudo\s+)?(?:/[\w./-]{0,60}/)?(?:ba|z|da)?sh\b(?!\s+-c)|>>?\s*[\"']?(?P<file>[^\s;|&\"'<>]+))")


def _substituted(cmd: str) -> list[str]:
    """What stands in ``$( )``, backticks and ``<( )``, outside single quotes."""
    out, i = [], 0
    for m in _SUBST.finditer(cmd):
        if m.start() < i or m.group(0)[0] == "'":
            continue
        if m.group(0)[0] == "`":
            end = cmd.find("`", m.end())
        else:
            depth, end = 1, -1
            for n in _STEP.finditer(cmd, m.end()):
                t = n.group(0)
                depth += t.count("(") if t in ("(", "((", "$(", "<(", ">(", "=(") else -1 if t == ")" else 0
                if not depth:
                    end = n.start()
                    break
        if end < 0:
            break
        i = end
        text = cmd[m.end():end].strip()
        if " " in text:
            out.append(text)
        if len(out) == 10:
            break
    return out


_SUBST = lazyre.compile(r"(?<!\\)\$\((?!\()|(?<!\\)`|[<>]\(|(?<=[\s=;|&(])'[^']*+'")


def _said(literal: str) -> str:
    text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), literal[1:-1])
    return re.sub(r"\\([\s\S])", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), text)


def called(code: str) -> list[str]:
    """The commands a piece of Python, Node, Perl, Ruby or AppleScript hands to a shell."""
    out = []
    for m in _CALLS_SHELL.finditer(code):
        first = _said(m["text"])
        if m["list"] or m["more"]:  # ["git", "push", "-f"], or execFileSync("git", ["push", "-f"])
            words = [first] + [a or b for a, b in _LITERAL.findall(m["more"])]
            out.append(words[2] if words[1:2] == ["-c"] and len(words) > 2 else " ".join(words))
        out.append(first)
    return [t for t in dict.fromkeys(out) if " " in t]


_CODE_GIVEN = lazyre.compile(r"\s(?:-[a-zA-Z]*[ce]|--eval|--print|-p)(?:=|[^\S\n]+)((?:\$'(?:[^'\\]|\\[\s\S])*+'|\$(?=\")|'[^']*+'|\"(?:[^\"\\]|\\[\s\S])*+\"|\\')++)")


_INTO_CODE = lazyre.compile(r">\s*['\"]?([^\s'\"<>|;&]{1,100}\.(?:py|js|mjs|cjs|ts))\b")


def scripts(cmd: str) -> list[str]:
    """The Python, Node, Perl or Ruby a command carries with it: `python3 -c '...'`, `node - <<EOF`."""
    if len(cmd) > _MAX or not _SCRIPTED.search(cmd):
        return []
    found = [_text(q) for q in _CODE_GIVEN.findall(cmd)]
    if "awk" in cmd and "system" in cmd:  # its program stands there without a flag
        found += [q for q in re.findall(r"'([^']*\bsystem\s*\([^']*)'", cmd)]
    for m in _STEP.finditer(cmd):
        if m["end"]:
            into = _INTO_CODE.search(cmd[max(0, m.start() - 120):m.start()] + " " + (m["rest"] or ""))
            if _SCRIPTED.search(cmd, max(0, m.start() - 80), m.start()) or into and into[1] in cmd[m.end():]:
                found.append(m["body"])  # `node - <<EOF`, or `cat > x.py <<EOF ... EOF` and then `python x.py`
    return found[:10]


def inside(cmd: str) -> list[str]:
    """The texts `bare` left where they were: `sudo bash -c '...'`, `bash -c "$(...)"`, `su -c '...'`, `out=$(...)`,
    `python3 -c 'os.system("...")'`."""
    if len(cmd) > _MAX:
        return []
    found = []
    if _ANY_SHELL.search(cmd):
        found += [q for q in (_QUOTED.match(cmd, m.end()) for m in _SHELL.finditer(cmd)) if q]
    texts = [_text(q.group(0)) for q in found[:10]]
    quoted = [m.span() for m in _STEP.finditer(cmd) if m.group(0)[0] in "'\"#" or m["end"]] if len(cmd) < 50_000 else []

    def outside(at: int) -> bool:
        i = bisect_right(quoted, (at, len(cmd))) - 1
        return i < 0 or at >= quoted[i][1]

    for m in _RUNS_TEXT.finditer(cmd):
        q = _QUOTED.match(cmd, m.end())
        if q and outside(m.start()):
            texts.append(_text(q.group(0)))
    for m in islice(_SHELL_LATER.finditer(cmd), 50):
        since = max(cmd.rfind(c, 0, m.start()) for c in ";|&\n") + 1
        if outside(m.start()) and not _ELSEWHERE.search(cmd, since, m.start()):
            q = _QUOTED.match(cmd, m.end())
            if q:
                texts.append(_text(q.group(0)))
    for m in islice(_ECHO_TO_SHELL.finditer(cmd), 50):
        q = _QUOTED.match(cmd, m.end())
        to = _TO_SHELL.match(cmd, q.end()) if q else None
        if to and outside(m.start()) and (not to["file"] or _runs_file(cmd[to.end():], to["file"])):
            texts.append(_text(q.group(0)))
    texts += _substituted(cmd)
    if "=" in cmd:  # `AWS_PROFILE=prod aws iam ...` runs `aws iam ...`
        without = _ASSIGNED.sub(r"\1", cmd)
        if without != cmd:
            texts.append(without)
    for code in scripts(cmd):
        texts += called(code)
    return [bare(t) for t in dict.fromkeys(texts[:20]) if t.strip()]


_ASSIGNED = lazyre.compile(r"(^|[;|&(\n{][^\S\n]*+|\b(?:then|do|else|sudo)\s+)(?:[A-Za-z_]\w*="
                       r"(?:'[^']*+'|\"[^\"$`]*+\"|\$\{?\w+\}?|[^\s'\"`$();|&<>])*+[^\S\n]+)++(?=[\w./~])")


def _runs_file(cmd: str, path: str) -> bool:
    return re.search(r"(?:\b(?:ba|z|da)?sh|\bsource|(?<![\w/.])\.)\s+(?:-\w+\s+)*[\"']?" + re.escape(path) + r"|(?:^|[;|&\n][^\S\n]*+)[\"']?"
                     + re.escape(path), cmd) is not None


# Text that a command only says, stores or looks for: `git commit -m 'Refuse rm -rf /'`, `echo '...'`, `grep '...'`.
_SAYS = lazyre.compile(
    r"(?P<git>git(?:\s+-C\s+[^\s'\"]+)?\s+(?:commit|tag|merge|notes|stash|log|shortlog)\b|"
    r"gh\s+(?:pr|issue|release|gist)\s+(?:create|edit|comment|close|review|merge)\b)|"
    r"(?P<grep>(?:git\s+grep|[ef]?grep|rg|ag|ack)\b)|(?P<echo>(?:echo|printf)\b)")
_TEXT_FLAG = lazyre.compile(r"(?:-[a-zA-Z]*[mbtn]|--(?:message|body|title|notes|subject|grep|comment))(?:=|\s+|(?=['\"]))\Z")
_PATTERN = lazyre.compile(r"(?:\s+(?:-[a-zA-Z]+\d*|--[a-z][\w-]*(?:=[^\s'\"]+)?|-[eABCm]\s*\d*))*\s+\Z")
_HERE_TEXT = lazyre.compile(r"\"\$\(\s*cat\s+<<-?\s*(?P<q>['\"]?)(?P<end>\w+)(?P=q)\n(?P<body>[\s\S]*?)\n\s*(?P=end)\s*\n?\s*\)\"")
_TEXT_NAME = (r"[\"']?(?![\w./~-]*(?:CLAUDE|AGENTS|GEMINI|SKILL|MEMORY|HEARTBEAT|SOUL)[\w.-]*\.md)[\w./~-]+"  # not what an agent obeys
              r"\.(?:md|markdown|txt|rst|adoc|log)[\"']?")
_WRITES = lazyre.compile(r">\s*[\"']?(?:[\w.~-]*/)*(?P<name>[\w.-]+)")
_TO_TEXT = lazyre.compile(r">>?\s*" + _TEXT_NAME + r"\s*(?:$|[;&|<])")
_TEXT_FILE = lazyre.compile(r"\s*(?:\d?>>?\s*(?:/dev/null|&[12]|" + _TEXT_NAME + r")\s*)*(?=$|[;\n)}]|&&|\|\|)")
# something in the same command may run what it reads: then nothing counts as only said
_MAY_RUN = lazyre.compile(r"(?i)\|\s*(?:sudo\s+)?(?:/[\w./-]*/)?(?:(?:ba|z|da|k|fi)?sh|xargs|parallel|python[\d.]*|perl|ruby|node|php|pwsh|at|batch|"
                      r"tee(?!\s+(?:-a\s+)?[\w./-]+\.(?:log|txt|md)\s*(?:$|[;&|\n]))|psql|mysql|sqlite3|mongosh|redis-cli|ssh|iex|crontab|kubectl|docker)\b|\b(?:eval|source|alias|xargs|exec|trap)\b|>\(|\(\)|"
                      r"\bfunction\b|(?:^|[;&|\n][^\S\n]*+)\.\s|\bcore\.|<<<")


_SPOKEN = lazyre.compile(_STEP.pattern)


def _words(m: re.Match[str]) -> str:
    """A quoted text of more than one word names no program; a comment and a <<HERE text run nothing by themselves."""
    t = m.group(0)
    if t[0] == "#":
        return ""
    if m["end"]:
        return " " + m["rest"]
    if t[0] == "'" or t[0] == '"' and not re.search(r"\$\(|`", t):
        return "''" if re.search(r"\s", t) else t[1:-1]
    here = _HERE_TEXT.fullmatch(t)
    return "''" if here and (here["q"] or not re.search(r"\$\(|`", here["body"])) else t


def without_said(cmd: str) -> str:
    """The command with the texts taken out that it only says, stores or looks for. The same command when there are
    none, or when something in it could run such a text."""
    if len(cmd) > 50_000 or not ("'" in cmd or '"' in cmd or "#" in cmd or "<<" in cmd) or _MAY_RUN.search(_SPOKEN.sub(_words, cmd)):
        return cmd
    if any(cmd.count(f["name"]) > 1 for f in _WRITES.finditer(cmd)):  # the file it writes is used again: `sh notes.txt`
        return cmd
    out, before, who, start, depth = [], "", None, 0, 0
    i = 0
    while i < len(cmd):
        here = _HERE_TEXT.match(cmd, i) if cmd[i] == '"' else None
        m = here or _STEP.match(cmd, i)
        t = m.group(0)
        i = m.end()
        if t in ("$(", "<(", ">(", "=(", "(", "(("):
            depth += t != "("
        elif t in (";", "\n", "&&", "||", "|", "&", ")", "{", "}"):
            depth -= t == ")" and depth > 0
            who = None
        elif m is not here and m["end"]:
            if who == "cat" and (m["q"] or not re.search(r"\$\(|`", m["body"] or "")) and _TO_TEXT.search(cmd[start:m.start()] + m["rest"]):
                t = m["rest"]
        elif t[0] == "#" and (not before or before in _STARTS):
            t = "#"
        elif who is None and not t.isspace():
            who = _SAYS.match(cmd, m.start()) if before in _STARTS else False
            if t == "cat" and before in _STARTS:
                who = "cat"
            start = who.end() if who and who != "cat" else m.end()
        elif t[0] in "'\"" and who and who != "cat" and not depth and m.start() >= start:
            runs = here is None and t[0] == '"' and re.search(r"\$\(|`", t) or here is not None and not here["q"] and re.search(
                r"\$\(|`", here["body"])
            alone = m.end() == len(cmd) or cmd[m.end()] in " \t\r\n;)&|>"  # not a part of a longer word
            lead = cmd[start:m.start()]
            if runs or not alone:
                pass
            elif (who["git"] and _TEXT_FLAG.search(lead) or who["grep"] and _PATTERN.fullmatch(lead)
                  or who["echo"] and re.fullmatch(r"(?:\s+-[neE]+)*\s+", lead) and _TEXT_FILE.match(cmd, m.end())):
                t = "''"
        out.append(t)
        if not t.isspace() or t == "\n":
            before = t
    return "".join(out)
