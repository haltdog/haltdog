"""What a command really runs, once the words around it are taken off (AUD-36, AUD-37).

``timeout 30 cat ~/.ssh/id_rsa`` and ``bash -lc 'cat ~/.ssh/id_rsa'`` read the key as surely as ``cat`` does, and a rule
that looks at where a command starts must see ``cat`` there. ``bare`` takes off words that change nothing about what is
done (``timeout``, ``nice``, ``nohup``, ``sudo``'s user...) and opens each ``bash -c '...'``.
``inside`` gives the texts it could not open. Words that do matter (``sudo`` itself, ``env -u``, ``ssh host``) stay."""

from __future__ import annotations

import re

_B = r"[^\S\n]"  # a blank on the same line
_AT = (r"(?P<at>^|[;|&(\n{`]|(?<![\w./-])(?:then|do|else|sudo|doas|env(?:" + _B + r"+[A-Za-z_]\w*=[^\s'\"`$();|&<>]*){0,20}|!)(?=" + _B
       + r"))(?P<gap>" + _B + r"*)")
_NUM = r"(?:\d+(?:\.\d+)?[smhd]?|\"?\$\{?\w+\}?\"?)"
_WORDS = (
    r"g?timeout(?:" + _B + r"+(?:-[ks]" + _B + r"*[\w.]+|--(?:kill-after|signal)(?:=|" + _B + r"+)[\w.]+|"
    r"--?(?:foreground|preserve-status|verbose|[fpv]))){0,8}" + _B + r"+" + _NUM,
    r"g?nice(?:" + _B + r"+(?:-n" + _B + r"*-?\d+|--adjustment(?:=|" + _B + r"+)-?\d+|--?\d+)){0,8}",
    r"ionice(?:" + _B + r"+(?:-[cn]" + _B + r"*\d|-t|--(?:class|classdata)[=\s]\w+)){0,8}",
    r"g?stdbuf(?:" + _B + r"+(?:-[ioe]" + _B + r"*\w+|--(?:input|output|error)=\w+)){1,8}",
    r"(?:nohup|unbuffer|builtin|eval(?=\s+[\w./~]))",
    r"setsid(?:" + _B + r"+(?:-[cfw]+|--(?:ctty|fork|wait))){0,8}",
    r"caffeinate(?:" + _B + r"+(?:-[dimsu]+|-[tw]" + _B + r"+\d+)){0,8}",
    r"(?:command|exec|time)(?:" + _B + r"+(?:-p|-l|-c|-a" + _B + r"+\w+)){0,8}",  # not `command -v node`, which only looks
    r"xvfb-run(?:" + _B + r"+(?:-a|--auto-servernum|-s" + _B + r"+(?:'[^'\n]{0,200}'|\"[^\"\n]{0,200}\"))){0,8}",
    r"arch" + _B + r"+-(?:arm64e?|x86_64)",
    r"taskset(?:" + _B + r"+-c)?" + _B + r"+[\da-fx,-]+",
    r"flock(?:" + _B + r"+(?:-[nxseou]+|-w" + _B + r"+\d+)){0,8}" + _B + r"+[^\s'\"-][^\s'\"]{0,200}",
    r"watch(?:" + _B + r"+(?:-n" + _B + r"*[\d.]+|-[dtbegcx]+)){0,8}",
)
_WRAPPER = re.compile(_AT + r"(?:/[\w./-]{0,60}/)?(?:" + "|".join(f"(?:{w})" for w in _WORDS) + r")(?:" + _B + r"+--)?" + _B
                      + r"+(?=[^\s;|&)<>-])")
# whose rights it runs with and how it asks, not what it does; `sudo -i` and `-s` open a shell and stay
_SUDO = re.compile(r"(?<![\w./-])(?:sudo|doas)(?:" + _B + r"+(?:-[EnHSkPA]*[ughpCU]" + _B + r"+[^\s;|&]+|-[EnHSkPA]+|"
                   r"--(?:user|group|host|prompt)(?:=|" + _B + r"+)[^\s;|&]+|--(?:non-interactive|set-home|stdin|"
                   r"preserve-env(?:=\S+)?)|--)){1,8}+" + _B + r"+(?=[^\s;|&)<>-])")
_ENV = re.compile(_AT + r"(?:/usr/bin/)?env" + _B + r"+(?=[A-Za-z_]\w*=)")  # `env A=1 cmd` is `A=1 cmd`
_ENV_IN = re.compile(_AT + r"(?:/usr/bin/)?env" + _B + r"+(?:-C" + _B + r"*|--chdir(?:=|" + _B + r"+))(?P<dir>[^\s;|&]+)" + _B
                     + r"+(?=[^\s;|&)<>-])")
_MAYBE = re.compile(r"\b(?:g?timeout|g?nice|ionice|g?stdbuf|nohup|unbuffer|builtin|setsid|caffeinate|command|exec|time|"
                    r"xvfb-run|arch|taskset|flock|watch|sudo|doas|env|eval)\b")
_SHELL = re.compile(r"(?P<at>^|[;|&(\n{`]|\b(?:then|do|else|sudo)(?=\s))(?P<gap>[^\S\n]*)"
                    r"(?:[A-Za-z_]\w*=[^\s'\"`$();|&<>]*[^\S\n]+){0,6}"
                    r"(?:(?:/[\w./-]{0,60}/)?(?:ba|z|da|k|a)?sh(?:\.exe)?(?:[^\S\n]+(?:-[a-zA-Z]+|--[a-z]+|-o[^\S\n]+\w+)){0,6}?"
                    r"[^\S\n]+-[a-bd-zA-Z]*c[a-zA-Z]*|eval)[^\S\n]+(?=['\"])")
# one word with quotes in it, which may be several quoted parts in a row: 'print('"'"'x'"'"')'
_QUOTED = re.compile(r"(?:'[^']*+'|\"(?:[^\"\\]|\\[\s\S])*+\"|\\[\s\S]|[^\s'\"\\;|&()<>`])++")
_PART = re.compile(r"'([^']*+)'|\"((?:[^\"\\]|\\[\s\S])*+)\"|\\([\s\S])|([^'\"\\]++)")
_LATER = re.compile(r"\$\(|`|\$[@*\d{]")  # what it runs is put together by the shell: keep the words around it too
_NOTHING_MORE = re.compile(r"(?:\s|\d?>&\d|\d?>+[^\S\n]*/dev/null)*;?\s*\Z")
_MAX = 200_000


def _text(word: str) -> str:
    """The word as the shell hands it on: quotes off."""
    out = []
    for m in _PART.finditer(word):
        one, two, escaped, plain = m.groups()
        out.append(one if one is not None else re.sub(r"\\([\"\\$`])", r"\1", two) if two is not None else escaped or plain or "")
    return "".join(out)


def _strip(cmd: str) -> str:
    if not _MAYBE.search(cmd):
        return cmd
    for _ in range(6):  # `sudo -u bob timeout 5 nice -n 5 cat x`
        new = _SUDO.sub("sudo ", cmd)
        new = _ENV_IN.sub(r"\g<at>\g<gap>cd \g<dir> && ", new)
        new = _WRAPPER.sub(r"\g<at>\g<gap>", new)
        new = _ENV.sub(r"\g<at>\g<gap>", new)
        if new == cmd:
            break
        cmd = new
    return cmd


def bare(cmd: str) -> str:
    """The command without the words around it that change nothing about what it does, and with each `bash -c '...'`
    written out: the whole command as its text, a part of one on lines of its own, or as `( text )` in a pipe."""
    if len(cmd) > _MAX:
        return cmd
    for _ in range(4):
        cmd = _strip(cmd)
        out, done = [], 0
        for m in _SHELL.finditer(cmd) if "sh" in cmd or "eval" in cmd else ():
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
    return cmd


def inside(cmd: str) -> list[str]:
    """The texts `bare` left in their quotes: `sudo bash -c '...'`, `bash -c "$(...)"`."""
    if len(cmd) > _MAX or "sh" not in cmd and "eval" not in cmd:
        return []
    found = [q for q in (_QUOTED.match(cmd, m.end()) for m in _SHELL.finditer(cmd)) if q]
    return [bare(_text(q.group(0))) for q in found[:10]]
