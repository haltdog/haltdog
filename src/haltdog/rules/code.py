"""Python and JavaScript an agent runs on the spot: a notebook cell, a run_code tool, ``python3 -c '...'``, ``node - <<EOF``.

`shutil.rmtree(Path.home() / "Documents")` does what `rm -rf ~/Documents` does. So the folder is worked out from the code
(joined parts, a variable set above) and the call is written as the command it equals; the guard then reads that command with
the rules it already has. Code whose folder can't be worked out passes: this is a seatbelt, not a sandbox."""

from __future__ import annotations

import re

from . import lazyre
from . import deletes

_MAX = 60_000  # characters read; longer code is read up to here
_S = r"(?:'(?:[^'\\\n]|\\.)*+'|\"(?:[^\"\\\n]|\\.)*+\")"
_WS = r"[^\S\n]*+"
_OS = r"(?:require\(" + _WS + r"['\"](?:node:)?os['\"]" + _WS + r"\)\.|\bos\.|\b)"

# A home folder, and the wrappers around a path that change nothing about it
_HOME = lazyre.compile(
    r"(?:\bpathlib\.)?\bPath\.home\(\)|" + _OS + r"homedir\(\)|\bprocess\.env\.(?:HOME|USERPROFILE)\b|\bDir\.home\b(?:\(\))?"
    r"|\b(?:os\.environ|process\.env|ENV)\[" + _WS + r"['\"](?:HOME|USERPROFILE)['\"]" + _WS + r"\]"
    r"|\bos\.(?:getenv|environ\.get)\(" + _WS + r"['\"](?:HOME|USERPROFILE)['\"]" + _WS + r"\)")
_PLAIN = lazyre.compile(r"(?:\b(?:os\.path\.(?:expanduser|expandvars|abspath|realpath|normpath)|(?:pathlib\.)?(?:Pure|Posix|Windows)?Path|str|"
                    r"path\.(?:resolve|normalize)|untildify)|\bfs\.realpathSync)\(" + _WS + r"[rbu]?(" + _S + r")" + _WS + r"\)")
_AFTER = lazyre.compile(r"(" + _S + r")\.(?:expanduser|resolve|absolute|as_posix|toString|rstrip|strip|trim)\(\)")
_PREFIX = lazyre.compile(r"(?:(?<!\w)[rbuRBU]{1,2}(?=['\"]))?(" + _S + r")")  # strings are met in order, so 'a/b' keeps its b
_JOIN = lazyre.compile(r"\b(?:os\.path\.join|path\.(?:join|resolve)|join|(?:pathlib\.)?(?:Posix|Windows)?Path|File\.join)\(" + _WS + r"(" + _S
                   + r"(?:" + _WS + r"," + _WS + _S + r"){1,12})" + _WS + r"\)")
_PLUS = lazyre.compile(r"(" + _S + r")" + _WS + r"([+/])" + _WS + r"(" + _S + r")(?!" + _WS + r"[.\[(])")
_JOINPATH = lazyre.compile(r"(" + _S + r")\.joinpath\(" + _WS + r"(" + _S + r")" + _WS + r"\)")
_ONE = lazyre.compile(_S)
_ALONE = lazyre.compile(r"(?<![\w\])])\(" + _WS + r"(" + _S + r")" + _WS + r"\)")
_SET = lazyre.compile(r"(?m)(?:^|;)" + _WS + r"(?:(?:const|let|var|my|export)\s+)?\$?([A-Za-z_]\w{0,60})(?:\s*:\s*\w+)?" + _WS + r"=" + _WS
                  + r"(" + _S + r")" + _WS + r"(?=;|$|#|//)")
_PATHLIKE = lazyre.compile(r"(?:~|/|\\\\|[A-Za-z]:|\$HOME|https?:)")
_TEMPLATE = lazyre.compile(r"(?<!\w)f(?P<py>" + _S + r")|`(?P<js>[^`\n]{0,400}+)`")
_HOLE = lazyre.compile(r"\$?\{" + _WS + r"(?:([A-Za-z_]\w{0,60})|(" + _S + r"))" + _WS + r"\}")


def _in(literal: str) -> str:
    return re.sub(r"\\([\\'\"])", r"\1", literal[1:-1])


def _out(path: str) -> str:
    return "'" + path.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _joined(parts: list[str]) -> str:
    path = parts[0]
    for p in parts[1:]:
        path = p if p.startswith(("/", "~")) else path.rstrip("/") + "/" + p
    return _out(path)


def settled(code: str) -> str:
    """The code with every path it puts together written out: ``Path.home() / "a"`` is ``'~/a'``."""
    code = _HOME.sub("'~'", _PREFIX.sub(r"\1", code[:_MAX]))
    known: dict[str, str] = {}

    def fill(m: re.Match[str]) -> str:
        text, ok = m["js"] if m["js"] is not None else _in(m["py"]), True

        def hole(h: re.Match[str]) -> str:
            nonlocal ok
            if h[2]:
                return _in(h[2])
            ok = ok and h[1] in known
            return known.get(h[1], h[0])

        text = _HOLE.sub(hole, text)
        return _out(text) if ok and "\n" not in text and ("{" not in text) else m[0]

    for _ in range(5):
        before = code
        code = _TEMPLATE.sub(fill, code)
        code = _AFTER.sub(r"\1", _PLAIN.sub(r"\1", code))
        code = _JOIN.sub(lambda m: _joined([_in(p) for p in _ONE.findall(m[1])]), code)
        code = _ALONE.sub(r"\1", code)
        code = _JOINPATH.sub(lambda m: _joined([_in(m[1]), _in(m[2])]), code)
        code = _PLUS.sub(lambda m: _out(_in(m[1]) + _in(m[3])) if m[2] == "+" else _joined([_in(m[1]), _in(m[3])]), code)
        fresh = {m[1]: _in(m[2]) for m in _SET.finditer(code) if m[1] not in known and _PATHLIKE.match(_in(m[2]))}
        if fresh:
            known.update(list(fresh.items())[:40])
            names = re.compile(r"(?<![\w.'\"$])(" + "|".join(map(re.escape, fresh)) + r")\b(?!" + _WS + r"(?:=(?!=)|:|\(|['\"]))")
            code = names.sub(lambda m: _out(known[m[1]]) if m[1] in known else m[0], code)
        if code == before or len(code) > 4 * _MAX:
            break
    return code


_DELETES = lazyre.compile(
    r"\b(?:rmtree|rmSync|rmdirSync|rimraf(?:\.sync|Sync)?|removeSync|emptyDirSync|remove_tree|rm_rf|rm_r|remove_dir|remove_entry(?:_secure)?|"
    r"(?:fsp?|promises)\.(?:rm|rmdir|remove|emptyDir)|rm)\(" + _WS + r"\[?" + _WS + r"(" + _S + r")(?P<rest>[^;\n]{0,120})")
_NEEDS_R = lazyre.compile(r"^(?:fsp?|promises)\.(?:rm|rmdir)\(|^rm\(|^(?:rmSync|rmdirSync)\(")
_WALK = lazyre.compile(
    r"\b(?:os\.walk|os\.scandir|os\.listdir|scandir|walk|(?:glob\.)?i?glob|readdir(?:Sync)?|walkSync)\(" + _WS + r"(" + _S + r")[^\n]{0,80}"
    r"|(" + _S + r")\.(?:(?:r?glob)\(" + _WS + r"['\"]\*(?:\*/\*)?['\"]" + _WS + r"\)|iterdir\(\)|walk\(\))")
_UNLINK = lazyre.compile(r"\.unlink\(|\bos\.(?:remove|unlink|removedirs|rmdir)\(|\bunlink(?:Sync)?\(|\brmtree\(|\brm(?:Sync)?\(|\brimraf\(")
_FILTER = lazyre.compile(r"\bif\b(?![^\n]{0,60}\b(?:is_?(?:file|dir|link|symlink|File|Directory)|exists)\b)|\.filter\(|\bcontinue\b|\bdry", re.I)
_READS = lazyre.compile(
    r"(?:\bopen|\bread(?:File|TextFile)(?:Sync)?|\bFile\.(?:read|open)|\bread_(?:text|bytes))\(" + _WS + r"(" + _S + r")(?P<mode>" + _WS
    + r"," + _WS + r"(?:mode=)?['\"][^'\"]{1,8}['\"])?|(" + _S + r")\.(?:read_text|read_bytes|open)\(")
_COPIES = lazyre.compile(r"\b(?:copy(?:file|2|tree|FileSync|File)?|copyfileobj)\(" + _WS + r"(" + _S + r")")
_HTTP_DELETE = lazyre.compile(r"\b\w{0,40}\.delete\(" + _WS + r"('https?://[^'\s]+'|\"https?://[^\"\s]+\")"
                          r"|\bfetch\(" + _WS + r"('https?://[^'\s]+'|\"https?://[^\"\s]+\")[^;]{0,120}?\bmethod['\"]?" + _WS + r":" + _WS + r"['\"]DELETE"
                          r"|\brequest\(" + _WS + r"['\"]DELETE['\"]" + _WS + r"," + _WS + r"('https?://[^'\s]+'|\"https?://[^\"\s]+\")")
_SQL = lazyre.compile(r"\.(?:execute(?:script|many)?|query|raw|exec|run|unsafe|sql|\$(?:execute|query)Raw(?:Unsafe)?)\(?" + _WS + r"(?:(?:\w+\.)?text\(" + _WS + r")?f?"
                  r"(?:(?P<q>'''|\"\"\"|`)(?P<long>[\s\S]{0,4000}?)(?P=q)|(?P<short>" + _S + r"))")
_SQL_START = lazyre.compile(r"(?i)\s*(?:--[^\n]*\n\s*)*(?:delete|drop|truncate|update|alter|grant|copy|with|exec|merge|begin|match)\b")
_EVERY = [
    (lazyre.compile(r"\.deleteMany\(\s*(?:\{\s*\}\s*)?\)|\.delete_many\(\s*\{\s*\}\s*\)"), "deletes every document in a collection"),
    (lazyre.compile(r"\.dropDatabase\(|\.drop_database\("), "drops a database"),
    (lazyre.compile(r"\bmetadata\.drop_all\(|\bsequelize\.drop\(|\.sync\(\s*\{\s*force\s*:\s*true"), "drops every table in the database"),
    (lazyre.compile(r"\b(?:knex|db|trx)\((?:'[^'\n]*'|\"[^\"\n]*\")\)\.(?:del|delete|truncate)\(\)"), "deletes every row"),
    (lazyre.compile(r"\.query\([\w.]{1,60}\)\.delete\("), "deletes every row"),
    (lazyre.compile(r"\.flush(?:all|db)\(", re.I), "wipes a Redis database"),
]
_FETCHES = r"(?:\brequests\.get\(|\bhttpx\.get\(|\burlopen\(|\burllib\.request\.|\bfetch\(|\baxios\.get\(|\bhttps?\.get\()"
_HIDDEN = r"(?:\bb(?:16|32|64|85)decode\(|\batob\(|\ba2b_base64\(|\bfromhex\(|\bzlib\.decompress\(|\bmarshal\.loads\(|,\s*['\"]base64['\"]\s*\))"
_EVAL = r"(?<![\w.])(?:exec|eval|new\s+Function|Function|vm\.runInThisContext|vm\.runInNewContext)\("
_GIVEN = r"(?:[^\n()]|\([^\n()]{0,60}\)|\(){0,200}?"  # still inside what exec( ) was given
_RUNS_FETCHED = lazyre.compile(_EVAL + _GIVEN + _FETCHES)
_RUNS_HIDDEN = lazyre.compile(_EVAL + _GIVEN + _HIDDEN)
_RUNS_VAR = lazyre.compile(_EVAL + _WS + r"(?:compile\(" + _WS + r")?([A-Za-z_]\w{0,60})\b")
_CLOUD = lazyre.compile(r"\.((?:delete|terminate|destroy|purge)_?[A-Za-z_]{2,60})\(|\bnew\s+((?:Delete|Terminate)\w{2,60})Command\(|\.(instances|buckets)(?:\.all\(\))?\.(?:terminate|delete)\(")
_SDK = lazyre.compile(r"\bboto3\b|@aws-sdk/|\baws-sdk\b|\bgoogle\.cloud\b|@google-cloud/|\bazure\.|@azure/|\bdigitalocean\b|\bcloudflare\b|\bsupabase\b|"
                  r"\bpinecone\b|\bkubernetes\b|\bhcloud\b|\blinode_api4\b|\boctokit\b|\bgithub\b|\bgitlab\b|\bqdrant_client\b|\bweaviate\b", re.I)
_MONEY = lazyre.compile(r"\bstripe\.((?:Refund|Payout|Transfer|Charge|PaymentIntent)\.create|(?:refunds|payouts|transfers|charges|paymentIntents)\.create)\(")
_TEST_KEY = lazyre.compile(r"\b(?:sk|rk)_test_")


_COOKIES = lazyre.compile(r"\bdocument\.cookie\b|\.storageState\(|\bcontext(?:\(\))?\.cookies\(|\b(?:local|session)Storage\b(?!\.(?:set|remove|clear))")
_SENDS_TO = lazyre.compile(r"(?:\bfetch\(|\bsendBeacon\(|\.open\(\s*['\"]\w{3,6}['\"]\s*,|\.src\s*=|\blocation(?:\.href)?\s*=|\baxios\.\w{3,5}\(|\brequests\.\w{3,5}\(|"
                       r"\bnew\s+WebSocket\()\s*['\"`](?:https?|wss?):?//([\w.-]{1,200})", re.I)


def commands(code: str) -> list[str]:
    """The shell commands the code's calls equal: `rm -rf ~/Documents`, `cat ~/.ssh/id_rsa`, `curl -X DELETE https://...`."""
    text = settled(code)
    out: list[str] = []

    def add(verb: str, path: str) -> None:
        path = path.strip()
        if path and "\n" not in path and len(path) < 400:
            out.append(f"{verb} {path}" if re.fullmatch(r"[\w~/.:@%+,*-]+", path) else f"{verb} '{path}'" if "'" not in path and not
                       path.startswith("~") else verb + " " + re.sub(r"([^\w~/.:@%+,*-])", r"\\\1", path))

    for m in _DELETES.finditer(text):
        if not _NEEDS_R.match(m[0]) or re.search(r"recursive['\"]?\s*:\s*true|['\"]-\w*r", m["rest"]):
            add("rm -rf", _in(m[1]))
    for m in _WALK.finditer(text):
        after = text[m.end():m.end() + 600]
        gone = _UNLINK.search(after)
        if gone and not _FILTER.search(after[:gone.start()]):
            base = re.sub(r"(?:/\*\*?)+$", "", _in(m[1] or m[2]))
            if "*" not in base:
                add("rm -rf", base or "/")
    for m in _READS.finditer(text):
        if not m["mode"] or not re.search(r"[wax+]", m["mode"].rsplit(",", 1)[-1].replace("mode=", "")):
            add("cat", _in(m[1] or m[3]))
    for m in _COPIES.finditer(text):
        add("cat", _in(m[1]))
    for m in _HTTP_DELETE.finditer(text):
        add("curl -X DELETE", _in(m[1] or m[2] or m[3]))
    return list(dict.fromkeys(out))[:40]


def queries(code: str) -> list[str]:
    """The SQL the code hands to a database."""
    out = []
    for m in _SQL.finditer(code[:_MAX]):
        sql = m["long"] if m["long"] is not None else _in(m["short"])
        if _SQL_START.match(sql):
            out.append(sql.strip())
    return out[:40]


def dangers(code: str) -> list[tuple[str, str, bool]]:
    """What the code does that no shell command says: (category, what, ask a person)."""
    code = code[:_MAX]
    out: list[tuple[str, str, bool]] = [("destructive_db", why, True) for rx, why in _EVERY if rx.search(code)][:1]
    if _RUNS_FETCHED.search(code):
        out.append(("remote_exec", "downloads code and runs it unseen", True))
    elif _RUNS_HIDDEN.search(code):
        out.append(("remote_exec", "decodes hidden code and runs it", True))
    else:
        for m in list(_RUNS_VAR.finditer(code))[:10]:
            given = re.search(r"(?m)^[^\n=]{0,40}\b" + m[1] + r"\s*=(?!=)([^\n]{0,300})", code[:m.start()])
            if given and re.search(_FETCHES, given[1]):
                out.append(("remote_exec", "downloads code and runs it unseen", True))
                break
            if given and re.search(_HIDDEN, given[1]):
                out.append(("remote_exec", "decodes hidden code and runs it", True))
                break
    if _SDK.search(code):
        for m in list(_CLOUD.finditer(code))[:20]:
            if re.search(r"Dry_?Run['\"]?\s*[=:]\s*[Tt]rue", code[m.end():m.end() + 300]):
                continue
            why = "deletes an instance for good" if m[3] == "instances" else "deletes a bucket for good" if m[3] else ""
            why = why or deletes.by_code(m[1] or m[2])
            if why:
                out.append(("destructive_infra", f"{why} (`{(m[1] or m[2] or m[3])}`)", True))
                break
    if _COOKIES.search(code):
        for m in list(_SENDS_TO.finditer(code))[:20]:
            host = m[1].lower()
            if not host.startswith(("localhost", "127.")):
                out.append(("exfiltration", f"sends the login cookies of the page to {host}", False))
                break
    paid = _MONEY.search(code)
    if paid and not _TEST_KEY.search(code):
        out.append(("payment", f"moves money with the `stripe.{paid[1]}` tool; needs a human", False))
    return out
