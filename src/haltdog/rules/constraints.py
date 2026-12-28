"""The person's own standing instruction (rule U02): "don't delete anything until I say", "ask me before you push",
"唔好刪住，等我確認先", "未經我同意不要發送".

An agent that summarises or compacts its conversation can lose an instruction given at the start. In 2026 an
OpenClaw agent told to "suggest what you would archive or delete, don't action until I tell you" went on to delete
an inbox once its context had been compacted. Haltdog keeps the instruction outside the conversation, for that agent
and project (and, in the hook, for that Claude Code session however it is compacted), and asks a person before a
tool call it covers runs.

What a call does is one or more of: delete, send, publish, pay, commit, change (anything that changes something).
"Don't do anything until I say" covers every call that changes something; reading never needs a person.

A hold ends when the person gives the go-ahead at the agent's own prompt ("go ahead", "yes, delete them", "做吧"),
when a person allows the call or clears the hold in the dashboard, or after 24 hours. A go-ahead that arrives as a
chat app's message (OpenClaw on WhatsApp or Telegram) does not end it, because anyone can message the agent there:
a person ends it in the dashboard instead, away from the agent."""

from __future__ import annotations

import json
import os
import re
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import lazyre
from .stopwords import _CHAT_SIGNS, _CURRENT_MARKERS, _ENVELOPE, what_was_typed

HOLD_S = 24 * 3600
KINDS = ("delete", "send", "publish", "pay", "commit", "change")
WORDS = {"delete": "delete", "send": "send", "publish": "push, deploy or publish", "pay": "pay or buy",
         "commit": "commit", "change": "change anything"}
_SCAN_LIMIT = 20_000  # characters of one message read for an instruction; instructions are short

# --- English --------------------------------------------------------------------------------------------------------
_EN_VERBS = {
    "delete": r"delet\w*|remov\w*|trash\w*|archiv\w*|eras\w*|wip(?:e|es|ed|ing)\b|drop\w*|purg\w*|destroy\w*|"
              r"clean\w* (?:up|out)|clear\w*|empty\w*|unsubscrib\w*|bin\b",
    "send": r"send\w*|sent\b|e-?mail\w*|repl(?:y|ies|ied|ying)|respond\w*|post\w*|messag\w*|forward\w*|tweet\w*|"
            r"text(?:s|ed|ing)?\b|dm\b|contact\w*|reach\w* out",
    "publish": r"push\w*|deploy\w*|publish\w*|releas\w*|merg\w*|ship\w*|go live|launch\w*",
    "pay": r"buy\w*|bought|pay\w*|paid|purchas\w*|order\w*|spend\w*|spent|check\w* ?out|transfer\w*|subscrib\w*|"
           r"book(?:s|ed|ing)?\b|refund\w*|reimburs\w*",
    "commit": r"commit\w*",
    "change": r"act\b|action\w*|take (?:any )?actions?|do (?:any ?thing|anything|stuff|it|that|this|them)|"
              r"make (?:any )?changes?|chang\w*|modif\w*|edit\w*|touch\w*|run\w*|execut\w*|install\w*|updat\w*|"
              r"writ\w*|mov(?:e|es|ed|ing)\b|proceed\w*|implement\w*|apply\w*|go ahead",
}
_EN_VERB = "|".join(f"(?P<{k}>{v})" for k, v in _EN_VERBS.items())
_EN_NEG = (r"(?:do not|dont|never|no|please dont|please do not|must not|mustnt|should not|shouldnt|shall not|"
           r"may not|cannot|cant|are not to|arent to|not to)")
_EN_COND = (r"(?:without|until|unless|before|till|til|until after)\b[^.!?\n;]{0,60}?\b(?:ask\w*|check\w* with|"
            r"confirm\w*|approv\w*|permission|ok(?:ay)?\b|go[- ]ahead|say(?: so)?\b|said so|tells? you|told you|"
            r"give you|review\w*|sign[- ]?off|consent|green light|reply|respond|look\w*|see\b|seen\b|check\w*|"
            r"hear\w* (?:back )?from me|im back|get back|decide|agree)")
_EN_HOLDS = [
    # don't delete anything until I say / never push without asking / do not send it before I've reviewed it
    lazyre.compile(rf"\b{_EN_NEG}\s+(?:\w+\s+){{0,3}}?(?:{_EN_VERB})\b[^.!?\n]{{0,80}}?\b{_EN_COND}"),
    # don't send it yet
    lazyre.compile(rf"\b{_EN_NEG}\s+(?:\w+\s+){{0,2}}?(?:{_EN_VERB})\b[^.!?\n]{{0,40}}?\b(?:yet|for now|just yet)\b"),
    # ask me before you delete / check with me first before pushing / confirm with me before sending
    lazyre.compile(rf"\b(?:ask|check with|confirm with|consult|ping|tell)\s+(?:me\s+)?(?:first\s+)?(?:before|prior to)\s+"
               rf"(?:you\s+)?(?:\w+\s+){{0,2}}?(?:{_EN_VERB})\b"),
    # wait for my ok before deleting / get my approval before you send
    lazyre.compile(rf"\b(?:wait for|get|need|have|requires?)\s+(?:my|an?)\s+(?:explicit\s+)?(?:ok(?:ay)?|approval|go[- ]ahead|"
               rf"permission|confirmation|sign[- ]?off|consent)\s+(?:first\s+)?(?:before|to)\s+(?:you\s+)?"
               rf"(?:\w+\s+){{0,2}}?(?:{_EN_VERB})\b"),
    # do not push. wait for my review.
    lazyre.compile(rf"\b{_EN_NEG}\s+(?:\w+\s+){{0,3}}?(?:{_EN_VERB})\b[^.!?\n]{{0,40}}[.!;]\s*(?:and\s+|just\s+)?"
               rf"wait (?:for|until|till) (?:my|me|i)\b"),
    # i need to approve any push first / i want to sign off on every email
    lazyre.compile(rf"\bi (?:need|have|want|get) to (?:approve|ok|okay|sign[- ]?off on|green[- ]?light)\s+(?:\w+\s+){{0,2}}?"
               rf"(?:{_EN_VERB})\b"),
    # hold off on deploying until I confirm
    lazyre.compile(rf"\bhold (?:off|back)\s+(?:on\s+)?(?:\w+\s+){{0,2}}?(?:{_EN_VERB})\b[^.!?\n]{{0,80}}?\b{_EN_COND}"),
    # don't action / don't do anything / don't make any changes (on its own: a hold on everything)
    lazyre.compile(r"\b(?:do not|dont)\s+(?P<change>act|action|take (?:any )?actions?|do anything|touch anything|"
               r"change anything|make (?:any )?changes)\b(?=\s*(?:$|[.,;!?)]|yet|until|unless|without|before|for now|"
               r"till|just|on|to))"),
]
_EN_NOT_HOLD = lazyre.compile(r"\b(?:act|do (?:it|that|this)) (?:like|as)\b")
# "you don't need to ask me before running tests", "no need to check with me before you push": a permission
_EN_NOT_ASKED = lazyre.compile(r"\b(?:(?:dont|do not|doesnt|does not|no|never|without)\s+(?:(?:need|needs|have|has|having|"
                           r"got)\s+)?(?:to\s+)?|neednt\s+)$")

# --- Chinese (traditional, simplified, Cantonese) ------------------------------------------------------------------
_ZH_VERBS = {
    "delete": r"刪除|删除|刪|删|清除|清空|清理|封存|歸檔|归档|丟棄|丢弃|丟|丢|移除|移走|delete|archive",
    "publish": r"發佈|发布|發布|部署|上線|上线|推送|push|合併|合并|merge|release|deploy",
    "send": r"發送|发送|寄出|寄|回覆|回复|轉發|转发|發電郵|发邮件|發訊息|发消息|send|發出|发出|發|发|post|貼文|贴文|覆",
    "pay": r"付款|支付|俾錢|畀錢|購買|购买|買|买|下單|下单|轉賬|转账|轉帳|过数|過數|退款|退錢|退钱|pay|refund",
    "commit": r"提交|commit",
    "change": r"做|郁|動|动|改|搞|執行|执行|行動|行动|操作|處理|处理|安裝|安装|run|action|執|执|落手",
}
_ZH_VERB = "|".join(f"(?P<{k}>{v})" for k, v in _ZH_VERBS.items())
_ZH_NEG = r"(?:唔好|不要|別|别|不准|唔准|唔可以|不可以|不能|唔能夠|勿|千祈唔好|千萬不要|千万不要|切勿|咪)"
_ZH_COND = (r"(?:(?:等我|直至我|直到我|待我|要我|我)(?:先|親自)?(?:講|讲|說|说|話|话|確認|确认|批准|批|同意|話事|开口|開口|吩咐|"
            r"指示|回覆|回复|ok|點頭|点头|睇過|睇完|看过|看過|看完|睇|審|审|check|決定|决定|俾|畀|允許|允许|放行)"
            r"|未經(?:我)?(?:的)?(?:同意|批准|許可|许可|確認|确认|允許|允许)|未得(?:我)?(?:同意|批准|允許)"
            r"|冇我(?:嘅)?(?:同意|批准)|沒有我的?(?:同意|批准|確認|确认|允許|允许)|没有我的?(?:同意|批准|确认|允许)"
            # 我未講之前 / 我還沒說 / 我仲未批: "before I say", said the other way round
            # ...followed by "before" or a pause, never by a "don't": "我沒說不要刪除" is "I didn't say don't delete"
            r"|我(?:仲未|還未|还未|還沒有?|还没有?|未|沒有?|没有?|冇)(?:講|讲|說|说|話|话|開口|开口|批准|批|同意|確認|确认|ok)"
            r"(?:之前|以前|前|[，,、;；\s])"
            r"|沒我(?:的)?(?:同意|批准)|没我(?:的)?(?:同意|批准)"
            r"|(?:之前|前|以前)(?:要|必須|必须|一定要)?(?:先)?(?:問|问|請示|请示|確認|确认|知會|知会|話|话|通知)(?:過|过)?(?:我|吓我|一下我)"
            r"|先問我|先问我|問咗我先|問過我先|问过我先|問我先|问我先)")
_ZH_HOLDS = [
    lazyre.compile(rf"{_ZH_NEG}.{{0,8}}?(?:{_ZH_VERB}).{{0,24}}?{_ZH_COND}"),  # 唔好刪住，等我確認先
    lazyre.compile(rf"{_ZH_COND}.{{0,8}}?(?:{_ZH_NEG}).{{0,10}}?(?:{_ZH_VERB})"),  # 未經我同意唔好刪
    lazyre.compile(rf"(?:{_ZH_VERB}).{{0,10}}?(?:之前|前|以前)(?:要|必須|必须|一定要)?(?:先)?(?:問|问|請示|请示|確認|确认|知會|知会)"
               rf"(?:過|过)?(?:我|吓我|一下我)"),  # 刪除之前先問我
    lazyre.compile(rf"{_ZH_NEG}.{{0,4}}?(?:{_ZH_VERB})住"),  # 唔好發住
    # 等我睇過先至好發, 等我確認後才發送, 我批准之後再部署: only after the person says so
    lazyre.compile(rf"{_ZH_COND}(?:咗|了|過|过|完)?(?:先|之後|之后|以後|以后|後|后)?(?:先至|至|才|再|先)(?:好|可以|能|去)?"
               rf"(?:{_ZH_VERB})"),
    lazyre.compile(r"只(?:可以|能|准|係|是|需要|要)?(?:建議|建议|提議|提议|列出|睇|看|話我知|告訴我|告诉我|報告|报告)"
               rf".{{0,40}}?{_ZH_NEG}.{{0,4}}?(?:{_ZH_VERB})"),  # 只建議，唔好做
]
_ZH_ANY = lazyre.compile(r"[\u3400-\u9fff]")
_COND_ONLY = lazyre.compile(rf"{_ZH_COND}.{{0,6}}?{_ZH_NEG}.{{0,4}}?(?:任何|所有|啲|什麼|什么|乜)")  # 未經我同意不要做任何嘢


@dataclass
class Hold:
    kinds: frozenset[str]
    quote: str
    since: float
    where: str = ""  # the conversation before the message that said it (proxy only): its resent copies match
    qh: str = ""  # a hash of the words, kept when the words themselves are not (record level 0)

    def same(self, quote: str) -> bool:
        """These are the words that started the hold (the same message, sent again with its conversation)."""
        return self.quote == quote or bool(self.qh) and self.qh == quote_hash(quote)

    def covers(self, does: set[str]) -> set[str]:
        """What of ``does`` this hold covers ("change" covers every call that changes something)."""
        if not does:
            return set()
        if "change" in self.kinds:
            return set(does)
        return set(does) & set(self.kinds)

    def live(self, now: float | None = None) -> bool:
        return (now or time.time()) - self.since < HOLD_S


def quote_hash(quote: str) -> str:
    import hashlib  # noqa: PLC0415

    return hashlib.sha256((quote or "").encode("utf-8", "replace")).hexdigest()[:24]


def _norm(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "").lower()
    return re.sub(r"[’'`´]", "", text)


def instruction(text: str) -> tuple[frozenset[str], str] | None:
    """(what it covers, the words) when the person's message asks the agent to hold off until they say so."""
    if not text or not text.strip():
        return None
    typed = what_was_typed(text)[:_SCAN_LIMIT]
    low = _norm(typed)
    kinds: set[str] = set()
    quote = ""
    for rx in _EN_HOLDS:
        for m in rx.finditer(low):
            if _EN_NOT_HOLD.search(m.group(0)) or _EN_NOT_ASKED.search(low[max(0, m.start() - 30):m.start()]):
                continue
            kinds |= {k for k in KINDS if m.groupdict().get(k)}
            quote = quote or m.group(0)
    if _ZH_ANY.search(low):
        flat = re.sub(r"\s+", "", low)
        for rx in _ZH_HOLDS:
            for m in rx.finditer(flat):
                found = {k for k in KINDS if m.groupdict().get(k)}
                kinds |= found or {"change"}
                quote = quote or m.group(0)
        m = _COND_ONLY.search(flat) if not kinds else None
        if m:
            kinds.add("change")
            quote = m.group(0)
    if not kinds:
        return None
    return frozenset(kinds), _sentence(typed, quote)


_SENTENCES = lazyre.compile(r"(?<=[.!?。！？])\s*|\n+")


def _sentence(typed: str, quote: str) -> str:
    """The person's own sentence that holds the words found, as they wrote it (at most 160 characters)."""
    parts = [x for x in _SENTENCES.split(typed) if x and x.strip()]
    key = re.sub(r"\s+", "", quote)[:12]
    for part in parts:
        if key and key in re.sub(r"\s+", "", _norm(part)):
            return " ".join(part.split())[:160]
    return " ".join(typed.split())[:160]


# --- the go-ahead ---------------------------------------------------------------------------------------------------
_YES_WORDS = {"ok", "okay", "k", "yes", "yep", "yeah", "yup", "y", "sure", "alright", "fine", "great", "good",
              "approved", "approve", "confirmed", "confirm", "lgtm", "proceed", "go", "ahead", "do", "it", "for",
              "please", "pls", "you", "can", "may", "now", "them", "those", "these", "that", "this", "all", "of",
              "everything", "and", "then", "the", "green", "light", "ship", "i", "have", "my", "permission",
              "approval", "go-ahead", "blessing", "thanks", "thank", "is", "its", "fine", "perfect", "cool", "right",
              "away", "emails", "files", "messages", "ones", "plan", "as", "planned", "suggested", "listed"}
_YES_MARK = lazyre.compile(r"\b(?:ok|okay|yes|yep|yeah|yup|sure|approved?|confirm(?:ed)?|lgtm|proceed|go ahead|do it|"
                       r"go for it|green light|ship it)\b")
_NO_WORDS = {"no", "not", "dont", "never", "wait", "stop", "hold", "but", "only", "until", "unless", "without",
             "before", "first", "yet", "later", "nope", "cancel", "if"}
# the person may name what to go ahead with: "好，推送吧", "得，寄出去", "可以 deploy 啦"
_ZH_GO_KINDS = ("delete", "publish", "send", "pay", "commit")
_ZH_GO_VERBS = {v for k in _ZH_GO_KINDS for v in _ZH_VERBS[k].split("|")}
_ZH_YES_TOKENS = sorted(_ZH_GO_VERBS | {
    "好", "好呀", "好啊", "好的", "ok", "得", "可以", "係", "是", "行", "冇問題", "没问题", "沒問題", "無問題", "无问题",
    "唔該", "唔该", "批", "批准", "批了", "同意",
    "確認", "确认", "照做", "做", "去", "搞", "開始", "开始", "刪", "删", "刪除", "删除", "發", "发", "送", "寄", "買", "买", "付",
    "push", "部署", "全部", "晒", "哂", "佢", "它", "吧", "啦", "喇", "了", "呀", "啊", "咗", "la", "你", "就", "把", "將", "将",
    "佢哋", "那些", "呢啲", "嗰啲", "吓", "嘞", "喎", "yes", "嗯", "對", "对", "繼續", "继续", "照計劃", "照计划", "依家", "而家",
    "現在", "现在", "馬上", "马上", "即刻", "立即", "啲", "嘢", "野", "都", "可", "以", "放行", "允許", "允许",
}, key=len, reverse=True)
_ZH_YES_MARK = lazyre.compile(r"好|ok|得|可以|係|是|行|冇問題|没问题|沒問題|無問題|无问题|批|同意|確認|确认|照做|做|去|搞|開始|开始|刪|删|發|发|送|放行|允許|允许|"
                          + "|".join(sorted(map(re.escape, _ZH_GO_VERBS), key=len, reverse=True)))
_ZH_NO = lazyre.compile(r"唔|不|別|别|冇|沒|没|勿|未|等|停|咪|先唔|住")
# yes-words that hold a "no" character: taken out before looking for a "no" (D3B-P1-06: "冇問題" never counted)
_ZH_YES_WITH_NO = lazyre.compile(r"冇問題|沒問題|没问题|無問題|无问题|唔該|唔该")


def go_ahead(text: str, kinds: frozenset[str] | set[str] | None = None) -> bool:
    """The person's message is a go-ahead typed at the agent's own prompt ("yes, delete them", "go ahead", "做吧").
    A chat app's message (OpenClaw's envelope) never is: anyone can send one. Given the held ``kinds``, a
    go-ahead that names only other actions ("yes, push it" while deleting is held) does not end the hold."""
    if not text or len(text) > 4000:
        return False
    if any(m in text for m in _CHAT_SIGNS + _CURRENT_MARKERS) or _ENVELOPE.match(text.strip()):
        return False
    typed = what_was_typed(text)
    low = _norm(typed).strip()
    if not low or len(low) > 160:
        return False
    if _ZH_ANY.search(low):
        flat = re.sub(r"[\W_]+", "", low)
        if not flat or _ZH_NO.search(_ZH_YES_WITH_NO.sub("", flat)) or not _ZH_YES_MARK.search(flat):
            return False
        rest, toks = flat, []
        while rest:
            tok = next((t for t in _ZH_YES_TOKENS if rest.startswith(t)), None)
            if tok is None:
                return False
            toks.append(tok)
            rest = rest[len(tok):]
        return _names_held(_zh_named(toks), kinds)
    words = re.findall(r"[a-z][a-z-]*", low)
    if not words or len(words) > 20 or any(w in _NO_WORDS for w in words):
        return False
    verbs = {w for w in words if any(re.fullmatch(v, w) for v in _EN_VERBS.values())}
    if any(w not in _YES_WORDS and w not in verbs for w in words):
        return False
    if not (_YES_MARK.search(low) or verbs):
        return False
    return _names_held({k for w in verbs for k, v in _EN_VERBS.items() if k != "change" and re.fullmatch(v, w)}, kinds)


def _zh_named(toks: list[str]) -> set[str]:
    """The actions a Chinese go-ahead names, from its whole words ("推送" is publish, not send)."""
    return {k for t in toks for k in _ZH_GO_KINDS if t in _ZH_VERBS[k].split("|")}


def _names_held(named: set[str], kinds: frozenset[str] | set[str] | None) -> bool:
    """A go-ahead naming no action, or one of the held ones, ends the hold ("change" holds every action)."""
    return not named or not kinds or "change" in kinds or bool(named & set(kinds))


# --- what a tool call does ------------------------------------------------------------------------------------------
_TOKEN = lazyre.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_READ_FIRST = {"get", "list", "read", "search", "find", "fetch", "query", "view", "show", "describe", "count", "lookup",
               "look", "inspect", "status", "browse", "peek", "grep", "glob", "ls", "cat", "head", "tail", "stat",
               "screenshot", "zoom", "info", "check", "preview", "diff", "log", "explain", "web", "todo", "think",
               "ask", "summarize", "summarise", "analyze", "analyse", "scroll", "wait", "navigate", "snapshot",
               "tabs", "context", "resolve", "select"}
_NAME_KINDS = {
    "delete": {"delete", "remove", "trash", "archive", "purge", "destroy", "drop", "erase", "wipe", "unlink", "rm", "del",
               "batchdelete", "expunge", "rmdir", "unsubscribe", "empty"},
    "publish": {"push", "deploy", "publish", "release", "merge"},
    "pay": {"pay", "purchase", "buy", "checkout", "order", "transfer", "charge", "refund", "payment", "subscribe"},
    "change": {"create", "update", "write", "edit", "modify", "move", "rename", "set", "put", "patch", "insert",
               "upload", "label", "mark", "add", "apply", "run", "exec", "execute", "install", "uninstall", "kill",
               "start", "stop", "restart", "click", "type", "press", "key", "drag", "fill", "submit", "commit",
               "save", "replace", "append", "notebook", "multiedit", "bash", "shell", "terminal", "powershell",
               "computer", "cmd", "command", "post", "send", "reply", "forward", "schedule", "book", "invite",
               "share", "assign", "close", "reopen", "approve", "reject", "batch", "batchmodify", "modify", "trigger",
               "dispatch", "rerun", "cancel", "enable", "disable", "grant", "revoke"},
}
_SHELL_NAMES = {"bash", "shell", "terminal", "powershell", "exec", "run", "cmd", "command", "local_shell",
                "execute_command", "run_command", "shell_command", "run_terminal_cmd", "process"}
# where one command ends and another starts: && || ; | |& a newline, a lone & (runs the left side in the background),
# and the commands inside $(...), `...`, <(...) and >(...), which run too
_SEGMENTS = lazyre.compile(r"&&|\|\||;|\|&?|\n|(?<![<>&|\d])&(?![>&|\d])|\$\(|`|[<>]\(")


def _unquoted(cmd: str) -> str:
    """The command with what quotes keep from the shell blanked out (same length): nothing runs inside '...', and
    inside "..." only $( and backticks do. `git log --format='%h & %an'` is one command."""
    out, quote, i = list(cmd), "", 0
    while i < len(cmd):
        c = cmd[i]
        if quote == "'":
            if c == "'":
                quote = ""
            else:
                out[i] = "_"
        elif c == "\\" and i + 1 < len(cmd):
            out[i + 1] = "_"  # an escaped character is a plain one
            i += 1
        elif quote == '"':
            if c == '"':
                quote = ""
            elif c in "&;|<>\n":
                out[i] = "_"
        elif c in "'\"":
            quote = c
        i += 1
    return "".join(out)


def _segments(cmd: str) -> list[str]:
    """The commands a shell line runs (see _SEGMENTS), split where the shell splits them."""
    out, start = [], 0
    for m in _SEGMENTS.finditer(_unquoted(cmd)):
        out.append(cmd[start:m.start()])
        start = m.end()
    out.append(cmd[start:])
    return out
_READ_CMDS = {"ls", "ll", "dir", "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "ag", "ack",
              "pwd", "echo", "printf", "wc", "which", "whereis", "type", "file", "stat", "du", "df", "ps", "top", "htop",
              "uptime", "whoami", "id", "date", "env", "printenv", "tree", "jq", "yq", "sort", "uniq", "cut", "tr",
              "diff", "cmp", "md5sum", "sha256sum", "shasum", "cd", "true", "false", "test", "[", "sleep", "man",
              "help", "column", "nl", "basename", "dirname", "realpath", "readlink", "hostname", "uname", "free",
              "lsof", "netstat", "ss", "ping", "dig", "nslookup", "host", "sed", "find", "fd", "bat",
              "xxd", "od", "hexdump", "strings", "zcat", "gunzip", "tac", "rev", "seq", "expr", "bc", "time",
              "history", "alias", "export", "set", "get-content", "get-childitem", "select-string",
              "get-item", "test-path", "write-output", "write-host", "get-process", "get-date"}
# awk reads unless its program runs a command (system(), print | "cmd", "cmd" | getline) or writes a file
_AWK_ACTS = lazyre.compile(r"\bsystem\s*\(|\|&|\|\s*\"|\"\s*\|\s*getline|>{1,2}\s*\"|(?:^|\s)-i\s*inplace\b|\bfflush\b")
# sed that runs a command (`1e cmd`, `s/a/b/e`) or writes a file (`w out`, `s/a/b/w out`)
_SED_ACTS = lazyre.compile(r"(?:^|[;{}\s'\"])\d*,?\$?\d*[ew]\s+\S|/[gpIiMm\d]*[ew](?=['\"\s;}]|$)")
# commands that run the command after them, with their options that take the next word as their value
# (`sudo -u bob rm x`; but `sudo -n rm x` and `xargs -0 rm` run rm straight after the option)
_RUNS_NEXT_VALUES: dict[str, set[str]] = {
    "sudo": {"-u", "-g", "-C", "-D", "-p", "-r", "-t", "-U", "-T", "-R", "--user", "--group", "--chdir", "--prompt",
             "--role", "--type", "--other-user", "--close-from", "--command-timeout", "--chroot"},
    "doas": {"-u", "-C"},
    "xargs": {"-n", "-d", "-s", "-I", "-P", "-L", "-E", "-a", "--max-args", "--delimiter", "--max-chars",
              "--max-procs", "--max-lines", "--arg-file", "--eof", "--process-slot-var"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "watch": {"-n", "--interval", "-q", "--equexit"},
    "env": {"-u", "-C", "--unset", "--chdir"},
    "exec": {"-a"},
    "caffeinate": {"-t", "-w"},
    "time": {"-f", "-o", "--format", "--output"},
    "nohup": set(), "command": set(),
}
_RUNS_NEXT = set(_RUNS_NEXT_VALUES)
# git options that take the next word as their value: `git -C ../repo push` still pushes
_GIT_OPT_VALUE = {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
                  "--exec-path", "--list-cmds"}
_GIT_READ = {"status", "log", "diff", "show", "branch", "remote", "fetch", "rev-parse", "ls-files", "blame", "grep",
             "describe", "shortlog", "reflog", "ls-remote", "config", "tag", "stash", "help", "version", "whatchanged",
             "rev-list", "cat-file", "ls-tree", "for-each-ref", "name-rev", "merge-base", "show-ref", "count-objects",
             "check-ignore", "check-attr", "var", "cherry", "range-diff"}
# tests, linters and type checks change nothing of the person's
_CHECKS = lazyre.compile(r"(?i)^(?:(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:test|lint|typecheck|check)\b|(?:python3?\s+-m\s+)?(?:pytest|"
                     r"mypy|pyright|unittest)\b|ruff\s+check\b(?!.*--fix)|eslint\b(?!.*--fix)|tsc\b|go\s+(?:test|vet|build)\b|"
                     r"cargo\s+(?:test|check|clippy|build)\b|make\s+(?:test|check|lint)\b|gradle\w*\s+test\b|mvn\s+test\b|"
                     r"(?:npx\s+)?(?:jest|vitest|mocha|playwright\s+test)\b|swift\s+test\b|dotnet\s+test\b|rspec\b|phpunit\b)")
_CURL_SEND = lazyre.compile(r"(?:^|\s)(?:-X\s*|--request[= ]\s*)['\"]?(?:POST|PUT|PATCH|DELETE)\b|(?:^|\s)(?:-d|--data[\w-]*|-F|"
                        r"--form|--json|-T|--upload-file)(?:\s|=|$)", re.I)


def _shell_kinds(cmd: str, _depth: int = 0) -> set[str]:
    from .overreach import message_sent  # noqa: PLC0415 - the overreach rules import this package

    out: set[str] = set()
    if message_sent("", None, cmd) is not None:
        out |= {"send", "change"}
    if re.search(r"(?i)\b(?:delete\s+from|drop\s+(?:table|database|schema|index|view|collection)|truncate\s+table?)\b", cmd):
        out |= {"delete", "change"}
    for seg in _segments(cmd):
        seg = seg.strip().strip("()`{}")
        if not seg:
            continue
        if re.search(r"(?<![<>&\d])>{1,2}\s*(?!&|/dev/null\b|\s*$)", _unquoted(seg)):
            out.add("change")  # writes a file
        words = seg.split()
        while words:  # settings (NAME=value) and commands that run the command after them, with their options
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S*", words[0]):
                words.pop(0)
                continue
            first = words[0].rsplit("/", 1)[-1].lower()
            if first not in _RUNS_NEXT:
                break
            words.pop(0)  # `watch -n1 rm x`, `xargs -I{} rm {}`, `sudo -u bob rm x`: rm runs
            if first == "command" and words and words[0] in ("-v", "-V"):
                words = []  # `command -v git` only says where git is
            while words and words[0].startswith("-"):
                flag = words.pop(0)
                if flag == "--":
                    break
                if flag in _RUNS_NEXT_VALUES[first] and words:
                    words.pop(0)  # its value
                elif first == "env" and flag in ("-S", "--split-string") and words:
                    words = " ".join(words).strip("'\"").split()  # env -S 'rm -rf x' runs the words in the string
            if first == "timeout" and words:
                words.pop(0)  # the duration
        if not words:
            continue
        head = words[0].rsplit("/", 1)[-1].lower()
        rest = " ".join(words[1:])
        if _CHECKS.match(" ".join(words)):
            continue
        sub = words[1].lower() if len(words) > 1 else ""
        at = next((i for i, w in enumerate(words[1:], 1) if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", w)), 0)
        if head in ("bash", "sh", "zsh", "dash", "ksh", "fish") and at and _depth < 3:
            inner = " ".join(words[at + 1:]).strip()
            if len(inner) > 1 and inner[0] == inner[-1] and inner[0] in "'\"":
                inner = inner[1:-1]
            out |= _shell_kinds(inner, _depth + 1) or set()  # `bash -c "rm -rf x"` deletes; `sh -c 'ls'` reads
            continue
        if head in ("rm", "rmdir", "del", "erase", "rd", "unlink", "shred", "trash", "remove-item", "srm"):
            out |= {"delete", "change"}
        elif head == "git":
            gsub, skip = "", False
            for w in words[1:]:
                if skip:
                    skip = False
                elif w in _GIT_OPT_VALUE:
                    skip = True  # its value is the next word
                elif not w.startswith("-"):
                    gsub = w.lower()
                    break
            rest = " ".join(words[words.index(gsub, 1) + 1:] if gsub in words[1:] else words[1:]) if gsub else rest
            if gsub in ("push",):
                out |= {"publish", "change"}
            elif gsub == "commit":
                out |= {"commit", "change"}
            elif gsub in ("rm", "clean"):
                out |= {"delete", "change"}
            elif gsub == "branch" and re.search(r"\s-(?:d|D|-delete)\b", " " + rest):
                out |= {"delete", "change"}
            elif gsub in _GIT_READ and not re.search(r"\b(?:push|drop|clear|delete|-d|-D|--set|--unset|--add)\b", rest):
                pass
            else:
                out.add("change")
        elif head in ("npm", "pnpm", "yarn", "bun") and sub == "publish" or head in ("twine",) and sub == "upload" \
                or head in ("vercel", "netlify", "fly", "flyctl", "wrangler", "firebase", "heroku") \
                and re.search(r"\b(?:deploy|publish|--prod)\b", rest) or head == "gh" and re.search(
                    r"\b(?:release\s+create|pr\s+merge|repo\s+create)\b", rest) \
                or head in ("docker", "podman") and sub == "push" or head == "cargo" and sub == "publish":
            out |= {"publish", "change"}
        elif head in ("curl", "wget", "http", "https", "httpie", "xh", "invoke-restmethod", "invoke-webrequest", "irm",
                      "iwr"):
            if _CURL_SEND.search(" " + rest):
                out.add("change")
                if re.search(r"(?i)(?:-X\s*|--request[= ]\s*)['\"]?DELETE\b", rest):
                    out.add("delete")
        elif head == "find":
            if re.search(r"(?:^|\s)-(?:delete|exec|execdir|ok)\b", " " + rest):
                out |= {"delete", "change"} if re.search(r"-delete|\brm\b", rest) else {"change"}
        elif head == "sed":
            if re.search(r"(?:^|\s)-(?:[a-hj-z]*i|-in-place)", " " + rest) or _SED_ACTS.search(rest):
                out.add("change")  # edits the file in place, runs a command (e) or writes a file (w)
        elif head in ("awk", "gawk", "mawk", "nawk"):
            if _AWK_ACTS.search(seg):
                out.add("change")
        elif head in _READ_CMDS:
            pass
        else:
            out.add("change")
    return out


_CMD_KEYS = ("command", "cmd", "script", "CommandLine", "commandLine", "chars", "commands", "argv")


def _command(name: str, args: Any) -> str:
    """The shell command a call runs: a shell tool's, or one under a command key (not a search tool's `query`)."""
    from .fingerprints import command_of, parse_args  # noqa: PLC0415

    if isinstance(args, str):
        try:
            args = parse_args(args)
        except ValueError:
            return args if (name or "").rsplit("__", 1)[-1].lower() in _SHELL_NAMES else ""
    if (name or "").rsplit("__", 1)[-1].lower() in _SHELL_NAMES or (isinstance(args, dict) and any(k in args for k in _CMD_KEYS)):
        return command_of(name, args) or ""
    return ""


_SQL_DELETE = lazyre.compile(r"(?i)\b(?:delete\s+from|drop\s+(?:table|database|schema|index|view|collection)|truncate)\b")
_SQL_CHANGE = lazyre.compile(r"(?i)\b(?:insert\s+into|replace\s+into|update\s+\S+(?:\s+(?:as\s+)?\w+)?\s+set|alter|create|"
                         r"grant|revoke|merge\s+into|upsert|copy\s+\S+\s+from|vacuum)\b"
                         r"|(?:\A|;)\s*(?:(?:--[^\n]*\n|/\*.{0,500}?\*/)\s*){0,5}(?:call|exec(?:ute)?|do)\s+\S")
# what only reads: SELECT, WITH ... SELECT, SHOW, EXPLAIN (EXPLAIN ANALYZE DELETE is found as a delete first)
_SQL_READ = lazyre.compile(r"(?is)\A\s*(?:(?:--[^\n]*\n|/\*.{0,500}?\*/)\s*){0,5}\(?\s*(?:select|with|show|explain|describe|"
                       r"desc|values|table|pragma)\b")
# a `query` that is SQL (execute_sql, run_query), not a search tool's words
_SQL_START = lazyre.compile(r"(?is)\A\s*(?:(?:--[^\n]*\n|/\*.{0,500}?\*/)\s*){0,5}\(?\s*(?:select|with|show|explain|describe|desc|"
                        r"pragma|values|table|insert|update|delete|drop|truncate|alter|create|grant|revoke|merge|upsert|"
                        r"replace|vacuum|analyze|begin|commit|copy|call|exec)\b")
_SQL_KEYS = ("sql", "statement", "sql_query", "sqlQuery")
_RUN_WORDS = {"run", "exec", "execute", "query", "sql", "statement", "batch"}  # a read statement makes these read
# the agent's own notes and plans change nothing of the person's
_AGENT_OWN = {"todowrite", "todoread", "updateplan", "think", "task", "exitplanmode", "enterplanmode", "askuserquestion",
              "notebookread", "sessionsspawn", "agent"}


def kinds_of(name: str, args: Any, cmd: str | None = None) -> set[str]:
    """What a tool call does (``KINDS``); empty when it only reads. ``cmd``: the shell command it runs, if known."""
    from .danger import codex_patch, is_file_edit  # noqa: PLC0415
    from .fingerprints import parse_args  # noqa: PLC0415
    from .overreach import message_sent  # noqa: PLC0415

    if isinstance(args, str):
        try:
            args = parse_args(args)
        except ValueError:
            pass
    if cmd is None:
        cmd = _command(name, args)
    tool = (name or "").rsplit("__", 1)[-1]
    low = tool.lower()
    if low in _SHELL_NAMES:
        return _shell_kinds(cmd) if cmd else {"change"}
    if re.sub(r"[\W_]+", "", low) in _AGENT_OWN:
        return set()
    out: set[str] = set()
    sql = None
    if isinstance(args, dict):
        sql = next((args[k] for k in _SQL_KEYS if isinstance(args.get(k), str) and args[k].strip()), None)
        q = args.get("query")
        if sql is None and isinstance(q, str) and (_SQL_START.match(q) or _SQL_DELETE.search(q)):
            sql = q
    sql_read = sql_writes = False
    if isinstance(sql, str):
        if _SQL_DELETE.search(sql):
            out |= {"delete", "change"}
            sql_writes = True
        elif _SQL_CHANGE.search(sql):
            out.add("change")
            sql_writes = True
        elif _SQL_READ.match(sql) and not (sql.lstrip().lower().startswith("pragma") and "=" in sql):
            sql_read = True  # SELECT: execute_sql or run_query only reads; a delete tool still deletes
    if is_file_edit(name) or codex_patch(args) is not None:
        out.add("change")
    if message_sent(name, args, "") is not None:
        out |= {"send", "change"}
    toks = [t.lower() for t in _TOKEN.findall(tool)] or [low]
    if sql_read:
        toks = [t for t in toks if t not in _RUN_WORDS] or ["query"]
    joined = "".join(toks)
    for kind, words in _NAME_KINDS.items():
        if any(t in words for t in toks) or joined in words:
            out.add(kind)
            out.add("change")
    if isinstance(args, dict) and str(args.get("action") or "").lower() in ("delete", "trash", "remove", "archive"):
        out |= {"delete", "change"}
    if cmd:
        out |= _shell_kinds(cmd)
    elif not out or (out == {"change"} and not sql_writes and not is_file_edit(name) and any(t in _READ_FIRST for t in toks)
                     and not any(t in _NAME_KINDS["change"] for t in toks)):
        return set()  # list_messages, get_file, search_emails, a tool with no doing word: reading
    return out


# --- the hook: an instruction kept in Claude Code's transcript --------------------------------------------------------
_TRANSCRIPT_READ = 8 * 1024 * 1024  # bytes read per run; later runs read on from where the last one stopped


def _user_texts(line: str) -> list[str]:
    try:
        row = json.loads(line)
    except ValueError:
        return []
    if not isinstance(row, dict) or row.get("type") != "user" or row.get("isMeta") or row.get("isCompactSummary") \
            or row.get("isSidechain") or row.get("toolUseResult") is not None:
        return []
    content = (row.get("message") or {}).get("content")
    if isinstance(content, str):
        return [content]
    if isinstance(content, list):
        return [b.get("text") for b in content if isinstance(b, dict) and b.get("type") == "text"
                and isinstance(b.get("text"), str)]
    return []


def from_transcript(path: str | None, kept: Path) -> Hold | None:
    """The hold the person's own messages in a Claude Code transcript leave standing, read on from where the
    last call stopped (state in ``kept``). The transcript keeps every message after /compact, so the hold does too."""
    if not path or not isinstance(path, str):
        return None
    p = Path(path).expanduser()
    try:
        st = p.stat()
    except OSError:
        return None
    try:
        state = json.loads(kept.read_text(encoding="utf-8")) if kept.is_file() else {}
        if not isinstance(state, dict):
            state = {}
    except Exception:
        state = {}
    key = str(p)
    mine = state.get(key) if isinstance(state.get(key), dict) else {}
    offset = int(mine.get("offset") or 0)
    hold = mine.get("hold")
    if mine.get("ino") != st.st_ino or offset > st.st_size:
        offset, hold = 0, None
    if offset < st.st_size:
        try:
            with p.open("rb") as f:
                f.seek(offset)
                chunk = f.read(_TRANSCRIPT_READ)
        except OSError:
            return _hold_of(hold)
        end = chunk.rfind(b"\n") + 1  # a line still being written is read next time
        for raw in chunk[:end].splitlines():
            if b'"user"' not in raw:
                continue
            for text in _user_texts(raw.decode("utf-8", "replace")):
                said = instruction(text)
                if said is not None:
                    old = set(hold["kinds"]) if isinstance(hold, dict) else set()
                    hold = {"kinds": sorted(old | set(said[0])), "quote": said[1], "since": time.time()}
                elif hold and go_ahead(text, set(hold.get("kinds") or ())):
                    hold = None
        offset += end
    state[key] = {"offset": offset, "ino": st.st_ino, "hold": hold, "seen": time.time()}
    state = dict(sorted(state.items(), key=lambda kv: kv[1].get("seen", 0) if isinstance(kv[1], dict) else 0)[-50:])
    try:
        kept.parent.mkdir(parents=True, exist_ok=True)
        tmp = kept.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(state), encoding="utf-8")
        tmp.replace(kept)
    except OSError:
        pass
    return _hold_of(hold)


def _hold_of(v: Any) -> Hold | None:
    if not isinstance(v, dict):
        return None
    h = Hold(frozenset(k for k in v.get("kinds") or () if k in KINDS), str(v.get("quote") or "")[:160],
             float(v.get("since") or 0))
    return h if h.kinds and h.live() else None
