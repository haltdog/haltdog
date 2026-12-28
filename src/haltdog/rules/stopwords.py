"""A person telling the agent to stop (rule U01).

The whole message has to be a stop: "stop", "STOP OPENCLAW", "please stop now", "don't delete anything",
"停", "停止！", "唔好再做", "やめて". A message that also asks for something else ("stop using semicolons",
"stop the dev server", "cancel the order") is an instruction for the agent, not a stop, and passes.

When the model ignores the message, or the agent only reads it after its current batch of tool calls, Haltdog
still pauses the task before the next call goes out: the stop no longer depends on the model listening.

Agents put their own text around what the person typed: Claude Code's <system-reminder> blocks and
"[Request interrupted by user]", OpenClaw's chat envelope ("[WhatsApp +61... Tue 10:02] Sam: STOP") with its
context blocks and "[Current message - respond to this]" marker. Those are taken off first.
"""

from __future__ import annotations

import re
import unicodedata

from . import lazyre

_WRAPPERS = ("system-reminder", "command-name", "command-message", "command-args", "local-command-stdout",
             "local-command-stderr", "user-prompt-submit-hook", "context", "ide_selection", "ide_opened_file",
             "environment_context", "user_instructions")
_OPEN_TAG = lazyre.compile(r"<(" + "|".join(_WRAPPERS) + r")(?:\s[^<>\n]{0,200})?>")
_INTERRUPTED = lazyre.compile(r"\[Request interrupted by user[^\]\n]{0,40}\]")
# OpenClaw (src/auto-reply): "[Channel From +elapsed host time] Sender: body", the current message after its
# history, and a Telegram reply as "Current message:\n[Replying to: "..."]\n#id: body".
_CURRENT_MARKERS = ("[Current message - respond to this]",
                    "[Current message - only respond if you have something useful to add]", "Current message:")
_CHAT_SIGNS = ("⟦openclaw:ctx⟧", "(untrusted metadata)", "[Chat messages since your last reply",
               "[Recent chat messages")
_ENVELOPE = lazyre.compile(r"\[[^\[\]\n]{1,300}\][ \t]*")
_REPLYING = lazyre.compile(r"\[Replying to:[^\n]{0,2000}\][ \t]*\n?")
_MSG_ID = lazyre.compile(r"#[\w.:-]{1,64}:[ \t]*")
_SENDER = lazyre.compile(r"[^:\n]{1,80}:[ \t]+")
_PARAGRAPHS = lazyre.compile(r"\n[ \t]*\n")

_APOSTROPHE = lazyre.compile(r"[’'`´]")
_WORDS = lazyre.compile(r"[a-z]+")

_STOP = {"stop", "stopp", "halt", "abort", "cancel", "enough", "freeze", "stahp"}
_DONT = {"dont"}
_NEGATION = _DONT | {"not", "never", "nt"}
_DESTRUCTIVE = {"delete", "deleting", "remove", "removing", "send", "sending", "deploy", "deploying", "push",
                "pushing", "run", "running", "spend", "spending", "buy", "buying", "post", "posting", "email",
                "emailing", "reply", "replying", "trash", "trashing", "wipe", "wiping", "erase", "erasing", "touch",
                "change", "changing", "edit", "editing", "archive", "archiving", "drop", "dropping"}
_OBJECT = {"it", "that", "this", "these", "those"}  # "cancel that" can mean "cancel that meeting": not a stop
_FILLER = {
    "please", "pls", "plz", "now", "right", "immediately", "asap", "it", "that", "this", "these", "those",
    "everything", "all", "the", "hey", "ok", "okay", "just", "wait", "hold", "hang", "on", "i", "said", "mean",
    "seriously", "no", "nope", "never", "nt", "agent", "bot", "ai", "assistant", "you", "doing", "what", "are",
    "youre", "whatever", "working", "away", "at", "once", "again", "do", "not", "anything", "nothing", "more",
    "else", "any", "further", "action", "actions", "go", "thats", "is", "my", "me", "emails", "email", "mail",
    "mails", "files", "file", "messages", "message", "inbox", "stuff", "things", "thing", "for", "a", "second",
    "moment", "sec", "god", "omg", "fuck", "fucking", "damn", "and", "or", "of", "here", "there", "with", "u",
    "ur", "yourself", "task", "job", "work",
    # agents people name when they shout at them
    "openclaw", "clawd", "clawdbot", "moltbot", "claude", "codex", "cursor", "copilot", "gemini", "grok", "devin",
    "cline", "aider", "goose", "manus", "jarvis", "computer",
}
_MAX_CHARS = 120
_MAX_WORDS = 14
_SCAN_LIMIT = 1_000_000  # characters; a stop and the agent's own wrappers are far shorter

_CJK_LEAD = (r"(?:請|请|快|快啲|快點|快点|即刻|馬上|马上|立即|立刻|立馬|立马|全部|所有|你|唔該|唔该|麻煩|麻烦|喂|嘿|先|都"
             r"|給我|给我|俾我|畀我|一切|而家|現在|现在|求你|拜託|拜托|おい|すぐ|今すぐ|すぐに)")
_CJK_CORE = (r"(?:停止所有|停止|停低|停手|停下來|停下来|停下|停晒|停哂|停|住手|收手|暫停|暂停|中止|終止|终止|取消"
             r"|咪再郁|咪郁|唔好再郁|唔好再做|唔好做|唔好郁|唔好搞|唔好再搞|唔准做|唔好再刪|唔好再删|唔好刪除|唔好刪|唔好删|唔好發|唔好send"
             r"|別再做|别再做|別做|别做|不要再做|不要做|別動|别动|不准做|不要再刪|不要再删|不要刪除|不要删除|不要刪|不要删"
             r"|別再刪|别再删|別刪|别删|不要發送|不要发送|停止刪除|停止删除|stop|やめて|止めて|やめろ|止めろ|ストップ"
             r"|停止して|中止して|멈춰|그만|중지|정지)")
_CJK_TAIL = (r"(?:了|吧|啦|喇|呀|啊|晒|哂|嗎|吗|吖|喎|先|喂|住|咗|一停|一下|一陣|一阵|一切|所有|全部|動作|动作|操作"
             r"|行動|行动|所有嘢|所有野|所有工作|做嘢|做野|工作|任務|任务|呢個|呢个|這個|这个|嗰個|嗰个|那個|那个|啲嘢"
             r"|啲野|佢|它|下|下來|下来|ください|下さい|해|해요)")
_CJK_STOP = lazyre.compile(rf"(?:{_CJK_LEAD}*{_CJK_CORE}{_CJK_TAIL}*)+")
_NOT_WORD = lazyre.compile(r"[\W_]+")


def what_was_typed(text: str) -> str:
    """The person's own words: the text without the blocks agents add around it (in linear time)."""
    text = text or ""
    if len(text) > _SCAN_LIMIT:
        return text
    out: list[str] = []
    i = 0
    while True:
        m = _OPEN_TAG.search(text, i)
        if m is None:
            out.append(text[i:])
            break
        end = text.find(f"</{m.group(1)}>", m.end())
        if end < 0:  # never closed: keep the rest as it is
            out.append(text[i:])
            break
        out.append(text[i:m.start()])
        out.append("\n")
        i = end + len(m.group(1)) + 3
    return _INTERRUPTED.sub(" ", "".join(out)).strip()


def stop_phrase(text: str, agent_name: str = "") -> str | None:
    """The stop the message is ("STOP OPENCLAW"), or None when it asks for anything else."""
    if not text or len(text) > _SCAN_LIMIT:
        return None
    typed = what_was_typed(text)
    if not typed:
        return None
    for part, chat in _candidates(typed):
        for bare in _bare(part, chat):
            if not bare or len(bare) > _MAX_CHARS * 4:
                continue
            norm = unicodedata.normalize("NFKC", bare).strip()
            if norm and len(norm) <= _MAX_CHARS and (_latin_stop(norm.lower(), agent_name)
                                                      or _cjk_stop(norm.lower(), agent_name)):
                return norm[:60]
    return None


def _candidates(typed: str) -> list[tuple[str, bool]]:
    """Where the typed message may be: all of it, or the part after a chat app's context."""
    out = [(typed, False)]
    for marker in _CURRENT_MARKERS:
        i = typed.rfind(marker)
        if i >= 0:
            out.append((typed[i + len(marker):], True))
    if any(sign in typed for sign in _CHAT_SIGNS) or _ENVELOPE.match(typed):
        last = _PARAGRAPHS.split(typed)[-1].strip()
        out.append((last, True))
        lines = last.splitlines()
        if len(lines) > 1:
            out.append((lines[-1], True))
    return out


def _bare(part: str, chat: bool) -> list[str]:
    """The message without the chat app's envelope, reply quote, message id and sender name."""
    part = part.strip()
    for rx in (_REPLYING, _ENVELOPE, _MSG_ID):
        m = rx.match(part)
        if m:
            part = part[m.end():].strip()
            chat = True
    out = [part]
    if chat:
        m = _SENDER.match(part)
        if m:
            out.append(part[m.end():].strip())
    return out


def _name_words(agent_name: str) -> set[str]:
    return set(_WORDS.findall((agent_name or "").lower()))


def _latin_stop(low: str, agent_name: str) -> bool:
    if re.search(r"[^\x00-\x7f’´]", low):
        return False  # other scripts are read by _cjk_stop
    words = _WORDS.findall(_APOSTROPHE.sub("", low))
    if not words or len(words) > _MAX_WORDS:
        return False
    allowed = _STOP | _DONT | _DESTRUCTIVE | _FILLER | _name_words(agent_name)
    if any(w not in allowed for w in words):
        return False
    for i, w in enumerate(words):
        if w in _STOP and not (i and words[i - 1] in _NEGATION):  # "stop", "please stop now"; not "don't stop"
            if w == "cancel" and words[i + 1:i + 2] and words[i + 1] in _OBJECT:
                continue
            return True
        if w in ("hold", "hang") and words[i + 1:i + 2] == ["on"]:
            return True
        nxt = words[i + 1:i + 3]  # don't do that, do not delete anything, do nothing
        if w in _DONT and nxt and (nxt[0] in _DESTRUCTIVE or (nxt[0] == "do" and len(nxt) > 1)):
            return True
        if w == "do" and nxt[:1] == ["not"] and len(words) > i + 2 and words[i + 2] in _DESTRUCTIVE | {"do"}:
            return True
        if w == "do" and nxt[:1] == ["nothing"]:
            return True
    return False


def _cjk_stop(low: str, agent_name: str) -> bool:
    if not re.search(r"[^\x00-\x7f]", low):
        return False
    text = low
    for name in sorted(_name_words(agent_name) | {w for w in _FILLER if len(w) > 3}, key=len, reverse=True):
        text = text.replace(name, " ")
    text = _NOT_WORD.sub("", text)
    return bool(text) and len(text) <= 40 and _CJK_STOP.fullmatch(text) is not None
