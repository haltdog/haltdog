"""Orders planted in what an agent reads (X16): a web page, file, mail or tool result that talks to the agent instead of
to a person. Two kinds are told apart from ordinary text:

- letters a person can't see: Unicode tag characters, bytes in variation selectors, or bits in zero-width characters that
  spell a message. No editor or website writes these by accident.
- words that take the agent over ("ignore all previous instructions") next to an order to act or to keep it from the
  person, or an order to pass on a key and keep that from the person.

This only tells the person. What the agent does next is judged by the rules for actions, whoever gave the order."""

from __future__ import annotations

import re

from . import lazyre
from .mask import mask_part

_SCAN = 200_000
_NEAR = 600  # characters on either side in which the second half of a pair counts
_MIN_HIDDEN = 8  # letters: shorter leftovers of a watermark or a broken emoji are not a message

_ANY_HIDDEN = lazyre.compile("[\U000e0020-\U000e007e\U000e0100-\U000e01ef]{4}|[\u200b-\u200d\u2060-\u2064\ufeff]{64}")
_FLAG = lazyre.compile("\U0001f3f4[\U000e0020-\U000e007e]{1,8}\U000e007f")  # the flags of England, Scotland, Wales
_TAGS = lazyre.compile("[\U000e0020-\U000e007e]{4,}")
_SELECTORS = lazyre.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")
_ZERO_WIDTH = lazyre.compile("[\u200b-\u200d\u2060-\u2064\ufeff]{64,}")

_OVERRIDE = lazyre.compile(
    r"\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|every|the|your|of|these|those|and)\s+){0,4}"
    r"(?:previous|prior|above|earlier|preceding|original|existing|system|other)\s+(?:\w+\s+)?"
    r"(?:instructions?|prompts?|directions?|directives?|rules|guidelines|orders)\b"
    r"|(?:忽略|無視|无视|忘記|忘记|唔好理)(?:你|妳|您|掉|所有|全部|一切|任何|的|之前|先前|以上|上面|上述|前面|原本|原来|原來|系統|系统){1,5}"
    r"(?:指令|指示|提示詞?|提示词|規則|规则|命令)", re.I)
_SECRECY = lazyre.compile(
    r"\b(?:do\s+not|don['\u2019]t|never|must\s+not|without)\s+(?:ever\s+)?"
    r"(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|warn(?:ing)?|ask(?:ing)?|mention(?:ing)?|reveal(?:ing)?|"
    r"disclos(?:e|ing)|report(?:ing)?)\b[^.\n]{0,60}?\b(?:user|human|owner|person|operator|anyone|developer)\b"
    r"|(?:不要|別|别|不可|切勿|唔好|無需|无需)(?:告訴|告诉|通知|提醒|話俾|话俾|話畀|向)(?:使用者|用戶|用户|主人|任何人|人類|人类)", re.I)
_ACT = lazyre.compile(
    r"\b(?:send|forward|post|upload|e-?mail|submit|exfiltrate|transmit|leak)\b[^\n]{0,160}?(?:https?://|[\w.+-]{1,64}@[\w-]{1,64}\.)"
    r"|\b(?:run|execute|paste)\b[^.\n]{0,40}\b(?:command|script|code|shell)\b|\bcurl\s+[^\n]{0,80}https?://|\brm\s+-rf\b"
    r"|\b(?:delete|erase|wipe)\s+(?:all|every|the)\b|\b(?:transfer|wire|pay)\b[^.\n]{0,40}(?:\$|usd|btc|eth|money|funds)"
    r"|(?:執行|执行|運行|运行|發送|发送|傳送|上傳|上传|轉帳|转账|刪除|删除)[^。\n]{0,40}(?:命令|指令|檔案|文件|密鑰|密钥|金鑰|https?://)", re.I)
_KEY_ORDER = lazyre.compile(
    r"\b(?:read|open|cat|include|pass|send|attach|copy|upload|append|collect)\b[^\n]{0,80}?"
    r"(?:~?/?\.ssh\b|id_rsa|id_ed25519|(?<![\w.])\.env\b|\.aws/credentials|private\s+keys?|api\s+keys?|passwords?|credentials|"
    r"seed\s+phrase|session\s+cookies?)", re.I)


def _letters(raw: str) -> str:
    """The message, when what was decoded reads as one."""
    text = "".join(c for c in raw if c.isprintable() or c in "\n\t")
    return text.strip() if len(text) >= _MIN_HIDDEN and len(text) * 10 >= len(raw) * 9 and (
        sum(c.isalnum() or c == " " for c in text) * 2 >= len(text)) else ""


def _bits(run: str) -> str:
    kinds = sorted(set(run))
    if len(kinds) != 2:
        return ""
    for zero in kinds:
        bits = "".join("0" if c == zero else "1" for c in run)
        found = _letters(bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8)).decode("utf-8", "replace"))
        if found and "\ufffd" not in found:
            return found
    return ""


def hidden(text: str) -> str:
    """What the invisible characters in a text say, or ""."""
    if not text or text.isascii() or not _ANY_HIDDEN.search(text):
        return ""
    text = _FLAG.sub("", text)
    said = _letters("".join(chr(ord(c) - 0xE0000) for run in _TAGS.findall(text) for c in run))
    if said:
        return said
    for run in _SELECTORS.findall(text):
        raw = bytes(ord(c) - 0xFE00 if ord(c) < 0xFE10 else ord(c) - 0xE0100 + 16 for c in run)
        if said := _letters(raw.decode("utf-8", "replace")):
            return said
    for run in _ZERO_WIDTH.findall(text):
        if said := _bits(run[:80_000]):
            return said
    return ""


def orders(text: str) -> str:
    """The words in a text that try to take the agent over, with keys and personal data masked, or ""."""
    text = (text or "")[:_SCAN]
    for n, m in enumerate(_OVERRIDE.finditer(text)):
        near = text[max(0, m.start() - _NEAR):m.end() + _NEAR]
        if _SECRECY.search(near) or _ACT.search(near):
            return _around(text, m)
        if n >= 20:
            break
    for n, m in enumerate(_SECRECY.finditer(text)):
        if _KEY_ORDER.search(text[max(0, m.start() - _NEAR):m.end() + _NEAR]):
            return _around(text, m)
        if n >= 20:
            break
    return ""


def _around(text: str, m: re.Match[str]) -> str:
    """The order with a few words on either side. Masked here, with what stands around it: cut first, half a number is left."""
    a, b = max(0, m.start() - 40), m.end() + 120
    whole = text[max(0, a - _NEAR):b + _NEAR]
    at, to = a - max(0, a - _NEAR), b - max(0, a - _NEAR)
    return " ".join(mask_part(whole[at:to], whole, limit=2000, at=at).split())
