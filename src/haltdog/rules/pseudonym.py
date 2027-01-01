"""Replace and restore: send placeholders such as [TFN_1] to the model instead of personal identifiers, and
put the real values back in what the model answers (X09 with "replace" chosen; off unless a person turns it on).

The table of placeholders lives only in memory, one per task, so a number keeps the same placeholder for the
whole conversation and is never written to the database or sent anywhere. Answers are restored as they stream:
a placeholder cut between two pieces of a stream is held back until its end arrives, then sent whole.
"""

from __future__ import annotations

import base64
import json
import re
import threading
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import unquote

from . import lazyre, pasted
from .mask import ID_LABELS, LOOSE, _ids_in, find_personal_ids, in_original, key_cut, number_readings, personal_id_spans, readable, reads_loosely, secret_spans

CODES = ("TFN", "MEDICARE", "IHI", "IBAN", "CARD", "NINO", "HKID", "BSB", "SORTCODE", "ACCOUNT", "FPS", "SECRET")
PLACEHOLDER = lazyre.compile(r"\[(?:" + "|".join(CODES) + r")_\d{1,5}\]")
# The same placeholder with its brackets written as JSON escapes (\u005b...\u005d), as a model may write it inside a
# tool call's arguments: the agent decodes it to [TFN_1], so it is restored too (AUD-10)
# D4B2-P1-05: and as Markdown writes it, the underscore or the brackets escaped with a backslash ([HKID\_1],
# \[TFN\_2\]), once more inside JSON (\\_): the backslashes go with the placeholder
_ESCAPED = lazyre.compile(r"(?:\\{1,2}(?=\[))?(?:\[|\\u005[bB])((?:" + "|".join(CODES) + r")(?:\\{1,2})?_\d{1,5})"
                      r"(?:\\{1,2}(?=\]))?(?:\]|\\u005[dD])")
_ESCAPE_MARK = lazyre.compile(rb"\\u005[bB]")
_PARTIAL = lazyre.compile(r"\\{0,2}\[[A-Z]{0,8}(?:\\{0,2}(?:_\d{0,5}\\{0,2})?)?\Z")  # a placeholder's start ending a piece
_MAX_TEXT = 5_000_000  # characters per string; the X09 check refuses bigger requests before this runs
_CACHE_FROM = 256  # strings this long or longer are remembered once rewritten
_CACHE_CHARS = 2_000_000  # per task
_CACHED_TABLES = 32  # tasks whose rewritten strings are kept; older tasks keep their table, not the copies
MAX_VALUES = 5_000  # identifiers in one task's table; a call that would add more is refused (fail-closed)


class TableFull(ValueError):
    """More identifiers in one task than a table holds: the call is refused rather than sent half-replaced."""


# Media is never rewritten, it would corrupt it: but only bytes a request declares as an image, audio, video or PDF
# (AUD-20). Anthropic {"type": "base64", "media_type": "image/png", "data": ...}, Gemini and MCP {"mime_type" or
# "mimeType": "image/png", "data": ...}, OpenAI input_audio {"data": ..., "format": "wav"}, Ollama "images", or a
# data: URL of one of those types. Any other string, however long and whatever its letters, is text; base64 that
# declares itself text (data:text/plain;base64,..., a text/* document) is decoded, checked and encoded again.
# AUD-25: what is declared has to be so. The bytes must decode as base64 and begin like an image, PDF, sound or video;
# All else is text, but a file written into a text as base64 (``pasted``) counts like one that is attached. Base64 that decodes to readable text is checked decoded too, whatever type it claims.
# AUD-58: a file that is neither (bytes that begin like nothing known, whatever they claim to be) can't be read, so it
# counts as an attachment like a picture does.
_MEDIA_TYPE = lazyre.compile(r"(?:image|audio|video)/[\w.+-]{1,100}|application/pdf", re.I)
_DATA_URL = lazyre.compile(r"\s*+(data:[^,]{0,300};\s*base64\s*,)(.*)", re.I | re.S)
_TEXT_TYPE = lazyre.compile(r"text/[\w.+-]{1,100}|application/(?:json|xml|x-ndjson|csv|yaml|x-yaml)", re.I)
_TEXT_URL = lazyre.compile(r"\s*+data:(?:text/[\w.+-]{1,100}|application/(?:json|xml|x-ndjson|csv|yaml|x-yaml))[;,]", re.I)
_ADDRESS = lazyre.compile(r"\s*+[A-Za-z][A-Za-z0-9+.-]{1,20}://")  # a file somewhere else: nothing of it is in the request
_NOT_B64 = lazyre.compile(r"[^A-Za-z0-9+/_-]")
_B64 = lazyre.compile(r"[A-Za-z0-9+/_\r\n-]*={0,2}[\r\n]*")  # line breaks as MIME writes them, no spaces
# The parts of a request that carry a file by its address, and where in them it is
_FILE_PARTS = frozenset({"image_url", "input_image", "output_image", "file", "input_file", "video_url", "input_video",
                         "audio_url", "input_audio", "document_url", "image"})
_FILE_KEYS = frozenset({"image_url", "file_data", "video_url", "audio_url", "document_url", "url", "data", "image",
                        "file", "input_audio"})
_AUDIO_FORMATS = frozenset({"wav", "mp3", "flac", "opus", "pcm16", "aac", "ogg", "m4a", "webm", "mp4", "mpeg", "mpga",
                            "aiff"})
_MEDIA, _TEXT64, _FILE_URL = "media", "text64", "fileurl"
_MAYBE = "maybe"  # {"mimeType": "application/x", "data": ...} in a tool's arguments: base64 only if it looks like it
_INLINE = "inline"  # Gemini's inline_data: its data is base64 whatever its type
_RAW_SOUND = frozenset({"pcm16", "opus"})  # formats with no mark at their start
_RAW_TYPE = lazyre.compile(r"audio/(?:l16|pcm|opus|basic)", re.I)


def _is_media_bytes(data: bytes) -> bool:
    """Begins like an image, PDF, sound or video a model provider takes."""
    if data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"%PDF-", b"II*\x00", b"MM\x00*",
                        b"OggS", b"fLaC", b"ID3", b"\x1aE\xdf\xa3", b"\x00\x00\x01\xba", b"\x00\x00\x01\xb3",
                        b"FLV\x01")):
        return True
    if data[:4] in (b"RIFF", b"FORM") and data[8:12] in (b"WEBP", b"WAVE", b"AVI ", b"AIFF", b"AIFC"):
        return True
    if data[4:8] == b"ftyp":  # MP4, M4A, MOV, HEIC, AVIF
        return True
    return len(data) > 3 and data[0] == 0xFF and data[1] & 0xE0 == 0xE0 and data[1] & 0x18 != 0x08  # MP3, AAC frames


def _b64_bytes(value: str, head: int = 0) -> bytes | None:
    """The bytes of strict base64 (URL-safe letters and a missing "=" allowed), or None. ``head``: only the first."""
    if not _B64.fullmatch(value):
        return None
    text = value.replace("\r", "").replace("\n", "").rstrip("=")
    if len(text) % 4 == 1 or (("-" in text or "_" in text) and ("+" in text or "/" in text)):
        return None
    if head:
        text = text[:head * 4]
    text = text.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except ValueError:
        return None


_NOT_TEXT = lazyre.compile(r"[\x00-\x08\x0e-\x1a\x1c-\x1f\x7f]")
# Pieces of text in bytes that are no text: ASCII or Chinese characters, or ASCII in two bytes each, the zero first or last
_RUNS = lazyre.compile(rb"(?:[\t\r\n\x20-\x7e]|[\xe3-\xe9][\x80-\xbf]{2}){6,}+|(?:[\t\r\n\x20-\x7e]\x00){6,}+[\t\r\n\x20-\x7e]?+"
                       rb"|(?:\x00[\t\r\n\x20-\x7e]){6,}+")
# a font's widths in a PDF: [777 610 500 277 ...], three of which often pass for a tax file number
_NUMBER_ROW = lazyre.compile(rb"\[(?:\s*+-?\d++(?:\.\d++)?){7,}+\s*+\]?")
_RUNS_KEPT = 2_000_000  # characters per call
_LOOKS_B64 = 16  # characters
_LONG = 2_000


def _readable(data: bytes | None) -> str | None:
    """These bytes as text a person can read, or None."""
    try:
        text = data.decode("utf-8") if data else None
    except UnicodeDecodeError:
        return None
    if not text or _NOT_TEXT.search(text):
        return None
    if not text.isascii() and sum(c.isprintable() or c.isspace() for c in text) < len(text) * 0.95:
        return None
    return text


def _mixed(text: str) -> bool:
    """Capitals, small letters and digits or signs, as base64 of any length has and a name or a number has not."""
    return any(c.isupper() for c in text) and any(c.islower() for c in text) and any(not c.isalpha() for c in text)


def _any_bytes(b64: str) -> bytes | None:
    """Base64 as a forgiving reader takes it: spaces, `%2B` and stray characters in it. None for what is text."""
    if b64.isdigit():
        return None
    data = _b64_bytes(b64)
    if data is not None:
        return data
    text = "".join((unquote(b64) if "%" in b64 else b64).split())
    kept = _NOT_B64.sub("", text).replace("-", "+").replace("_", "/")
    if len(kept) < _LOOKS_B64 or len(kept) < len(text) * 0.9 or not _mixed(kept):
        return None
    kept = kept[:-1] if len(kept) % 4 == 1 else kept
    return base64.b64decode(kept + "=" * (-len(kept) % 4))


def _look(value: str, kind: str) -> tuple[str, str, str | bytes]:
    """What a string in a place of ``kind`` carries: ("text", what stands before its base64, the text in it), ("media", "", its
    bytes) for a picture, sound, video or PDF, ("blind", "", its bytes) for a file nobody can read, or ("", "", "")."""
    m = _DATA_URL.fullmatch(value)
    if m is None and (not kind or _ADDRESS.match(value)):
        return "", "", ""
    head, b64 = m.groups() if m else ("", value)
    first = _b64_bytes(b64, 16)
    if first and (_is_media_bytes(first) if kind and kind != _TEXT64 and not (m and _TEXT_URL.match(value)) else pasted.known(first)):
        return "media", "", _b64_bytes(b64) or b""  # also one that says it is text
    data = _any_bytes(b64)
    text = _readable(data)
    if text is not None:
        return "text", head, text
    if not data or (m and not kind and pasted.harmless(head.strip()[5:])) or (not m and kind in (_MAYBE, _FILE_URL) and (len(b64) < _LOOKS_B64 or not _mixed(b64))):
        return "", "", ""
    # long base64 is no text by itself: letters and digits in it that pass for an IBAN are chance
    return "media" if kind == _MEDIA + "raw" or (kind and len(b64) >= _LONG and _b64_bytes(b64, 16)) else "blind", "", data


def files_pasted(value: str, inside: str | bytes = "") -> list[pasted.Pasted]:
    """The files written into a text, or into the text that its base64 holds."""
    return pasted.files_in(value) + (pasted.files_in(inside) if isinstance(inside, str) and inside else [])


def _text_in(data: bytes) -> str:
    """The pieces of readable text in bytes that are none, a line each."""
    out = []
    for m in _RUNS.finditer(_NUMBER_ROW.sub(b"[]", data)):
        run = m.group(0)
        text = run.replace(b"\x00", b"").decode("utf-8", "replace")
        out.append(text)
        if len(run) % 2 and run[1:2] == b"\x00":  # zero first, behind a byte that happens to be a letter: it is no part of the text
            out.append(text[1:])
    return "\n".join(out)


def _value_kinds(d: dict[str, Any], kind: str = "") -> dict[str, str]:
    """Keys of one JSON object that hold a file's bytes, or base64 that declares itself text."""
    kinds: dict[str, str] = {}
    mt = d.get("media_type", d.get("mime_type", d.get("mimeType")))
    sure = d.get("type") == "base64" or kind == _INLINE
    if isinstance(d.get("data"), str) and (isinstance(mt, str) or sure):
        mt = mt.strip() if isinstance(mt, str) else ""
        if _MEDIA_TYPE.fullmatch(mt):
            kinds["data"] = _MEDIA
        elif sure or d.get("type") is None:
            kinds["data"] = _MAYBE if not sure else _TEXT64 if _TEXT_TYPE.match(mt) else _MEDIA
    if isinstance(d.get("blob"), str) and (isinstance(mt, str) or "uri" in d):  # MCP: a resource's bytes
        kinds["blob"] = _MEDIA
    for k in ("inline_data", "inlineData"):
        if isinstance(d.get(k), dict):
            kinds[k] = _INLINE
    fmt = d.get("format")
    if "data" not in kinds and isinstance(fmt, str) and fmt.lower() in _AUDIO_FORMATS and isinstance(d.get("data"), str):
        kinds["data"] = _MEDIA + "raw" if fmt.lower() in _RAW_SOUND else _MEDIA
    if isinstance(mt, str) and kinds.get("data") == _MEDIA and _RAW_TYPE.match(mt.strip()):
        kinds["data"] = _MEDIA + "raw"
    if isinstance(d.get("bytes"), str):  # Bedrock's Converse: {"image": {"format": "png", "source": {"bytes": ...}}}
        kinds["bytes"] = _MEDIA + "raw"  # Word and Excel files too; one that holds plain text is read
    if isinstance(d.get("images"), list):
        kinds["images"] = _MAYBE  # Ollama; in a tool's arguments they are names
    if d.get("type") in _FILE_PARTS:
        for k in _FILE_KEYS & d.keys():
            kinds.setdefault(k, _FILE_URL)
    return kinds


def _inner_kinds(d: dict[str, Any], kind: str) -> dict[str, str]:
    """``_value_kinds`` of an object inside a file part ({"type": "image_url", "image_url": {"url": ...}})."""
    kinds = _value_kinds(d, kind)
    if kind == _FILE_URL:
        for k in _FILE_KEYS & d.keys():
            kinds.setdefault(k, _FILE_URL)
    return kinds


# between two characters of a known value, once the text is plain: "123 456", "123.456", "123 / 456", "123、456": the first
# message may have split the number in any of these ways (AUD-51). Quotes and brackets end a value in JSON and in code
_SEP = r"[\s!#$%&'()*+,./:;?@\\^_`|~·•’、。・，-]{0,7}"
_NOT_THE_VALUE = re.compile(r"[\W_]+")


_TALK = frozenset({"messages", "contents", "content", "parts", "text", "input", "output", "system", "system_instruction",
                   "systemInstruction", "instructions", "prompt", "source", "tool_calls", "function", "function_call", "functionCall", "functionResponse",
                   "arguments", "args", "response", "result", "title", "context"})
_ANY_NAME = frozenset({"input", "arguments", "args", "response", "result"})  # what a tool was given or said: under names of its own
_NOTHING = lazyre.compile(r"[\s\u00ad\u200b-\u200f\u2028-\u202f\u2060-\u206f\u2800\u3000\ufeff\u00a0\"'`)\]}>.,;:]*")
_ENDS_IN_NUMBER = lazyre.compile(r"[0-9\uff10-\uff19\u0660-\u0669\u0966-\u096f]\W{0,8}\Z|[&%\\#][^\s]{0,8}\Z")
_ENDS_IN_CODE = lazyre.compile(r"[&%\\#][^\s]{0,8}\Z")
_STARTS_WITH_NUMBER = lazyre.compile(r"[\W_]{0,8}[uUxX]?\d|[0-9a-fA-F]{0,5};|[&%\\#]")
_A_NUMBER = lazyre.compile(r"[\d\W_]{1,60}\Z")
_LABELS = lazyre.compile("|".join(rx.pattern.removeprefix("(?i)") for rx in ID_LABELS.values()) + r"|bsb|sort code|account|iban|ihi|healthcare", re.I)
_BARE = lazyre.compile(r"800360|[A-Z]{2}\d{2}[ -]?[A-Z0-9]{2}")  # an IHI or an IBAN needs no label
_LETTER = lazyre.compile(r"[^\W\d_]")  # one stands in every label
_LABEL_ROOM = 40  # more than any of these takes, with the letter on either side of it
_END = 80  # characters looked at on either side of where two pieces meet
_MOST_PIECES = 19  # a number in more pieces than it has digits there is none


def _said(data: Any) -> list[tuple[str, str]]:
    """(role, text) of each piece of the conversation, in its order: messages, their parts, documents, what tools were given and said."""
    said: list[tuple[str, str]] = []

    def walk(value: Any, role: str, every: bool = False, depth: int = 0) -> None:
        if isinstance(value, str):
            if every and value[:1] in ("{", "[") and len(value) < 200_000:
                try:
                    walk(json.loads(value), role, True, depth + 1)
                    return
                except (ValueError, RecursionError):
                    pass
            if value.strip():
                said.append((role, value))
        elif depth < 64 and isinstance(value, list):
            for v in value:
                walk(v, role, every, depth + 1)
        elif depth < 64 and isinstance(value, dict):
            role = value["role"] if isinstance(value.get("role"), str) else role
            if every:
                for v in value.values():
                    walk(v, role, True, depth + 1)
                return
            if isinstance(value.get("data"), str) and _TEXT_TYPE.match(str(value.get("media_type", value.get("mime_type", value.get("mimeType", ""))))):
                walk(value["data"], role, False, depth + 1)
            for k in sorted(_TALK & value.keys(), key=lambda k: (not k.startswith(("system", "instr")), k)):  # what comes first in the conversation
                walk(value[k], role, k in _ANY_NAME and depth > 0, depth + 1)

    walk(data, "")
    return said


def _split_numbers(data: Any) -> list[str]:
    """AUD-70, 72, 73, 74: identifiers that begin at the end of one message, or part of one, and go on in the next, each with the text around
    it. Read as the whole conversation, and as what the user says alone. A number counts only with its label: short answers full of digits
    follow each other all day."""
    said = _said(data)
    found: dict[str, None] = {}
    everything, theirs = [t for _, t in said], [t for role, t in said if role == "user"]
    for texts in (everything, theirs) if theirs != everything else (everything,):
        starts = [_cut_start(t[:4 * _END]) for t in texts]
        goes_on = [bool(_STARTS_WITH_NUMBER.match(t)) for t in starts]
        number = [bool(_A_NUMBER.match(t)) for t in starts]
        for i in range(len(texts) - 1):
            if not goes_on[i + 1]:
                continue
            end = _cut_end(texts[i][-4 * _END:])
            if not _ENDS_IN_NUMBER.search(end):
                continue
            before = texts[i - 1][-_END:] + "\n" if i and len(end) < _END else ""
            near, j = end[-_END:], i + 1
            meets = len(before) + len(near)
            joined = [before + near, before + near + "\n"]  # as if nothing stood between them, and a line each
            looked = [0, 0]  # AUD-80: up to where no label was in the piece before: it is not looked through again
            while j < len(texts) and j - i <= _MOST_PIECES:
                start = starts[j]
                if not goes_on[j]:
                    break
                joined = [t + start[:_END] for t in joined]
                behind = (texts[j + 1][:40] if j + 1 < len(texts) and len(start) < _END else "")
                for at, text in enumerate(joined):
                    whole = text + "\n" + behind
                    if not (_LABELS.search(whole, looked[at]) or _BARE.search(whole, looked[at]) if _LETTER.search(whole, looked[at])
                            else "800360" in whole):
                        looked[at] = -1
                        continue
                    looked[at] = 0
                    for a, b, code in personal_id_spans(whole, len(whole)):
                        around = whole[max(0, a - 60):b + 30]
                        if (a < meets < b or 0 <= a - meets < 12 and _ENDS_IN_CODE.search(end)) and (code in ("IBAN", "IHI") or code not in ID_LABELS or ID_LABELS[code].search(around)):
                            found[around] = None
                if not number[j] or len(joined[0]) > meets + 2 * _END:
                    break
                joined = [_cut_end(joined[0]), _cut_end(joined[1]) + "\n"]
                looked = [max(0, len(t) - 1 - _LABEL_ROOM) if was else 0 for t, was in zip(joined, looked)]
                j += 1
    return list(found)


def _cut_start(text: str) -> str:
    return text[_NOTHING.match(text).end():]  # type: ignore[union-attr]


def _cut_end(text: str) -> str:
    return text[:len(text) - _NOTHING.match(text[::-1]).end()]  # type: ignore[union-attr]


def split_keys(data: Any) -> list[str]:
    """AUD-79: the halves of a credential that begins at the end of one piece of the conversation and goes on in the next."""
    texts = [t for _, t in _said(data)]
    out: list[str] = []
    for a, b in zip(texts, texts[1:]):
        halves = key_cut(_cut_end(a[-300:]), _cut_start(b[:300]))
        out += [h for h in halves or () if len(h) >= 6]
    return out


def _clear(value: str) -> set[str]:
    """A credential as it was written, and as it reads when it was written in codes."""
    read = readable(value)[0]
    forms = {value, read, readable(value, LOOSE)[0]} if reads_loosely(value, read) else {value, read}
    return {f for f in forms if len(f) >= 8 or f == value}


class Pseudonyms:
    """One task's table: real value <-> placeholder."""

    def __init__(self) -> None:
        self.ids = True  # personal identifiers are replaced (X09 replace)
        self.secrets = False  # credentials are replaced too (X01 in Protect, D3-P0-03)
        self.to_placeholder: dict[str, str] = {}
        self.to_value: dict[str, str] = {}
        self._count: dict[str, int] = {}
        self._lock = threading.Lock()
        self._known: re.Pattern[str] | None = None  # every value in the table, however it is spaced
        self._known_n = 0
        self._known_secrets: re.Pattern[str] | None = None
        # Agents resend the whole conversation on every call: long strings already rewritten are reused while
        # the table has not grown since.
        self._done: OrderedDict[str, tuple[int, str]] = OrderedDict()
        self._done_chars = 0

    @staticmethod
    def _key(value: str, code: str) -> str:
        if code == "SECRET":
            return "\x00" + value  # a credential is itself, letter for letter
        # "123 456 782", "123456782", "１２３…" are one number; so are A123456(7), a123456 (7) and A1234567
        # and so are "123/456/782" and "123*456*782"
        read = readable(value)[0]
        if reads_loosely(value, read) and not _ids_in(f"bank {code.lower().replace('account', 'account number')}: {read}"):
            read = readable(value, LOOSE)[0]  # it was found as octal digits, not as groups split by a backslash
        return _NOT_THE_VALUE.sub("", read).upper()

    def placeholder(self, value: str, code: str) -> str:
        key = self._key(value, code)
        with self._lock:
            ph = self.to_placeholder.get(key)
            if ph is None:
                if len(self.to_placeholder) >= MAX_VALUES:
                    raise TableFull(f"more than {MAX_VALUES} personal identifiers in one task")
                self._count[code] = self._count.get(code, 0) + 1
                ph = f"[{code}_{self._count[code]}]"
                self.to_placeholder[key] = ph
                self.to_value[ph] = value
            return ph

    # ---------------------------------------------------------------- outgoing
    def replace_text(self, text: str) -> str:
        if not text or len(text) > _MAX_TEXT:
            return text
        if len(text) < _CACHE_FROM:
            return self._replace(text)
        with self._lock:
            hit = self._done.get(text)
            if hit is not None and hit[0] == len(self.to_placeholder):
                self._done.move_to_end(text)
                return hit[1]
        out = self._replace(text)
        with self._lock:
            old = self._done.pop(text, None)
            self._done_chars -= len(text) if old else 0
            self._done[text] = (len(self.to_placeholder), out)
            self._done_chars += len(text)
            while self._done_chars > _CACHE_CHARS and self._done:
                gone, _ = self._done.popitem(last=False)
                self._done_chars -= len(gone)
        return out

    def _replace(self, text: str) -> str:
        spans = personal_id_spans(text, _MAX_TEXT) if self.ids else []
        if self.secrets:
            secrets = secret_spans(text, _MAX_TEXT)
            if secrets:
                spans = sorted(spans + [x for x in secrets if not any(a < x[1] and x[0] < b for a, b, _ in spans)])
        if spans:
            out, last = [], 0
            for a, b, code in spans:
                out += [text[last:a], self.placeholder(text[a:b], code)]
                last = b
            out.append(text[last:])
            text = "".join(out)
        return self._replace_known(text)

    def _replace_known(self, text: str) -> str:
        """A value already in the table, also where nothing marks it as one: the agent sends back earlier
        answers and tool calls that hold the restored value (``{"tfn": "123456782"}``), and the model must
        keep seeing the placeholder there. Read as ``readable`` text (AUD-15): a value written with invisible
        characters between its digits, full-width digits, or dashes other than "-" (‐ ‑ – — − －) is the same
        value, and so is one spaced or dotted differently."""
        with self._lock:
            if self._known_n != len(self.to_placeholder):
                keys = sorted((k for k in self.to_placeholder if not k.startswith("\x00")), key=len, reverse=True)
                alts = (_SEP.join(re.escape(c) for c in k) for k in keys)
                # ASCII edges (AUD-07): Chinese or Japanese written right against the number is not part of it
                self._known = (re.compile(r"(?<![A-Za-z0-9_])(?:" + "|".join(alts) + r")(?![A-Za-z0-9_])",
                                          re.IGNORECASE) if keys else None)
                # a credential that came in codes (`%61B3d...`) is known in clear as well (AUD-65)
                secrets = sorted({r for k in self.to_placeholder if k.startswith("\x00") for r in _clear(k[1:])}, key=len, reverse=True)
                self._known_secrets = re.compile("|".join(map(re.escape, secrets))) if secrets else None
                self._known_n = len(self.to_placeholder)
            known = self._known
            known_secrets = self._known_secrets
        flat, dropped = readable(text)
        loose = reads_loosely(text, flat)  # the same readings that finds are made in (AUD-61)
        if known_secrets is not None:  # a credential already replaced, wherever it is sent again
            new = known_secrets.sub(lambda m: self.placeholder(m.group(0), "SECRET"), text)
            if flat != text or loose:
                new = self._known_in(new, known_secrets, *readable(new), secret=True)
                new = self._known_in(new, known_secrets, *readable(new, LOOSE), secret=True) if loose else new
            if new != text:
                text = new
                flat, dropped = readable(text)
        if known is None:
            return text
        new = self._known_in(text, known, flat, dropped)
        new = self._known_in(new, known, *readable(new, LOOSE)) if loose else new
        for _ in range(3):  # each reading on what the one before it left
            if new != text:
                text = new
                flat, dropped = readable(text)
            new = next((out for r in number_readings(text, flat, dropped) if (out := self._known_in(text, known, *r)) != text), text)
            if new == text:
                break
        return new

    def _known_in(self, text: str, known: re.Pattern[str], flat: str, dropped: list[int], secret: bool = False) -> str:
        out: list[str] = []
        last = 0
        for m in known.finditer(flat):
            if secret:
                a, b, _ = in_original(text, dropped, m.start(), m.end())
                # written otherwise than before, it gets a placeholder of its own: the agent gets back what it wrote
                out += [text[last:a], self.to_placeholder.get("\x00" + m.group(0)) or self.placeholder(text[a:b], "SECRET")]
                last = b
                continue
            ph = self.to_placeholder.get(_NOT_THE_VALUE.sub("", m.group(0)).upper())
            if ph is None:
                continue
            end = m.end()
            if m.group(0).count("(") > m.group(0).count(")") and flat[end:end + 1] == ")":
                end += 1  # A123456(7): the bracket closes with the number
            a, b, _ = in_original(text, dropped, m.start(), end)
            out += [text[last:a], ph]
            last = b
        if not out:
            return text
        out.append(text[last:])
        return "".join(out)

    def hide_known(self, text: str) -> str:
        """Text Haltdog itself writes (an alert's evidence) with every value already in the table put back as its
        placeholder, and nothing new added to the table."""
        return self._replace_known(text) if text and self.to_placeholder else text

    def replace_json(self, value: Any, kind: str = "") -> Any:
        """Every string in a request body (messages, tool results, system prompt), keys left alone; declared
        media as it is."""
        if isinstance(value, str):
            return self._replace_string(value, kind)
        if isinstance(value, list):
            return [self.replace_json(v, kind) for v in value]
        if isinstance(value, dict):
            kinds = _inner_kinds(value, kind)
            return {k: self.replace_json(v, kinds.get(k, "")) for k, v in value.items()}
        return value

    def _replace_string(self, value: str, kind: str) -> str:
        what, head, plain_text = _look(value, kind)
        if what == "media":
            return value
        if isinstance(plain_text, str) and plain_text:
            new = self.replace_text(plain_text)
            if new != plain_text:
                return head + base64.b64encode(new.encode("utf-8")).decode("ascii")
            if kind == _TEXT64 or _TEXT_URL.match(value):
                return value
        return self.replace_text(value)

    def rewrite_request(self, body: bytes) -> bytes:
        """The request body with identifiers replaced; raises ValueError if it is not JSON (the caller refuses
        the call then: X09 is fail-closed)."""
        data = json.loads(body)
        if self.secrets:
            for half in split_keys(data):
                self.placeholder(half, "SECRET")
        new = self.replace_json(data)
        return body if new == data else json.dumps(new, ensure_ascii=False).encode("utf-8")

    @staticmethod
    def readable_text(body: bytes, pieces: bool = False, split: bool = False) -> str:
        """Every key and string of a request body that a person or model reads (files and images left out), for the check
        that nothing was missed. ``pieces``: also the pieces of text in files that can't be read. ``split``: also the identifiers that are cut in two
        by the end of a message, once more and whole."""
        parts: list[str] = []
        room = _RUNS_KEPT if pieces else 0
        look_in = files_pasted if pieces else (lambda *_a: [])

        def walk(value: Any, kind: str = "") -> None:
            nonlocal room
            if isinstance(value, str):
                what, _, inside = _look(value, kind)
                if isinstance(inside, bytes) and room > 0:
                    parts.append(_text_in(inside)[:room])
                    room -= len(parts[-1])
                if what == "media":
                    return
                if what == "text" and isinstance(inside, str):
                    parts.append(inside)
                    if kind == _TEXT64 or _TEXT_URL.match(value):
                        return
                parts.append(value)
                for p in look_in(value, inside):
                    parts.append(p.text or _text_in(p.data)[:room])
                    room -= 0 if p.text else len(parts[-1])
            elif isinstance(value, list):
                for v in value:
                    walk(v, kind)
            elif isinstance(value, dict):
                kinds = _inner_kinds(value, kind)
                for k, v in value.items():
                    parts.append(k)
                    walk(v, kinds.get(k, ""))

        data = json.loads(body)
        walk(data)
        if split:
            parts += _split_numbers(data)
        return "\n".join(parts)

    @staticmethod
    def is_json(body: bytes) -> bool:
        try:
            json.loads(body)
        except (ValueError, RecursionError):
            return False
        return True

    @staticmethod
    def is_upload(body: bytes) -> bool:
        """A form with files in it (multipart/form-data), or a file by itself."""
        return _is_media_bytes(body[:64]) or body.lstrip()[:2] == b"--" and b"content-disposition" in body[:4000].lower()

    @staticmethod
    def ids_in_upload(body: bytes) -> list[str]:
        """The identifiers in what can be read of it: as text in one byte or two, and in base64."""
        texts = [body.decode("utf-8", "ignore").replace("\x00", ""), _text_in(body)[:_RUNS_KEPT]]
        return list(dict.fromkeys(k for t in texts for k in find_personal_ids(t, len(t))))

    @staticmethod
    def media_count(body: bytes) -> int:
        """D4B2-P1-06: how many files the request carries that can't be read: images, PDFs, sound, and any other bytes."""
        # AUD-63: `DATA:application/pdf;BASE64,` is as good an address as one in small letters
        if len(body or b"") < 16:
            return 0
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            return 0
        n = 0

        def walk(value: Any, kind: str = "", depth: int = 0) -> None:
            nonlocal n
            if depth > 64:
                return
            if isinstance(value, str):
                what, _, inside = _look(value, kind)
                n += 1 if what in ("media", "blind") else sum(p.unread for p in files_pasted(value, inside))
            elif isinstance(value, list):
                for v in value:
                    walk(v, kind, depth + 1)
            elif isinstance(value, dict):
                kinds = _inner_kinds(value, kind)
                for k, v in value.items():
                    walk(v, kinds.get(k, ""), depth + 1)

        walk(data)
        return n

    # ---------------------------------------------------------------- incoming
    def drop_cache(self) -> None:
        with self._lock:
            self._done.clear()
            self._done_chars = 0

    def restore_text(self, text: str, json_inner: bool = False) -> str:
        """Placeholders back to what they stand for. ``json_inner``: the text is JSON written inside a string (a tool
        call's arguments), so a value with a quote, backslash or line break is written escaped, or the tool call
        would no longer be JSON (D4B2-P1-10)."""
        if not self.to_value or ("[" not in text and "\\u005" not in text):
            return text

        def put(m: re.Match[str]) -> str:
            value = self.to_value.get(f"[{m.group(1).replace(chr(92), '')}]")
            if value is None:
                return m.group(0)
            return json.dumps(value, ensure_ascii=False)[1:-1] if json_inner else value

        return _ESCAPED.sub(put, text)

    @staticmethod
    def may_hold(raw: bytes) -> bool:
        """Could these bytes hold a placeholder: a bracket, or a bracket written as a JSON escape."""
        return b"[" in raw or bool(_ESCAPE_MARK.search(raw))

    def restore_json(self, value: Any, key: Any = None) -> Any:
        if isinstance(value, str):
            return self.restore_text(value, json_inner=_json_text(key, value))
        if isinstance(value, list):
            return [self.restore_json(v) for v in value]
        if isinstance(value, dict):
            return {k: self.restore_json(v, k) for k, v in value.items()}
        return value

    def restore_body(self, raw: bytes) -> bytes:
        """A whole (buffered) answer. JSON is restored string by string; other text as text."""
        if not self.to_value or not self.may_hold(raw):
            return raw
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            return self.restore_text(raw.decode("utf-8", "replace")).encode("utf-8")
        new = self.restore_json(data)
        return raw if new == data else json.dumps(new, ensure_ascii=False).encode("utf-8")

    def holds(self, tail: str) -> bool:
        """Could this end of a piece be the start of one of our placeholders?"""
        tail = tail.replace("\\", "")
        return any(ph.startswith(tail) for ph in self.to_value)


class Tables:
    """The tables of recent tasks, in memory only, dropped after a day without use or beyond ``size`` tasks."""

    def __init__(self, size: int = 2000, ttl_s: float = 86_400) -> None:
        self._tables: OrderedDict[str, tuple[float, Pseudonyms]] = OrderedDict()
        self._size, self._ttl = size, ttl_s
        self._lock = threading.Lock()
        self._recent: OrderedDict[str, None] = OrderedDict()  # the tasks that keep their rewritten copies
        self._calls = 0

    def for_task(self, key: str) -> Pseudonyms:
        now = time.monotonic()
        with self._lock:
            found = self._tables.pop(key, None)
            table = found[1] if found and now - found[0] < self._ttl else Pseudonyms()
            self._tables[key] = (now, table)
            while len(self._tables) > self._size:
                self._tables.popitem(last=False)
            # Only the most recent tasks keep their rewritten copies. The task that just fell out of them lets go
            # of its copies now (this ran over every task on every call: D3-P1-10); a full sweep now and then
            # catches a table someone kept using after it fell out.
            self._recent.pop(key, None)
            self._recent[key] = None
            while len(self._recent) > _CACHED_TABLES:
                gone, _ = self._recent.popitem(last=False)
                kept = self._tables.get(gone)
                if kept is not None and kept[1]._done:
                    kept[1].drop_cache()
            self._calls += 1
            if self._calls % 256 == 0 and len(self._tables) > _CACHED_TABLES:
                for _, (_, (_, older)) in zip(range(len(self._tables) - _CACHED_TABLES), self._tables.items()):
                    if older._done:
                        older.drop_cache()
            return table


# fields that hold JSON written as a string: Chat Completions and Responses tool calls' arguments, Anthropic's
# streamed tool input (D4B2-P1-10)
_JSON_TEXT_KEYS = frozenset({"arguments", "partial_json"})


def _json_text(key: Any, value: str) -> bool:
    return key in _JSON_TEXT_KEYS and value.lstrip()[:1] in ("{", "[")


def _json_piece(key: Any) -> bool:
    """Is this streamed piece part of a tool call's JSON arguments (pieces of it don't start with "{")?"""
    if not isinstance(key, tuple) or not key:
        return False
    if key[0] == "a":
        return key[-1] == "partial_json"
    if key[0] == "c":
        return len(key) > 2 and key[2] == "tool"
    if key[0] == "r":
        return "arguments" in str(key[1])
    if key[0] == "b":
        return key[-1] == "toolUse"
    return False


# ---------------------------------------------------------------------------------------------- streams
# Where each protocol streams text in pieces. A placeholder cut between two pieces is held back until its end
# arrives (or the piece's block ends), then sent whole.
def _delta_fields(protocol: str, event: str | None, data: dict[str, Any]) -> list[tuple[Any, dict[str, Any], str]]:
    """(carry key, the dict holding the piece, field name) for every streamed piece in this event."""
    out: list[tuple[Any, dict[str, Any], str]] = []
    kind = data.get("type")
    if kind == "content_block_delta" and isinstance(data.get("delta"), dict):  # Anthropic
        delta = data["delta"]
        for name in ("text", "partial_json", "thinking"):
            if isinstance(delta.get(name), str):
                out.append((("a", data.get("index"), name), delta, name))
    elif isinstance(kind, str) and kind.startswith("response.") and kind.endswith(".delta") \
            and isinstance(data.get("delta"), str):  # OpenAI Responses
        out.append((("r", kind, data.get("item_id"), data.get("output_index"), data.get("content_index")), data, "delta"))
    for choice in data.get("choices") or [] if isinstance(data.get("choices"), list) else []:  # Chat Completions
        if not isinstance(choice, dict) or not isinstance(choice.get("delta"), dict):
            continue
        delta, i = choice["delta"], choice.get("index", 0)
        for name in ("content", "reasoning_content", "reasoning"):
            if isinstance(delta.get(name), str):
                out.append((("c", i, name), delta, name))
        for call in delta.get("tool_calls") or [] if isinstance(delta.get("tool_calls"), list) else []:
            fn = call.get("function") if isinstance(call, dict) else None
            if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                out.append((("c", i, "tool", call.get("index", 0)), fn, "arguments"))
    for i, cand in enumerate(data.get("candidates") or [] if isinstance(data.get("candidates"), list) else []):
        parts = (cand.get("content") or {}).get("parts") if isinstance(cand, dict) else None  # Gemini
        for part in parts or [] if isinstance(parts, list) else []:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                out.append((("g", i, "thought" if part.get("thought") else "text"), part, "text"))
    if protocol == "bedrock" and event == "contentBlockDelta" and isinstance(data.get("delta"), dict):  # Converse
        delta, i = data["delta"], data.get("contentBlockIndex", 0)
        if isinstance(delta.get("text"), str):
            out.append((("b", i, "text"), delta, "text"))
        for name, part in (("toolUse", "input"), ("reasoningContent", "text")):
            if isinstance(delta.get(name), dict) and isinstance(delta[name].get(part), str):
                out.append((("b", i, name), delta[name], part))
    if protocol == "ollama":
        msg = data.get("message")
        if isinstance(msg, dict):
            for name in ("content", "thinking"):
                if isinstance(msg.get(name), str):
                    out.append((("o", name), msg, name))
        if isinstance(data.get("response"), str):
            out.append((("o", "response"), data, "response"))
    return out


def _ends_block(protocol: str, event: str | None, data: dict[str, Any]) -> bool:
    """After this event no more pieces come for what was held: send it now."""
    kind = data.get("type")
    if kind in ("content_block_stop", "message_delta", "message_stop") or event in ("contentBlockStop", "messageStop"):
        return True
    if isinstance(kind, str) and kind.startswith("response.") and (kind.endswith(".done") or kind in (
            "response.completed", "response.incomplete", "response.failed")):
        return True
    choices = data.get("choices")
    if isinstance(choices, list) and any(isinstance(c, dict) and c.get("finish_reason") for c in choices):
        return True
    cands = data.get("candidates")
    if isinstance(cands, list) and any(isinstance(c, dict) and c.get("finishReason") for c in cands):
        return True
    return data.get("done") is True


class StreamRestorer:
    """Restores a stream event by event, for one answer."""

    def __init__(self, table: Pseudonyms, protocol: str) -> None:
        self.table, self.protocol = table, protocol
        self.carry: dict[Any, str] = {}  # piece key -> text held back
        self.last_piece: dict[Any, tuple[str | None, dict[str, Any]]] = {}  # key -> an event to resend it in

    def restore_event(self, event: str | None, data: Any) -> list[tuple[str | None, Any]]:
        """The event(s) to send instead of ``(event, data)``: the restored event, preceded by a made-up
        piece carrying held-back text when this event ends its block."""
        if not isinstance(data, dict):
            return [(event, self.table.restore_json(data) if isinstance(data, (list, str)) else data)]
        out: list[tuple[str | None, Any]] = []
        fields = _delta_fields(self.protocol, event, data)
        seen = {key for key, _, _ in fields}
        ending = _ends_block(self.protocol, event, data)
        for key, holder, name in fields:
            text = self.carry.pop(key, "") + holder[name]
            text = self.table.restore_text(text, json_inner=_json_piece(key))
            tail = _PARTIAL.search(text[-24:]) if not ending else None
            if tail and self.table.holds(tail.group(0)):
                self.carry[key] = tail.group(0)
                text = text[: len(text) - len(tail.group(0))]
            holder[name] = text
            self.last_piece[key] = (event, data)
        if ending:
            for key in [k for k in self.carry if k not in seen]:
                out.append(self._piece(key, self.carry.pop(key)))
        out.append((event, self._restore_rest(data, fields)))
        return out

    def flush(self) -> list[tuple[str | None, Any]]:
        """Anything still held when the stream ends."""
        return [self._piece(key, self.carry.pop(key)) for key in list(self.carry)]

    def _restore_rest(self, data: dict[str, Any], fields: list[tuple[Any, dict[str, Any], str]]) -> dict[str, Any]:
        """Whole strings (done events, final answers, tool inputs sent whole) restored in place."""
        skip = {(id(holder), name) for _, holder, name in fields}

        def walk(v: Any, parent: Any = None, key: Any = None) -> Any:
            if isinstance(v, str):
                return v if (id(parent), key) in skip else self.table.restore_text(v, json_inner=_json_text(key, v))
            if isinstance(v, list):
                return [walk(x, v, i) for i, x in enumerate(v)]
            if isinstance(v, dict):
                return {k: walk(x, v, k) for k, x in v.items()}
            return v

        return walk(data)

    def _piece(self, key: Any, text: str) -> tuple[str | None, Any]:
        """A made-up event that carries ``text`` as one more piece of ``key``, shaped like the last real one."""
        event, last = self.last_piece.get(key, (None, {}))
        new = json.loads(json.dumps(last))  # a copy with every streamed piece emptied, then ours filled in
        for k, holder, name in _delta_fields(self.protocol, event, new):
            holder[name] = text if k == key else ""
        for choice in new.get("choices") or [] if isinstance(new.get("choices"), list) else []:
            if isinstance(choice, dict):
                choice["finish_reason"] = None
        new.pop("usage", None)
        return event, new
