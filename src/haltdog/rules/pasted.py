"""Pictures, PDFs and other files written into a text as base64: `See attached: data:application/pdf;base64,JVBERi0...`, or the
base64 alone (P11-M11-1). To the model they are the file, so with X09 on they count as an attachment does, and a record keeps
`[file]` in their place."""

from __future__ import annotations

import base64
import html
import unicodedata
from typing import NamedTuple
from urllib.parse import unquote

from . import lazyre

LEAST = 28  # characters of base64 (21 bytes): what is shorter, or ends in dots, is an example in a manual (`iVBORw0KGgo...`)
_DOTS = lazyre.compile(r"\s?(?:\.\.|\u2026|<|\$\{|\[)")
_LETTERS = r"[A-Za-z0-9+/_-]"
# what may stand between two lines of it: a line break, also as `\n` in JSON or code, quotes and `+` around the pieces, `> ` of a quote
_BREAK = r"(?:\s|\\++[nrt]|[\"'`+>|*#,()]|\\(?=[\s\"'])){1,40}+"
_RUN = rf"{_LETTERS}++(?:{_BREAK}{_LETTERS}{{20,}}+)*+(?:{_BREAK}{_LETTERS}{{1,19}}+=)?+"
# How each kind of file begins, in base64. Distinctive ones count wherever they stand; short ones only at the start of a word
_STARTS = (r"iVBORw0KGg|JVBERi0|[A-Za-z0-9+/_-]{2}VQREYtM[ST]|[A-Za-z0-9+/_-]{3}lUERGLT[EI]|R0lGOD[dl]h"
           r"|(?<![A-Za-z0-9+/_-])(?:/9j/[2-7/]|_9j_[2-7_]|UklGR[A-Za-z0-9+/_-]{6}(?:XRUJQ|XQVZF|BVkkg)|T2dnUw|ZkxhQ|SUQz[AB]|SUkqA|TU0AK|UEsDBB|0M8R4KGx|AAAA[A-Z][A-Z]Z0eX|Qk[0-3][A-Za-z0-9+/]{3}[A-Za-z0-9+/]AAAA)")
_BARE = lazyre.compile(rf"(?={_STARTS})(?P<b64>{_RUN})")
_URL = lazyre.compile(r"(?i:data\s{0,3}:\s{0,3}(?P<type>[a-z0-9.+-]{0,60}+(?:/[a-z0-9.+-]{0,100}+)?)(?P<more>(?:\s{0,3};[^,:\n\"'<>]{0,300}+)?),)(?:\s|\\[nrt]){0,8}")
_AT = lazyre.compile(_RUN)
_IN_CLEAR = lazyre.compile(r"[^\s\"'<>)]{64,}+")
_JOIN = lazyre.compile(r"[\"'`](?:\s|\\[nrt]){0,40}\+?(?:\s|\\[nrt]){0,40}[\"'`]")
_NOT_IT = lazyre.compile(r"\\++[nrt]|[^A-Za-z0-9+/_-]")
_MEDIA = lazyre.compile(r"(?i)(?:image/(?!svg)|audio/|video/|application/(?:pdf|msword|zip|vnd\.(?:ms-(?!fontobject)|openxmlformats|oasis)))")
_HARMLESS = lazyre.compile(r"(?i)font/|application/(?:x-|vnd\.ms-)?font|application/wasm")
_DIGITS = lazyre.compile(rb"\d[\d ._/-]{5,}\d")
_HEX = lazyre.compile(r"(?i)(?<![0-9a-f])(?:89504e470d0a1a0a|255044462d|ffd8ff[def]|474946383[79]61)[0-9a-f]{100,}+")
_WORDS = ("iVBORw0KGg", "JVBERi0", "VQREYt", "lUERGLT", "R0lGOD", "9j", "UklGR", "T2dnUw", "ZkxhQ", "SUQz", "SUkqA", "TU0AK", "UEsDBB", "0M8R4KGx", "Z0eX", "AAAA")
_HEX_WORDS = ("89504e47", "255044462d", "ffd8ff", "4749463")
_CODE = lazyre.compile(r"\\++(?:u00|x|u\{0*)([0-7][0-9a-fA-F])\}?")
# what goes on behind the letters: `=` at the end, and `+`, `/` and `=` written as codes with more letters behind them
_ITS_REST = lazyre.compile(r"(?:(?:=|%(?:25)*+(?:2[bBfF]|3[dD]|0[aAdD])|&(?:#(?:43|47|61|x2[bBfF]|x3[dD])|plus|sol|equals);|\\++(?:u00|x)(?:2[bBfF]|3[dD]))[A-Za-z0-9+/_-]*+)*+")
_HIDDEN = dict.fromkeys((0xAD, 0x34F, 0x61C, *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2070), 0xFEFF))
_ROUNDS = 8


class Pasted(NamedTuple):
    start: int
    end: int
    data: bytes  # what the file holds, as far as it could be read
    text: str  # a file that is plain text: its words
    unread: bool  # a picture, PDF or other file nobody here can read


def _bytes(run: str) -> bytes:
    text = _NOT_IT.sub("", _JOIN.sub("", run)).replace("-", "+").replace("_", "/")
    text = text[:-1] if len(text) % 4 == 1 else text
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return b""


def _words(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return text if sum(c.isprintable() or c.isspace() for c in text) >= len(text) * 0.95 and "\x00" not in text else ""


def known(data: bytes) -> bool:
    """Begins as a picture, PDF, sound, film or office file does."""
    return data.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"II*\x00", b"MM\x00*", b"OggS", b"fLaC", b"ID3", b"PK\x03\x04", b"\xd0\xcf\x11\xe0")) \
        or b"%PDF-" in data[:1024] or data[:4] == b"RIFF" or data[4:8] == b"ftyp" or (data[:2] == b"BM" and data[6:10] == b"\0\0\0\0")


def _example(data: bytes, text: str, end: int) -> bool:
    """`iVBORw0KGgoAAAANSUhEUgAA...`: the first letters of one, with dots behind them and no number in them."""
    return len(data) < 120 and _DOTS.match(text, end) is not None and not _DIGITS.search(data)


def harmless(kind: str) -> bool:
    """A type of file that shows no text: a font, a program."""
    return _HARMLESS.match(kind) is not None


def _in(text: str) -> list[Pasted]:
    found: list[Pasted] = []
    end = 0
    low = text.lower()
    if "data" in low:
        for m in _URL.finditer(text):
            if m.start() < end:
                continue
            kind, more = m["type"], m["more"].lower()
            if "base64" not in more:
                clear = _IN_CLEAR.match(text, m.end()) if _MEDIA.match(kind) else None
                if clear:
                    end = clear.end()
                    found.append(Pasted(m.start(), end, unquote(text[m.end():end], "latin-1").encode("latin-1", "replace"), "", True))
                continue
            run = _AT.match(text, m.end())
            if run is None:
                continue
            data = _bytes(run.group(0))
            words = "" if known(data) else _words(data)
            unread = not words and len(data) >= LEAST * 3 // 4 and not _example(data, text, run.end()) and (known(data) or not harmless(kind))
            if words or unread:
                end = run.end()
                found.append(Pasted(m.start(), end, data, words, unread))
    if any(w in text for w in _WORDS):
        taken = [(p.start, p.end) for p in found]
        for m in _BARE.finditer(text):
            if m.end() - m.start() < LEAST or any(a <= m.start() < b for a, b in taken):
                continue
            data = _bytes(m["b64"])
            if len(data) >= LEAST * 3 // 4 and known(data) and not _example(data, text, m.end()):
                found.append(Pasted(m.start(), m.end(), data, "", True))
    if any(w in low for w in _HEX_WORDS):
        found += [Pasted(*m.span(), bytes.fromhex(low[m.start():m.start() + (m.end() - m.start()) // 2 * 2]), "", True) for m in _HEX.finditer(low)]
    return sorted(found)


def _plainer(text: str) -> str:
    """The text with the characters that stand in it as their numbers, and without what shows nothing."""
    for _ in range(_ROUNDS):
        was = text
        if "%" in text:
            text = unquote(text)
        if "&" in text:
            text = html.unescape(text)
        if "\\" in text:
            text = _CODE.sub(lambda m: chr(int(m.group(1), 16)), text).replace("\\/", "/")
        if text == was:
            break
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text.translate(_HIDDEN))
    return text


def files_in(text: str) -> list[Pasted]:
    """The files written into ``text``, where they are in it. When none stands there in clear, a text with characters written as
    codes (`data%3Aimage%2Fpng`) is read once more; the places are those of that reading then (``strip`` takes the first only)."""
    if len(text) < LEAST:
        return []
    found = _in(text)
    if not any(p.unread for p in found) and (not text.isascii() or "%" in text or "&" in text or "\\" in text):
        plain = _plainer(text)
        if plain != text:
            found += _in(plain)
    return found


def strip(text: str) -> str:
    """``text`` as a record keeps it: `[file]` where a file stands."""
    if len(text) < LEAST:
        return text
    found = _in(text)
    if not any(p.unread for p in found) and any(p.unread for p in files_in(text)):
        text = _plainer(text)  # written in codes, or with characters in it that show nothing
        found = _in(text)
    for p in reversed(found):
        if p.unread:
            text = text[:p.start] + "[file]" + text[_ITS_REST.match(text, p.end).end():]  # type: ignore[union-attr]
    return text
