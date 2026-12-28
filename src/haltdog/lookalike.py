"""Names written with letters that only look like other letters.

``аcme`` with a Cyrillic а reads as ``acme`` to a person, but is another name to a program: another project, with its
own budget and no pause. Letters of the Cyrillic and Greek alphabets that look the same as a Latin one are read as
that one, when the whole word can be read so: ``отдел`` and ``λόγος`` stay what they are.
"""

from __future__ import annotations

import re
import unicodedata

_SAME = dict(zip(
    "АВЕКМНОРСТУХІЈЅԚԜҺӀ" "аеорсухіјѕһԁԛԝѵӏк" "ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ" "αικνορυχ" "ıɑɡ",
    "ABEKMHOPCTYXIJSQWHI" "aeopcyxijshdqwvlk" "ABEZHIKMNOPTYX" "aikvopux" "iag", strict=True))
_TABLE = str.maketrans(_SAME)
_WORD = re.compile(r"[^\W\d_]+")


def _latin(ch: str) -> bool:
    return ch.isascii() or unicodedata.name(ch, "").startswith("LATIN")


def latin(name: str, *, mixed_only: bool = False) -> str:
    """``name`` with look-alike letters made Latin. ``mixed_only``: only in words that mix alphabets, which no
    language does; a word all in look-alikes (the Russian ``сахар``) is then left as it is."""
    if name.isascii():
        return name

    def word(m: re.Match[str]) -> str:
        w = m.group(0)
        if w.isascii() or mixed_only and not any(ch.isascii() for ch in w):
            return w
        t = w.translate(_TABLE)
        return t if all(_latin(ch) for ch in t) else w

    return _WORD.sub(word, name)


def same_name(name: str) -> str:
    """What two spellings of one name have in common: case and look-alike letters do not tell them apart."""
    return latin(unicodedata.normalize("NFKC", name)).casefold()
