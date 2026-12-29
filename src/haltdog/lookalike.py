"""Names written with letters that only look like other letters.

``аcme`` with a Cyrillic а reads as ``acme`` to a person, but is another name to a program: another project, with its
own budget and no pause. Letters of the Cyrillic and Greek alphabets that look the same as a Latin one are read as
that one, when the whole word can be read so: ``отдел`` and ``λόγος`` stay what they are. Signs that show nothing are left
out, and every dash is one dash.
"""

from __future__ import annotations

import re
import unicodedata

_SAME = dict(zip(
    "АВЕКМНОРСТУХІЈЅԚԜҺӀ" "аеорсухіјѕһԁԛԝѵӏк" "ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ" "αικνορυχ" "ıɑɡ"
    "օոսհցզ" "ᎪᏴᏟᎠᎬᏀᎻᎫᏦᏞᎷᏢᏒᏚᎢᏙᎳᏃ",
    "ABEKMHOPCTYXIJSQWHI" "aeopcyxijshdqwvlk" "ABEZHIKMNOPTYX" "aikvopux" "iag"
    "onuhgq" "ABCDEGHJKLMPRSTVWZ", strict=True))
_TABLE = str.maketrans(_SAME)
_WORD = re.compile(r"[^\W\d_]+")

# Marks and letters that show nothing: joiners and variation selectors (Unicode calls them marks, not control signs)
_UNSEEN = re.compile("[\u034f\u17b4\u17b5\u180b-\u180f\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_BLANK = re.compile("[\u115f\u1160\u3164\uffa0\u2800]")
_DASH = re.compile("[\u02d7\u05be\u1400\u1806\u2010-\u2015\u2043\u2212\u2796\u2cba\u301c\u3030\ufe58\ufe63\uff0d]"
                   "|(?<=[A-Za-z0-9])[\u30fc\u4e00\u3161\u0640]+(?=[A-Za-z0-9])")
_QUOTE = re.compile("[\u2018\u2019\u201b\u02bc\u02b9\u2032]")


def seen(name: str) -> str:
    """``name`` as a person sees it: signs that show nothing are gone, one that shows a gap is a space."""
    if name.isascii():
        return name
    return _BLANK.sub(" ", "".join(ch for ch in _UNSEEN.sub("", name) if unicodedata.category(ch) != "Cf"))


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
    """What two spellings of one name have in common: case, look-alike letters and dashes, and signs that show nothing
    do not tell them apart."""
    text = _QUOTE.sub("'", _DASH.sub("-", seen(unicodedata.normalize("NFKC", name))))
    return " ".join(latin(text).casefold().split())


def one_dash(name: str) -> str:
    """Every kind of dash as ``-``, also the letters that look like one between two Latin letters."""
    return name if name.isascii() else _DASH.sub("-", name)
