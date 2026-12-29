"""Writes src/haltdog/rules/headwords.py: for each command in rules/overreach.py, words of which one stands in every
text its head matches. A text with none of them needs no regular expression. tests/test_head_words.py checks that the
file is up to date; run ``python scripts/head_words.py`` after changing a head."""

from __future__ import annotations

import re
from pathlib import Path
from re import _constants as C  # type: ignore[attr-defined]
from re import _parser as P  # type: ignore[attr-defined]
from typing import Any

FILE = Path(__file__).resolve().parents[1] / "src" / "haltdog" / "rules" / "headwords.py"
HEAD = '''"""Made by scripts/head_words.py: for each command in overreach.py, words of which one stands in every text it matches."""

HEAD_WORDS: tuple[tuple[str, ...], ...] = (
'''


def needed(seq: Any) -> set[str]:
    """Texts of which one is in every match of a parsed pattern; empty when there is no such text."""
    found: list[set[str]] = []
    run = ""
    for op, av in [*seq, (None, None)]:
        if op is C.LITERAL and av < 128:
            run += chr(av).lower()
            continue
        if run:
            found.append({run})
            run = ""
        if op is C.SUBPATTERN:
            found.append(needed(av[3]))
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT) and av[0] >= 1:
            found.append(needed(av[2]))
        elif op is C.BRANCH:
            each = [needed(b) for b in av[1]]
            found.append(set().union(*each) if all(each) else set())
    # the set whose shortest word is the longest: the fewest texts hold it by chance
    return max(found, key=lambda s: (min(map(len, s)), -len(s)) if s else (0, 0), default=set())


def words() -> list[tuple[str, ...]]:
    from haltdog.rules import overreach
    return [tuple(sorted(needed(P.parse(c.raw, re.I)))) for c in overreach._CMDS + overreach._MONEY]  # noqa: SLF001


def text() -> str:
    return HEAD + "".join(f"    {w!r},\n".replace("'", '"') for w in words()) + ")\n"


if __name__ == "__main__":
    FILE.write_text(text())
