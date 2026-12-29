"""rules/headwords.py says which commands a text can hold at all; a word missing there would switch a check off."""

import importlib.util
import re
from pathlib import Path

from haltdog.rules import headwords, overreach

_spec = importlib.util.spec_from_file_location("head_words", Path(__file__).resolve().parents[1] / "scripts" / "head_words.py")
made = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(made)


def test_the_file_is_up_to_date():
    assert headwords.HEAD_WORDS == tuple(made.words()), "run: python scripts/head_words.py"
    assert len(headwords.HEAD_WORDS) == len(overreach._CMDS + overreach._MONEY)
    assert all(headwords.HEAD_WORDS), "a command without a word is tried on every text"


def test_a_word_of_every_kind_of_pattern():
    def needed(p):
        return made.needed(made.P.parse(p, re.I))
    assert needed(r"npm\s+publish\b") == {"publish"}
    assert needed(r"(?:cat|tee)\b") == {"cat", "tee"}
    assert needed(r"(?:cat|\w+)\b") == set()
    assert needed(r"(?:sudo\s+)?reboot") == {"reboot"}
    assert needed(r"https?\b") == {"http"}
