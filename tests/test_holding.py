"""A pattern that names words no match can do without is not run on a text without them: the words have to be right."""
import random
import re
from re import _constants as C
from re import _parser as parser

import pytest

from haltdog.rules import lazyre, mask


def _can_do_without(nodes, words, any_case):
    """Is there a way through the pattern that holds none of ``words``? Only what is plain letters one after another counts."""
    small = (lambda t: t.lower()) if any_case else (lambda t: t)

    def texts(nodes):  # what a match may look like: letters as they are, "\\0" for anything else
        ways = [""]
        for op, av in nodes:
            if op is C.LITERAL:
                more = [chr(av)]
            elif op is C.SUBPATTERN:
                more = texts(av[3])
            elif op is C.BRANCH:
                more = [t for branch in av[1] for t in texts(branch)]
            elif op in (C.MAX_REPEAT, C.MIN_REPEAT, C.POSSESSIVE_REPEAT):
                low, _, inner = av
                more = ["\0"] if low == 0 and len(inner) == 1 and inner[0][0] is not C.SUBPATTERN else ["", *texts(inner)] if low == 0 else \
                    ["\0"] if inner[0][0] is C.IN else [t * min(low, 2) + "\0" for t in texts(inner)]
                more = ["", *more] if low == 0 else more
            elif op is C.IN and all(o is C.LITERAL for o, _ in av):
                more = [chr(c) for _, c in av]
            elif op in (C.ASSERT, C.ASSERT_NOT, C.AT):
                more = [""]
            else:
                more = ["\0"]
            ways = [t for t in dict.fromkeys(a + b for a in ways for b in more) if not any(small(w) in small(t) for w in words)]
            assert len(ways) < 200_000
        return ways
    return texts(nodes)


HOLDING = {name: rx for name, rx in [*mask.SECRET_PATTERNS, *mask.PII_PATTERNS, *mask._BANK_LABELLED] if isinstance(rx, lazyre.Holding)}
HOLDING |= {n: rx for n, rx in vars(mask).items() if isinstance(rx, lazyre.Holding)}


def test_the_patterns_that_name_their_words():
    assert len(HOLDING) > 30
    assert set(mask._HOLDS) <= set(HOLDING)


@pytest.mark.parametrize("name", sorted(set(HOLDING) - {"_BEHIND_CODE", "_KEY"}))
def test_no_match_can_do_without_the_words(name):
    rx = HOLDING[name]
    flags = rx.rx.asked if isinstance(rx.rx, lazyre.Lazy) else rx.rx.flags & ~re.ASCII & ~re.UNICODE
    left = _can_do_without(parser.parse(rx.pattern, flags), rx.words, rx.any_case)
    assert not left, left[:3]


def test_the_starts_of_keys_all_hold_one_of_the_words():
    left = _can_do_without(parser.parse(mask._KEY_START[3:-1]), mask._KEY_STARTS, False)
    assert not left, left[:3]


@pytest.mark.parametrize("text", ["b\u017fb: 062-000", "\u017fort code 20-00-00", "BAN\u212a details: 062-000", "B\u017fB 062-000"])
def test_letters_a_pattern_takes_for_others_are_taken_for_them_here_too(text):
    for name, rx in mask._BANK_LABELLED:
        assert bool(rx.search(text)) == bool(getattr(rx, "rx", rx).search(text)), name


def test_a_pattern_held_back_finds_what_it_found_alone():
    rng = random.Random(5)
    bits = ["BSB", "bsb", "Bank details", "sort code", "SORT-CODE", "acct", "A/C", "戶口號碼", "FPS", "轉數快", "Bearer ", "card", "Pan", "https://u:p", "@h.example/", "x@y.example",
            " 062-000", " 12345678", ": ", "20-00-00 ", "a" * 24, "1", " ", "\n", "\u0130", "\u0131", "\u017f", "\u212a"]
    for _ in range(4_000):
        text = "".join(rng.choice(bits) for _ in range(rng.randint(1, 9)))
        for name, rx in HOLDING.items():
            assert [m.span() for m in rx.finditer(text)] == [m.span() for m in rx.rx.finditer(text)], (name, text)
            assert bool(rx.search(text)) == bool(rx.rx.search(text)) and rx.sub("#", text) == rx.rx.sub("#", text), (name, text)


def test_codes_are_looked_for_at_their_signs_as_in_the_whole_text():
    rng = random.Random(6)
    bits = ["&#56", ";", "&amp;", "%38", "%25", "\\", "\\x38", "\\070", "865414088", "865 414 088", "0", "9", " ", "-", ":", "&#x", "a", "\\u8654", "%u", "20241231", "=%2"]
    rxs = (mask._GLUED_DIGIT, mask._RAW_NUMBER, mask._RAW_LATER, mask._CUT, mask._CUT_LATER, mask._OPEN_LONG, mask._LOOSE)
    found = 0
    for _ in range(6_000):
        text = "".join(rng.choice(bits) for _ in range(rng.randint(2, 14)))
        for rx in rxs:
            want = [m.span() for m in rx.finditer(text)]
            found += len(want)
            assert [m.span() for m in mask._at_signs(rx, text)] == want, (rx, text)
    assert found > 1_000
