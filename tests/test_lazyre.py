"""Patterns are made ready on first use, so the hook starts quickly; each must still compile."""

from __future__ import annotations

import importlib
import pkgutil
import re

from haltdog import rules
from haltdog.rules import lazyre


def _patterns(value, depth=0):
    if isinstance(value, lazyre.Lazy):
        yield value
    elif depth < 5 and isinstance(value, dict):
        for v in value.values():
            yield from _patterns(v, depth + 1)
    elif depth < 5 and isinstance(value, (list, tuple)):
        for v in value:
            yield from _patterns(v, depth + 1)
    elif depth < 5 and type(value).__module__.startswith("haltdog.rules"):
        for name in getattr(type(value), "__slots__", None) or getattr(value, "__dict__", {}):
            yield from _patterns(getattr(value, name, None), depth + 1)


def test_every_pattern_compiles():
    found = 0
    for info in pkgutil.iter_modules(rules.__path__):
        module = importlib.import_module(f"haltdog.rules.{info.name}")
        for name, value in vars(module).items():
            for lazy in _patterns(value):
                assert re.compile(lazy.pattern, lazy.asked) is not None, f"{info.name}.{name}"
                found += 1
    assert found > 500


def test_it_answers_like_the_pattern_itself():
    lazy, rx = lazyre.compile(r"(?P<a>x+)(y)?", re.I), re.compile(r"(?P<a>x+)(y)?", re.I)
    assert lazy.pattern == rx.pattern and "search" not in vars(lazy)
    assert lazy.search("aXXy").span() == rx.search("aXXy").span() and "search" in vars(lazy)
    assert (lazy.sub("-", "axb"), lazy.split("axb"), lazy.groupindex, lazy.flags) == (rx.sub("-", "axb"), rx.split("axb"), rx.groupindex, rx.flags)
    assert lazyre.compile("a").flags == re.compile("a").flags
