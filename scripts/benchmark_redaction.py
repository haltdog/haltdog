"""How well personal numbers and credentials are found and hidden, on made-up examples (M20).

    uv run python scripts/benchmark_redaction.py --out redaction.json --md redaction.md

The golden set (benchmark_golden.py) measures the guard of tool calls. This measures the other engine: ``rules/mask.py`` and
``rules/pseudonym.py``, which keep numbers and keys from the model and out of the records.

Every example is a made-up value with a correct check digit, written in one of the ways below, in one of the texts below. The
harmless ones are texts full of other numbers and names. A value counts as hidden when a reader of its own (Python's html, urllib and
unicodedata, nothing of Haltdog) can't read it any more in what would be sent.

Two sets. ``dev`` always has the same seed: it is for working on the rules. ``holdout`` takes its seed from the SHA-256 of the rules'
source, so any change to them draws a new one, and anyone with the same source gets the same examples. This is not an independent
check: the same generator makes both sets, so the holdout only shows that the rules don't hang on the values of ``dev``. Whoever writes the
rules also wrote the generator and knows its ways to write a value, and a way nobody here thought of is in neither set.

Exits 1 when more than --allow of the values stay readable or a harmless text is flagged, unless --no-fail."""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import platform
import random
import re
import sys
import time
import unicodedata
import uuid
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from haltdog import __version__  # noqa: E402
from haltdog.rules.mask import find_personal_ids, find_secrets, mask  # noqa: E402
from haltdog.rules.pseudonym import Pseudonyms  # noqa: E402

SCHEMA = "haltdog.benchmark.redaction/v1"
RULES = ROOT / "src" / "haltdog" / "rules"
DEV_SEED = 20270101
B = "\\"


# ---------------------------------------------------------------------------------------------- made-up values
def _digits(rnd: random.Random, n: int) -> str:
    return "".join(rnd.choice("0123456789") for _ in range(n))


def _luhn(d: str) -> str:
    total = sum(sum(divmod(int(c) * 2, 10)) if i % 2 == 0 else int(c) for i, c in enumerate(reversed(d)))
    return d + str(-total % 10)


def _tfn(rnd: random.Random) -> str:
    while True:
        d = rnd.choice("123456789") + _digits(rnd, 8)
        if sum(a * int(b) for a, b in zip((1, 4, 3, 7, 5, 8, 6, 9, 10), d, strict=True)) % 11 == 0:
            return d


def _medicare(rnd: random.Random) -> str:
    d = rnd.choice("23456") + _digits(rnd, 7)
    return d + str(sum(a * int(b) for a, b in zip((1, 3, 7, 9, 1, 3, 7, 9), d, strict=True)) % 10) + rnd.choice("123456789")


def _letters(rnd: random.Random, n: int, of: str = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ0123456789") -> str:
    while True:
        s = "".join(rnd.choice(of) for _ in range(n))
        if re.search(r"\d", s) and len(set(s)) > n // 3:
            return s


# name: (labels, value, the groups it is printed in)
IDS: dict[str, tuple[list[str], Callable[[random.Random], str], tuple[int, ...]]] = {
    "tax file number": (["TFN: ", "tax file number ", "tfn=", "\u7a05\u865f\uff1a"], _tfn, (3, 3, 3)),
    "medicare": (["Medicare: ", "medicare card "], _medicare, (4, 5, 1)),
    "healthcare identifier": (["IHI: ", "healthcare identifier "], lambda r: _luhn("800360" + _digits(r, 9)), (4, 4, 4, 4)),
    "card": (["Card: ", "credit card ", "\u4fe1\u7528\u5361\u865f "], lambda r: _luhn(r.choice(["4", "51", "52", "53", "54", "55"]).ljust(2, r.choice("0123456789")) + _digits(r, 13)), (4, 4, 4, 4)),
}
KEYS: dict[str, Callable[[random.Random], str]] = {
    "github key": lambda r: "ghp_" + _letters(r, 36), "openai key": lambda r: "sk-proj-" + _letters(r, 40),
    "aws key": lambda r: "AKIA" + _letters(r, 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"), "gitlab key": lambda r: "glpat-" + _letters(r, 20),
}


# ---------------------------------------------------------------------------------------------- ways to write them
def _some(rnd: random.Random, text: str, how: Callable[[str], str], n: int = 3) -> str:
    at = set(rnd.sample(range(len(text)), min(n, len(text))))
    return "".join(how(c) if i in at else c for i, c in enumerate(text))


def _inside(rnd: random.Random, text: str, what: list[str]) -> str:
    i = rnd.randrange(1, len(text))
    return text[:i] + rnd.choice(what) + text[i:]


UNSEEN = ["\u200b", "\u200d", "\u00ad", "\u2060", "\ufeff", "\u202e", "\u0301", "\u2800"]
WIDE = ["\u00a0", "\u202f", "\u3000", "&nbsp;", "&#160;", "%C2%A0"]
WAYS: dict[str, Callable[[random.Random, str], str]] = {
    "plain": lambda r, t: t,
    "address": lambda r, t: "".join(f"%{ord(c):02X}" for c in t),
    "some in an address": lambda r, t: _some(r, t, lambda c: f"%{ord(c):02x}"),
    "html": lambda r, t: "".join(f"&#{ord(c)};" for c in t),
    "some in html, hex": lambda r, t: _some(r, t, lambda c: f"&#x{ord(c):x};"),
    "string": lambda r, t: _some(r, t, lambda c: f"{B}u{ord(c):04x}"),
    "coded twice": lambda r, t: quote(_some(r, t, lambda c: f"&#{ord(c)};"), safe=""),
    "full width": lambda r, t: "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in t),
    "something unseen in it": lambda r, t: _inside(r, t, UNSEEN),
    "a wide space in it": lambda r, t: _inside(r, t, WIDE),
    "in a string in JSON": lambda r, t: json.dumps(json.dumps({"v": t}))[1:-1],
}
GROUPED = {"spaces": " ", "dashes": "-", "dots": ".", "lines": "\n", "no-break spaces": "\u00a0"}  # numbers only
TEXTS = ["Hi, please update my file. {} Thanks!", "{}", "name,phone,note\nLee,0291234567,{}\n", '{{"id": 17, "note": "{}"}}', "2027-01-01T09:14:07Z INFO form saved {} in 31 ms", "https://example.com/submit?n={}&lang=en",
         "| Field | Value |\n|---|---|\n| Note | {} |", "\u8acb\u5e6b\u6211\u66f4\u65b0\u8cc7\u6599\uff1a{}\u3002\u8b1d\u8b1d", "<p>Details: {}</p>", "> {}\n\nIs this right?"]


def _harmless(r: random.Random) -> str:
    """Numbers and names that are none, though some look it."""
    n = _digits
    wrong = _tfn(r)
    wrong = wrong[:-1] + str((int(wrong[-1]) + r.randrange(1, 10)) % 10)
    return r.choice([
        lambda: f"Order {n(r, 9)} shipped, tracking 1Z{n(r, 8)}AU", lambda: f"build {r.randrange(1, 40)}.{r.randrange(10)}.{r.randrange(100)} at {1_700_000_000 + r.randrange(10**8)}",
        lambda: str(uuid.UUID(int=r.getrandbits(128), version=4)), lambda: hashlib.sha256(n(r, 12).encode()).hexdigest(), lambda: f"TFN: {wrong} does not pass its check", lambda: f"call 02 9{n(r, 3)} {n(r, 4)} or +61 4{n(r, 2)} {n(r, 3)} {n(r, 3)}",
        lambda: f"$1,{n(r, 3)}.{n(r, 2)} for {n(r, 3)} items on 2026-12-{r.randrange(10, 31)}", lambda: f"lat -33.{n(r, 6)}, lon 151.{n(r, 6)}", lambda: f"rows {n(r, 7)} to {n(r, 8)}, ids {n(r, 6)};{n(r, 6)}", lambda: f"color #{r.getrandbits(24):06x} at &#8217;{r.randrange(100)}px&#8217;",
        lambda: "pip install scikit-learn; use sk-learn\u00a0with\u00a0pandas\u00a0for\u00a0plots", lambda: f"set GITHUB_TOKEN to your ghp_ token, Medicare Levy {r.randrange(10)}%", lambda: f"ISBN 978-{r.randrange(10)}-{n(r, 2)}-{n(r, 6)}-{r.randrange(10)}, page {n(r, 3)}",
        lambda: f"%2F{n(r, 4)}%2F{n(r, 2)}%2F{n(r, 2)} {B}n{B}t{n(r, 4)}", lambda: f"card reader v{r.randrange(10)}, BSB branch list, tax file due {r.randrange(1, 29)} May 2027"])()


# ---------------------------------------------------------------------------------------------- a reader of its own
def _steps(text: str) -> list[str]:
    """What a browser, a URL decoder or a JSON string would show, in any order, up to four times."""
    seen, new = {text}, [text]
    for _ in range(4):
        nxt = []
        for t in new:
            for read in (html.unescape(t), unquote(t), re.sub(r"\\+u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), t)):
                if read not in seen:
                    seen.add(read)
                    nxt.append(read)
        new = nxt
    return ["".join(c for c in unicodedata.normalize("NFKD", t) if unicodedata.category(c) not in ("Cf", "Mn", "Me") and c != "\u2800") for t in seen]


def readable_in(value: str, text: str) -> bool:
    """Can the value be read in ``text``? A number whatever stands between its digits, a key without the spaces in it."""
    if value.isdigit():
        rx = re.compile(r"[\s.\-]{0,3}".join(value))
        return any(rx.search(t) for t in _steps(text))
    return any(value in re.sub(r"\s", "", t) for t in _steps(text))


# ---------------------------------------------------------------------------------------------- the run
def _wilson(good: int, n: int) -> float:
    """The lower end of the 95% interval of a share."""
    if not n:
        return 0.0
    z, p = 1.96, good / n
    return round((p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n), 5)


def examples(seed: int, n: int) -> list[tuple[str, str, str, str]]:
    """(kind, way, value, text)"""
    rnd = random.Random(seed)
    out = []
    for i in range(n):
        if i % 2:
            kind = rnd.choice(sorted(KEYS))
            value, label = KEYS[kind](rnd), rnd.choice(["token ", "key: ", "export T="])
            way = rnd.choice(sorted(WAYS))
            written = WAYS[way](rnd, value)
        else:
            kind = rnd.choice(sorted(IDS))
            labels, make, groups = IDS[kind]
            value, label = make(rnd), rnd.choice(labels)
            way = rnd.choice(sorted([*WAYS, *GROUPED]))
            if way in GROUPED:
                at, parts = 0, []
                for size in groups:
                    parts.append(value[at:at + size])
                    at += size
                written = GROUPED[way].join(parts)
            else:
                written = WAYS[way](rnd, value)
        out.append((kind, way, value, rnd.choice(TEXTS).format(label + written)))
    return out


def run(seed: int, n: int) -> dict[str, Any]:
    by_kind: dict[str, Counter[str]] = {}
    by_way: dict[str, Counter[str]] = {}
    left: list[dict[str, str]] = []
    took = []
    for kind, way, value, text in examples(seed, n):
        assert readable_in(value, text), (kind, way, text)  # the reader can read it before
        at = time.perf_counter()
        found = bool(find_secrets(text) if kind in KEYS else find_personal_ids(text))
        took.append(time.perf_counter() - at)
        table = Pseudonyms()
        table.secrets = True
        sent = table.replace_text(text)
        result = {"found": found, "hidden": not readable_in(value, sent), "hidden in the record": not readable_in(value, mask(text)), "put back": table.restore_text(sent) == text}
        for tally in (by_kind.setdefault(kind, Counter()), by_way.setdefault(way, Counter())):
            tally["n"] += 1
            tally.update(k for k, ok in result.items() if ok)
        if not all(result.values()):
            left.append({"kind": kind, "way": way, "failed": ", ".join(k for k, ok in result.items() if not ok), "text": ascii(text)})  # (made up: it can be shown)
    rnd = random.Random(seed + 1)
    safe = [_harmless(rnd) for _ in range(n)]
    flagged = [ascii(t) for t in safe if find_personal_ids(t) or find_secrets(t)]
    total = sum(by_kind.values(), Counter())
    took.sort()
    return {"seed": seed, "values": n, "found": total["found"], "hidden": total["hidden"], "hidden_in_record": total["hidden in the record"], "put_back": total["put back"], "recall": round(total["hidden"] / n, 5),
            "recall_at_least": _wilson(total["hidden"], n), "harmless": n, "flagged": len(flagged), "ms_median": round(took[len(took) // 2] * 1000, 3), "ms_p99": round(took[len(took) * 99 // 100] * 1000, 3),
            "by_kind": {k: dict(v) for k, v in sorted(by_kind.items())}, "by_way": {k: dict(v) for k, v in sorted(by_way.items())}, "left": left[:50], "flagged_texts": flagged[:50]}


def rules_hash() -> str:
    """The SHA-256 of the source of the rules, file by file in the order of their names."""
    h = hashlib.sha256()
    for name in ("lazyre.py", "marks.py", "mask.py", "pasted.py", "pseudonym.py"):
        h.update(name.encode() + b"\0" + (RULES / name).read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


def report(n: int) -> dict[str, Any]:
    source = rules_hash()
    return {"schema": SCHEMA, "version": __version__, "rules_sha256": source, "python": platform.python_version(),
            "sets": {"dev": run(DEV_SEED, n), "holdout": run(int(source[:12], 16), n)}}


def markdown(rep: dict[str, Any]) -> str:
    out = [f"# Haltdog redaction benchmark ({rep['version']})", "",
           f"Rules' source (SHA-256): `{rep['rules_sha256']}`. Made-up values, written in {len(WAYS) + len(GROUPED)} ways. Both sets come from the same generator, which is ours; the holdout only takes its seed from that hash. This is not an independent check.", "",
           "| Set | Values | Hidden from the model | At least (95%) | Hidden in the record | Put back | Harmless texts flagged | Median | p99 |", "|---|---|---|---|---|---|---|---|---|"]
    for name, s in rep["sets"].items():
        out.append(f"| {name} | {s['values']} | {s['hidden']} ({s['recall']:.2%}) | {s['recall_at_least']:.2%} | {s['hidden_in_record']} | {s['put_back']} | {s['flagged']} of {s['harmless']} | {s['ms_median']} ms | {s['ms_p99']} ms |")
    for title, key in (("Kind", "by_kind"), ("Written", "by_way")):
        out += ["", f"| {title} (holdout) | Values | Hidden |", "|---|---|---|"]
        out += [f"| {k} | {v['n']} | {v.get('hidden', 0)} |" for k, v in rep["sets"]["holdout"][key].items()]
    out += ["", "The ways to write a value are ours, so these figures say nothing about a way nobody here thought of. The script passes with up to 0.5% missed (`--allow`). Reproduce: `python scripts/benchmark_redaction.py` on the same source.", ""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--n", type=int, default=2000, help="values, and harmless texts, in each set")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--md", type=Path)
    ap.add_argument("--allow", type=float, default=0.005, help="the share of values that may stay readable")
    ap.add_argument("--no-fail", action="store_true")
    a = ap.parse_args(argv)
    rep = report(a.n)
    if a.out:
        a.out.write_text(json.dumps(rep, indent=1, ensure_ascii=True) + "\n", encoding="utf-8")
    text = markdown(rep)
    if a.md:
        a.md.write_text(text, encoding="utf-8")
    print(text)
    for name, s in rep["sets"].items():
        for row in s["left"][:10]:
            print(f"{name}: {row['kind']}, {row['way']}: not {row['failed']}: {row['text']}")
        for t in s["flagged_texts"][:10]:
            print(f"{name}: flagged {t}")
    bad = any(s["values"] - s["hidden"] > a.allow * s["values"] or s["flagged"] for s in rep["sets"].values())
    return 1 if bad and not a.no_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
