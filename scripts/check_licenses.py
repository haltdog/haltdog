"""Fail if a runtime dependency is not under a permissive licence; optionally write THIRD_PARTY_LICENSES.md.

Haltdog's core is Apache-2.0 and must stay free of copyleft runtime dependencies (no GPL/LGPL/AGPL).
MPL-2.0 is allowed only for packages we ship unmodified (certifi).

    uv run python scripts/check_licenses.py --write THIRD_PARTY_LICENSES.md
    uv run python scripts/check_licenses.py --sbom sbom.cdx.json   # gate a CycloneDX SBOM instead
"""

from __future__ import annotations

import argparse
import re
import sys
from importlib import metadata

from packaging.requirements import Requirement

# Files of other projects that ship inside the package, with their licence text beside them
BUNDLED = [("three.js", "0.188.0", "MIT", "src/haltdog/dashboard/static/vendor/three-LICENSE.txt")]

# D4B1-P1-11: exact SPDX ids, never a piece of a name ("UNLICENSED" held "UNLICENSE"; "BSD-like, limited use"
# held "BSD"). An expression is read as SPDX: every part of an AND must be allowed, one choice of an OR is enough.
ALLOWED = frozenset({"MIT", "MIT-0", "0BSD", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "PSF-2.0", "Python-2.0",
                     "ISC", "Unlicense", "Zlib", "CC0-1.0"})
ALLOWED_WITH = frozenset({("Apache-2.0", "LLVM-exception")})
ALLOWED_EXCEPTIONS = {"certifi": "MPL-2.0 (shipped unmodified)"}
FORBIDDEN = re.compile(r"\b(A?GPL|LGPL|GNU (Lesser |Affero )?General Public|SSPL|Server Side Public|BUSL|Business Source|"
                       r"Commons Clause|Elastic License|ELv2|Llama \d* ?Community)\b", re.I)
# What packages write instead of an SPDX id: trove classifiers and common spellings, matched whole
ALIASES = {
    "mit license": "MIT", "mit": "MIT", "the mit license": "MIT", "mit-0": "MIT-0",
    "bsd license": "BSD-3-Clause", "new bsd license": "BSD-3-Clause", "bsd 3-clause license": "BSD-3-Clause",
    "bsd-3-clause license": "BSD-3-Clause", "simplified bsd license": "BSD-2-Clause", "bsd 2-clause license": "BSD-2-Clause",
    "apache software license": "Apache-2.0", "apache license 2.0": "Apache-2.0", "apache 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache 2": "Apache-2.0",
    "python software foundation license": "PSF-2.0", "psf license": "PSF-2.0", "psfl": "PSF-2.0",
    "isc license (iscl)": "ISC", "isc license": "ISC", "the unlicense (unlicense)": "Unlicense",
    "zlib/libpng license": "Zlib", "cc0 1.0 universal (cc0 1.0) public domain dedication": "CC0-1.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
}
_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def spdx_ok(expr: str) -> bool:
    """An SPDX expression whose every required licence is allowed. Anything unreadable is not allowed."""
    tokens = _TOKEN.findall(expr or "")
    pos = 0

    def peek() -> str:
        return tokens[pos] if pos < len(tokens) else ""

    def take() -> str:
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def term() -> bool:
        tok = take() if peek() else ""
        if tok == "(":
            ok = either()
            if take() != ")":
                raise ValueError("unbalanced")
            return ok
        if not tok or tok.upper() in ("AND", "OR", "WITH", ")"):
            raise ValueError("expected a licence")
        name = ALIASES.get(tok.lower(), tok).removesuffix("+")
        if peek().upper() == "WITH":
            take()
            return (name, take()) in ALLOWED_WITH
        return name in ALLOWED

    def both() -> bool:
        ok = term()
        while peek().upper() == "AND":
            take()
            ok = term() and ok
        return ok

    def either() -> bool:
        ok = both()
        while peek().upper() == "OR":
            take()
            ok = both() or ok
        return ok

    try:
        ok = either()
    except (ValueError, IndexError):
        return False
    return ok and pos == len(tokens)


def licence_ok(lic: str) -> bool:
    """One licence field: an SPDX expression, or classifiers/names joined by "; " (all must be allowed)."""
    lic = (lic or "").strip()
    if not lic or FORBIDDEN.search(lic):
        return False
    # a classifier as an SBOM writes it whole: "License :: OSI Approved :: BSD License"
    parts = [p.split("::")[-1].strip() for p in lic.split(";") if p.strip()]
    return all(ALIASES.get(p.lower(), "") in ALLOWED or spdx_ok(p) for p in parts)


def licence_of(dist: metadata.Distribution) -> str:
    md = dist.metadata
    expr = md.get("License-Expression")
    if expr:
        return expr.strip()
    classifiers = [c.split("::")[-1].strip() for c in md.get_all("Classifier") or [] if c.startswith("License ::")]
    if classifiers:
        return "; ".join(classifiers)
    raw = (md.get("License") or "").strip().splitlines()
    return raw[0][:80] if raw else "UNKNOWN"


def runtime_closure(root: str, extras: tuple[str, ...] = ()) -> dict[str, metadata.Distribution]:
    seen: dict[str, metadata.Distribution] = {}
    todo = [(root, extras)]
    while todo:
        name, extra = todo.pop()
        key = re.sub(r"[-_.]+", "-", name).lower()
        if key in seen:
            continue
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            continue
        seen[key] = dist
        for req_s in dist.requires or []:
            req = Requirement(req_s)
            if req.marker and not any(req.marker.evaluate({"extra": e}) for e in (extra or ("",))):
                continue
            todo.append((req.name, tuple(req.extras)))
    seen.pop("haltdog", None)
    return seen


def sbom_rows(path: str) -> list[tuple[str, str, str, str]]:
    """(name, version, licence, note) for every component of a CycloneDX JSON SBOM."""
    import json

    with open(path, encoding="utf-8") as fh:
        bom = json.load(fh)
    rows = []
    for comp in bom.get("components") or []:
        names = []
        for entry in comp.get("licenses") or []:
            if "expression" in entry:
                names.append(entry["expression"])
            lic = entry.get("license") or {}
            names.append(lic.get("id") or lic.get("name") or "")
        key = re.sub(r"[-_.]+", "-", comp.get("name", "")).lower()
        rows.append((comp.get("name", "?"), comp.get("version", ""), "; ".join(n for n in names if n) or "UNKNOWN",
                     ALLOWED_EXCEPTIONS.get(key, "")))
    return rows


def allowed(name: str, lic: str) -> bool:
    key = re.sub(r"[-_.]+", "-", name).lower()
    return key in ALLOWED_EXCEPTIONS or licence_ok(lic)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", help="write a markdown table of third-party licences to this file")
    ap.add_argument("--extra", action="append", default=[], help="also check an optional extra, e.g. postgres")
    ap.add_argument("--sbom", help="check the components of this CycloneDX JSON SBOM instead of the installed closure")
    args = ap.parse_args()
    if args.sbom:
        rows = sbom_rows(args.sbom)
    else:
        rows = [(dist.metadata["Name"], dist.version, licence_of(dist), ALLOWED_EXCEPTIONS.get(key, ""))
                for key, dist in sorted(runtime_closure("haltdog", tuple(args.extra)).items())]
    bad = [f"{name} {ver}: {lic}" for name, ver, lic, _ in rows if not allowed(name, lic)]
    bad += [f"{name} {ver}: {lic}" for name, ver, lic, _ in BUNDLED if not allowed(name, lic)]
    if args.write:
        with open(args.write, "w", encoding="utf-8") as fh:
            fh.write("# Third-party licences\n\nRuntime dependencies of Haltdog, generated by `scripts/check_licenses.py`.\n\n")
            fh.write("| Package | Version | Licence | Note |\n|---|---|---|---|\n")
            for name, ver, lic, note in rows:
                fh.write(f"| {name} | {ver} | {lic} | {note} |\n")
            fh.write("\nShipped inside the package, each with its licence text beside it:\n\n")
            fh.write("| Name | Version | Licence | Licence text |\n|---|---|---|---|\n")
            for name, ver, lic, path in BUNDLED:
                fh.write(f"| {name} | {ver} | {lic} | `{path}` |\n")
    for name, ver, lic, _ in rows:
        print(f"{name:28} {ver:12} {lic}")
    if bad:
        print("\nNot allowed:\n  " + "\n  ".join(bad), file=sys.stderr)
        return 1
    print(f"\n{len(rows)} {'components' if args.sbom else 'runtime dependencies'}, all permissive.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
