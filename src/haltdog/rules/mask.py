"""Mask credentials and personal data before anything is stored or sent."""

from __future__ import annotations

import re

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai_key", re.compile(r"sk-(proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("google_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9\-])xox[abprs]-[A-Za-z0-9\-]{10,}\b")),
    ("stripe_key", re.compile(r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}\b")),
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("conn_string", re.compile(r"(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]{0,31}://[^\s:/@]{1,256}:[^\s@/]{1,512}@[^\s/]{1,256}")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}")),
]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(\.[A-Za-z0-9\-]{1,63}){0,8}\.[A-Za-z]{2,24}\b")),
    ("phone", re.compile(r"(?<!\d)(\+?\d{1,3}[\s\-]?)?(\(?\d{2,4}\)?[\s\-]?)\d{3,4}[\s\-]?\d{3,4}(?!\d)")),
    ("hkid", re.compile(r"\b[A-Z]{1,2}\d{6}\(?[0-9A]\)?")),
]

_CARD = re.compile(r"\b(?:\d[ \-]?){13,19}\b")

# Australian, Hong Kong and UK identifiers. Numbers with a check digit are masked only when the check
# digit is right, so order numbers and timestamps survive; bank details only next to their label.
_TFN = re.compile(r"(?<![\d-])\d{3}[ -]?\d{3}[ -]?\d{3}(?![\d-])")
_MEDICARE = re.compile(r"(?<![\d-])[2-6]\d{3}[ -]?\d{5}[ -]?\d(?:[ -]?\d)?(?![\d-])")
_IBAN = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![A-Z0-9])")
_NINO = re.compile(r"(?<![A-Za-z0-9])(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D](?![A-Za-z0-9])")
_BANK_LABELLED = [
    ("bsb", re.compile(r"(?i)\bBSB(?: number| no\.?)?[:#\s]{0,3}\d{3}[- ]?\d{3}(?!\d)")),
    ("sort_code", re.compile(r"(?i)\bsort[ -]?code[:#\s]{0,3}\d{2}[- ]?\d{2}[- ]?\d{2}(?!\d)")),
    ("account_number", re.compile(r"(?i)\b(?:account|acct|a/c)(?: number| no\.?)?[:#\s]{0,3}\d{6,12}(?!\d)")),
]


def _digits(text: str) -> str:
    return "".join(ch for ch in text if ch.isdigit())


def _tfn_ok(d: str) -> bool:
    """Australian Tax File Number (9 digits): weighted sum divisible by 11."""
    weights = (1, 4, 3, 7, 5, 8, 6, 9, 10)
    return len(d) == 9 and int(d) != 0 and sum(w * int(c) for w, c in zip(weights, d)) % 11 == 0


def _medicare_ok(d: str) -> bool:
    """Australian Medicare card: 10 digits (+ optional reference), check digit 9 = weighted sum mod 10."""
    if len(d) not in (10, 11) or d[0] not in "23456":
        return False
    return sum(w * int(c) for w, c in zip((1, 3, 7, 9, 1, 3, 7, 9), d[:8])) % 10 == int(d[8])


def _iban_ok(text: str) -> bool:
    raw = text.replace(" ", "")
    if not 15 <= len(raw) <= 34:
        return False
    moved = raw[4:] + raw[:4]
    try:
        return int("".join(str(int(ch, 36)) for ch in moved)) % 97 == 1
    except ValueError:
        return False


def _validated(rx: re.Pattern[str], ok, label: str):  # type: ignore[no-untyped-def]
    def sub(text: str) -> str:
        return rx.sub(lambda m: label if ok(m.group(0)) else m.group(0), text)
    return sub


_IBAN_SUB = _validated(_IBAN, _iban_ok, "[iban]")
_PII_VALIDATED = [
    _validated(_MEDICARE, lambda t: _medicare_ok(_digits(t)), "[medicare]"),
    _validated(_TFN, lambda t: _tfn_ok(_digits(t)), "[tfn]"),
    _validated(_NINO, lambda t: True, "[nino]"),
]


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


_MAX_SCAN = 500_000  # characters; enough for any prompt, bounded for pathological tool output


def find_secrets(text: str) -> list[str]:
    text = (text or "")[:_MAX_SCAN]
    return [name for name, rx in SECRET_PATTERNS if rx.search(text)]


def mask(text: str, *, pii: bool = True, limit: int | None = 400) -> str:
    if not text:
        return ""
    out = text
    if limit is not None and len(out) > limit * 4 + 2000:
        # only the start is kept, so only the start is masked; cut at a space so that no secret is
        # split into a piece too short for its pattern
        out = out[: limit * 4 + 2000]
        space = max(out.rfind(" "), out.rfind("\n"))
        if space > limit:
            out = out[:space]
    for name, rx in SECRET_PATTERNS:
        out = rx.sub(f"[{name}]", out)

    def _card(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return "[card]" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)

    if pii:
        out = _IBAN_SUB(out)  # before cards: an IBAN's digits can pass the card check
    out = _CARD.sub(_card, out)
    if pii:
        for name, rx in _BANK_LABELLED:
            out = rx.sub(f"[{name}]", out)
        for sub in _PII_VALIDATED:
            out = sub(out)
        for name, rx in PII_PATTERNS:
            out = rx.sub(f"[{name}]", out)
    if limit is not None and len(out) > limit:
        out = out[: limit - 1] + "…"
    return out
