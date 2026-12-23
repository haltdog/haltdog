"""Mask credentials and personal data before anything is stored or sent."""

from __future__ import annotations

import re

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai_key", re.compile(r"sk-(proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("google_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("gitlab_token", re.compile(r"(?<![A-Za-z0-9_\-])gl(?:pat|ptt|dt|rt|cbt|ft|soat)-[A-Za-z0-9_\-]{20,}")),
    ("huggingface_token", re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{30,40}(?![A-Za-z0-9])")),
    ("npm_token", re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
    ("pypi_token", re.compile(r"(?<![A-Za-z0-9_\-])pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}")),
    ("groq_key", re.compile(r"(?<![A-Za-z0-9_])gsk_[A-Za-z0-9]{40,}")),
    ("replicate_token", re.compile(r"(?<![A-Za-z0-9_])r8_[A-Za-z0-9]{30,}")),
    ("xai_key", re.compile(r"(?<![A-Za-z0-9_\-])xai-[A-Za-z0-9]{60,}")),
    ("perplexity_key", re.compile(r"(?<![A-Za-z0-9_\-])pplx-[A-Za-z0-9]{40,}")),
    ("sendgrid_key", re.compile(r"(?<![A-Za-z0-9_\-.])SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])")),
    ("digitalocean_token", re.compile(r"(?<![A-Za-z0-9_])do[por]_v1_[a-f0-9]{64}(?![A-Za-z0-9])")),
    ("google_oauth", re.compile(r"(?<![A-Za-z0-9_\-])(?:GOCSPX-[A-Za-z0-9_\-]{24,}|ya29\.[A-Za-z0-9_\-]{40,})")),
    ("paddle_key", re.compile(r"(?<![A-Za-z0-9_])pdl_(?:live|sdbx)_apikey_[A-Za-z0-9_]{20,}")),
    ("stripe_webhook_secret", re.compile(r"(?<![A-Za-z0-9_])whsec_[A-Za-z0-9+/=]{24,}")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/(?:services|workflows|triggers)/T[A-Z0-9]{6,}/[A-Za-z0-9]{6,}/[A-Za-z0-9]{16,}")),
    ("discord_webhook", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{15,22}/[A-Za-z0-9_\-]{40,}")),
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


_HKID = re.compile(r"(?<![A-Za-z0-9])([A-Z]{1,2})(\d{6}) ?\(?([0-9A])\)?(?![A-Za-z0-9])")
_TFN_LABEL = re.compile(r"(?i)\b(tfn|tax file)")
_MEDICARE_LABEL = re.compile(r"(?i)\bmedicare")
_NINO_LABEL = re.compile(r"(?i)\b(nino|ni (number|no)|national insurance)")
_HKID_LABEL = re.compile(r"(?i)(\bhkid|identity card|\bID card|身份證|身份证)")
_BANK_CONTEXT = re.compile(r"(?i)(\bbsb\b|sort[ -]?code|\bbank|\biban\b|\bswift\b|\bbic\b|routing)")
_COMPANY_LABEL = re.compile(r"(?i)\b(acn|abn|arbn|arsn|company (number|no))\b")
_ABN_HEAD = re.compile(r"\d\d ?$")


def _company_number(text: str, m: re.Match[str]) -> bool:
    """An ACN (company number, nine digits spaced like a TFN) or the last nine digits of an ABN."""
    before = text[max(0, m.start() - 40):m.start()]
    return bool(_COMPANY_LABEL.search(before) or _ABN_HEAD.search(before))


def _hkid_ok(m: re.Match[str]) -> bool:
    """Hong Kong identity card: weighted sum of letters (A=10) and digits, check digit mod 11 (10 = A)."""
    letters, digits, check = m.group(1), m.group(2), m.group(3)
    values = ([36] if len(letters) == 1 else []) + [ord(c) - 55 for c in letters] + [int(d) for d in digits]
    rem = (11 - sum(w * v for w, v in zip(range(9, 1, -1), values)) % 11) % 11
    return check == ("A" if rem == 10 else str(rem))


def _labelled(text: str, m: re.Match[str], label: re.Pattern[str]) -> bool:
    """Spaced like the card prints it, or a label just before it: plain 9 or 10 digit numbers with a
    lucky check digit (order numbers, ids) are common, so they alone are not enough to stop a call."""
    return bool(re.search(r"[ -]", m.group(0))) or bool(label.search(text, max(0, m.start() - 40), m.start()))


def _card_like(d: str) -> bool:
    """A payment card number: a real issuer prefix with that issuer's length, and the Luhn check. The
    prefix and length rule out most order numbers and ids that pass Luhn by chance (one in ten)."""
    n = len(d)
    if not 13 <= n <= 19 or not _luhn_ok(d):
        return False
    two, three, four = int(d[:2]), int(d[:3]), int(d[:4])
    if d[0] == "4":
        return n in (13, 16, 19)  # Visa
    if 51 <= two <= 55 or 2221 <= four <= 2720:
        return n == 16  # Mastercard
    if two in (34, 37):
        return n == 15  # American Express
    if four == 6011 or two in (62, 65) or 644 <= three <= 649 or 3528 <= four <= 3589:
        return 16 <= n <= 19  # Discover, UnionPay, JCB
    if two in (36, 38) or 300 <= three <= 305:
        return n == 14  # Diners Club
    return False


# Every identifier X09 looks for holds six digits close together (spaces or dashes between them), or starts
# like an IBAN. Only the text around such spots is scanned in full: most prompts and code have few of them.
_ID_CANDIDATE = re.compile(r"\d[ -]?\d[ -]?\d[ -]?\d[ -]?\d[ -]?\d|[A-Z]{2}\d{2} ?[A-Z0-9]{4}")
_ID_MARGIN = 160  # covers the longest identifier (an IBAN) and the label or bank words looked for around it
ID_KINDS = ("tax file number", "Medicare number", "IBAN", "card number", "UK National Insurance number",
            "HKID number", "bank account details")


def find_personal_ids(text: str, limit: int = _MAX_SCAN) -> list[str]:
    """Kinds of government, health, bank or card identifiers in ``text`` (for the X09 guard).

    Stricter than ``mask``: an identifier counts only with a valid check digit (TFN, Medicare, card,
    IBAN, HKID) or next to its label (BSB, sort code, account number). Email addresses and phone
    numbers do not count; agents send those all day.
    """
    text = (text or "")[:limit]
    spans: list[list[int]] = []
    for m in _ID_CANDIDATE.finditer(text):
        a, b = max(0, m.start() - _ID_MARGIN), min(len(text), m.end() + _ID_MARGIN)
        if spans and a <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], b)
        else:
            spans.append([a, b])
    if not spans:
        return []
    if sum(b - a for a, b in spans) > len(text) // 2:
        return _scan_ids(text)
    seen: set[str] = set()
    for a, b in spans:
        seen.update(_scan_ids(text[a:b]))
    return [k for k in ID_KINDS if k in seen]


def _scan_ids(text: str) -> list[str]:
    found: list[str] = []

    def seen(rx: re.Pattern[str], ok) -> bool:  # type: ignore[no-untyped-def]
        return any(ok(m) for m in rx.finditer(text))

    if seen(_TFN, lambda m: _tfn_ok(_digits(m.group(0))) and _labelled(text, m, _TFN_LABEL)
            and not _company_number(text, m)):
        found.append("tax file number")
    if seen(_MEDICARE, lambda m: _medicare_ok(_digits(m.group(0))) and _labelled(text, m, _MEDICARE_LABEL)):
        found.append("Medicare number")
    ibans = [m.span() for m in _IBAN.finditer(text) if _iban_ok(m.group(0))]
    if ibans:
        found.append("IBAN")
    if seen(_CARD, lambda m: _card_like(_digits(m.group(0)))
            and not any(a <= m.start() < b for a, b in ibans)):
        found.append("card number")
    if seen(_NINO, lambda m: _labelled(text, m, _NINO_LABEL)):  # spaced, or labelled: not a part number
        found.append("UK National Insurance number")
    if seen(_HKID, lambda m: _hkid_ok(m) and ("(" in m.group(0) or bool(
            _HKID_LABEL.search(text, max(0, m.start() - 40), m.start())))):
        found.append("HKID number")
    banks = dict(_BANK_LABELLED)
    if banks["bsb"].search(text) or banks["sort_code"].search(text) or seen(
            banks["account_number"], lambda m: bool(_BANK_CONTEXT.search(text, max(0, m.start() - 80), m.end() + 80))):
        found.append("bank account details")  # a customer's account number in a shop is not a bank account
    return found



def personal_id_spans(text: str, limit: int = _MAX_SCAN) -> list[tuple[int, int, str]]:
    """Where the identifiers ``find_personal_ids`` counts are: (start, end, code) with the same rules, for
    replacing them with placeholders. Codes: TFN, MEDICARE, IBAN, CARD, NINO, HKID, BSB, SORTCODE, ACCOUNT.
    A labelled bank number covers only its digits, so the label stays readable."""
    text = (text or "")[:limit]
    if not _ID_CANDIDATE.search(text):
        return []
    found: list[tuple[int, int, str]] = []
    for m in _TFN.finditer(text):
        if _tfn_ok(_digits(m.group(0))) and _labelled(text, m, _TFN_LABEL) and not _company_number(text, m):
            found.append((m.start(), m.end(), "TFN"))
    for m in _MEDICARE.finditer(text):
        if _medicare_ok(_digits(m.group(0))) and _labelled(text, m, _MEDICARE_LABEL):
            found.append((m.start(), m.end(), "MEDICARE"))
    ibans = [m.span() for m in _IBAN.finditer(text) if _iban_ok(m.group(0))]
    found += [(a, b, "IBAN") for a, b in ibans]
    for m in _CARD.finditer(text):
        if _card_like(_digits(m.group(0))) and not any(a <= m.start() < b for a, b in ibans):
            a, b = m.span()
            while b > a and not text[b - 1].isdigit():  # the pattern may take a trailing space or dash
                b -= 1
            found.append((a, b, "CARD"))
    for m in _NINO.finditer(text):
        if _labelled(text, m, _NINO_LABEL):
            found.append((m.start(), m.end(), "NINO"))
    for m in _HKID.finditer(text):
        if _hkid_ok(m) and ("(" in m.group(0) or bool(_HKID_LABEL.search(text, max(0, m.start() - 40), m.start()))):
            found.append((m.start(), m.end(), "HKID"))
    codes = {"bsb": "BSB", "sort_code": "SORTCODE", "account_number": "ACCOUNT"}
    for name, rx in _BANK_LABELLED:
        for m in rx.finditer(text):
            if name == "account_number" and not _BANK_CONTEXT.search(text, max(0, m.start() - 80), m.end() + 80):
                continue
            number = _TRAILING_NUMBER.search(m.group(0))
            if number:
                found.append((m.start() + number.start(), m.start() + number.end(), codes[name]))
    found.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    spans: list[tuple[int, int, str]] = []
    for span in found:  # keep the first and longest of overlapping finds
        if not spans or span[0] >= spans[-1][1]:
            spans.append(span)
    return spans


_TRAILING_NUMBER = re.compile(r"\d[\d -]*\d$")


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
