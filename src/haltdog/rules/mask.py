"""Mask credentials and personal data before anything is stored or sent."""

from __future__ import annotations

import bisect
import re
import threading
import time
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from html.entities import html5
from operator import mul

from . import lazyre, pasted
from .marks import MARKS as _MARKS

class TooSlow(ValueError):
    """A text takes longer to look through than a call may wait: it counts as one that can't be read (AUD-76)."""


_clock = threading.local()


@contextmanager
def within(seconds: float) -> Iterator[None]:
    """What is looked for in this block raises ``TooSlow`` once it took this much of the processor's time."""
    was = getattr(_clock, "until", None)
    _clock.until = min(time.thread_time() + seconds, was if was is not None else float("inf"))
    try:
        yield
    finally:
        _clock.until = was


def _tick() -> None:
    until = getattr(_clock, "until", None)
    if until is not None and time.thread_time() > until:
        raise TooSlow("it takes too long to look through")


SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("anthropic_key", lazyre.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai_key", lazyre.compile(r"sk-(proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("google_key", lazyre.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("aws_access_key", lazyre.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", lazyre.compile(r"\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("gitlab_token", lazyre.compile(r"(?<![A-Za-z0-9_\-])gl(?:pat|ptt|dt|rt|cbt|ft|soat)-[A-Za-z0-9_\-]{20,}")),
    ("huggingface_token", lazyre.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{30,40}(?![A-Za-z0-9])")),
    ("npm_token", lazyre.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
    ("pypi_token", lazyre.compile(r"(?<![A-Za-z0-9_\-])pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}")),
    ("groq_key", lazyre.compile(r"(?<![A-Za-z0-9_])gsk_[A-Za-z0-9]{40,}")),
    ("replicate_token", lazyre.compile(r"(?<![A-Za-z0-9_])r8_[A-Za-z0-9]{30,}")),
    ("xai_key", lazyre.compile(r"(?<![A-Za-z0-9_\-])xai-[A-Za-z0-9]{60,}")),
    ("perplexity_key", lazyre.compile(r"(?<![A-Za-z0-9_\-])pplx-[A-Za-z0-9]{40,}")),
    ("sendgrid_key", lazyre.compile(r"(?<![A-Za-z0-9_\-.])SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])")),
    ("digitalocean_token", lazyre.compile(r"(?<![A-Za-z0-9_])do[por]_v1_[a-f0-9]{64}(?![A-Za-z0-9])")),
    ("google_oauth", lazyre.compile(r"(?<![A-Za-z0-9_\-])(?:GOCSPX-[A-Za-z0-9_\-]{24,}|ya29\.[A-Za-z0-9_\-]{40,})")),
    ("paddle_key", lazyre.compile(r"(?<![A-Za-z0-9_])pdl_(?:live|sdbx)_apikey_[A-Za-z0-9_]{20,}")),
    ("stripe_webhook_secret", lazyre.compile(r"(?<![A-Za-z0-9_])whsec_[A-Za-z0-9+/=]{24,}")),
    ("slack_webhook", lazyre.compile(r"https://hooks\.slack\.com/(?:services|workflows|triggers)/T[A-Z0-9]{6,}/[A-Za-z0-9]{6,}/[A-Za-z0-9]{16,}")),
    ("discord_webhook", lazyre.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{15,22}/[A-Za-z0-9_\-]{40,}")),
    ("slack_token", lazyre.compile(r"(?<![A-Za-z0-9\-])xox[abprs]-[A-Za-z0-9\-]{10,}\b")),
    ("stripe_key", lazyre.compile(r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}\b")),
    # also inside a Bot API address, /bot<TOKEN>/ (D3B-P1-01), where no word boundary comes before the digits
    ("telegram_bot_token", lazyre.compile(r"(?:(?<=/bot)|(?<![A-Za-z0-9_]))\d{8,10}:[A-Za-z0-9_\-]{35}(?![A-Za-z0-9_\-])")),
    ("private_key", lazyre.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)")),
    ("jwt", lazyre.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("conn_string", lazyre.compile(r"(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]{0,31}://[^\s:/@]{1,256}:[^\s@/]{1,512}@[^\s/]{1,256}")),
    ("bearer", lazyre.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=%~]{20,}")),
]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", lazyre.compile(r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(\.[A-Za-z0-9\-]{1,63}){0,8}\.[A-Za-z]{2,24}\b")),
    # D3B-P1-09: not a piece of a longer identifier: nothing joined in front (INV-2024-..., v1.2.3-..., #1000)
    # or behind (12345678-000); a number after an order, invoice or registration label is _ID_LABEL's to keep
    ("phone", lazyre.compile(r"(?<![\w\-#/.])(\+?\d{1,3}[\s\-]?)?(\(?\d{2,4}\)?[\s\-]?)\d{3,4}[\s\-]?\d{3,4}"
                         r"(?!\d)(?![\-./]\d)(?![A-Za-z])")),
    ("hkid", lazyre.compile(r"\b[A-Z]{1,2}\d{6}\(?[0-9A]\)?")),
]


# What no match of a pattern can do without: most texts hold none of it, and need not be gone through for it.
_HOLDS: dict[str, tuple[str, ...]] = {
    "anthropic_key": ("sk-ant-",), "openai_key": ("sk-",), "google_key": ("AIza",), "aws_access_key": ("AKIA", "ASIA"),
    "github_token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    "gitlab_token": ("glpat-", "glptt-", "gldt-", "glrt-", "glcbt-", "glft-", "glsoat-"), "huggingface_token": ("hf_",), "npm_token": ("npm_",),
    "pypi_token": ("pypi-AgEIcHlwaS5vcmc",), "groq_key": ("gsk_",), "replicate_token": ("r8_",), "xai_key": ("xai-",), "perplexity_key": ("pplx-",),
    "sendgrid_key": ("SG.",), "digitalocean_token": ("_v1_",), "google_oauth": ("GOCSPX-", "ya29."), "paddle_key": ("_apikey_",),
    "stripe_webhook_secret": ("whsec_",), "slack_webhook": ("https://hooks.slack.com/",), "discord_webhook": (".com/api/webhooks/",),
    "slack_token": ("xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-"), "stripe_key": ("_live_", "_test_"), "telegram_bot_token": (":",),
    "private_key": ("-----BEGIN ",), "jwt": ("eyJ",), "conn_string": ("://",), "bearer": ("bearer",), "email": ("@",),
    "bsb": ("bsb", "bank"), "sort_code": ("sort",), "fps": ("fps", "轉數快", "转数快"),
    "account_number": ("acc", "a/c", "戶口", "户口", "帳戶", "账户", "戶頭", "户头", "帳號", "账号"),
}


def _ascii_edges(patterns: list[tuple[str, re.Pattern[str]]]) -> list[tuple[str, re.Pattern[str]]]:
    return [(name, lazyre.holding(re.compile(rx.pattern, (rx.flags & ~re.UNICODE) | re.ASCII), _HOLDS.get(name, ()))) for name, rx in patterns]


SECRET_PATTERNS = _ascii_edges(SECRET_PATTERNS)
PII_PATTERNS = _ascii_edges(PII_PATTERNS)

_ODD_SPACE = "\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000"
_CARD = lazyre.compile(r"\d(?<![A-Za-z0-9_]\d)[ \-]?(?:\d[ \-]?){12,18}(?![A-Za-z0-9_])")

# The patterns below begin with the digit itself, and look at what stands in front of it after that: `\d(?<![\d-]\d)` is
# `(?<![\d-])\d`, but goes from digit to digit, and not letter by letter.
# Australian, Hong Kong and UK identifiers. Numbers with a check digit are masked only when the check
# digit is right, so order numbers and timestamps survive; bank details only next to their label.
_TFN = lazyre.compile(r"\d(?<![\d-]\d)\d{2}[ -]?\d{3}[ -]?\d{3}(?![\d-])")
_MEDICARE = lazyre.compile(r"[2-6](?<![\d-].)\d{3}[ -]?\d{5}[ -]?\d(?:[ -]?\d)?(?![\d-])")
# D3-P1-08: written in lower case too ("gb82 west ...", "qq 12 34 56 c"); the check digits still decide
# D4B1-P1-13: and with dashes, as forms and spreadsheets write them ("GB82-WEST-1234-...", "QQ-12-34-56-C")
_IBAN = lazyre.compile(r"(?i)(?<![A-Z0-9-])[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,3})?(?![A-Z0-9])")
_NINO = lazyre.compile(r"(?i)(?<![A-Za-z0-9-])(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z][ -]?\d{2}[ -]?\d{2}"
                   r"[ -]?\d{2}[ -]?[A-D](?![A-Za-z0-9])")
# An older 8-digit TFN (D3-P1-08): counted only next to its label, as eight digits are common
_TFN8 = lazyre.compile(r"\d(?<![\d-]\d)\d{2}[ -]?\d{3}[ -]?\d{2}(?![\d-])")
# a BSB and account number written without a label, "062-000 12345678": masked when stored, not refused
_BSB_BARE = lazyre.compile(r"\d(?<![\d-]\d)\d{2}-\d{3}[ ]{1,3}\d{6,10}(?![\d-])")
# D4B2-P2-03: ... and counted next to a bank's name ("CommBank 062 000 1234 5678", "Westpac BSB/acc 032000/123456")
_BSB_ACCOUNT = lazyre.compile(r"(?i)(\d(?<![\d-]\d)\d{2}[-./_ ]?\d{3})[ \t,/]{1,3}(?:(?:acc(?:ount)?|a/c)\.?(?: no\.?| number)?"
                          r"[:#\s]{0,3})?(\d{4}[ ]?\d{2,6})(?![\d-])")
# a UK account number written right after its sort code
_SORT_ACCOUNT = lazyre.compile(r"(?i)(?<![A-Za-z0-9_])sort[ -]?code[:#=\s]{0,3}\d{2}[-./_ ]?\d{2}[-./_ ]?\d{2}[ \t,/]{1,3}(\d{8})(?!\d)")
# D4B2-P2-03: a TFN typed across two or three lines ("TFN: 123 456\n782"); counted only right after its label
_TFN_LINES = lazyre.compile(r"\d(?<![\d-]\d)\d{2}[ \t]*(?:-|\r?\n)?[ \t]*\d{3}[ \t]*(?:-|\r?\n)?[ \t]*\d{3}(?![\d-])")
# Any other way to split one ("123.456.782", "12 34 56 78 2", "123 / 456 / 782"): counted only right after its label
_ODD_SEP = r"(?:[ \t]{0,3}[-./_|,:;·•*'’`+~\\()、。・，\r\n]{1,3}[ \t]{0,3}|[ \t]{1,4})?"
_TFN_ODD = lazyre.compile(r"\d(?<!\d\d)(?<!\d[-./_ ]\d)(?:" + _ODD_SEP + r"\d){8}(?![-./_]?\d)")
_MEDICARE_ODD = lazyre.compile(r"[2-6](?<!\d\d)(?<!\d[-./_ ]\d)(?:" + _ODD_SEP + r"\d){9,10}(?![-./_]?\d)")
# The older 8-digit TFN split the same ways, in its own groups only (3-3-2), so a date after "tax file" is not one
_TFN8_ODD = lazyre.compile(r"\d(?<!\d\d)(?<!\d[-./_ ]\d)\d{2}" + _ODD_SEP + r"\d{3}" + _ODD_SEP + r"\d{2}(?![-./_]?\d)")
# An IHI's own start and check digit are proof enough without a label, however it is split
_IHI_ODD = lazyre.compile(r"8(?<!\d8)(?<!\d[-./_ ]8)" + _ODD_SEP + _ODD_SEP.join("00360") + r"(?:" + _ODD_SEP + r"\d){10}(?![-./_]?\d)")
# A card in the groups it is printed in (4-4-4-4, Amex 4-6-5, Diners 4-6-4) or in one piece, whatever digits stand
# next to it (`+` is a space in an address: `q=4111+1111+1111+1111`): an expiry date or a CVV behind the number made one long number of it that failed the check digit
_CARD_GROUPS = lazyre.compile(r"(?<!\d)(?=(\d{4}([ \-._·•+])\d{4}\2\d{4}\2\d{4}(?!\d)|3\d{3}([ \-._·•+])\d{6}\3\d{4,5}(?!\d)"
                              r"|\d{13,19}(?![A-Za-z0-9_])))")
_CARD_ODD = lazyre.compile(r"(?<!\d)(?=(\d{4}" + _ODD_SEP + r"\d{4}" + _ODD_SEP + r"\d{4}" + _ODD_SEP + r"\d{4}(?!\d)"
                           r"|3\d{3}" + _ODD_SEP + r"\d{6}" + _ODD_SEP + r"\d{4,5}(?!\d)))")
# ... and however it is split, after a word such as "card": `453.2015112830366`, `4\n532 0151 1283 0366` (AUD-78)
_CARD_ANY = lazyre.compile(r"(?<!\d)(?=(\d(?:" + _ODD_SEP + r"\d){12,18})(?!\d))")
_CARD_LABEL = lazyre.holding(
    lazyre.compile(r"(?i)card|visa|amex|american express|unionpay|jcb|diners|(?<![a-z])pan(?![a-z])|卡號|卡号|信用卡|银行卡|銀行卡"),
    ("card", "visa", "amex", "american express", "unionpay", "jcb", "diners", "pan", "卡號", "卡号", "信用卡", "银行卡", "銀行卡"))
_BANK_LABELLED = [
    ("bsb", lazyre.compile(r"(?i)(?<![A-Za-z0-9_])BSB(?: number| no\.?| code)?[^\w\n]{0,8}\n?[^\w\n]{0,4}\d{3}[ \t]{0,3}(?:[-./_|·•\\,、;:*~+()]|\r?\n)?[ \t(]{0,3}\d{3}(?!\d)"
                           r"|(?<![A-Za-z0-9_])bank (?:account )?(?:details?|account)[:#=\s]{0,3}\d{3}-\d{3}(?![-\d])")),
    ("sort_code", lazyre.compile(r"(?i)(?<![A-Za-z0-9_])sort[ -]?code[:#=\s]{0,3}\d{2}[-./_ ]?\d{2}[-./_ ]?\d{2}(?!\d)")),
    # English or Chinese label (D3B-P0-04: 戶口號碼, 帳戶, 账号...), the number with or without dashes or spaces
    ("account_number", lazyre.compile(r"(?i)(?:(?<![A-Za-z0-9_])(?:account|acct|acc\.?|a/c)(?: number| no\.?| num\.?)?|"
                                  r"(?:銀行|银行)?(?:戶口|户口|帳戶|账户|戶頭|户头)(?:號碼|号码|號|号)?|帳號|账号)"
                                  r"[:#\s]{0,3}(?:是|為|为|係|系)?[:#\s]{0,2}"
                                  r"(?:\d{6,19}|\d{3}[- ]\d{3,9}(?:[- ]\d{1,4}){0,2})(?![\d-])")),  # mainland accounts run to 19
    # Hong Kong bank accounts, counted next to a bank's name. D4B2-P0-05: as the four big banks print them,
    # with the bank code in front or not and with dashes or spaces: HSBC 004-123-456789-838 / 123 456789 838,
    # Bank of China 012-875-1-012345-6 / 012-875-2-0123456, Standard Chartered 447-1-012345-6 / 447-0123456-7
    ("hk_account", lazyre.compile(r"\d(?<![\d-]\d)\d{2}[- ](?:\d{3}[- ]\d{6}[- ]\d{3}|\d{6}[- ]\d{3}"
                              r"|\d{3}[- ]\d[- ]\d{6}[- ]\d|\d{3}[- ]\d[- ]\d{7}"
                              r"|\d[- ]\d{6}[- ]\d|\d{7}[- ]\d)(?![\d-])")),
    # FPS (轉數快) proxy id: 7 to 9 digits, or the phone number it is registered to, after its label.
    # D4B2-P0-06: 轉數快 (FPS): / 轉數快（FPS）：, FPS 電話：, 轉數快收款：+852 ..., FPS ID: 168-888-888, 識別碼 168-8888
    ("fps", lazyre.compile(r"(?i)(?:(?<![A-Za-z0-9_])FPS|轉數快|转数快)"
                       r"(?:\s*[(（]\s*(?:FPS|轉數快|转数快)\s*[)）])?"
                       r"(?:\s?(?:ID|identifier|no\.?|number|識別碼|识别码|號碼|号码|編號|编号|電話|电话|手機|手机|"
                       r"phone|mobile|收款(?:人|帳戶|账户|號碼|号码)?|帳戶|账户|account))?"
                       r"[:#：\s]{0,3}(?:是|為|为|係|系)?[:#：\s]{0,2}"
                       r"(?:\+?852[- ]?)?\d{3,4}(?:[- ]?\d{2,5}){1,2}(?![\d-])")),
]
_BANK_LABELLED = [(name, lazyre.holding(rx, _HOLDS.get(name, ()))) for name, rx in _BANK_LABELLED]
_SORT_ACCOUNT = lazyre.holding(_SORT_ACCOUNT, _HOLDS["sort_code"])


def _digits(text: str) -> str:
    return text if text.isdigit() else "".join(filter(str.isdigit, text))


def _sum11(d: str, weights: tuple[int, ...]) -> bool:
    if d.isascii():  # the zero of ASCII is 48
        return sum(map(mul, weights, d.encode())) % 11 == 48 * sum(weights) % 11
    return sum(w * int(c) for w, c in zip(weights, d)) % 11 == 0


def _tfn_ok(d: str) -> bool:
    """Australian Tax File Number (9 digits): weighted sum divisible by 11."""
    return len(d) == 9 and _sum11(d, (1, 4, 3, 7, 5, 8, 6, 9, 10)) and int(d) != 0


def _tfn8_ok(d: str) -> bool:
    """An 8-digit Tax File Number (issued before 1990s): weighted sum divisible by 11."""
    return len(d) == 8 and _sum11(d, (10, 7, 8, 4, 6, 3, 5, 1)) and int(d) != 0


def _ihi_ok(d: str) -> bool:
    return len(d) == 16 and d.startswith("800360") and _luhn_ok(d)


def _medicare_ok(d: str) -> bool:
    """Australian Medicare card: 10 digits (+ optional reference), check digit 9 = weighted sum mod 10."""
    if len(d) not in (10, 11) or d[0] not in "23456":
        return False
    return sum(w * int(c) for w, c in zip((1, 3, 7, 9, 1, 3, 7, 9), d[:8])) % 10 == int(d[8])


def _iban_ok(text: str) -> bool:
    raw = text.replace(" ", "").replace("-", "")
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
_IHI_SUB = _validated(_IHI_ODD, lambda t: _ihi_ok(_digits(t)), "[ihi]")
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


# In JSON a new line is written `\n`, and the letter n hides where the word after it starts: "the key\nAKIA...".
# Not where the letter begins the label of a number: `\tfn 865414088`, `\bsb 062-000`.
_ESCAPED = lazyre.compile(r"\\(?!tfn|tax file|bsb|bank|fps|nino|national ins|routing)[nrtbf](?=[A-Za-z0-9+])")


def unescaped(text: str) -> str:
    """The text with a space for the letter of `\\n`, `\\t` and the like, so that every place in it stays the same."""
    return _ESCAPED.sub("\\\\ ", text) if "\\" in text else text


# A character written as its number: `\u000a`, `\x0a`, `\u{a}`, `\012`, `%0a` and `&#10;` are a new line; `\u0038`, `%38` and
# `&#56;` are an 8. `%2538` and `&amp;#56;` are coded twice. Up to four UTF-8 bytes (`%EF%BC%98`) or two halves (`\ud835\udfd6`)
# make one character. Octal is loose reading, one of its own (``_readings``): `865\061\088` may as well be a number split by `\`.
# HTML's names (`&percnt;`) are read by Python's own list. A number run into what follows it (`&#5665414088`) is loose reading too.
_SLASHES = r"(?<!\\)\\++"
_BYTE = rf"(?:%(?:25)*+|{_SLASHES}x)"
_CODES = (
    rf"(?P<pair>{_SLASHES}u[dD][89abAB][0-9a-fA-F]{{2}}{_SLASHES}u[dD][c-fC-F][0-9a-fA-F]{{2}})"
    rf"|(?:{_SLASHES}|%(?:25)*+)u(?:\{{0*+(?P<brace>[0-9a-fA-F]{{1,6}})\}}|(?P<four>[0-9a-fA-F]{{4}}))"
    rf"|{_SLASHES}U(?P<eight>[0-9a-fA-F]{{8}})|{_SLASHES}x\{{0*+(?P<xbrace>[0-9a-fA-F]{{1,6}})\}}"
    rf"|(?P<utf8>{_BYTE}(?:[cCdD][0-9a-fA-F]|[eE][0-9a-fA-F]{_BYTE}[89abAB][0-9a-fA-F]|"
    rf"[fF][0-7](?:{_BYTE}[89abAB][0-9a-fA-F]){{2}}){_BYTE}[89abAB][0-9a-fA-F])"
    rf"|{_BYTE}(?P<byte>[0-9a-fA-F]{{2}})"
    r"|\\0?(?P<octal>1[1-5]|40)(?!\d{1,2}(?!\d))"
    r"|&(?:(?i:amp);?)*+#(?:[xX](?=[0-9a-fA-F])0*+(?P<hex>[0-9a-fA-F]{0,6})|(?=[0-9])0*+(?P<dec>[0-9]{0,7}))(?:;|(?![0-9A-Za-z]))"
    r"|&(?i:amp);(?=&|[^#&A-Za-z0-9])(?P<amp>)"
    r"|&(?:(?i:amp);?)*+(?P<name>[A-Za-z][A-Za-z0-9]{1,31}(?=;)|nbsp|shy);?"
    rf"|{_SLASHES}N\{{(?P<called>[A-Za-z][A-Za-z0-9 -]{{1,59}})\}}")
_GLUED = (r"&(?:(?i:amp);?)*+#(?:[xX]0*+(?P<gluedhex>[2-7][0-9a-fA-F])(?=[0-9A-Za-z])(?!(?!(?<=3[0-9])[0-9];)[0-9a-fA-F]{0,5}+;)"
          r"|0*+(?P<glued>1[01][0-9]|12[0-6]|3[2-9]|[4-9][0-9])(?=[0-9A-Za-z])(?!(?!(?<=4[89]|5[0-7])[0-9];)[0-9]{0,5}+;)"
          r"|(?P<open>[0-9]{1,7}+)(?=[A-Za-z])|[xX](?P<openhex>[0-9]{1,6}+)(?=[g-zG-Z]))")
# (`&#x301;` may be `&#x30` and `1;`: nobody writes a mark or a letter that rare as a number)
_CODED = lazyre.compile(_CODES)
_LOOSE = lazyre.compile(_SLASHES + r"(?:[0-3][0-7]{2}|[0-7]{2})|" + re.sub(r"\?P<\w+>", "?:", _GLUED))
_LOOSE_LATER = lazyre.compile(r"#(?<=(?:26|38|46|.[;}pP])#)[xX]?[0-9]")  # an `&#` whose `&` is in a code itself: `%26#56`
_SLASH_LATER = lazyre.compile(r"(?:5[cC][};]?|92;|bsol;)[0-7]{2}")  # ... or a `\\`: `%5C120`
_CODED_LOOSE = lazyre.compile(_GLUED + rf"|{_SLASHES}(?P<oct>[0-3][0-7]{{2}}|[0-7]{{2}})|" + _CODES)
# `&#568Medicare`: with ``CUT`` all the digits in front of a letter are the code; else `&#663A` is B3A
_OPEN = r"&(?:(?i:amp);?)*+#(?:(?P<open>[0-9]{1,7}+)(?=[A-Za-z])|[xX](?P<openhex>[0-9]{1,6}+)(?=[g-zG-Z]))"
_CODED_CUT = lazyre.compile(_OPEN + "|" + _GLUED.replace("?P<open", "?P<late") + rf"|{_SLASHES}(?P<oct>[0-3][0-7]{{2}}|[0-7]{{2}})|" + _CODES)
_OPEN_LONG = lazyre.compile(r"&(?:(?i:amp);?)*+#[xX]?[0-9]{3,7}+(?=[A-Za-z])")
# The number behind such a code may be whole without it: `&#56865414088`, `&#56;865414088` and `%38865414088` hold 865414088, though
# they decode to 8865414088. And a code that is no character, or has no `;`, may be only a sign in front of a number: `&#x865414088`.
FIRST, LOOSE, APART, RAW, CUT = 0, 1, 2, 3, 4  # the ways to read (``readable``)
_GLUED_DIGIT = lazyre.compile(r"&(?:(?i:amp);?)*+#(?:0*+(?:4[89]|5[0-7])|[xX]0*+3[0-9])(?=[0-9&%\\])")
_DIGIT_BEHIND = lazyre.compile(r"[ -]?[0-9]")
# The same goes for `%865414088`, `\x865414088` and `\123456782`, also when some of those digits are codes or full-width ones
# themselves, but not for what an address often holds in front of a number (`%20`, `%22`, `%40`, but for a card number).
_LEAD = (r"(?<![0-9%&#\\])(?<![0-9]-)(?:&(?:(?i:amp);?)*+#[xX]?|\\++(?!x)|(?:%(?:25)*+|\\++x)"
         r"(?!2(?![0-9]{3}[ -][0-9]{4}[ -])|40(?![0-9]{2}[ -][0-9]{4}[ -]|[0-9]{14}(?![0-9]))))")
# `\u8654` is a Chinese character: there only a number as long as a tax file or Medicare number, and not behind a dash (`\u2013`)
_RAW_ANY = _LEAD + r"(?=[0-9](?:[ -]?[0-9]){7})|(?:" + _SLASHES + r"|%)[uU](?!00|20|30)(?=[0-9]{5}(?:[ -]?[0-9]){3,6}(?![ -]?[0-9]))"
# ... and after `:` or `=` one of nine to eleven digits that starts with 2 (`TFN: %212345675`), but no date (`medicare=%2020241231`)
_RAW_NUMBER = lazyre.compile(_RAW_ANY + r"|(?:(?<=[:=])|(?<=[:=] ))(?:%(?:25)*+|\\++x)(?!20(?:19|20)[01][0-9][0-3][0-9])(?=2[0-9]{8,10}(?![0-9]))")
# `&#0865414088`, `&#568865414088`: the zeros, or up to five digits, may belong to the code, and what is behind them be a number of its
# own. Only where that number passes its check: most long numbers are one, and the reading is looked through for labels as well.
_CUT = lazyre.compile(_LEAD + r"(?=0*+([0-9](?:[ -]?[0-9]){7,25})(?![0-9]|[ -]?(?:&(?:(?i:amp);?)*+#|%[0-9a-fA-Fu]|\\++[0-7uUxN])))")
_CUT_LATER = lazyre.compile(r"&(?:(?i:amp);?)*+#[xX]?[0-9][0-9 -]{0,24}+(?=[&%\\]|[^\x00-\x7f])")  # `&#56\070003600...`: once what follows is read
_CUT_SIGN = lazyre.compile(_CUT_LATER.pattern + "|" + _OPEN_LONG.pattern + r"|[%\\#][xX]?0|#(?:[0-9][ -]?){11}|#[xX](?:[0-9][ -]?){10}")  # without one there is none


def _checked(text: str) -> bool:
    """Does a number that passes its check stand at the start of these digits, spaces and dashes?"""
    ends = [i for i, c in enumerate(text) if c in " -"] if not text.isdigit() else []
    for end in (*ends, len(text)):
        d = _digits(text[:end])
        n = len(d)
        if n > 7 and (_tfn_ok(d) if n == 9 else _tfn8_ok(d) if n == 8 else _medicare_ok(d) if n < 12 else _card_like(d) or _ihi_ok(d)):
            return True
    return False


def _cut(m: re.Match[str], labelled: bool = True) -> int:
    """How many characters behind the sign ``m`` belong to its code: 0 for none that leave a number behind. ``labelled``: a word for
    an Australian number stands somewhere in the text; without one they count only with spaces in them."""
    if not labelled and m.end(1) - m.start(1) < 13 and m.group(1).isdigit():
        return 0
    zeros = m.start(1) - m.end()
    if zeros and _checked(m.group(1)):
        return zeros
    if "#" in m.group(0) and " " not in m.group(1)[:5] and "-" not in m.group(1)[:5]:
        for n in range(2, 6):
            rest = m.group(1)[n:]
            if rest[:1].isdigit() and _checked(rest):
                return zeros + n
    return 0


def _without_code(text: str) -> str:
    out, last = [], 0
    for m in _CUT.finditer(text):
        n = _cut(m)
        if n:
            out += (text[last:m.start()], " " * (m.end() + n - m.start()))
            last = m.end() + n
    return "".join((*out, text[last:])) if last else text


# AUD-75: a sign of a code with more digits than any code has, or split by something: `&#123456865414088`, `&#0865.414.088`. The number may
# begin at any of them; it counts only with its label, which no such run has by chance
_SIGN_RUN = lazyre.compile(r"(?:&(?:(?i:amp);?)*+#[xX]?|%(?:25)*+0)(?=(\d(?:" + _ODD_SEP + r"\d){7,40}))")


_GROUP_END = lazyre.compile(r"\s+")


def _sign_spans(text: str) -> list[tuple[int, int, str]]:
    """Labelled numbers somewhere in the digits behind the sign of a code."""
    if "#" not in text and "%" not in text:
        return []
    out: list[tuple[int, int, str]] = []
    for m in _SIGN_RUN.finditer(text):
        kinds = [(code, sizes, ok) for code, label, sizes, ok in (
            ("CARD", _CARD_LABEL, (16, 15, 19, 14, 13, 18, 17), _card_like), ("TFN", _TFN_LABEL, (9, 8), lambda d: _tfn_ok(d) or _tfn8_ok(d)),
            ("MEDICARE", _MEDICARE_LABEL, (11, 10), _medicare_ok)) if _label_before(label, text, m.start())]
        if not kinds:
            continue
        _tick()
        run = m.group(1)
        # it ends where the digits end, or before the last groups of them (a year); ``_cut`` finds an eight-digit one behind up to five
        for end in [len(run), *(b.start() for b in list(_GROUP_END.finditer(run))[:-4:-1])]:
            at = [i for i, c in enumerate(run[:end]) if c.isdigit()]
            digits = _digits(run[:end])
            hit = next(((code, n) for code, sizes, ok in kinds for n in sizes if len(digits) - n >= (6 if n == 8 else 0) and ok(digits[-n:])), None)
            if hit:
                out.append((m.start(1) + at[-hit[1]], m.start(1) + at[-1] + 1, hit[0]))
                break
    return out


# What follows may be such a number once it is read. Not behind a whole code: `%74%35%31` and `&#116&#53` are t51 and t5, `\012941` a new line.
_RAW_LATER = lazyre.compile(
    _LEAD + r"(?!(?:[2-7][0-9]|(?<=#)(?:[89][0-9]|1[0-2][0-9])|(?<=\\)[0-7]{2}[0-9]*+)(?![0-9]|[^\x00-\x7f]))(?=[0-9 -]{0,9}+(?:[&%\\]|[^\x00-\x7f]))")
_SIGN = lazyre.compile(r"[&%\\](?:#|(?i:amp)|[uUxX]?[0-9&%\\]|[^\x00-\x7f])")  # without one there is none of these
_TWO_HEX = lazyre.compile(r"(?:%(?:25)*+|\\++x)([0-9a-fA-F]{2})")
_AROUND_CODE = 400  # characters looked at on either side of a code that a number runs into: more than ``_ID_MARGIN``
_MOST_CODES = 5_000  # numbers glued to a code in one text: beyond that it isn't read in more ways, and counts as one nobody can read
_HELD = 5  # rounds in which a code that may only be a sign in front of a number is left as it is
_ROUNDS = 8  # codes in codes (`%5Cu0038`, `&amp;amp;#56;`): how often what came out is read again
_LOST = "\U0010fffe"  # stands in ``readable`` text for a code in still more codes: what is behind it can't be checked
# with the codes and characters it runs into, and the groups of a number that follow: `<code>532 0151 1283 0366` (AUD-67)
_AROUND_LOST = lazyre.compile(_LOST + r"[\w#%&;\\{}" + _LOST + r"]*+(?:[^\w\n]{1,4}\d[\w" + _LOST + "]*+){0,12}+")
_GROUP_BEFORE = lazyre.compile(r"(?<!\w)\d\w{0,30}[^\w\n]{1,4}\Z")


# A key right behind such a code is one: `&#56ghp_...`, `%38ghp_...`, `&#xghp_...`. The code is a space then, as a key starts a word
_KEY_START = r"(?=(?:gh[opusr]|github_pat|hf|npm|gsk|r8|[sr]k_live|[sr]k_test|whsec|do[opr]_v1|pdl_live|pdl_sdbx)_[A-Za-z0-9]{8}|(?:AKIA|ASIA)[0-9A-Z]{16}" \
             r"|(?:gl(?:pat|ptt|dt|rt|cbt|ft|soat)|pypi|xai|pplx|xox[abprs]|GOCSPX)-[A-Za-z0-9]{8}|eyJ[A-Za-z0-9_-]{8}|SG\.[A-Za-z0-9])"
_KEY_STARTS = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "hf_", "npm_", "gsk_", "r8_", "k_live_", "k_test_", "whsec_", "_v1_", "pdl_", "AKIA", "ASIA",
               "glpat-", "glptt-", "gldt-", "glrt-", "glcbt-", "glft-", "glsoat-", "pypi-", "xai-", "pplx-", "xox", "GOCSPX-", "eyJ", "SG.")
_BEHIND_CODE = lazyre.holding(lazyre.compile(r"(?:&(?:(?i:amp);?)*+#(?:[xX][0-9a-fA-F]{0,6}|[0-9]{0,7});?|(?:%(?:25)*+|" + _SLASHES + r"x)[0-9a-fA-F]{2}"
                              r"|(?:" + _SLASHES + r"|%)u[0-9a-fA-F]{4}|" + _SLASHES + r"(?:[0-7]{2,3}|U[0-9a-fA-F]{8}))" + _KEY_START), _KEY_STARTS)
_KEY = lazyre.holding(lazyre.compile(r"(?<=[A-Za-z0-9_])" + _KEY_START), _KEY_STARTS)


def _coded(m: re.Match[str]) -> str:
    """The character that stands in a text as its number; a space for one that shows nothing, "" for a name HTML doesn't have."""
    kind = m.lastgroup
    got = m.group(kind) if kind else ""
    if kind == "amp":
        return "&"
    if kind == "name":
        ch = html5.get(got + ";", "")
        if len(ch) != 1:
            return ""
    elif kind == "called":
        try:
            return unicodedata.lookup(got)[:1]
        except KeyError:
            return " "
    elif kind == "utf8":
        ch = bytes(int(h, 16) for h in _TWO_HEX.findall(got)).decode("utf-8", "replace")
        return ch if len(ch) == 1 else " "  # an invisible one stays: ``plain`` drops it
    elif kind == "pair":
        n = 0x10000 + ((int(got.lstrip("\\")[1:5], 16) - 0xD800) << 10) + int(got[-4:], 16) - 0xDC00
        ch = chr(n)
    else:
        n = int(got or "0", 10 if kind in ("dec", "glued", "open", "late") else 8 if kind in ("octal", "oct") else 16)
        ch = chr(n) if n <= 0x10FFFF and not 0xD800 <= n < 0xE000 else " "
    if ch in "\r\n":
        return "\n"
    return ch if ch.isprintable() or ch in _LINES or _DROP.match(ch) else " "


_CODE_SIGN = lazyre.compile(r"[\\%&]")


def _at_signs(rx: re.Pattern[str], text: str) -> Iterator[re.Match[str]]:
    """``rx.finditer``, for a pattern whose every match begins with one of the three signs: in most texts they are few."""
    signs = text.count("\\") + text.count("%") + text.count("&")
    if signs > 40:
        yield from rx.finditer(text)
        return
    end = 0
    for sign in _CODE_SIGN.finditer(text) if signs else ():
        if sign.start() >= end and (m := rx.match(text, sign.start())):
            end = m.end()
            yield m


def _may_be_coded(text: str, coded: re.Pattern[str] | None = None) -> bool:
    rx, at = coded or _CODED_LOOSE, 0
    for n, m in enumerate(_CODE_SIGN.finditer(text)):  # every code begins with one of three signs: few of them are looked at one by one
        at = m.start()
        if n == 40:
            return rx.search(text, at) is not None
        if rx.match(text, at):
            return True
    return False


def _with_dropped(gone: list[int], dropped: list[int]) -> list[int]:
    """Two steps that dropped characters, as one: ``gone`` counts in the text of the first, ``dropped`` in that of the second."""
    if not dropped or not gone:
        return dropped or gone
    both, i = [], 0
    for k, d in enumerate(dropped):
        while i < len(gone) and gone[i] <= d + k:
            both.append(gone[i] - k)
            i += 1
        both.append(d)
    return [*both, *(g - len(dropped) for g in gone[i:])]


def _stands_apart(text: str, m: re.Match[str]) -> bool:
    """Can the coded digit ``m`` be something in front of a number? Not in the middle of one: `8003 6000 008%u0030 0000`."""
    a, b = m.span()
    if "0" <= text[a - 1:a] <= "9":
        return False
    if text[a] == "&" and text[b - 1] != ";":
        return text[b:b + 1] in ("&", "%", "\\") or _DIGIT_BEHIND.match(text, b) is not None
    return _DIGIT_BEHIND.match(text, b) is not None and not (text[a - 1:a] in (" ", "-") and "0" <= text[a - 2:a - 1] <= "9")


def readable(text: str, way: int = FIRST) -> tuple[str, list[int]]:
    """``text`` as a pattern should read it, and what was dropped (for ``original_span``): what ``plain`` does, a space for the
    letter of `\n`, and characters written as their numbers in clear, also when invisible or full-width characters stand in the
    code. What follows such a number starts a word. ``LOOSE``: what can be read in another way as well: `\\070` and `\\70` (or a
    `\\` and digits), `&#5665` as `&#56` and 65, and control characters dropped. ``APART``: a coded digit in front of a digit is not part of
    its number. ``RAW``: the digits of a long `&#` number as they stand;
    ``CUT``: without the zeros, or the digits of the code, in front of a number."""
    loose = way != FIRST
    text, gone = plain(text, loose)
    coded = _CODED_CUT if way == CUT else _CODED_LOOSE if loose else _CODED
    for n_round in range(_ROUNDS + 1):
        _tick()
        if way >= RAW:
            text = _RAW_NUMBER.sub(lambda m: " " * len(m.group(0)), text) if way == RAW else _without_code(text)
        if "\\" in text or "%" in text or "#" in text:
            text = _BEHIND_CODE.sub(lambda m: " " * len(m.group(0)), text)
        if not _may_be_coded(text, coded):
            break
        out: list[str] = []
        lost: list[int] = []
        last = n = 0
        held = -1
        stands_for: dict[str, str] = {}  # the same few codes stand in a text again and again
        for k, m in enumerate(coded.finditer(text)):
            if not k & 1023:
                _tick()
            code = m.group()
            ch = stands_for.get(code)  # type: ignore[assignment]
            if ch is None:
                ch = stands_for[code] = _coded(m)
            if way < APART:
                if ch:
                    a, b = m.span()
                    out += (text[last:a], ch if n_round < _ROUNDS else _LOST)
                    n += a - last
                    lost += [n] * (b - a - 1)
                    n += 1
                    last = b
                continue
            if not ch or way >= RAW and n_round < _HELD and _RAW_LATER.match(text, m.start()):
                held = m.end()
                continue
            if -1 < held <= m.start() < held + 32 and not text[held:m.start()].strip("0123456789 -"):
                held = m.end()  # in the same number: only the first code is one in front of it
            elif way == CUT and n_round < _HELD and _CUT_LATER.match(text, m.start()):
                held = m.end()
                continue
            if n_round == _ROUNDS:
                ch = _LOST
            elif way == APART and "0" <= ch <= "9" and m.end() != held and _stands_apart(text, m):
                ch = " "
                held = m.end()
            out += (text[last:m.start()], ch)
            n += m.start() - last
            lost += [n] * (m.end() - m.start() - 1)
            n += 1
            last = m.end()
        if not last:
            if way >= RAW and n_round < _HELD:
                continue
            break
        out.append(text[last:])
        text = "".join(out)
        text, dropped = plain(text, loose)
        gone = _with_dropped(_with_dropped(gone, lost), dropped)
    for m in _KEY.finditer(text) if gone else ():  # `&#56&#103;hp_...`, `&#568%25u0067hp_...`
        a = m.start()
        if bisect.bisect_right(gone, a - 1) > bisect.bisect_left(gone, max(0, a - 5)):
            text = f"{text[:a - 1]} {text[a:]}"
    return unescaped(text), gone


def reads_loosely(text: str, read: str) -> bool:
    """Does ``readable(text, LOOSE)`` have anything of its own to say? ``read``: the first reading (`&#92;070` has a `\\` there)."""
    odd = _odd(text)
    return any(("\\" in t or "&" in t) and next(_at_signs(_LOOSE, t), None) is not None or "#" in t and _LOOSE_LATER.search(t) is not None
               for t in (plain(text)[0] if odd else text, read)) \
        or read != text and _SLASH_LATER.search(text) is not None \
        or odd and _INNER_CONTROL.search(text) is not None or read != text and _codes_a_blank(text)


def _readings(text: str) -> list[tuple[str, list[int]]]:
    """``readable``, and the loose reading where there is one."""
    first = readable(text)
    loose = readable(text, LOOSE) if reads_loosely(text, first[0]) else first
    return [first] if loose == first else [first, loose]


def number_readings(text: str, read: str, gone: list[int]) -> list[tuple[str, list[int]]]:
    """``APART`` and ``RAW``, where they have anything of their own to say beside the first reading, which gave ``read`` and
    ``gone``. Only for numbers, and only what stands near such a code: the rest is blank, each character in its place.
    One reading of ``_LOST`` alone: there are too many of them to look at."""
    out: list[tuple[str, list[int]]] = []
    if read == text and not _SIGN.search(text):
        return out
    labelled = _TFN_WORD.search(read) is not None or _MEDICARE_WORD.search(read) is not None
    for way, rxs, marks in ((APART, (_GLUED_DIGIT,), "&"), (RAW, (_RAW_NUMBER, _RAW_LATER), "&%\\"), (CUT, (_CUT, _CUT_LATER, _OPEN_LONG), "&%\\")):
        if way == CUT and not (_CUT_SIGN.search(read) or read != text and _CUT_SIGN.search(text)):
            continue
        at = [m.start() for rx in rxs for m in _at_signs(rx, text) if rx is not _CUT or _cut(m, labelled)] if any(c in text for c in marks) else []
        if read != text:
            in_read = [m.start() for m in _at_signs(rxs[0], read) if way != CUT or _cut(m, labelled)] if any(c in read for c in marks) else []
            if way == APART:  # where a code was read, something is gone behind its character
                in_read += [d for d in dict.fromkeys(gone) if "0" <= read[d:d + 1] <= "9" and _DIGIT_BEHIND.match(read, d + 1)]
            at += [original_span(gone, d, d)[0] for d in in_read]
        if not at:
            continue
        if len(at) > _MOST_CODES:
            return [(_LOST, [])]
        near: list[list[int]] = []
        for spot in sorted(at):
            a, b = max(0, spot - _AROUND_CODE), min(len(text), spot + 2 * _AROUND_CODE)
            if near and a <= near[-1][1]:
                near[-1][1] = max(near[-1][1], b)
            else:
                near.append([a, b])
        parts: list[str] = []
        lost: list[int] = []
        end = n = 0  # how far ``text`` was read, and what that came to
        for a, b in near:
            _tick()
            part, dropped = readable(text[a:b], way)
            n += a - end
            parts += (" " * (a - end), part)
            lost += [n + d for d in dropped]
            n += len(part)
            end = b
        parts.append(" " * (len(text) - end))
        out.append(("".join(parts), lost))
    return out


def _number_readings(text: str) -> list[tuple[str, list[int]]]:
    """Every reading of a text in which numbers are looked for."""
    readings = _readings(text)
    as_is = []  # `&#0865.414.088` reads as a mark and .414.088
    if readings[0][0] != text and ("#" in text or "%" in text):
        flat, gone = plain(text)
        as_is = [(flat, gone)] if _SIGN_RUN.search(flat := unescaped(flat)) else []
    return [*readings, *number_readings(text, *readings[0]), *as_is]


def _still_coded(text: str) -> list[tuple[int, int]]:
    """Codes in more layers than ``_ROUNDS``, which nobody writes by accident: kept back like the thing they may hide (AUD-60)."""
    spans = []
    for m in _AROUND_LOST.finditer(text) if _LOST in text else ():
        a = m.start()
        while a > (spans[-1][1] if spans else 0) and m.start() - a < 64 and (text[a - 1].isalnum() or text[a - 1] == "_"):
            a -= 1
        for _ in range(12):
            before = _GROUP_BEFORE.search(text, max(spans[-1][1] if spans else 0, a - 40), a)
            if before is None:
                break
            a = before.start()
        spans.append((a, m.end()))
    return spans


_KEY_LIKE = lazyre.compile(r"[0-9]|[a-z][A-Z]")


_NO_WORD = lazyre.compile(r"[^a-z]*(?:[b-zB-HJ-Z]|[^aeiouyAEIOUY\W]{2,})[^a-z]*\Z")


def _goes_on(text: str, start: int, end: int, further: int) -> bool:
    """Is what stands behind the start of a key its end, and not the next word?"""
    if len(text[start:end]) > 300:
        return True
    key, rest = ("".join(readable(_WIDE.sub("", text[start:x]), LOOSE)[0].split()) for x in (end, further))
    if _WHOLE_KEY.match(key):
        return False
    more = readable(text[end:further], LOOSE)[0]  # (behind a wide space ``_key_gaps`` has left the words out)
    return bool(_WIDE.match(text, end) or _WHOLE_KEY.match(rest) or _KEY_LIKE.search(more) or _NO_WORD.match(more))


def _united(spans: list[list[tuple[int, int, str]]], text: str = "") -> list[tuple[int, int, str]]:
    """The finds of every reading, the first one's where two overlap. With ``text``: the one that holds the others, unless all it has
    more is a plain word behind them, the next line's."""
    out = spans[0] if spans else []
    for more in spans[1:]:
        if not out or not more or out == more:
            out = out or more
            continue
        if text:  # a key split near its end: its start alone passes for one
            at = [x[0] for x in more]  # (neither list has finds that overlap each other)
            kept = []
            for x in out:
                i = bisect.bisect_right(at, x[0]) - 1
                a, b = more[i][:2] if i >= 0 else (0, 0)
                if not (b >= x[1] and (a, b) != x[:2] and (a < x[0] or _goes_on(text, *x[:2], b))):
                    kept.append(x)
            out = kept
        at = [x[0] for x in out]
        new = []
        for x in more:
            i = bisect.bisect_left(at, x[1]) - 1  # the last one that starts before the end of ``x``
            if i < 0 or out[i][1] <= x[0]:
                new.append(x)
        out = sorted(out + new) if new else out
    return out


_MAX_SCAN = 500_000  # characters; enough for any prompt, bounded for pathological tool output


# D4B1-P1-06: a secret with no known shape, as a .env file or a settings file writes it: a name that says it is
# one (JWT_SECRET, INTERNAL_API_KEY, AWS_SECRET_ACCESS_KEY, db_password) and a value that looks random
_ENV_SECRET = lazyre.compile(
    r"(?im)(?<![A-Za-z0-9_])[\"']?([A-Za-z0-9_.\-]{0,64}(?:secret|token|passw(?:or)?d|passwd|pwd|api[_\-]?key|apikey"
    r"|access[_\-]?key|private[_\-]?key|signing[_\-]?key|auth[_\-]?key|credentials?|client[_\-]?key)[A-Za-z0-9_\-]{0,32})"
    r"[\"']?[ \t]*(?:=|:|:=)[ \t]*[\"']?([^\s\"'`,;]{16,256})", re.A)
# names that hold something about a secret, not the secret: where it is, how long it lasts, what it is called
_ENV_NOT_SECRET = lazyre.compile(r"(?i)(?:_|-|\b)(?:url|uri|endpoint|host|path|file|dir|header|name|type|id|expiry|expires|"
                             r"ttl|timeout|length|len|size|enabled|required|min|max|algorithm|alg|version|prefix|"
                             r"issuer|audience|region|env|scope|scopes|count|limit|mode)$")
_ENV_REF = lazyre.compile(r"^(?:\$|%\(|\{\{|<|\[|os\.|process\.env|env\(|getenv|secrets?\.|vault:|ref\+|arn:|op://)", re.I)


def _random_enough(value: str) -> bool:
    """A value that looks made by a machine: long, mixed, and not one repeated character or a plain word list."""
    if len(value) < 16 or "://" in value or value.isdigit() or _EXAMPLE_SECRET.search(value):
        return False
    classes = sum(bool(re.search(rx, value)) for rx in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 2 and not (len(value) >= 32 and re.fullmatch(r"[0-9a-fA-F]+", value)):
        return False
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    import math

    entropy = -sum(c / n * math.log2(c / n) for c in counts.values())
    return entropy >= 3.0


def env_secret_spans(text: str, limit: int = _MAX_SCAN) -> list[tuple[int, int]]:
    """Where KEY=value secrets are (the value only)."""
    text = (text or "")[:limit]
    out: list[tuple[int, int]] = []
    if "=" not in text and ":" not in text:
        return out
    for m in _ENV_SECRET.finditer(text):
        name, value = m.group(1), m.group(2)
        if _ENV_NOT_SECRET.search(name) or _ENV_REF.search(value) or not _random_enough(value):
            continue
        if any(rx.search(value) for _n, rx in SECRET_PATTERNS):
            continue  # a key with a known shape is found, and named, as itself
        out.append(m.span(2))
    return out


# A key with a no-break or wide space in it, as a page or a PDF may break it when it is copied: only right behind the start of one, and
# never a plain space ("use sk-learn and pandas")
_WIDE_SPACE = (r"(?:[" + _ODD_SPACE + r"]|&(?:(?i:amp);?){0,8}(?:(?:nbsp|NonBreakingSpace|e[mn]sp|emsp1[34]|thinsp|ThinSpace|hairsp|VeryThinSpace|numsp|puncsp|MediumSpace);?"
               r"|#(?:0*(?:160|5760|819[2-9]|820[0-2]|8239|8287|12288)|[xX]0*(?:[aA]0|1680|200[0-9aA]|202[fF]|205[fF]|3000))(?![0-9a-fA-F]);?)"
               r"|%(?:25){0,8}(?:[cC]2%(?:25){0,8}[aA]0|[eE]2%(?:25){0,8}80%(?:25){0,8}(?:8[0-9aA]|[aA][fF])|[eE]2%(?:25){0,8}81%(?:25){0,8}9[fF]|[eE]3%(?:25){0,8}80%(?:25){0,8}80|[aA]0)"
               r"|\\{1,8}(?:[uU](?:0000)?(?:00[aA]0|1680|200[0-9aA]|202[fF]|205[fF]|3000)|u\{0*(?:[aA]0|200[0-9aA]|202[fF]|205[fF]|3000)\}|(?:x[cC]2\\{1,8})?x[aA]0|(?:302\\{1,8})?240))")
_WIDE = lazyre.compile(_WIDE_SPACE)
_KEY_PARTS = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-", "AKIA", "ASIA", "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "glpat-", "hf_", "npm_",
              "gsk_", "AIza", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_", "xai-", "pplx-", "r8_", "pypi-", "eyJ")
_KEY_WIDE = lazyre.compile(r"(?<![A-Za-z0-9])(?:" + "|".join((_WIDE_SPACE + "?").join(map(re.escape, k)) for k in _KEY_PARTS)
                           + r")(?:[A-Za-z0-9_.-]|" + _WIDE_SPACE + r"(?=[A-Za-z0-9_-])){8,120}")


_A_WORD = lazyre.compile(r"[-_.,]*(?:[aAI]|[A-Z]?(?=[a-z]*[aeiouy])[a-z]{2,20}|[0-9]{1,3})[-_.,]*\Z")  # `sk-learn`, `and`, `2`


def _key_gaps(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """The wide spaces inside the key that begins at ``start``: up to where it is whole, or where words follow it."""
    out: list[tuple[int, int]] = []
    key, made, at = "", 0, start  # the key so far, and how much of it is no word
    gaps = [*(w.span() for w in _WIDE.finditer(text, start, end)), (end, end)]
    for i, gap in enumerate(gaps):
        piece = text[at:gap[0]]
        behind = text[gap[1]:gaps[i + 1][0]] if i + 1 < len(gaps) else ""
        word = bool(_A_WORD.match(_KEY_NEAR.sub("", piece, 1) if at == start else piece))
        if out and _WHOLE_KEY.match(key) or word and not piece.strip("-_.").isdigit() and not (len(behind) >= 6 and _KEY_LIKE.search(behind)) and any(rx.search(key) for _, rx in _SENT_SECRETS) and not _WHOLE_KEY.match(key + piece.rstrip(".-_")):
            out.pop()  # the one before this piece
            break
        key, made, at = key + piece, made + (0 if word else len(piece)), gap[1]
        out.append(gap)
    else:
        out.pop()  # the end itself
    return out if made >= 10 else []


def _joined_keys(text: str) -> tuple[str, list[int]] | None:
    """The text without the wide spaces inside what may be a key, and where they were; None when there are none."""
    if not _WIDE.search(text):
        return None
    gone = [i for m in _KEY_WIDE.finditer(text) for w in _key_gaps(text, *m.span()) for i in range(*w)]
    if not gone:
        return None
    out = "".join(text[a + 1:b] for a, b in zip([-1, *gone], [*gone, len(text)]))
    return out, [d - k for k, d in enumerate(gone)]


def _key_readings(text: str) -> list[tuple[str, list[int]]]:
    """Every reading of a text in which credentials are looked for."""
    joined = _joined_keys(text)
    if joined is None:
        return _readings(text)
    return [*_readings(text), *((read, _with_dropped(joined[1], gone)) for read, gone in _readings(joined[0]))]


_KEY_NEAR = lazyre.compile("|".join(map(re.escape, _KEY_PARTS)))
_KEY_TAIL, _KEY_LEAD = lazyre.compile(r"[^ \t\n]{1,240}\Z"), lazyre.compile(r"[^ \t\n]{4,240}")
_WHOLE_KEY = lazyre.compile(r"(?:gh[opusr]_[A-Za-z0-9]{36}|(?:AKIA|ASIA)[0-9A-Z]{16}|hf_[A-Za-z0-9]{34,}|npm_[A-Za-z0-9]{36}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,})\Z")


def key_cut(end: str, start: str) -> tuple[str, str] | None:
    """The two halves of a key that a text ends with and the next one goes on with (AUD-79)."""
    tail, lead = _KEY_TAIL.search(end), _KEY_LEAD.match(start)
    if tail is None or lead is None:
        return None
    a, b = tail.group(0), lead.group(0)
    if not _KEY_NEAR.search(plain(a + b, loose=True)[0]) or _WHOLE_KEY.search(a):
        return None
    for x, y, _ in secret_spans(a + b):
        ends = a[x:], b[:y - len(a)]
        if x < len(a) < y and _KEY_LIKE.search(ends[1]) and any(c.isalpha() for c in ends[1]) and _random_enough("".join(ends)):
            return ends
    return None


def find_secrets(text: str) -> list[str]:
    readings = _key_readings((text or "")[:_MAX_SCAN])  # Wave E1: a key split by invisible characters is still a key
    if len(readings) == 1:
        return _secrets_in(readings[0][0])
    return list(dict.fromkeys(name for text, _ in readings for name in _secrets_in(text)))


def _secrets_in(text: str) -> list[str]:
    found = [name for name, rx in SECRET_PATTERNS if rx.search(text)]
    if "=" in text or ":" in text:
        if env_secret_spans(text):
            found.append("env_secret")
    return found


# credentials that are replaced before a call leaves (X01 in Protect): not a bare "Bearer ..." header value or a
# connection string's whole address, only the secret itself
_SENT_SECRETS = [(n, rx) for n, rx in SECRET_PATTERNS if n not in ("bearer", "conn_string")]
_CONN_PASSWORD = lazyre.holding(lazyre.compile(r"(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]{0,31}://[^\s:/@]{1,256}:([^\s@/]{1,512})@[^\s/]{1,256}", re.A), ("://",))
_BEARER_VALUE = lazyre.holding(lazyre.compile(r"(?i)\bbearer\s+([A-Za-z0-9._\-+/=%~]{20,})", re.A), ("bearer",))  # D4B2-P1-10: X API v2, Base64
_EXAMPLE_SECRET = lazyre.compile(r"(?i)x{6,}|\.\.\.|<[^>]*>|your[_-]?|example|placeholder|changeme|dummy|redacted|\*{4,}")


def secret_spans(text: str, limit: int = _MAX_SCAN) -> list[tuple[int, int, str]]:
    """Where credentials are in ``text`` (API keys, tokens, private keys, a connection string's password, a
    Bearer header's value), sorted and not overlapping. Examples from docs (sk-xxxx..., <your-key>) are left.
    Read as ``plain`` reads it (Wave E1: a key split by zero-width or tag characters), spans in ``text``."""
    original = (text or "")[:limit]
    return _united([_secret_spans(original, *reading) for reading in _key_readings(original)], original)


def secrets_as_written(text: str) -> bool:
    """Is there a credential in the text as it stands, whatever its codes and signs may read as?"""
    return bool(_secret_spans(text, text, []))


def _secret_spans(original: str, text: str, dropped: list[int]) -> list[tuple[int, int, str]]:
    found = [(a, b, "SECRET") for a, b in _still_coded(text)]
    for _name, rx in _SENT_SECRETS:
        for m in rx.finditer(text):
            if not _EXAMPLE_SECRET.search(m.group(0)):
                found.append((m.start(), m.end(), "SECRET"))
    for rx in (_CONN_PASSWORD, _BEARER_VALUE):
        for m in rx.finditer(text):
            if not _EXAMPLE_SECRET.search(m.group(1)) and not m.group(1).startswith("["):
                found.append((m.start(1), m.end(1), "SECRET"))
    found += [(a, b, "SECRET") for a, b in env_secret_spans(text)]
    found.sort()
    out: list[tuple[int, int, str]] = []
    for a, b, code in found:
        if out and a < out[-1][1]:
            if b > out[-1][1]:
                out[-1] = (out[-1][0], b, code)
            continue
        out.append((a, b, code))
    return [in_original(original, dropped, a, b, code) for a, b, code in out] if dropped else out


def in_original(original: str, dropped: list[int], a: int, b: int, code: str = "") -> tuple[int, int, str]:
    """``original_span`` of a find in ``readable`` text, with the whole of a first character written as its number."""
    if not dropped:
        return a, b, code
    first, at = a + bisect.bisect_left(dropped, a), a + bisect.bisect_right(dropped, a)
    while first < at and _DROP.match(original, first):
        first += 1
    return first, b + bisect.bisect_left(dropped, b), code


# Hong Kong identity card, as people type it (D3B-P0-03): A123456(7), A123456 (7), a123456(7), A123456-7, A1234567
_HKID = lazyre.compile(r"(?<![A-Za-z0-9])([A-Za-z]{1,2})(\d{6})(?: ?\( ?([0-9Aa]) ?\)?| ?-? ?([0-9Aa]))(?![A-Za-z0-9])")
_A = r"(?<![A-Za-z0-9_])"  # a word starts here, also right after Chinese, Japanese or Korean text
_Z = r"(?![A-Za-z0-9_])"
_TFN_LABEL = lazyre.compile(r"(?i)" + _A + r"(tfn|tax file)|稅號|税号|報稅號|报税号|稅務檔案|税务档案")
_MEDICARE_LABEL = lazyre.compile(r"(?i)" + _A + r"medicare")
_AU_LABEL = lazyre.compile(_TFN_LABEL.pattern + "|" + _MEDICARE_LABEL.pattern.removeprefix("(?i)"))
_NINO_LABEL = lazyre.compile(r"(?i)" + _A + r"(nino|ni (number|no)|national insurance)")
_HKID_LABEL = lazyre.compile(r"(?i)(" + _A + r"hkid|identity card|" + _A + r"ID card|身份證|身份证)")
ID_LABELS = {"TFN": _TFN_LABEL, "MEDICARE": _MEDICARE_LABEL, "CARD": _CARD_LABEL, "NINO": _NINO_LABEL, "HKID": _HKID_LABEL}
_BANK_CONTEXT = lazyre.compile(r"(?i)(" + _A + r"bsb" + _Z + r"|sort[ -]?code|" + _A + r"[a-z]{0,12}bank|" + _A + r"iban" + _Z
                           + r"|" + _A + r"swift" + _Z + r"|" + _A + r"bic" + _Z + r"|routing|銀行|银行|戶口|户口|帳號|账号"
                           # Hong Kong banks by name (D3B-P0-04)
                           + r"|帳戶|账户|" + _A + r"(hsbc|hang seng|bochk|boc|standard chartered|dbs|citibank|bea|fps"
                           # D4B2-P0-06: Hong Kong's e-wallets and virtual banks
                           + r"|payme|za ?bank|mox|welab|livi|airstar|fusion bank|ant bank"
                           # D4B2-P2-03: Australian banks
                           + r"|commbank|commonwealth bank|cba|nab|national australia bank|westpac|anz|macquarie"
                           + r"|bendigo|suncorp|bankwest|st\.? george|ing|boq|virgin money|newcastle permanent|great southern|mystate"
                           r"|auswide|imb|judo|qudos|credit union|building society)" + _Z
                           + r"|匯豐|汇丰|恒生|恆生|中銀|中银|渣打|星展|東亞|东亚|轉數快|转数快)")
_COMPANY_LABEL = lazyre.compile(r"(?i)" + _A + r"(acn|abn|arbn|arsn|company (number|no))" + _Z)
_ABN_HEAD = lazyre.compile(r"(?<!\d)\d\d ?$")


def _company_number(text: str, m: re.Match[str]) -> bool:
    """An ACN (company number, nine digits spaced like a TFN) or the last nine digits of an ABN."""
    before = text[max(0, m.start() - 40):m.start()]
    return bool(_COMPANY_LABEL.search(before) or _ABN_HEAD.search(before))


def _hkid_ok(m: re.Match[str] | None) -> bool:
    """Hong Kong identity card: weighted sum of letters (A=10) and digits, check digit mod 11 (10 = A)."""
    if m is None:
        return False
    letters, digits, check = m.group(1).upper(), m.group(2), (m.group(3) or m.group(4) or "").upper()
    values = ([36] if len(letters) == 1 else []) + [ord(c) - 55 for c in letters] + [int(d) for d in digits]
    rem = (11 - sum(w * v for w, v in zip(range(9, 1, -1), values)) % 11) % 11
    return check == ("A" if rem == 10 else str(rem))


_PII_VALIDATED.append(_validated(_HKID, lambda t: _hkid_ok(_HKID.fullmatch(t)), "[hkid]"))  # a123456(7), A123456-7


def _hkid_found(text: str, m: re.Match[str]) -> bool:
    """A valid HKID written the card's way (the check digit in brackets or after a dash), or with its label
    just before it; a bare letter and seven digits alone could be an order number."""
    return _hkid_ok(m) and ("(" in m.group(0) or "-" in m.group(0)
                            or bool(_label_before(_HKID_LABEL, text, m.start())))


def _label_before(label: re.Pattern[str], text: str, at: int) -> bool:
    """Does ``label`` stand in the 40 characters in front of ``at``? Signs and blanks right before it don't count."""
    a = at
    while a > 0 and at - a < 2_000:
        if not text[a - 1].isalnum():
            a -= 1
        elif text[max(0, a - 4):a].lower() == "&amp":
            a -= 4
        else:
            break
    return label.search(text, max(0, a - 40), at) is not None


def _labelled(text: str, m: re.Match[str], label: re.Pattern[str]) -> bool:
    """Spaced like the card prints it, or a label just before it: plain 9 or 10 digit numbers with a
    lucky check digit (order numbers, ids) are common, so they alone are not enough to stop a call."""
    return bool(re.search(r"[ -]", m.group(0))) or bool(_label_before(label, text, m.start()))


# ... or its label right behind it: "865.414.088 (TFN)", "865414088 is my TFN"
_LABEL_BEHIND = r"\s{0,2}[(\[（]?\s?(?:(?:is|was|as) )?(?:(?:my|your|his|her|their|the|our) )?"
_TFN_BEHIND = lazyre.compile(r"(?i)" + _LABEL_BEHIND + r"(?:tfn|tax file|稅號|税号|報稅號|报税号)")
_MEDICARE_BEHIND = lazyre.compile(r"(?i)" + _LABEL_BEHIND + r"medicare")


def _next_to(text: str, m: re.Match[str], label: re.Pattern[str], behind: re.Pattern[str]) -> bool:
    return bool(_label_before(label, text, m.start()) or behind.match(text, m.end()))


# A text without any of these has no labelled tax file number, or Medicare number: looked for once, not around every number in it
_TFN_WORD = lazyre.compile(r"(?i)tfn|tax file|[稅税]")
_MEDICARE_WORD = lazyre.compile(r"(?i)medicare")


def _tfn8_found(text: str, m: re.Match[str]) -> bool:
    """An 8-digit TFN counts only with its label next to it (spacing alone is not enough for eight digits)."""
    return _tfn8_ok(_digits(m.group(0))) and _next_to(text, m, _TFN_LABEL, _TFN_BEHIND) and not _A_DATE.match(text, m.start())


def _tfn_found(text: str, m: re.Match[str]) -> bool:
    return _tfn_ok(_digits(m.group(0))) and (_labelled(text, m, _TFN_LABEL) or bool(_TFN_BEHIND.match(text, m.end()))) \
        and not _company_number(text, m)


_HEALTH = lazyre.compile(r"(?i)" + _A + r"ihi" + _Z + r"|health|medical|medicare|patient|hospital|clinic|doctor|pharma|醫|医|病|健康")
_A_REFERENCE = lazyre.compile(r"(?i)" + _A + r"(?:order|invoice|inv|ref|reference|ticket|tracking|shipment|parcel|consignment|serial|batch|booking|receipt|"
                              r"transaction|txn)s?(?: (?:no\.?|num\.?|number|id|code))?\s?[:#]?\s?#?$")


def _ihi_found(text: str, m: re.Match[str]) -> bool:
    """An IHI: its start and check digit are proof enough, but for one unbroken number called a reference, an order or the like."""
    run = m.group(0)
    if not _ihi_ok(_digits(run)):
        return False
    return not run.isdigit() or not _A_REFERENCE.search(text, max(0, m.start() - 40), m.start()) \
        or _HEALTH.search(text, max(0, m.start() - 80), m.end() + 80) is not None


def _medicare_found(text: str, m: re.Match[str]) -> bool:
    return _medicare_ok(_digits(m.group(0))) \
        and (_labelled(text, m, _MEDICARE_LABEL) or bool(_MEDICARE_BEHIND.match(text, m.end())))


_A_DIGIT = lazyre.compile(r"\d")
_AROUND = 400  # more than stands between the digits of any pattern used below, or between its label and them


def _near_digits(text: str) -> list[tuple[int, int]]:
    """AUD-81: the stretches of a text with a digit in them or near them. Every pattern looked for with ``_each`` holds digits, so none
    of its matches stands outside them, or goes from one into the next: the same finds, without going through pages of plain words."""
    out: list[tuple[int, int]] = []
    for a in range(0, len(text), _AROUND):
        if _A_DIGIT.search(text, a, a + _AROUND):
            first, last = max(0, a - _AROUND), min(len(text), a + 2 * _AROUND)
            if out and first <= out[-1][1]:
                out[-1] = (out[-1][0], last)
            else:
                out.append((first, last))
    return out


def _each(rx: re.Pattern[str], text: str, near: list[tuple[int, int]]) -> Iterator[re.Match[str]]:
    for a, b in near:
        yield from rx.finditer(text, a, b)


def _cards(text: str) -> list[tuple[int, int]]:
    """Where payment card numbers are, by the groups they are printed in: also with an expiry date, a CVV or a row
    number next to them, and split by dots, or by anything at all after a word such as "card"."""
    near = _near_digits(text)
    found = [m.span(1) for m in _each(_CARD_GROUPS, text, near) if _card_like(_digits(m.group(1)))]
    if near and _CARD_LABEL.search(text):
        found += [m.span(1) for rx in (_CARD_ODD, _CARD_ANY) for m in _each(rx, text, near) if _card_like(_digits(m.group(1)))
                  and _label_before(_CARD_LABEL, text, m.start())]
    return sorted(set(found))


def _tfn_lines_found(text: str, m: re.Match[str]) -> bool:
    return "\n" in m.group(0) and _tfn_ok(_digits(m.group(0))) \
        and bool(_label_before(_TFN_LABEL, text, m.start())) and not _company_number(text, m)


# AUD-47: a date near "Medicare" with its time or the next date behind it: 2024-01-15 10:30, 25/12/2024 09:15, 20240115 10:30
_DD, _MM, _YYYY = r"(?:0?[1-9]|[12]\d|3[01])", r"(?:0?[1-9]|1[0-2])", r"(?:19|20)\d\d"
_A_DATE = lazyre.compile(r"(?<!\d)(?:" + _YYYY + r"([-/. ])" + _MM + r"\1" + _DD + r"(?!\1?\d)|(?:" + _DD + r"([-/. ])" + _MM + r"|" + _MM + r"([-/. ])" + _DD + r")(?:\2|\3)" + _YYYY
                         + r"(?!\d)|" + _DD + r"([-/.])" + _MM + r"\4\d\d(?!\4?\d)(?=\s\d\d?:\d\d)|" + _YYYY + r"(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?=\s{1,2}\d\d?:?\d\d(?!\d))"
                         r"|" + _YYYY + r"\s?[-/–]\s?" + _YYYY + r"(?!\d))")
# ... and a year, or a financial year, beside a number: "TFN 2024-123.456.782", "TFN 2024/25 123-456-782"
_A_YEAR = lazyre.compile(r"(?:1(?<!\d1)9|2(?<!\d2)0)\d\d(?:[-/]\d\d(?!\d|[-/.]\d))?(?!\d)")


def _odd_spans(text: str) -> list[tuple[int, int, str]]:
    """Where Australian numbers split in unusual ways are, next to their label, also with a year beside them."""
    near = _near_digits(text)
    if not near or not _AU_LABEL.search(text):
        return []
    texts = [text]
    blank = _A_YEAR.sub(lambda m: " " * len(m.group(0)), text)
    if blank != text:
        texts.append(blank)
    found = {(m.start(), m.end(), code) for t in texts
             for rx, code in ((_TFN_ODD, "TFN"), (_TFN8_ODD, "TFN"), (_MEDICARE_ODD, "MEDICARE")) for m in _each(rx, t, near) if _odd_found(t, m)}
    if not found:
        return []
    dates = [m.span() for m in _each(_A_DATE, text, near)]
    return sorted(f for f in found if not any(a < f[1] and f[0] < b for a, b in dates))


def _odd_found(text: str, m: re.Match[str]) -> bool:
    """An Australian number split in an unusual way: a valid check digit, and its label next to it."""
    d = _digits(m.group(0))
    if len(d) == 8:
        return _tfn8_found(text, m)
    if len(d) == 9:
        return _tfn_ok(d) and _next_to(text, m, _TFN_LABEL, _TFN_BEHIND) and not _company_number(text, m)
    return _medicare_ok(d) and _next_to(text, m, _MEDICARE_LABEL, _MEDICARE_BEHIND)


def _near_bank(text: str, m: re.Match[str]) -> bool:
    return bool(_BANK_CONTEXT.search(text, max(0, m.start() - 80), m.end() + 80))


def _mask_tfn8(text: str) -> str:
    text = _TFN_LINES.sub(lambda m: "[tfn]" if _tfn_lines_found(text, m) else m.group(0), text)
    end = len(text) + 1
    for a, b, code in sorted(_odd_spans(text), reverse=True):
        if b <= end:  # (two readings can find the same one)
            text, end = f"{text[:a]}[{_MASK_CODE[code]}]{text[b:]}", a
    return _TFN8.sub(lambda m: "[tfn]" if _tfn8_found(text, m) else m.group(0), text)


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
_ID_CANDIDATE = lazyre.compile(r"\d[ -]?\d[ -]?\d(?:[ -]|[ \t]*\r?\n[ \t]*)?\d[ -]?\d[ -]?\d"
                           r"|\d(?:" + _ODD_SEP + r"\d){7}|\d{3} {0,3}[-./_|·•\\,、] {0,3}\d{3}(?!\d)"
                           r"|\d\d[./_]\d\d[./_]\d\d(?!\d)|[A-Za-z]{2}\d{2} ?[A-Za-z0-9]{4}")
_ID_MARGIN = 160  # covers the longest identifier (an IBAN) and the label or bank words looked for around it
TOO_DEEP = "text coded in more layers than it can read"
ID_KINDS = ("tax file number", "Medicare number", "Individual Healthcare Identifier", "IBAN", "card number",
            "UK National Insurance number", "HKID number", "bank account details", TOO_DEEP)


# Characters that split a number for a pattern but not for a person: zero-width spaces and joiners, soft hyphens,
# direction marks, word joiners, variation selectors, the BOM (AUD-07). Dropped before looking.
_INVISIBLE = ("\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
              "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0"
              # AUD-64: the rest of what Unicode calls format characters (Cf) or asks programs not to show; tests/test_audit_round10.py
              # goes through all of them
              "\u0600-\u0605\u06dd\u070f\u0890\u0891\u08e2\ufff0-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f"
              "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
              # Wave E1: combining marks stacked on digits ("1\u0301 2\u0301 3"), and the invisible tag characters
              # used to smuggle text past readers (U+E0000-E007F), plus the other variation selectors
              "\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f\U000e0000-\U000e0fff")
_ODD_DASH = "\u2010-\u2015\u2212\ufe58\ufe63\uff0d"
_LINES = "\u2028\u2029"  # line ends like `\n`; a `\r` alone is one too (AUD-68)
# Signs that look like a space, and are none (AUD-69; ``lookalike.py`` reads the first as one as well)
_BLANK = "\u2800\u303f\u2420\u2422\u2423\ufffc\U00013441\U00013442\U0001d159"
# ... and as codes: `\u2800`, `\ud80d\udc41`, `&#10240;`, `%E2%A0%80`; with them control characters, which are dropped the same way


_BLANK_NUMBERS = tuple(k for c in _LINES + _BLANK for k in ((f"{ord(c):x}", str(ord(c))) if c <= "\uffff" else (f"{ord(c):x}", str(ord(c)), c.encode("utf-16-be").hex()[4:])))
_BLANK_BYTES = lazyre.compile(r"[ef][230f](?=(?:%(?:25)*|(?:percnt|#37|#x25);?|\W{0,4}x))(?:" + "|".join(
    r"(?:(?<=" + f"{c.encode()[0]:02x}" + r")" + "".join(r"[^\s]{1,12}?" + f"{x:02x}" for x in c.encode()[1:]) + ")" for c in _LINES + _BLANK) + ")")
_CONTROL_CODE = lazyre.compile(r"u00[01][0-9a-f]|[%x](?:25)*(?:0[0-8bcef]|1[0-9a-f])|#(?:0*(?:[0-8]|1[124-9]|2[0-9]|3[01])|x0*(?:[0-8bcef]|1[0-9a-f]))(?=[^0-9a-z&%])")


def _codes_a_blank(text: str) -> bool:
    """Is one of these signs, or a control character, written as a code somewhere? (It may say yes to what is none.)"""
    if not ("\\" in text or "%" in text or "&" in text):
        return False
    low = text.lower()
    return any(k in low for k in _BLANK_NUMBERS) or _CONTROL_CODE.search(low) is not None or _BLANK_BYTES.search(low) is not None
_CONTROL = "\x00-\x08\x0b\x0c\x0e-\x1e\x7f-\x9f"  # between two digits they show nothing (`mask` uses \x1f itself)
_CONTROLS = lazyre.compile("[" + _CONTROL + r"\x1f]|\r(?!\n)")
_INNER_CONTROL = lazyre.compile("[" + _BLANK + _LINES + r"]|\r(?!\n)|(?<=[\w%&\\-])[" + _CONTROL + r"]+(?=[\w%&\\-])")
# also the small forms (﹪ ﹠ ﹟) and the letters of mathematics (𝐚)
# A mark on a letter of its own script is how Hindi, Thai or Arabic is written: only one behind anything else hides something
_SPLIT_BY = _CONTROL + "\x1f" + _INVISIBLE + _LINES + _BLANK + _ODD_SPACE + _ODD_DASH + "\uff01-\uff5e\ufe50-\ufe6b\U0001d400-\U0001d7ff"


def _halves(chars: str) -> tuple[str, str]:
    """The set ``chars`` up to U+FFFF, and beyond, where a set is slow to look through and few texts hold any of it."""
    parts = re.findall(r".-.|.", chars, re.S)
    return "".join(x for x in parts if x[-1] <= "\uffff"), "".join(x for x in parts if x[-1] > "\uffff")


def _unplain() -> str:
    low, high = _halves(_SPLIT_BY)
    low_marks, high_marks = _halves(_MARKS)
    behind = r"(?<=[\x00-\x7f" + low + high + r"]|\d)"
    return (r"\r(?!\n)|(?=[" + low + low_marks + "])(?:[" + low + "]|" + behind + "[" + low_marks + "]+)"
            r"|(?=[\U00010000-\U0010ffff])(?:[" + high + "]|" + behind + "[" + high_marks + r"]+)|(?![\x00-\x7f])\d")


_UNPLAIN = lazyre.compile(_unplain())
_DROP = lazyre.compile("[" + _CONTROL + _INVISIBLE + _BLANK + _MARKS + "]")
_AS_SPACE = lazyre.compile("[" + _BLANK + "]")
_SPACE = lazyre.compile("[" + _ODD_SPACE + "]")
_DASH = lazyre.compile("[" + _ODD_DASH + "]")


def _odd(text: str) -> bool:
    return (_CONTROLS if text.isascii() else _UNPLAIN).search(text) is not None


def plain(text: str, loose: bool = False) -> tuple[str, list[int]]:
    """``text`` as a pattern should read it: invisible characters dropped, odd spaces and dashes made plain,
    full-width letters and digits (１２３) and other scripts' digits made ASCII. Every character but a dropped
    one keeps its place, so a match maps back with ``original_span``; the list holds where each dropped one was,
    counted in the new text. A control character is a space, a `\r` alone a new line; both are dropped with ``loose``."""
    if not _odd(text):
        return text, []
    out: list[str] = []
    dropped: list[int] = []
    last = 0
    n = 0  # characters written so far
    reads_as: dict[str, str] = {}
    for k, m in enumerate(_UNPLAIN.finditer(text)):
        if not k & 4095:
            _tick()
        ch = m.group()
        new = reads_as.get(ch)
        if new is None:
            new = reads_as[ch] = _plain_sign(ch, loose)
        a, b = m.span()
        if a > last:
            out.append(text[last:a])
            n += a - last
        last = b
        if new:
            out.append(new)
            n += 1
        else:
            dropped += [n] * (b - a)  # (marks may come several at once)
    out.append(text[last:])
    return "".join(out), dropped


def _plain_sign(ch: str, loose: bool) -> str:
    """What ``plain`` puts in the place of a character, "" for one it drops."""
    if loose and ch in "\r\u2028\u2029" or _DROP.match(ch) and (loose or ch > "\x9f" and not _AS_SPACE.match(ch)):
        return ""
    if ch in "\r\u2028\u2029":
        return "\n"
    if ch <= "\x9f" or _SPACE.match(ch) or _AS_SPACE.match(ch):
        return " "
    if _DASH.match(ch):
        return "-"
    if "\uff01" <= ch <= "\uff5e":
        return chr(ord(ch) - 0xFEE0)
    if ch.isdigit():
        return str(unicodedata.digit(ch, 0))
    new = unicodedata.normalize("NFKC", ch)
    return new if len(new) == 1 and new.isascii() else ch


def original_span(dropped: list[int], a: int, b: int) -> tuple[int, int]:
    """Where ``plain`` text's [a, b) was in the original: the dropped characters before it, and inside it."""
    if not dropped:
        return a, b
    return a + bisect.bisect_right(dropped, a), b + bisect.bisect_left(dropped, b)


def find_personal_ids(text: str, limit: int = _MAX_SCAN) -> list[str]:
    """Kinds of government, health, bank or card identifiers in ``text`` (for the X09 guard).

    Stricter than ``mask``: an identifier counts only with a valid check digit (TFN, Medicare, card,
    IBAN, HKID) or next to its label (BSB, sort code, account number). Email addresses and phone
    numbers do not count; agents send those all day.
    """
    readings = _number_readings((text or "")[:limit])
    seen = {k for text, _ in readings for k in _ids_in(text)}
    if any(_LOST in read for read, _ in readings):
        seen.add(TOO_DEEP)
    return [k for k in ID_KINDS if k in seen]


_NO_ARTICLE = ("bank account details", TOO_DEEP)


def listed(kinds: list[str]) -> str:
    """"a tax file number, bank account details, an IBAN", for a sentence."""
    return ", ".join(k if k in _NO_ARTICLE else f"{'an' if k[0] in 'AEIOaeio' or k.startswith('HK') else 'a'} {k}" for k in kinds)


def _ids_in(text: str) -> list[str]:
    _tick()
    spans: list[list[int]] = []
    enough = 50 + len(text) // (3 * _ID_MARGIN)
    for m in _ID_CANDIDATE.finditer(text):
        enough -= 1
        if not enough:  # full of numbers: looked through whole
            return _scan_ids(text)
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
        _tick()
        seen.update(_scan_ids(text[a:b]))
    return [k for k in ID_KINDS if k in seen]


# One in 1,000 random ids passes for an IBAN or, between its dashes, for a tax file number. An id with a letter in it is none of them
_UUID = lazyre.compile(r"(?<![0-9A-Za-z-])(?=[0-9-]{0,35}[a-fA-F])[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}(?![0-9A-Za-z-])")


def _no_uuids(text: str) -> str:
    """The text with other letters, as many, in place of random ids."""
    return _UUID.sub("x" * 36, text) if "-" in text else text


def _scan_ids(text: str) -> list[str]:
    text = _no_uuids(text)
    found: list[str] = []

    def seen(rx: re.Pattern[str], ok) -> bool:  # type: ignore[no-untyped-def]
        _tick()
        return any(ok(m) for m in rx.finditer(text))

    odd = _odd_spans(text) + (signs := _sign_spans(text))
    tfn, medicare = _TFN_WORD.search(text) is not None, _MEDICARE_WORD.search(text) is not None
    if seen(_TFN, lambda m: (tfn or m.end() - m.start() > 9) and _tfn_found(text, m)) \
            or tfn and (seen(_TFN8, lambda m: _tfn8_found(text, m)) or seen(_TFN_LINES, lambda m: _tfn_lines_found(text, m))) \
            or any(code == "TFN" for _a, _b, code in odd):
        found.append("tax file number")
    if seen(_IHI_ODD, lambda m: _ihi_found(text, m)):
        found.append("Individual Healthcare Identifier")
    if seen(_MEDICARE, lambda m: (medicare or len(m.group(0)) != len(_digits(m.group(0)))) and _medicare_found(text, m)) \
            or any(code == "MEDICARE" for _a, _b, code in odd):
        found.append("Medicare number")
    ibans = [m.span() for m in _IBAN.finditer(text) if _iban_ok(m.group(0))]
    if ibans:
        found.append("IBAN")
    if seen(_CARD, lambda m: _card_like(_digits(m.group(0))) and not _ihi_ok(_digits(m.group(0)))
            and not any(a <= m.start() < b for a, b in ibans)) \
            or any(not any(a <= c < b for a, b in ibans) for c, _end in _cards(text)) or any(code == "CARD" for _a, _b, code in signs):
        found.append("card number")
    if seen(_NINO, lambda m: _labelled(text, m, _NINO_LABEL)):  # spaced, or labelled: not a part number
        found.append("UK National Insurance number")
    if seen(_HKID, lambda m: _hkid_found(text, m)):
        found.append("HKID number")
    banks = dict(_BANK_LABELLED)
    near_bank = lambda m: bool(_BANK_CONTEXT.search(text, max(0, m.start() - 80), m.end() + 80))  # noqa: E731
    if banks["bsb"].search(text) or banks["sort_code"].search(text) or banks["fps"].search(text) \
            or seen(banks["account_number"], near_bank) or seen(banks["hk_account"], near_bank) \
            or seen(_BSB_ACCOUNT, near_bank):
        found.append("bank account details")  # a customer's account number in a shop is not a bank account
    return found



def personal_id_spans(text: str, limit: int = _MAX_SCAN) -> list[tuple[int, int, str]]:
    """Where the identifiers ``find_personal_ids`` counts are: (start, end, code) with the same rules, for
    replacing them with placeholders. Codes: TFN, MEDICARE, IBAN, CARD, NINO, HKID, BSB, SORTCODE, ACCOUNT, FPS.
    A labelled bank number covers only its digits, so the label stays readable."""
    original = (text or "")[:limit]
    return _united([_id_spans(original, *reading) for reading in _number_readings(original) if reading[0] != _LOST])


def _id_spans(original: str, text: str, dropped: list[int]) -> list[tuple[int, int, str]]:
    # a code nobody could read is replaced whole, as itself: SECRET keeps it letter for letter
    found = [(a, b, "SECRET") for a, b in _still_coded(text)]
    if not found and not _ID_CANDIDATE.search(text):
        return []
    text = _no_uuids(text)
    near = _near_digits(text)
    for m in _each(_TFN, text, near):
        if _tfn_found(text, m):
            found.append((m.start(), m.end(), "TFN"))
    for m in _each(_TFN8, text, near):
        if _tfn8_found(text, m):
            found.append((m.start(), m.end(), "TFN"))
    for m in _each(_TFN_LINES, text, near):
        if _tfn_lines_found(text, m):
            found.append((m.start(), m.end(), "TFN"))
    found += _odd_spans(text) + _sign_spans(text)
    for m in _each(_BSB_ACCOUNT, text, near):
        if _near_bank(text, m):
            found += [(m.start(1), m.end(1), "BSB"), (m.start(2), m.end(2), "ACCOUNT")]
    found += [(*m.span(1), "ACCOUNT") for m in _each(_SORT_ACCOUNT, text, near)]
    for m in _each(_IHI_ODD, text, near):
        if _ihi_found(text, m):
            found.append((m.start(), m.end(), "IHI"))
    for m in _each(_MEDICARE, text, near):
        if _medicare_found(text, m):
            found.append((m.start(), m.end(), "MEDICARE"))
    ibans = [m.span() for m in _each(_IBAN, text, near) if _iban_ok(m.group(0))]
    found += [(a, b, "IBAN") for a, b in ibans]
    for m in _each(_CARD, text, near):
        if _card_like(_digits(m.group(0))) and not any(a <= m.start() < b for a, b in ibans):
            a, b = m.span()
            while b > a and not text[b - 1].isdigit():  # the pattern may take a trailing space or dash
                b -= 1
            found.append((a, b, "CARD"))
    found += [(a, b, "CARD") for a, b in _cards(text) if not any(i <= a < j for i, j in ibans)]
    for m in _each(_NINO, text, near):
        if _labelled(text, m, _NINO_LABEL):
            found.append((m.start(), m.end(), "NINO"))
    for m in _each(_HKID, text, near):
        if _hkid_found(text, m):
            a, b = m.span()
            if "(" in m.group(0) and ")" not in m.group(0) and text[b:b + 1] == ")":
                b += 1
            found.append((a, b, "HKID"))
    codes = {"bsb": "BSB", "sort_code": "SORTCODE", "account_number": "ACCOUNT", "hk_account": "ACCOUNT", "fps": "FPS"}
    for name, rx in _BANK_LABELLED:
        for m in _each(rx, text, near) if name != "fps" else rx.finditer(text):  # (any number of blanks may stand in that one)
            if name in ("account_number", "hk_account") \
                    and not _BANK_CONTEXT.search(text, max(0, m.start() - 80), m.end() + 80):
                continue
            number = _TRAILING_NUMBER.search(m.group(0))
            if number:
                found.append((m.start() + number.start(), m.start() + number.end(), codes[name]))
    found.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    spans: list[tuple[int, int, str]] = []
    for span in found:  # keep the first and longest of overlapping finds
        if not spans or span[0] >= spans[-1][1]:
            spans.append(span)
    if dropped:
        spans = [in_original(original, dropped, a, b, code) for a, b, code in spans]
    return spans


_TRAILING_NUMBER = lazyre.compile(r"\d[\d \-./_|·•\\,、;:*~+()\t\r\n]*\d$")
_MASK_CODE = {"FPS": "fps", "TFN": "tfn", "IHI": "ihi", "MEDICARE": "medicare", "IBAN": "iban", "CARD": "card", "NINO": "nino", "HKID": "hkid",
              "BSB": "bsb", "SORTCODE": "sort_code", "ACCOUNT": "account_number"}


def _mask_hidden(text: str) -> str:
    """Identifiers that only show once invisible characters are dropped, full-width forms made plain or numbered characters read:
    masked in place, so the record keeps the rest of the text as it was written."""
    if not _odd(text) and not _may_be_coded(text) and not _SIGN.search(text):
        return text
    spans = personal_id_spans(text, len(text))
    for a, b, code in reversed(spans):
        text = text[:a] + f"[{_MASK_CODE.get(code, code.lower())}]" + text[b:]
    return text


def sentence(text: str) -> str:
    """The text with a full stop after it, unless it already ends a sentence (a quote can end in its own)."""
    t = text.rstrip()
    core = t.rstrip("\"'\u201d\u2019\u300d\u300f)")
    return t if core.endswith((".", "!", "?", "\u2026", "\u3002", "\uff01", "\uff1f")) else t + "."


# Numbers that follow these words are order, invoice, ticket or registration numbers, not phone numbers.
_ID_LABEL = lazyre.compile(r"(?i)(?:\b(?:order|orders|invoice|inv|ref|reference|ticket|case|po|sku|tracking|serial|batch|"
                       r"lot|item|product|quote|receipt|txn|transaction|booking|confirmation|abn|acn|crn|br|uen|isbn|"
                       r"ean|upc|part|model|policy|claim|job|issue|pr|build|version|ver)\b|訂單|单号|單號|發票|发票|"
                       r"編號|编号|商業登記|商业登记)\s*(?:no\.?|num\.?|number|id|#|號|号)?\s*[:#：]?\s*$")


def _phone_or_id(m: re.Match[str]) -> str:
    before = m.string[max(0, m.start() - 40):m.start()]
    return m.group(0) if _ID_LABEL.search(before) else "[phone]"


def _mask_coded(text: str, contacts: bool) -> str:
    """What ``mask`` hides in a text once the characters in it that are written as numbers are read: `865%3414088`, `me%40mail.com`."""
    for loose in (False, True):
        read, dropped = readable(text, loose)
        if read == text:
            continue
        spans = _hidden_spans(read, mask(read, contacts=contacts, limit=None, _codes=False)) or []
        for a, b, mark in reversed(spans):
            first, end, _ = in_original(text, dropped, a, b)
            if text[first:end] != read[a:b]:
                text = text[:first] + mark + text[end:]
    return text


def mask(text: str, *, pii: bool = True, limit: int | None = 400, contacts: bool = True, _codes: bool = True) -> str:
    """The text with credentials and personal data hidden. ``contacts=False`` keeps email addresses and phone
    numbers: the evidence of a finding has to show where something was being sent."""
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
    out = pasted.strip(out)
    escaped = "\\" in out and _ESCAPED.search(out) is not None
    if escaped:  # a mark after `\\n`, so that what follows starts a word
        out = _ESCAPED.sub(lambda m: m.group(0) + "\x1f", out)
    odd = _odd(out)
    coded = _may_be_coded(out) or odd and _may_be_coded(plain(out, loose=True)[0])
    if coded or odd:  # Wave E1: a key split by invisible characters, or behind `\\u000a`
        for a, b, _code in reversed(secret_spans(out, len(out))):
            if coded or _odd(out[a:b]):
                name = next((n for n, rx in SECRET_PATTERNS if rx.fullmatch(out, a, b)), "secret")
                out = out[:a] + f"[{name}]" + out[b:]
    for name, rx in SECRET_PATTERNS:
        out = rx.sub(f"[{name}]", out)
    for a, b in reversed(env_secret_spans(out, len(out))):
        out = out[:a] + "[env_secret]" + out[b:]

    def _card(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return "[card]" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)

    if pii:
        out = _mask_hidden(out)  # identifiers split by invisible characters or written full-width
        if coded and _codes and len(out) <= 20_000:
            out = _mask_coded(out, contacts)
        out = _IBAN_SUB(out)  # before cards: an IBAN's digits can pass the card check
        out = _IHI_SUB(out)  # before cards too: an IHI is 16 digits that pass the Luhn check
    out = _CARD.sub(_card, out)
    end = len(out)
    for a, b in reversed(_cards(out)):
        if b <= end:  # finds can overlap: the later one is taken
            out, end = out[:a] + "[card]" + out[b:], a
    if pii:
        out = _BSB_ACCOUNT.sub(lambda m: "[bsb] [account_number]" if _near_bank(out, m) else m.group(0), out)
        out = _SORT_ACCOUNT.sub("[sort_code] [account_number]", out)
        for name, rx in _BANK_LABELLED:
            out = rx.sub(f"[{name}]", out)
        out = _BSB_BARE.sub("[bsb] [account_number]", out)
        out = _mask_tfn8(out)
        for sub in _PII_VALIDATED:
            out = sub(out)
        for name, rx in PII_PATTERNS:
            if name != "hkid" and not contacts:
                continue
            out = rx.sub(_phone_or_id if name == "phone" else f"[{name}]", out)
    if escaped:
        out = out.replace("\x1f", "")
    if limit is not None and len(out) > limit:
        out = out[: limit - 1] + "…"
    return out


_MARK = lazyre.compile(r"\[[a-z][a-z_0-9]*\]")


def _hidden_spans(text: str, masked: str) -> list[tuple[int, int, str]] | None:
    """Where ``text`` has what ``masked`` shows as ``[tfn]`` or ``[card]``; None when the two can't be laid side by side."""
    spans, at, end = [], 0, 0
    marks = [m for m in _MARK.finditer(masked)]
    for n, m in enumerate(marks):
        kept = masked[end:m.start()]
        if not text.startswith(kept, at):
            return None
        at, end = at + len(kept), m.end()
        after = masked[end:marks[n + 1].start() if n + 1 < len(marks) else len(masked)]
        if n + 1 == len(marks):
            to = len(text) - len(after)
            to = to if to >= at and text.endswith(after) else -1
        else:
            to = at if not after else text.find(after, at)
        if to < at:
            return None
        spans.append((at, to, m.group(0)))
        at = to
    return spans if spans or text == masked else None


def mask_part(part: str, whole: str, *, contacts: bool = True, limit: int = 400, at: int = -1) -> str:
    """``mask`` for a piece of a longer text. A command is read piece by piece, cut at each ``;``, and so a number
    written ``865;414;088`` ends up in two: its first digits alone look like nothing, so they are found in the whole."""
    alone = mask(part, contacts=contacts, limit=limit)
    if at < 0:
        at = whole.find(part) if part and len(whole) <= 6000 else -1
    if at < 0 or part == whole:
        return alone
    masked = mask(whole, contacts=contacts, limit=None)
    if masked == whole:
        return alone
    spans = _hidden_spans(whole, masked)
    if spans is None:
        return alone if part in masked else mask(whole, contacts=contacts, limit=limit)
    out, here, to = "", at, at + len(part)
    for a, b, mark in spans:
        if b > at and a < to:
            out, here = out + whole[here:max(a, here)] + mark, min(max(b, here), to)
    return mask(out + whole[here:to], contacts=contacts, limit=limit)
