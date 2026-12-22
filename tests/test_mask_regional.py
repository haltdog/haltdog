"""Australian, Hong Kong and UK personal data is masked before anything is stored."""

from haltdog.rules.mask import _iban_ok, _medicare_ok, _tfn_ok, mask


def test_check_digits():
    assert _tfn_ok("123456782") and not _tfn_ok("123456789") and not _tfn_ok("000000000")
    assert _medicare_ok("2123456701") and not _medicare_ok("2123456711") and not _medicare_ok("7123456701")
    assert _iban_ok("GB82 WEST 1234 5698 7654 32") and _iban_ok("DE89370400440532013000")
    assert not _iban_ok("GB82 WEST 1234 5698 7654 33")


def test_regional_identifiers_are_masked():
    text = ("Client TFN 123 456 782, Medicare 2123 45670 1, pay to IBAN GB82 WEST 1234 5698 7654 32 "
            "or BSB 062-000 account number 12345678; UK NINO AB 12 34 56 C, sort code 20-00-00.")
    out = mask(text, limit=None)
    for leaked in ("456 782", "45670", "WEST 1234", "062-000", "12345678", "AB 12 34 56 C", "20-00-00"):
        assert leaked not in out, leaked
    for label in ("[tfn]", "[medicare]", "[iban]", "[bsb]", "[account_number]", "[nino]", "[sort_code]"):
        assert label in out, label


def test_ordinary_numbers_survive():
    text = "Order 4521 shipped; build 4.2.1 took 1234 ms; port 8787; invoice INV-2026-0042; 3 failed, 41 passed."
    assert mask(text, limit=None) == text


def test_hong_kong_id_and_phone():
    out = mask("HKID A123456(3), call +852 2123 4567", limit=None)
    assert "A123456" not in out and "2123 4567" not in out


def test_tool_arguments_keep_numbers_without_pii_flag():
    assert mask("TFN 123 456 782", pii=False, limit=None) == "TFN 123 456 782"
