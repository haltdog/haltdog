"""A year beside an Australian number does not hide it, and a date near "Medicare" is no Medicare number (AUD-47)."""

import datetime as dt

import pytest

from haltdog.rules.mask import find_personal_ids, mask, personal_id_spans

TFN = ["TFN 2024 123 456 782", "2024 123 456 782 TFN", "TFN 2024-123.456.782", "TFN 2024.123.456.782", "TFN 123.456.782/2024", "TFN: 2024/25 123-456-782", "TFN 2024_123_456_782",
       "2024/123456782 TFN", "TFN 2023-24: 123 456 782", "FY2024 TFN 123.456.782"]
MEDICARE = ["Medicare 2024 2123 45670 1", "Medicare 2024-2123 45670 1", "Medicare 2024.2123.45670.1", "Medicare 2024: 2123/45670/1", "Medicare 2123.45670.1 2027"]


@pytest.mark.parametrize("text, kind, tag", [(t, "tax file number", "[tfn]") for t in TFN] + [(t, "Medicare number", "[medicare]") for t in MEDICARE])
def test_a_year_beside_the_number(text, kind, tag):
    assert find_personal_ids(text) == [kind]
    assert tag in mask(text) and "202" in mask(text)
    (a, b, _code), = personal_id_spans(text)
    assert "".join(c for c in text[a:b] if c.isdigit()) in ("123456782", "2123456701")


def test_a_company_number_is_still_no_tax_file_number():
    assert find_personal_ids("ABN 51 824 753 556") == find_personal_ids("TFN or 51 824 753 556") == find_personal_ids("ACN 123 456 782") == []


@pytest.mark.parametrize("form", ["%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M", "%Y%m%d %H:%M", "%d.%m.%Y %H:%M", "%Y-%m-%dT%H:%M:%S", "%m/%d/%Y %I:%M", "%d-%m-%y %H:%M:%S", "%d %m %Y %H:%M"])
def test_dates_are_no_numbers(form):
    day = dt.datetime(2020, 1, 1, 0, 3)
    for n in range(400):
        d, e = day + n * dt.timedelta(days=5, hours=7, minutes=13), day + n * dt.timedelta(days=5, hours=9)
        for text in (f"Medicare claim {d:{form}}", f"Medicare {d:{form}} - {e:{form}}", f"{d:{form}} Medicare", f"tax file {d:{form}}"):
            assert not {"Medicare number", "tax file number"} & set(find_personal_ids(text)), text
