"""The licence gate (scripts/check_licenses.py) reads exact SPDX ids (D4B1-P1-11)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("check_licenses",
                                               Path(__file__).parent.parent / "scripts" / "check_licenses.py")
cl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cl)  # type: ignore[union-attr]


@pytest.mark.parametrize("lic", [
    "MIT", "BSD-3-Clause", "Apache-2.0", "MIT AND PSF-2.0", "Apache-2.0 OR BSD-2-Clause", "(MIT OR Apache-2.0) AND ISC",
    "MIT License", "BSD License", "License :: OSI Approved :: BSD License", "MIT License; Apache Software License",
    "Apache-2.0 WITH LLVM-exception", "mit",
])
def test_permissive_licences_pass(lic):
    assert cl.allowed("somepkg", lic), lic


# the four kinds of slip the old substring check let through
@pytest.mark.parametrize("lic", ["UNLICENSED", "Proprietary; UNLICENSED"])
def test_unlicensed_is_not_the_unlicense(lic):
    assert not cl.allowed("somepkg", lic)


@pytest.mark.parametrize("lic", ["BSD-like, limited commercial use", "MIT (Limited)", "Apache-2.0-Limited"])
def test_limited_variants_of_a_permissive_name_fail(lic):
    assert not cl.allowed("somepkg", lic)


@pytest.mark.parametrize("lic", ["MIT, use permitted only with written consent", "Permitted Use License (MIT-style)",
                                 "Apache-Permitted"])
def test_permitted_use_texts_fail(lic):
    assert not cl.allowed("somepkg", lic)


@pytest.mark.parametrize("lic", ["Other/Proprietary License", "Misc / see LICENSE", "License :: Other/Proprietary License",
                                 "UNKNOWN", "", "MIT AND", "(MIT", "MIT AND LicenseRef-Proprietary",
                                 "MIT AND GPL-3.0-only", "Apache-2.0 WITH Commons-Clause"])
def test_misc_unknown_and_broken_expressions_fail(lic):
    assert not cl.allowed("somepkg", lic)


def test_the_one_exception_still_holds():
    assert cl.allowed("certifi", "Mozilla Public License 2.0 (MPL 2.0)")
    assert not cl.allowed("otherpkg", "MPL-2.0")


def test_an_sbom_with_one_bad_component_fails(tmp_path, monkeypatch, capsys):
    bom = {"components": [{"name": "fine", "version": "1", "licenses": [{"license": {"id": "MIT"}}]},
                          {"name": "closed", "version": "2", "licenses": [{"license": {"name": "UNLICENSED"}}]}]}
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(bom))
    monkeypatch.setattr("sys.argv", ["check_licenses.py", "--sbom", str(path)])
    assert cl.main() == 1
    assert "closed 2: UNLICENSED" in capsys.readouterr().err
