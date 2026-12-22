"""Key kinds beyond the big three: GitLab, Hugging Face, npm and PyPI tokens. Built from pieces so no scanner
mistakes them for real ones."""

from haltdog.rules.mask import find_secrets, mask


def test_gitlab_hugging_face_npm_and_pypi_tokens_are_masked():
    tokens = {"gitlab_token": "gl" + "pat-" + "x1Y2z3A4b5C6d7E8f9G0", "huggingface_token": "h" + "f_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgH",
              "npm_token": "np" + "m_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
              "pypi_token": "py" + "pi-AgEIcHlwaS5vcmc" + "CJGQ2YjE3ZTYxLTk4ZDAtNDE2Ny1hZTQ2LWU3NWQ0ZGY5MjE0ZQACKlsz"}
    for name, token in tokens.items():
        text = f"token={token} done"
        assert mask(text) == f"token=[{name}] done"
        assert find_secrets(text) == [name]
    assert find_secrets("hf_tokenizer npm_config_cache pypi-simple glpat-short") == []
