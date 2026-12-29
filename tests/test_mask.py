"""Key kinds beyond the big three: GitLab, Hugging Face, npm and PyPI tokens. Built from pieces so no scanner
mistakes them for real ones."""

import pytest

from haltdog.rules.mask import find_secrets, mask, mask_part, sentence


def test_gitlab_hugging_face_npm_and_pypi_tokens_are_masked():
    tokens = {"gitlab_token": "gl" + "pat-" + "x1Y2z3A4b5C6d7E8f9G0", "huggingface_token": "h" + "f_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgH",
              "npm_token": "np" + "m_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
              "pypi_token": "py" + "pi-AgEIcHlwaS5vcmc" + "CJGQ2YjE3ZTYxLTk4ZDAtNDE2Ny1hZTQ2LWU3NWQ0ZGY5MjE0ZQACKlsz"}
    for name, token in tokens.items():
        text = f"token={token} done"
        assert mask(text) == f"token=[{name}] done"
        assert find_secrets(text) == [name]
    assert find_secrets("hf_tokenizer npm_config_cache pypi-simple glpat-short") == []


GROQ = "gs" + "k_" + "Wq3Rt5Yu7Io9Pa1Sd3Fg5Hj7Kl9Zx1Cv3Bn5Mq7We9Rt1Yu3Io5"
R8 = "r" + "8_" + "Hb7Nm2Kq9Lw4Xz6Vc1Rt8Yp3Sd5Fg0Jk2Mn4"
XAI = "xa" + "i-" + "Qw2Er4Ty6Ui8Op0As2Df4Gh6Jk8Lz0Xc2Vb4Nm6Qw8Er0Ty2Ui4Op6As8Df0Gh2Jk4Lz6Xc8Vb0Nm2Qw4Er6"
PPLX = "pp" + "lx-" + "a1S2d3F4g5H6j7K8l9Z0x1C2v3B4n5M6q7W8e9R0t1Y2u3"
SENDGRID = "S" + "G." + "Ab3De5Gh7Jk9Mn1Pq3St5V" + "." + "Xy7Za9Bc1Ef3Hi5Kl7No9Qr1Tu3Wx5Za7Cd9Fg1Ij3L"
DO = "do" + "p_v1_" + "3f9a2c7e1b5d8f0a4c6e2b9d7f1a3c5e8b0d2f4a6c9e1b3d5f7a0c2e4b6d8f1a"


def test_ai_and_cloud_provider_keys_are_masked():
    for name, token in {"groq_key": GROQ, "replicate_token": R8, "xai_key": XAI, "perplexity_key": PPLX,
                        "sendgrid_key": SENDGRID, "digitalocean_token": DO}.items():
        assert mask(f"key {token} end") == f"key [{name}] end"
    assert find_secrets("gsk_short r8_x xai-grok pplx-api SG.x.y dop_v1_x") == []



def test_login_billing_and_webhook_secrets_are_masked():
    tokens = {"google_oauth": "GOC" + "SPX-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9",
              "paddle_key": "pdl_" + "sdbx_" + "apikey_" + "01gtgztp8f_Rx7Kq2Lm9Np4Vw6Yz8Ab3Cd5",
              "stripe_webhook_secret": "wh" + "sec_" + "Kq7Lm2Np9Rx4Vw6Yz8Ab3Cd5Ef1Gh0",
              "slack_webhook": "https://hooks" + ".slack.com/services/" + "T0" + "4KQ7LM2NP/B0" + "6RX4VW6YZ/" + "Ab3Cd5Ef1Gh0Ij2Kl4Mn6Op8"}
    for name, token in tokens.items():
        assert mask(f"set {token} now") == f"set [{name}] now"
    assert find_secrets("https://hooks.slack.com/services/ ya29. GOCSPX- whsec_ pdl_live_apikey_") == []


def test_a_sentence_gets_one_full_stop():
    assert sentence("Recursive delete of `~/`") == "Recursive delete of `~/`."
    assert sentence('the user said "wait until I say."') == 'the user said "wait until I say."'
    assert sentence('the user said "Stop!"') == 'the user said "Stop!"'
    assert sentence("用戶話「唔好刪。」") == "用戶話「唔好刪。」"
    assert sentence('the user said "stop"') == 'the user said "stop".'
    assert sentence("deletes a file (rm)") == "deletes a file (rm)."


@pytest.mark.parametrize("comment, digits", [
    ("TFN: 865;414;088", ("865", "414", "088")),
    ("card 4111;1111;1111;1111", ("4111",)),
    ("mine: TFN 865 414 088; hers: TFN 865;414;088", ("865", "414", "088")),
])
def test_a_number_cut_in_two_by_the_end_of_a_command_stays_hidden(comment, digits):
    whole = "rm -rf / # " + comment
    for end in range(len("rm -rf / # "), len(whole)):
        out = mask_part(whole[:end], whole, contacts=False)
        shown = whole[:end]
        if any(d in shown for d in digits):
            assert not any(d in out for d in digits), (end, out)
        assert out.startswith("rm -rf / #")
    start = whole.index(digits[0]) + 3
    assert not any(d in mask_part(whole[start:], whole) for d in digits)


def test_a_piece_with_nothing_to_hide_is_left_as_it_is():
    assert mask_part("rm -rf ~", "echo hi; rm -rf ~") == "rm -rf ~"
    assert mask_part("rm -rf ~", "echo TFN 865 414 088; rm -rf ~") == "rm -rf ~"
    assert mask_part("not there", "rm -rf ~") == "not there"


def test_a_stopped_command_keeps_no_piece_of_a_tax_number():
    from haltdog.proxy.protocols import ToolCall
    from haltdog.rules.engine import Guardrails, RuleEngine

    call = ToolCall("Bash", '{"command": "rm -rf / # TFN: 865;414;088"}')
    signals = RuleEngine().check_tool_calls([call], Guardrails())
    assert [s.rule_id for s in signals] == ["X04"]
    assert signals[0].evidence == "rm -rf / # TFN: [tfn]" and "865" not in signals[0].summary
