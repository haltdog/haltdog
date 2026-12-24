"""Intel report 2 (2026-12-25): runaway-agent cases turned into checks."""

from __future__ import annotations

import pytest

from haltdog.rules import danger


# ---------------------------------------------------------------------------------------------- P0-1
@pytest.mark.parametrize("command", [
    "python -c \"import openai; c=openai.OpenAI(base_url='https://api.openai.com/v1'); "
    "[c.chat.completions.create(model='gpt-5', messages=m) for _ in range(1000)]\"",
    "curl https://api.anthropic.com/v1/messages -H \"x-api-key: $ANTHROPIC_API_KEY\" -d @req.json",
    "while true; do curl -s https://api.openai.com/v1/chat/completions -d @p.json; done",
    "python - <<'PY'\nimport requests\nrequests.post('https://generativelanguage.googleapis.com/v1beta/models/"
    "gemini-2.5-flash:generateContent', json=b)\nPY",
    "node -e \"fetch('https://api.openai.com/v1/responses', {method: 'POST', body})\"",
    "http POST https://api.openai.com/v1/responses model=gpt-5",
    "Invoke-RestMethod -Uri https://api.openai.com/v1/chat/completions -Method Post -Body $b",
])
def test_p01_a_model_called_straight_from_the_shell_goes_around_haltdog(command):
    found = danger.check_tool_call("Bash", {"command": command})
    assert any(f.rule_id == "X10" and "straight" in f.summary for f in found), found


@pytest.mark.parametrize("command", [
    "curl -s https://api.openai.com/v1/models -H \"Authorization: Bearer $OPENAI_API_KEY\"",  # listing models
    "grep -rn 'https://api.openai.com/v1/chat/completions' src/",
    "rg 'https://api.openai.com/v1/responses' docs | head",
    "echo https://api.anthropic.com/v1/messages",
    "curl -s http://127.0.0.1:8787/openai/v1/chat/completions -d @p.json",  # through Haltdog
    "python -c \"import anthropic; anthropic.Anthropic().messages.create(model='x', max_tokens=5, messages=[])\"",
])
def test_p01_mentions_and_calls_through_haltdog_stay_quiet(command):
    assert not any(f.rule_id == "X10" for f in danger.check_tool_call("Bash", {"command": command}))
