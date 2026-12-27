"""The limits per task stop what runs on with nobody looking, so they start again when a person did look: they pressed
Resume, or typed to their coding agent. A task over its limit used to be stopped again by the first call after Resume."""

from __future__ import annotations

import pytest
from helpers import running_app
from test_subagents import _model, _run, _signals

pytestmark = pytest.mark.anyio

NEW_FILE = _model(lambda t, _b: ("Read", {"file_path": f"/w/{t}.py"}))


def _typed(text: str) -> dict:
    return {"role": "user", "content": [
        {"type": "text", "text": "<system-reminder>\nThe date has changed.\n</system-reminder>"},
        {"type": "text", "text": text}]}


async def test_resume_gives_a_task_at_its_limit_that_much_again(tmp_path):
    async with running_app(tmp_path, NEW_FILE, max_steps_per_session=12) as (app, client):
        talk = [{"role": "user", "content": "Go through all the files"}]
        turns, why = await _run(client, "", turns=40, first=talk)
        assert turns == 12 and "Task reached 12 model calls (cap 12)" in why
        await app.state.wd.resume_session("sess-1", "test")
        turns, why = await _run(client, "", turns=40, first=talk)
        assert turns == 12 and "12 model calls since a person last looked" in why


async def test_resume_also_lets_go_of_tokens_and_a_burst_of_spending(tmp_path):
    async with running_app(tmp_path, NEW_FILE) as (app, client):
        talk = [{"role": "user", "content": "Go through all the files"}]
        assert (await _run(client, "", turns=6, first=talk))[1] == ""
        await app.state.wd.drain()
        st = app.state.wd.engine.sessions["sess-1"]
        st.total_tokens, now = 60_000_000, st.spend[-1][0]
        st.spend.extend([(now, 9.0)] * 3)  # US$27 within a few seconds
        turns, why = await _run(client, "", turns=6, first=talk)
        assert turns <= 1 and why
        assert {"B07", "B02"} <= set(await _signals(app))
        await app.state.wd.resume_session("sess-1", "test")
        assert (await _run(client, "", turns=8, first=talk)) == (8, "")


async def test_typing_to_a_coding_agent_starts_the_count_again(tmp_path, monkeypatch):
    monkeypatch.setattr("haltdog.rules.engine._TYPING_GAP_S", 0.0)  # the messages here follow each other at once
    async with running_app(tmp_path, _model(lambda t, _b: ("Read", {"file_path": f"/w/{t}.py"}) if t % 9 != 8 else None),
                           max_steps_per_session=12) as (app, client):
        talk = [_typed("Look at the first part")]
        for part in ("second", "third", "fourth"):
            assert (await _run(client, "", turns=20, first=talk)) == (9, "")
            talk.append(_typed(f"Now the {part} part"))
        assert await _signals(app) == [] and app.state.wd.engine.sessions["sess-1"].steps == 27


@pytest.mark.parametrize("who, head, text", [
    ("a reminder Claude Code adds", {}, None),
    ("a summary after a compaction", {}, "This session is being continued from a previous conversation that ran out of "
                                         "context. The summary below covers it."),
    ("a background task that ended", {}, "<task-notification>\n<task-id>b1</task-id>\n<status>completed</status>\n"
                                         "</task-notification>"),
    ("a hook that says go on", {}, "Stop hook feedback:\nThe list is not finished; go on."),
    ("a program running it", {"user-agent": "claude-cli/2.1.358 (external, sdk-cli)"}, "Now the next part"),
    ("a main agent's words to its subagent", {"x-claude-code-agent-id": "a1"}, "Now the next part"),
    ("the visitor of a chat bot", {"user-agent": "Anthropic/Python 0.80.0", "x-claude-code-session-id": "",
                                   "x-session-id": "sess-1"}, "And what about my other order?"),
])
async def test_only_a_person_at_a_coding_agent_starts_it_again(tmp_path, who, head, text):
    async with running_app(tmp_path, _model(lambda t, _b: ("Read", {"file_path": f"/w/{t}.py"}) if t % 9 != 8 else None),
                           max_steps_per_session=12) as (app, client):
        talk = [_typed("Look at the first part")]
        why = ""
        for _part in range(3):
            _n, why = await _run(client, "", turns=20, first=talk, head=head)
            if why:
                break
            talk.append(_typed(text) if text else {"role": "user", "content": [_typed("")["content"][0]]})
        assert "Task reached 12 model calls" in why, who
