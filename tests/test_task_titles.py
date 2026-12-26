"""A task is named after what the person typed, not after the notes an agent puts before it."""

from __future__ import annotations

import httpx
import pytest
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio
NOTE = ("<system-reminder>\nAs you answer the user's questions, you can use the following context:\n# currentDate\n"
        "Today's date is 2026-12-26.\n</system-reminder>")


@pytest.mark.parametrize(("content", "title"), [
    ([{"type": "text", "text": NOTE}, {"type": "text", "text": "你好，用一句話介紹自己"}], "你好，用一句話介紹自己"),
    (f"{NOTE}\n\nFix the login page\nand run the tests", "Fix the login page and run the tests"),
    ("Write about the <system-reminder> tag", "Write about the <system-reminder> tag"),
    ("Mail jane.doe@example.com", "Mail [email]"),
    (NOTE, None),
])
async def test_a_task_is_named_after_what_was_typed(tmp_path, content, title):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up) as (app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": content}]))
        assert r.status_code == 200
        await app.state.wd.drain()
        rows = (await client.get("/api/v1/sessions")).json()
        assert [s["title"] for s in rows] == [title]
