"""A support bot answering many customers with the same words must not look like one agent looping (M09)."""

import httpx
import pytest

from helpers import Upstream, running_app

pytestmark = pytest.mark.anyio

SYSTEM = "You are ShopCo's support assistant. Be brief and friendly."
REPLY = {"id": "c1", "object": "chat.completion", "model": "gpt-5-mini",
         "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant",
                      "content": "Thanks for asking! Your order is on its way and should arrive in 2-3 business days."}}],
         "usage": {"prompt_tokens": 60, "completion_tokens": 20, "total_tokens": 80}}


def _body(**extra):
    return {"model": "gpt-5-mini", "messages": [{"role": "system", "content": SYSTEM},
                                                {"role": "user", "content": "Where is my order?"}], **extra}


@pytest.mark.parametrize("how", ["user", "safety_identifier", "header"])
async def test_same_question_from_many_customers_is_not_a_loop(tmp_path, how):
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200, json=REPLY))) as (app, client):
        for i in range(30):
            body = _body(**({how: f"customer-{i}"} if how != "header" else {}))
            head = {"x-haltdog-agent": "Support bot"}
            if how == "header":
                head["x-conversation-id"] = f"chat-{i}"
            r = await client.post("/openai/v1/chat/completions", json=body, headers=head)
            assert r.status_code == 200, (i, r.text)
        await app.state.wd.drain()
        assert await app.state.wd.repo.list_signals() == []
        assert len(await app.state.wd.repo.list_sessions()) == 30
