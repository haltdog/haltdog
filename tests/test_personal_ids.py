"""X09 "Personal ID in prompt" (patches #12 and #19): a compliance guard for accounting, health and finance work.

Off by default. When on in Protect, a call that would send a tax file number, Medicare, card, IBAN,
HKID, UK NI number or labelled bank account is refused before it leaves, and so is a call that
cannot be checked (fail-closed). In Watch only it is recorded and the call goes through."""

import asyncio
import json

import httpx
import pytest

from haltdog.rules.mask import find_personal_ids
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


@pytest.mark.parametrize("text, kinds", [
    ("my TFN is 123456782", ["tax file number"]),
    ("tfn 123 456 782", ["tax file number"]),
    ("Medicare 2123 45670 1", ["Medicare number"]),
    ("card 4111 1111 1111 1111 exp 12/28", ["card number"]),
    ("id 4111111111111111", ["card number"]),
    ("IBAN GB82 WEST 1234 5698 7654 32", ["IBAN"]),
    ("NI number AB 12 34 56 C", ["UK National Insurance number"]),
    ("HKID A123456(3)", ["HKID number"]),
    ("BSB 062-000 account 12345678", ["bank account details"]),
    # lookalikes that must not stop a call
    ("order 123456782 shipped", []),  # passes the TFN check digit, but no label and not spaced like a TFN
    ("HKID A123456(4)", []),  # wrong check digit
    ("card 4111 1111 1111 1112", []),  # fails Luhn
    ("email a@b.com phone 0412 345 678 at 1734567890123", []),
    ("build 7f3a9c2e, 31 tests passed in 4.2 s", []),
])
def test_identifiers_need_a_valid_check_digit_or_a_label(text, kinds):
    assert find_personal_ids(text) == kinds


def _hdr(session):
    return {"x-api-key": "k", "x-haltdog-agent": "bookkeeper", "x-haltdog-session": session}


def _ask(text):
    return anthropic_body([{"role": "user", "content": text}])


async def _turn_on(client, mode="inherit"):
    r = await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": mode})
    assert r.status_code == 200


async def test_off_by_default_then_refused_before_sending_in_protect(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Lodged."}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        wd = app.state.wd
        r = await client.post("/anthropic/v1/messages", headers=_hdr("t-1"), json=_ask("Lodge for TFN 123 456 782"))
        assert r.status_code == 200 and len(up.requests) == 1  # off by default

        await _turn_on(client)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("t-2"), json=_ask("Lodge for TFN 123 456 782"))
        assert r.status_code == 403 and len(up.requests) == 1  # never reached the provider
        assert r.headers["x-haltdog-blocked"] == "personal_data" and r.headers["x-should-retry"] == "false"
        msg = r.json()["error"]["message"]
        assert "tax file number" in msg and "Nothing was sent" in msg and "123" not in msg

        # a tool result carrying a card number is new content too
        tool_turn = [{"role": "user", "content": "Find the customer"},
                     {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "crm", "input": {}}]},
                     {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                                                   "content": "Jo Citizen, card 4111 1111 1111 1111"}]}]
        r = await client.post("/anthropic/v1/messages", headers=_hdr("t-3"), json=anthropic_body(tool_turn))
        assert r.status_code == 403 and "card number" in r.json()["error"]["message"]

        r = await client.post("/anthropic/v1/messages", headers=_hdr("t-4"), json=_ask("Summarise the BAS rules"))
        assert r.status_code == 200 and len(up.requests) == 2  # ordinary work is untouched

        await wd.drain()
        detail = (await client.get("/api/v1/sessions/t-2")).json()
        assert [a["rule_id"] for a in detail["actions"] if a["kind"] == "reject"] == ["X09"]
        audit = (await client.get("/api/v1/audit/export", params={"format": "json"})).json()
        refused = [e for e in audit["entries"] if e["event"] == "refused"]
        # look in what was written about the call, not in the hashes and times (hex can hold "4111" by chance)
        assert len(refused) == 2 and all("123 456" not in json.dumps(e["detail"]) and "4111" not in json.dumps(e["detail"])
                                         for e in refused)
        x09 = [r for r in (await client.get("/api/v1/rules")).json() if r["rule_id"] == "X09"][0]
        assert x09["enabled"] and x09["fired_7d"] == 2


async def test_watch_only_records_and_lets_it_through(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Done."}])))
    async with running_app(tmp_path, up, mode="shadow") as (app, client):
        await _turn_on(client)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("w-1"),
                              json=_ask("Patient Medicare 2123 45670 1, book a review"))
        assert r.status_code == 200 and len(up.requests) == 1
        await app.state.wd.drain()
        sigs = (await client.get("/api/v1/sessions/w-1")).json()["signals"]
        assert [(s["rule_id"], s["disposition"]) for s in sigs] == [("X09", "shadow")]
        assert "Medicare number" in sigs[0]["summary"] and "45670" not in (sigs[0]["evidence"] or "")


async def test_a_call_that_cannot_be_checked_is_refused(tmp_path, monkeypatch):
    import haltdog.core as core

    def broken(text, limit=0):
        raise RuntimeError("scanner down")

    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await _turn_on(client)
        monkeypatch.setattr(core, "find_personal_ids", broken)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("f-1"), json=_ask("hello"))
        assert r.status_code == 403 and "could not check" in r.json()["error"]["message"]
        assert up.requests == []
        monkeypatch.undo()
        app.state.wd._ID_SCAN_LIMIT = 10
        r = await client.post("/anthropic/v1/messages", headers=_hdr("f-2"), json=_ask("a long message here"))
        assert r.status_code == 403 and "more new text than it can check" in r.json()["error"]["message"]
        app.state.wd._ID_SCAN_LIMIT = 5_000_000
        big = "Ledger line, nothing personal here. " * 5000 + "Client TFN 123 456 782."  # ~180 KB: off the loop
        r = await client.post("/anthropic/v1/messages", headers=_hdr("f-4"), json=_ask(big))
        assert r.status_code == 403 and "tax file number" in r.json()["error"]["message"]
        r = await client.post("/anthropic/v1/messages", headers=_hdr("f-3"), json=_ask("hello"))
        assert r.status_code == 200


async def test_still_refused_when_the_rest_of_the_gate_fails(tmp_path, monkeypatch):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await _turn_on(client)
        wd = app.state.wd

        async def broken_gate(ctx):
            raise RuntimeError("database down")
        monkeypatch.setattr(wd, "gate", broken_gate)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("g-1"), json=_ask("TFN 123 456 782 please"))
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "personal_data" and up.requests == []
        r = await client.post("/anthropic/v1/messages", headers=_hdr("g-2"), json=_ask("hello"))
        assert r.status_code == 200 and len(up.requests) == 1  # the rest stays fail-open


async def test_the_person_is_told_once_per_task(tmp_path):
    import json

    sent = []

    def tg(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, alert_handler=tg, telegram_bot_token="1:a", telegram_chat_id="42",
                           mode="enforce") as (app, client):
        await _turn_on(client)
        for _ in range(3):  # an agent that retries anyway
            r = await client.post("/anthropic/v1/messages", headers={**_hdr("a-1"), "x-haltdog-project": "tax-2026"},
                                  json=_ask("Lodge for TFN 123 456 782"))
            assert r.status_code == 403
        await app.state.wd.drain()
        for _ in range(50):
            if sent:
                break
            await asyncio.sleep(0.02)
        msgs = [m for m in sent if "personal data" in m.get("text", "")]
        assert len(msgs) == 1 and "reply_markup" not in msgs[0]
        text = msgs[0]["text"]
        assert "Refused a call that contained a tax file number" in text and "Project: <b>tax-2026</b>" in text
        assert "Nothing was sent" in text and "123" not in text


def test_scanning_only_around_numbers_finds_the_same_as_a_full_scan():
    import random

    from haltdog.rules.mask import _scan_ids

    rnd = random.Random(7)
    ids = ["TFN 123 456 782", "Medicare 2123 45670 1", "card 4111 1111 1111 1111", "IBAN GB82 WEST 1234 5698 7654 32",
           "NI number AB 12 34 56 C", "HKID A123456(3)", "BSB 062-000", "sort code 12-34-56", "bank: account 12345678",
           "order 123456782", "ABN 51 123 456 782", "account 12345678", "HP123456C", "NL91 ABNA 0417 1643 00"]
    filler = ["The quick brown fox", "def handler(event):", "return x + 1", "invoice total $1,250.00", "see line 42",
              "2026-12-23", "commit 7f3a9c2e", "Lorem ipsum dolor sit amet", "\n", "    ", "-", " 12 ", "34"]
    for _ in range(400):
        parts = [rnd.choice(ids) if rnd.random() < 0.02 else rnd.choice(filler) for _ in range(rnd.randint(1, 300))]
        text = rnd.choice([" ", "", "\n"]).join(parts)
        assert find_personal_ids(text) == _scan_ids(text), text[:300]


async def test_on_for_one_agent_only(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        wd = app.state.wd
        for agent in ("bookkeeper", "marketing-bot"):
            await wd.repo.upsert_actor(agent, agent)
        r = await client.put("/api/v1/agents/bookkeeper/config", json={"enabled_rules": ["X09"]})
        assert r.status_code == 200 and r.json()["config"] == {"enabled_rules": ["X09"]}
        tfn = _ask("Lodge for TFN 123 456 782")
        r = await client.post("/anthropic/v1/messages", headers=_hdr("o-1"), json=tfn)
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "personal_data"
        other = {**_hdr("o-2"), "x-haltdog-agent": "marketing-bot"}
        assert (await client.post("/anthropic/v1/messages", headers=other, json=tfn)).status_code == 200
        agents = {a["id"]: a["effective"]["opt_in_rules_on"] for a in (await client.get("/api/v1/agents")).json()}
        assert agents["bookkeeper"] == ["X09"] and agents["marketing-bot"] == []
        # only opt-in rules can be turned on per agent, and only real rules turned off
        assert (await client.put("/api/v1/agents/bookkeeper/config", json={"enabled_rules": ["X01"]})).status_code == 400
        assert (await client.put("/api/v1/agents/bookkeeper/config", json={"disabled_rules": ["NOPE"]})).status_code == 400
        # turning a rule off for the agent still wins
        r = await client.put("/api/v1/agents/bookkeeper/config", json={"enabled_rules": ["X09"], "disabled_rules": ["X09"]})
        assert r.status_code == 200
        assert (await client.post("/anthropic/v1/messages", headers=_hdr("o-3"), json=tfn)).status_code == 200


async def test_still_refused_when_the_call_could_not_even_be_read(tmp_path, monkeypatch):
    """D3-P0-02: the gate failed before it knew the call (no call context): the request is still checked."""
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await _turn_on(client)
        wd = app.state.wd

        def broken_prepare(*a, **k):
            raise RuntimeError("could not read the call")
        monkeypatch.setattr(wd, "prepare", broken_prepare)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("p-1"), json=_ask("TFN 123 456 782 please"))
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "personal_data" and up.requests == []
        r = await client.post("/anthropic/v1/messages", headers=_hdr("p-2"), json=_ask("hello"))
        assert r.status_code == 200 and len(up.requests) == 1  # the rest stays fail-open

        def broken_guard(actor_id):
            raise RuntimeError("settings unreadable")
        monkeypatch.setattr(wd, "guardrails_for", broken_guard)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("p-3"), json=_ask("hello"))
        assert r.status_code == 503 and len(up.requests) == 1  # cannot tell whether X09 is on: nothing is sent


async def test_nothing_changes_when_the_guard_is_off_and_the_call_could_not_be_read(tmp_path, monkeypatch):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        def broken_prepare(*a, **k):
            raise RuntimeError("could not read the call")
        monkeypatch.setattr(app.state.wd, "prepare", broken_prepare)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("q-1"), json=_ask("TFN 123 456 782 please"))
        assert r.status_code == 200  # X09 is off: fail-open as before
