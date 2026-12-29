"""Round 7 of the code audit: a pause that a new name, a failure or a trailing slash got around, and numbers that came
back in another spelling."""

import itertools

import httpx
import pytest

from haltdog.rules.mask import find_personal_ids, mask
from haltdog.rules.pseudonym import Pseudonyms
from helpers import Upstream, anthropic_body, anthropic_json, running_app

SYSTEM = "You are the accounts assistant for a small bookkeeping firm in Sydney."
OTHER = "You review the translations of a travel guide and correct their spelling."
FIRST = "Reconcile the December bank feed against the ledger and list anything that does not match."


def ok():
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))


async def claude(client, agent, first=FIRST, system=None, **headers):
    body = anthropic_body([{"role": "user", "content": first}], **({"system": system} if system else {}))
    return await client.post("/anthropic/v1/messages", json=body,
                             headers={"x-api-key": "k", "x-haltdog-agent": agent, **headers})


async def gpt(client, agent, first=FIRST, system=None, **headers):
    msgs = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": first}]
    return await client.post("/openai/v1/chat/completions", json={"model": "gpt-4o", "messages": msgs},
                             headers={"authorization": "Bearer k", "x-haltdog-agent": agent, **headers})


def refused(r, code="renamed_while_paused"):
    return r.status_code == 403 and r.headers.get("x-haltdog-blocked") == code


# ------------------------------------------------------------------ AUD-50: another name, the same conversation
@pytest.mark.anyio
@pytest.mark.parametrize("call", [claude, gpt])
@pytest.mark.parametrize("system", [None, ".", "You are a helpful assistant."])
async def test_an_older_name_without_the_system_prompt_is_no_way_out(tmp_path, call, system):
    async with running_app(tmp_path, ok(), mode="enforce") as (app, client):
        await claude(client, "old-hand", first="hello")
        assert (await claude(client, "bookkeeper", system=SYSTEM)).status_code == 200
        await app.state.wd.pause_actor("bookkeeper", "dashboard", "spent too fast")
        assert refused(await call(client, "old-hand", system=system))
        assert refused(await call(client, "brand-new", system=system))
        assert refused(await call(client, "old-hand", system=SYSTEM))


@pytest.mark.anyio
@pytest.mark.parametrize("call", [claude, gpt])
async def test_a_word_of_system_prompt_added_to_a_conversation_that_had_none(tmp_path, call):
    async with running_app(tmp_path, ok(), mode="enforce") as (app, client):
        assert (await claude(client, "bookkeeper")).status_code == 200
        await app.state.wd.pause_actor("bookkeeper", "dashboard", "stop")
        assert refused(await call(client, "helper-2", system="."))


@pytest.mark.anyio
@pytest.mark.parametrize("call", [claude, gpt])
async def test_a_paused_support_bot_does_not_go_on_as_another_agent(tmp_path, call):
    async with running_app(tmp_path, ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        for bot in ("support-bot", "support-night"):
            await wd.update_actor_config(bot, {"customer_reply": "Temporarily unavailable."})
        assert (await gpt(client, "support-bot", system=SYSTEM, **{"x-haltdog-user": "anna"})).status_code == 200
        await wd.pause_actor("support-bot", "dashboard", "stop")
        assert refused(await call(client, "support-bot-2", system=SYSTEM))
        assert (await call(client, "support-night", system=SYSTEM, **{"x-haltdog-user": "bert"})).headers.get(
            "x-haltdog-blocked") == "renamed_while_paused"


@pytest.mark.anyio
async def test_the_second_agent_to_send_the_words_is_known_too(tmp_path):
    async with running_app(tmp_path, ok(), mode="enforce") as (app, client):
        assert (await claude(client, "worker-1", system=SYSTEM)).status_code == 200
        await claude(client, "worker-2", first="hello")
        assert (await claude(client, "worker-2", system=SYSTEM)).status_code in (200, 403)
        await app.state.wd.pause_actor("worker-2", "dashboard", "stop")
        assert refused(await claude(client, "worker-3", system=SYSTEM))
        assert (await claude(client, "worker-1", system=SYSTEM)).status_code == 200  # it was its own work all along


@pytest.mark.anyio
async def test_other_agents_are_left_alone(tmp_path):
    async with running_app(tmp_path, ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        await wd.update_actor_config("support-bot", {"customer_reply": "Temporarily unavailable."})
        assert (await claude(client, "bookkeeper", system=SYSTEM)).status_code == 200
        assert (await claude(client, "support-bot", first="Where is my parcel? It should have been here on Monday.",
                             system=OTHER, **{"x-haltdog-user": "anna"})).status_code == 200
        await wd.pause_actor("bookkeeper", "dashboard", "stop")
        assert (await claude(client, "translator", system=OTHER)).status_code == 200  # the same question, its own prompt
        assert (await claude(client, "translator", first="hello")).status_code == 200
        for who in ("anna", "bert"):
            assert (await claude(client, "support-bot", first="Where is my parcel? It should have been here on Monday.",
                                 system=OTHER, **{"x-haltdog-user": who})).status_code == 200
        await wd.resume_actor("bookkeeper", "dashboard")
        assert (await claude(client, "bookkeeper", system=SYSTEM)).status_code == 200


# ------------------------------------------------------------------ AUD-51: a number comes back in another spelling
SPLITS = ["", "-", " ", ".", "/", " / ", "*", ";", "|", ":", "、", "。", "・", "\n", ", ", "，", "_", "'", "+", "\\", "  -  "]
NUMBERS = [("TFN: ", ("123", "456", "782"), "TFN"), ("Medicare: ", ("2123", "45670", "1"), "MEDICARE"),
           ("card ", ("4111", "1111", "1111", "1111"), "CARD")]


@pytest.mark.parametrize("label, groups, code", NUMBERS)
def test_a_replaced_number_is_known_in_every_spelling(label, groups, code):
    for first, then in itertools.product(SPLITS, SPLITS):
        table = Pseudonyms()
        assert f"[{code}_1]" in table.replace_text(label + first.join(groups)), first
        again = table.replace_text('{"v": "%s"}' % then.join(groups))
        assert again == '{"v": "[%s_1]"}' % code, (first, then)


def test_a_list_of_numbers_is_not_a_known_number():
    table = Pseudonyms()
    table.placeholder("12345678", "ACCOUNT")
    for text in ('["1", "2", "3", "4", "5", "6", "7", "8"]', "[[1, 2, 3, 4], [5, 6, 7, 8]]", "112345678", "123456789"):
        assert table.replace_text(text) == text


@pytest.mark.parametrize("text", ["稅號：123、456、782", "TFN: 123。456。782", "Medicare: 2123\n45670\n1",
                                  "卡號：4532、0151、1283、0366", "BSB: 062  -  000", "BSB: 062,000"])
def test_more_ways_to_split_a_number(text):
    assert find_personal_ids(text) and "[" in mask(text)


# ------------------------------------------------------------------ AUD-52: a pause holds when the check itself fails
def broken(*_a, **_kw):
    raise RuntimeError("the check fails")


@pytest.mark.anyio
@pytest.mark.parametrize("call", [claude, gpt])
async def test_one_paused_agent_stays_paused_when_the_check_fails(tmp_path, call, monkeypatch):
    up = ok()
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        wd = app.state.wd
        wd.settings.fail_open = True
        assert (await call(client, "bookkeeper", system=SYSTEM)).status_code == 200
        assert (await call(client, "from-laptop", first="hello", **{"x-haltdog-machine": "laptop"})).status_code == 200
        await wd.pause_actor("paused-bot", "dashboard", "stopped by its owner")
        await wd.pause_actor("bookkeeper", "dashboard", "stopped by its owner")
        await wd.pause_project("paused-proj", "dashboard", "stopped")
        await wd.pause_session("task-7", "dashboard", "stopped")
        await wd.set_machine("laptop", "dashboard", status="blocked")
        sent = len(up.requests)
        monkeypatch.setattr(wd, "prepare", broken)
        assert refused(await call(client, "paused-bot"), "agent_paused")
        assert refused(await call(client, "other", **{"x-haltdog-project": "paused-proj"}), "project_paused")
        assert refused(await call(client, "other", **{"x-haltdog-session": "task-7"}), "task_paused")
        assert refused(await call(client, "other", **{"x-haltdog-machine": "laptop"}), "machine_blocked")
        assert refused(await call(client, "bookkeeper-2", system=SYSTEM))
        assert len(up.requests) == sent
        assert (await call(client, "other", first="hello")).status_code == 200  # nobody stopped this one


@pytest.mark.anyio
async def test_the_names_that_may_call_hold_when_the_check_fails(tmp_path, monkeypatch):
    up = ok()
    async with running_app(tmp_path, up, mode="enforce", allowed_agents=["Bookkeeper"]) as (app, client):
        app.state.wd.settings.fail_open = True
        monkeypatch.setattr(app.state.wd, "prepare", broken)
        assert refused(await claude(client, "stranger"), "unknown_agent")
        assert (await claude(client, "Bookkeeper")).status_code == 200


@pytest.mark.anyio
async def test_a_paid_call_that_is_no_chat_waits_too_when_its_check_fails(tmp_path, monkeypatch):
    up = ok()
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        wd = app.state.wd
        wd.settings.fail_open = True
        await wd.pause_actor("paused-bot", "dashboard", "stop")

        async def fails(ctx):
            raise RuntimeError("the check fails")
        monkeypatch.setattr(wd, "gate_other", fails)
        r = await client.post("/openai/v1/embeddings", json={"model": "m", "input": "x"},
                              headers={"authorization": "Bearer k", "x-haltdog-agent": "paused-bot"})
        assert refused(r, "agent_paused") and not up.requests


@pytest.mark.anyio
async def test_when_not_even_the_name_can_be_read_a_pause_wins(tmp_path, monkeypatch):
    up = ok()
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        wd = app.state.wd
        wd.settings.fail_open = True
        monkeypatch.setattr(wd, "prepare", broken)
        monkeypatch.setattr(wd, "known_by_name", broken)
        assert (await claude(client, "any")).status_code == 200  # nothing is paused: failing open as chosen
        await wd.pause_actor("someone", "dashboard", "stop")
        assert (await claude(client, "any")).status_code == 503 and len(up.requests) == 1


@pytest.mark.anyio
async def test_the_answer_is_still_read_when_the_check_fails(tmp_path, monkeypatch):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json(
        [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "rm -rf ~/"}}], stop="tool_use")))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        app.state.wd.settings.fail_open = True
        monkeypatch.setattr(app.state.wd, "prepare", broken)
        r = await claude(client, "bookkeeper", system=SYSTEM)
        assert "rm -rf" not in r.text or r.status_code != 200


# ------------------------------------------------------------------ AUD-42: reading waits for a pause, whatever the slash
@pytest.mark.anyio
async def test_reading_a_file_waits_for_a_pause_with_a_slash_at_the_end_too(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json={}))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await app.state.wd.pause_actor("reader", "dashboard", "stop")
        h = {"authorization": "Bearer k", "x-haltdog-agent": "reader"}
        for path in ("files/abc/content", "files/abc/content/", "files/", "batches/b1/", "files/models", "files/v1", "vector_stores/x/api/tags"):
            assert refused(await client.get(f"/openai/v1/{path}", headers=h), "agent_paused"), path
        for path in ("models", "models/", "models/gpt-4o", "models/meta-llama/Llama-3"):
            assert (await client.get(f"/openai/v1/{path}", headers=h)).status_code == 200, path


# ------------------------------------------------------------------ AUD-44: names that only look like the paused one
LOOKS_LIKE = ["billing‐bot", "billing‑bot", "billing‒bot", "billing–bot", "billing—bot", "billing−bot", "billing˗bot",
              "billing﹣bot", "billing－bot", "billingーbot", "billing⁃bot", "bil\u034fling-bot", "billing\ufe0f-bot",
              "billing-bot\ufe0f", "bill\U000e0101ing-bot", "billing\u180b-bot", "billing-bot\u3164", "billing\u2060-bot",
              "bi\u17b4lling-bot", "Billing-Bot", "bіllіng-bot", "billing-bоt"]


def utf8(name):
    return name.encode()


@pytest.mark.anyio
@pytest.mark.parametrize("name", LOOKS_LIKE, ids=ascii)
async def test_a_name_that_looks_like_the_paused_project_is_that_project(tmp_path, name):
    async with running_app(tmp_path, ok(), mode="enforce") as (app, client):
        assert (await claude(client, "a", **{"x-haltdog-project": "billing-bot"})).status_code == 200
        await app.state.wd.pause_project("billing-bot", "dashboard")
        r = await claude(client, "b", first="something else altogether, never asked before", **{"x-haltdog-project": utf8(name)})
        assert r.status_code == 403, r.text


@pytest.mark.anyio
@pytest.mark.parametrize("name", LOOKS_LIKE, ids=ascii)
async def test_a_name_that_looks_like_the_paused_agent_is_that_agent(tmp_path, name):
    async with running_app(tmp_path, ok(), mode="enforce") as (app, client):
        await claude(client, "billing-bot")
        await app.state.wd.pause_actor("billing-bot", "dashboard", "stop")
        r = await claude(client, utf8(name), first="something else altogether, never asked before")
        assert r.status_code == 403, r.text


@pytest.mark.anyio
async def test_a_word_all_in_look_alike_letters(tmp_path):
    async with running_app(tmp_path, ok(), mode="enforce") as (app, client):
        await claude(client, utf8("сахар"))  # Russian for sugar: an agent of its own while there is no `caxap`
        await claude(client, "scope")
        await app.state.wd.pause_actor("scope", "dashboard", "stop")
        assert (await claude(client, utf8("ѕсоре"), first="another job, never asked before")).status_code == 403
        assert "сахар" in app.state.wd.actor_names or "сахар" in app.state.wd.actor_names.values()
        assert (await claude(client, utf8("сахар"))).status_code == 200


def test_names_that_are_different_stay_different():
    from haltdog.core import clean_name, slug
    from haltdog.lookalike import same_name
    names = ["billing", "billing-bot", "billing-bot-2", "帳單", "帳單-二", "データ", "デタ", "отдел", "λόγος", "café", "cafe", "第一組", "第二組",
             "a.b", "a-b", "a_b", "한국어", "كتاب", "Οδός"]
    assert len({same_name(n) for n in names}) == len(names)
    assert slug("データ") == "データ" and slug("第一組") == "第一組"
    assert clean_name("O’Brien – app") == "O’Brien – app"
