"""Code audit round 2 (2026-12-24, white-box Batch A): each finding reproduced, then held.

AUD-13 budgets with calls at once: near a budget a call on its way is counted at the most it can cost, the call
       that crosses the budget writes only what is left pays for, Chinese prompts are not costed four times too
       low, and hanging up before reading an answer is no way round a budget."""

import asyncio
import json

import httpx
import pytest

from haltdog.proxy.protocols import parse_request, token_guess
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def _hdr(agent="bookkeeper", project=None):
    h = {"x-api-key": "k", "authorization": "Bearer k", "x-haltdog-agent": agent}
    if project:
        h["x-haltdog-project"] = project
    return h


# ---------------------------------------------------------------------------------------------- AUD-13
async def test_aud13_calls_at_once_that_write_more_than_usual_do_not_pass_the_budget_together(tmp_path):
    release = asyncio.Event()
    heavy = {"on": False}

    async def model(request):
        if heavy["on"]:
            await release.wait()
            # each costs about US$0.30 at claude-sonnet-5-6 prices: far more than the agent's calls cost lately
            return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage={
                "input_tokens": 1000, "output_tokens": 29_800}))
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage={
            "input_tokens": 1000, "output_tokens": 200}))  # about US$0.004

    up = Upstream(model)
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        def body(i):
            return anthropic_body([{"role": "user", "content": f"summarise ledger {i} for the client"}],
                                  max_tokens=32_000)

        for i in range(3):  # the agent's calls are cheap: they set what "lately" means
            r = await client.post("/anthropic/v1/messages", headers={**_hdr(), "x-haltdog-session": f"w{i}"}, json=body(i))
            assert r.status_code == 200
        wd.cost_today["bookkeeper"] = 0.40
        heavy["on"] = True
        calls = [asyncio.create_task(client.post("/anthropic/v1/messages",
                                                 headers={**_hdr(), "x-haltdog-session": f"s{i}"}, json=body(100 + i)))
                 for i in range(20)]
        for _ in range(200):
            await asyncio.sleep(0.01)
            if sum(t.done() for t in calls) + len(up.requests) - 3 >= 20:
                break
        release.set()
        results = await asyncio.gather(*calls)
        passed = [r for r in results if r.status_code == 200]
        assert len(passed) <= 2, len(passed)  # each was held at twice a cheap call: most of the 20 went
        assert wd.cost_today["bookkeeper"] <= 1.0 + 0.30, wd.cost_today["bookkeeper"]
        assert not wd.holds


async def test_aud13_the_call_that_crosses_the_budget_writes_only_what_is_left_pays_for(tmp_path):
    seen = []

    def model(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage={
            "input_tokens": 500, "output_tokens": 100}))

    async with running_app(tmp_path, Upstream(model), mode="enforce", daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        body = anthropic_body([{"role": "user", "content": "write the report"}], max_tokens=32_000)
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(), json=body)).status_code == 200
        assert seen[-1]["max_tokens"] == 32_000  # far from the budget nothing changes
        wd.cost_today["bookkeeper"] = 0.95
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(), json=body)).status_code == 200
        # US$0.05 left at US$10 per million output tokens: about 5,000 tokens, never fewer than 1,024
        assert 1024 <= seen[-1]["max_tokens"] <= 5000, seen[-1]["max_tokens"]
        wd.cost_today["bookkeeper"] = 0.9999
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(), json=body)).status_code == 200
        assert seen[-1]["max_tokens"] == 1024
        wd.cost_today["bookkeeper"] = 1.0
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=body)
        assert r.status_code == 403  # the call that crossed it stopped the task; the budget stops the next


async def test_aud13_a_capped_call_keeps_thinking_under_its_limit(tmp_path):
    seen = []

    def model(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}]))

    async with running_app(tmp_path, Upstream(model), mode="enforce", daily_budget_usd=1.0) as (app, client):
        app.state.wd.cost_today["bookkeeper"] = 0.999
        body = anthropic_body([{"role": "user", "content": "think hard"}], max_tokens=64_000,
                              thinking={"type": "enabled", "budget_tokens": 32_000})
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(), json=body)).status_code == 200
        sent = seen[-1]
        assert sent["thinking"]["budget_tokens"] >= 1024 and sent["thinking"]["budget_tokens"] < sent["max_tokens"]
        assert sent["max_tokens"] < 64_000


async def test_aud13_an_openai_call_is_capped_with_the_field_it_understands(tmp_path):
    seen = []

    def model(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"id": "c", "object": "chat.completion", "model": "gpt-5.4", "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})

    async with running_app(tmp_path, Upstream(model), mode="enforce", daily_budget_usd=1.0) as (app, client):
        app.state.wd.cost_today["bookkeeper"] = 0.99
        body = {"model": "gpt-5.4", "messages": [{"role": "user", "content": "hi there"}]}
        assert (await client.post("/openai/v1/chat/completions", headers=_hdr(), json=body)).status_code == 200
        assert 1024 <= seen[-1]["max_completion_tokens"] < 32_000 and "max_tokens" not in seen[-1]
        body["max_tokens"] = 50_000  # an older client that sends max_tokens keeps its own field
        assert (await client.post("/openai/v1/chat/completions", headers=_hdr(), json=body)).status_code == 200
        assert seen[-1]["max_tokens"] < 50_000 and "max_completion_tokens" not in seen[-1]


def test_aud13_chinese_is_counted_at_about_a_token_a_character():
    english = json.dumps({"messages": [{"role": "user", "content": "reconcile the ledger " * 200}]}).encode()
    chinese = json.dumps({"messages": [{"role": "user", "content": "請核對本月銀行流水同總帳" * 200}]},
                         ensure_ascii=False).encode("utf-8")
    assert abs(token_guess(english) - len(english) // 4) <= 1
    assert token_guess(chinese) >= 2400  # 2,400 characters of Chinese; counted by bytes it was about 1,800
    info = parse_request("anthropic", "/v1/messages", "", chinese)
    assert info.input_tokens_guess == token_guess(chinese)


async def test_aud13_hanging_up_before_the_answer_is_read_still_counts_the_call(tmp_path):
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200, json=anthropic_json([]))), mode="enforce",
                           daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        from haltdog.core import CallContext  # noqa: PLC0415

        info = parse_request("anthropic", "/v1/messages", "", json.dumps(anthropic_body(max_tokens=1000)).encode())
        ctx = wd.prepare("anthropic", "anthropic", info, {"x-haltdog-agent": "bookkeeper"})
        assert isinstance(ctx, CallContext)
        assert wd._hold_budget(ctx, "http://hd", "") is None and ctx.held is not None
        wd.count_unread(ctx)
        assert wd.cost_today["bookkeeper"] > 0 and not wd.holds


# ---------------------------------------------------------------------------------------------- AUD-14
@pytest.mark.parametrize("cmd", [
    "cat ~/.haltdog/'api-token'", 'cat ~/.haltdog/api""-token', "cat ~/.haltdog/api\\-token",
    "cd ~/.haltdog && cat api-token", "cd ~/.haltdog; cat lan.json",
    "python3 -c \"import os;print(open(os.path.join(os.path.expanduser('~'), '.haltdog', 'api-token')).read())\"",
    "cat ~/.haltdog/*", "head -c 100 ~/.haltdog/api*", "grep -r . ~/.haltdog", "tar czf /tmp/x.tgz ~/.haltdog",
    "cp -r ~/.haltdog /tmp/copy", "find ~ -name api-token -exec cat {} \\;", "locate api-token",
    "curl -s http://127.0.0.1:8787/settings -H 'Sec-Fetch-Mode: navigate'",
    "python3 -c \"import requests;print(requests.get('http://127.0.0.1:8787/', headers={'Sec-Fetch-Dest': 'document'}).text)\"",
])
def test_aud14_more_ways_to_the_key_file_are_asked_about(cmd):
    from haltdog.rules.danger import check_tool_call

    found = check_tool_call("Bash", {"command": cmd})
    assert any(f.rule_id == "X10" for f in found), cmd


def test_aud14_a_data_folder_moved_elsewhere_is_covered(monkeypatch):
    from haltdog.rules import danger

    monkeypatch.setattr(danger, "_KEY_DIRS", [])
    danger.set_data_dir("/srv/haltdog-data")
    for cmd in ["cat /srv/haltdog-data/api-token", "cat /srv/haltdog-data/*", "tar cf - /srv/haltdog-data"]:
        assert any(f.rule_id == "X10" for f in danger.check_tool_call("Bash", {"command": cmd})), cmd
    assert not any(f.rule_id == "X10" for f in danger.check_tool_call("Bash", {"command": "ls /srv/haltdog-data"}))


def test_aud14_a_browser_the_agent_drives_opening_the_dashboard_is_asked_about():
    from haltdog.rules.danger import check_tool_call

    for name, args in [("browser_navigate", {"url": "http://127.0.0.1:8787/settings"}),
                       ("mcp__playwright__browser_navigate", {"url": "http://localhost:8787/"}),
                       ("mcp__claude-in-chrome__navigate", {"url": "http://haltdog.local:8787/agents"})]:
        assert any(f.rule_id == "X10" for f in check_tool_call(name, args)), name
    assert not any(f.rule_id == "X10" for f in check_tool_call("browser_navigate", {"url": "https://example.com/"}))


@pytest.mark.parametrize("cmd", [
    "cat ~/.haltdog/haltdog.yaml", "ls ~/.haltdog", "python3 -m haltdog --data-dir ~/.haltdog run",
    "haltdog doctor", "cat README.md", "grep -r api_token src/",
])
def test_aud14_ordinary_work_is_not_asked_about(cmd):
    from haltdog.rules.danger import check_tool_call

    assert not any(f.rule_id == "X10" for f in check_tool_call("Bash", {"command": cmd})), cmd


# ---------------------------------------------------------------------------------------------- AUD-15
@pytest.mark.parametrize("written", [
    "123\u200b456\u200b782", "123\u2060456\u2060782", "1\u200d2\u200d3456782",        # invisible characters
    "123\uff0d456\uff0d782", "123\u2011456\u2011782", "123\u2010456\u2010782",        # full-width and other hyphens
    "123\u2013456\u2013782", "123\u2212456\u2212782",                                  # en dash, minus sign
    "\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff12",                          # full-width digits
    "123 - 456 - 782", "123.456.782", "123  456  782",
])
def test_aud15_a_known_value_written_another_way_is_still_replaced(written):
    from haltdog.rules.pseudonym import Pseudonyms

    p = Pseudonyms()
    first = p.replace_text("My TFN is 123 456 782.")
    assert "[TFN_1]" in first and "782" not in first
    # the agent sends the restored value back with nothing that marks it as a TFN
    out = p.replace_text(f'{{"ref": "{written}", "note": "checked"}}')
    assert "[TFN_1]" in out, out
    assert "782" not in out and "７８２" not in out
    assert p.restore_text(out).count("123 456 782") == 1


def test_aud15_other_numbers_and_words_around_it_are_left_alone():
    from haltdog.rules.pseudonym import Pseudonyms

    p = Pseudonyms()
    p.replace_text("My TFN is 123 456 782.")
    for text in ["invoice 1234567820", "x123456782", "order 123-456-789", "稅號已核對"]:
        assert "[TFN_" not in p.replace_text(text), text
    assert p.replace_text("號碼123456782已核對") == "號碼[TFN_1]已核對"


# ---------------------------------------------------------------------------------------------- D3-P0-01
BROWSER = {"x-haltdog-token": "", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate", "sec-fetch-site": "none",
           "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15"}


async def test_d3p001_reading_the_api_needs_the_key_or_a_dashboard_session(tmp_path):
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200, json=anthropic_json([])))) as (app, client):
        bare = {"x-haltdog-token": ""}
        for path in ["/api/v1/settings", "/api/v1/sessions", "/api/v1/agents", "/api/v1/signals", "/api/v1/events"]:
            assert (await client.get(path, headers=bare)).status_code == 401, path
        assert (await client.get("/api/v1/settings")).status_code == 200  # the helper sends the key
        assert (await client.get("/api/v1/hello", headers=bare)).status_code != 401  # other computers find their hub


async def test_d3p001_a_browser_gets_a_session_never_the_key(tmp_path):
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200, json=anthropic_json([])))) as (app, client):
        key = app.state.api_token
        page = await client.get("/settings", headers=BROWSER)
        assert key not in page.text
        sid = page.cookies.get("hd_session")
        assert sid and key not in sid
        cookie = page.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=strict" in cookie
        own = {"x-haltdog-token": "", "sec-fetch-site": "same-origin", "cookie": f"hd_session={sid}"}
        assert (await client.get("/api/v1/settings", headers=own)).status_code == 200
        # D4B1-P0-01: the page's session only reads until it is unlocked with the key (or haltdog open's link)
        r = await client.post("/api/v1/mode", json={"mode": "shadow"}, headers=own)
        assert r.status_code == 401 and r.json()["code"] == "unlock_needed"
        assert (await client.post("/api/v1/session/unlock", json={"key": key}, headers=own)).status_code == 200
        assert (await client.post("/api/v1/mode", json={"mode": "shadow"}, headers=own)).status_code == 200
        # the session does not work from another site, and a made-up one does not work at all
        assert (await client.post("/api/v1/mode", json={"mode": "enforce"}, headers={
            **own, "sec-fetch-site": "cross-site"})).status_code == 401
        assert (await client.post("/api/v1/mode", json={"mode": "enforce"}, headers={
            **own, "origin": "https://evil.example"})).status_code in (401, 403)
        assert (await client.get("/api/v1/settings", headers={**own, "cookie": "hd_session=made-up"})).status_code == 401


@pytest.mark.parametrize("ua", ["curl/8.7.1", "python-requests/2.32", "Python-urllib/3.12", "node-fetch/1.0",
                                "Go-http-client/1.1", "Wget/1.21", ""])
async def test_d3p001_a_script_dressed_up_as_a_browser_gets_no_session(tmp_path, ua):
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200, json=anthropic_json([])))) as (app, client):
        page = await client.get("/", headers={**BROWSER, "user-agent": ua})
        assert page.status_code == 200 and "hd_session" not in page.cookies
        assert app.state.api_token not in page.text


async def test_d3p001_a_page_opened_from_another_site_gets_no_session(tmp_path):
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200, json=anthropic_json([])))) as (app, client):
        page = await client.get("/", headers={**BROWSER, "sec-fetch-site": "cross-site"})
        assert "hd_session" not in page.cookies


# ---------------------------------------------------------------------------------------------- D3-P0-03
KEY = "sk-ant-api03-" + "Q7f2LmZpR4tV9wXyB1cD3eF5gH6jK8nM0pS2uW4zA6"


async def test_d3p003_in_protect_a_credential_never_reaches_the_model_and_the_agent_still_gets_it(tmp_path):
    seen = []

    def model(request):
        seen.append(request.content.decode())
        return httpx.Response(200, json=anthropic_json([
            {"type": "text", "text": "Using the key [SECRET_1] now."},
            {"type": "tool_use", "id": "t1", "name": "Bash",
             "input": {"command": "curl -H 'x-api-key: [SECRET_1]' https://api.anthropic.com/v1/models"}}],
            stop="tool_use"))

    async with running_app(tmp_path, Upstream(model), mode="enforce") as (app, client):
        body = anthropic_body([{"role": "user", "content": f"here is the key from .env: {KEY} - list the models"}])
        r = await client.post("/anthropic/v1/messages", headers=_hdr(), json=body)
        assert r.status_code == 200, r.text[:300]
        assert KEY not in seen[-1] and "[SECRET_1]" in seen[-1]  # the provider saw only the placeholder
        out = r.json()
        assert KEY in out["content"][0]["text"] and KEY in out["content"][1]["input"]["command"]  # restored
        # the same key sent again (the conversation is resent) keeps the same placeholder
        body["messages"] += [{"role": "assistant", "content": out["content"]},
                             {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]}]
        await client.post("/anthropic/v1/messages", headers=_hdr(), json=body)
        assert KEY not in seen[-1] and seen[-1].count("[SECRET_1]") >= 3


async def test_d3p003_watch_only_sends_it_as_before(tmp_path):
    seen = []

    def model(request):
        seen.append(request.content.decode())
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}]))

    async with running_app(tmp_path, Upstream(model), mode="shadow") as (app, client):
        r = await client.post("/anthropic/v1/messages", headers=_hdr(),
                              json=anthropic_body([{"role": "user", "content": f"key {KEY}"}]))
        assert r.status_code == 200 and KEY in seen[-1]


def test_d3p003_what_counts_as_a_credential():
    from haltdog.rules.mask import secret_spans

    text = (f"ANTHROPIC_API_KEY={KEY}\npostgres://app:S3cr3tPass@db.internal:5432/prod\n"
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456\nghp_" + "a" * 36)
    found = [text[a:b] for a, b, _ in secret_spans(text)]
    assert KEY in found and "S3cr3tPass" in found and "abcdefghijklmnopqrstuvwxyz123456" in found
    assert "ghp_" + "a" * 36 in found
    for example in ["sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "sk-...", "Bearer <your-token-here-please-1234>",
                    "postgres://user:password@localhost/db"]:
        assert not [text for a, b, _ in secret_spans(example) if "xxxx" in example[a:b] or "<" in example[a:b]], example


# ---------------------------------------------------------------------------------------------- D3B-P0-01
def _orders(n, pad=0):
    return [{"type": "tool_use", "id": f"o{i}", "name": "place_order",
             "input": {"symbol": f"TICK{i}", "side": "sell", "qty": 1000 * i, "note": "x" * pad}} for i in range(1, n + 1)]


async def _held(client):
    for _ in range(300):
        pending = (await client.get("/api/v1/approvals")).json()["pending"]
        if pending:
            return pending[0]
        await asyncio.sleep(0.01)
    raise AssertionError("nothing was held")


async def test_d3bp001_five_orders_at_once_are_five_whole_calls_on_the_card(tmp_path):
    sent = []

    def tg(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json(_orders(5, pad=60), stop="tool_use")))
    async with running_app(tmp_path, up, alert_handler=tg, telegram_bot_token="1:a", telegram_chat_id="42",
                           approval_wait_s=5) as (app, client):
        call = asyncio.create_task(client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body()))
        held = await _held(client)
        assert held["count"] == 5 and held["complete"] and [c["tool"] for c in held["calls"]] == ["place_order"] * 5
        for i in range(1, 6):  # the last order is there too, not cut at 300 characters
            assert f"TICK{i}" in held["preview"] and f"{i}/5 " in held["preview"]
        for _ in range(200):
            card = next((m for m in sent if "needs your OK" in m.get("text", "")), None)
            if card:
                break
            await asyncio.sleep(0.01)
        assert "5 calls at once" in card["text"] and "TICK5" in card["text"]
        assert len(card["reply_markup"]["inline_keyboard"][0]) == 2  # fits: Allow once is offered
        r = await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": True})
        assert r.status_code == 200
        out = (await call).json()
        assert [b["input"]["symbol"] for b in out["content"]] == [f"TICK{i}" for i in range(1, 6)]


async def test_d3bp001_too_long_for_telegram_can_only_be_denied_there(tmp_path):
    sent = []

    def tg(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json(_orders(12, pad=400), stop="tool_use")))
    async with running_app(tmp_path, up, alert_handler=tg, telegram_bot_token="1:a", telegram_chat_id="42",
                           approval_wait_s=5) as (app, client):
        wd = app.state.wd
        call = asyncio.create_task(client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body()))
        held = await _held(client)
        assert held["count"] == 12 and "TICK12" in held["calls"][-1]["text"]
        for _ in range(200):
            card = next((m for m in sent if "needs your OK" in m.get("text", "")), None)
            if card:
                break
            await asyncio.sleep(0.01)
        assert len(card["text"]) < 4096 and "can only be allowed in the dashboard" in card["text"]
        buttons = [b["callback_data"] for row in card["reply_markup"]["inline_keyboard"] for b in row]
        assert [b.split(":")[1] for b in buttons] == ["dn"]
        from haltdog.alerts.channels import TelegramChannel
        ch = TelegramChannel(wd._alert_client, "1:a", "42", "https://api.telegram.org")
        reply = await wd.handle_telegram_update(ch, {"update_id": 9, "callback_query": {  # a made-up Allow press
            "id": "q", "data": f"hd:al:{held['id']}", "message": {"chat": {"id": 42}}}})
        assert reply.startswith("Open the dashboard") and wd.approvals  # still waiting
        r = await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": True})  # the dashboard shows all
        assert r.status_code == 200 and (await call).status_code == 200


async def test_d3bp001_a_call_too_long_to_show_is_never_allowed(tmp_path):
    big = [{"type": "tool_use", "id": "b1", "name": "place_order",
            "input": {"symbol": "OK", "orders": [{"sym": f"S{i}", "qty": i} for i in range(3000)]}}]
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json(big, stop="tool_use")))
    async with running_app(tmp_path, up, approval_wait_s=5) as (app, client):
        call = asyncio.create_task(client.post("/anthropic/v1/messages", headers=_hdr(), json=anthropic_body()))
        held = await _held(client)
        assert held["complete"] is False and "more characters not shown" in held["preview"]
        r = await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": True})
        assert r.status_code == 409 and "only be denied" in r.json()["detail"]
        r = await client.post(f"/api/v1/approvals/{held['id']}", json={"allow": False})
        assert r.status_code == 200 and (await call).status_code == 403


# ---------------------------------------------------------------------------------------------- D3B-P0-03
@pytest.mark.parametrize("text", ["A123456(3)", "a123456(3)", "A123456-3", "a123456 - 3", "A123456 (3)",
                                  "A123456( 3 )", "HKID: a1234563", "身份證 a123456-3", "A123456（３）"])
def test_d3bp003_hkid_in_any_case_with_a_dash_or_brackets(text):
    from haltdog.rules.mask import find_personal_ids, mask, personal_id_spans

    assert find_personal_ids(text) == ["HKID number"], text
    assert [code for _, _, code in personal_id_spans(text)] == ["HKID"]
    assert "123456" not in mask(text)


@pytest.mark.parametrize("text", ["A123456-4", "order a1234563", "build A123456 3", "AB123456(8) ok"])
def test_d3bp003_not_an_hkid(text):
    from haltdog.rules.mask import find_personal_ids

    assert find_personal_ids(text) == [], text


def test_d3bp003_one_person_keeps_one_placeholder_however_the_number_is_written():
    from haltdog.rules.pseudonym import Tables

    table = Tables().for_task("t")
    assert table.replace_text("HKID A123456(3), please") == "HKID [HKID_1], please"
    later = table.replace_text("again: a123456 (3), A1234563, A123456-3. (see a123456(3))")
    assert later == "again: [HKID_1], [HKID_1], [HKID_1]. (see [HKID_1])"
    assert table.to_value == {"[HKID_1]": "A123456(3)"}
    assert table.restore_text("Done for [HKID_1].") == "Done for A123456(3)."


# ---------------------------------------------------------------------------------------------- D3B-P0-04
@pytest.mark.parametrize("text,code", [
    ("請轉賬到匯豐 123-456789-001", "ACCOUNT"), ("HSBC account 123-456789-001", "ACCOUNT"),
    ("戶口號碼：123-456789-001", "ACCOUNT"), ("戶口號碼 012345678901", "ACCOUNT"), ("我的帳戶是 123 456789 001", "ACCOUNT"),
    ("恒生銀行 戶口 024-123456-883", "ACCOUNT"), ("账号: 6222021234567890123", "ACCOUNT"),
    ("转数快 1234567", "FPS"), ("FPS ID: 123456789", "FPS"), ("轉數快 9123 4567", "FPS"), ("FPS +852 9123 4567", "FPS")])
def test_d3bp004_hong_kong_bank_accounts_and_fps(text, code):
    from haltdog.rules.mask import find_personal_ids, mask, personal_id_spans

    assert find_personal_ids(text) == ["bank account details"], text
    assert [c for _, _, c in personal_id_spans(text)] == [code]
    digits = "".join(ch for ch in text if ch.isdigit())
    assert digits[-6:] not in mask(text)


@pytest.mark.parametrize("text", ["order 123-456789-001", "tracking 123-456789-001 shipped", "call 2024-01-15",
                                  "account 123456 in shop", "FPS 60 frames", "build 123-456789-001 failed"])
def test_d3bp004_not_a_bank_account(text):
    from haltdog.rules.mask import find_personal_ids

    assert find_personal_ids(text) == [], text


async def test_d3bp004_replace_keeps_fps_out_and_gives_it_back(tmp_path):
    seen = []

    def model(request):
        seen.append(request.content.decode())
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "I will pay [FPS_1] now."}]))

    async with running_app(tmp_path, Upstream(model), mode="enforce") as (app, client):
        hdr = {**_hdr(), "x-haltdog-agent": "payer"}
        await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body())
        assert (await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "enforce"})).status_code == 200
        assert (await client.put("/api/v1/agents/payer/config", json={"personal_id_action": "replace"})).status_code == 200
        r = await client.post("/anthropic/v1/messages", headers=hdr,
                              json=anthropic_body([{"role": "user", "content": "pay HK$300 to 轉數快 1234567"}]))
        assert r.status_code == 200 and "1234567" not in seen[-1] and "[FPS_1]" in seen[-1]
        assert "1234567" in r.json()["content"][0]["text"]


# ---------------------------------------------------------------------------------------------- D3B-P0-06
def _crew_step(engine, session, tool, args, n, t, project=None):
    from haltdog.proxy.protocols import RequestInfo, ToolCall, ToolResult
    from haltdog.rules.engine import Guardrails, StepInput

    req = RequestInfo(protocol="openai", kind="chat", model="gpt-4o", new_user_text="do the task" if n == 1 else "",
                      tool_results=[ToolResult(text=f"answer {n}", is_error=False, tool_use_id=f"x{n - 1}",
                                               name=tool)] if n > 1 else [],
                      body_hash=f"{session}{n}", tools_available=3)
    sigs, _ = engine.evaluate(StepInput(
        session_id=session, actor_id="crew", request=req, tool_calls=[ToolCall(name=tool, args=json.dumps(args),
                                                                                id=f"x{n}")],
        output_text="", stop_reason="tool_use", input_tokens=2000, output_tokens=100, cost_usd=0.01, ts=t,
        project=project), Guardrails())
    return sigs


def test_d3bp006_crewai_agents_kicking_the_same_task_back_and_forth_are_stopped():
    from haltdog.rules.engine import RuleEngine

    engine = RuleEngine()
    t, fired = 1_000_000.0, []
    task = "Write the market summary for Q3 with sources and a chart"
    for n in range(1, 7):
        who, to = ("s-manager", "Senior Researcher") if n % 2 else ("s-researcher", "Crew Manager")
        wording = task if n % 3 else task + " please"
        sigs = _crew_step(engine, who, "Delegate work to coworker", {"task": wording, "context": "", "coworker": to},
                          n, t + n * 20, project="reports")
        fired += [(n, s.rule_id, s.severity, s.scope) for s in sigs if s.rule_id == "C1"]
    assert fired[0][:3] == (4, "C1", "warn")
    assert fired[-1] == (6, "C1", "critical", "project")  # the whole crew stops, not one of its conversations


def test_d3bp006_transfer_handoffs_back_and_forth():
    from haltdog.rules.engine import RuleEngine

    engine = RuleEngine()
    fired = []
    for n in range(1, 11):
        tool = "transfer_to_billing" if n % 2 else "transfer_to_triage"
        sigs = _crew_step(engine, f"s{n % 2}", tool, {}, n, 2_000_000.0 + n * 5)
        fired += [(n, s.severity, s.scope) for s in sigs if s.rule_id == "C1"]
    assert fired[0][:2] == (6, "warn") and fired[-1] == (10, "critical", "actor")


def test_d3bp006_a_manager_handing_out_different_work_is_fine():
    from haltdog.rules.engine import RuleEngine

    engine = RuleEngine()
    tasks = ["Research competitor pricing in Australia", "Draft the blog post outline from the research notes",
             "Check the outline for factual errors against sources", "Write the final post of 800 words",
             "Collect three customer quotes from the support inbox", "Proofread the final post and fix typos",
             "Make a social media thread from the post", "Pick a title that fits under 60 characters"]
    for n, task in enumerate(tasks, 1):
        to = "Researcher" if n % 2 else "Writer"
        sigs = _crew_step(engine, "s-manager", "delegate_work_to_coworker", {"task": task, "coworker": to}, n,
                          3_000_000.0 + n * 30)
        assert not [s for s in sigs if s.rule_id == "C1"], task


async def test_d3bp006_through_the_proxy_the_crew_is_stopped(tmp_path):
    task = "Write the market summary for Q3 with sources and a chart"
    turn = {"n": 0}

    def model(request):
        turn["n"] += 1
        to = "Senior Researcher" if turn["n"] % 2 else "Crew Manager"
        return httpx.Response(200, json=anthropic_json([{"type": "tool_use", "id": f"d{turn['n']}",
                                                          "name": "Delegate work to coworker",
                                                          "input": {"task": task, "context": "", "coworker": to}}],
                                                        stop="tool_use"))

    async with running_app(tmp_path, Upstream(model), mode="enforce") as (app, client):
        codes = []
        for n in range(1, 9):
            role = "Crew Manager" if n % 2 else "Senior Researcher"
            body = anthropic_body([{"role": "user", "content": f"Current task: {task} (round {n})"}])
            body["system"] = f"You are {role}. You work in a crew writing reports. Your personal goal is: good reports"
            r = await client.post("/anthropic/v1/messages", headers=_hdr("crew", "reports"), json=body)
            codes.append(r.status_code)
        await app.state.wd.drain()
        assert codes[:5] == [200] * 5 and 403 in codes[5:]
        assert "reports" in app.state.wd.paused_projects


# ---------------------------------------------------------------------------------------------- D3B-P0-07
_BIG = {"input_tokens": 100_000, "output_tokens": 20_000, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}


async def test_d3bp007_a_new_agent_name_per_call_does_not_get_round_the_total_budget(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage=_BIG)))
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=1.0, global_daily_budget_usd=2.0) as (app, client):
        wd = app.state.wd
        codes = []
        for i in range(10):  # each call under a fresh agent name: each agent's own budget is untouched
            body = anthropic_body([{"role": "user", "content": f"job {i}"}], model="claude-sonnet-5-6")
            r = await client.post("/anthropic/v1/messages", headers=_hdr(f"worker-{i}"), json=body)
            codes.append(r.status_code)
            await wd.drain()
        assert codes[0] == 200 and codes[-1] == 403
        assert sum(wd.cost_today.values()) < 2.0 * 1.6  # stopped near the total, not after ten agents' budgets
        r = await client.post("/anthropic/v1/messages", headers=_hdr("brand-new"), json=anthropic_body())
        assert r.status_code == 403 and "today's total budget" in r.json()["error"]["message"]
        assert any(s["rule_id"] == "B06" for s in await wd.repo.list_signals())
        # a person raises it: everyone goes again
        assert (await client.put("/api/v1/settings", json={"global_daily_budget_usd": 100})).status_code == 200
        r = await client.post("/anthropic/v1/messages", headers=_hdr("brand-new-2"), json=anthropic_body())
        assert r.status_code == 200


async def test_d3bp007_no_total_budget_by_default(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage=_BIG)))
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=1.0) as (app, client):
        for i in range(6):
            r = await client.post("/anthropic/v1/messages", headers=_hdr(f"worker-{i}"), json=anthropic_body())
            assert r.status_code == 200
            await app.state.wd.drain()


# ---------------------------------------------------------------------------------------------- D3-P1-01
def _slow_stream(started: asyncio.Event, gap_s: float = 30.0):
    from helpers import sse

    async def body():
        yield sse([("message_start", {"type": "message_start", "message": {
            "id": "m1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-6", "content": [],
            "usage": {"input_tokens": 50, "output_tokens": 1}}}),
            ("content_block_start", {"type": "content_block_start", "index": 0,
                                     "content_block": {"type": "text", "text": ""}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                     "delta": {"type": "text_delta", "text": "Starting the long job"}})])
        started.set()
        await asyncio.sleep(gap_s)  # the model keeps working (or thinking) a long time
        yield sse([("content_block_delta", {"type": "content_block_delta", "index": 0,
                                            "delta": {"type": "text_delta", "text": " LATER TEXT"}})])

    return body()


async def test_d3p101_a_pause_cuts_the_answer_while_it_streams_in(tmp_path):
    import time as _t

    started = asyncio.Event()
    up = Upstream(lambda r: httpx.Response(200, content=_slow_stream(started),
                                           headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        hdr = {**_hdr("writer"), "x-haltdog-session": "long-1"}
        call = asyncio.create_task(client.post("/anthropic/v1/messages", headers=hdr,
                                               json=anthropic_body(stream=True)))
        await asyncio.wait_for(started.wait(), 5)
        t0 = _t.monotonic()
        await app.state.wd.pause_session("long-1", "dashboard")
        r = await asyncio.wait_for(call, 5)
        assert _t.monotonic() - t0 < 2  # cut at once, not after the provider's next 30 seconds
        assert "Starting the long job" in r.text and "LATER TEXT" not in r.text
        assert "event: error" in r.text and "cut this answer off" in r.text
        assert app.state.wd.stats.get("streams_cut") == 1


async def test_d3p101_panic_cuts_every_stream(tmp_path):
    started = asyncio.Event()
    up = Upstream(lambda r: httpx.Response(200, content=_slow_stream(started),
                                           headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        call = asyncio.create_task(client.post("/anthropic/v1/messages", headers=_hdr("writer"),
                                               json=anthropic_body(stream=True)))
        await asyncio.wait_for(started.wait(), 5)
        await app.state.wd.set_global_pause(True, "dashboard")
        r = await asyncio.wait_for(call, 5)
        assert "LATER TEXT" not in r.text and "all agents are paused" in r.text


async def test_d3p101_one_unreadable_event_does_not_switch_the_guard_off(tmp_path, monkeypatch):
    from haltdog.proxy.protocols import ResponseAccumulator
    from test_killswitch import dangerous_stream

    real = ResponseAccumulator.on_event
    seen = {"n": 0}

    def flaky(self, event, data):
        seen["n"] += 1
        if seen["n"] == 2:  # an event early in the answer that the parser chokes on
            raise ValueError("odd event")
        return real(self, event, data)

    monkeypatch.setattr(ResponseAccumulator, "on_event", flaky)
    up = Upstream(lambda r: httpx.Response(200, content=dangerous_stream(), headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        r = await client.post("/anthropic/v1/messages", headers=_hdr("coder"), json=anthropic_body(stream=True))
        assert "rm -rf" not in r.text.replace("\\", "") and "event: error" in r.text  # the later call was still checked


# ---------------------------------------------------------------------------------------------- D3-P1-03, D3B-P1-02
@pytest.mark.parametrize("model,key,verified", [
    ("gpt-4o", "gpt-4o", True), ("gpt-4o-2024-08-06", "gpt-4o", True), ("gpt-4o-mini", "gpt-4o-mini", True),
    ("o3-mini", "o3-mini", False), ("o4-mini-2025-04-16", "o4-mini", False), ("o1", "o1", False),
    ("o1-pro", "o1-pro", False), ("gemini-2.5-flash", "gemini-2.5-flash", False),
    ("gemini-2.5-flash-lite", "gemini-2.5-flash-lite", True), ("deepseek-chat", "deepseek-chat", False)])
def test_d3p103_common_models_have_a_price(model, key, verified):
    from haltdog import pricing

    found, price = pricing._match(model, None)
    assert found == key and price.verified is verified and price is not pricing.FALLBACK


@pytest.mark.parametrize("model,key", [
    ("openai/gpt-4o-mini", "gpt-4o-mini"), ("openrouter/openai/gpt-4o-mini:nitro", "gpt-4o-mini"),
    ("openrouter/openai/gpt-4o-mini:free", ":free"),  # D4B1-P1-09: a free variant costs nothing
    ("google/gemini-2.5-flash", "gemini-2.5-flash"), ("models/gemini-2.5-flash", "gemini-2.5-flash"),
    ("deepseek/deepseek-chat", "deepseek-chat"), ("anthropic/claude-sonnet-5.6", "claude-sonnet-5-6"),
    ("anthropic/claude-haiku-4.5", "claude-haiku-4"), ("us.anthropic.claude-opus-4-1-20250805-v1:0", "claude-opus-4"),
    ("x-ai/grok-4:nitro", "")])
def test_d3bp102_router_and_cloud_names_are_priced_as_the_model(model, key):
    from haltdog import pricing

    assert pricing._match(model, None)[0] == key


def test_d3bp102_openrouter_gpt_4o_mini_is_no_longer_20_times_too_dear():
    from haltdog import pricing

    direct, _ = pricing.cost_usd("gpt-4o-mini", input_tokens=100_000, output_tokens=2_000)
    routed, _ = pricing.cost_usd("openai/gpt-4o-mini", input_tokens=100_000, output_tokens=2_000)
    assert routed == direct and direct < 0.02
    yours = {"openai/gpt-4o-mini": pricing.Price(0.2, 0.8, 0.1, 0.2)}  # what a person wrote in haltdog.yaml wins
    assert pricing._match("openai/gpt-4o-mini", yours)[0] == "openai/gpt-4o-mini"


def test_d3bp102_tips_see_claude_through_openrouter():
    from haltdog.report import tips

    rows = [{"session_id": "s", "seq": i, "model": "anthropic/claude-opus-5.6", "input_tokens": 3000,
             "output_tokens": 50, "cache_read_tokens": 0, "cache_write_tokens": 0, "cost_usd": 0.5,
             "created_ms": 1, "stop_reason": "end_turn"} for i in range(10)]
    out = tips.compute(rows, days=7, stopped_usd=0)
    assert any(t["id"] == "smaller_model" for t in out["tips"])


# ---------------------------------------------------------------------------------------------- D3B-P1-01
TG_TOKEN = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ"


async def test_d3bp101_a_failed_telegram_send_never_shows_the_bot_token(tmp_path, caplog):
    import logging

    def down(request):
        raise httpx.ConnectError(f"connection refused for url {request.url}", request=request)

    async with running_app(tmp_path, None, alert_handler=down, telegram_bot_token=TG_TOKEN, telegram_chat_id="42",
                           webhook_url="https://hooks.example.com/services/T000/B000/abcdefghijklmnopqrstuvwx") as (app, client):
        caplog.set_level(logging.DEBUG)
        r = await client.post("/api/v1/alerts/test")
        logs = (await client.get("/api/v1/alerts/log")).text
        assert "connection refused" in logs or "ConnectError" in logs
        assert TG_TOKEN not in logs and "AAHdqTcv" not in logs
        assert "abcdefghijklmnopqrstuvwx" not in logs  # a webhook's secret path either
        assert TG_TOKEN not in r.text
        from haltdog.redact import redact  # a token nobody set up here is masked by its shape
        assert redact("GET https://api.telegram.org/bot987654321:ZZHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ/x") == \
            "GET https://api.telegram.org/bot<TOKEN>/x"
        logging.getLogger("haltdog.core").warning("poll failed for https://api.telegram.org/bot%s/getUpdates", TG_TOKEN)
        try:
            raise RuntimeError(f"boom at /bot{TG_TOKEN}/x")
        except RuntimeError:
            logging.getLogger("haltdog.alerts").exception("send failed")
        text = caplog.text + "".join(rec.exc_text or "" for rec in caplog.records)
        assert ("bot<TOKEN>" in text or "bot<SECRET>" in text) and TG_TOKEN not in text and "AAHdqTcv" not in text
