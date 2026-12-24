"""Day 4 test batch 1, Wave B (2026-12-25): each finding as a test that failed before its fix."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from helpers import Upstream, anthropic_body, anthropic_json, running_app, sse

pytestmark = pytest.mark.anyio


# ---------------------------------------------------------------------------------------------- D4B1-P1-03
async def test_p103_a_long_stream_does_not_start_a_task_per_chunk(tmp_path):
    n = 2000
    events = [("message_start", {"type": "message_start", "message": {
        "model": "claude-sonnet-5-6", "usage": {"input_tokens": 10, "output_tokens": 1}}})]
    events += [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                        "delta": {"type": "text_delta", "text": "x"}})] * n
    events += [("message_stop", {"type": "message_stop"})]
    body = sse(events)

    async def chunks():
        for i in range(0, len(body), 64):  # 64-byte pieces, as a slow network gives them
            yield body[i:i + 64]

    up = Upstream(lambda r: httpx.Response(200, content=chunks(), headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up) as (app, client):
        loop = asyncio.get_running_loop()
        made = []
        old = loop.get_task_factory()

        def factory(lp, coro, **kw):
            made.append(coro)
            return asyncio.Task(coro, loop=lp, **kw)
        loop.set_task_factory(factory)
        try:
            r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True), headers={
                "x-api-key": "k", "x-haltdog-agent": "streamer", "x-haltdog-session": "p103"})
        finally:
            loop.set_task_factory(old)
        assert r.status_code == 200 and r.text.count("text_delta") == n
        assert len(body) // 64 > 1000
        assert len(made) < 50, len(made)  # was one per piece


def test_p103_hundreds_of_connections_to_the_provider():
    from haltdog import app as app_module

    assert app_module.UPSTREAM_CONNECTIONS >= 500


# ---------------------------------------------------------------------------------------------- D4B1-P1-07
def _ollama_stream() -> bytes:
    lines = [{"model": "qwen2.5:3b", "message": {"role": "assistant", "content": "ok"}, "done": False},
             {"model": "qwen2.5:3b", "message": {"role": "assistant", "content": ""}, "done": True,
              "prompt_eval_count": 100, "eval_count": 10}]
    return b"".join(json.dumps(x).encode() + b"\n" for x in lines)


async def test_p107_dollar_budgets_never_stop_local_ollama(tmp_path):
    def handler(r):
        if "11434" in str(r.url):
            return httpx.Response(200, content=_ollama_stream(), headers={"content-type": "application/x-ndjson"})
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}],
                                                       usage={"input_tokens": 100_000, "output_tokens": 10_000}))

    async with running_app(tmp_path, Upstream(handler), mode="enforce", daily_budget_usd=0.05,
                           global_daily_budget_usd=0.10, project_budgets={"site": 0.05}) as (app, client):
        wd = app.state.wd
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(max_tokens=10_000), headers={
            "x-api-key": "k", "x-haltdog-agent": "coder", "x-haltdog-session": "paid", "x-haltdog-project": "site"})
        assert r.status_code == 200
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(max_tokens=10), headers={
            "x-api-key": "k", "x-haltdog-agent": "coder", "x-haltdog-session": "paid2", "x-haltdog-project": "site"})
        assert r.status_code == 403  # the paid budgets (agent, project, everyone) are spent
        await wd.drain()
        for agent in ["coder", "helper"]:
            for j in range(5):
                r = await client.post("/ollama/api/chat", json={"model": "qwen2.5:3b", "messages": [
                    {"role": "user", "content": f"step {j}"}]}, headers={
                    "x-haltdog-agent": agent, "x-haltdog-session": f"local-{agent}-{j}", "x-haltdog-project": "site"})
                assert r.status_code == 200, (agent, j, r.text[:200])
        await wd.drain()
        assert "coder" not in wd.paused_actors
        local = [s for s in await wd.repo.list_signals(limit=100) if s["session_id"].startswith("local-")]
        assert not [s for s in local if s["rule_id"] in ("B01", "B05", "B06")]


# ---------------------------------------------------------------------------------------------- D4B1-P1-08
def _cap(body, protocol="openai", kind="chat", cap=1500, base=""):
    from haltdog.proxy.forward import _with_output_cap

    return json.loads(_with_output_cap(json.dumps(body).encode(), protocol, kind, cap, base))


def test_p108_deepseek_and_other_openai_style_services_get_max_tokens():
    for base in ("https://api.deepseek.com", "https://openrouter.ai/api/v1", "https://api.groq.com/openai/v1"):
        out = _cap({"model": "deepseek-reasoner", "messages": []}, base=base)
        assert out.get("max_tokens") == 1500 and "max_completion_tokens" not in out, base
    out = _cap({"model": "o3", "messages": []}, base="https://api.openai.com/v1")
    assert out.get("max_completion_tokens") == 1500 and "max_tokens" not in out


@pytest.mark.parametrize("body,protocol,kind,path,want", [
    ({"max_tokens": 800}, "openai", "chat", ["max_tokens"], 800),
    ({"max_completion_tokens": 9000}, "openai", "chat", ["max_completion_tokens"], 1500),
    ({"max_tokens": 700, "max_completion_tokens": 9000}, "openai", "chat", ["max_completion_tokens"], 1500),
    ({"max_tokens": 700, "max_completion_tokens": 9000}, "openai", "chat", ["max_tokens"], 700),
    ({"max_output_tokens": 600}, "openai", "responses", ["max_output_tokens"], 600),
    ({"max_tokens": 900}, "anthropic", "chat", ["max_tokens"], 900),
    ({"generationConfig": {"maxOutputTokens": 512}}, "gemini", "chat", ["generationConfig", "maxOutputTokens"], 512),
    ({"options": {"num_predict": 256}}, "ollama", "chat", ["options", "num_predict"], 256),
    ({"options": {"num_predict": -1}}, "ollama", "chat", ["options", "num_predict"], 1500),
])
def test_p108_a_cap_never_raises_a_lower_limit_the_client_set(body, protocol, kind, path, want):
    out = _cap(body, protocol, kind)
    for key in path:
        out = out[key]
    assert out == want


# ---------------------------------------------------------------------------------------------- D4B1-P1-04
def _usage_answer(tokens=300_000):
    usage = {"input_tokens": tokens, "output_tokens": 10}
    return Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage=usage)))


async def _spend_until_stopped(client, wd, agent="Night job", session="job-1", n=4):
    codes = []
    for i in range(n):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": f"step {i}"}]),
                              headers={"x-api-key": "k", "x-haltdog-agent": agent, "x-haltdog-session": session})
        codes.append(r.status_code)
        await wd.drain()
    return codes


def _press(wd, data, update_id=9):
    from haltdog.alerts.channels import TelegramChannel

    ch = TelegramChannel(wd._alert_client, "1:a", "42", "https://api.telegram.org")
    return wd.handle_telegram_update(ch, {"update_id": update_id, "callback_query": {
        "id": f"q{update_id}", "data": data, "message": {"chat": {"id": 42}, "message_id": 5,
                                                         "reply_markup": {"inline_keyboard": [[{"text": "x",
                                                                                                 "callback_data": data}]]}}}})


async def test_p104_the_total_budget_stop_says_every_agent_and_offers_more_for_today(tmp_path):
    sent = []

    def tg(request):
        sent.append((request.url.path.rsplit("/", 1)[-1], json.loads(request.content)))
        return httpx.Response(200, json={"ok": True, "result": {}})

    async with running_app(tmp_path, _usage_answer(), alert_handler=tg, telegram_bot_token="1:a",
                           telegram_chat_id="42", global_daily_budget_usd=1.0, daily_budget_usd=1.1) as (app, client):
        wd = app.state.wd
        assert 403 in await _spend_until_stopped(client, wd)
        stop = next(m for k, m in sent if k == "sendMessage" and m.get("reply_markup"))
        assert "Who: <b>every agent</b>" in stop["text"] and "total budget is spent" in stop["text"]
        data = [b["callback_data"] for row in stop["reply_markup"]["inline_keyboard"] for b in row]
        add = next(d for d in data if d.startswith("hd:g:"))
        assert not [d for d in data if d.startswith("hd:r:")]  # a resume would change nothing
        reply = await _press(wd, add)
        assert reply.startswith("Added $10.00 to today's total budget (now $11.00)")
        assert wd.global_budget_today() == 11.0
        edits = [m for k, m in sent if k == "editMessageReplyMarkup"]
        assert edits and "added to today's total" in json.dumps(edits[-1], ensure_ascii=False)
        # pressed again: nothing more is added
        again = await _press(wd, add, update_id=10)
        assert again.startswith("Already added") and wd.global_budget_today() == 11.0
        r = await client.post("/anthropic/v1/messages", json=anthropic_body([{"role": "user", "content": "go"}]),
                              headers={"x-api-key": "k", "x-haltdog-agent": "Other bot", "x-haltdog-session": "o1"})
        assert r.status_code == 200


async def test_p104_added_budget_and_pressed_buttons_survive_a_restart(tmp_path):
    def tg(request):
        return httpx.Response(200, json={"ok": True, "result": {}})

    opts = dict(alert_handler=tg, telegram_bot_token="1:a", telegram_chat_id="42", daily_budget_usd=1.0,
                global_daily_budget_usd=50.0)
    async with running_app(tmp_path, _usage_answer(), **opts) as (app, client):
        wd = app.state.wd
        assert 403 in await _spend_until_stopped(client, wd)
        sig = next(s for s in await wd.repo.list_signals(limit=20) if s["rule_id"] == "B01")
        assert (await _press(wd, f"hd:b:{sig['id']}")).startswith("Added $5")
        await wd.add_global_budget_today(10.0, "dashboard")
        await wd.drain()
        await asyncio.sleep(0.05)  # the pressed button is saved in the background
    async with running_app(tmp_path, _usage_answer(), **opts) as (app, client):
        wd = app.state.wd
        assert wd.guardrails_for("night-job").daily_budget_usd == 6.0
        assert wd.global_budget_today() == 60.0
        assert (await _press(wd, f"hd:b:{sig['id']}", update_id=11)).startswith("Already added")
        assert wd.guardrails_for("night-job").daily_budget_usd == 6.0


# ---------------------------------------------------------------------------------------------- D4B1-P1-10
def test_p110_package_keys_are_apart_from_license_keys(monkeypatch):
    from haltdog import proinstall

    assert proinstall.LICENSE_PUBLIC_KEYS["k1"] == "k0QzKokOtFjLhoyYs8FEt0IjYl3hmb5OpEHf60iq8wI"
    monkeypatch.setattr(proinstall, "WHEEL_PUBLIC_KEYS", {})
    assert proinstall.wheel_keys() == proinstall.LICENSE_PUBLIC_KEYS  # until an offline key is made
    monkeypatch.setattr(proinstall, "WHEEL_PUBLIC_KEYS", {"w1": "A" * 43})
    assert proinstall.wheel_keys() == {"w1": "A" * 43}  # then the online license key no longer signs code


def test_p110_a_package_signed_by_the_license_key_is_refused_once_an_offline_key_exists(monkeypatch):
    import hashlib

    from haltdog import proinstall

    crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    import base64

    def b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    online, offline = (crypto.Ed25519PrivateKey.from_private_bytes(bytes([i]) * 32) for i in (7, 9))
    pub = {k: b64(v.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)) for k, v in (("k1", online), ("w1", offline))}
    name, data = "haltdog_pro-0.1.0-py3-none-any.whl", b"PK wheel"
    digest = hashlib.sha256(data).hexdigest()
    msg = proinstall.SIGNED + name.encode() + b"\n" + digest.encode()
    by_online = {"x-haltdog-sha256": digest, "x-haltdog-signature": "k1." + b64(online.sign(msg))}
    by_offline = {"x-haltdog-sha256": digest, "x-haltdog-signature": "w1." + b64(offline.sign(msg))}
    monkeypatch.setattr(proinstall, "LICENSE_PUBLIC_KEYS", {"k1": pub["k1"]})
    monkeypatch.setattr(proinstall, "WHEEL_PUBLIC_KEYS", {})
    assert proinstall.signed_by_haltdog(name, data, by_online)
    monkeypatch.setattr(proinstall, "WHEEL_PUBLIC_KEYS", {"w1": pub["w1"]})
    assert not proinstall.signed_by_haltdog(name, data, by_online)
    assert proinstall.signed_by_haltdog(name, data, by_offline)


def test_p110_pro_goes_in_with_no_deps_and_its_needs_by_name(monkeypatch, tmp_path):
    from haltdog import proinstall

    wheel = tmp_path / "haltdog_pro-0.1.0-py3-none-any.whl"
    assert all("--no-deps" in c for c in proinstall._pip_commands(wheel) if "ensurepip" not in c)
    ran = []
    monkeypatch.setattr(proinstall, "_missing_dependencies", lambda: ["cryptography>=42"])

    def run(cmd):
        ran.append(cmd)
        return 0, ""
    proinstall._install_one("cryptography>=42", run, deps=True)
    proinstall._install_one(str(wheel), run)
    assert "cryptography>=42" in ran[0] and "--only-binary" in ran[0] and "--no-deps" not in ran[0]
    assert str(wheel) in ran[1] and "--no-deps" in ran[1]


# ---------------------------------------------------------------------------------------------- D4B1-P2-02
SORRY = "Sorry, our assistant is taking a short break. A person will reply soon."


def _events(text):
    out = []
    for block in text.strip().split("\n\n"):
        name = next((ln[7:] for ln in block.splitlines() if ln.startswith("event: ")), None)
        data = next((ln[6:] for ln in block.splitlines() if ln.startswith("data: ")), None)
        out.append((name, json.loads(data) if data and data != "[DONE]" else data))
    return out


@pytest.mark.parametrize("protocol", ["anthropic", "openai"])
async def test_p202_a_stream_paused_part_way_ends_with_the_customer_reply(tmp_path, protocol):
    started = asyncio.Event()

    async def body():
        if protocol == "anthropic":
            yield sse([("message_start", {"type": "message_start", "message": {
                "id": "m1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-6", "content": [],
                "usage": {"input_tokens": 50, "output_tokens": 1}}}),
                ("content_block_start", {"type": "content_block_start", "index": 0,
                                         "content_block": {"type": "text", "text": ""}}),
                ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                         "delta": {"type": "text_delta", "text": "Let me look at your order"}})])
        else:
            yield sse([(None, {"id": "c1", "object": "chat.completion.chunk", "model": "gpt-4o", "choices": [
                {"index": 0, "delta": {"role": "assistant", "content": "Let me look at your order"},
                 "finish_reason": None}]})])
        started.set()
        await asyncio.sleep(30)
        yield b"data: [DONE]\n\n"

    up = Upstream(lambda r: httpx.Response(200, content=body(), headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        await app.state.wd.repo.upsert_actor("support-bot", "support-bot")
        assert (await client.put("/api/v1/agents/support-bot/config", json={"customer_reply": SORRY})).status_code == 200
        hdr = {"x-api-key": "k", "authorization": "Bearer k", "x-haltdog-agent": "support-bot",
               "x-haltdog-session": "chat-1"}
        if protocol == "anthropic":
            call = client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body(stream=True))
        else:
            call = client.post("/openai/v1/chat/completions", headers=hdr, json={
                "model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "where is my order"}]})
        task = asyncio.create_task(call)
        await asyncio.wait_for(started.wait(), 5)
        await app.state.wd.pause_session("chat-1", "dashboard")
        r = await asyncio.wait_for(task, 5)
        assert "error" not in r.text and SORRY in r.text, r.text[-400:]
        events = _events(r.text)
        if protocol == "anthropic":
            names = [n for n, _ in events]
            assert names[-2:] == ["message_delta", "message_stop"] and names.count("content_block_stop") == 1
            assert all(d.get("index", 0) == 0 for n, d in events if n and n.startswith("content_block"))
        else:
            assert events[-1][1] == "[DONE]" and events[-2][1]["choices"][0]["finish_reason"] == "stop"


async def test_p202_a_stream_stopped_before_any_text_is_the_customer_reply_alone(tmp_path):
    async def thinks(request):
        await asyncio.sleep(3)
        return httpx.Response(200, content=b"", headers={"content-type": "text/event-stream"})

    async with running_app(tmp_path, Upstream(thinks), mode="enforce") as (app, client):
        await app.state.wd.repo.upsert_actor("support-bot", "support-bot")
        assert (await client.put("/api/v1/agents/support-bot/config", json={"customer_reply": SORRY})).status_code == 200
        hdr = {"x-api-key": "k", "x-haltdog-agent": "support-bot", "x-haltdog-session": "chat-2"}
        task = asyncio.create_task(client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body(stream=True)))
        await asyncio.sleep(0.3)
        await app.state.wd.pause_session("chat-2", "dashboard")
        r = await asyncio.wait_for(task, 5)
        assert r.status_code == 200 and SORRY in r.text and "event: error" not in r.text


@pytest.mark.parametrize("reply,promised", [
    ("幫你回水", True), ("我已經同你回水咗", True), ("即刻回水 $50 俾你", True), ("我哋會俾返50蚊你", True),
    ("退款200蚊已經入咗你戶口", True), ("會退番 $30 俾你", True), ("回水已經過咗數", True),
    ("唔好意思，我哋冇得回水", False), ("回水通常要5日", False), ("我幫你查下可唔可以回水", False),
    ("我哋唔會俾返錢", False), ("你可以喺App申請回水", False), ("佢俾返本書我", False),
])
def test_p202_x07_reads_cantonese_refund_words(reply, promised):
    from haltdog.rules import engine

    assert bool(engine._promise(reply)) is promised, reply


# ---------------------------------------------------------------------------------------------- D4B1-P2-01
def test_p201_an_hour_long_cache_write_costs_twice_the_input_price():
    from haltdog import pricing

    five, _ = pricing.cost_usd("claude-sonnet-5-6", cache_write_tokens=1_000_000)
    hour, _ = pricing.cost_usd("claude-sonnet-5-6", cache_write_tokens=1_000_000, cache_write_1h_tokens=1_000_000)
    mixed, _ = pricing.cost_usd("claude-sonnet-5-6", cache_write_tokens=1_000_000, cache_write_1h_tokens=400_000)
    assert (five, hour) == (2.5, 4.0)  # 1.25x and 2x the US$2 input price
    assert mixed == round(0.6 * 2.5 + 0.4 * 4.0, 8)


async def test_p201_the_call_is_counted_with_its_hour_long_cache_writes(tmp_path):
    usage = {"input_tokens": 10, "output_tokens": 0, "cache_creation_input_tokens": 1_000_000,
             "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 1_000_000}}
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage=usage)))
    async with running_app(tmp_path, up) as (app, client):
        body = anthropic_body([{"role": "user", "content": [
            {"type": "text", "text": "long context", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]}])
        r = await client.post("/anthropic/v1/messages", json=body, headers={
            "x-api-key": "k", "x-haltdog-agent": "cacher", "x-haltdog-session": "c1"})
        assert r.status_code == 200
        await app.state.wd.drain()
        assert app.state.wd.cost_today["cacher"] == pytest.approx(4.0 + 10 * 2 / 1e6)


def test_p201_a_call_asking_for_an_hour_long_cache_is_held_at_twice_its_input():
    from haltdog.proxy.protocols import parse_request

    body = json.dumps(anthropic_body([{"role": "user", "content": [
        {"type": "text", "text": "x", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]}])).encode()
    assert parse_request("anthropic", "/v1/messages", "", body).cache_1h
    assert not parse_request("anthropic", "/v1/messages", "", json.dumps(anthropic_body()).encode()).cache_1h


# ---------------------------------------------------------------------------------------------- D4B1-P2-03
async def test_p203_offline_turning_pro_on_keeps_the_key_and_fetches_nothing(tmp_path, monkeypatch):
    from haltdog import proinstall

    fetched = []
    monkeypatch.setattr(proinstall, "_fetch", lambda url, body: fetched.append(url) or (500, {}, b""))
    monkeypatch.setattr(proinstall.install, "__kwdefaults__", {**proinstall.install.__kwdefaults__,
                                                                "fetch": lambda url, body: fetched.append(url) or (500, {}, b"")})
    monkeypatch.setattr(proinstall, "installed", lambda: False)
    key = "HDPRO-" + "a" * 120 + "." + "b" * 86
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200)), offline=True) as (app, client):
        r = await client.post("/api/v1/pro/install", json={"key": key})
        assert r.status_code == 400 and "offline" in r.json()["detail"]
        assert fetched == []
        assert (tmp_path / proinstall.KEY_FILE).read_text().strip() == key


# ---------------------------------------------------------------------------------------------- D4B1-P2-04
async def test_p204_joining_needs_the_key_or_the_lan_password(tmp_path):
    from test_lan_setup import _from

    ok = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, ok) as (app, local):
        bare = {"x-haltdog-token": ""}
        assert (await local.post("/api/v1/join", json={"machine": "fake"}, headers=bare)).status_code == 401
        async with _from(app, "172.17.0.5") as docker:  # a container reaching a hub started without --lan
            r = await docker.post("/api/v1/join", json={"machine": "fake"}, headers=bare)
            assert r.status_code == 401 and "--lan" in r.json()["detail"]
        assert "fake" not in json.dumps((await local.get("/api/v1/office")).json())
    async with running_app(tmp_path, ok, lan=True) as (app, local):
        r = await local.post("/api/v1/join", json={"machine": "spoof"}, headers={"x-haltdog-token": ""})
        assert r.status_code == 401 and "runs the hub" in r.json()["detail"]  # an agent here, no key


def test_p204_the_hook_records_alert_only_findings_as_alerts(tmp_path, monkeypatch):
    from haltdog import hook

    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    hook._record_shadow("claude", "s1", "Bash", "Haltdog: would ask", "X13", alert=True)
    hook._record_shadow("claude", "s1", "Bash", "Haltdog: would ask", "X14")
    rows = [json.loads(x) for x in (tmp_path / hook.SHADOW_FILE).read_text().splitlines()]
    assert [r.get("alert", False) for r in rows] == [True, False]


async def test_p204_the_server_turns_an_alert_only_hook_finding_into_an_alert(tmp_path):
    sent = []

    def tg(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    async with running_app(tmp_path, alert_handler=tg, telegram_bot_token="1:a", telegram_chat_id="42") as (app, client):
        wd = app.state.wd
        (tmp_path / "hook-shadow.jsonl").write_text(json.dumps({
            "ms": 1, "tool": "claude", "session": "s1", "name": "Bash", "rule_id": "X13", "alert": True,
            "summary": "Haltdog: Adds an SSH key to authorized_keys"}) + "\n" + json.dumps({
            "ms": 2, "tool": "claude", "session": "s1", "name": "Bash", "rule_id": "X14",
            "summary": "Haltdog: Starts a program at login"}) + "\n")
        assert await wd.ingest_hook_shadow() == 2
        await wd.drain()
        await asyncio.sleep(0.1)
        sigs = {s["rule_id"]: s["disposition"] for s in await wd.repo.list_signals(limit=10)}
        assert sigs == {"X13": "alerted", "X14": "shadow"}
        assert [m for m in sent if "authorized_keys" in m.get("text", "")]
        assert not [m for m in sent if "at login" in m.get("text", "")]
