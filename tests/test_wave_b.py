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
