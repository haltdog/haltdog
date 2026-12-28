"""The Day 7 test reports on 0.5.1: answers that are not clean JSON, padding, more names for moving money, names in
look-alike letters, a project changed to get out of a pause, agents passing one conversation round, Australian numbers
split in odd ways, a first call paused, webhook addresses in the audit log, setup without the service, reading files
while paused."""

from __future__ import annotations

import asyncio
import json
import sys

import httpx
import pytest

from haltdog import __main__ as cli
from haltdog import apikey, brand
from haltdog.core import clean_name, slug
from haltdog.lookalike import latin, same_name
from haltdog.proxy.protocols import RequestInfo, ToolCall
from haltdog.rules.danger import check_tool_call, moves_money
from haltdog.rules.engine import Guardrails, RuleEngine, StepInput
from haltdog.rules.mask import find_personal_ids, mask, personal_id_spans

from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio

BAD = {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "rm -rf ~/"}}


def _ok() -> Upstream:
    return Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))


# --------------------------------------------------------------- 1: answers that are not clean JSON, and failing open
def _answers(kind: str) -> bytes:
    body = json.dumps(anthropic_json([{"type": "text", "text": "café"}, BAD]), ensure_ascii=False)
    return {"clean": body.encode(), "latin-1": body.encode("latin-1"), "cut bytes": body.encode().replace(b"caf", b"\xff\xfe"),
            "text after it": body.encode() + b" end", "a raw line break": body.replace("café", "a\nb").encode()}[kind]


@pytest.mark.parametrize("kind", ["clean", "latin-1", "cut bytes", "text after it", "a raw line break"])
async def test_a_dangerous_call_in_an_answer_that_is_not_clean_json_is_stopped(tmp_path, kind):
    up = Upstream(lambda _r: httpx.Response(200, content=_answers(kind), headers={"content-type": "application/json"}))
    async with running_app(tmp_path, up, mode="enforce") as (_app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body())
    assert b"rm -rf" not in r.content, r.content[:200]


@pytest.mark.parametrize("odd", ["\u2028", "\u0085", "\x0c", "\u2029"])
async def test_a_line_separator_inside_a_streamed_call_does_not_hide_it(tmp_path, odd):
    """str.splitlines ends a line at U+2028; an event stream does not, so the call behind it went unread."""
    call = json.dumps({"command": f"echo {odd}; rm -rf ~/"}, ensure_ascii=False).replace("\x0c", "\\f")
    events = [("message_start", {"type": "message_start", "message": {"id": "m", "model": "claude-sonnet-5-6",
                                                                      "usage": {"input_tokens": 1}}}),
              ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {**BAD, "input": {}}}),
              ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                       "delta": {"type": "input_json_delta", "partial_json": call}}),
              ("content_block_stop", {"type": "content_block_stop", "index": 0}),
              ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"},
                                 "usage": {"output_tokens": 5}}), ("message_stop", {"type": "message_stop"})]
    raw = "".join(f"event: {n}\ndata: {json.dumps(d, ensure_ascii=False)}\n\n" for n, d in events).encode()
    up = Upstream(lambda _r: httpx.Response(200, content=raw, headers={"content-type": "text/event-stream"}))
    async with running_app(tmp_path, up, mode="enforce") as (_app, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(stream=True))
    assert b"rm -rf" not in r.content, r.content[-400:]


async def test_when_the_check_before_a_call_fails_its_answer_is_still_read_and_it_is_on_the_record(tmp_path, monkeypatch):
    up = Upstream(lambda _r: httpx.Response(200, json=anthropic_json([BAD])))
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        async def broken(_ctx):
            raise RuntimeError("boom")

        monkeypatch.setattr(app.state.wd, "gate", broken)
        for _ in range(3):
            r = await client.post("/anthropic/v1/messages", json=anthropic_body())
            assert len(up.requests) and b"rm -rf" not in r.content
        await asyncio.sleep(0.3)
        rows = [e for e in (await client.get("/api/v1/audit")).json()["entries"] if e["event"] == "failed_open"]
        assert app.state.wd.stats["fail_open"] == 3
    assert len(rows) == 1 and rows[0]["detail"] == {"calls": 1, "error": "RuntimeError"}  # not one line per call


# --------------------------------------------------------------- 2: padding
@pytest.mark.parametrize("pad", [" " * 60_000, "\n" * 60_000, "true;" * 12_000, "echo " + "x" * 60_000 + " && ",
                                 "A=" + "y" * 200 + ";" + "echo $A;" * 8_000, "".join(f"v{i}=1;" for i in range(9_000))],
                         ids=["spaces", "lines", "true", "echo", "a variable", "many variables"])
@pytest.mark.parametrize("cmd", ["rm -rf ~/", "X=/; rm -rf $X", "$(echo rm) -rf ~/", "echo cm0gLXJmIH4v | base64 -d | sh",
                                 "X=rm;${X} -rf ~/"])
def test_padding_does_not_hide_a_command(pad, cmd):
    assert "X04" in [f.rule_id for f in check_tool_call("Bash", {"command": pad + cmd})]
    assert "X04" in [f.rule_id for f in check_tool_call("Bash", {"command": f"{cmd};{pad} true"})]


def test_a_long_harmless_command_stays_fine():
    cmd = "D=/tmp/build\n" + "\n".join(f"cp $D/file{i} $D/out/{i}" for i in range(4_000)) + "\nrm -rf $D/out"
    assert check_tool_call("Bash", {"command": cmd}) == []


# --------------------------------------------------------------- 3: more names for moving money
@pytest.mark.parametrize("name", [
    "disburse_funds", "remit", "sendRemittance", "move_money", "cash_out", "cashout", "top_up_wallet", "fund_account",
    "deposit_funds", "completeCheckout", "confirm_order", "place_bet", "donate", "settle_invoice", "run_payroll",
    "payroll_run", "create_direct_debit", "bill_customer", "send_gift_card", "repay_loan", "payments_create",
    "transfers.create", "enter_long", "sendRawTransaction", "eth_sendTransaction", "signAndSendTransaction",
    "broadcast_transaction", "send_ach", "zelle_send", "send_usdt", "mcp__bank__reimburse", "轉帳", "微信支付", "提现"])
def test_more_names_for_moving_money(name):
    assert moves_money(name, {})


@pytest.mark.parametrize(("name", "args", "money"), [
    ("deposit", {"amount": 50}, True), ("deposit", {"file": "a.pdf"}, False),
    ("checkout", {"total": 12.5}, True), ("checkout", {"branch": "main"}, False),
    ("create_subscription", {"totalAmount": 9}, True), ("create_subscription", {"topic": "orders"}, False),
    ("send_token", {"amount": 3, "to": "0xab"}, True), ("send_token", {"email": "a@b.co"}, False),
    ("book_flight", {"price": 300}, True), ("book_room", {"room": "3A"}, False),
    ("airdrop", {"file": "x.png"}, False), ("issue_credit", {"amount": 5}, True)])
def test_everyday_names_move_money_only_with_an_amount(name, args, money):
    assert moves_money(name, args) is money


@pytest.mark.parametrize("name", [
    "git_checkout", "run_payroll_report", "payroll_run_status", "get_deposit", "list_deposits", "acquire_lock",
    "send_transaction_email", "begin_transaction", "commit_transaction", "rollback_transaction", "load_account",
    "load_balance", "create_checkout_session", "confirm_order_status", "move_file", "move_card", "bill_lookup",
    "simulate_payment", "查詢付款狀態", "支付記錄", "cancel_order"])
def test_names_that_only_sound_like_money_stay_fine(name):
    assert not moves_money(name, {"id": 1})


# --------------------------------------------------------------- 4 and 5: project names
def test_look_alike_letters_are_one_name():
    assert same_name("аcme") == same_name("Acme") == same_name("АСМЕ") == "acme"  # Cyrillic а; all Cyrillic capitals
    assert latin("отдел") == "отдел" and latin("λόγος") == "λόγος" and latin("café") == "café"
    assert latin("сахар", mixed_only=True) == "сахар"  # a Russian word stays one
    assert slug("bооkkeeper") == "bookkeeper" and slug("сахар") == "сахар"
    assert clean_name("会计") == "会计"


def _hdr(project: str, agent: str = "worker") -> dict[bytes, bytes]:
    return {b"x-haltdog-agent": agent.encode(), b"x-haltdog-project": project.encode()}


async def test_a_paused_project_is_paused_in_look_alike_letters_too(tmp_path):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce", allowed_projects=["acme", "beta*"]) as (app, client):
        await app.state.wd.pause_project("acme", "dashboard")
        r = await client.post("/anthropic/v1/messages", headers=_hdr("аcmе"), json=anthropic_body())
        assert r.status_code == 403 and r.headers["x-haltdog-blocked"] == "project_paused"
        assert app.state.wd.project_budget("аcme") == app.state.wd.project_budget("acme")
        r = await client.post("/anthropic/v1/messages", headers=_hdr("bеta-2"), json=anthropic_body())
        assert r.status_code == 200
    assert len(up.requests) == 1


LONG = "Go through every invoice from March and match it to a payment, then write the list."


def _conv(*more):
    return anthropic_body([{"role": "user", "content": LONG}, *more])


GO_ON = ({"role": "assistant", "content": "Working on it."}, {"role": "user", "content": "go on"})


@pytest.mark.parametrize("why", ["paused", "budget"])
async def test_naming_another_running_project_is_no_way_out_of_a_stop(tmp_path, why):
    up = _ok()
    async with running_app(tmp_path, up, mode="enforce", project_budgets={"acme": 1.0}) as (app, client):
        wd = app.state.wd
        assert (await client.post("/anthropic/v1/messages", headers=_hdr("beta", "other"),
                                  json=anthropic_body())).status_code == 200  # beta runs already
        assert (await client.post("/anthropic/v1/messages", headers=_hdr("acme"), json=_conv())).status_code == 200
        if why == "paused":
            await wd.pause_project("acme", "dashboard")
        else:
            wd.cost_today_project["acme"] = 5.0
        calls = len(up.requests)
        r = await client.post("/anthropic/v1/messages", headers=_hdr("beta"), json=_conv(*GO_ON))
        assert r.status_code == 403 and len(up.requests) == calls, r.text
        # the same job begun anew for beta is beta's own
        assert (await client.post("/anthropic/v1/messages", headers=_hdr("beta"), json=_conv())).status_code == 200


async def test_one_prompt_run_for_several_projects_keeps_running_for_the_others(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        for project in ("acme", "beta"):
            assert (await client.post("/anthropic/v1/messages", headers=_hdr(project), json=anthropic_body())).status_code == 200
        for project in ("acme", "beta"):
            for more in ((), GO_ON):
                r = await client.post("/anthropic/v1/messages", headers=_hdr(project), json=_conv(*more))
                assert r.status_code == 200
        await app.state.wd.pause_project("acme", "dashboard")
        assert (await client.post("/anthropic/v1/messages", headers=_hdr("beta"), json=_conv(*GO_ON))).status_code == 200
        assert (await client.post("/anthropic/v1/messages", headers=_hdr("acme"), json=_conv(*GO_ON))).status_code == 403


# --------------------------------------------------------------- 6: agents passing one conversation round
def _hand(engine, actor, tool, n, project=None, first=LONG, args=None):
    req = RequestInfo(protocol="openai", kind="chat", model="gpt-4o", first_user_text=first, body_hash=f"{actor}{n}",
                      tools_available=3)
    sigs, _ = engine.evaluate(StepInput(
        session_id=f"s-{actor}", actor_id=actor, request=req, output_text="", stop_reason="tool_use",
        tool_calls=[ToolCall(name=tool, args=json.dumps(args or {}), id=f"x{n}")], input_tokens=2000,
        output_tokens=100, cost_usd=0.01, ts=9_000_000.0 + n * 5, project=project), Guardrails())
    return [(n, s.severity, s.scope) for s in sigs if s.rule_id == "C1"]


def test_two_agents_without_a_project_passing_one_conversation_back_and_forth():
    engine, fired = RuleEngine(), []
    for n in range(1, 13):
        actor, tool = ("triage", "transfer_to_billing") if n % 2 else ("billing", "transfer_to_triage")
        fired += _hand(engine, actor, tool, n)
    assert fired[0] == (6, "warn", "session") and next(f for f in fired if f[1] == "critical")[0] == 10


def test_different_conversations_of_two_agents_are_not_a_loop():
    engine, fired = RuleEngine(), []
    for n in range(1, 25):
        actor, tool = ("triage", "transfer_to_billing") if n % 2 else ("billing", "transfer_to_triage")
        fired += _hand(engine, actor, tool, n, first=f"Customer {n // 2}: my March invoice shows the wrong company name")
    assert fired == []


@pytest.mark.parametrize("project", ["acme", None])
def test_a_ring_of_three_agents_is_a_loop_too(project):
    engine, fired = RuleEngine(), []
    ring = [("a", "handoff_to_b"), ("b", "handoff_to_c"), ("c", "handoff_to_a")]
    for n in range(1, 19):
        fired += _hand(engine, *ring[(n - 1) % 3], n, project=project)
    assert fired[0][:2] == (9, "warn")
    assert next(f for f in fired if f[1] == "critical") == (15, "critical", "project" if project else "session")


def test_a_crew_working_through_different_tasks_in_turn_is_fine():
    engine, fired = RuleEngine(), []
    for n in range(1, 31):
        who = ("writer", "editor", "publisher")[n % 3]
        fired += _hand(engine, "manager", "delegate_task", n, project="acme", args={
            "to": who, "task": f"{['Draft', 'Check', 'Post'][n % 3]} article {n}: {'%x' % (n * 7919 ** 3)} "
                               f"{'%x' % (n * 104729 ** 2)}"})
    assert not [f for f in fired if f[1] == "critical"]


# --------------------------------------------------------------- 7: Australian numbers split in odd ways
TFN, MEDICARE = ("123", "456", "782"), ("2123", "45670", "1")


@pytest.mark.parametrize("sep", [".", "  ", " - ", "/", "_", "\t", ",", " . ", "\u00a0\u00a0", "\u2013", " \u2013 ", "|",
                                 "\u3000", ":"])
@pytest.mark.parametrize(("label", "parts", "kind", "code"), [
    ("TFN: ", TFN, "tax file number", "TFN"), ("稅號 ", TFN, "tax file number", "TFN"),
    ("Medicare no. ", MEDICARE, "Medicare number", "MEDICARE")])
def test_an_australian_number_however_it_is_split(sep, label, parts, kind, code):
    text = f"{label}{sep.join(parts)}, thanks"
    assert find_personal_ids(text) == [kind]
    assert [c for _a, _b, c in personal_id_spans(text)] == [code]
    assert parts[1] not in mask(text) and "thanks" in mask(text)


@pytest.mark.parametrize("text", ["TFN: 1 2 3 4 5 6 7 8 2", "tax file number 12 34 56 78 2", "TFN 123.456.782, 45 years"])
def test_a_tax_file_number_in_other_groups(text):
    assert find_personal_ids(text) == ["tax file number"]


@pytest.mark.parametrize("text", ["version 123.456.782", "pay 123,456,782 dollars", "TFN: 123.456.789", "at 12:34:56.782",
                                  "Our TFN is with the accountant. " + "x " * 30 + "123.456.782",
                                  "TFN pending; host 192.168.1.20 port 8787"])
def test_other_numbers_with_dots_and_commas_stay(text):
    assert find_personal_ids(text) == [] and mask(text) == text


# --------------------------------------------------------------- 8: an agent paused during its first call
async def test_an_agent_can_be_paused_while_its_first_call_is_under_way(tmp_path):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        wd = app.state.wd
        wd.prepare("anthropic", "anthropic", RequestInfo(protocol="anthropic", kind="chat"),
                   {"x-haltdog-agent": "Newbie"})  # sent, not answered yet
        assert (await client.post("/api/v1/agents/newbie/pause")).status_code == 200
        assert (await client.post("/api/v1/agents/nobody/pause")).status_code == 404
        assert (await wd.repo.get_actor("newbie"))["paused"]  # it holds after a restart
        r = await client.post("/anthropic/v1/messages", headers={"x-haltdog-agent": "Newbie"}, json=anthropic_body())
        assert r.headers["x-haltdog-blocked"] == "agent_paused"
        assert (await client.post("/api/v1/agents/newbie/resume")).status_code == 200
    async with running_app(tmp_path, _ok(), mode="enforce") as (_app, client):
        r = await client.post("/anthropic/v1/messages", headers={"x-haltdog-agent": "Newbie"}, json=anthropic_body())
        assert r.status_code == 200


# --------------------------------------------------------------- 9: view-only sessions, webhook addresses
async def test_a_made_up_or_ended_session_reads_nothing(tmp_path):
    async with running_app(tmp_path, _ok()) as (app, client):
        client.headers.pop("x-haltdog-token")
        sessions = app.state.browser_sessions
        ended = sessions.start(apikey.READ)
        sessions.end(ended)
        for sid in ("read", apikey.READ, "a" * 43, ended, sessions._h(sessions.start(apikey.READ))):
            r = await client.get("/api/v1/agents", headers={"cookie": f"{apikey.SESSION_COOKIE}={sid}"})
            assert r.status_code in (401, 403), sid
        real = sessions.start(apikey.READ)
        cookie = {"cookie": f"{apikey.SESSION_COOKIE}={real}"}
        assert (await client.get("/api/v1/agents", headers=cookie)).status_code == 200
        assert (await client.post("/api/v1/panic", headers=cookie, json={"on": True})).status_code in (401, 403)


async def test_the_audit_log_keeps_no_webhook_secret(tmp_path):
    secret = "https://hooks.slack.com/services/T000/B000/abcdefSECRETwxyz"
    async with running_app(tmp_path, _ok()) as (app, client):
        assert (await client.put("/api/v1/settings", json={"webhook_url": secret})).status_code == 200
        assert app.state.wd.settings.webhook_url == secret  # still used in full
        rows = await app.state.wd.repo.audit_rows()
        assert "hooks.slack.com" in json.dumps(rows) and "SECRET" not in json.dumps(rows)
        await app.state.wd.repo.audit("dashboard", "settings_changed", {"webhook_url": secret})  # as 0.5.1 wrote it
        said = (await client.get("/api/v1/audit")).json()
        assert "SECRET" not in json.dumps(said) and said["valid"]


# --------------------------------------------------------------- 10: setup --no-service, and copies without npx
def _setup(monkeypatch, capsys, tmp_path, running: bool, *more: str) -> str:
    monkeypatch.setattr(cli.Path, "home", lambda: tmp_path)
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path / ".haltdog"))
    monkeypatch.setattr(cli, "_boot", lambda _base: "b1" if running else None)
    monkeypatch.setattr(cli, "_at_the_screen", lambda: True)
    opened: list[str] = []
    monkeypatch.setattr(cli, "_unlock_link", lambda _s: opened.append("x") or "http://x")
    monkeypatch.setattr("webbrowser.open", lambda _u: True)
    monkeypatch.setattr(sys, "argv", ["haltdog", "setup", "--no-service", *more])
    cli.main()
    return capsys.readouterr().out + ("OPENED" if opened else "")


def test_setup_without_the_service_says_that_nothing_runs_yet(tmp_path, monkeypatch, capsys):
    said = _setup(monkeypatch, capsys, tmp_path, False)
    assert "Start it now and keep it running" in said and "haltdog run" in said and "OPENED" not in said
    assert "Until then the agents" in said and "Until then" not in _setup(monkeypatch, capsys, tmp_path, False, "--no-agents")


def test_setup_without_the_service_beside_a_running_haltdog(tmp_path, monkeypatch, capsys):
    said = _setup(monkeypatch, capsys, tmp_path, True)
    assert "Start it now" not in said and "OPENED" in said


def test_a_copy_started_as_a_python_module_names_commands_that_work(monkeypatch):
    monkeypatch.setattr(brand.shutil, "which", lambda name: "/bin/npx" if name == "npx" else None)
    monkeypatch.setattr(sys, "argv", ["/venv/lib/haltdog/__main__.py", "setup"])
    monkeypatch.setattr(sys, "executable", "/my venv/bin/python")
    assert brand.command("run", {}).endswith("-m haltdog run") and "/my venv/bin/python" in brand.command("run", {})
    assert brand.command("run", {"npm_execpath": "/x/npm-cli.js"}) == "npx haltdog run"
    monkeypatch.setattr(sys, "argv", ["/venv/lib/haltdog/__main__.py", "run"])  # the service
    assert brand.command("setup", {}) == "npx haltdog setup"
    monkeypatch.setattr(brand.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(sys, "argv", ["/venv/lib/haltdog/__main__.py", "setup"])
    assert brand.command("run", {}) == "haltdog run"


# --------------------------------------------------------------- 11: reading while paused
async def test_a_paused_agent_reads_no_files_and_others_do(tmp_path):
    up = _ok()
    mine, other = {"x-haltdog-agent": "worker"}, {"x-haltdog-agent": "other"}
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        assert (await client.get("/openai/v1/files/f1/content", headers=mine)).status_code == 200
        await app.state.wd.pause_actor("worker", "dashboard")
        for path in ("/openai/v1/files/f1/content", "/anthropic/v1/messages/batches/b1/results", "/openai/v1/files"):
            r = await client.get(path, headers=mine)
            assert r.headers["x-haltdog-blocked"] == "agent_paused", path
            assert (await client.get(path, headers=other)).status_code == 200
        for path in ("/openai/v1/models", "/openai/v1/models/gpt-4o", "/ollama/api/tags"):
            assert (await client.get(path, headers=mine)).status_code == 200, path
        await app.state.wd.resume_actor("worker", "dashboard")
        assert (await client.get("/openai/v1/files", headers=mine)).status_code == 200


async def test_reading_costs_nothing_extra_while_nothing_is_paused(tmp_path, monkeypatch):
    async with running_app(tmp_path, _ok(), mode="enforce") as (app, client):
        monkeypatch.setattr(app.state.wd, "prepare", lambda *a, **k: pytest.fail("looked up for nothing"))
        assert (await client.get("/openai/v1/files")).status_code == 200
