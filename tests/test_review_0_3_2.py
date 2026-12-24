"""Fixes from the code review of the 0.3.2 work (after the Day 3 tester rounds)."""

import json
import sys

import httpx
import pytest

from test_rules_golden import FAIL, Sim

pytestmark = pytest.mark.anyio
PASS = "............\n12 passed in 0.40s"
TFN = "123 456 782"


# ------------------------------------------------------------------ X09 and a gateway on this computer
async def test_a_gateway_on_localhost_is_not_a_local_model(tmp_path, monkeypatch):
    from helpers import running_app

    up = lambda r: httpx.Response(200, json={"id": "x", "object": "chat.completion", "model": "gpt-4o-mini",  # noqa: E731
                                             "choices": [{"index": 0, "finish_reason": "stop",
                                                          "message": {"role": "assistant", "content": "ok"}}],
                                             "usage": {"prompt_tokens": 5, "completion_tokens": 1}})
    async with running_app(tmp_path, up) as (app, client):
        assert (await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "enforce"})).status_code == 200
        wd = app.state.wd
        monkeypatch.setattr(wd.settings.providers["openai"], "base_url", "http://localhost:4000")  # LiteLLM
        assert wd.upstream_on_this_machine("openai")
        r = await client.post("/openai/v1/chat/completions", json={
            "model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"My TFN is {TFN}"}]})
        assert r.status_code == 403 and "tax file number" in r.text  # it would have gone on to OpenAI
        monkeypatch.setattr(wd.settings.providers["openai"], "local", True)  # a vLLM marked local
        r = await client.post("/openai/v1/chat/completions", json={
            "model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"My TFN is {TFN}"}]})
        assert r.status_code == 200


# ------------------------------------------------------------------ personal IDs: replace, then refuse again
async def test_choosing_replace_then_refuse_leaves_x09_as_it_was(tmp_path):
    from helpers import running_app

    async with running_app(tmp_path) as (app, client):
        wd = app.state.wd
        assert (await client.put("/api/v1/settings", json={"personal_id_action": "replace"})).status_code == 200
        rules = {r["rule_id"]: r for r in (await client.get("/api/v1/rules")).json()}
        assert rules["X09"]["enabled"] is True  # shown on while replace is chosen
        assert "X09" not in wd.rule_configs  # but not saved as turned on
        assert (await client.put("/api/v1/settings", json={"personal_id_action": "refuse"})).status_code == 200
        assert "X09" in wd.guardrails_for("a").disabled_rules  # opt-in again: nothing is refused
        rules = {r["rule_id"]: r for r in (await client.get("/api/v1/rules")).json()}
        assert rules["X09"]["enabled"] is False


# ------------------------------------------------------------------ S07: a lint failure after passing tests
def test_s07_a_failed_lint_after_passing_tests_is_not_about_the_tests():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "pytest -q"})
    sim.step(tool="Bash", args={"command": "ruff check ."}, result=PASS)  # pytest passed
    sim.step(text="All tests pass.", result="Found 2 errors.\nexit code 1")  # ruff failed
    assert "S07" not in sim.rules()


def test_s07_a_failed_check_counts_when_no_test_run_was_seen():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "make check"})
    sim.step(text="All tests pass.", result=FAIL)
    assert "S07" in sim.rules("warn")


# ------------------------------------------------------------------ U02: quotes and options in shell commands
@pytest.mark.parametrize(("cmd", "kinds"), [
    ("git log --format='%h & %an'", set()),
    ('grep "a; b|c" notes.txt', set()),
    ("echo 'a > b'", set()),
    ("echo '$(rm -rf x)'", set()),
    ('echo "$(rm -rf x)"', {"delete", "change"}),
    ("sudo -n rm -rf ~/build", {"delete", "change"}),
    ("sudo -u bob rm x", {"delete", "change"}),
    ("xargs -0 rm", {"delete", "change"}),
    ("timeout -s KILL 5 rm x", {"delete", "change"}),
    ("env -S 'rm -rf x'", {"delete", "change"}),
    ('bash -c "rm -rf build"', {"delete", "change"}),
    ("bash -lc 'git push'", {"publish", "change"}),
    ("sh -c 'ls -la'", set()),
    ("ls && rm x", {"delete", "change"}),
    ('git grep "TODO" $(git rev-list --all)', set()),
    ("git cat-file -p HEAD && git ls-tree HEAD", set()),
])
def test_shell_commands_are_split_where_the_shell_splits_them(cmd, kinds):
    from haltdog.rules.constraints import _shell_kinds
    assert _shell_kinds(cmd) == kinds


# ------------------------------------------------------------------ S08: /* in strings
def test_s08_a_glob_in_a_python_test_is_not_a_comment():
    from haltdog.rules.weakened import weakened
    old = 'def test_a():\n    files = glob("**/*.py")\n    assert len(files) == 3\n    assert files[0]\n'
    assert weakened("Edit", {"file_path": "tests/test_files.py", "old_string": old,
                             "new_string": old + '    more = glob("src/**/*.py")\n'}) is None
    old = 'expect(a).toBe(1);\nconst g = "**/*.ts";\nexpect(b).toBe(2);\n'
    assert weakened("Edit", {"file_path": "src/a.test.ts", "old_string": old,
                             "new_string": old + 'const h = "*/";\n'}) is None
    assert weakened("Edit", {"file_path": "src/a.test.ts", "old_string": "expect(a).toBe(1);\n",
                             "new_string": "/* expect(a).toBe(1); */\n"})  # a real block comment still counts


# ------------------------------------------------------------------ phones after Chinese text
@pytest.mark.parametrize("text", ["我的電話是98765432", "請致電 0412 345 678", "電話0412345678"])
def test_a_phone_right_after_chinese_is_masked(text):
    from haltdog.rules.mask import mask
    assert "[phone]" in mask(text)


# ------------------------------------------------------------------ hook: trial rules, the test signal
async def test_hook_records_what_a_rule_on_trial_found(tmp_path, monkeypatch):
    from haltdog.hook import SHADOW_FILE, decide
    from haltdog.rules import pack
    from helpers import running_app

    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s-1",
             "tool_input": {"command": "rm -rf ~/"}}
    async with running_app(tmp_path, lambda r: httpx.Response(200, json={})) as (app, client):
        wd = app.state.wd
        wd.rule_pack = {"version": "0.3.2", "previous": "0.3.1", "known": [],
                        "trials": {"X04": {"status": "watching", "since_ms": 1, "until_ms": 2**62}}}
        pack.save(tmp_path, wd.rule_pack)
        assert decide(event) is None  # on trial: it stops nothing
        line = json.loads((tmp_path / SHADOW_FILE).read_text(encoding="utf-8"))
        assert line["rule_id"] == "X04" and "rm -rf" not in line["summary"]
        assert await wd.ingest_hook_shadow() == 1
        assert (await wd.rule_pack_hits()) == {"X04": 1}  # the trial counts it
        # set to record only by hand: recorded too; turned off: neither stops nor records
        assert (await client.put("/api/v1/rules/X04", json={"enabled": True, "mode": "shadow"})).status_code == 200
        assert decide(event) is None and (tmp_path / SHADOW_FILE).is_file()
        (tmp_path / SHADOW_FILE).unlink()
        assert (await client.put("/api/v1/rules/X04", json={"enabled": False})).status_code == 200
        assert decide(event) is None and not (tmp_path / SHADOW_FILE).exists()


async def test_the_test_signal_adds_nothing_in_watch_only(tmp_path, monkeypatch):
    from haltdog.hook import SHADOW_FILE, decide
    from helpers import running_app

    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    async with running_app(tmp_path, lambda r: httpx.Response(200, json={})) as (app, client):
        assert (await client.post("/api/v1/mode", json={"mode": "shadow"})).status_code == 200
        for event in ({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "haltdog-test-signal",
                       "tool_input": {"command": "rm -rf ~/"}},
                      {"hook_event_name": "beforeShellExecution", "cursor_version": "haltdog-test",
                       "command": "rm -rf ~/", "conversation_id": "haltdog-test-signal"}):
            decide(event)
        monkeypatch.setenv("HALTDOG_TEST_SIGNAL", "1")
        decide({"toolName": "bash", "toolArgs": json.dumps({"command": "rm -rf ~/"})})
        assert not (tmp_path / SHADOW_FILE).exists()


def test_windows_hook_line_with_a_space_in_the_path(tmp_path, monkeypatch):
    from haltdog import connections

    seen = {}

    def run(argv, **kw):
        seen["argv"], seen["env"] = argv, kw.get("env") or {}
        raise FileNotFoundError

    monkeypatch.setattr(connections.os, "name", "nt")
    monkeypatch.setattr(connections.subprocess, "run", run)
    connections.run_hook("Claude Code", '"C:\\Users\\Jo Smith\\.haltdog\\haltdog.exe" hook')
    assert seen["argv"] == ["C:\\Users\\Jo Smith\\.haltdog\\haltdog.exe", "hook"]
    assert seen["env"].get("HALTDOG_TEST_SIGNAL") == "1"


# ------------------------------------------------------------------ database addresses from hosts
@pytest.mark.parametrize(("given", "used"), [
    ("postgres://u:p@h/db?sslmode=require&channel_binding=require", "postgresql+asyncpg://u:p@h/db?ssl=require"),
    ("postgresql://u:p@h:5432/db?application_name=x&connect_timeout=5", "postgresql+asyncpg://u:p@h:5432/db"),
    ("postgresql+asyncpg://u:p@h/db?command_timeout=60", "postgresql+asyncpg://u:p@h/db?command_timeout=60"),
    ("sqlite:///x.db", "sqlite+aiosqlite:///x.db"),
])
def test_host_database_addresses_connect_with_asyncpg(given, used):
    from haltdog.config import database_url
    assert database_url(given) == used


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX quoting")
def test_ssl_reaches_asyncpg_as_its_own_argument():
    pytest.importorskip("asyncpg")
    from sqlalchemy.engine import make_url
    from sqlalchemy.ext.asyncio import create_async_engine

    from haltdog.config import database_url
    url = database_url("postgres://u:p@h/db?sslmode=require&channel_binding=require")
    _, kw = create_async_engine(url).dialect.create_connect_args(make_url(url))
    assert kw["ssl"] == "require" and "sslmode" not in kw and "channel_binding" not in kw


# ------------------------------------------------------------------ rule notes after an upgrade from 0.3.1 or older
async def test_an_upgrade_from_a_version_without_the_rule_pack_shows_the_notes(tmp_path):
    from haltdog.rules import pack
    from helpers import running_app

    assert pack.on_start(tmp_path / "new", ["A1"], "0.3.2", configured=[], default_off=[], now_ms=1)[0]["previous"] == ""
    async with running_app(tmp_path) as (app, client):  # a folder 0.3.1 used: it has agents, no rule-pack.json
        await app.state.wd.repo.upsert_actor("agent-1", "Agent 1")
    (tmp_path / pack.FILE).unlink()
    async with running_app(tmp_path) as (app, client):
        pk = (await client.get("/api/v1/rules/pack")).json()
        assert pk["previous"] == "" and any(n["version"] == "0.3.1" for n in pk["notes"]) and not pk["trials"]
    state = pack.on_start(tmp_path, ["A1"], "9.9.9", configured=[], default_off=[], now_ms=2)[0]
    assert state["previous"] != "0.3.0" and "previous_unknown" not in state  # the next upgrade knows its version


# ------------------------------------------------------------------ D3-P1-08 closed: "replace" alone, every protocol
@pytest.mark.parametrize("mode", ["enforce", "shadow"])
@pytest.mark.parametrize("which", range(4))
async def test_replace_alone_keeps_a_tfn_and_a_card_from_every_provider(tmp_path, mode, which):
    """Only Settings > personal IDs = replace (X09 never turned on by hand), in Protect and Watch only (whole-app modes):
    the provider never sees the TFN or the card number, and the agent gets them back."""
    from test_customer_reply import _read_back
    from test_pseudonyms import CARD, STREAMS, TFN, Upstream, _with_text
    from helpers import running_app

    protocol, path, kind, body, stream = STREAMS[which]
    seen = []

    def answer(request):
        seen.append(request.content)
        content, media = stream()
        return httpx.Response(200, content=content, headers={"content-type": media})

    hdr = {"authorization": "Bearer k", "x-goog-api-key": "k", "x-haltdog-agent": "bookkeeper",
           "x-haltdog-session": f"s-{protocol}{kind}{mode}"}
    async with running_app(tmp_path, Upstream(answer), mode=mode) as (app, client):
        assert (await client.put("/api/v1/settings", json={"personal_id_action": "replace"})).status_code == 200
        assert "X09" not in app.state.wd.rule_configs
        r = await client.post(path, headers=hdr, json=_with_text(protocol, kind, body,
                                                                 f"Lodge TFN {TFN} and charge card {CARD}"))
        assert r.status_code == 200, r.text
        assert seen and TFN.encode() not in seen[-1] and b"4111" not in seen[-1] and b"[TFN_1]" in seen[-1]
        acc = _read_back(protocol, kind, r.content, r.headers["content-type"].split(";")[0])
        assert acc.text.endswith(f"Lodged {TFN}; charged {CARD}.")


@pytest.mark.parametrize("mode", ["enforce", "shadow"])
async def test_replace_alone_on_anthropic(tmp_path, mode):
    from helpers import Upstream, anthropic_body, anthropic_json, running_app
    from test_pseudonyms import CARD, TFN

    def answer(request):
        assert TFN.encode() not in request.content and b"4111" not in request.content
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Charged [CARD_1] for [TFN_1]."}]))

    up = Upstream(answer)
    hdr = {"x-api-key": "k", "x-haltdog-agent": "bookkeeper", "x-haltdog-session": "a-" + mode}
    async with running_app(tmp_path, up, mode=mode) as (app, client):
        assert (await client.put("/api/v1/settings", json={"personal_id_action": "replace"})).status_code == 200
        r = await client.post("/anthropic/v1/messages", headers=hdr, json=anthropic_body(
            [{"role": "user", "content": f"TFN {TFN}, card {CARD}"}]))
        assert r.status_code == 200, r.text
        assert r.json()["content"][0]["text"] == f"Charged {CARD} for {TFN}."
