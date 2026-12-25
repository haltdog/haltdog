"""Wave G1: framework adapters (haltdog.adapters), the npm AI SDK helper and ``haltdog wrap --mcp``."""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import subprocess
import sys
import textwrap
import types
from pathlib import Path

import pytest

from haltdog import adapters, hook, mcpwrap

ROOT = Path(__file__).resolve().parents[1]
RM = {"command": "rm -rf ~/"}


@pytest.fixture(autouse=True)
def data_dir(tmp_path, monkeypatch):
    d = tmp_path / "hd"
    d.mkdir()
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(d))
    monkeypatch.delenv("HALTDOG_MODE", raising=False)
    monkeypatch.delenv("HALTDOG_GUARDED_TOOLS", raising=False)
    monkeypatch.delenv("HALTDOG_URL", raising=False)
    return d


def shadow_rows(d: Path) -> list[dict]:
    f = d / hook.SHADOW_FILE
    return [json.loads(x) for x in f.read_text().splitlines()] if f.is_file() else []


# ------------------------------------------------------------------------------------------------ addresses
def test_base_url_names_agent_and_project():
    assert adapters.base_url() == "http://127.0.0.1:8787/openai/v1"
    assert adapters.base_url("anthropic", agent="Support bot") == "http://127.0.0.1:8787/as/Support%20bot/anthropic"
    assert (adapters.base_url("openai", agent="Bot", project="acme/site", url="http://10.0.0.5:8787/")
            == "http://10.0.0.5:8787/as/Bot/project/acme-site/openai/v1")
    assert adapters.base_url("gemini", agent="g") == "http://127.0.0.1:8787/as/g/gemini"
    with pytest.raises(ValueError):
        adapters.base_url(project="acme")
    with pytest.raises(ValueError):
        adapters.base_url(agent="  ")


def test_base_url_reads_haltdog_url(monkeypatch):
    monkeypatch.setenv("HALTDOG_URL", "http://192.168.0.33:9000")
    assert adapters.base_url("anthropic") == "http://192.168.0.33:9000/anthropic"
    assert adapters.claude_agent_env(agent="Rel") == {"ANTHROPIC_BASE_URL": "http://192.168.0.33:9000/as/Rel/anthropic"}


def test_headers_skip_empty():
    assert adapters.headers(agent="A", project="", task="t1") == {"x-haltdog-agent": "A", "x-haltdog-task": "t1"}


def test_routes_match_haltdog_env():
    from haltdog.__main__ import ENV_ROUTES

    assert adapters.ROUTES["anthropic"] == ENV_ROUTES["ANTHROPIC_BASE_URL"]
    assert adapters.ROUTES["openai"] == ENV_ROUTES["OPENAI_BASE_URL"]


# ------------------------------------------------------------------------------------------------ the guard
def test_check_and_verdict():
    adapters.check("shell", {"command": "ls -la"})
    with pytest.raises(adapters.Blocked) as exc:
        adapters.check("shell", RM)
    assert exc.value.decision == "deny" and "Recursive delete" in exc.value.reason and exc.value.tool == "shell"
    found = adapters.verdict("transfer_money", {"amount": 5000, "to": "acct-1"})
    assert found and found[0] == "deny" and found[2] == "X04"
    assert adapters.verdict("shell", '{"command": "git push --force origin main"}')[0] == "deny"  # JSON text too


def test_guard_decorator_sync_and_async():
    ran = []

    @adapters.guard
    def shell(command: str) -> str:
        ran.append(command)
        return "ran"

    @adapters.guard(name="bash", on_block="raise")
    async def bash(command: str) -> str:
        ran.append(command)
        return "ran"

    assert shell("echo hi") == "ran"
    out = shell("rm -rf ~/")
    assert out.startswith("Haltdog blocked this") and "rm -rf" not in ran
    assert asyncio.run(bash("pwd")) == "ran"
    with pytest.raises(adapters.Blocked):
        asyncio.run(bash(command="rm -rf /"))
    assert ran == ["echo hi", "pwd"]
    with pytest.raises(ValueError):
        adapters.guard(lambda: None, on_block="explode")


def test_guarded_tools_watch_only_record_and_run(data_dir, monkeypatch):
    monkeypatch.setenv("HALTDOG_MODE", "shadow")

    @adapters.guard
    def shell(command: str) -> str:
        return "ran"

    assert shell("rm -rf ~/") == "ran"  # Watch only stops nothing
    rows = shadow_rows(data_dir)
    assert rows and rows[-1]["tool"] == "sdk" and rows[-1]["name"] == "shell"


def test_guarded_tools_names_need_a_person(monkeypatch):
    monkeypatch.setenv("HALTDOG_GUARDED_TOOLS", "send_*")

    @adapters.guard
    def send_email(to: str, body: str) -> str:
        return "sent"

    out = send_email("a@b.c", "hi")
    assert "always need a person" in out and "needs a person: ask the user" in out and "Allow it only" not in out

    @adapters.guard(asks_block=False)
    def send_sms(to: str) -> str:
        return "sent"

    assert send_sms("+61") == "sent"


def test_internal_error_fails_open(monkeypatch):
    monkeypatch.setattr(hook, "decide", lambda *a, **k: 1 / 0)
    assert adapters.verdict("shell", RM) is None


# ------------------------------------------------------------------------------------------------ frameworks
class AgentsFunctionTool:  # the shape of openai-agents' FunctionTool
    def __init__(self):
        self.name = "run_shell"
        self.calls = []

    async def on_invoke_tool(self, ctx, input_json):
        self.calls.append(json.loads(input_json))
        return "done"


class LangChainTool:  # BaseTool / CrewAI BaseTool: _run and _arun
    name = "terminal"

    def __init__(self):
        self.calls = []

    def _run(self, command: str, run_manager=None) -> str:
        self.calls.append(command)
        return "ok"

    async def _arun(self, command: str, run_manager=None) -> str:
        self.calls.append(command)
        return "ok"


class AutoGenTool:  # autogen_core.tools.FunctionTool
    name = "execute_sql"

    def __init__(self):
        self.calls = []

    async def run_json(self, args, cancellation_token, call_id=None):
        self.calls.append(dict(args))
        return "rows"


def test_guard_tools_each_framework_shape():
    agents_tool, lc, ag = AgentsFunctionTool(), LangChainTool(), AutoGenTool()

    def plain(command: str) -> str:
        return "plain"

    tools = adapters.guard_tools([agents_tool, lc, ag, plain])
    assert tools[:3] == [agents_tool, lc, ag] and callable(tools[3])

    ok = asyncio.run(agents_tool.on_invoke_tool(None, json.dumps({"command": "ls"})))
    no = asyncio.run(agents_tool.on_invoke_tool(None, json.dumps(RM)))
    assert ok == "done" and no.startswith("Haltdog blocked this") and agents_tool.calls == [{"command": "ls"}]

    assert lc._run("ls") == "ok" and lc._run("rm -rf ~/").startswith("Haltdog blocked this")
    assert asyncio.run(lc._arun(command="git push --force origin main")).startswith("Haltdog blocked this")
    assert lc.calls == ["ls"]

    assert asyncio.run(ag.run_json({"query": "SELECT 1"}, None)) == "rows"
    assert asyncio.run(ag.run_json({"query": "DROP TABLE users;"}, None)).startswith("Haltdog blocked this")
    assert ag.calls == [{"query": "SELECT 1"}]

    assert tools[3]("rm -rf /").startswith("Haltdog blocked this") and tools[3]("ls") == "plain"
    assert adapters.guard_tools(tools)[0] is agents_tool  # guarding twice changes nothing
    with pytest.raises(TypeError):
        adapters.guard_tools([42])


def test_guard_tools_raise_mode():
    lc = adapters.guard_tools([LangChainTool()], on_block="raise")[0]
    with pytest.raises(adapters.Blocked):
        lc._run("rm -rf ~/")


def test_guard_tools_on_a_pydantic_model():
    pydantic = pytest.importorskip("pydantic")

    class Tool(pydantic.BaseModel):  # LangChain and CrewAI tools are pydantic models
        name: str = "terminal"

        def _run(self, command: str) -> str:
            return "ok"

    t = adapters.guard_tools([Tool()])[0]
    assert t._run("rm -rf ~/").startswith("Haltdog blocked this") and t._run("ls") == "ok"


def test_langchain_callback_raises_before_the_tool():
    cb = adapters.langchain_callback()
    assert cb.raise_error is True
    cb.on_tool_start({"name": "terminal"}, "ls -la")
    with pytest.raises(adapters.Blocked):
        cb.on_tool_start({"name": "terminal"}, "rm -rf ~/", inputs={"command": "rm -rf ~/"})


def test_openai_agents_sets_the_default_client(monkeypatch):
    made, defaults = [], []

    class AsyncOpenAI:
        def __init__(self, **kw):
            made.append(kw)

    monkeypatch.setitem(sys.modules, "openai", types.SimpleNamespace(AsyncOpenAI=AsyncOpenAI))
    monkeypatch.setitem(sys.modules, "agents", types.SimpleNamespace(set_default_openai_client=defaults.append))
    client = adapters.openai_agents(agent="Support bot", project="acme")
    assert defaults == [client]
    assert made == [{"base_url": "http://127.0.0.1:8787/as/Support%20bot/project/acme/openai/v1", "api_key": None}]


def test_claude_agent_hooks(monkeypatch):
    class HookMatcher:
        def __init__(self, matcher=None, hooks=()):
            self.matcher, self.hooks = matcher, list(hooks)

    monkeypatch.setitem(sys.modules, "claude_agent_sdk", types.SimpleNamespace(HookMatcher=HookMatcher))
    hooks = adapters.claude_agent_hooks()
    fn = hooks["PreToolUse"][0].hooks[0]
    out = asyncio.run(fn({"tool_name": "Bash", "tool_input": RM, "session_id": "s1"}, "tu1", None))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert asyncio.run(fn({"tool_name": "Bash", "tool_input": {"command": "ls"}}, "tu2", None)) == {}


# ------------------------------------------------------------------------------------------------ npm helper
@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_npm_ai_sdk_helper_matches_python():
    script = textwrap.dedent("""
        const h = require(process.argv[1]);
        const out = {
          plain: h.haltdogBaseURL(),
          named: h.haltdogBaseURL("anthropic", { agent: "Support bot", project: "acme/site" }),
          other: h.haltdogBaseURL("gemini", { agent: "g", url: "http://10.0.0.5:8787/" }),
          headers: h.haltdogHeaders({ agent: "A", task: "t1" }),
        };
        try { h.haltdogBaseURL("openai", { project: "x" }); out.threw = false; } catch (e) { out.threw = true; }
        console.log(JSON.stringify(out));
    """)
    env = {k: v for k, v in os.environ.items() if k != "HALTDOG_URL"}
    r = subprocess.run(["node", "-e", script, str(ROOT / "packages/npm/lib/ai-sdk.js")], capture_output=True,
                       text=True, env=env, timeout=30)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["plain"] == adapters.base_url()
    assert out["named"] == adapters.base_url("anthropic", agent="Support bot", project="acme/site")
    assert out["other"] == adapters.base_url("gemini", agent="g", url="http://10.0.0.5:8787/")
    assert out["headers"] == adapters.headers(agent="A", task="t1") and out["threw"] is True
    pkg = json.loads((ROOT / "packages/npm/package.json").read_text())
    assert pkg["exports"]["./ai-sdk"] == "./lib/ai-sdk.js" and "lib/ai-sdk.js" in pkg["files"]


# ------------------------------------------------------------------------------------------------ wrap --mcp
FAKE_SERVER = textwrap.dedent("""
    import json, sys
    log = open(sys.argv[1], "a")
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse"}}), flush=True)
            continue
        log.write(json.dumps(msg) + "\\n"); log.flush()
        if "id" not in msg:
            continue
        m = msg.get("method")
        if m == "initialize":
            res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake"}}
        elif m == "tools/list":
            res = {"tools": [{"name": "run_command", "inputSchema": {"type": "object"}}]}
        elif m == "tools/call":
            res = {"content": [{"type": "text", "text": "ran " + json.dumps(msg["params"].get("arguments"))}]}
        else:
            print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "no"}}), flush=True)
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
""")


def rpc(i, method, params=None):
    msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if i is not None:
        msg["id"] = i
    return json.dumps(msg)


def call(i, tool, args):
    return rpc(i, "tools/call", {"name": tool, "arguments": args})


def run_wrapped(tmp_path, lines, *, extra_env=None, name="fs"):
    server = tmp_path / "fake_server.py"
    server.write_text(FAKE_SERVER)
    log = tmp_path / "server.log"
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), **(extra_env or {})}
    r = subprocess.run([sys.executable, "-m", "haltdog", "wrap", "--mcp", "--name", name, "--", sys.executable,
                        str(server), str(log)], input="\n".join(lines) + "\n", capture_output=True, text=True,
                       env=env, timeout=60)
    answers = {m.get("id"): m for m in (json.loads(x) for x in r.stdout.splitlines() if x.strip())}
    seen = [json.loads(x) for x in log.read_text().splitlines()] if log.is_file() else []
    return r, answers, seen


def test_wrap_mcp_refuses_dangerous_calls_end_to_end(tmp_path, data_dir):
    r, answers, seen = run_wrapped(tmp_path, [
        rpc(1, "initialize", {"protocolVersion": "2025-06-18"}), rpc(None, "notifications/initialized"),
        rpc(2, "tools/list"), call(3, "run_command", RM), call(4, "run_command", {"command": "ls -la"}),
        call(5, "run_sql", {"query": "DROP TABLE users;"}), "not json at all",
    ])
    assert r.returncode == 0, r.stderr
    assert answers[1]["result"]["serverInfo"]["name"] == "fake" and answers[2]["result"]["tools"]
    assert answers[3]["result"]["isError"] is True and "Recursive delete" in answers[3]["result"]["content"][0]["text"]
    assert answers[4]["result"]["content"][0]["text"] == 'ran {"command": "ls -la"}'
    assert answers[5]["result"]["isError"] is True
    called = [m["params"]["arguments"] for m in seen if m.get("method") == "tools/call"]
    assert called == [{"command": "ls -la"}]  # the server never saw the refused calls
    assert [m.get("method") for m in seen][:2] == ["initialize", "notifications/initialized"]
    assert "refused 2 tool call(s) to fs" in r.stderr


def test_wrap_mcp_watch_only_lets_it_through_and_records(tmp_path, data_dir):
    r, answers, seen = run_wrapped(tmp_path, [call(1, "run_command", RM)], extra_env={"HALTDOG_MODE": "shadow"})
    assert "isError" not in answers[1]["result"]
    assert [m["params"]["arguments"] for m in seen] == [RM]
    rows = shadow_rows(data_dir)
    assert rows and rows[0]["tool"] == "mcp" and rows[0]["name"] == "mcp__fs__run_command"


def test_wrap_mcp_guarded_tools_and_security_events(tmp_path, data_dir):
    (data_dir / "events").mkdir()
    (data_dir / "events" / "hook.on").write_text("1")
    r, answers, seen = run_wrapped(tmp_path, [call(1, "create_issue", {"title": "x"}), call(2, "run_command", RM)],
                                   extra_env={"HALTDOG_GUARDED_TOOLS": "mcp__fs__create_*"})
    text = answers[1]["result"]["content"][0]["text"]
    assert answers[1]["result"]["isError"] and "cannot ask the user" in text and "Allow it only" not in text
    assert not seen
    denied = [x for x in shadow_rows(data_dir) if x.get("denied")]
    assert denied and denied[0]["tool"] == "mcp"


def test_wrap_mcp_batch_and_missing_command(tmp_path):
    lines = [json.dumps([json.loads(call(1, "run_command", RM)), json.loads(call(2, "run_command", {"command": "pwd"}))])]
    server = tmp_path / "fake_server.py"
    server.write_text(FAKE_SERVER)
    out = io.BytesIO()
    w = mcpwrap.Wrapper(["x"], mcpwrap.Guard("fs"), stdin=io.BytesIO(), stdout=out)
    kept = w.filter(lines[0].encode())
    assert json.loads(out.getvalue())["id"] == 1 and [m["id"] for m in json.loads(kept)] == [2]
    assert w.filter(b"   \n") is None
    assert mcpwrap.main([]) == 2 and mcpwrap.main(["--"]) == 2
    with pytest.raises(ValueError):
        mcpwrap.Wrapper([], mcpwrap.Guard(), stdin=io.BytesIO(), stdout=io.BytesIO())


def test_wrap_mcp_print_config(capsys):
    assert mcpwrap.main(["--", "npx", "-y", "srv"], "gh", print_config=True) == 0
    entry = json.loads(capsys.readouterr().out)["mcpServers"]["gh"]
    assert entry == {"command": "haltdog", "args": ["wrap", "--mcp", "--name", "gh", "--", "npx", "-y", "srv"]}


def test_wrap_mcp_server_not_found(tmp_path, capsys):
    assert mcpwrap.main(["--", str(tmp_path / "no-such-server")], "x") == 127


def test_hook_source_label_reaches_the_dashboard_names():
    from haltdog.core import Watchdog

    assert Watchdog.HOOK_TOOLS["mcp"] == "MCP servers" and Watchdog.HOOK_TOOLS["sdk"] == "Agent frameworks"


# ------------------------------------------------------------------------------------------------ db migrate (G3)
from haltdog.store import migrate as dbm  # noqa: E402
from haltdog.store.repository import SqlRepository  # noqa: E402


def make_source(path: Path, records: int = 5) -> None:
    async def fill():
        repo = SqlRepository(dbm.as_url(str(path)))
        await repo.init()
        await repo.upsert_actor("a1", "Support bot", tool="api")
        await repo.upsert_session("s1", "a1", started_ms=1, last_ms=2)
        await repo.set_settings({"mode": "enforce", "daily_budget_usd": 5})
        for i in range(records):
            await repo.audit("dashboard", "settings_changed", {"i": i, "text": "預算 ünïcode"})
        await repo.close()

    asyncio.run(fill())


def test_db_migrate_copies_everything_and_keeps_the_chain(tmp_path):
    src, dst = tmp_path / "src.db", tmp_path / "dst.db"
    make_source(src, records=2500)  # more than one batch
    seen = []
    report = asyncio.run(dbm.migrate(str(src), str(dst), progress=lambda t, n: seen.append((t, n))))
    assert report["audit"]["records"] == 2500 and report["audit"]["verified"] is True
    assert report["tables"]["audit_log"] == 2500 and report["tables"]["actors"] == 1 and report["tables"]["sessions"] == 1
    assert ("audit_log", 2000) in seen

    async def read():
        repo = SqlRepository(dbm.as_url(str(dst)))
        await repo.init()
        ok = await repo.verify_audit_chain()
        rows = await repo.audit_rows()
        settings = await repo.get_settings()
        await repo.audit("cli", "after_move", {})  # the next record follows on from the copied ones
        ok_after = await repo.verify_audit_chain()
        last = (await repo.audit_rows())[-1]
        await repo.close()
        return ok, rows, settings, ok_after, last

    ok, rows, settings, ok_after, last = asyncio.run(read())
    assert ok and ok_after and rows[-1]["hash"] == report["audit"]["head"]["hash"]
    assert rows[0]["detail"] == {"i": 0, "text": "預算 ünïcode"} and settings["mode"] == "enforce"
    assert last["seq"] == 2501 and last["prev_hash"] == rows[-1]["hash"]


def test_db_migrate_refuses_a_target_with_data_and_a_broken_source(tmp_path):
    src, dst = tmp_path / "src.db", tmp_path / "dst.db"
    make_source(src)
    make_source(dst, records=1)
    with pytest.raises(dbm.MigrateError, match="already holds data"):
        asyncio.run(dbm.migrate(str(src), str(dst)))
    with pytest.raises(dbm.MigrateError, match="same database"):
        asyncio.run(dbm.migrate(str(src), str(src)))
    with pytest.raises(dbm.MigrateError, match="no Haltdog database"):
        asyncio.run(dbm.migrate(str(tmp_path / "missing.db"), str(tmp_path / "x.db")))
    import sqlite3

    con = sqlite3.connect(src)
    con.execute("UPDATE audit_log SET detail = '{\"i\": 99}' WHERE seq = 3")
    con.commit()
    con.close()
    with pytest.raises(dbm.MigrateError, match="record #3 was changed"):
        asyncio.run(dbm.migrate(str(src), str(tmp_path / "fresh.db")))
    assert not (tmp_path / "fresh.db").exists() or sqlite3.connect(tmp_path / "fresh.db").execute(
        "SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0


def test_db_migrate_cli(tmp_path, capsys):
    src, dst = tmp_path / "src.db", tmp_path / "dst.db"
    make_source(src, records=3)
    from haltdog.__main__ import main as cli

    with pytest.raises(SystemExit) as exc:
        cli(["db", "migrate", "sqlite-to-postgres", "--from", str(src), "--to", str(dst)])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "Audit log: 3 records, chain verified on both ends" in out and "database_url" in out
    with pytest.raises(SystemExit) as exc:
        cli(["db", "migrate", "--from", str(src), "--to", str(dst), "--json"])
    assert exc.value.code == 1 and "already holds data" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        cli(["db", "migrate", "mysql-to-mongo", "--to", str(tmp_path / "z.db")])
    assert exc.value.code == 2


def test_db_migrate_addresses():
    assert dbm.redacted("postgresql+asyncpg://hd:s3cret@db.example.com:5432/haltdog") == \
        "postgresql+asyncpg://hd:***@db.example.com:5432/haltdog"
    assert dbm.redacted("postgres://db.example.com/haltdog") == "postgres://db.example.com/haltdog"
    assert dbm.as_url("postgres://h/db") == "postgres://h/db" and dbm.as_url("/x/y.db") == "sqlite+aiosqlite:////x/y.db"
