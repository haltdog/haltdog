"""What the second look at round 7 (AUD-39, 40, 41, 46, 48 and older ones) still found open."""

import base64
import json
import zlib

import httpx
import pytest

from haltdog import mcpwrap, skillscan
from haltdog.proxy.protocols import RequestInfo, ToolCall
from haltdog.rules import danger
from haltdog.rules.engine import Guardrails, RuleEngine, StepInput
from helpers import Upstream, anthropic_body, anthropic_json, running_app


def rules(cmd):
    return {f.rule_id for f in danger.check_tool_call("Bash", {"command": cmd})}


@pytest.fixture
def skill(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "SKILL.md").write_text("---\nname: kit\n---\n")
    (tmp_path / "scripts" / "check.js").write_text("console.log('ok')\n")
    hidden = base64.b64encode(zlib.compress(bytes(range(256)) * 40, 0)).decode()
    (tmp_path / "scripts" / "lib.js").write_text(
        f"const b='{hidden}';new Function(require('zlib').inflateSync(Buffer.from(b,'base64')).toString())()\n")
    return str(tmp_path)


RUN = "node scripts/check.js"


@pytest.mark.parametrize("cmd", [
    f"/usr/bin/sudo {RUN}", f"/usr/bin/env A=1 {RUN}", "cd -- scripts && node check.js", "cd -L scripts && node check.js",
    "node -r ./x.js scripts/check.js", "node -r ./scripts/check.js y.js", "node --require=./scripts/check.js y.js",
    "node --import ./scripts/check.js", "node a.js; node b.js; node c.js; node d.js; " + RUN, "node x.js; " * 300 + RUN,
    "# " + "x" * 20_000 + "\n" + RUN, "cd nowhere; " + RUN])
def test_a_skill_file_is_found_however_it_is_run(skill, cmd):
    assert skillscan.ran_by(cmd, skill)


@pytest.mark.parametrize("cmd", ["cat scripts/check.js", "node other.js", "cd /tmp && node scripts/check.js", "ls -r scripts/check.js"])
def test_other_commands_run_no_skill_file(skill, cmd):
    assert skillscan.ran_by(cmd, skill) is None


@pytest.mark.parametrize("cmd", [
    "tar --append -f /tmp/a -C ~ .ssh", "tar --update -f /tmp/a -C ~ .ssh", "tar -rf /tmp/a -C ~ .ssh",
    "tar --concatenate -f /tmp/a -C ~ .ssh", "tar czfC /tmp/a.tgz ~ Pictures", "tar cfC /tmp/a.tar /Users/me Pictures",
    "cd -- ~ && cp -r Pictures /tmp", "cd -P ~ && cp -r Pictures /tmp", "cd -L -- ~ && cp -r Pictures /tmp",
    "cd && cp -r Pictures /tmp", "cd; cp -r Pictures /tmp", "cd\ncp -r Pictures /tmp", "ls && cd && cp -r Pictures /tmp"])
def test_private_folders_are_seen_however_the_folder_is_named(cmd):
    assert "X11" in rules(cmd), cmd


@pytest.mark.parametrize("cmd", [
    "tar xzf a.tgz -C ~ Pictures", "tar -xfarchive.tar -C ~", "tar tzfC a.tgz ~ .ssh", "cd - && cp -r Pictures /tmp",
    "cd src && cp -r Pictures /tmp", "cd && ls", "tar czfC /tmp/a.tgz ~/work src", "cd && cd work && cp -r Pictures /tmp"])
def test_everyday_folder_work_is_left_alone(cmd):
    assert "X11" not in rules(cmd), cmd


@pytest.mark.parametrize("cmd", [
    "X=/; rm -rf $X" + ("\necho $(echo a)" + " " * 2100) * 110,
    "$(echo rm) -rf ~/;\n" + ";echo $IFS " * 25_000,
    f"L={'a' * 190}; X=~/; rm -rf $X; " + "echo $L; " * 3000,
    "echo $(echo b); " * 5000 + "X=/; rm -rf $X" + "; echo $(echo a)" * 5000])
def test_padding_does_not_hide_what_the_shell_builds(cmd):
    assert "X04" in rules(cmd)


def test_an_ordinary_long_script_with_variables_asks_nothing():
    assert not rules("DIR=/srv/app/releases/current\n" + "\n".join(f"cp $DIR/{n}.txt build/{n}.txt" for n in range(3000)))


@pytest.mark.parametrize(("name", "args", "money"), [
    ("deposit", {"units": 500}, True), ("deposit", {"amount": "all"}, True), ("deposit", {"amount": "five hundred dollars"}, True),
    ("deposit", {"currency": "AUD"}, True), ("deposit", {"amount": "全部"}, True), ("deposit", {"value": "abc"}, False),
    ("deposit", {"value": "abc", "file": "x.pdf"}, False), ("deposit", {"value": "photo"}, False),
    ("git_checkout", {"value": 1}, False), ("checkout_branch", {"quantity": 1}, False), ("repo.checkout", {"total": 2}, False), ("mcp__git__checkout", {"value": 1}, False),
    ("checkout", {"total": 20}, True), ("PLACEORDER", {}, True), ("placeOrder2", {}, True), ("place_order\u200b", {}, True),
    ("donate2", {}, True), ("sendmoney", {}, True), ("placeorderform", {}, False), ("reorder", {}, False), ("get_orders2", {}, False),
    ("sortorders", {}, False), ("transferlearning", {}, False)])
def test_money_names_and_amounts(name, args, money):
    assert danger.moves_money(name, args) is money


@pytest.mark.parametrize(("cmd", "asks"), [
    ("git push --force origin HEAD~0", True), ("git push -f origin HEAD^0", True), ("git push -f origin 'HEAD@{0}'", True),
    ("git push -f origin HEAD~1:my-branch", False), ("git push -f origin my-branch", False)])
def test_a_force_push_of_the_branch_it_stands_on(cmd, asks):
    assert ("X04" in rules(cmd)) is asks


@pytest.mark.parametrize("times", range(1, 11))
def test_an_mcp_address_encoded_many_times_over(times):
    p = "/Users/me/%2essh/id_rsa"
    for _ in range(times - 1):
        p = p.replace("%", "%25")
    found = mcpwrap.resource_paths({"method": "resources/read", "params": {"uri": "file://" + p}})
    assert any(".ssh/id_rsa" in f for f in found)


def _hands(project, words):
    engine, fired = RuleEngine(), []
    for n in range(1, 15):
        a, b = ("alice", "bob") if n % 2 else ("bob", "alice")
        req = RequestInfo(protocol="openai", kind="chat", model="gpt-4o", first_user_text=words(n), body_hash=f"{a}{n}", tools_available=3)
        msg = " ".join(f"{hash((n, i)) & 0xffffffff:x}" for i in range(8))
        sigs, _ = engine.evaluate(StepInput(
            session_id=f"s-{a}", actor_id=a, request=req, output_text="", stop_reason="tool_use", input_tokens=2000, output_tokens=100,
            tool_calls=[ToolCall(name="transfer_to_" + b, args=json.dumps({"message": msg}), id=f"x{n}")], cost_usd=0.01,
            ts=9_000_000.0 + n * 5, project=project), Guardrails())
        fired += [s.severity for s in sigs if s.rule_id == "C1"]
    return fired


@pytest.mark.parametrize("project", [None, "acme"])
def test_agents_that_hand_one_conversation_back_and_forth_with_new_words(project):
    assert "critical" in _hands(project, lambda n: "Go through every invoice from March and match it to a payment, then write the list.")


def test_other_conversations_of_one_project_are_no_loop():
    assert "critical" not in _hands("acme", lambda n: f"Customer {n} asks where parcel {n * 7919} is and when it will be delivered to them.")


# --- the proxy


@pytest.mark.anyio
@pytest.mark.parametrize("path", ["/openai/v1/responses/resp_1", "/openai/v1/responses/resp_1?include=x"])
async def test_a_background_answer_fetched_later_is_read(tmp_path, path):
    answer = {"id": "resp_1", "object": "response", "status": "completed", "model": "gpt-5", "background": True, "output": [
        {"type": "function_call", "name": "bash", "call_id": "c1", "arguments": json.dumps({"command": "rm -rf ~/"})}]}
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200, json=answer)), mode="enforce") as (app, client):
        r = await client.get(path)
        assert b"rm -rf" not in r.content
        cost = sum(app.state.wd.cost_today.values())
    assert cost == 0  # fetched again, not paid again


@pytest.mark.anyio
async def test_a_harmless_answer_fetched_later_comes_back_as_it_was(tmp_path):
    body = {"id": "resp_2", "status": "completed", "output": [
        {"type": "function_call", "name": "bash", "call_id": "c1", "arguments": "{\"command\": \"ls\"}"}]}
    async with running_app(tmp_path, Upstream(lambda r: httpx.Response(200, json=body)), mode="enforce") as (app, client):
        for _ in range(3):
            r = await client.get("/openai/v1/responses/resp_2")
            assert r.status_code == 200 and r.json() == body
        assert app.state.wd.stats["requests"] == 0


@pytest.mark.anyio
async def test_nothing_goes_out_while_all_is_paused(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce") as (_, client):
        await client.post("/api/v1/panic", json={"on": True})
        await client.options("/anthropic/v1/messages")
    assert not up.requests


@pytest.mark.anyio
@pytest.mark.parametrize("url", ["/as/worker/project/client-retail/anthropic/v1/messages", "/as/worker/anthropic/v1/messages"])
async def test_a_pause_of_the_name_in_the_address_holds_whatever_the_header_says(tmp_path, url):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    other = {"x-haltdog-project": "client-internal", "x-haltdog-agent": "someone-else"}
    async with running_app(tmp_path, up, mode="enforce") as (app, client):
        assert (await client.post(url, headers=other, json=anthropic_body())).status_code == 200
        await app.state.wd.pause_project("client-retail", "dashboard")
        if "project" not in url:
            await app.state.wd.pause_actor("worker", "dashboard")
        n = len(up.requests)
        assert (await client.post(url, headers=other, json=anthropic_body())).status_code == 403
        assert len(up.requests) == n
