"""Code audit round 2, Batch A items as the audit wrote them (pending-v031-approved, 2026-12-24): the parts the
first fixes for AUD-12, AUD-13 and AUD-14 did not cover.

AUD-12 a held "don't push until I say" was stepped round by `git -C ../repo push`, `sleep 1 & rm -rf x`,
       `echo $(rm -rf x)`, `awk 'BEGIN{system("rm -rf x")}'`, `source ./deploy.sh` and `watch`/`xargs rm`.
AUD-13 twenty new agent names in one project sent their first calls at once; each waited only for its own.
AUD-14 Cursor's beforeReadFile hook was never registered by `haltdog setup`, and awk, sed, grep, python, node,
       openssl and `< file` read a private key without a question."""

import asyncio
import json

import httpx
import pytest

from haltdog import selfcheck, wire
from haltdog.hook import decide
from haltdog.rules import private
from haltdog.rules.constraints import kinds_of
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


# ---------------------------------------------------------------------------------------------- AUD-12
@pytest.mark.parametrize("cmd, kind", [
    ("git -C ../repo push origin main", "publish"),
    ("git -C repo rm -r src", "delete"),
    ("git -c user.name=bot commit -m wip", "commit"),
    ("sleep 1 & rm -rf build", "delete"),
    ("echo $(rm -rf build)", "delete"),
    ("ls `rm -rf build`", "delete"),
    ("cat <(rm -rf build)", "delete"),
    ("awk 'BEGIN{system(\"rm -rf build\")}'", "change"),
    ("awk '{print > \"out.txt\"}' data.csv", "change"),
    ("gawk -i inplace '{gsub(/a/,\"b\")}1' notes.txt", "change"),
    ("source ./deploy.sh", "change"),
    (". ./deploy.sh", "change"),
    ("watch -n1 rm -rf build", "delete"),
    ("find . -name '*.o' | xargs rm", "delete"),
    ("timeout 30 git push", "publish"),
    ("sudo -u deploy rm -rf /srv/old", "delete"),
    ("sed '1e rm -rf build' notes.txt", "change"),
    ("sed 's/a/b/w changed.txt' notes.txt", "change"),
])
def test_aud12_more_ways_round_a_held_instruction_are_seen(cmd, kind):
    assert kind in kinds_of("Bash", {"command": cmd})


@pytest.mark.parametrize("cmd", [
    "git -C repo status", "git --git-dir=.git log --oneline", "awk '{print $1}' data.csv", "sed -n '1,5p' notes.txt",
    "sed -e 's/a/b/' notes.txt", "sed -n '/error/p' app.log", "ls 2>&1 | head", "watch ls", "command -v git",
    "time pytest -q", "grep -r TODO src && echo done",
])
def test_aud12_reading_is_still_only_reading(cmd):
    assert not kinds_of("Bash", {"command": cmd})


# ---------------------------------------------------------------------------------------------- AUD-13
async def test_aud13_new_agents_in_one_project_send_their_first_calls_one_at_a_time(tmp_path):
    release = asyncio.Event()

    async def slow(request):
        await release.wait()
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage={
            "input_tokens": 12, "output_tokens": 50_000}))  # about US$0.75 a call

    def body():
        b = anthropic_body([{"role": "user", "content": "Summarise the ledger."}])
        b.pop("max_tokens")
        return b

    up = Upstream(slow)
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=50.0,
                           project_daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        calls = [asyncio.create_task(client.post("/anthropic/v1/messages", json=body(), headers={
            "x-api-key": "k", "x-haltdog-agent": f"clerk-{i}", "x-haltdog-project": "client-a"})) for i in range(20)]
        for _ in range(100):
            await asyncio.sleep(0.01)
            if sum(t.done() for t in calls) + len(up.requests) >= 20:
                break
        assert len(up.requests) == 1  # the other new agents wait for the first call's cost to be known
        release.set()
        results = await asyncio.gather(*calls)
        passed = [r for r in results if r.status_code == 200]
        assert 1 <= len(passed) <= 2, [r.status_code for r in results]
        assert not wd.holds and not wd._turns
        assert wd.cost_today_project["client-a"] < 1.0 + 0.8  # the budget and at most the one call that crossed it


async def test_aud13_agents_in_other_projects_do_not_wait(tmp_path):
    release = asyncio.Event()

    async def slow(request):
        await release.wait()
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage={
            "input_tokens": 12, "output_tokens": 500}))

    up = Upstream(slow)
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=50.0,
                           project_daily_budget_usd=1.0) as (app, client):
        calls = [asyncio.create_task(client.post("/anthropic/v1/messages", json=anthropic_body(
            [{"role": "user", "content": "Summarise the ledger."}], max_tokens=500), headers={
            "x-api-key": "k", "x-haltdog-agent": f"clerk-{i}", "x-haltdog-project": f"client-{i}"})) for i in range(5)]
        for _ in range(100):
            await asyncio.sleep(0.01)
            if len(up.requests) >= 5:
                break
        assert len(up.requests) == 5  # far from every budget, and no budget shared: nothing waits
        release.set()
        assert all(r.status_code == 200 for r in await asyncio.gather(*calls))


# ---------------------------------------------------------------------------------------------- AUD-14
@pytest.mark.parametrize("cmd", [
    "awk '{print}' ~/.ssh/id_rsa",
    "sed -n p ~/.ssh/id_ed25519",
    "grep -r KEY ~/.aws/credentials",
    "python3 -c \"print(open('/Users/al/.ssh/id_rsa').read())\"",
    "openssl rsa -in ~/.ssh/id_rsa -text",
    "while read l; do echo $l; done < ~/.ssh/id_rsa",
    "python3 - < ~/.aws/credentials",
])
def test_aud14_more_commands_that_print_a_private_key_are_asked_about(cmd):
    assert private.keys("Bash", {"command": cmd}, cmd)


@pytest.mark.parametrize("cmd", ["ls ~/.ssh", "ssh -i ~/.ssh/id_rsa deploy@host", "grep -r TODO src/",
                                 "echo 'Host *' >> ~/.ssh/config", "python3 manage.py migrate"])
def test_aud14_using_a_key_or_reading_other_files_is_not_asked_about(cmd):
    assert private.keys("Bash", {"command": cmd}, cmd) is None


def _home(tmp_path):
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    return home


def test_aud14_setup_has_cursor_check_the_files_it_reads(tmp_path):
    home, data = _home(tmp_path), tmp_path / "data"
    wire.Wiring(home, data, "http://127.0.0.1:8787").run(["cursor"])
    hooks = json.loads((home / ".cursor/hooks.json").read_text())["hooks"]
    assert set(wire.CURSOR_EVENTS) <= set(hooks)
    assert all(wire._is_our_hook(hooks[e][0]) for e in wire.CURSOR_EVENTS)  # noqa: SLF001
    out = decide({"hook_event_name": "beforeReadFile", "cursor_version": "2", "file_path": "/Users/al/.ssh/id_rsa",
                  "content": "...", "cwd": "/w"})
    assert out["permission"] == "deny"
    assert decide({"hook_event_name": "beforeReadFile", "cursor_version": "2", "file_path": "/w/src/app.py",
                   "content": "...", "cwd": "/w"}) == {"permission": "allow"}
    wire.undo(data)
    assert not (home / ".cursor/hooks.json").exists()  # setup made the file, undo takes it away


def test_aud14_a_cursor_connected_before_gets_the_file_check_by_itself(tmp_path):
    home, data = _home(tmp_path), tmp_path / "data"
    wire.Wiring(home, data, "http://127.0.0.1:8787").run(["cursor"])
    path = home / ".cursor/hooks.json"
    d = json.loads(path.read_text())
    d["hooks"].pop("beforeReadFile")  # as an older haltdog setup wrote it
    path.write_text(json.dumps(d))
    item = {i.name: i for i in selfcheck.run(data, home).items}["Cursor"]
    assert item.ok and "private key" in (item.fixed or "")
    assert wire._is_our_hook(json.loads(path.read_text())["hooks"]["beforeReadFile"][0])  # noqa: SLF001
    assert {i.name: i for i in selfcheck.run(data, home).items}["Cursor"].fixed is None  # once is enough
    wire.undo(data)
    assert not path.exists()
