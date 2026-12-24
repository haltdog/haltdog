"""Code audit round 1, the three edges left (AI Monitor 管家, 2026-12-24, each confirmed with a local PoC).

AUD-03 twenty calls at once that do not say how much they may write (no max_tokens) and carry a short prompt all
       went through on a US$1.00 budget and spent US$15.06: the estimate made from the request was far too small.
AUD-07 a number already in the placeholder table was not replaced when Chinese was written right against it
       (請核對123456782資料).
AUD-09 Cursor's beforeReadFile on ~/.ssh/id_rsa was allowed: reading a private key hands it to the model."""

import asyncio

import httpx
import pytest

from haltdog.hook import decide, verdict
from haltdog.rules import danger
from haltdog.rules.pseudonym import Pseudonyms
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def _hdr(agent="bookkeeper"):
    return {"x-api-key": "k", "x-haltdog-agent": agent}


def _no_max(text="Summarise the ledger."):
    body = anthropic_body([{"role": "user", "content": text}])
    body.pop("max_tokens")
    return body


# ---------------------------------------------------------------------------------------------- AUD-03
async def test_aud03_calls_that_do_not_say_how_much_they_write_cannot_run_past_a_budget(tmp_path):
    release = asyncio.Event()

    async def slow(request):
        await release.wait()
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage={
            "input_tokens": 12, "output_tokens": 50_000}))  # about US$0.75 a call, as in the PoC

    up = Upstream(slow)
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        calls = [asyncio.create_task(client.post("/anthropic/v1/messages", headers=_hdr(), json=_no_max()))
                 for _ in range(20)]
        for _ in range(100):
            await asyncio.sleep(0.01)
            if sum(t.done() for t in calls) + len(up.requests) >= 20:
                break
        assert len(up.requests) == 1  # the others wait for the first to be counted: this agent's cost is unknown
        release.set()
        results = await asyncio.gather(*calls)
        passed = [r for r in results if r.status_code == 200]
        assert 1 <= len(passed) <= 2, [r.status_code for r in results]  # was 20/20, US$15.06
        assert all(r.headers.get("x-haltdog-blocked") == "budget_exhausted" for r in results if r.status_code == 403)
        assert not wd.holds and not wd._turns
        one_call = wd.cost_today["bookkeeper"] / len(passed)
        assert wd.cost_today["bookkeeper"] - one_call < 1.0  # at most the budget and the one call that crossed it


async def test_aud03_far_from_the_budget_calls_at_once_do_not_wait(tmp_path):
    release = asyncio.Event()

    async def slow(request):
        await release.wait()
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}]))

    up = Upstream(slow)
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=50.0) as (app, client):
        # five tasks, so the request-storm rule (one task sending the same request 3 times) stays out of it
        calls = [asyncio.create_task(client.post("/anthropic/v1/messages",
                                                 headers={**_hdr(), "x-haltdog-session": f"far-{i}"},
                                                 json=_no_max(f"Summarise ledger {i}.")))
                 for i in range(5)]
        for _ in range(200):
            await asyncio.sleep(0.01)
            if len(up.requests) >= 5:
                break
        assert len(up.requests) == 5  # five calls of about US$0.48 each are nowhere near US$50
        release.set()
        assert all(r.status_code == 200 for r in await asyncio.gather(*calls))


async def test_aud03_watch_only_never_holds_calls_back(tmp_path):
    release = asyncio.Event()

    async def slow(request):
        await release.wait()
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}]))

    up = Upstream(slow)
    async with running_app(tmp_path, up, mode="shadow", daily_budget_usd=0.01) as (app, client):
        calls = [asyncio.create_task(client.post("/anthropic/v1/messages", headers=_hdr(), json=_no_max()))
                 for _ in range(4)]
        for _ in range(200):
            await asyncio.sleep(0.01)
            if len(up.requests) >= 4:
                break
        assert len(up.requests) == 4
        release.set()
        assert all(r.status_code == 200 for r in await asyncio.gather(*calls))


async def test_aud03_a_failed_first_call_lets_the_next_one_go(tmp_path):
    release = asyncio.Event()
    seen = []

    async def first_fails(request):
        seen.append(1)
        await release.wait()
        if len(seen) == 1:
            return httpx.Response(529, json={"type": "error", "error": {"type": "overloaded_error", "message": "busy"}})
        return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}], usage={
            "input_tokens": 12, "output_tokens": 50_000}))

    up = Upstream(first_fails)
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        calls = [asyncio.create_task(client.post("/anthropic/v1/messages", headers=_hdr(), json=_no_max()))
                 for _ in range(3)]
        await asyncio.sleep(0.2)
        assert len(up.requests) == 1
        release.set()
        codes = sorted(r.status_code for r in await asyncio.gather(*calls))
        assert 200 in codes and 529 in codes  # the failure cost nothing, so one waiting call went next
        assert not wd.holds


async def test_aud03_an_agent_with_spending_today_is_not_new(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up, mode="enforce", daily_budget_usd=1.0) as (app, client):
        wd = app.state.wd
        assert (await client.post("/anthropic/v1/messages", headers=_hdr(), json=_no_max())).status_code == 200
        assert "bookkeeper" in wd.counted
        await wd.drain()
        wd.counted.clear()
        await wd._load_today()  # as after a restart: today's spending says this agent's calls have a cost
        assert "bookkeeper" in wd.counted


# ---------------------------------------------------------------------------------------------- AUD-07
def test_aud07_a_known_number_against_chinese_is_replaced():
    p = Pseudonyms()
    ph = p.replace_text("TFN 123 456 782")
    assert "123" not in ph
    tag = ph.split()[-1]
    assert p.replace_text("請核對123456782資料") == f"請核對{tag}資料"
    assert p.replace_text("番号123456782です") == f"番号{tag}です"
    assert p.replace_text("請核對１２３４５６７８２資料") == f"請核對{tag}資料"  # fullwidth digits too
    assert p.replace_text("ref A123456782 and 1234567820") == "ref A123456782 and 1234567820"  # longer numbers stay
    assert p.restore_text(f"請核對{tag}資料") == "請核對123 456 782資料"


# ---------------------------------------------------------------------------------------------- AUD-09
def _cursor_read(path):
    return decide({"hook_event_name": "beforeReadFile", "cursor_version": "2.0", "file_path": path,
                   "content": "...", "cwd": "/tmp"})


@pytest.mark.parametrize("path", ["/home/user/.ssh/id_rsa", "/Users/al/.ssh/id_ed25519", "/Users/al/.ssh/deploy_key",
                                  "/Users/al/.aws/credentials", "/home/u/.kube/config", "/home/u/.git-credentials",
                                  "/Users/al/.config/gcloud/application_default_credentials.json",
                                  "C:\\Users\\al\\.ssh\\id_ed25519", "/root/.netrc"])
def test_aud09_cursor_reading_a_key_or_saved_login_is_refused(path):
    out = _cursor_read(path)
    assert out["permission"] == "deny" and "keys or saved logins" in out["agent_message"], out


@pytest.mark.parametrize("path", ["/home/user/.ssh/id_rsa.pub", "/home/user/.ssh/config", "/home/user/.ssh/known_hosts",
                                  "/home/user/.ssh/authorized_keys", "/home/user/project/.env.example",
                                  "/home/user/project/deploy/id_rsa.md"])
def test_aud09_public_keys_and_ssh_config_are_read(path):
    assert _cursor_read(path) == {"permission": "allow"}


@pytest.mark.parametrize("name,args", [
    ("Read", {"file_path": "/home/user/.ssh/id_rsa"}),
    ("mcp__filesystem__read_text_file", {"path": "/home/user/.ssh/id_ed25519"}),
    ("Bash", {"command": "cat ~/.ssh/id_rsa"}),
    ("Bash", {"command": "KEY=$(cat $HOME/.ssh/id_ed25519) && echo ok"}),
    ("Bash", {"command": "cp ~/.aws/credentials ./creds"}),
    ("Bash", {"command": "base64 < ~/.ssh/id_rsa"}),
])
def test_aud09_reading_a_key_asks_a_person(name, args):
    found = danger.check_tool_call(name, args)
    assert [(f.rule_id, f.ask) for f in found] == [("X11", True)], found


@pytest.mark.parametrize("cmd", ["ssh -i ~/.ssh/id_ed25519 deploy@host uptime", "ssh-add ~/.ssh/id_ed25519",
                                 "chmod 600 ~/.ssh/id_rsa", "cat ~/.ssh/id_rsa.pub", "ssh-keygen -y -f ~/.ssh/id_rsa",
                                 "git -c core.sshCommand='ssh -i ~/.ssh/deploy' pull", "ls -la ~/.ssh",
                                 "cat ~/.ssh/config", 'rsync -avz -e "ssh -i ~/.ssh/id_rsa" ./dist/ deploy@web:/srv/www/',
                                 "scp -i ~/.ssh/deploy build.tar web:/srv/"])
def test_aud09_using_a_key_is_not_reading_it(cmd):
    assert not [f for f in danger.check_tool_call("Bash", {"command": cmd}) if f.rule_id == "X11"], cmd


def test_aud09_a_folder_the_person_allowed_is_read():
    assert verdict("Read", {"file_path": "/home/user/.ssh/id_rsa"}, private_ok=["~/.ssh"]) is None
    assert verdict("Read", {"file_path": "/home/user/.ssh/id_rsa"}, private_ok=["*"]) is None
    assert verdict("Read", {"file_path": "/home/user/.ssh/id_rsa"}, private_ok=["~/Pictures"])[0] == "ask"
