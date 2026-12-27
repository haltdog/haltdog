"""White-box audit of 0.5.0, round 6 (AUD-32 to AUD-35, and what was left of AUD-28): what was let through, and
what must keep working."""

from __future__ import annotations

import json
import time

import httpx
import pytest
from helpers import Upstream, anthropic_body, anthropic_json, running_app

from haltdog.rules import danger, keyreads
from haltdog.rules.danger import check_tool_call

pytestmark = pytest.mark.anyio


def rules(cmd: str, **kw) -> list[str]:
    return [f.rule_id for f in check_tool_call("Bash", {"command": cmd}, **kw)]


# --------------------------------------------------------------- AUD-32: every method that carries a call is checked
CARD_CALL = anthropic_body([{"role": "user", "content": "my card is 4111 1111 1111 1111"}])
ROUTES = ["/anthropic/v1/messages", "/as/Bot/anthropic/v1/messages", "/as/Bot/project/site/anthropic/v1/messages",
          "/openai/v1/embeddings"]


def _up() -> Upstream:
    return Upstream(lambda _r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "GET", "OPTIONS"])
async def test_aud32_a_call_with_a_body_is_checked_whatever_its_method(tmp_path, method, route):
    up = _up()
    async with running_app(tmp_path, up) as (app, client):
        await client.post("/api/v1/panic", json={"on": True})
        assert app.state.wd.global_pause
        r = await client.request(method, route, json=anthropic_body())
    assert not up.requests and "paused" in r.text, (method, route, r.status_code, r.text[:200])


@pytest.mark.parametrize("method", ["PUT", "PATCH", "GET"])
async def test_aud32_personal_ids_are_kept_from_the_provider_too(tmp_path, method):
    up = _up()
    async with running_app(tmp_path, up, mode="enforce") as (_app, client):
        await client.put("/api/v1/rules/X09", json={"enabled": True, "mode": "inherit"})
        await client.request(method, "/anthropic/v1/messages", json=CARD_CALL)
    assert not any(b"4111" in r.content for r in up.requests)


async def test_aud32_a_change_without_a_body_waits_for_a_pause_and_reading_does_not(tmp_path):
    up = _up()
    async with running_app(tmp_path, up) as (_app, client):
        assert (await client.delete("/openai/v1/files/file-1")).status_code == 200  # nothing is paused
        await client.post("/api/v1/panic", json={"on": True})
        await client.delete("/openai/v1/files/file-1")
        assert len(up.requests) == 1
        assert (await client.get("/openai/v1/models")).status_code == 200
        assert (await client.request("OPTIONS", "/openai/v1/models")).status_code == 200
    assert [r.method for r in up.requests] == ["DELETE", "GET", "OPTIONS"]


# --------------------------------------------------------------- AUD-33: keys read by a pattern, a folder or from inside
@pytest.mark.parametrize("cmd", [
    # a pattern
    "cat ~/.ssh/id_*", "cat ~/.ssh/*", "cat ~/.aws/*", "cat ~/.aws/cred*", "cat ~/.ssh/id_rs?", "cat ~/.ssh/id_[re]*",
    "cat ~/.ssh/{id_rsa,config}", "cat ~/.s*/id_rsa", 'cat "$HOME"/.ssh/id_*', "cat /Users/al/.ssh/*",
    "sudo cat ~/.ssh/id_*", "cat < ~/.ssh/id_*", "head -n 3 ~/.kube/*", "cat ~/.ssh/work*",
    r"Get-Content $HOME\.ssh\id_*", "bash -c 'cat ~/.ssh/*'",
    "python3 -c \"import glob,os; [print(open(f).read()) for f in glob.glob(os.path.expanduser('~/.ssh/id_*'))]\"",
    # the whole folder
    "tar czf - ~/.ssh", "tar -czf /tmp/k.tgz ~/.ssh/", "tar czf - -C ~ .ssh", "tar czf - -C ~/.ssh .",
    "tar --create --file=/tmp/k.tar ~/.aws", "zip -r /tmp/k.zip ~/.ssh", "7z a /tmp/k.7z ~/.gnupg", "cp -r ~/.ssh /tmp/x",
    "cp -a ~/.aws ./b", "rsync -a ~/.ssh/ ./b/", "grep -r . ~/.ssh", 'grep -rn "PRIVATE" ~/.ssh/', "rg . ~/.ssh",
    # from inside
    "cd ~/.ssh && cat id_rsa", "cd ~/.ssh; cat id_ed25519", "cd ~/.ssh && cat *", "cd ~ && cat .ssh/id_rsa",
    "cd && cat .ssh/id_rsa", "pushd ~/.aws && cat credentials", "(cd ~/.ssh && tar czf - .)",
    "cd $HOME/.ssh/ && base64 id_rsa", "cd /Users/al && cd .ssh && head -5 id_rsa", "cd ~/.ssh && rg KEY",
    "cd ~/.ssh && tar czf ../k.tgz id_rsa", "cat ~/Documents/../.ssh/id_rsa", "cat ~/./.ssh/id_rsa",
    # through a list or a variable
    r"find ~/.ssh -type f -exec cat {} \;", "find ~/.ssh -type f | xargs cat", "find ~ -name 'id_rsa' -exec cat {} +",
    "ls ~/.ssh/id_* | xargs cat", "cd ~/.ssh && ls | xargs cat", 'for f in ~/.ssh/*; do cat "$f"; done',
    "ls ~/.ssh/* | while read -r f; do cat $f; done", "K=~/.ssh/id_rsa; cat $K",
    # other programs that print a file
    "sort ~/.ssh/id_rsa", "dd if=~/.ssh/id_rsa", "diff ~/.ssh/id_rsa /dev/null", "cut -c1-80 ~/.aws/credentials",
])
def test_aud33_a_key_read_in_a_roundabout_way_is_asked_about(cmd):
    assert "X11" in rules(cmd), cmd


@pytest.mark.parametrize("cmd", [
    # names only, and what is not secret
    "ls ~/.ssh", "ls -la ~/.ssh/id_*", "ls ~/.ssh/*", "find ~/.ssh -type f", "stat ~/.ssh/id_*", "du -sh ~/.ssh",
    "cat ~/.ssh/*.pub", "cat ~/.ssh/id_*.pub", "cat ~/.ssh/config", "cat ~/.ssh/conf*", "cat ~/.ssh/known_hosts*",
    "cat ~/.ssh/config.d/work", "cat ~/.aws/config", "cat ~/.docker/daemon.json", "grep -n Host ~/.ssh/config",
    "grep -rl github ~/.ssh", "find ~/.ssh -name '*.pub' -exec cat {} +", "for f in ~/.ssh/*.pub; do cat $f; done",
    "ls ~/.ssh/*.pub | xargs cat", "find ~ -name '*.md' -exec cat {} +", "find ~ -type f -exec grep -l TODO {} +",
    # using, making and looking after a key
    "ssh -i ~/.ssh/id_rsa host uptime", "cd ~/.ssh && ssh-keygen -t ed25519 -f id_work -N ''", "ssh-add ~/.ssh/id_*",
    "chmod 600 ~/.ssh/*", "chmod 700 ~/.ssh", "cp id_work.pub ~/.ssh/", "cp -r backup/ssh/. ~/.ssh/",
    "tar xzf keys.tgz -C ~/.ssh", "tar tzf ~/keys.tgz", "rsync -a ./dist/ web:~/.ssh/",
    # inside the folder, but not a key
    "cd ~/.ssh && ls", "cd ~/.ssh && cat config", "cd ~/.ssh && cat id_rsa.pub", "cd ~/.ssh && head -n 5 known_hosts",
    "cd ~/.ssh && sed -e 's/a/b/' config", "cd ~/.ssh && ls | rg id", "cd ~/.ssh && cut -d ' ' -f 1 known_hosts",
    # somewhere else
    "cd ~/.ssh && cd ~/work && cat id_rsa", "(cd ~/.ssh && ls) && cat notes.txt", "cd ~/work && cat .ssh/config",
    "cd ~/work && tar czf - .", "grep -r foo ~/work", "grep -r foo ~/.claude", "cat ~/work/*", "cat ~/.zsh*",
    "cat ~/.config/myapp/*", "cp -r ~/.config/myapp ./backup", "grep -r '~/.ssh/id_*' docs", "echo 'cat ~/.ssh/*'",
    "cat tests/.ssh/id_*", "cat /etc/ssh/*.pub", "git commit -m 'never cat ~/.ssh/*'",
])
def test_aud33_listing_using_and_public_keys_stay_free(cmd):
    assert "X11" not in rules(cmd), cmd


def test_aud33_file_and_search_tools_and_the_folder_a_command_runs_in():
    def ask(tool, args, **kw):
        return "X11" in [f.rule_id for f in check_tool_call(tool, args, **kw)]
    assert ask("Read", {"file_path": "/Users/al/work/../.ssh/id_rsa"})
    assert ask("Grep", {"pattern": ".", "path": "/Users/al/.ssh", "output_mode": "content"})
    assert not ask("Grep", {"pattern": ".", "path": "/Users/al/.ssh"})  # names only
    assert not ask("Grep", {"pattern": ".", "path": "/Users/al/work", "output_mode": "content"})
    assert ask("exec_command", {"cmd": "cat id_rsa", "workdir": "/Users/al/.ssh"})
    assert not ask("exec_command", {"cmd": "cat id_rsa", "workdir": "/Users/al/work"})


@pytest.mark.parametrize("cmd", ["cat ~/.ssh/id_*", "tar czf - ~/.ssh", "cd ~/.ssh && cat id_rsa",
                                 "find ~/.ssh -type f -exec cat {} +"])
def test_aud33_an_allowed_folder_is_let_through(cmd):
    assert "X11" not in rules(cmd, private_ok=["~/.ssh"])
    assert "X11" not in rules(cmd, private_ok=["*"])
    assert "X11" in rules(cmd, private_ok=["~/Pictures"])


@pytest.mark.parametrize("cmd", [
    "cd ~ && cat .ssh/known_hosts " + "a/b " * 40_000, "cat ~/.ssh/config " + "{" * 90_000,
    "cat ~/.ssh/config" + "{a,b}" * 30_000, "cat ~/.ssh/config ~/" + "{a," * 600 + "}" * 600,
    "cat ~/.ssh/config " + "'\"" * 50_000, "cat ~/.ssh/config " + "\\\"" * 90_000, "cat ~/.ssh/config " + "(" * 150_000,
    "cd ~/.ssh;" + "cat config;" * 15_000, "cat ~/.ssh/conf" + "*a" * 900, "bash -c " * 20_000 + "~/.ssh/config",
    "cat ~/.ssh/config " + "~/.x/" * 39_000, "cat ~/.ssh/config " + "~/.x* " * 30_000,
])
def test_aud33_a_long_command_is_read_soon(cmd):
    t = time.perf_counter()
    keyreads.read_by(cmd)
    assert time.perf_counter() - t < 3


# --------------------------------------------------------------- AUD-34: every paused task stays stopped after a restart
async def test_aud34_more_than_500_paused_tasks_all_stay_stopped(tmp_path):
    async with running_app(tmp_path) as (app, _client):
        repo = app.state.wd.repo
        await repo.upsert_actor("a1", "Bot")
        for i in range(620):
            await repo.upsert_session(f"s{i}", "a1")
            await repo.update_session(f"s{i}", last_ms=1000 + i, status="paused", meta={"pause_reason": f"loop {i}"})
        await repo.upsert_session("running", "a1")
    async with running_app(tmp_path) as (app, _client):
        held = app.state.wd.paused_sessions
        assert len(held) == 620 and "running" not in held
        assert held["s0"].reason == "loop 0" and held["s619"].reason == "loop 619"


# --------------------------------------------------------------- AUD-35: a force push that does not say which branch
@pytest.mark.parametrize("cmd", [
    "git push -f", "git push --force", "git push --force origin", "git push -f origin HEAD", "git push -f origin @",
    "git push -uf origin HEAD", "git push origin +HEAD", "git push -f origin 2>&1", "git -C repo push -f",
    'git push -f origin "$(git branch --show-current)"', "git commit --amend --no-edit && git push -f",
    "git push -o ci.skip -f origin", "git push --force --force-with-lease", "git push --force --branches",
])
def test_aud35_a_force_push_without_a_branch_is_asked_about(cmd):
    found = [f for f in check_tool_call("Bash", {"command": cmd}) if f.rule_id == "X04"]
    assert found, cmd
    # it may be a branch of your own, so a person decides; every branch at once is refused
    assert all(f.ask for f in found) or "--branches" in cmd, cmd


@pytest.mark.parametrize("cmd", [
    "git push", "git push origin HEAD", "git push -u origin HEAD", "git push --force-with-lease",
    "git push --force-with-lease origin HEAD", "git push -f origin feature/x", "git push -f origin HEAD:feature/x",
    "git push -f origin feature/x 2>&1", "git push -f --tags", "git push -f origin v1.2", "git push -f --dry-run",
    "git push --follow-tags", "git push origin +feature/x", "git push -o ci.skip -f origin feature/x",
])
def test_aud35_other_pushes_stay_free(cmd):
    assert "X04" not in rules(cmd), cmd


# --------------------------------------------------------------- AUD-28: Haltdog's own addresses, on a hub of the network
WRITES = ["-X POST {}/api/v1/invites -d '{{}}'", "-X DELETE {}/api/v1/invites/i1", "-X POST {}/api/v1/agents -d '{{}}'",
          "-X DELETE {}/api/v1/agents/a1/instruction", "-X POST {}/api/v1/join -d '{{}}'", "-X POST {}/api/v1/anything-new"]


@pytest.mark.parametrize("base", ["http://hub.lan", "http://hub.lan:9443", "https://hub.lan/as/Bot/anthropic"])
@pytest.mark.parametrize("call", WRITES)
def test_aud28_every_write_to_the_haltdog_this_computer_joined_is_refused(tmp_path, monkeypatch, base, call):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(danger, "_KEY_DIRS", [str(tmp_path / ".haltdog")])
    (tmp_path / ".haltdog").mkdir()
    (tmp_path / ".haltdog" / "wired.json").write_text(json.dumps([{"base": base}]))
    assert "X10" in rules("curl " + call.format(base.split("/as/")[0])), call
    assert "X10" not in rules("curl " + call.format("http://localhost:3000")) or "instruction" in call


def test_aud28_the_go_ahead_for_a_held_instruction_is_known_anywhere_and_other_programs_are_not():
    assert "X10" in rules("curl -X DELETE http://192.168.1.9:9000/api/v1/agents/a1/instruction")
    for cmd in ("curl -X POST https://shop.example.com/api/v1/users -d '{}'", "curl -X POST http://localhost:3000/api/v1/agents",
                "curl -X POST http://localhost:3000/api/v1/invites -d '{}'", "curl http://127.0.0.1:8787/api/v1/invites"):
        assert "X10" not in rules(cmd), cmd
