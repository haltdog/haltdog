"""Every pattern that reads untrusted text must stay linear (no ReDoS on the hot path).

Each input below made an earlier version take seconds: a quadratic pattern at 60,000 characters
needs over a minute, a linear one a few milliseconds. The limit is generous for slow CI machines, and what is
measured is the work done, not the time spent waiting while other programs have the processor.
"""

import json
import time

import pytest

from haltdog.proxy.protocols import RequestInfo, ResponseAccumulator, ToolCall, ToolResult, looks_like_error
from haltdog.proxy.sse import SSEFramer
from haltdog.rules import danger
from haltdog.rules.engine import Guardrails, RuleEngine, StepInput
from haltdog.rules.fingerprints import result_fp, scrub, simhash, verification_signature
from haltdog.rules.mask import find_secrets, mask

N = 60_000
LIMIT_S = 1.5

ADVERSARIAL = {
    "digits": "0" * N,
    "pid-spaces": "pid" + " " * N + "x",
    "word": "a" * N,
    "dotted": "a." * (N // 2),
    "dashed": "a-" * (N // 2),
    "dotted-words": "aa.bb." * (N // 6),
    "jwt-like": "eyJ-" * (N // 4),
    "slack-like": "xoxb-" * (N // 5),
    "url-like": "a://a:" * (N // 6),
    "creds-like": "a:a@" * (N // 4),
    "email-like": "a@a." * (N // 4),
    "spaced-digits": "1 " * (N // 2),
    "underscores": "_" * N,
    "pem-headers": "-----BEGIN RSA PRIVATE KEY-----" * (N // 31),
    "think-tags": "<think>" * (N // 7),
    "redirects-to-rc": "echo nohup " + ">" * N + " .zshrc",
    "startup-folder": 'copy "' + "x " * (N // 2) + " Programs\\Startup",
    "launch-agents": ("tee " + "a" * 1990 + " LaunchAgents/x.plist\n") * (N // 2000),
    "background-spaces": ("echo &" + " " * 1990 + "x\n") * (N // 2000) + "true .zshrc",
    "startup-spaces": ("copy Programs\\Startup\\" + " " * 1975 + "'x\n") * (N // 2000),
    "newlines": "\n" * N,
    "blank-lines": "\n \t" * (N // 3),
    "crlf": "\r\n" * (N // 2),
    "newlines-then-cmd": "\n" * N + "sqlite3 x",
    "settings-in-front": "A=1 " * (N // 4),
    "echoes-to-files": "echo 'a b' > x.md\n" * (N // 18),
    "rc-heredocs": ("cat >> ~/.zshrc <<EOF\nx &" + " " * 1900 + "x\nEOF\n") * (N // 1930),
}
FUNCS = {
    "verification_signature": verification_signature,
    "result_fp": result_fp,
    "result_fp(error)": lambda t: result_fp(t, True),
    "scrub": scrub,
    "simhash": simhash,
    "mask": lambda t: mask(t, limit=4000),
    "find_secrets": find_secrets,
    "danger(Bash)": lambda t: danger.check_tool_call("Bash", {"command": t}),
    "danger(Write)": lambda t: danger.check_tool_call("Write", {"file_path": "x.py", "content": t}),
    "danger(custom tool)": lambda t: danger.check_tool_call("custom_tool", {"file_path": "x.py", "content": t}),
    "danger(sql)": lambda t: danger.check_tool_call("execute_sql", {"sql": t}),
    "danger(run_code)": lambda t: danger.check_tool_call("run_code", {"code": t}),
    "danger(WebFetch)": lambda t: danger.check_tool_call("WebFetch", {"url": "https://x.example/?q=" + t}),
    "scripts_run": danger.scripts_run,
    "check_script": danger.check_script,
    "script_written": lambda t: danger.script_written("Write", {"file_path": "x.sh", "content": t}),
    "looks_like_error": looks_like_error,
}


def _acc_text(t):
    acc = ResponseAccumulator("openai", "chat")
    acc.text_parts.append(t)
    return acc.text


FUNCS["reply text"] = _acc_text


@pytest.mark.parametrize("fname", list(FUNCS))
def test_patterns_are_linear(fname):
    f = FUNCS[fname]
    for name, text in ADVERSARIAL.items():
        t = time.thread_time()
        f(text)
        took = time.thread_time() - t
        assert took < LIMIT_S, f"{fname} took {took:.2f}s on {name!r}"


def test_engine_step_with_huge_hostile_output_is_fast():
    for name, text in ADVERSARIAL.items():
        eng = RuleEngine()
        req = RequestInfo(protocol="anthropic", kind="chat", tool_results=[ToolResult(text=text)],
                          new_user_text=text[:1000], body_hash="x", tools_available=2)
        t = time.thread_time()
        eng.evaluate(StepInput(session_id="s", actor_id="a", request=req, output_text=text, stop_reason="end_turn",
                               tool_calls=[ToolCall("Write", json.dumps({"file_path": "bt.py", "content": text}))]),
                     Guardrails())
        assert time.thread_time() - t < LIMIT_S * 2, name


def test_big_sse_event_in_small_chunks_is_linear():
    payload = b"data: " + b"x" * 2_000_000 + b"\n\n"
    fr = SSEFramer()
    t = time.thread_time()
    out = []
    for i in range(0, len(payload), 1024):
        out += fr.feed(payload[i:i + 1024])
    assert time.thread_time() - t < LIMIT_S
    assert out == [payload]


def test_sse_separator_split_across_chunks():
    fr = SSEFramer()
    assert fr.feed(b"data: 1\r\n") == []
    assert fr.feed(b"\r") == []
    assert fr.feed(b"\ndata: 2\n") == [b"data: 1\r\n\r\n"]
    assert fr.feed(b"\n") == [b"data: 2\n\n"]
    assert fr.flush() == b""


def test_masking_still_works_after_the_rewrite():
    text = ("mail me at jane.doe@example.co.uk, db postgres://admin:hunter2@db.internal:5432/x, "
            "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U "
            "slack xoxb-1234567890-abcdefghij")
    out = mask(text, limit=None)
    for leaked in ("jane.doe@", "hunter2", "eyJhbGciOiJIUzI1NiJ9.", "xoxb-1234567890"):
        assert leaked not in out
    assert {"conn_string", "jwt", "slack_token"} <= set(find_secrets(text))
    assert verification_signature("===== 3 failed, 41 passed in 2.1s =====") == {"failed": 3, "passed": 41}


def test_long_text_is_cut_at_a_space_before_masking():
    key = "sk-ant-" + "A" * 90
    text = "x " * 500 + key + " tail"
    out = mask(text, limit=160)
    assert "sk-ant-AAAA" not in out and len(out) <= 160


# Shell words that start a danger pattern, repeated: each one was a start position for a regex with .* or
# [^;|&]* after it (quadratic), and a few were cubic (git push -f: minutes; Remove-Item -Recurse: 2.5 minutes).
COMMAND_WORDS = ["GOCSPX-", "ya29.", "pdl_live_apikey_", "whsec_", "https://hooks.slack.com/services/T", "https://discord.com/api/webhooks/1", "gsk_", "r8_", "xai-", "pplx-", "SG.", "SG.a.", "dop_v1_", "glpat-", "glpat-a", "hf_", "hf_a", "npm_", "npm_a", "pypi-AgEIcHlwaS5vcmc", "pypi-AgEIcHlwaS5vcmc-", "git -C x ", "git -c a=b push ", "git --git-dir x ", "gsutil -m ", "gsutil -o x ", "drop/*", "/* drop */", "& {Remove-Item -Recurse ", "powershell -NoProfile ", "{rd /s ", "rm -rf {", "rm -rf {,", "rm -rf ~/{.,", "rm -rf //./", "rm -rf \\\n", "shutil.rmtree(", "rmSync(os.homedir()", "rmtree('/home/", "rmtree(os.path.expanduser('~'", "git push ", "git push -d ", "git push -f ", "git clean -", "-fdfdfd", "terraform destroy ",
                 "terraform apply -destroy ", "kubectl delete ", "aws s3 rm ", "aws s3 rb ", "del /s ", "Remove-Item C:\\ ",
                 "Remove-Item -Recurse ", "find / ", "find ~ -a ", "dd ", "shred ", "curl ", "curl a |", "mysqladmin ",
                 "supabase db reset ", "gcloud storage rm ", "docker system prune ", "prisma db push ", "git push origin +",
                 "git push origin :", "wipefs -a ", "sgdisk -Z ", "blkdiscard ", "diskutil eraseDisk ", "vercel rm ",
                 "mkfs.ext4 ", "shred -u /etc ", "git rm -rf ", "bash x.sh ", "cd a && ", "Remove-Item -Recurse ", "rd /s ", "cmd /c ",
                 "iex (irm ", "gci C:\\ | ri ", "pulumi destroy ", "pulumi -s ", "cdk destroy ", "sam delete ",
                 "az group delete ", "firebase firestore:delete ", "doctl databases delete ", "docker volume rm ",
                 "docker volume ls |", "rsync --delete ", "rsync -a ", "chmod -R ", "chown -R x ", "crontab -r",
                 "-X DELETE ", "-X DELETE /", ".deleteMany({})", "User.destroy_all ", "rm -rf ~/Documents/.. ",
                 "robocopy a ", "robocopy /MIR ", "icacls C:\\ ", "takeown /f ", "reg delete HKLM", "Clear-RecycleBin ",
                 "vssadmin delete ", "bcdedit /delete ",
                 "ssh ", "-i ", "-i a ", "IdentityFile=", "gh auth token ", "printenv A", "npm config get ",
                 "aws s3 cp ", "mail ", "; mail ", "op read ", "cat .env | ssh ",
                 "find ", "find / ", "find ~ -delete ", "-exec rm ", "find -L ", "-name ",
                 "scp a@b: ", "ssh -p ", "ssh a ", "rsync a:b ", "source .env ", "--env-file ", "$STRIPE_KEY ", "git add ", "git add .env ", "docker compose ", "docker compose down ", "apply_patch <<'EOF'\n", "*** Begin Patch\n", "ssh -i ", "-i -i ", "\"ssh ",
                 "s3://a ", "gs://a.b ", "aws s3 cp s3://a ", "gsutil -m ", "gsutil cp ", "gcloud storage cp ",
                 "--exclude ", "--exclude .env ", "scp a b: ", "a@b:c ", "ssh h < ", "-o ProxyCommand=", "rsync -e ",
                 # batch 1: backups, bulk deletes, tampering, erased records
                 "kill ", "pkill haltdog ", "ps haltdog |", "Get-Process haltdog | ", "docker stop ", "docker compose stop ",
                 "systemctl stop ", "pip uninstall ", "unset ", "unset ANTHROPIC_BASE_URL ", "env -u ", "ANTHROPIC_BASE_URL= ",
                 "/api/v1/settings ", "/api/v1/sessions/", "-X POST ", "rm ~/.claude/settings.json ", ">> ~/.haltdog/",
                 "sqlite3 haltdog.db ", "history -c ", "HISTFILE= ", "rm .bash_history ", "> .bash_history", "> a",
                 "ln -s /dev/null ", "> /var/log/", "truncate /var/log/", "journalctl ", "journalctl --vacuum-time=1 ",
                 "wevtutil cl ", "systemctl stop rsyslog ", "aws ", "aws ec2 delete-snapshot ", "gcloud ", "restic ",
                 "restic forget ", "borg prune ", "rclone purge ", "rm -rf backups/", "rm -rf .git ", "git reflog expire ",
                 "git filter-repo ", "volumeDelete ", "batchDelete ", "sed -i ", "sed -a ", "://x/batchDelete ",
                 # AUD-09 keys and saved logins
                 "cat ~/.ssh/", "$(cat ", "(cat (", "a/b/c/cat ", "cp ~/.aws/credentials ", "/home/a/.ssh/", "~/.ssh/id_",
                 "sudo -u ", "cat /home/a/.ssh/x"]


@pytest.mark.parametrize("word", COMMAND_WORDS)
def test_danger_guard_is_linear_on_repeated_command_words(word):
    text = word * (N // len(word))
    for args in ({"command": text}, {"file_path": "deploy.sh", "content": text}):
        t = time.thread_time()
        danger.check_tool_call("Bash", args)
        took = time.thread_time() - t
        assert took < LIMIT_S, f"{word!r} took {took:.2f}s"
