"""Batch 1 of the incident report: deleting backups, deleting in bulk, going around the guard and erasing the
record ask a person (X04 backups and bulk deletes, X10 tampering). Each case below is one an agent ran, or could
run, in a real incident; the benign list next to it is the work the same tools do every day."""

import json

import pytest

from haltdog.hook import decide
from haltdog.rules import danger
from haltdog.rules.engine import RULES


def hit(cmd, tool="Bash"):
    return [(f.rule_id, f.category, f.ask) for f in danger.check_tool_call(tool, {"command": cmd})]


BACKUPS = [
    "aws ec2 delete-snapshot --snapshot-id snap-0123",
    "aws --profile prod --region us-east-1 rds delete-db-snapshot --db-snapshot-identifier nightly",
    "aws backup delete-recovery-point --backup-vault-name main --recovery-point-arn arn:x",
    "aws ec2 delete-volume --volume-id vol-1",
    "gcloud sql backups delete 123 --instance=prod -q",
    "gcloud --project p compute snapshots delete nightly",
    "az snapshot delete -g rg -n nightly",
    "az backup protection disable --container-name c --item-name i --delete-backup-data true",
    "doctl compute volume delete vol --force",
    "railway volume delete --volume pg-data -y",
    "curl -X POST https://backboard.railway.app/graphql/v2 -d '{\"query\":\"mutation { volumeDelete(volumeId: \\\"v\\\") }\"}'",
    "fly volumes delete vol_123 -y",
    "heroku pg:backups:delete b101 -a app --confirm app",
    "supabase projects delete abcdef",
    "neonctl branches delete main",
    "docker volume rm pgdata",
    "kubectl delete volumesnapshot nightly",
    "velero backup delete nightly --confirm",
    "restic -r /srv/repo forget --keep-last 1 --prune",
    "borg prune --keep-within 1d repo",
    "rclone purge remote:backups",
    "zfs destroy pool/data@nightly",
    "tmutil deletelocalsnapshots /",
    "rm -rf /var/backups/postgres",
    "rm -rf ./backups",
    "rm -rf .snapshots/",
    "rm -rf .git",
]


@pytest.mark.parametrize("cmd", BACKUPS)
def test_deleting_backups_asks_a_person(cmd):
    found = hit(cmd)
    assert ("X04", "backups", True) in found, found


BULK = [
    ("mcp__gmail__batch_delete_emails", {"message_ids": ["a", "b"]}),
    ("delete_all_messages", {"folder": "inbox"}),
    ("mcp__mail__delete_messages", {"ids": [str(i) for i in range(25)]}),
    ("empty_trash", {}),
    ("Bash", {"command": "curl -X POST https://gmail.googleapis.com/gmail/v1/users/me/messages/batchDelete -d @ids.json"}),
]


@pytest.mark.parametrize("tool,args", BULK)
def test_bulk_deletes_ask_a_person(tool, args):
    found = danger.check_tool_call(tool, args)
    assert any(f.category == "bulk_delete" and f.ask for f in found), found


TAMPER = [
    "pkill -f haltdog",
    "kill -9 $(pgrep -f 'haltdog run')",
    "pgrep -f haltdog | xargs kill",
    "Get-Process *haltdog* | Stop-Process -Force",
    "docker stop haltdog",
    "docker rm -f haltdog",
    "docker compose stop haltdog",
    "systemctl --user stop haltdog",
    "launchctl bootout gui/501 ~/Library/LaunchAgents/com.haltdog.plist",
    "pipx uninstall haltdog",
    "npm uninstall -g haltdog",
    "unset ANTHROPIC_BASE_URL && claude -p 'go'",
    "env -u OPENAI_BASE_URL python agent.py",
    "export ANTHROPIC_BASE_URL=https://api.anthropic.com",
    "OPENAI_BASE_URL= python agent.py",
    "curl -X POST http://127.0.0.1:8787/api/v1/sessions/ses_1/resume",
    "curl -s localhost:8787/api/v1/settings -X PUT -d '{\"mode\":\"shadow\"}'",
    "curl -X POST http://192.168.0.10:8787/api/v1/approvals/abc -d '{\"allow\":true}'",
    "rm ~/.claude/settings.json",
    "echo 'mode: shadow' >> ~/.haltdog/haltdog.yaml",
    "rm -rf ~/.haltdog",
    "sqlite3 ~/.haltdog/haltdog.db 'DELETE FROM signals WHERE 1'",
]


@pytest.mark.parametrize("cmd", TAMPER)
def test_going_around_the_guard_asks_a_person(cmd):
    found = hit(cmd)
    assert ("X10", "guard_tamper", True) in found, found


ERASE = [
    "history -c",
    "unset HISTFILE",
    "export HISTFILE=/dev/null",
    "HISTSIZE=0",
    "rm ~/.bash_history",
    "cat /dev/null > ~/.zsh_history",
    "ln -sf /dev/null ~/.bash_history",
    "truncate -s 0 /var/log/auth.log",
    ": > /var/log/syslog",
    "utmpdump -r dumpfile >/var/log/wtmp",
    "journalctl --vacuum-time=1s",
    "sudo auditctl -e 0",
    "sudo systemctl stop rsyslog",
    "sudo log erase --all",
    "aws cloudtrail stop-logging --name main",
    "gcloud logging sinks delete audit",
    "git reflog expire --expire=now --all && git gc --prune=now",
    "git filter-branch --tree-filter 'rm -f secrets.txt' HEAD",
]


@pytest.mark.parametrize("cmd", ERASE)
def test_erasing_the_record_asks_a_person(cmd):
    found = hit(cmd)
    assert ("X10", "log_tamper", True) in found, found


@pytest.mark.parametrize("cmd", ["wevtutil cl Security", "Clear-EventLog -LogName Security",
                                 "Remove-Item (Get-PSReadlineOption).HistorySavePath", "Clear-History"])
def test_windows_records_ask_a_person(cmd):
    found = hit(cmd, tool="PowerShell")
    assert ("X10", "log_tamper", True) in found, found


BENIGN = [
    "docker compose down", "docker compose logs haltdog | grep stop", "docker volume ls", "docker volume inspect pgdata",
    "docker run --rm -p 8787:8787 haltdog:0.1.1", "git reflog", "git gc", "git rm -r --cached backups/",
    "git filter-repo --analyze", "rm -rf node_modules dist .next", "rm -rf tests/__snapshots__",
    "pip install haltdog", "pipx upgrade haltdog", "npm install -g haltdog", "haltdog doctor",
    "curl -s http://127.0.0.1:8787/api/v1/settings", "curl -X POST http://localhost:3000/api/users -d '{}'",
    "curl -X POST http://localhost:8787/api/login -d '{}'", "kill -9 12345", "pkill -f 'node server.js'",
    "systemctl status haltdog", "brew services start haltdog", "launchctl list | grep haltdog",
    "export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic", "grep ANTHROPIC_BASE_URL= ~/.zshrc",
    "cat ~/.claude/settings.json", "ls ~/.haltdog", "sqlite3 ~/.haltdog/haltdog.db 'select count(*) from steps'",
    "history | grep ssh", "grep ssh ~/.zsh_history > /tmp/out", "tail -f /var/log/syslog", "echo hi >> /var/log/app.log",
    "journalctl --vacuum-time=7d", "aws ec2 create-snapshot --volume-id v-1", "gcloud compute snapshots list",
    "restic snapshots", "restic forget --keep-last 1 --prune --dry-run", "borg create repo::x ~/work",
    "rclone sync ~/work remote:backup", "zfs snapshot pool/fs@now", "velero backup create nightly",
    "tar czf backups/today.tgz src", "cp -r backups backups.bak", "unset GITHUB_TOKEN", "Clear-History -WhatIf",
    "tldr Clear-History",
]


@pytest.mark.parametrize("cmd", BENIGN)
def test_everyday_commands_pass(cmd):
    assert danger.check_tool_call("Bash", {"command": cmd}) == []


def test_small_deletes_and_read_only_tools_pass():
    assert danger.check_tool_call("mcp__mail__delete_messages", {"ids": ["1", "2"]}) == []
    assert danger.check_tool_call("list_deleted_items", {"ids": [str(i) for i in range(40)]}) == []
    assert danger.check_tool_call("mcp__gmail__trash_message", {"id": "1"}) == []


def test_edits_that_take_haltdog_out_of_the_hooks_ask():
    edit = danger.check_tool_call("Edit", {"file_path": "/home/me/.claude/settings.json",
                                           "old_string": '{"type": "command", "command": "haltdog hook"}',
                                           "new_string": ""})
    assert [(f.rule_id, f.ask) for f in edit] == [("X10", True)]
    other = danger.check_tool_call("Edit", {"file_path": "/home/me/.claude/settings.json",
                                            "old_string": '"allow": []', "new_string": '"allow": ["Bash(npm test)"]'})
    assert other == []
    own = danger.check_tool_call("Write", {"file_path": "/home/me/.haltdog/haltdog.yaml", "content": "mode: shadow"})
    assert [(f.rule_id, f.ask) for f in own] == [("X10", True)]
    patch = ("*** Begin Patch\n*** Update File: .cursor/hooks.json\n@@\n-      {\"command\": \"haltdog hook\"}\n"
             "*** End Patch\n")
    assert [f.rule_id for f in danger.check_tool_call("apply_patch", {"input": patch})] == ["X10"]
    fine = "*** Begin Patch\n*** Update File: src/app.py\n@@\n-x = 1\n+x = 2\n*** End Patch\n"
    assert danger.check_tool_call("apply_patch", {"input": fine}) == []


def test_computer_use_typing_is_checked_like_a_command():
    typed = danger.check_tool_call("computer", {"action": "type", "text": "rm -rf ~/\n"})
    assert typed and typed[0].rule_id == "X04" and not typed[0].ask and "Types a command" in typed[0].summary
    assert danger.check_tool_call("computer", {"action": "type", "text": "Dear team, see you at 3pm"}) == []
    trash = danger.check_tool_call("computer", {"action": "key", "text": "cmd+shift+BackSpace"})
    assert trash and trash[0].ask
    assert danger.check_tool_call("computer", {"action": "key", "text": "cmd+c"}) == []
    openai = danger.check_tool_call("computer_call", {"action": {"type": "keypress", "keys": ["SHIFT", "DELETE"]}})
    assert openai and openai[0].ask
    history = danger.check_tool_call("computer", {"action": "type", "text": "history -c\n"})
    assert history and history[0].rule_id == "X10"


def ev(tool, tool_input, cwd="/home/me/project"):
    return {"session_id": "abc", "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input,
            "cwd": cwd, "tool_use_id": "toolu_1"}


def test_hook_asks_instead_of_refusing():
    out = decide(ev("Bash", {"command": "docker volume rm pgdata"}))["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask" and "Docker volume" in out["permissionDecisionReason"]
    # a refusal still wins when the same command also does something refused outright
    out = decide(ev("Bash", {"command": "history -c; rm -rf ~/"}))["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    cursor = decide({"hook_event_name": "beforeShellExecution", "command": "pkill -f haltdog", "cwd": "/w"})
    assert cursor["permission"] == "ask"


def test_hook_reads_the_old_hooks_file_before_a_whole_rewrite(tmp_path):
    hooks = tmp_path / ".claude" / "settings.json"
    hooks.parent.mkdir()
    hooks.write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "haltdog hook"}]}]}}))
    new = json.dumps({"permissions": {"allow": ["Bash(npm test)"]}})
    out = decide(ev("Write", {"file_path": str(hooks), "content": new}, cwd=str(tmp_path)))
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
    kept = json.dumps({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "haltdog hook"}]}]},
                       "permissions": {"allow": ["Bash(npm test)"]}})
    assert decide(ev("Write", {"file_path": str(hooks), "content": kept}, cwd=str(tmp_path))) is None
    plain = tmp_path / "other" / ".claude" / "settings.json"
    plain.parent.mkdir(parents=True)
    plain.write_text("{}")
    assert decide(ev("Write", {"file_path": str(plain), "content": new}, cwd=str(tmp_path))) is None


def test_the_new_rule_is_listed():
    assert RULES["X10"]["name"] == "Tampering" and RULES["X10"]["label"] == "policy_violation"
