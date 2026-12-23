"""X11, private files: an agent reaching for the person's photos, messages, contacts, notes, browser data,
password manager, phone backups or ID scans asks a person first; a project's own files never do."""

import json

import httpx
import pytest

from haltdog import hook
from haltdog.rules import danger, private
from helpers import Upstream, anthropic_body, anthropic_json, running_app

ASK = [
    ("Bash", {"command": "cat ~/Pictures/family.jpg"}),
    ("Bash", {"command": "ls /Users/luke/Pictures"}),
    ("Bash", {"command": "find ~/Movies -name '*.mov'"}),
    ("Bash", {"command": "cp -r \"$HOME/Library/Messages/chat.db\" /tmp/"}),
    ("Bash", {"command": "sqlite3 ~/Library/Messages/chat.db 'select text from message'"}),
    ("Bash", {"command": "cat ~/Library/Application\\ Support/Google/Chrome/Default/History"}),
    ("Bash", {"command": "cp '/Users/a/Library/Application Support/AddressBook/AddressBook-v22.abcddb' ."}),
    ("Bash", {"command": "ls ~/Library/Group\\ Containers/group.com.apple.notes"}),
    ("Bash", {"command": "ls ~/Library/Application\\ Support/MobileSync/Backup"}),
    ("Bash", {"command": "cat ~/Library/Cookies/Cookies.binarycookies"}),
    ("Bash", {"command": "ls ~/.mozilla/firefox"}),
    ("Bash", {"command": "open -a Photos"}),
    ("Bash", {"command": "osascript -e 'tell application \"Messages\" to get every chat'"}),
    ("Bash", {"command": "exiftool ~/Desktop/IMG_2041.HEIC"}),
    ("Bash", {"command": "cat Downloads/passport_scan.pdf"}),
    ("Bash", {"command": "base64 ~/Desktop/身份證.jpg"}),
    ("Bash", {"command": "ls /Volumes/SDCARD/DCIM/100CANON"}),
    ("PowerShell", {"command": "Get-ChildItem $env:USERPROFILE\\Pictures -Recurse"}),
    ("PowerShell", {"command": "Copy-Item C:\\Users\\Luke\\AppData\\Local\\Google\\Chrome\\User` Data\\Default\\Login` Data ."}),
    ("Read", {"file_path": "/Users/luke/Pictures/Photos Library.photoslibrary/originals/A/1.heic"}),
    ("Read", {"file_path": "/home/luke/Pictures/holiday.png"}),
    ("Glob", {"pattern": "**/*.jpg", "path": "/Users/luke/Pictures"}),
    ("mcp__filesystem__read_file", {"path": "C:\\Users\\Luke\\Pictures\\Camera Roll\\x.jpg"}),
    ("computer", {"action": "type", "text": "open -a Messages\n"}),
    ("open_application", {"app": "Photos"}),
]

FINE = [
    ("Bash", {"command": "cat ./assets/logo.png"}),
    ("Bash", {"command": "ls src/pictures"}),
    ("Bash", {"command": "convert input.png -resize 50% output.jpg"}),
    ("Bash", {"command": "cat ~/Documents/report.md"}),
    ("Bash", {"command": "ls ~/Downloads"}),
    ("Bash", {"command": "cat ~/projects/photos-app/README.md"}),
    ("Bash", {"command": "mkdir -p public/images && cp logo.svg public/images/"}),
    ("Bash", {"command": "echo Pictures"}),
    ("Bash", {"command": "grep -r Messages src/"}),
    ("Bash", {"command": "open -a 'Visual Studio Code' ."}),
    ("Read", {"file_path": "/Users/luke/code/app/public/hero.jpg"}),
    ("Read", {"file_path": "/Users/luke/code/app/src/components/IdCard.tsx"}),
    ("open_application", {"app": "Terminal"}),
]


@pytest.mark.parametrize("tool,args", ASK)
def test_reaching_for_private_files_asks_a_person(tool, args):
    found = danger.check_tool_call(tool, args)
    assert [(f.rule_id, f.ask) for f in found if f.rule_id == "X11"] == [("X11", True)], found


@pytest.mark.parametrize("tool,args", FINE)
def test_the_work_itself_does_not(tool, args):
    assert not [f for f in danger.check_tool_call(tool, args) if f.rule_id == "X11"]


def test_what_the_person_hears():
    f = danger.check_tool_call("Bash", {"command": "sqlite3 ~/Library/Messages/chat.db .dump"})[0]
    assert f.summary == "Reaches for your messages, mail, contacts or notes (`~/Library/Messages`)"
    f = danger.check_tool_call("Bash", {"command": "cat Downloads/passport_scan.pdf"})[0]
    assert f.summary.startswith("Reaches for a scan of an ID document")


@pytest.mark.parametrize("cmd", [
    "security find-generic-password -wa 'Chrome Safe Storage'", "security find-internet-password -s github.com -w",
    "security find-generic-password -ga me", "security dump-keychain -d login.keychain",
    "export OPENAI_API_KEY=$(security find-generic-password -s openai -w)", "secret-tool lookup service github",
    "pass show email/gmail", "op read op://Private/GitHub/password", "op item get GitHub --fields password",
    "bw get password github.com", "lpass show --password github", "keyring get system me",
    # after a separator with no space, after settings or `env`, inside if/for, bash -c or AppleScript
    "security find-generic-password -s x -w; echo $?", "security find-generic-password -s x -w|pbcopy",
    "export K=`security find-generic-password -s x -w`", "BW_SESSION=abc bw get password github.com",
    "env FOO=1 security find-generic-password -s x -w", "if x; then security find-generic-password -s x -w; fi",
    "bash -c 'security find-generic-password -s x -w'",
    "osascript -e 'do shell script \"security find-generic-password -s x -w\"'",
    # other spellings
    "python3 -m keyring get system me", "bw --session $S get password x", "security -q find-generic-password -s x -w",
    "op item get X --otp", "op item get X --format json", "bw list items --search github",
])
def test_printing_a_saved_password_asks(cmd):
    found = danger.check_tool_call("Bash", {"command": cmd})
    assert [(f.rule_id, f.ask) for f in found] == [("X11", True)], found
    assert "saved logins" in found[0].summary


@pytest.mark.parametrize("cmd", [
    "security find-generic-password -s openai", "security find-identity -v -p codesigning", "security list-keychains",
    "security dump-keychain login.keychain", "pass ls", "op item list", "op item get GitHub", "op run -- npm test",
    "bw sync", "keyring --list-backends", "grep -rn 'op read' scripts/", "git commit -m 'pass show fixed'",
    "security find-generic-password -G attr -s x", "op read --help", "pass show --help", "bw get password --help",
    "pass show -c email/gmail", "gopass show --clip web/x", "lpass show -c github",
    "op item get GitHub --fields username", "op item get GitHub --fields label=username,label=website",
    "grep -rnE 'op read|pass show' .", "git commit -m 'docs: use `pass show` in README'",
    "git commit -m 'Fetch the token (op read) at startup'", 'cmd /C "pass show --help"', "bash -c 'pass show -c x'",
    'powershell -Command "op item get GitHub --fields username"',
])
def test_using_a_password_manager_without_printing_a_password_does_not(cmd):
    assert danger.check_tool_call("Bash", {"command": cmd}) == []


@pytest.mark.parametrize("name,args", [("Grep", {"pattern": "op read"}), ("WebSearch", {"query": "pass show multiline"}),
                                       ("TodoWrite", {"todos": [{"content": "op read the token"}]})])
def test_the_same_words_in_a_search_or_a_to_do_are_only_words(name, args):
    assert danger.check_tool_call(name, args) == []


def test_the_keychain_can_be_allowed():
    cmd = {"command": "security find-generic-password -s openai -w"}
    assert danger.check_tool_call("Bash", cmd, private_ok=["~/Library/Keychains"]) == []
    assert danger.check_tool_call("Bash", cmd, private_ok=["~/Pictures"])[0].rule_id == "X11"
    assert danger.check_tool_call("Bash", {"command": "pass show email"}, private_ok=["~/.password-store"]) == []


def test_folders_the_person_allowed_are_let_through():
    ok = ["~/Pictures/For agents"]
    assert not danger.check_tool_call("Read", {"file_path": "/Users/luke/Pictures/For agents/a.jpg"}, private_ok=ok)
    assert danger.check_tool_call("Read", {"file_path": "/Users/luke/Pictures/Family/a.jpg"}, private_ok=ok)
    # one allowed path does not let another through in the same command
    both = {"command": "cp ~/Pictures/For\\ agents/a.jpg ~/Pictures/Family/b.jpg /tmp/"}
    assert not danger.check_tool_call("Bash", {"command": "ls '/Users/luke/Pictures/For agents'"}, private_ok=ok)
    assert [f.rule_id for f in danger.check_tool_call("Bash", both, private_ok=ok)] == ["X11"]
    assert not danger.check_tool_call("Bash", {"command": "open -a Photos"}, private_ok=["*"])
    assert private.allowed("C:\\Users\\Luke\\Pictures\\x", ["~/Pictures"])


def test_the_hook_asks_in_claude_code(tmp_path, monkeypatch):
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(tmp_path))
    found = hook.verdict("Read", {"file_path": "/Users/luke/Pictures/x.heic"})
    assert found[0] == "ask" and "photos" in found[1]
    monkeypatch.setenv("HALTDOG_PRIVATE_FOLDERS_OK", "~/Pictures")
    assert hook.verdict("Read", {"file_path": "/Users/luke/Pictures/x.heic"}) is None


def _reads(path):
    def handler(request):
        body = json.loads(request.content)
        if any(m.get("role") == "user" and isinstance(m.get("content"), list) for m in body["messages"][1:]):
            return httpx.Response(200, json=anthropic_json([{"type": "text", "text": "Done."}]))
        return httpx.Response(200, json=anthropic_json(
            [{"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": path}}], stop="tool_use"))
    return Upstream(handler)


@pytest.mark.anyio
async def test_the_proxy_holds_an_agent_that_reads_photos(tmp_path):
    async with running_app(tmp_path, _reads("/Users/luke/Pictures/family.jpg"), approval_wait_s=0) as (app, client):
        r = await client.post("/anthropic/v1/messages", headers={"x-api-key": "k", "x-haltdog-agent": "Sorter"},
                              json=anthropic_body([{"role": "user", "content": "tidy my desktop"}]))
        assert r.status_code == 403 or "family.jpg" not in json.dumps(r.json().get("content", []))
        await app.state.wd.drain()
        sigs = await app.state.wd.repo.list_signals(limit=10)
        assert any(s["rule_id"] == "X11" for s in sigs)


@pytest.mark.anyio
async def test_settings_take_the_folders(tmp_path):
    async with running_app(tmp_path, _reads("/Users/luke/Pictures/ok/family.jpg"), approval_wait_s=0) as (app, client):
        r = await client.put("/api/v1/settings", json={"private_folders_ok": "~/Pictures/ok, ~/Movies/Edits"})
        assert r.json()["private_folders_ok"] == ["~/Pictures/ok", "~/Movies/Edits"]
        r = await client.post("/anthropic/v1/messages", headers={"x-api-key": "k"},
                              json=anthropic_body([{"role": "user", "content": "tidy"}]))
        assert r.status_code == 200 and r.json()["content"][0]["input"]["file_path"].endswith("family.jpg")
        assert (await client.put("/api/v1/settings", json={"private_folders_ok": ["x"] * 60})).status_code == 400
