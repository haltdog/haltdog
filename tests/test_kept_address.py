"""An agent that used another address than the model maker's (a company's gateway, GLM, Kimi, OpenRouter) keeps it:
`haltdog setup` puts Haltdog in between, and its calls go on to where they went before, with the key they carry.
Setup used to send them, key and all, to api.anthropic.com or api.openai.com, and the agent stopped working."""

import json

import httpx
import pytest
from helpers import Upstream, anthropic_body, anthropic_json, running_app

from haltdog import selfcheck, upstreams, wire
from haltdog.config import DEFAULT_PROVIDERS, load_settings

BASE = "http://127.0.0.1:8787"
GLM = "https://open.bigmodel.cn/api/anthropic"


@pytest.fixture(autouse=True)
def _no_shell_address(monkeypatch):
    for var in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"):
        monkeypatch.delenv(var, raising=False)


def _claude(tmp_path, settings=None):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    if settings is not None:
        (home / ".claude" / "settings.json").write_text(json.dumps(settings))
    return home, tmp_path / "data"


def _codex(tmp_path, config):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text(config)
    return home, tmp_path / "data"


def _address(home):
    return json.loads((home / ".claude" / "settings.json").read_text())["env"]["ANTHROPIC_BASE_URL"]


def _wire(home, data, tool, base=BASE, **kw):
    w = wire.Wiring(home, data, base, **kw)
    return w.run([tool]), w.notes


def test_claude_code_on_another_provider_goes_on_to_it(tmp_path):
    before = {"env": {"ANTHROPIC_BASE_URL": GLM + "/", "ANTHROPIC_AUTH_TOKEN": "made-up"}}
    home, data = _claude(tmp_path, before)
    (change,), _ = _wire(home, data, "claude-code")
    assert _address(home) == f"{BASE}/open-bigmodel-cn" and "on to open.bigmodel.cn, as before" in change.what
    kept = upstreams.load(data)["open-bigmodel-cn"]
    assert (kept.base_url, kept.protocol, kept.local) == (GLM, "anthropic", False)
    assert load_settings(env={}, data_dir=data).providers["open-bigmodel-cn"].base_url == GLM  # after a restart too
    assert set(DEFAULT_PROVIDERS) < set(load_settings(env={}, data_dir=data).providers)

    assert _wire(home, data, "claude-code") == ([], [])  # setup run again keeps it
    assert _address(home) == f"{BASE}/open-bigmodel-cn"
    assert selfcheck.wiring(data, home, fix=False)[0].ok
    wire.undo(data)
    assert json.loads((home / ".claude" / "settings.json").read_text()) == before


@pytest.mark.parametrize("official", ["https://api.anthropic.com", "https://api.anthropic.com/", None,
                                      "http://localhost:8787/anthropic", "http://192.168.7.7:8787/as/Claude/anthropic"])
def test_the_makers_own_address_and_haltdogs_are_nothing_to_keep(tmp_path, monkeypatch, official):
    monkeypatch.setattr(wire, "lan_addresses", lambda: ["192.168.7.7"])  # this computer's own address on the network
    home, data = _claude(tmp_path, {"env": {"ANTHROPIC_BASE_URL": official}} if official else {})
    _wire(home, data, "claude-code")
    assert _address(home) == f"{BASE}/anthropic" and upstreams.load(data) == {}


def test_an_address_set_in_the_shell_counts(tmp_path, monkeypatch):
    """Claude Code follows its settings file before the shell, so writing there would have dropped the shell's."""
    home, data = _claude(tmp_path)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://api.moonshot.cn/anthropic")
    _wire(home, data, "claude-code")
    assert _address(home) == f"{BASE}/api-moonshot-cn"
    assert upstreams.load(data)["api-moonshot-cn"].base_url == "https://api.moonshot.cn/anthropic"


@pytest.mark.parametrize("name, line", [
    (".zshrc", 'export ANTHROPIC_BASE_URL="https://llm.corp.example/claude"  # work'),
    (".config/fish/config.fish", "set -gx ANTHROPIC_BASE_URL https://llm.corp.example/claude"),
    (".bashrc", "  export ANTHROPIC_BASE_URL='https://llm.corp.example/claude';"),
])
def test_the_connect_button_reads_the_shell_profile(tmp_path, name, line):
    home, data = _claude(tmp_path)
    (home / name).parent.mkdir(parents=True, exist_ok=True)
    (home / name).write_text(f"# export ANTHROPIC_BASE_URL=https://old.example\nalias ll='ls -l'\n{line}\n")
    _wire(home, data, "claude-code")
    assert _address(home) == f"{BASE}/llm-corp-example"
    assert upstreams.load(data)["llm-corp-example"].base_url == "https://llm.corp.example/claude"


@pytest.mark.parametrize("odd", ["https://me:secret@gw.example/anthropic", "https://gw.example/a?key=1", "$GATEWAY",
                                 "https://gw.example:port"])
def test_an_address_that_cant_be_taken_over_is_left_alone_and_said(tmp_path, odd):
    before = {"env": {"ANTHROPIC_BASE_URL": odd}}
    home, data = _claude(tmp_path, before)
    changes, (note,) = _wire(home, data, "claude-code")
    assert changes == [] and "Claude Code was left as it is" in note and "secret" not in note
    assert json.loads((home / ".claude" / "settings.json").read_text()) == before


def test_join_leaves_an_agent_on_its_own_address(tmp_path):
    """The Haltdog is another computer's: this one doesn't get to add addresses it sends calls to."""
    home, data = _claude(tmp_path, {"env": {"ANTHROPIC_BASE_URL": GLM}})
    changes, (note,) = _wire(home, data, "claude-code", base="http://192.168.1.20:8787", machine="laptop")
    assert changes == [] and GLM in note and "haltdog.yaml on that computer" in note
    assert _address(home) == GLM and upstreams.load(data) == {}
    (home / ".claude" / "settings.json").write_text("{}")
    _wire(home, data, "claude-code", base="http://192.168.1.20:8787", machine="laptop")
    assert _address(home) == "http://192.168.1.20:8787/anthropic"


RELAY = '''model = "gpt-6.3"
model_provider = "relay"

[model_providers.relay]
name = "Relay"
base_url = "https://relay.example/openai/v1"  # ours
env_key = "RELAY_KEY"

[model_providers.relay.http_headers]
base_url = "not an address"

[model_providers."big box"]
base_url = "http://10.0.0.9:8000/v1"

[mcp_servers.docs]
command = "docs"
'''


def test_codex_with_a_provider_of_its_own_goes_through_too(tmp_path):
    """Codex then ignores openai_base_url, so it used to go past Haltdog while setup said it was connected."""
    home, data = _codex(tmp_path, RELAY)
    (change,), notes = _wire(home, data, "codex")
    text = (home / ".codex" / "config.toml").read_text()
    names, active = wire.codex_addresses(text)
    assert active == "relay" and names == {
        "": f"{BASE}/as/Codex%20CLI/openai/v1", "relay": f"{BASE}/as/Codex%20CLI/relay-example/v1",
        "big box": f"{BASE}/as/Codex%20CLI/10-0-0-9-8000/v1"}
    assert 'base_url = "not an address"' in text and 'env_key = "RELAY_KEY"' in text and notes == []
    assert "on to relay.example, as before" in change.what
    assert upstreams.load(data)["relay-example"].base_url == "https://relay.example/openai"
    assert selfcheck.wiring(data, home, fix=False)[0].ok

    direct = text.replace(names["relay"], "https://relay.example/openai/v1")
    (home / ".codex" / "config.toml").write_text(direct)
    (item,) = selfcheck.wiring(data, home, fix=False)
    assert not item.ok and "relay.example" in item.detail  # the address it uses, not the one it ignores

    late = '\n[model_providers.late]\nbase_url = "https://late.example/v1"\n'
    (home / ".codex" / "config.toml").write_text(text + late)
    _wire(home, data, "codex")
    with (home / ".codex" / "config.toml").open("a") as f:
        f.write('\n[mcp_servers.more]\ncommand = "more"\n')
    wire.undo(data)
    after, _ = wire.codex_addresses((home / ".codex" / "config.toml").read_text())
    assert after == {"": "", "relay": "https://relay.example/openai/v1", "big box": "http://10.0.0.9:8000/v1",
                     "late": "https://late.example/v1"}
    assert "mcp_servers.more" in (home / ".codex" / "config.toml").read_text()


def test_two_addresses_at_one_host_and_models_on_this_computer(tmp_path):
    data = tmp_path / "data"
    known = dict(DEFAULT_PROVIDERS)
    assert upstreams.keep(data, "https://gw.example/a/v1", "openai", known) == "/gw-example/v1"
    known |= upstreams.load(data)
    assert upstreams.keep(data, "https://gw.example/b", "anthropic", known) == "/gw-example-2"
    known |= upstreams.load(data)
    assert upstreams.keep(data, "https://GW.example/a/v1/", "openai", known) == "/gw-example/v1"
    assert upstreams.keep(data, "http://api/v1", "openai", known) == "/to-api/v1"  # /api is Haltdog's own
    known |= upstreams.load(data)
    assert upstreams.keep(data, "http://localhost:1234/v1", "openai", known) == "/localhost-1234/v1"
    assert upstreams.load(data)["localhost-1234"].local  # LM Studio: no bill
    assert upstreams.keep(data, "https://api.openai.com/v1", "openai", known) == "/openai/v1"
    (data / upstreams.FILE).write_text("{broken")
    assert upstreams.load(data) == {}


@pytest.mark.anyio
async def test_a_running_haltdog_sends_the_calls_on(tmp_path):
    """Setup starts Haltdog first and keeps the address after, from another process."""
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "hi"}])))
    async with running_app(tmp_path, up) as (app, client):
        assert (await client.post("/open-bigmodel-cn/v1/messages", json=anthropic_body())).status_code == 404
        route = upstreams.keep(tmp_path, GLM, "anthropic", app.state.settings.providers)
        for prefix in (route, f"/as/Claude{route}"):
            r = await client.post(f"{prefix}/v1/messages?beta=true", json=anthropic_body(),
                                  headers={"authorization": "Bearer made-up"})
            assert r.status_code == 200, r.text
        assert {str(q.url) for q in up.requests} == {f"{GLM}/v1/messages?beta=true"}
        assert all(q.headers["authorization"] == "Bearer made-up" for q in up.requests)
        listed = (await client.get("/api/v1/providers")).json()["configured"]
        assert {"name": "open-bigmodel-cn", "base_url": GLM, "protocol": "anthropic",
                "label": "open.bigmodel.cn"} in listed
