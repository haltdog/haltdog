"""On a company network: agents and Haltdog go out through a proxy, and certificates are the company's own.
`haltdog setup` used to send Claude Code and Codex to 127.0.0.1 by way of the proxy, which can't reach this computer, so
every model call failed; and the Haltdog that starts at login knew nothing of the proxy."""

import http.server
import io
import json
import logging
import os
import ssl
import stat
import subprocess
import sys
import threading
from types import SimpleNamespace

import httpx
import pytest
from helpers import Upstream, anthropic_body, running_app

from haltdog import __main__, adapters, apikey, hook, net, server, wire

BASE = "http://127.0.0.1:8787"
PROXY = "http://sam:s3cret@proxy.corp:3128"
VARS = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")


@pytest.fixture(autouse=True)
def _own_network(monkeypatch):
    for var in VARS:
        monkeypatch.delenv(var, raising=False)
        monkeypatch.delenv(var.lower(), raising=False)
    net.ssl_context.cache_clear()
    yield
    net.ssl_context.cache_clear()


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    for tool in (".claude", ".codex", ".openclaw"):
        (h / tool).mkdir(parents=True)
    return h


def _setup(home, base=BASE):
    return wire.Wiring(home, home.parent / "data", base).run(["claude-code", "codex", "openclaw"])


def _claude_env(home):
    return json.loads((home / ".claude" / "settings.json").read_text())["env"]


# ------------------------------------------------------------------ the agents
def test_agents_behind_a_proxy_reach_haltdog_directly(home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    changes = _setup(home)
    assert _claude_env(home)["NO_PROXY"] == "127.0.0.1,localhost"
    assert (home / ".codex" / ".env").read_text() == "NO_PROXY=127.0.0.1,localhost\n"
    assert "NO_PROXY=127.0.0.1,localhost\n" in (home / ".openclaw" / ".env").read_text()
    assert "s3cret" not in " ".join(c.what for c in changes)
    assert _setup(home) == []  # a second time changes nothing
    wire.undo(home.parent / "data")
    assert not (home / ".codex" / ".env").exists() and not (home / ".claude" / "settings.json").exists()


def test_without_a_proxy_nothing_is_added(home):
    _setup(home)
    assert "NO_PROXY" not in _claude_env(home) and not (home / ".codex" / ".env").exists()


def test_what_no_proxy_held_stays_and_comes_back_after_undo(home, monkeypatch):
    settings, dotenv = home / ".claude" / "settings.json", home / ".codex" / ".env"
    settings.write_text(json.dumps({"env": {"HTTPS_PROXY": PROXY, "NO_PROXY": ".corp,10.0.0.0/8"}}))
    dotenv.write_text("HTTP_PROXY=http://proxy.corp:3128\nNO_PROXY=.corp\nMINE=1\n")
    _setup(home)
    assert _claude_env(home)["NO_PROXY"] == ".corp,10.0.0.0/8,127.0.0.1,localhost"
    assert dotenv.read_text() == "HTTP_PROXY=http://proxy.corp:3128\nNO_PROXY=.corp,127.0.0.1,localhost\nMINE=1\n"
    data = json.loads(settings.read_text())  # changed by the person since, so undo only takes ours out
    settings.write_text(json.dumps({**data, "model": "opus"}))
    dotenv.write_text(dotenv.read_text() + "LATER=2\n")
    wire.undo(home.parent / "data")
    assert json.loads(settings.read_text()) == {
        "env": {"HTTPS_PROXY": PROXY, "NO_PROXY": ".corp,10.0.0.0/8"}, "model": "opus"}
    assert dotenv.read_text() == "HTTP_PROXY=http://proxy.corp:3128\nNO_PROXY=.corp\nMINE=1\nLATER=2\n"


def test_a_haltdog_on_another_computer_is_kept_off_the_proxy_too(home, monkeypatch):
    monkeypatch.setenv("https_proxy", "proxy.corp:3128")
    monkeypatch.setenv("no_proxy", "localhost 127.0.0.1")
    _setup(home, "http://192.168.0.33:8787")
    assert _claude_env(home)["NO_PROXY"] == "localhost 127.0.0.1 192.168.0.33"


@pytest.mark.parametrize("value", ["*", "127.0.0.1", "127.0.0.0/8", "localhost, 127.0.0.1", ".corp 127.0.0.1"])
def test_a_no_proxy_that_covers_haltdog_is_left_alone(home, monkeypatch, value):
    monkeypatch.setenv("HTTP_PROXY", PROXY)
    monkeypatch.setenv("NO_PROXY", value)
    _setup(home)
    assert "NO_PROXY" not in _claude_env(home)


@pytest.mark.parametrize(("host", "value", "direct"), [
    ("api.corp.com", ".corp.com", True), ("api.corp.com", "corp.com", True), ("api.corp.com", "*.corp.com", True),
    ("notcorp.com", "corp.com", False), ("corp.com", ".corp.com", True), ("10.1.2.3", "10.0.0.0/8", True),
    ("11.1.2.3", "10.0.0.0/8", False), ("::1", "[::1]", True), ("api.openai.com", "", False), ("a.com", " , ", False)])
def test_no_proxy_is_read_as_other_programs_do(host, value, direct):
    assert net.bypassed(host, value) is direct


def test_the_shell_lines_and_the_frameworks_keep_haltdog_off_the_proxy(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    monkeypatch.setenv("no_proxy", ".corp")
    lines = __main__.env_lines(BASE, "sh", fail_open=False)
    assert {f"export {v}='.corp,127.0.0.1,localhost'" for v in ("NO_PROXY", "no_proxy")} <= set(lines)
    assert "$env:NO_PROXY = '.corp,127.0.0.1,localhost'" in __main__.env_lines(BASE, "powershell", fail_open=False)
    assert 'set "NO_PROXY=.corp,127.0.0.1,localhost"' in __main__.env_lines(BASE, "cmd", fail_open=False)
    assert adapters.base_url("anthropic", url=BASE) == f"{BASE}/anthropic"
    assert os.environ["no_proxy"] == ".corp,127.0.0.1,localhost" and "NO_PROXY" not in os.environ
    assert not any("NO_PROXY" in ln for ln in __main__.env_lines(BASE, "sh", fail_open=False))  # covered now


def test_claude_code_says_at_the_start_that_the_proxy_is_in_the_way():
    env = {"ANTHROPIC_BASE_URL": f"{BASE}/anthropic", "HTTPS_PROXY": PROXY}
    msg = hook.session_start({}, env=env, check=lambda url: True)["systemMessage"]
    assert "the proxy proxy.corp:3128" in msg and "setup" in msg and "s3cret" not in msg
    assert hook.session_start({}, env={**env, "NO_PROXY": "127.0.0.1"}, check=lambda url: True) is None
    lan = {**env, "ANTHROPIC_BASE_URL": "http://192.168.0.33:8787/as/Claude/anthropic"}
    assert "join" in hook.session_start({}, env=lan, check=lambda url: True)["systemMessage"]


def test_the_start_notice_knows_a_provider_that_was_kept(home, monkeypatch):
    settings = home / ".claude" / "settings.json"
    settings.write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://open.bigmodel.cn/api/anthropic"}}))
    _setup(home)
    monkeypatch.setenv("HALTDOG_DATA_DIR", str(home.parent / "data"))
    env = {"ANTHROPIC_BASE_URL": _claude_env(home)["ANTHROPIC_BASE_URL"]}
    assert env["ANTHROPIC_BASE_URL"] == f"{BASE}/open-bigmodel-cn"
    assert "isn't answering" in hook.session_start({}, env=env, check=lambda url: False)["systemMessage"]


# ------------------------------------------------------------------ Haltdog itself
def test_the_service_gets_the_proxy_of_the_terminal_setup_ran_in(tmp_path, monkeypatch):
    ca = tmp_path / "corp.pem"
    ca.write_text("x")
    net.save(tmp_path, {"https_proxy": PROXY, "NO_PROXY": ".corp", "NODE_EXTRA_CA_CERTS": str(ca),
                        "SSL_CERT_FILE": "/gone.pem"})
    if sys.platform != "win32":  # the address can hold a password
        assert stat.S_IMODE((tmp_path / net.FILE).stat().st_mode) == 0o600
    net.load(tmp_path)
    assert {v: os.environ.get(v) for v in VARS if os.environ.get(v)} == {
        "HTTPS_PROXY": PROXY, "NO_PROXY": ".corp", "NODE_EXTRA_CA_CERTS": str(ca)}
    assert net.proxied(os.environ) == "proxy.corp:3128"  # what people see: never the password


def test_a_proxy_the_service_was_given_wins_and_one_that_is_gone_is_forgotten(tmp_path, monkeypatch):
    net.save(tmp_path, {"HTTPS_PROXY": PROXY, "NO_PROXY": ".corp"})
    monkeypatch.setenv("HTTPS_PROXY", "http://other:1")
    net.load(tmp_path)
    assert os.environ["HTTPS_PROXY"] == "http://other:1" and "NO_PROXY" not in os.environ
    net.save(tmp_path, {"PATH": "/bin"})  # setup again, from a network without one
    assert not (tmp_path / net.FILE).exists()
    net.load(tmp_path)
    (tmp_path / net.FILE).write_text("[1]")
    net.load(tmp_path)  # damaged: nothing taken over


@pytest.fixture
def proxy():
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", seen
    httpd.shutdown()
    httpd.server_close()


@pytest.mark.anyio
async def test_calls_go_through_the_proxy_and_a_model_on_this_computer_does_not(proxy, monkeypatch):
    address, seen = proxy
    monkeypatch.setenv("HTTP_PROXY", address)
    async with net.client(timeout=5) as c:
        assert (await c.get("http://provider.example/v1/models")).status_code == 204
        assert (await c.get(f"{address}/api/tags")).status_code == 204  # Ollama, say
        assert (await c.get(address.replace("127.0.0.1", "localhost") + "/api/tags")).status_code == 204
    assert seen == ["http://provider.example/v1/models", "/api/tags", "/api/tags"]


@pytest.fixture
def company_ca(tmp_path):
    """A company's own root certificate, and a website that shows one made with it."""
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=tmp_path)
    try:
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
                "-subj", "/CN=Corp Root")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "site.key", "-out", "site.csr", "-subj", "/CN=localhost")
        (tmp_path / "ext").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
        openssl("x509", "-req", "-in", "site.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2",
                "-extfile", "ext", "-out", "site.pem")
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("openssl is not here")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "site.pem", tmp_path / "site.key")
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield tmp_path / "ca.pem", f"https://localhost:{httpd.server_address[1]}/"
    httpd.shutdown()
    httpd.server_close()


@pytest.mark.anyio
@pytest.mark.parametrize("var", ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"])
async def test_a_companys_own_certificate_is_trusted_once_it_is_named(company_ca, monkeypatch, var):
    pem, url = company_ca
    async with net.client(timeout=5) as c:
        with pytest.raises(httpx.ConnectError) as e:
            await c.get(url)
    assert "does not trust the certificate that came back for localhost" in net.explain(e.value, url)
    net.ssl_context.cache_clear()
    monkeypatch.setenv(var, str(pem))
    async with net.client(timeout=5) as c:
        assert (await c.get(url)).status_code == 204


# ------------------------------------------------------------------ when it does not work
def _fails(text, kind=httpx.ConnectError):
    def answer(request):
        raise kind(text)
    return Upstream(answer)


@pytest.mark.anyio
@pytest.mark.parametrize(("env", "error", "said"), [
    ({}, "[Errno 8] nodename nor servname provided, or not known", "could not be looked up. Is this computer online?"),
    ({}, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed", "does not trust the certificate"),
    ({"HTTPS_PROXY": PROXY}, "All connection attempts failed", "goes through the proxy proxy.corp:3128"),
    ({"HTTPS_PROXY": PROXY}, "407 Proxy Authentication Required", "wants a sign-in"),
    ({"HTTPS_PROXY": PROXY, "NO_PROXY": "anthropic.com"}, "Connection refused", "api.anthropic.com refused the connection"),
])
async def test_the_agent_and_doctor_are_told_why_in_plain_words(tmp_path, monkeypatch, env, error, said):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    async with running_app(tmp_path, _fails(error)) as (_, client):
        r = await client.post("/anthropic/v1/messages", json=anthropic_body(), headers={"x-api-key": "made-up"})
        assert r.status_code == 502 and said in r.json()["error"]["message"] and "s3cret" not in r.text
        reach = (await client.get("/api/v1/providers/anthropic/reach")).json()
        assert reach["ok"] is False and said in reach["why"]


@pytest.mark.anyio
async def test_reach_says_yes_for_any_answer_and_sends_no_key(tmp_path):
    up = Upstream(lambda request: httpx.Response(404))
    async with running_app(tmp_path, up) as (_, client):
        assert (await client.get("/api/v1/providers/openai/reach")).json() == {"ok": True, "why": None}
        assert (await client.get("/api/v1/providers/nobody/reach")).status_code == 404
    (sent,) = up.requests
    assert sent.url.host == "api.openai.com" and not {"authorization", "x-api-key"} & set(sent.headers)


@pytest.mark.parametrize(("why", "told"), [
    ("api.openai.com could not be looked up. Is this computer online?", "Is this computer online? Until it does, "),
    ("api.openai.com did not answer in time", "did not answer in time. Until it does, ")])
def test_setup_tells_it_in_whole_sentences(home, monkeypatch, why, told):
    _setup(home)
    data = home.parent / "data"
    (data / apikey.FILE).write_text("k")
    monkeypatch.setattr(net.direct, "open", lambda *a, **k: io.BytesIO(json.dumps({"ok": False, "why": why}).encode()))
    said = __main__._cut_off(BASE, SimpleNamespace(data_dir=data, providers={}))
    assert len(said) == 2 and all(told in line for line in said)  # anthropic and openai


def test_no_advice_to_install_a_websocket_library():
    def said(text):
        return server._own_business(logging.LogRecord("uvicorn.error", logging.WARNING, "", 0, text, None, None))
    assert not said("Unsupported upgrade request.") and not said("No supported WebSocket library detected. Please use")
    assert said("Invalid HTTP request received.")


@pytest.mark.anyio
async def test_a_connection_to_a_model_is_kept_alive_and_a_dead_one_noticed():
    """The option httpx has no setting for beside a proxy; a new version of httpx that moves it is noticed here."""
    import asyncio
    import socket

    from haltdog import net

    async def answer(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        await writer.drain()

    server = await asyncio.start_server(answer, "127.0.0.1", 0)
    client = net.client()
    try:
        async with client.stream("GET", f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/") as r:
            sock = r.extensions["network_stream"].get_extra_info("socket")
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
            if hasattr(socket, "TCP_KEEPIDLE"):
                assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE) == 30
            assert await r.aread() == b"ok"
    finally:
        await client.aclose()
        server.close()
