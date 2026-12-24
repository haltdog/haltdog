"""Second fail-open layer: agents go direct when Haltdog is not running (opt-in)."""

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from haltdog.__main__ import env_lines
from haltdog.failopen import Switch, healthy, pick_base_url, proxy_up


class _Health(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server's name
        body = json.dumps({"ok": True, "name": "Haltdog"}).encode()
        self.send_response(200 if self.path == "/healthz" else 404)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class _Server:
    """A stand-in Haltdog that answers /healthz."""

    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Health)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _listening():
    srv = _Server()
    return srv, f"http://127.0.0.1:{srv.httpd.server_address[1]}"


def _mute():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    return s, f"http://127.0.0.1:{s.getsockname()[1]}"


def _closed_url():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"


def test_proxy_up_and_pick():
    s, url = _listening()
    try:
        assert proxy_up(url)
        assert pick_base_url(url + "/anthropic", "https://api.anthropic.com") == url + "/anthropic"
    finally:
        s.close()
    down = _closed_url()
    t = time.perf_counter()
    assert pick_base_url(down + "/anthropic", "https://api.anthropic.com", warn=False) == "https://api.anthropic.com"
    assert time.perf_counter() - t < 1.0


def test_env_lines_point_agents_at_haltdog_or_clear_them():
    assert env_lines("http://0.0.0.0:8787/", "sh", fail_open=False) == [
        "export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic",
        "export OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1"]
    down = _closed_url()
    assert env_lines(down, "sh", fail_open=True) == ["unset ANTHROPIC_BASE_URL", "unset OPENAI_BASE_URL"]
    assert env_lines(down, "cmd", fail_open=True) == ["set ANTHROPIC_BASE_URL=", "set OPENAI_BASE_URL="]
    s, url = _listening()
    try:
        assert env_lines(url, "powershell", fail_open=True)[0] == f'$env:ANTHROPIC_BASE_URL = "{url}/anthropic"'
    finally:
        s.close()


def test_project_from_haltdog_json_or_git_origin(tmp_path):
    from haltdog.__main__ import project_here

    repo = tmp_path / "work"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text('[remote "origin"]\n\turl = git@github.com:acme/shop-bot.git\n')
    (repo / "src").mkdir()
    assert project_here(repo / "src") == {"project": "shop-bot"}
    (repo / ".haltdog.json").write_text('{"project": "Shop bot\\"; rm -rf ~", "agent": "Night coder"}')
    assert project_here(repo / "src") == {"project": "Shop bot rm -rf", "agent": "Night coder"}


def test_project_header_for_claude_code_keeps_the_users_own_headers():
    lines = env_lines("http://127.0.0.1:8787", "sh", fail_open=False, project={"project": "shop-bot"},
                      existing_headers="X-Team: it's\nx-haltdog-project: old")
    assert lines[0] == "export ANTHROPIC_CUSTOM_HEADERS='X-Team: it'\\''s\nx-haltdog-project: shop-bot'"
    down = _closed_url()
    assert env_lines(down, "sh", fail_open=True, project={"project": "p"})[0] == "unset ANTHROPIC_CUSTOM_HEADERS"
    ps = env_lines("http://127.0.0.1:8787", "powershell", fail_open=False, project={"project": "a", "agent": "b"})
    assert ps[0] == '$env:ANTHROPIC_CUSTOM_HEADERS = "x-haltdog-project: a`nx-haltdog-agent: b"'


def test_d3p110_an_open_port_that_does_not_answer_goes_direct():
    """A hung Haltdog (or another program on its port) accepts the connection but never answers."""
    s, url = _mute()
    try:
        assert proxy_up(url) and not healthy(url)
        t = time.perf_counter()
        assert pick_base_url(url + "/anthropic", "https://api.anthropic.com", warn=False) == "https://api.anthropic.com"
        assert time.perf_counter() - t < 1.5
        assert pick_base_url(url + "/anthropic", "https://api.anthropic.com", check="port") == url + "/anthropic"
        assert env_lines(url, "sh", fail_open=True)[0] == "unset ANTHROPIC_BASE_URL"
    finally:
        s.close()


def test_d3p110_switch_goes_direct_while_haltdog_is_down_and_comes_back(capsys):
    srv, url = _listening()
    seen = []

    def upstream(request):
        seen.append((str(request.url), request.headers.get("x-haltdog-project")))
        if request.url.host == "127.0.0.1":
            raise httpx.ConnectError("refused", request=request)  # Haltdog stopped while the agent runs
        return httpx.Response(200, json={"ok": True})

    switch = Switch(url + "/anthropic", "https://api.anthropic.com", recheck_s=60)
    try:
        client = httpx.Client(transport=switch.transport(httpx.MockTransport(upstream)))
        r = client.post(url + "/anthropic/v1/messages?beta=true", json={"x": 1}, headers={"x-haltdog-project": "p"})
        assert r.status_code == 200
        assert seen == [(url + "/anthropic/v1/messages?beta=true", "p"),
                        ("https://api.anthropic.com/v1/messages?beta=true", None)]  # names stay private
        assert "going direct" in capsys.readouterr().err
        seen.clear()
        assert client.post(url + "/anthropic/v1/messages", json={}).status_code == 200
        assert seen == [("https://api.anthropic.com/v1/messages", None)]  # no new try until the recheck
        switch.recheck_s = 0
        switch.went_down()
        assert switch.check_due() and switch.base_url() == url + "/anthropic"  # it answers again
        assert "back at" in capsys.readouterr().err
        assert client.get("https://example.com/other").status_code == 200  # other hosts pass untouched
    finally:
        srv.close()


@pytest.mark.anyio
async def test_d3p110_switch_for_async_clients():
    down = _closed_url()
    seen = []

    def upstream(request):
        seen.append(str(request.url))
        return httpx.Response(200, json={})

    switch = Switch(down + "/openai/v1", "https://api.openai.com/v1", warn=False)
    async with httpx.AsyncClient(transport=switch.transport(httpx.MockTransport(upstream), async_=True)) as c:
        assert (await c.post(down + "/openai/v1/chat/completions", json={})).status_code == 200
    assert seen == ["https://api.openai.com/v1/chat/completions"]
