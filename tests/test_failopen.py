"""Second fail-open layer: agents go direct when Haltdog is not running (opt-in)."""

import socket
import time

from haltdog.__main__ import env_lines
from haltdog.failopen import pick_base_url, proxy_up


def _listening():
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
