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
