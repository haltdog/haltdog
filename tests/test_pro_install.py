"""Turning on Haltdog Pro from its key: the key is kept where Pro looks for it, Pro is downloaded once from
haltdog.com (the key in the request body, never in an address) and installed next to Haltdog."""

import io
import json
import zipfile

import httpx
import pytest

from haltdog import proinstall, service
from helpers import Upstream, anthropic_json, running_app

KEY = "HDPRO-" + "a" * 120 + "." + "b" * 86


def _wheel(name="haltdog_pro/__init__.py"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, "name = 'Haltdog Pro'\n")
    return buf.getvalue()


def test_the_key_is_kept_and_pro_installed_once(tmp_path):
    asked, ran = [], []

    def fetch(url, body):
        asked.append((url, json.loads(body)))
        return 200, {"content-disposition": 'attachment; filename="haltdog_pro-0.1.0-py3-none-any.whl"'}, _wheel()

    def run(cmd):
        ran.append(cmd)
        return 0, ""

    said = proinstall.install(" " + KEY[:50] + "\n" + KEY[50:], tmp_path, url="https://hd.test/dl", fetch=fetch,
                              run=run, have_pro=lambda: False)
    assert "installed" in said
    assert (tmp_path / "pro-license.txt").read_text().strip() == KEY
    assert (tmp_path / "pro-license.txt").stat().st_mode & 0o077 == 0
    url, body = asked[0]
    assert url == "https://hd.test/dl" and KEY not in url and body["key"] == KEY
    assert ran[0][-1].endswith("haltdog_pro-0.1.0-py3-none-any.whl") and ran[0][1:4] == ["-m", "pip", "install"]
    # already installed: only the key is saved, nothing downloaded
    asked.clear()
    assert proinstall.install(KEY, tmp_path, fetch=fetch, run=run, have_pro=lambda: True) == "Your license key is saved."
    assert asked == []


@pytest.mark.parametrize("status,headers,data,expect", [
    (403, {}, b'{"error": "This license key has been refunded."}', "refunded"),
    (500, {}, b"oops", "HTTP 500"),
    (200, {"content-disposition": 'attachment; filename="evil.whl"'}, b"x", "not a Haltdog Pro package"),
    (200, {"content-disposition": 'attachment; filename="haltdog_pro-0.1.0-py3-none-any.whl"'}, b"not a zip", "damaged"),
    (200, {"content-disposition": 'attachment; filename="haltdog_pro-0.1.0-py3-none-any.whl"'}, _wheel("other/x.py"),
     "damaged"),
])
def test_what_goes_wrong_is_said_plainly(tmp_path, status, headers, data, expect):
    with pytest.raises(proinstall.ProError, match=expect):
        proinstall.install(KEY, tmp_path, fetch=lambda u, b: (status, headers, data), run=lambda c: (0, ""),
                           have_pro=lambda: False)


def test_not_a_key(tmp_path):
    with pytest.raises(proinstall.ProError, match="not a Haltdog Pro license key"):
        proinstall.install("HD-XXXX-XXXX", tmp_path)
    assert not (tmp_path / "pro-license.txt").exists()


def test_without_pip_it_uses_uv_or_says_how(tmp_path, monkeypatch):
    monkeypatch.setattr(proinstall.shutil, "which", lambda name: "/usr/bin/uv" if name == "uv" else None)
    fetch = lambda u, b: (200, {"content-disposition": 'filename="haltdog_pro-0.1.0-py3-none-any.whl"'}, _wheel())  # noqa: E731
    ran = []

    def run(cmd):
        ran.append(cmd)
        return (0, "") if cmd[0] == "/usr/bin/uv" else (1, "No module named pip")

    assert "installed" in proinstall.install(KEY, tmp_path, fetch=fetch, run=run, have_pro=lambda: False)
    assert ran[1][:3] == ["/usr/bin/uv", "pip", "install"]
    with pytest.raises(proinstall.ProError, match="Install it by hand"):
        proinstall.install(KEY, tmp_path, fetch=fetch, run=lambda c: (1, "No module named pip"), have_pro=lambda: False)


def test_the_service_says_it_is_one():
    assert "<key>HALTDOG_SERVICE</key>" in service.launchd_plist(["python", "-m", "haltdog", "run"], service.Path("/d"))
    assert "Environment=HALTDOG_SERVICE=1" in service.systemd_unit(["python", "-m", "haltdog", "run"])


@pytest.mark.anyio
async def test_the_plan_page_key_box(tmp_path, monkeypatch):
    monkeypatch.setattr(proinstall, "install", lambda key, data_dir: "Haltdog Pro is installed and your license key is saved.")
    monkeypatch.delenv("HALTDOG_SERVICE", raising=False)
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    async with running_app(tmp_path, up) as (app, client):
        r = (await client.post("/api/v1/pro/install", json={"key": KEY})).json()
        assert r["ok"] and not r["loaded"] and not r["restarting"] and "Restart Haltdog" in r["next"]
        monkeypatch.setattr(proinstall, "install", lambda key, data_dir: (_ for _ in ()).throw(proinstall.ProError("nope")))
        bad = await client.post("/api/v1/pro/install", json={"key": KEY})
        assert bad.status_code == 400 and bad.json()["detail"] == "nope"
