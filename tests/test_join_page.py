"""Connecting a computer from its own browser (joinpage.py), as someone who never used a terminal would: 2026-12-29 a long
line was carried by hand, pasted twice, needed Node.js, and the code that worked was then taken back."""

import re
import subprocess

import httpx
import pytest

from haltdog import joinpage
from haltdog.invites import Invites
from test_network import _app, _device, _found

OLD_MAC = _device("192.168.0.23", "", name="oldmbp", host="oldmbp", system="macOS")
MAC = {"user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605"}


def _at(app, ip):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 5000)), base_url="http://192.168.0.33:8787")


@pytest.mark.anyio
async def test_the_whole_way(tmp_path):
    async with _app(tmp_path) as (app, client):
        app.state.wd.finder.scan = _found(OLD_MAC)
        await client.post("/api/v1/computers/look")
        async with _at(app, "192.168.0.23") as there, _at(app, "192.168.0.99") as other:
            page = (await there.get("/join", headers=MAC)).text
            assert "One press is missing" in page and "curl" not in page  # nobody pressed Connect
            assert "press Connect" in (await there.get("/join/sh")).text
            offer = (await client.post("/api/v1/computers/oldmbp/offer")).json()
            assert re.fullmatch(r"http://[\d.]+:\d+/join", offer["url"])
            page = (await there.get("/join", headers={**MAC, "accept-language": "zh-HK"})).text
            assert "curl -fsS http://192.168.1.20:8787/join/sh | sh" in page and "Terminal" in page and "按這裡複製" in page
            assert offer["code"] not in page
            script = (await there.get("/join/sh")).text
            assert offer["code"] in script and "http://192.168.0.33:8787" in script and "astral.sh/uv" in script
            assert subprocess.run(["sh", "-n"], input=script.encode(), check=False).returncode == 0
            assert "irm http://" in (await there.get("/join", headers={"user-agent": "Mozilla (Windows NT 10.0)"})).text
            # another computer gets nothing out of it
            assert (await other.get("/join/state")).json() == {"state": "none"}
            assert offer["code"] not in (await other.get("/join/sh")).text and "curl" not in (await other.get("/join", headers=MAC)).text
            r = await there.post("/api/v1/join", json={"machine": "oldmbp", "agents": [], "invite": offer["code"]})
            assert r.status_code == 200 and (await there.get("/join/state")).json() == {"state": "joined"}
            assert "This computer is connected" in (await there.get("/join", headers=MAC)).text
            row = (await client.get("/api/v1/computers")).json()["work"][0]
            assert row["through"] and not row["blocked"]
            assert row["silent"]  # its helper has said nothing yet
            # pressing Connect once more doesn't throw it out
            await client.post("/api/v1/computers/oldmbp/offer")
            row = (await client.get("/api/v1/computers")).json()["work"][0]
            assert row["through"] and not row["blocked"]
            # blocked by a person: the page says so and which rows to allow again
            await client.put("/api/v1/machines/192.168.0.23", json={"status": "blocked"})
            row = (await client.get("/api/v1/computers")).json()["work"][0]
            assert not row["through"] and row["blocked"] == ["192.168.0.23"]


@pytest.mark.anyio
async def test_only_on_a_hub_and_not_for_a_changed_address(tmp_path):
    async with _app(tmp_path, lan=False) as (_, client):
        assert (await client.post("/api/v1/computers/x/offer")).status_code == 400
        assert (await client.get("/join/state")).json() == {"state": "none"}
    row = {"code": "HD-AAAA-AAAA-AAAA", "lang": "en"}
    for hub in ("x;rm -rf ~", "$(id)", "a b", "x'y", ""):
        assert "HD-" not in joinpage.script(False, hub, row) and "curl" not in joinpage.page(row, "open", hub, "", "en", "n")


def test_an_offer_ends(tmp_path, monkeypatch):
    offers = joinpage.Offers(Invites(tmp_path))
    first = offers.make("a", ["10.0.0.5"])
    second = offers.make("a", ["10.0.0.5", "10.0.0.6"])
    assert offers.at("10.0.0.6") is second and offers.invites.use(first["code"], "10.0.0.5", "10.0.0.5")[0] is None
    second["until"] = 0
    assert offers.state("10.0.0.5") == "none" and offers.invites.use(second["code"], "10.0.0.5", "10.0.0.5")[0] is None


def test_every_word_of_the_page_is_there_in_chinese():
    row = {"code": "HD-AAAA-AAAA-AAAA", "lang": "zh-Hant"}
    for lang in ("zh-Hant", "zh-Hans"):
        for agent in ("Windows NT", "Mac OS X", "X11; Linux"):
            for state, r in (("none", None), ("open", row), ("joined", row)):
                body = re.search(r"<main>(.*)</main>", joinpage.page(r, state, "10.0.0.1:8787", agent, lang, "n"), re.S)[1]
                said = re.sub(r"<code>.*?</code>|<[^>]+>|Haltdog|Windows|PowerShell|Terminal|Mac|Command|Enter|Ctrl|WSL|Docker|AI|\bV\b", "", body)
                assert not re.search(r"[A-Za-z]{2,}", said), said
