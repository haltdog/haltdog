"""Work computers found on the local network without anyone running something on them (network.py). No test looks at a
real network: answers are recorded shapes, and ports are opened on 127.0.0.1."""

import json
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

from haltdog import network
from haltdog.alerts.channels import Alert, TelegramChannel
from helpers import Upstream, anthropic_body, anthropic_json, running_app

MAC_ARP = """? (192.168.0.1) at a4:2b:b0:1:2:3 on en0 ifscope [ethernet]
? (192.168.0.63) at (incomplete) on en0 ifscope [ethernet]
nitro5.lan (192.168.0.64) at 8c:16:45:aa:bb:cc on en0 ifscope [ethernet]
? (192.168.0.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
"""
WINDOWS_ARP = """
Interface: 192.168.0.63 --- 0x5
  Internet Address      Physical Address      Type
  192.168.0.33          f0-18-98-01-02-03     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
"""
LINUX_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.0.33     0x1         0x2         f0:18:98:01:02:03     *        eth0
192.168.0.99     0x1         0x0         00:00:00:00:00:00     *        eth0
"""


def test_the_address_table_of_each_system():
    assert network.parse_neighbours(MAC_ARP) == {"192.168.0.1": "a4:2b:b0:01:02:03", "192.168.0.64": "8c:16:45:aa:bb:cc"}
    assert network.parse_neighbours(WINDOWS_ARP) == {"192.168.0.33": "f0:18:98:01:02:03"}
    assert network.parse_neighbours(LINUX_ARP) == {"192.168.0.33": "f0:18:98:01:02:03"}


def test_only_private_networks_are_looked_at():
    got = network.networks(["192.168.0.33", "192.168.0.34", "8.8.8.8", "127.0.0.1", "169.254.3.4", "100.64.0.9",
                            "10.1.2.3", "172.16.5.5", "nonsense"])
    assert [str(n) for n in got] == ["192.168.0.0/24", "10.1.2.0/24"]


def _name(*labels):
    return b"".join(bytes([len(x)]) + x.encode() for x in labels) + b"\0"


def _answer(*records):
    out = struct.pack(">HHHHHH", 0, 0x8400, 0, len(records), 0, 0)
    for name, kind, data in records:
        out += name + struct.pack(">HHIH", kind, 1, 120, len(data)) + data
    return out


def test_bonjour_answers_say_what_a_device_is():
    facts = {}
    airplay = ("_airplay", "_tcp", "local")
    network.learn("192.168.0.33", _answer(
        (_name(*airplay), 12, _name("Luke's Mac v2.1", *airplay)),
        (_name("Luke's Mac v2.1", *airplay), 16, b"\x0emodel=Mac16,10\x03a=b"),
        (_name("Luke's Mac v2.1", *airplay), 33, b"\0" * 6 + _name("Lukes-Mac", "local"))), facts)
    f = facts["192.168.0.33"]
    assert (f["label"], f["model"], f["host"], f["services"]) == ("Luke's Mac v2.1", "Mac16,10", "Lukes-Mac", {"_airplay"})
    network.learn("192.168.0.64", _answer((_name("64", "0", "168", "192", "in-addr", "arpa"), 12, _name("nitro5", "local"))), facts)
    assert facts["192.168.0.64"]["host"] == "nitro5"


def test_a_hostile_answer_neither_hangs_nor_raises():
    loop = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c" + b"\0" * 10
    good = _answer((_name("_ssh", "_tcp", "local"), 12, _name("x", "_ssh", "_tcp", "local")))
    began = time.monotonic()
    for data in [loop, b"", b"\0" * 12, b"\xff" * 9000, *(good[:n] for n in range(len(good)))]:
        assert isinstance(network.dns_records(data), list)
        network.learn("192.168.0.9", data, {})
        assert isinstance(network.parse_netbios(data), str)
    assert time.monotonic() - began < 2


def test_a_question_reads_back():
    q = network.dns_query([("_ssh._tcp.local", 12)])
    assert network._dns_name(q, 12)[0] == ["_ssh", "_tcp", "local"]
    assert network.dns_records(q) == []  # a question is no answer


def test_the_windows_name():
    row = lambda name, kind, flags: name.ljust(15).encode() + bytes([kind]) + struct.pack(">H", flags)  # noqa: E731
    data = b"\0" * 56 + b"\x03" + row("WORKGROUP", 0, 0x8400) + row("NITRO5", 0x20, 0x0400) + row("NITRO5", 0, 0x0400)
    assert network.parse_netbios(data) == "NITRO5"


def _seen(ports=(), tools=(), ssh="", nas=""):
    return {"ports": set(ports), "tools": list(tools), "ssh": ssh, "nas": nas}


@pytest.mark.parametrize(("seen", "names", "netbios", "kind", "system"), [
    (_seen(), {"model": "Mac16,10", "label": "Mac mini"}, "", "computer", "macOS"),  # everything shut, still a Mac
    (_seen([5000]), {"model": "MacBookPro18,3"}, "", "computer", "macOS"),  # AirPlay's port is no NAS
    (_seen([445, 135]), {}, "NITRO5", "computer", "Windows"),
    (_seen([22], ssh="SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"), {}, "", "computer", "Linux"),
    (_seen([11434], ["Ollama"]), {}, "", "agents", ""),
    (_seen([22, 445, 5000], nas="Synology"), {}, "DISKSTATION", "storage", ""),
    (_seen([445, 11434], ["Ollama"], nas="Synology"), {}, "", "agents", ""),  # a NAS that runs a model
    (_seen(), {"model": "iPhone17,1", "label": "Luke's iPhone"}, "", "other", ""),
    (_seen([22, 53]), {}, "", "other", ""),  # a router
    (_seen([9100, 445]), {}, "PRN1", "other", ""),
    (_seen([8009]), {"services": {"_googlecast"}, "label": "TV"}, "", "other", ""),
    (_seen(), {}, "", "other", "")])
def test_what_counts_as_a_work_computer(seen, names, netbios, kind, system):
    got = network.classify(seen, names, netbios)
    assert (got["kind"], got["system"]) == (kind, system)


@contextmanager
def _serving(body, status=200, location=""):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(status)
            if location:
                self.send_header("location", location)
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *a):
            pass

    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        yield s.server_port
    finally:
        s.shutdown()
        s.server_close()


def test_a_tool_counts_only_when_it_answers_as_itself(monkeypatch):
    models = json.dumps({"object": "list", "data": []})
    for port, body, tool in ((11434, '{"version":"0.9.1"}', "Ollama"), (11434, "<html>hello", ""), (1234, models, "LM Studio"),
                             (8080, models, "Model server"), (8080, '{"data":3}', ""), (3000, '{"name":"Open WebUI"}', "Open WebUI"),
                             (3000, "[" * 5000, ""), (18789, "<title>OpenClaw Control</title>", "OpenClaw"), (18789, "nginx", "")):
        with _serving(body) as real:
            get = network.http_get
            monkeypatch.setattr(network, "http_get", lambda ip, p, path: get(ip, real, path))
            assert network.tool_at("127.0.0.1", port) == tool, (port, body[:20])
            monkeypatch.setattr(network, "http_get", get)


def test_a_redirect_is_not_followed_and_a_silent_port_ends():
    with _serving("secret") as inside, _serving("", 302, f"http://127.0.0.1:{inside}/") as port:
        assert network.http_get("127.0.0.1", port, "/") == ""
    with socket.create_server(("127.0.0.1", 0)) as quiet:
        began = time.monotonic()
        assert network.http_get("127.0.0.1", quiet.getsockname()[1], "/") == ""
        assert time.monotonic() - began < network.READ_S + 1


def test_look_finds_the_haltdog_and_nothing_else():
    with _serving('{"app":"haltdog","lan":true}') as port, ThreadPoolExecutor(8) as pool:
        got = network.look("127.0.0.1", port, pool)
    assert "Haltdog" in got["tools"] and port in got["ports"]


def _device(ip, mac, kind="computer", **kw):
    return {"ip": ip, "mac": mac, "name": "", "kind": kind, "system": "", "model": "", "tools": [], "what": "",
            "answered": True, **kw}


def _found(*devices, **kw):
    return lambda port, skip: {"devices": list(devices), "blocked": False, "networks": ["192.168.0.0/24"], **kw}


MINI = _device("192.168.0.50", "aa:00:00:00:00:01", "agents", name="Mac mini", system="macOS", tools=["Ollama"])
ACER = _device("192.168.0.63", "aa:00:00:00:00:02", name="NITRO5", system="Windows")
PHONE = _device("192.168.0.70", "aa:00:00:00:00:03", "other", name="iPhone")


def _app(tmp_path, **kw):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))
    return running_app(tmp_path, up, **{"lan": True, **kw})


def _names(rows):
    return [r["name"] for r in rows]


@pytest.mark.anyio
async def test_found_computers_are_in_the_office_and_told_once(tmp_path):
    sent = []

    def tg(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {}})

    async with _app(tmp_path, alert_handler=tg, telegram_bot_token="1:a", telegram_chat_id="42") as (app, client):
        wd = app.state.wd
        wd.finder.scan = _found(ACER, MINI, PHONE)
        got = (await client.post("/api/v1/computers/look")).json()
        assert _names(got["work"]) == ["Mac mini", "NITRO5"] and _names(got["other"]) == ["iPhone"]
        assert not any(r["through"] for r in got["work"])
        assert (await client.get("/api/v1/office")).json()["found"]["work"] == got["work"]
        await client.post("/api/v1/computers/look")
        await wd.drain()
        notes = [m["text"] for m in sent if "Computers found" in m.get("text", "")]
        assert len(notes) == 1 and "Mac mini" in notes[0] and "Ollama" in notes[0] and "iPhone" not in notes[0]

        # its agents call through Haltdog: it moves to the end, as connected
        t = httpx.ASGITransport(app=app, client=("192.168.0.63", 50000))
        async with httpx.AsyncClient(transport=t, base_url="http://hd") as other:
            r = await other.post("/anthropic/v1/messages", headers={"x-api-key": "k", "x-haltdog-machine": "Acer"},
                                 json=anthropic_body())
            assert r.status_code == 200
            assert (await other.get("/api/v1/computers")).status_code == 401  # not without the password
        work = (await client.get("/api/v1/computers")).json()["work"]
        assert [(r["name"], r["through"], r["machine"]) for r in work] == [("Mac mini", False, ""), ("NITRO5", True, "Acer")]


@pytest.mark.anyio
async def test_another_device_on_an_old_address_does_not_pass_for_connected(tmp_path):
    async with _app(tmp_path) as (app, client):
        wd = app.state.wd
        wd.join_machine("192.168.0.63", "Acer", [])
        wd.finder.scan = _found(ACER)
        assert (await client.post("/api/v1/computers/look")).json()["work"][0]["through"]
        wd.machines["192.168.0.63"]["last_seen_ms"] -= 3 * 86_400_000
        # the Acer moved to .80, a new computer got its old address
        wd.finder.scan = _found({**ACER, "ip": "192.168.0.80"}, _device("192.168.0.63", "aa:00:00:00:00:09", name="Stranger"))
        got = {r["name"]: r["through"] for r in (await client.post("/api/v1/computers/look")).json()["work"]}
        assert got == {"NITRO5": True, "Stranger": False}


@pytest.mark.anyio
async def test_a_person_can_correct_it_and_it_is_kept(tmp_path):
    async with _app(tmp_path) as (app, client):
        app.state.wd.finder.scan = _found(ACER, PHONE)
        await client.post("/api/v1/computers/look")
        for d, mark in ((ACER, "other"), (PHONE, "work")):
            assert (await client.put(f"/api/v1/computers/{d['mac']}", json={"mark": mark})).status_code == 200
        assert (await client.put("/api/v1/computers/nope", json={"mark": "work"})).status_code == 404
        assert (await client.put(f"/api/v1/computers/{ACER['mac']}", json={"mark": "x"})).status_code == 400
    async with _app(tmp_path) as (app, client):  # started again
        app.state.wd.finder.scan = _found(ACER, PHONE)
        got = (await client.post("/api/v1/computers/look")).json()
        assert _names(got["work"]) == ["iPhone"] and _names(got["other"]) == ["NITRO5"]


@pytest.mark.anyio
async def test_a_sleeping_computer_stays_and_a_long_gone_one_is_forgotten(tmp_path):
    async with _app(tmp_path) as (app, client):
        f = app.state.wd.finder
        now = 1_800_000_000_000
        f.merge([ACER, PHONE], now)
        f.merge([{**ACER, "kind": "other", "answered": False}], now + 1000)
        assert f.rows[ACER["mac"]]["kind"] == "computer" and f.rows[ACER["mac"]]["last_seen_ms"] == now
        f.merge([], now + network.KEPT_MS + 1)
        assert not f.rows


@pytest.mark.anyio
async def test_off_without_lan_or_with_the_switch(tmp_path):
    async with _app(tmp_path, lan=False) as (app, client):
        got = (await client.get("/api/v1/computers")).json()
        assert not got["on"] and not got["lan"] and app.state.wd.finder._loop_task is None
        assert (await client.post("/api/v1/computers/look")).status_code == 400
    async with _app(tmp_path) as (app, client):
        assert (await client.put("/api/v1/settings", json={"find_computers": False})).status_code == 200
        got = (await client.get("/api/v1/computers")).json()
        assert not got["on"] and got["lan"]
        assert (await client.post("/api/v1/computers/look")).status_code == 400


@pytest.mark.anyio
async def test_a_failed_look_says_so_and_harms_nothing(tmp_path):
    async with _app(tmp_path) as (app, client):
        app.state.wd.finder.scan = lambda port, skip: 1 / 0
        got = (await client.post("/api/v1/computers/look")).json()
        assert got["error"] and got["work"] == []


def test_names_from_the_network_are_text_in_the_notice():
    text, _ = TelegramChannel.render(Alert(
        kind="computers", agent="", label="", rule_id="", rule_name="", summary="Found: <b>x</b>", session_id="",
        signal_id=None, spent_usd=0.0, saved_usd=0.0, kill_ms=None, dashboard_url="http://x"))
    assert "&lt;b&gt;x" in text


def test_a_mac_that_hides_its_address_table(monkeypatch):
    """macOS 27 prints an empty one (seen 2026-12-29): names and open or refused ports say who is there."""
    monkeypatch.setattr(network, "lan_addresses", lambda: ["192.168.0.33"])
    monkeypatch.setattr(network, "wake", lambda hosts: True)
    monkeypatch.setattr(network, "neighbours",
                        lambda routes=False: {"192.168.0.63": "8c:16:45:aa:bb:cc"} if routes else {})
    monkeypatch.setattr(network.time, "sleep", lambda s: None)
    monkeypatch.setattr(network, "bonjour", lambda own, hosts: {"192.168.0.50": {"services": {"_airplay"}, "model": "iMac21,1",
                                                                                 "label": "iMac", "host": "iMac"}})
    monkeypatch.setattr(network, "netbios_names", lambda hosts: {"192.168.0.63": "NITRO5"})
    monkeypatch.setattr(network, "knock", lambda hosts: {"192.168.0.1"} & set(hosts))
    monkeypatch.setattr(network, "look", lambda ip, port, pool: _seen([53] if ip.endswith(".1") else []))
    monkeypatch.setattr(network, "router_name", lambda router, ip: "")
    got = {d["ip"]: d for d in network.scan()["devices"]}
    assert {ip: d["kind"] for ip, d in got.items()} == {"192.168.0.1": "other", "192.168.0.50": "computer", "192.168.0.63": "computer"}
    assert got["192.168.0.63"]["host"] == "nitro5" and got["192.168.0.63"]["mac"] == "8c:16:45:aa:bb:cc"
    monkeypatch.setattr(network, "bonjour", lambda own, hosts: {})
    monkeypatch.setattr(network, "netbios_names", lambda hosts: {})
    monkeypatch.setattr(network, "knock", lambda hosts: set())
    assert network.scan() == {"devices": [], "blocked": True, "networks": ["192.168.0.0/24"]}


def test_what_a_real_network_showed():
    """2026-12-29: a NAS and a HomePod answer DNS questions like a router, a Mac kept its model to itself."""
    assert network.classify(_seen([22, 53, 445, 5000], nas="Synology"), {"model": "Xserve"})["what"] == "Synology"
    pod = network.classify(_seen([53, 5000]), {"model": "AudioAccessory5,1"})
    assert (pod["what"], pod["kind"]) == ("HomePod", "other")
    mac = _seen([22, 445, 5900], ssh="SSH-2.0-OpenSSH_10.5")
    assert network.classify(mac, {}, "MBP")["system"] == "macOS"
    assert network.classify({**mac, "ports": {22, 445}}, {}, "BOX")["system"] == ""


def test_who_refuses_is_there_too():
    with socket.create_server(("127.0.0.1", 0)) as s:
        assert network.knock(["127.0.0.1"], (s.getsockname()[1],)) == {"127.0.0.1"}
        port = s.getsockname()[1]
    assert network.knock(["127.0.0.1"], (port,)) == {"127.0.0.1"}


@pytest.mark.anyio
async def test_without_hardware_addresses_a_computer_is_known_by_its_name(tmp_path):
    async with _app(tmp_path) as (app, _):
        f = app.state.wd.finder
        bare = {**ACER, "mac": "", "host": "nitro5"}
        assert f.merge([{**bare, "host": "", "name": ""}], 1000) and list(f.rows) == ["192.168.0.63"]
        f.rows["192.168.0.63"]["mark"] = "work"
        assert not f.merge([bare], 2000)  # it says its name now: the same one, told already
        assert list(f.rows) == ["nitro5"] and f.rows["nitro5"]["mark"] == "work"
        assert not f.merge([{**bare, "ip": "192.168.0.80"}], 3000) and f.rows["nitro5"]["ip"] == "192.168.0.80"
        assert not f.merge([{**bare, "ip": "192.168.0.80", "mac": "aa:00:00:00:00:02"}], 4000) and len(f.rows) == 1


# --- one computer with two addresses (the real network, 2026-12-29: an iMac at .53 and .250, only .53 has a name)
IMAC = _device("192.168.0.53", "", name="studio-server", host="studio-server", system="Linux", ssh=True, key="k1")
IMAC2 = _device("192.168.0.250", "", host="", system="Linux", ssh=True, key="k1")


def test_two_addresses_of_one_computer_are_one():
    one = network.one_each([IMAC2, IMAC])
    assert [(d["ip"], d["also"]) for d in one] == [("192.168.0.53", ["192.168.0.250"])]
    card = {"mac": "80:4a:14:00:00:01"}
    assert len(network.one_each([{**IMAC, **card}, {**IMAC2, **card}])) == 1
    two_cards = [{**IMAC, **card}, {**IMAC2, "mac": "80:4a:14:00:00:02"}]
    assert len(network.one_each(two_cards)) == 2  # may be copies of one virtual machine
    assert len(network.one_each([two_cards[0], {**two_cards[1], "host": "studio-server"}])) == 1  # cable and Wi-Fi
    assert len(network.one_each([IMAC, {**IMAC2, "host": "other"}])) == 2
    assert len(network.one_each([{**IMAC, "key": ""}, {**IMAC2, "key": ""}])) == 2


def test_the_host_key_and_the_router():
    said = "# 10.0.0.1:22 SSH-2.0-OpenSSH_10.2\n10.0.0.1 ssh-ed25519 AAAA\n10.0.0.2 ssh-ed25519 AAAA\n10.0.0.3 ssh-ed25519 BBBB\n"
    keys = network.parse_host_keys(said)
    assert keys["10.0.0.1"] == keys["10.0.0.2"] != keys["10.0.0.3"]
    assert network.parse_gateway("Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0100A8C0 0003 0 0 0 00000000 0 0 0") == "192.168.0.1"
    assert network.parse_gateway("Internet:\nDestination Gateway Flags Netif\ndefault link#24 UCSIg utun7\ndefault 192.168.0.1 UGScg en12") == "192.168.0.1"
    assert network.parse_gateway("  0.0.0.0  0.0.0.0  192.168.0.1  192.168.0.33  25") == "192.168.0.1"
    assert network.parse_gateway("nonsense") == ""


@pytest.mark.anyio
async def test_a_second_address_joins_the_row_it_belongs_to(tmp_path):
    async with _app(tmp_path) as (app, _):
        f = app.state.wd.finder
        assert len(f.merge([{**IMAC, "key": "", "host": "", "name": ""}, {**IMAC2, "key": ""}], 1000)) == 2  # as 0.5.3 saw it
        f.rows["192.168.0.250"]["mark"] = "work"
        assert not f.merge(network.one_each([IMAC, IMAC2]), 2000)
        assert list(f.rows) == ["studio-server"] and f.rows["studio-server"]["also"] == ["192.168.0.250"]
        assert f.rows["studio-server"]["mark"] == "work"
        assert not f.merge([IMAC2], 3000) and len(f.rows) == 1  # only the nameless one answered
        assert not f.merge(network.one_each([IMAC, IMAC2]), 4000) and len(f.rows) == 1
        assert not f.merge([{**IMAC, "key": ""}, {**IMAC2, "key": ""}], 5000) and len(f.rows) == 1  # keys not read this time
        assert (await app.state.wd.finder.save()) is None and f.view()["work"][0]["name"] == "studio-server"
        assert len(f.merge([IMAC, {**IMAC2, "key": "k2"}], 6000)) == 1 and len(f.rows) == 2  # another computer has it now


def test_ssh_goes_to_the_address_it_knows(tmp_path):
    from haltdog import sshjoin
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "config").write_text("Host imac\n  HostName 192.168.0.250\n")
    got = sshjoin.names_for("192.168.0.53", "studio-server", tmp_path, lambda c, t: (0, "hostname 192.168.0.250\n"), ["192.168.0.250"])
    assert got == ["imac", "192.168.0.53", "192.168.0.250", "studio-server.local"]


@pytest.mark.parametrize(("says", "name"), [("192-168-0-67", ""), ("ip-192-168-0-67", ""), ("studio-server", "studio-server"),
                                             ("192-168-0-670", "192-168-0-670")])
def test_an_address_written_as_a_name_is_none(monkeypatch, says, name):
    monkeypatch.setattr(network, "_udp", lambda *a: b"")
    monkeypatch.setattr(network, "dns_records", lambda d: [([], network._PTR, [says, "lan"])])
    assert network.router_name("192.168.0.1", "192.168.0.67") == name


def test_a_mac_that_only_reaches_its_file_server_is_kept_from_the_network(monkeypatch):
    """Seen 2026-12-29 with 0.5.3 as a login service: the NAS and nothing else, not even the router."""
    monkeypatch.setattr(network.sys, "platform", "darwin")
    for name, value in {"lan_addresses": lambda: ["192.168.0.33"], "wake": lambda hosts: True, "neighbours": lambda routes=False: {},
                        "bonjour": lambda own, hosts: {}, "netbios_names": lambda hosts: {}, "host_keys": lambda hosts: {},
                        "gateway": lambda: "192.168.0.1", "router_name": lambda router, ip: "",
                        "look": lambda ip, port, pool: _seen([445, 5000], nas="Synology")}.items():
        monkeypatch.setattr(network, name, value)
    monkeypatch.setattr(network.time, "sleep", lambda s: None)
    monkeypatch.setattr(network, "knock", lambda hosts: {"192.168.0.171"})
    got = network.scan()
    assert got["blocked"] and [d["ip"] for d in got["devices"]] == ["192.168.0.171"]
    monkeypatch.setattr(network, "knock", lambda hosts: {"192.168.0.171", "192.168.0.1"})
    assert not network.scan()["blocked"]


def test_the_router_is_no_work_computer_when_its_dns_port_is_shut(monkeypatch):
    """Seen 2026-12-29: the router was a "work computer" in one look and none in the look before."""
    for name, value in {"lan_addresses": lambda: ["192.168.0.33"], "wake": lambda hosts: True, "host_keys": lambda hosts: {},
                        "neighbours": lambda routes=False: {"192.168.0.1": "aa:00:00:00:00:09", "192.168.0.50": "aa:00:00:00:00:01"},
                        "bonjour": lambda own, hosts: {}, "netbios_names": lambda hosts: {}, "router_name": lambda router, ip: "NH8091",
                        "gateway": lambda: "192.168.0.1", "look": lambda ip, port, pool: _seen([22])}.items():
        monkeypatch.setattr(network, name, value)
    monkeypatch.setattr(network.time, "sleep", lambda s: None)
    got = {d["ip"]: (d["kind"], d["what"]) for d in network.scan()["devices"]}
    assert got == {"192.168.0.1": ("other", "Router"), "192.168.0.50": ("computer", "")}


@pytest.mark.anyio
async def test_a_server_stays_a_server_when_a_port_is_slow(tmp_path):
    """Seen 2026-12-29: the NAS was "storage" in one look and a work computer in the next."""
    async with _app(tmp_path) as (app, _):
        f = app.state.wd.finder
        nas = _device("192.168.0.171", "", "storage", name="Storage1", host="storage1", what="Synology")
        f.merge([nas], 1000)
        assert not f.merge([{**nas, "kind": "computer", "what": ""}], 2000) and f.rows["storage1"]["kind"] == "storage"
        f.merge([{**nas, "kind": "computer", "what": "", "name": "Other", "host": "other"}], 3000)
        assert f.rows["other"]["kind"] == "computer"
