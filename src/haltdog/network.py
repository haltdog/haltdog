"""Work computers on the local network, found without anyone typing an address or running anything on them.

The hub (`haltdog setup --lan`) asks who is there, then what each device is: it wakes the addresses of its own /24
with one empty packet each and reads this computer's address table, asks for names (Bonjour, NetBIOS, the router), and
opens a few ports on the devices that answered, to tell a Mac, PC or server from a printer or a TV and to see AI tools
that answer on the network (Ollama, LM Studio, OpenClaw). Nothing is sent to the internet, no password is tried and
nothing on another device is changed. A computer whose agents already go through this Haltdog is told apart from one
whose agents don't.

What other devices say about themselves is only shown; it opens nothing."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import select
import shutil
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import brand, running, sshjoin
from .lan import address_towards, lan_addresses

log = logging.getLogger(__name__)

CONNECT_S = 0.7
READ_S = 1.5
_MAX_NETS = 2
_SSH, _DNS, _SMB, _RDP, _VNC, _RPC = 22, 53, 445, 3389, 5900, 135
_PRINTER = (9100, 631, 515)
_CAST = 8009
_NAS = (5000, 5001)
_COMPUTER = (_SSH, _SMB, _RDP, _VNC, _RPC)
# port -> (path to read, what it is). A tool counts only when it answers as itself.
_TOOLS: dict[int, str] = {11434: "/api/version", 1234: "/v1/models", 18789: "/", 8000: "/v1/models",
                          8080: "/v1/models", 3000: "/api/config"}
_MAC = re.compile(r"^(MacBook|iMac|Macmini|MacPro|Mac\d|MacStudio|VirtualMac)", re.I)
_APPLE_OTHER = re.compile(r"^(iPhone|iPad|iPod|Watch|AppleTV|AudioAccessory|HomePod|AirPort|RealityDevice)", re.I)
_SERVICES = ("_companion-link._tcp.local", "_airplay._tcp.local", "_ssh._tcp.local", "_smb._tcp.local",
             "_rfb._tcp.local", "_workstation._tcp.local", "_ipp._tcp.local", "_googlecast._tcp.local")
_PTR, _TXT, _A, _SRV = 12, 16, 1, 33


# ---------------------------------------------------------------- who is there
def networks(addresses: list[str]) -> list[ipaddress.IPv4Network]:
    """The /24 around each private address of this computer. Never a public network."""
    out: list[ipaddress.IPv4Network] = []
    for a in addresses:
        with contextlib.suppress(ValueError):
            ip = ipaddress.IPv4Address(a)
            if any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
                net = ipaddress.IPv4Network(f"{a}/24", strict=False)
                if net not in out:
                    out.append(net)
    return out[:_MAX_NETS]


def wake(hosts: list[str]) -> bool:
    """One empty UDP packet to each address, so that this computer looks up who has it. False when the system let
    none out (macOS without the Local Network permission)."""
    sent = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        for i, h in enumerate(hosts):
            with contextlib.suppress(OSError):
                s.sendto(b"", (h, 9))
                sent += 1
            if i % 32 == 31:
                time.sleep(0.02)
    return sent > 0 or not hosts


_ARP_LINE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\D.*?\b([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})\b", re.I)


def parse_neighbours(text: str) -> dict[str, str]:
    """address -> hardware address, from /proc/net/arp or what `arp -a` prints on macOS, Windows and Linux."""
    out = {}
    for line in text.splitlines():
        m = _ARP_LINE.search(line)
        if not m:
            continue
        mac = ":".join(p.zfill(2) for p in re.split("[:-]", m[2].lower()))
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or mac.startswith(("01:00:5e", "33:33")):
            continue
        out[m[1]] = mac
    return out


def neighbours(routes: bool = False) -> dict[str, str]:
    """``routes``: from the route table instead, where macOS shows a few of them also when `arp` shows none."""
    with contextlib.suppress(OSError):
        return parse_neighbours(Path("/proc/net/arp").read_text(encoding="ascii", errors="replace"))
    if routes and sys.platform != "darwin":
        return {}
    arp = shutil.which("arp") or "/usr/sbin/arp"
    cmd = ["/usr/sbin/netstat", "-rnf", "inet"] if routes else [arp, "-a"] if os.name == "nt" else [arp, "-an"]
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=15,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_neighbours(p.stdout.decode("utf-8", "replace"))


def knock(hosts: list[str], ports: tuple[int, ...] = (22, 445, 5900, 3389, 135, 53, 80, 443, 11434, 62078)) -> set[str]:
    """The addresses where somebody is, when the system doesn't show its address table (macOS 27 gives an empty one): a
    port that opens or says no both mean that a device is there."""
    def there(ip: str, port: int) -> bool:
        with contextlib.suppress(OSError), socket.socket() as s:
            s.settimeout(CONNECT_S)
            return s.connect_ex((ip, port)) in (0, errno.ECONNREFUSED, errno.ECONNRESET, 10061)  # 10061: Windows' refused
        return False

    found: set[str] = set()
    with ThreadPoolExecutor(max_workers=128) as pool:
        for port in ports:  # one port after another, so that who has answered is left alone
            left = [h for h in hosts if h not in found]
            found |= {h for h, yes in zip(left, pool.map(lambda h: there(h, port), left)) if yes}  # noqa: B023
    return found


# ---------------------------------------------------------------- names: Bonjour (mDNS), the router's DNS, NetBIOS
def dns_query(names: list[tuple[str, int]], recursive: bool = False) -> bytes:
    out = struct.pack(">HHHHHH", secrets.randbelow(65536), 0x0100 if recursive else 0, len(names), 0, 0, 0)
    for name, kind in names:
        for label in name.split("."):
            raw = label.encode("utf-8")[:63]
            out += bytes([len(raw)]) + raw
        out += b"\0" + struct.pack(">HH", kind, 1)
    return out


def _dns_name(data: bytes, at: int) -> tuple[list[str], int]:
    labels: list[str] = []
    end, hops = -1, 0
    while True:
        n = data[at]
        if n & 0xC0 == 0xC0:
            if end < 0:
                end = at + 2
            at = (n & 0x3F) << 8 | data[at + 1]
            hops += 1
            if hops > 20:
                raise ValueError("a name that points at itself")
            continue
        at += 1
        if n == 0:
            return labels, end if end >= 0 else at
        if n > 63 or len(labels) > 40:
            raise ValueError("not a name")
        labels.append(data[at:at + n].decode("utf-8", "replace"))
        at += n


def dns_records(data: bytes) -> list[tuple[list[str], int, Any]]:
    """(name, type, value) of each PTR, TXT, SRV and A record; [] for anything that is not a DNS answer."""
    out: list[tuple[list[str], int, Any]] = []
    try:
        _, flags, questions, *counts = struct.unpack(">HHHHHH", data[:12])
        if not flags & 0x8000:
            return []
        at = 12
        for _ in range(min(questions, 50)):
            at = _dns_name(data, at)[1] + 4
        for _ in range(min(sum(counts), 200)):
            name, at = _dns_name(data, at)
            kind, _, _, size = struct.unpack(">HHIH", data[at:at + 10])
            at += 10
            if at + size > len(data):
                break
            value: Any = None
            if kind == _PTR:
                value = _dns_name(data, at)[0]
            elif kind == _SRV:
                value = _dns_name(data, at + 6)[0]
            elif kind == _A and size == 4:
                value = socket.inet_ntoa(data[at:at + 4])
            elif kind == _TXT:
                value, i = {}, at
                while i < at + size:
                    n = data[i]
                    k, _, v = data[i + 1:min(i + 1 + n, at + size)].decode("utf-8", "replace").partition("=")
                    value[k.lower()] = v
                    i += 1 + n
            if value is not None:
                out.append((name, kind, value))
            at += size
    except (struct.error, IndexError, ValueError):
        pass
    return out


def learn(ip: str, data: bytes, facts: dict[str, dict[str, Any]]) -> None:
    """What one mDNS answer says about the device that sent it."""
    f = facts.setdefault(ip, {"services": set()})
    for name, kind, value in dns_records(data):
        service = next((s for s in _SERVICES if ".".join(name[-3:]).lower() == s), None)
        if service:
            f["services"].add(service.split(".")[0])
        if kind == _PTR and service and len(value) > 3 and "label" not in f:
            f["label"] = value[0]
        elif kind == _PTR and name[-2:] == ["in-addr", "arpa"] and ".".join(reversed(name[:4])) == ip and value:
            f["host"] = value[0]
        elif kind == _SRV and value:
            f.setdefault("host", value[0])
        elif kind == _A and value == ip and name:
            f["host"] = name[0]
        elif kind == _TXT:
            model = value.get("model") or value.get("rpmd") or ""
            if model and (_MAC.match(model) or _APPLE_OTHER.match(model) or "model" not in f):
                f["model"] = model[:60]


def bonjour(own: list[str], hosts: list[str], wait_s: float = 2.5) -> dict[str, dict[str, Any]]:
    """Ask every device at once which services it offers and what it is called; answers come back to this socket."""
    facts: dict[str, dict[str, Any]] = {}
    wanted = set(hosts)
    packets = [dns_query([(s, _PTR) for s in _SERVICES])]
    reverse = [(".".join(reversed(h.split("."))) + ".in-addr.arpa", _PTR) for h in hosts]
    packets += [dns_query(reverse[i:i + 20]) for i in range(0, len(reverse), 20)]
    socks: list[socket.socket] = []
    try:
        for ip in own[:_MAX_NETS]:
            with contextlib.suppress(OSError):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                socks.append(s)
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
                s.bind((ip, 0))
                for p in packets:
                    s.sendto(p, ("224.0.0.251", 5353))
        asked: set[tuple[str, str]] = set()
        end = time.monotonic() + wait_s
        while socks and (left := end - time.monotonic()) > 0:
            for s in select.select(socks, [], [], left)[0]:
                with contextlib.suppress(OSError):
                    data, (ip, _) = s.recvfrom(9000)
                    if ip not in wanted:
                        continue
                    learn(ip, data, facts)
                    label = facts[ip].get("label")
                    if label and "model" not in facts[ip] and (ip, label) not in asked:
                        asked.add((ip, label))  # its model is kept apart from its services
                        s.sendto(_ask_model(label), ("224.0.0.251", 5353))
    finally:
        for s in socks:
            s.close()
    return facts


def _ask_model(label: str) -> bytes:
    """A service's name can hold dots, so it is one label here."""
    raw = label.encode("utf-8")[:63]
    out = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + bytes([len(raw)]) + raw
    for part in ("_device-info", "_tcp", "local"):
        out += bytes([len(part)]) + part.encode()
    return out + b"\0" + struct.pack(">HH", _TXT, 1)


def _udp(ip: str, port: int, packet: bytes, timeout: float = 0.8) -> bytes:
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((ip, port))
        s.send(packet)
        return s.recv(4096)
    return b""


def parse_netbios(data: bytes) -> str:
    """The computer's name in a NetBIOS status answer (Windows, Samba)."""
    try:
        at = 12 + 34 + 10  # header, the name asked for, type to length
        for i in range(min(data[at], 30)):
            row = data[at + 1 + i * 18:at + 1 + i * 18 + 18]
            if len(row) == 18 and row[15] == 0 and not row[16] & 0x80:  # the workstation itself, not its group
                return row[:15].decode("ascii", "replace").strip(" \0")
    except IndexError:
        pass
    return ""


_ASK_NAME = struct.pack(">HHHHHH", 0x4844, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\0\0\x21\0\x01"


def netbios_names(hosts: list[str], wait_s: float = 1.5) -> dict[str, str]:
    """Every address asked at once: Windows computers and Samba servers say their name, also behind a firewall that
    keeps every other port shut."""
    out: dict[str, str] = {}
    wanted = set(hosts)
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for h in hosts:
            with contextlib.suppress(OSError):
                s.sendto(_ASK_NAME, (h, 137))
        end = time.monotonic() + wait_s
        while (left := end - time.monotonic()) > 0:
            s.settimeout(left)
            try:
                data, (ip, _) = s.recvfrom(4096)
            except ConnectionError:  # Windows: one of them has that port shut
                continue
            if ip in wanted and (name := parse_netbios(data)):
                out[ip] = name
    return out


def router_name(router: str, ip: str) -> str:
    name = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    for _, kind, value in dns_records(_udp(router, 53, dns_query([(name, _PTR)], recursive=True))):
        if kind == _PTR and value:
            # some routers make a name out of the address (192-168-0-67): that is none, and changes with it
            return "" if re.search(re.sub(r"\D", "[-_.]?", ip) + r"(?!\d)", value[0]) else value[0]
    return ""


def parse_gateway(text: str) -> str:
    """The router's address in /proc/net/route (Linux) or `netstat -rn` (macOS, Windows), or ""."""
    for line in text.splitlines():
        w = line.split()
        with contextlib.suppress(ValueError, OSError):
            if len(w) > 7 and w[1] == w[7] == "00000000":
                return socket.inet_ntoa(struct.pack("<I", int(w[2], 16)))
            if len(w) > 2 and (w[0] == "default" or w[:2] == ["0.0.0.0", "0.0.0.0"]):  # noqa: S104 - a table's word
                return str(ipaddress.IPv4Address(w[1] if w[0] == "default" else w[2]))
    return ""


def gateway() -> str:
    """The router this computer's calls go out through, or ""."""
    text = ""
    with contextlib.suppress(OSError):
        text = Path("/proc/net/route").read_text(encoding="ascii", errors="replace")
    if not text:
        cmd = ["netstat", "-rn"] if os.name == "nt" else ["/usr/sbin/netstat", "-rnf", "inet"]
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            text = subprocess.run(cmd, capture_output=True, timeout=15,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.decode("utf-8", "replace")
    return parse_gateway(text)


def name_servers(nets: list[ipaddress.IPv4Network], router: str) -> list[str]:
    """Who on this network may know its devices' names: the router, and the name server this computer uses. Never one
    outside: these questions stay here."""
    found = [router]
    with contextlib.suppress(OSError):
        found += re.findall(r"(?m)^nameserver\s+(\d+(?:\.\d+){3})\s*$", Path("/etc/resolv.conf").read_text(errors="replace"))
    out = []
    for a in dict.fromkeys(found):
        with contextlib.suppress(ValueError):
            if any(ipaddress.IPv4Address(a) in n for n in nets):
                out.append(a)
    return out


def parse_host_keys(text: str) -> dict[str, str]:
    """address -> a short fingerprint of the SSH host key, from what ssh-keyscan prints."""
    out = {}
    for line in text.splitlines():
        w = line.split()
        if len(w) >= 3 and not line.startswith("#") and w[1] == "ssh-ed25519":
            out[w[0]] = hashlib.sha256(w[2].encode()).hexdigest()[:24]
    return out


def host_keys(hosts: list[str]) -> dict[str, str]:
    """The public key each computer's SSH shows to anyone who connects; nobody logs in."""
    scan_ = shutil.which("ssh-keyscan")
    if not scan_ or not hosts:
        return {}
    try:
        p = subprocess.run([scan_, "-T", "3", "-t", "ed25519", *hosts], capture_output=True, timeout=20,
                           stdin=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_host_keys(p.stdout.decode("ascii", "replace"))


def one_each(devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A computer with two addresses (cable and Wi-Fi, or two on one card) once, the others in ``also``. Told by its SSH
    host key. Copies of one virtual machine share that key too, so two names, or two hardware addresses without one
    common name, stay two."""
    out: list[dict[str, Any]] = []
    for d in sorted(devices, key=lambda d: not d.get("host")):  # with a name first; else in the order they came
        for a in out:
            names, cards = {a.get("host"), d.get("host")} - {"", None}, {a.get("mac"), d.get("mac")} - {"", None}
            if d.get("key") and a.get("key") == d["key"] and len(names) < 2 and (
                    len(cards) < 2 or a.get("host") and a.get("host") == d.get("host")):
                a["also"] = [*a.get("also", []), d["ip"]]
                a["tools"] = list(dict.fromkeys([*a["tools"], *d["tools"]]))
                a["kind"] = "agents" if "agents" in (a["kind"], d["kind"]) else a["kind"]
                a.update({k: d[k] for k in ("mac", "name", "system", "model", "what") if d.get(k) and not a.get(k)})
                break
        else:
            out.append(dict(d))
    return out


# ---------------------------------------------------------------- what it is
def _open(ip: str, port: int) -> bool:
    with contextlib.suppress(OSError), socket.create_connection((ip, port), timeout=CONNECT_S):
        return True
    return False


def _read(ip: str, port: int, send: bytes = b"", most: int = 16_384) -> bytes:
    """What a port says, within READ_S altogether. Plain sockets: a redirect is not followed."""
    got = b""
    end = time.monotonic() + READ_S
    with contextlib.suppress(OSError), socket.create_connection((ip, port), timeout=CONNECT_S) as s:
        if send:
            s.sendall(send)
        while len(got) < most and (left := end - time.monotonic()) > 0:
            s.settimeout(left)
            part = s.recv(4096)
            if not part:
                break
            got += part
            if not send:
                break
    return got


def http_get(ip: str, port: int, path: str) -> str:
    raw = _read(ip, port, f"GET {path} HTTP/1.0\r\nHost: {ip}:{port}\r\nAccept: */*\r\n\r\n".encode())
    head, _, body = raw.partition(b"\r\n\r\n")
    return body.decode("utf-8", "replace") if re.match(rb"HTTP/1\.\d 200\b", head) else ""


def _json(text: str) -> dict[str, Any]:
    with contextlib.suppress(ValueError, RecursionError):
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    return {}


def tool_at(ip: str, port: int) -> str:
    """The AI tool that answers on this port, or ""."""
    body = http_get(ip, port, _TOOLS[port])
    if port == 18789:
        return "OpenClaw" if "openclaw" in body.lower() else ""
    data = _json(body)
    if port == 11434:
        return "Ollama" if isinstance(data.get("version"), str) else ""
    if port == 3000:
        return "Open WebUI" if "webui" in str(data.get("name", "")).lower().replace(" ", "") else ""
    if isinstance(data.get("data"), list) and data.get("object") == "list":
        return "LM Studio" if port == 1234 else "Model server"
    return ""


def _is_haltdog(ip: str, port: int) -> bool:
    return _json(http_get(ip, port, "/api/v1/hello")).get("app") == brand.SLUG


def look(ip: str, haltdog_port: int, pool: ThreadPoolExecutor) -> dict[str, Any]:
    """The open ports that matter on one device, and what answers there."""
    ports = [*_COMPUTER, _DNS, *_PRINTER, _CAST, *_NAS, *_TOOLS, haltdog_port]
    is_open = {p for p, yes in zip(ports, pool.map(lambda p: _open(ip, p), ports)) if yes}
    tools = [t for t in (tool_at(ip, p) for p in sorted(is_open & set(_TOOLS))) if t]
    if haltdog_port in is_open and _is_haltdog(ip, haltdog_port):
        tools.append(brand.NAME)
    banner = _read(ip, _SSH)[:200].decode("ascii", "replace") if _SSH in is_open else ""
    nas = ""
    if is_open & set(_NAS):
        page = http_get(ip, 5000, "/").lower() if 5000 in is_open else ""
        nas = "Synology" if "synology" in page or 5001 in is_open and _SMB in is_open else ""
    return {"ports": is_open, "tools": list(dict.fromkeys(tools)), "ssh": banner.strip(), "nas": nas}


def classify(seen: dict[str, Any], names: dict[str, Any], netbios: str = "") -> dict[str, Any]:
    """kind: "agents" (an AI tool answers there), "computer", "storage" or "other" (a phone, printer, TV, router)."""
    ports, model, ssh = seen["ports"], names.get("model") or "", seen["ssh"].lower()
    services = names.get("services") or set()
    mac = bool(_MAC.match(model))
    # a Mac with sharing on that doesn't say its model: Apple's sshd names no system, and its screen sharing is there
    quiet_mac = not model and _VNC in ports and re.fullmatch(r"ssh-2\.0-openssh_[\d.p]+", ssh) and not ports & {_RDP, _RPC}
    system = ("macOS" if mac or quiet_mac else "Windows" if "windows" in ssh or ports & {_RDP, _RPC} else
              "Linux" if any(w in ssh for w in ("ubuntu", "debian", "raspbian", "fedora"))
              or "_workstation" in services else "")
    host = names.get("host") or ""
    if host.lower().startswith(("localhost", "android")) or re.fullmatch(r"[0-9a-f-]{30,}", host, re.I):
        host = ""
    name = (names.get("label") if mac else "") or host or netbios or names.get("label") or ""
    printer = bool(ports & set(_PRINTER[:1]) or "_ipp" in services and not mac and _SSH not in ports)
    if seen["tools"]:
        kind = "agents"
    elif seen["nas"]:
        kind = "storage"
    elif _APPLE_OTHER.match(model) or _DNS in ports or printer or _CAST in ports or "_googlecast" in services:
        kind = "other"
    elif mac or netbios or ports & set(_COMPUTER) or "_workstation" in services:
        kind = "computer"
    else:
        kind = "other"
    speaker = model.startswith(("AudioAccessory", "HomePod"))  # it answers DNS questions too
    what = seen["nas"] or ("HomePod" if speaker else "Router" if _DNS in ports else "Printer" if printer else "")
    return {"name": name, "kind": kind, "system": system, "model": model, "tools": seen["tools"], "what": what,
            "answered": bool(ports or services or netbios or host)}


def scan(haltdog_port: int = 8787, skip: dict[str, str] | None = None) -> dict[str, Any]:
    """Look round once (10 to 20 seconds). ``skip``: address -> hardware address of devices looked at a short while
    ago that are no computers; they are left alone. Returns {"devices": [...], "blocked": bool, "networks": [...]}."""
    own = lan_addresses()
    nets = networks(own)
    if not nets:
        return {"devices": [], "blocked": False, "networks": []}
    mine, router = set(own), gateway()
    hosts = [h for n in nets for h in map(str, n.hosts()) if h not in mine]
    out = wake(hosts)
    time.sleep(1.5)
    everyone = set(hosts)
    here = {ip: mac for ip, mac in neighbours().items() if ip in everyone}
    on_net = [a for a in own if any(ipaddress.IPv4Address(a) in n for n in nets)]
    result: dict[str, Any] = {"devices": [], "blocked": False, "networks": [str(n) for n in nets]}
    facts: dict[str, dict[str, Any]] = {}
    netbios: dict[str, str] = {}
    if not here and out:
        facts, netbios = bonjour(on_net, hosts), netbios_names(hosts)
        some = neighbours(routes=True)
        there = {*facts, *netbios, *knock([h for h in hosts if h not in facts and h not in netbios])}
        here = {ip: some.get(ip, "") for ip in there}
        # a Mac without that permission still reaches a server it has a shared folder of, but not its own router
        result["blocked"] = sys.platform == "darwin" and len(here) < 3 and router in hosts and router not in here
    if not here:  # not even the router: this computer isn't let out to its own network
        result["blocked"] = True
        return result
    skipped = {ip for ip, mac in here.items() if mac and (skip or {}).get(ip) == mac}
    todo = sorted(set(here) - skipped, key=ipaddress.IPv4Address)
    if not facts and not netbios:
        facts, netbios = bonjour(on_net, todo), netbios_names(todo)
    with ThreadPoolExecutor(max_workers=64) as ports, ThreadPoolExecutor(max_workers=8) as each:
        looks = dict(zip(todo, each.map(lambda ip: look(ip, haltdog_port, ports), todo)))
        # a router may answer names over UDP only, so an open port is not what tells it
        servers = list(dict.fromkeys([*name_servers(nets, router), *(ip for ip in todo if _DNS in looks[ip]["ports"])]))[:3]
        unnamed = [ip for ip in todo if servers and not facts.get(ip, {}).get("host") and not netbios.get(ip)]
        for ip, name in zip(unnamed, each.map(lambda ip: next(filter(None, (router_name(s, ip) for s in servers)), ""), unnamed)):
            if name:
                facts.setdefault(ip, {"services": set()})["host"] = name
    with_ssh = [ip for ip in todo if _SSH in looks[ip]["ports"]]
    keys = host_keys(with_ssh)
    for ip in todo:
        result["devices"].append({"ip": ip, "mac": here[ip], "ssh": ip in with_ssh, "key": keys.get(ip, ""),
                                  "host": (netbios.get(ip) or facts.get(ip, {}).get("host") or "").lower(),
                                  **classify(looks[ip], facts.get(ip, {}), netbios.get(ip, ""))})
    for d in result["devices"]:  # its DNS port may be shut for a moment, or for good: it is the router all the same
        if d["ip"] == router and d["kind"] == "computer":
            d.update(kind="other", what=d["what"] or "Router")
    result["devices"] = one_each(result["devices"])
    result["devices"] += [{"ip": ip, "mac": here[ip], "skipped": True} for ip in sorted(skipped)]
    return result


# ---------------------------------------------------------------- what the hub keeps
SETTING = "found_computers"
EVERY_S = 1800
OTHERS_AGAIN_MS = 6 * 3_600_000  # a printer is looked at again after this long
KEPT_MS = 14 * 86_400_000  # a device gone for two weeks is forgotten
MOST = 300
WORK = ("agents", "computer")


class Finder:
    """Looks round every half hour, remembers what it found and tells a person about new work computers."""

    def __init__(self, wd: Any) -> None:
        self.wd = wd
        self.rows: dict[str, dict[str, Any]] = {}
        self.last: dict[str, Any] = {}  # of the last look: at_ms, blocked, networks, error
        self.scan = scan
        self.running: asyncio.Task | None = None
        self._loop_task: asyncio.Task | None = None
        self.connecting: dict[str, dict[str, str]] = {}  # row -> {"state": running | failed, "why"}: over SSH, asked for
        self._connects: set[asyncio.Task] = set()
        self.join_over_ssh = sshjoin.connect
        self._here: tuple[float, dict[str, Any]] = (0.0, {"agents": 0, "tools": []})

    @property
    def on(self) -> bool:
        return bool(self.wd.settings.lan and self.wd.settings.find_computers)

    def load(self, value: Any) -> None:
        if isinstance(value, dict):
            self.rows = {str(k): dict(v) for k, v in value.items() if isinstance(v, dict) and v.get("ip")}

    def start(self) -> None:
        if self.wd.settings.lan:
            self._loop_task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        for t in (self._loop_task, self.running, *self._connects):
            if t:
                t.cancel()
                await asyncio.gather(t, return_exceptions=True)

    async def _loop(self) -> None:
        await asyncio.sleep(20)  # start-up first
        while True:
            if self.on:
                await self.look()
            await asyncio.sleep(EVERY_S)

    async def look(self) -> None:
        """One look round; a second one asked for meanwhile waits for the first."""
        if self.running is None or self.running.done():
            self.running = asyncio.create_task(self._look())
        await asyncio.shield(self.running)

    async def _look(self) -> None:
        now = int(time.time() * 1000)
        skip = {r["ip"]: r["mac"] for r in self.rows.values()
                if r.get("mac") and r.get("kind") == "other" and now - (r.get("looked_ms") or 0) < OTHERS_AGAIN_MS}
        try:
            found = await asyncio.to_thread(self.scan, self.wd.settings.port, skip)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - looking must never stop the proxy
            log.warning("looking for computers on the network failed: %r", e)
            self.last = {"at_ms": now, "blocked": False, "networks": [], "error": True}
            return
        self.last = {"at_ms": now, "blocked": bool(found.get("blocked")), "networks": found.get("networks") or [],
                     "error": False}
        new = self.merge(found.get("devices") or [], now)
        await self.save()
        self.wd.publish({"type": "computers"})
        if new:
            await self._tell(new)

    def merge(self, devices: list[dict[str, Any]], now: int) -> list[dict[str, Any]]:
        """Take over what a look found; returns the work computers a person has not been told about."""
        from .core import clean_name  # noqa: PLC0415 - core imports this file

        names = [d.get("mac") or d.get("host") for d in devices]
        for d in devices:
            own = d.get("mac") or d.get("host")  # without an address table, a device is known by its own name
            key = own if own and names.count(own) == 1 else d["ip"]  # one card can answer for several addresses
            if key not in self.rows and not d.get("skipped"):
                before = next((k for k, o in self.rows.items() if o.get("ip") == d["ip"] and (
                    k == d["ip"] or not o.get("mac") or not d.get("mac")) and (
                    not o.get("name") or not d.get("name") or o["name"].lower() == clean_name(d["name"]).lower())), None)
                if before:  # the same one, now known by something better
                    self.rows[key] = self.rows.pop(before)
            if key not in self.rows and d.get("ssh") and not d.get("host"):  # only its second address answered this time
                key = next((k for k, o in self.rows.items() if d["ip"] in o.get("also", []) and (
                    not d.get("key") or d["key"] == o.get("ssh_key"))), key)
            r = self.rows.get(key)
            if d.get("skipped"):
                if r is not None:
                    r["last_seen_ms"] = now
                continue
            if r is None:
                r = self.rows[key] = {"first_seen_ms": now, "last_seen_ms": now}
            if r.get("kind") in WORK and not d.get("answered"):
                continue  # asleep: the address table still lists it, but nothing there answers
            if d["kind"] == "computer" and r.get("what") and r.get("kind") in ("storage", "other") and (
                    not d.get("name") or clean_name(d["name"]).lower() == (r.get("name") or "").lower()):
                d = {**d, "kind": r["kind"], "what": r["what"]}  # known for a server or a router: a port was slow this time
            if d.get("key") or not d.get("ssh"):
                r["also"] = d.get("also") or []
            elif d["ip"] in r.get("also", []):  # its key could not be read now: both addresses stay
                r["also"] = [a for a in dict.fromkeys([r.get("ip"), *r["also"]]) if a and a != d["ip"]]
            r["ssh_key"] = d.get("key") or r.get("ssh_key") or ""
            r.update(ip=d["ip"], mac=d.get("mac") or "", looked_ms=now, last_seen_ms=now, kind=d["kind"], ssh=bool(d.get("ssh")),
                     system=d.get("system") or r.get("system") or "", model=clean_name(d.get("model") or "")[:60],
                     tools=[clean_name(t)[:40] for t in d.get("tools") or []][:10], what=d.get("what") or "",
                     name=clean_name(d.get("name") or "")[:80] or r.get("name") or "")
            for k, other in list(self.rows.items()):  # the address was another device's before
                if k == key or other.get("ip") not in (d["ip"], *r.get("also", [])):
                    continue
                if other["ip"] != d["ip"] and (not other.get("name") or other["name"] == r["name"]):
                    for f in ("mark", "told", "machine"):  # listed apart until now: this same computer
                        if other.get(f) and not r.get(f):
                            r[f] = other[f]
                    del self.rows[k]
                else:
                    other["ip"] = ""
        for r in self.rows.values():
            self._bind(r, now)
        for k, r in list(self.rows.items()):
            if now - (r.get("last_seen_ms") or 0) > KEPT_MS and not r.get("mark"):
                del self.rows[k]
        for k in sorted(self.rows, key=lambda k: self.rows[k].get("last_seen_ms") or 0)[:max(0, len(self.rows) - MOST)]:
            del self.rows[k]
        new = [r for r in self.rows.values() if self._is_work(r) and not r.get("told") and not self._machine(r)]
        for r in self.rows.values():
            if self._is_work(r):
                r["told"] = True
        return new

    @staticmethod
    def _is_work(r: dict[str, Any]) -> bool:
        return r.get("mark") == "work" or r.get("mark") != "other" and r.get("kind") in WORK

    def _bind(self, r: dict[str, Any], now: int) -> None:
        """Which of the office's machines this device is. Told by the address only while it is fresh: a router gives an
        old address to another device, which must not pass for one that goes through Haltdog."""
        at = [m for m in self.wd.machines.values() if not m.get("local") and r.get("ip") and m.get("ip") in (r["ip"], *r.get("also", []))
              and now - (m.get("last_seen_ms") or 0) < 86_400_000]
        if at:
            r["machine"] = max(at, key=lambda m: m.get("last_seen_ms") or 0)["key"]
            for other in self.rows.values():
                if other is not r and other.get("machine") == r["machine"]:
                    other["machine"] = ""

    def _machine(self, r: dict[str, Any]) -> dict[str, Any] | None:
        """The office's machine this is: it joined, or its agents call through this Haltdog."""
        return self.wd.machines.get(r.get("machine") or "")

    async def save(self) -> None:
        await self.wd.repo.set_settings({SETTING: self.rows})

    async def _tell(self, new: list[dict[str, Any]]) -> None:
        from .alerts.channels import Alert  # noqa: PLC0415

        def one(r: dict[str, Any]) -> str:
            tools = f", runs {', '.join(r['tools'])}" if r.get("tools") else ""
            return f"{r['name']} ({r['ip']}{tools})" if r.get("name") else f"{r['ip']}{tools}"

        names = ", ".join(one(r) for r in new[:8]) + (f" and {len(new) - 8} more" if len(new) > 8 else "")
        await self.wd.repo.audit("system", "computers_found", {"computers": [one(r) for r in new]})
        await self.wd.send_alert(Alert(
            kind="computers", agent="", label="computers_found", rule_id="", rule_name="Computers found",
            summary=f"Found on your network, not going through {brand.NAME} yet: {names}", session_id="",
            signal_id=None, spent_usd=0.0, saved_usd=0.0, kill_ms=None,
            dashboard_url=f"{self.wd.settings.dashboard_url}/office#computers"))

    async def mark(self, key: str, mark: str) -> bool:
        """What a person says it is: "work", "other", or "" for what the look says."""
        r = self.rows.get(key)
        if r is None:
            return False
        r["mark"] = mark
        r["told"] = True
        await self.save()
        await self.wd.repo.audit("dashboard", "computer_marked", {"computer": r.get("name") or r["ip"], "as": mark})
        self.wd.publish({"type": "computers"})
        return True

    def here(self) -> dict[str, Any]:
        return self._here[1]

    async def look_here(self) -> None:
        """The agents that run on this computer now; read again after 15 seconds."""
        if time.monotonic() - self._here[0] > 15 or not self._here[0]:
            try:
                self._here = (time.monotonic(), await asyncio.to_thread(running.running))
            except Exception as e:  # noqa: BLE001 - the office opens without it
                log.warning("reading the process list failed: %r", e)

    def connect(self, key: str, invites: Any) -> bool:
        """Start connecting one computer over SSH (sshjoin.py). False while that is going on already."""
        if self.connecting.get(key, {}).get("state") == "running":
            return False
        self.connecting[key] = {"state": "running", "why": "", "at_ms": int(time.time() * 1000)}
        t = asyncio.create_task(self._connect(key, dict(self.rows[key]), invites))
        self._connects.add(t)
        t.add_done_callback(self._connects.discard)
        return True

    async def _connect(self, key: str, r: dict[str, Any], invites: Any) -> None:
        name, port = r.get("name") or r["ip"], self.wd.settings.port
        code, invite, ok, why = "", None, False, "Something went wrong here; the log says what."
        try:
            here = address_towards(r["ip"]) or next(iter(lan_addresses()), "")  # this computer, as that one can reach it
            if not here:
                why = "This computer has no address on the network right now. Connect it to the network and try again."
                raise OSError("no address on the network")
            code, invite = invites.create(name[:80], 1, 1)
            await self.wd.repo.audit("dashboard", "computer_connect", {"computer": name, "address": r["ip"]})
            ok, why = await asyncio.to_thread(self.join_over_ssh, r["ip"], r.get("name") or "", r.get("system") == "Windows",
                                              f"http://{here}:{port}", code, Path.home(),
                                              **({"also": r["also"]} if r.get("also") else {}))
        except Exception as e:  # noqa: BLE001 - said on the page
            log.warning("connecting a computer failed: %r", e)
        finally:
            if invite and not ok:
                invites.revoke(invite["id"])
        if ok:
            self.connecting.pop(key, None)
        else:
            self.connecting[key] = {**self.connecting.get(key, {"at_ms": 0}), "state": "failed", "why": why}
        self._bind(self.rows.get(key, r), int(time.time() * 1000))
        self.wd.publish({"type": "computers"})

    def view(self) -> dict[str, Any]:
        """For the office: work computers first those not going through Haltdog, then the rest of the network."""
        work, other = [], []
        now = int(time.time() * 1000)
        for key, r in self.rows.items():
            self._bind(r, now)
            m = self._machine(r)
            row = {"key": key, **{k: r.get(k) or "" for k in ("ip", "name", "kind", "system", "model", "what", "mark")},
                   "tools": r.get("tools") or [], "also": r.get("also") or [], "last_seen_ms": r.get("last_seen_ms"),
                   "through": bool(m and m.get("status") != "blocked"
                                   and (m.get("last_seen_ms") or 0) > (m.get("left_ms") or 0)), "machine": m["name"] if m else "",
                   "place": m["key"] if m else "",
                   # calls from it are refused: every row the office keeps for it, by address and by name
                   "blocked": [k for k, o in self.wd.machines.items() if o.get("status") == "blocked" and o.get("ip")
                               and o["ip"] in (r.get("ip"), *r.get("also", []))],
                   "ssh": bool(r.get("ssh") and r.get("ip")), "said": self.wd.helpers.of(m),
                   "silent": self.wd.helpers.silent(m),
                   "connecting": self.connecting.get(key)}
            tried = row["connecting"] or {}
            if row["through"] and tried.get("state") == "failed" and m["last_seen_ms"] >= tried["at_ms"]:
                row["connecting"] = None  # the line broke off after it had joined, or a person did it by hand
            (work if self._is_work(r) or m else other).append(row)
        listed = {id(self._machine(r)) for r in self.rows.values()}
        for kid, r in self.wd.helpers.rows.items():  # it reports, and no look has found it: another network, or asleep
            places = self.wd.helpers.machines(r)
            if r["at_ms"] and places and not any(id(m) in listed for m in places):
                work.append({"key": f"helper:{kid}", "ip": r["ip"], "name": r["name"], "kind": "computer", "system": "",
                             "model": "", "what": "", "mark": "", "tools": [], "also": [], "last_seen_ms": r["at_ms"],
                             "through": all(m.get("status") != "blocked" for m in places), "machine": places[0]["name"],
                             "place": places[0]["key"],
                             "ssh": False, "said": self.wd.helpers.public(r), "connecting": None, "blocked": [], "silent": False})
        work.sort(key=lambda r: (r["through"], r["kind"] != "agents", r["name"].lower() or "~", r["ip"]))
        other.sort(key=lambda r: (r["name"].lower() or "~", r["ip"]))
        return {"on": self.on, "lan": bool(self.wd.settings.lan), "looking": bool(self.running and not self.running.done()),
                "work": work, "other": other, "here": self._here[1], "mac_permission": sys.platform == "darwin" and bool(self.last.get("blocked")),
                **{k: self.last.get(k) for k in ("at_ms", "blocked", "networks", "error")}}
