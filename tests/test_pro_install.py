"""Turning on Haltdog Pro from its key: the key is kept where Pro looks for it, Pro is downloaded once from
haltdog.com (the key in the request body, never in an address) and installed next to Haltdog."""

import base64
import hashlib
import io
import json
import zipfile

import httpx
import pytest

from haltdog import proinstall, service
from helpers import Upstream, anthropic_json, running_app

KEY = "HDPRO-" + "a" * 120 + "." + "b" * 86
NAME = "haltdog_pro-0.1.0-py3-none-any.whl"


def _enc(point):
    from haltdog import ed25519 as E

    x, y, z, _ = point
    zi = pow(z, E._P - 2, E._P)
    x, y = x * zi % E._P, y * zi % E._P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


class _Signer:
    """RFC 8032 signing, for tests only (Haltdog itself only checks signatures)."""

    def __init__(self, seed: bytes):
        from haltdog import ed25519 as E

        h = hashlib.sha512(seed).digest()
        self.a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
        self.prefix = h[32:]
        self.pub = _enc(E._mul(self.a, E._B))

    def sign(self, msg: bytes) -> bytes:
        from haltdog import ed25519 as E

        r = int.from_bytes(hashlib.sha512(self.prefix + msg).digest(), "little") % E._L
        big_r = _enc(E._mul(r, E._B))
        h = int.from_bytes(hashlib.sha512(big_r + self.pub + msg).digest(), "little") % E._L
        return big_r + ((r + h * self.a) % E._L).to_bytes(32, "little")


def _test_key(seed=bytes(range(32))):
    priv = _Signer(seed)
    return priv, {"t1": base64.urlsafe_b64encode(priv.pub).decode().rstrip("=")}


PRIV, KEYS = _test_key()


def _signed(data, name=NAME, kid="t1", priv=None):
    """The headers haltdog.com sends with Pro (D3-P1-02)."""
    digest = hashlib.sha256(data).hexdigest()
    sig = (priv or PRIV).sign(proinstall.SIGNED + name.encode() + b"\n" + digest.encode())
    return {"content-disposition": f'attachment; filename="{name}"', "x-haltdog-sha256": digest,
            "x-haltdog-signature": f"{kid}." + base64.urlsafe_b64encode(sig).decode().rstrip("=")}


def _wheel(name="haltdog_pro/__init__.py"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, "name = 'Haltdog Pro'\n")
    return buf.getvalue()


def test_the_key_is_kept_and_pro_installed_once(tmp_path):
    asked, ran = [], []

    def fetch(url, body):
        asked.append((url, json.loads(body)))
        return 200, _signed(_wheel()), _wheel()

    def run(cmd):
        ran.append(cmd)
        return 0, ""

    said = proinstall.install(" " + KEY[:50] + "\n" + KEY[50:], tmp_path, url="https://hd.test/dl", fetch=fetch,
                              run=run, have_pro=lambda: False, keys=KEYS)
    assert "installed" in said
    assert (tmp_path / "pro-license.txt").read_text().strip() == KEY
    assert (tmp_path / "pro-license.txt").stat().st_mode & 0o077 == 0
    url, body = asked[0]
    assert url == "https://hd.test/dl" and KEY not in url and body["key"] == KEY
    # where Python lacks cryptography (a CI runner), the installer adds it first; the Pro wheel is installed once
    wheels = [c for c in ran if c[-1].endswith("haltdog_pro-0.1.0-py3-none-any.whl")]
    assert len(wheels) == 1 and wheels[0][1:4] == ["-m", "pip", "install"]
    assert all(c[1:4] == ["-m", "pip", "install"] for c in ran)
    # already installed: only the key is saved, nothing downloaded
    asked.clear()
    assert proinstall.install(KEY, tmp_path, fetch=fetch, run=run, have_pro=lambda: True) == "Your license key is saved."
    assert asked == []


@pytest.mark.parametrize("status,headers,data,expect", [
    (403, {}, b'{"error": "This license key has been refunded."}', "refunded"),
    (500, {}, b"oops", "HTTP 500"),
    (200, {"content-disposition": 'attachment; filename="evil.whl"'}, b"x", "not a Haltdog Pro package"),
    (200, _signed(b"not a zip"), b"not a zip", "damaged"),
    (200, _signed(_wheel("other/x.py")), _wheel("other/x.py"), "damaged"),
    # D3-P1-02: not signed, signed by someone else, changed on the way, or signed for another file name
    (200, {"content-disposition": f'attachment; filename="{NAME}"'}, _wheel(), "not signed by Haltdog"),
    (200, _signed(_wheel(), priv=_Signer(b"someone else's key, 32 bytes!!!")), _wheel(), "not signed by Haltdog"),
    (200, _signed(_wheel()), _wheel() + b"x", "not signed by Haltdog"),
    (200, {**_signed(_wheel(), name="haltdog_pro-0.0.9-py3-none-any.whl"),
           "content-disposition": f'attachment; filename="{NAME}"'}, _wheel(), "not signed by Haltdog"),
    (200, _signed(_wheel(), kid="k9"), _wheel(), "not signed by Haltdog"),
])
def test_what_goes_wrong_is_said_plainly(tmp_path, status, headers, data, expect):
    with pytest.raises(proinstall.ProError, match=expect):
        proinstall.install(KEY, tmp_path, fetch=lambda u, b: (status, headers, data), run=lambda c: (0, ""),
                           have_pro=lambda: False, keys=KEYS)


@pytest.mark.parametrize("url,ok", [("https://haltdog.com/api/pro/download", True), ("http://haltdog.com/x", False),
                                    ("http://127.0.0.1:8080/x", True), ("http://localhost/x", True),
                                    ("ftp://haltdog.com/x", False), ("http://10.0.0.5/x", False)])
def test_d3p102_only_https_or_this_computer(tmp_path, url, ok):
    asked = []

    def fetch(u, b):
        asked.append(u)
        return 200, _signed(_wheel()), _wheel()

    if ok:
        assert "installed" in proinstall.install(KEY, tmp_path, url=url, fetch=fetch, run=lambda c: (0, ""),
                                                 have_pro=lambda: False, keys=KEYS)
    else:
        with pytest.raises(proinstall.ProError, match="only downloaded over HTTPS"):
            proinstall.install(KEY, tmp_path, url=url, fetch=fetch, run=lambda c: (0, ""), have_pro=lambda: False,
                               keys=KEYS)
        assert asked == []  # the key was never sent


def test_d3p102_the_built_in_checker_meets_rfc_8032():
    from haltdog import ed25519

    # RFC 8032 section 7.1, test 1: the test signer makes the published key and signature, and the checker takes it
    signer = _Signer(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert signer.pub == pub and signer.sign(b"") == sig
    assert ed25519.verify(pub, b"", sig)
    for i in range(6):
        msg = b"message %d" % i * (i + 1)
        sig = signer.sign(msg)
        assert ed25519.verify(pub, msg, sig)
        assert not ed25519.verify(pub, msg + b"!", sig)
        assert not ed25519.verify(pub, msg, sig[:63] + bytes([sig[63] ^ 1]))
        assert not ed25519.verify(_Signer(b"x" * 32).pub, msg, sig)
    # s + L (a malleable copy) is refused
    s_big = int.from_bytes(sig[32:], "little") + ed25519._L
    assert s_big < 2**256 and not ed25519.verify(pub, msg, sig[:32] + s_big.to_bytes(32, "little"))


def test_d3p102_agrees_with_the_cryptography_package():
    crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from haltdog import ed25519

    for i in range(5):
        priv = crypto.Ed25519PrivateKey.from_private_bytes(bytes([i + 1]) * 32)
        pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        assert ed25519.verify(pub, b"m%d" % i, priv.sign(b"m%d" % i))


def test_d3p102_the_live_key_is_pinned():
    assert proinstall.PUBLIC_KEYS["k1"] == "k0QzKokOtFjLhoyYs8FEt0IjYl3hmb5OpEHf60iq8wI"


def test_not_a_key(tmp_path):
    with pytest.raises(proinstall.ProError, match="not a Haltdog Pro license key"):
        proinstall.install("HD-XXXX-XXXX", tmp_path)
    assert not (tmp_path / "pro-license.txt").exists()


def test_without_pip_it_uses_uv_or_says_how(tmp_path, monkeypatch):
    monkeypatch.setattr(proinstall.shutil, "which", lambda name: "/usr/bin/uv" if name == "uv" else None)
    fetch = lambda u, b: (200, _signed(_wheel()), _wheel())  # noqa: E731
    ran = []

    def run(cmd):
        ran.append(cmd)
        return (0, "") if cmd[0] == "/usr/bin/uv" else (1, "No module named pip")

    assert "installed" in proinstall.install(KEY, tmp_path, fetch=fetch, run=run, have_pro=lambda: False, keys=KEYS)
    assert ran[1][:3] == ["/usr/bin/uv", "pip", "install"]
    with pytest.raises(proinstall.ProError, match="Install it by hand"):
        proinstall.install(KEY, tmp_path, fetch=fetch, run=lambda c: (1, "No module named pip"), have_pro=lambda: False, keys=KEYS)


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
