"""The agent office in 3D: it is drawn on this computer with nothing loaded from outside, the licence of what it is
drawn with ships beside it, and every status the server can give has a look in it."""

import importlib.util
import re
from pathlib import Path

import httpx
import pytest

import haltdog
from haltdog.app import create_app
from haltdog.config import load_settings

STATIC = Path(haltdog.__file__).parent / "dashboard" / "static"
OFFICE = (STATIC / "office3d.js").read_text(encoding="utf-8")
APP = (STATIC / "app.js").read_text(encoding="utf-8")


def test_three_js_ships_with_its_licence_and_how_it_was_built():
    head = (STATIC / "vendor" / "three.min.js").read_text(encoding="utf-8")[:400]
    licence = (STATIC / "vendor" / "three-LICENSE.txt").read_text(encoding="utf-8")
    assert "three.js" in head and "r188" in head and "MIT" in head
    assert "The MIT License" in licence and "three.js authors" in licence
    assert "three@0.188.0" in (STATIC / "vendor" / "README.txt").read_text(encoding="utf-8")


def test_the_licence_list_names_what_ships_inside_the_package():
    root = Path(__file__).parent.parent
    spec = importlib.util.spec_from_file_location("check_licenses", root / "scripts" / "check_licenses.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    listed = (root / "THIRD_PARTY_LICENSES.md").read_text(encoding="utf-8")
    for name, version, licence, path in mod.BUNDLED:
        assert mod.allowed(name, licence) and (root / path).is_file()
        assert f"| {name} | {version} | {licence} |" in listed
    shipped = {p.name for p in (STATIC / "vendor").glob("*.min.js")}
    assert shipped == {"three.min.js"}, "a new bundled file needs a line in BUNDLED"


def test_the_office_loads_nothing_from_outside():
    code = re.sub(r"/\*.*?\*/|//[^\n]*", "", OFFICE, flags=re.S)
    for outside in ("http:", "https:", "fetch(", "XMLHttpRequest", "import(", "WebSocket", "eval("):
        assert outside not in code, outside
    assert 'addScript("vendor/three.min.js").then(() => addScript("office3d.js"))' in APP


@pytest.mark.parametrize("status", ["waiting", "paused", "looping", "check", "stuck", "working", "idle"])
def test_every_status_has_a_look(status):
    look = re.search(r"const LOOK = \{(.*?)\};", OFFICE, re.S)
    dot = re.search(r"const DOT = \{(.*?)\};", OFFICE, re.S)
    assert look and dot
    assert re.search(rf"\b{status}:", dot.group(1)), f"{status} has no colour"
    assert status == "working" or re.search(rf"\b{status}:", look.group(1)), f"{status} has no pose"


@pytest.mark.anyio
async def test_the_files_are_served_as_scripts(tmp_path):
    app = create_app(load_settings(data_dir=tmp_path))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8787") as c:
        for name in ("office3d.js", "vendor/three.min.js"):
            r = await c.get(f"/static/{name}")
            assert r.status_code == 200 and "javascript" in r.headers["content-type"]
        assert (await c.get("/static/vendor/three-LICENSE.txt")).status_code == 200


def test_a_call_on_hold_is_never_hidden_behind_the_full_screen_office():
    ask = APP[APP.index("async function showApprovals()"):]
    assert "document.exitFullscreen()" in ask[:ask.index("let box")]
