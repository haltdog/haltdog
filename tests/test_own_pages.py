"""Our own pages load nothing from outside, run only our own scripts, and can't be framed; the API page is drawn here
(FastAPI's loads its scripts from a public CDN) and describes every address in words a person can use."""

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from helpers import running_app

from haltdog.dashboard import apidocs
from haltdog.dashboard.routes import PAGES

pytestmark = pytest.mark.anyio
STATIC = Path(__file__).resolve().parents[1] / "src" / "haltdog" / "dashboard" / "static"


class Tags(HTMLParser):
    def __init__(self, html: str):
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


async def test_every_page_runs_only_our_own_scripts_and_loads_nothing_from_outside(tmp_path):
    async with running_app(tmp_path) as (_app, client):
        nonces = set()
        for path in ["/", "/sessions/ses_x", "/api/docs", *(f"/{p}" for p in PAGES if p not in ("overview", "session"))]:
            r = await client.get(path)
            assert r.status_code == 200, path
            policy = dict(d.strip().split(" ", 1) for d in r.headers["content-security-policy"].split(";"))
            assert policy["default-src"] == "'self'" and policy["frame-ancestors"] == "'none'", path
            assert "unsafe-inline" not in policy["script-src"] and "unsafe-eval" not in policy["script-src"], path
            assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff", path
            nonce = re.fullmatch(r"'self' 'nonce-([\w-]{20,})'", policy["script-src"]).group(1)
            nonces.add(nonce)
            for tag, attrs in Tags(r.text).tags:
                if tag == "script":
                    assert attrs.get("src", "").startswith("/") or attrs.get("nonce") == nonce, (path, attrs)
                if tag in ("script", "img", "iframe"):
                    assert not attrs.get("src", "/").startswith(("http", "//")), (path, attrs)
                if tag == "link":
                    assert attrs["href"].startswith(("/", "data:")), (path, attrs)
                assert not [a for a in attrs if a.startswith("on")], (path, tag, attrs)  # blocked by the policy
        assert len(nonces) > 10  # new each time


def test_the_scripts_write_no_inline_handlers():
    """The policy blocks onclick="..." in what a script writes into the page."""
    for name in ("app.js", "office3d.js"):
        assert not re.search(r"<[a-z][^`>]*\son[a-z]+=\\?[\"']", (STATIC / name).read_text(encoding="utf-8")), name


async def test_a_page_opened_from_another_site_has_the_headers_too(tmp_path):
    async with running_app(tmp_path) as (_app, client):
        r = await client.get("/unlock?code=old")
        assert r.status_code == 403 and "frame-ancestors 'none'" in r.headers["content-security-policy"]


async def test_the_api_page_names_every_address_in_plain_words(tmp_path):
    async with running_app(tmp_path) as (app, client):
        html = (await client.get("/api/docs")).text
        schema = (await client.get("/api/openapi.json")).json()
        rows = [op for g in apidocs.reference(app.openapi()) for op in g["ops"]]
        assert {(o["method"].lower(), o["path"]) for o in rows} == {(m, p) for p, ops in schema["paths"].items()
                                                                   for m in ops}
        for op in rows:
            assert op["path"] in html
            assert " " in op["line"] and not re.search(r"\b[A-Z]\d?[A-Z0-9]*-[A-Z0-9]+\b:|\(D\d", op["line"]), op
        for path, ops in schema["paths"].items():
            for method, op in ops.items():
                assert op.get("description"), f"{method} {path} has no docstring"
        shown = re.sub(r'nonce="[^"]*"', "", html)  # random on every load: it can spell "cdn" by chance
        assert "x-haltdog-token" in shown and "cdn" not in shown.lower()


def test_the_fields_of_a_call_are_listed():
    schema = {"paths": {"/api/v1/things/{id}": {"put": {
        "description": "R3-01: Change a thing (D4B1-P0-01). Its colour stays.\nAnd more.",
        "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}},
                       {"name": "days", "in": "query", "schema": {"type": "integer", "default": 7}},
                       {"name": "sure", "in": "query", "schema": {"type": "boolean", "default": False}}],
        "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Thing"}}}}}}},
        "components": {"schemas": {"Thing": {"type": "object", "required": ["size"], "properties": {
            "size": {"enum": ["s", "m"]}, "tags": {"type": "array", "items": {"type": "string"}},
            "note": {"anyOf": [{"type": "string"}, {"type": "null"}]}}}}}}
    (group,) = apidocs.reference(schema)
    (op,) = group["ops"]
    assert group["title"] == "Things" and op["line"] == "Change a thing." and op["more"] == "Its colour stays. And more."
    assert [(f["name"], f["type"], f["required"], f["default"]) for f in op["fields"]] == [
        ("id", "text", True, None), ("days", "whole number", False, 7), ("sure", "true or false", False, "false"),
        ("size", "s or m", True, None), ("tags", "list of text", False, None), ("note", "text", False, None)]


def test_the_first_screen_connects_what_is_here_with_one_click():
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    first = js[js.index("async function loadFirstConnect()"):]
    first = first[:first.index("\n  }\n")]
    assert 'api("/connections")' in first and "this_computer" in first and "connectTools(names" in first
    assert "loadFirstConnect();" in js[js.index("if (noTraffic) {"):js.index("const series = ov.series")]
    connect = js[js.index("PAGES.connect = async"):js.index("// ---------------- plan")]
    assert "loadConnections(true)" in connect and 'class="seg tools"' in connect  # nine tools wrap, never overlap
    assert "Try Watch only for a week" not in connect  # Protect is on from the start


@pytest.mark.anyio
async def test_a_picture_opened_by_itself_can_run_nothing(tmp_path):
    async with running_app(tmp_path) as (_, client):
        for name in ("badge.svg", "summary.svg"):
            r = await client.get(f"/api/v1/reports/{name}")
            assert r.status_code == 200 and r.headers["content-type"].startswith("image/svg+xml")
            assert r.headers["content-security-policy"].startswith("default-src 'none'")
            assert r.headers["x-content-type-options"] == "nosniff"
