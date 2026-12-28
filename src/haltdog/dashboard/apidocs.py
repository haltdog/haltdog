"""The API page (/api/docs), drawn here from the API's own description. FastAPI's page loads its scripts from a public
CDN: that contacts a third party, runs its code beside the dashboard, and shows nothing without an internet
connection."""

from __future__ import annotations

import re
from typing import Any

SECTIONS = [
    ("Stop, resume and mode", ("panic", "mode", "approvals", "protect-preview")),
    ("Tasks, agents and projects", ("sessions", "agents", "projects", "signals")),
    ("What is happening", ("healthz", "overview", "office", "providers", "events", "tips")),
    ("Rules, policy and settings", ("rules", "policy", "settings")),
    ("Alerts", ("alerts",)),
    ("Reports, audit and export", ("reports", "audit", "export")),
    ("Agents on this computer", ("connections", "coverage", "selfcheck")),
    ("Other computers", ("lan", "computers", "machines", "invites", "hello", "join")),
    ("Updates, Pro and the demo", ("updates", "pro", "addons", "demo")),
]
COLORS = {"GET": "blue", "POST": "green", "PUT": "orange", "DELETE": "red"}
# the notes to ourselves in a docstring ("R3-01: ...", "(D4B1-P0-01)") mean nothing to a reader
_NOTES = re.compile(r"^[A-Z]+\w*(?:-[A-Z0-9]+)+(?:/\d+)*:\s*|\s*\([A-Z]+\w*(?:-[A-Z0-9]+)+\)")


def _type(schema: dict[str, Any]) -> str:
    if "enum" in schema:
        return " or ".join(str(v) for v in schema["enum"])
    if "const" in schema:
        return str(schema["const"])
    if "anyOf" in schema:
        return " or ".join(dict.fromkeys(t for t in (_type(s) for s in schema["anyOf"]) if t != "null"))
    if "$ref" in schema:
        return "object"
    kind = str(schema.get("type") or "any value")
    if kind == "array":
        return f"list of {_type(schema.get('items') or {})}"
    return {"string": "text", "boolean": "true or false", "integer": "whole number"}.get(kind, kind)


def _field(name: str, schema: dict[str, Any], required: bool, where: str) -> dict[str, Any]:
    default = schema.get("default")
    return {"name": name, "type": _type(schema), "required": required, "where": where,
            "default": None if default in (None, "") or isinstance(default, (dict, list)) else str(default).lower()
            if isinstance(default, bool) else default}


def _fields(op: dict[str, Any], schemas: dict[str, Any]) -> list[dict[str, Any]]:
    out = [_field(p["name"], p.get("schema") or {}, bool(p.get("required")),
                  "in the address" if p.get("in") == "path" else p.get("in", "query"))
           for p in op.get("parameters") or []]
    body = (((op.get("requestBody") or {}).get("content") or {}).get("application/json") or {}).get("schema") or {}
    for option in body.get("anyOf") or [body]:
        shape = schemas.get(str(option.get("$ref", "")).rsplit("/", 1)[-1]) or option
        for name, field in (shape.get("properties") or {}).items():
            out.append(_field(name, field, name in (shape.get("required") or []), "JSON body"))
        if shape.get("type") == "object" and not shape.get("properties"):
            out.append({"name": "(body)", "type": "JSON object", "required": True, "where": "JSON body", "default": None})
    return out


def reference(schema: dict[str, Any]) -> list[dict[str, Any]]:
    """The page's rows, grouped by what a person wants to do. An address no section names gets one of its own (an
    add-on's, or one added later)."""
    schemas = (schema.get("components") or {}).get("schemas") or {}
    words: dict[str, list[dict[str, Any]]] = {}
    for path, ops in (schema.get("paths") or {}).items():
        word = path.removeprefix("/api/v1").strip("/").split("/", 1)[0].split(".", 1)[0] or "api"
        for method, op in ops.items():
            text = _NOTES.sub("", " ".join(str(op.get("description") or op.get("summary") or "").split()))
            line, dot, more = text.partition(". ")
            line = (line + dot).strip()
            words.setdefault(word, []).append({
                "method": method.upper(), "color": COLORS.get(method.upper(), ""), "path": path,
                "line": line[:1].upper() + line[1:], "more": more, "fields": _fields(op, schemas)})
    named = {w for _, ws in SECTIONS for w in ws}
    rest = [(w.replace("-", " ").capitalize(), (w,)) for w in words if w not in named]
    return [{"title": title, "ops": ops} for title, ws in [*SECTIONS, *rest]
            if (ops := [op for w in ws for op in words.get(w, [])])]
