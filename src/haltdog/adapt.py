"""Connect AI tools that setup has no code for (Gemini CLI, Qwen Code, OpenCode, Goose ...), without anyone's help.

In this order, and each tool once:

1. what worked here before (``recipes.json``) and a few recipes that come with Haltdog;
2. an address already in the tool's settings that belongs to a model maker Haltdog knows;
3. the customer's own AI model is asked about each other address there: is it a model's, and which protocol is it?

The model has four answers: one of three protocols, or none. Haltdog chooses the addresses to ask about with fixed
rules, writes its own there and nothing else, keeps a copy of the file, and proves that no other value in it changed.
Nothing is ever added on a model's word: a small one makes up names, and a tool that stops at a setting it doesn't know
would never make the calls that show it. So a model that is wrong, or was talked into something by a text in the
settings, can at most send the calls of another such address through Haltdog, and they go on to where they went before.
What it sees holds no values: texts are left out, addresses are cut to their host.

Then the tool's own calls decide. The first one answered makes it a recipe for next time; three that fail put the file
back. A model on this computer is used by default (Ollama, LM Studio), never one of theirs that runs elsewhere; a cloud
model only when a person chose it and gave a key for it.

Nothing of this is on the way of a call: the rules that stop an agent use no AI and don't import this file."""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import time
import tomllib
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import brand, wire
from .net import direct
from .rules.mask import mask

log = logging.getLogger("haltdog")

STATE, RECIPES = wire.ADAPT_FILE, "recipes.json"
ROUTES = {"anthropic": "/anthropic", "openai": "/openai/v1", "gemini": "/gemini"}
MOST_BYTES, MOST_LINES, MOST_PLACES = 64_000, 160, 12
OWN = "a recipe that comes with Haltdog"
FAILS = 3  # calls that fail before the first good one: the settings go back
UNREACHED_S = 60

# tool -> the files its settings are in, under the home folder
FILES: dict[str, tuple[str, ...]] = {
    "Gemini CLI": (".gemini/settings.json", ".gemini/.env"),
    "Qwen Code": (".qwen/settings.json", ".qwen/.env"),
    "OpenCode": (".config/opencode/opencode.json", ".config/opencode/opencode.jsonc", ".config/opencode/config.json"),
    "Goose": (".config/goose/config.yaml",),
    "Aider": (".aider.conf.yml",),
    "Continue": (".continue/config.yaml", ".continue/config.json"),
    "Docker Agent (cagent)": (".config/cagent/config.yaml", ".cagent/config.yaml"),
    "AingDesk": (".AingDesk/config.json", ".AingDesk/settings.json"),
    "Enconvo": (".config/enconvo/config.json", ".config/enconvo/settings.json"),
}


@dataclass(frozen=True)
class Recipe:
    tool: str
    file: str  # under the home folder
    path: tuple[Any, ...]  # keys down to the address; "*" is each entry of a list
    protocol: str
    add: bool = False  # the tool has no such line yet: write one
    only_if: tuple[str, tuple[str, ...], str] | None = None  # (file, path, value) that must hold
    host: str = ""  # only where the address is one of this host's: entries of a list can speak different protocols


# From the makers' documentation, read 2026-12-28. Gemini CLI takes the address only with an API key.
BUILT_IN = (
    Recipe("Gemini CLI", ".gemini/.env", ("GOOGLE_GEMINI_BASE_URL",), "gemini", True,
           (".gemini/settings.json", ("security", "auth", "selectedType"), "gemini-api-key")),
    Recipe("Qwen Code", ".qwen/settings.json", ("modelProviders", "openai", "*", "baseUrl"), "openai"),
    Recipe("Qwen Code", ".qwen/settings.json", ("modelProviders", "anthropic", "*", "baseUrl"), "anthropic"),
)


# ---------------------------------------------------------------- reading and writing one value
def form(path: Path) -> str:
    if path.name == ".env" or path.suffix == ".env":
        return "env"
    return {".json": "json", ".toml": "toml", ".yaml": "yaml", ".yml": "yaml"}.get(path.suffix, "")


_ENV_LINE = re.compile(r"""^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)[ \t]*=[ \t]*(?:"([^"\n]*)"|'([^'\n]*)'|([^\s#]*))""", re.M)


def parse(text: str, kind: str) -> dict[str, Any] | None:
    """The settings as Python values; None when they can't be read for certain."""
    try:
        if kind == "json":
            data = json.loads(text or "{}")
        elif kind == "toml":
            data = tomllib.loads(text)
        elif kind == "yaml":
            import yaml  # noqa: PLC0415

            if any(isinstance(e, yaml.AliasEvent) for e in yaml.parse(text)):
                return None  # a few lines that repeat each other can stand for millions of places
            data = yaml.safe_load(text) or {}
        elif kind == "env":
            data = {m[1]: next((g for g in m.groups()[1:] if g is not None), "") for m in _ENV_LINE.finditer(text)}
        else:
            return None
    except Exception:  # noqa: BLE001 - yaml has many kinds of errors
        return None
    return data if isinstance(data, dict) else None


def _at(data: Any, path: tuple[Any, ...]) -> Any:
    for k in path:
        if isinstance(data, dict) and k in data or isinstance(data, list) and isinstance(k, int) and 0 <= k < len(data):
            data = data[k]
        else:
            return None
    return data


def _put(data: Any, path: tuple[Any, ...], value: str) -> Any:
    out = copy.deepcopy(data)
    _at(out, path[:-1])[path[-1]] = value
    return out


def write_value(text: str, kind: str, path: tuple[Any, ...], value: str) -> str | None:
    """``text`` with ``value`` at ``path`` and nothing else changed, else None. The result is read again and compared."""
    data = parse(text, kind)
    parent = _at(data, path[:-1])
    if data is None or not isinstance(parent, (dict, list)) or isinstance(parent, list) and path[-1] not in range(len(parent)):
        return None
    want, old = _put(data, path, value), _at(data, path)
    if old is not None and not isinstance(old, str):
        return None
    key = str(path[-1])
    if kind == "json":
        found = re.search(r"\n([ \t]+)\"", text)
        new = json.dumps(want, indent=found[1] if found else 2, ensure_ascii=False) + ("\n" if text.endswith("\n") or not text else "")
    elif old:  # the one line that says it; the comparison below catches a wrong one
        lines = text.split("\n")
        at = [i for i, ln in enumerate(lines) if re.search(rf"""(?<![\w.-])["']?{re.escape(key)}["']?[ \t]*[:=]""", ln) and old in ln]
        if len(at) > 20:
            return None
        news = [t for i in at if parse(t := "\n".join([*lines[:i], lines[i].replace(old, value), *lines[i + 1:]]), kind) == want]
        new = news[0] if len(news) == 1 else None
    elif len(path) == 1 and old is None:
        line = {"env": f"{key}={value}", "yaml": f"{key}: {json.dumps(value)}", "toml": f"{key} = {json.dumps(value)}"}[kind]
        new = f"{line}\n{text}" if kind == "toml" else text + ("" if not text or text.endswith("\n") else "\n") + line + "\n"
    else:
        return None
    return new if new is not None and parse(new, kind) == want else None


# ---------------------------------------------------------------- which places may hold the address
_ADDRESS = re.compile(r"(?i)^(?:(?:[a-z0-9]+[_-])*(?:base|api|end|host)[_-]?(?:url|uri|base|point|host|address)|base|host|(?:[a-z0-9]+_)+host|"
                      r"[a-z]*(?:baseurl|apibase|endpoint|apiurl))$")
_NOT_MODELS = re.compile(r"(?i)mcp|telemetr|otel|otlp|proxy|webhook|update|registry|oauth|callback|redirect|search|embed|"
                         r"sentry|analytic|image|picture|avatar|asset|cdn|static|storage|database|redis|plugin|extension|market|log|server|hook|key|secret|token|password|git|docs|schema")


def allowed(path: tuple[Any, ...], now: Any) -> bool:
    """Fixed rules, whoever proposes: the last key is one for an address, nothing on the way there is about something else
    than a model, and what stands there is an address or nothing."""
    last = path[-1]
    if not isinstance(last, str) or not _ADDRESS.match(last) or any(isinstance(k, str) and _NOT_MODELS.search(k) for k in path):
        return False
    return now is None or now == "" or isinstance(now, str) and urlsplit(now).scheme in ("http", "https")


def _leaves(data: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[tuple[Any, ...], Any]]:
    yield path, data
    items = data.items() if isinstance(data, dict) else enumerate(data[:20]) if isinstance(data, list) else ()
    for k, v in items:
        if isinstance(k, (str, int)):
            yield from _leaves(v, (*path, k))


def _entries(value: Any) -> range:
    return range(len(value)) if isinstance(value, list) else range(0)


def _expand(data: Any, path: tuple[str, ...]) -> list[tuple[Any, ...]]:
    out: list[tuple[Any, ...]] = [()]
    for k in path:
        if k == "*":
            out = [(*p, i) for p in out for i in _entries(_at(data, p))]
        else:
            out = [(*p, k) for p in out]
    return out


# ---------------------------------------------------------------- the model: what it sees, what it may answer
_PLAIN = re.compile(r"[A-Za-z][A-Za-z0-9 ._/@:-]{0,39}")
_TELLING = re.compile(r"(?i)^(provider|protocol|type|sdk|npm|api|kind|adapter|format|selectedtype|goose_provider)$")


def _shown(key: Any, value: Any) -> str:
    if isinstance(value, dict):
        return "(group)"
    if isinstance(value, list):
        return "(list)"
    if isinstance(value, str) and urlsplit(value).scheme in ("http", "https"):
        return f"address of {urlsplit(value).hostname or '?'}"[:80]
    if isinstance(value, str) and value and isinstance(key, str) and _TELLING.match(key) and _PLAIN.fullmatch(value) \
            and mask(value) == value:
        return json.dumps(value)
    return "(empty)" if value in (None, "") else "(value)"


def _safe_key(key: Any) -> str:
    text = str(key)
    return text if re.fullmatch(r"[A-Za-z_$][\w .$-]{0,39}|\d{1,2}", text) and mask(text) == text else "(name)"


Place = tuple[int, tuple[Any, ...]]  # (which file, keys down to the address)


def places(files: list[tuple[str, dict[str, Any]]]) -> list[Place]:
    """What the model may be asked about: each address that stands where `allowed` lets one stand."""
    return [(i, path) for i, (_, data) in enumerate(files) for path, value in _leaves(data)
            if path and isinstance(value, str) and value and allowed(path, value)][:MOST_PLACES]


def picture(files: list[tuple[str, dict[str, Any]]], place: Place, others: list[Place]) -> str:
    """What the settings look like round ``place``, line by line: the largest group with no other such address in it. A
    small model takes the names round one address for those of the next."""
    i, path = place
    name, data = files[i]
    rest = [p for j, p in others if j == i and p != path]
    top = next(path[:n] for n in range(len(path)) if n == len(path) - 1 or not any(p[:n] == path[:n] for p in rest))
    lines = [f"--> {_line(path, _at(data, path))}"]
    for at, value in _leaves(_at(data, top), top):
        if len(lines) > MOST_LINES:
            break
        if at != path:
            lines.append(f"    {_line(at, value) if at else f'file {name}: (group)'}")
    return "\n".join(lines)


def _line(path: tuple[Any, ...], value: Any) -> str:
    return " > ".join(_safe_key(k) for k in path) + f": {_shown(path[-1], value)}"


NONE = "none"
# the only answers there are
SCHEMA = {"type": "object", "additionalProperties": False, "required": ["protocol"], "properties": {
    "protocol": {"type": "string", "enum": [*ROUTES, NONE]}}}


def question(tool: str, shown: str) -> str:
    return (f"{tool} is an AI agent program. Below is what a part of its settings looks like; values are left out.\n\n{shown}\n\n"
            f"Look at the one line marked with -->. Is it the address of an API for language models? If so, which protocol "
            f"does {tool} speak there: \"anthropic\" (Claude's API), \"gemini\" (Google's API) or \"openai\" (OpenAI's API, or one "
            f"compatible with it)? The names around the line and its provider tell. If it is the address of anything else "
            f"(pictures, weather, notes, a website, a tool), the answer is \"none\". Answer only with JSON: "
            f"{{\"protocol\": \"anthropic\" | \"openai\" | \"gemini\" | \"none\"}}.")


def picked(answer: str) -> str:
    """The protocol the model named; "" for none and for whatever else it said."""
    m = re.search(r"\{.*\}", answer, re.S)
    try:
        said = json.loads(m[0])["protocol"] if m else None
    except (ValueError, KeyError, TypeError):
        return ""
    return said if isinstance(said, str) and said in ROUTES else ""


def _host(address: Any) -> str:
    """With its port: two models on this computer differ in nothing else."""
    try:
        return urlsplit(address).netloc.rpartition("@")[2].lower() if isinstance(address, str) else ""
    except ValueError:
        return ""


def _exactly(tool: str, file: str, data: dict[str, Any], path: tuple[Any, ...], protocol: str) -> Recipe:
    return Recipe(tool, file, path, protocol, host=_host(_at(data, path)))


Ask = Callable[[str], str]


def _post(url: str, body: dict[str, Any], headers: dict[str, str] | None = None, timeout: float = 240.0) -> dict[str, Any]:
    from . import net  # noqa: PLC0415

    opener = direct if urlsplit(url).hostname == "127.0.0.1" else urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=net.ssl_context()))
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"content-type": "application/json", **(headers or {})})
    with opener.open(req, timeout=timeout) as r:
        return json.loads(r.read(2_000_000).decode("utf-8", "replace"))


def _get(url: str) -> dict[str, Any]:
    try:
        with direct.open(url, timeout=2) as r:
            data = json.loads(r.read(2_000_000).decode("utf-8", "replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _memory() -> int:
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, OSError, ValueError):
        return 16 * 1024**3


_NO_CHAT = re.compile(r"(?i)embed|bge-|rerank|whisper|guard|minilm|clip|ocr|moondream|llava")


def local_model(ollama: str = "http://127.0.0.1:11434", lmstudio: str = "http://127.0.0.1:1234") -> tuple[str, Ask] | None:
    """A model that runs on this computer. In Ollama one that is downloaded, takes at most a third of the memory and is no
    cloud model; in LM Studio one that is loaded now. Nothing is downloaded."""
    most = min(_memory() // 3, 24 * 1024**3)
    fits = [m for m in _get(f"{ollama}/api/tags").get("models") or [] if isinstance(m, dict) and isinstance(m.get("name"), str)
            and not _NO_CHAT.search(m["name"]) and "cloud" not in m["name"].lower() and not m.get("remote_host")
            and not m.get("remote_model") and 10**9 <= (m.get("size") or 0) <= most]
    if fits:
        name = max(fits, key=lambda m: m["size"])["name"]

        def ask(text: str) -> str:
            got = _post(f"{ollama}/api/chat", {"model": name, "stream": False, "format": SCHEMA, "keep_alive": "1m",
                                               "messages": [{"role": "user", "content": text}],
                                               "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 1000}})
            return str((got.get("message") or {}).get("content") or "")
        return f"Ollama, {name}", ask
    loaded = [m for m in _get(f"{lmstudio}/api/v0/models").get("data") or [] if isinstance(m, dict) and m.get("state") == "loaded"
              and m.get("type") in ("llm", "vlm")]
    if loaded:
        name = str(loaded[0].get("id"))
        return f"LM Studio, {name}", _openai_style(f"{lmstudio}/v1", name, "")
    return None


def _openai_style(base: str, model: str, key: str) -> Ask:
    def ask(text: str) -> str:
        got = _post(f"{base.rstrip('/')}/chat/completions", {
            "model": model, "messages": [{"role": "user", "content": text}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "places", "strict": True, "schema": SCHEMA}}},
            {"authorization": f"Bearer {key}"} if key else None)
        return str(got["choices"][0]["message"]["content"] or "")
    return ask


CLOUD_MODEL = "claude-haiku-5-5"


def cloud_model(key: str, url: str = "", model: str = "") -> tuple[str, Ask] | None:
    """The cloud model a person chose: Anthropic's, or any address that speaks OpenAI's API."""
    if not key:
        return None
    if url:
        return (f"{urlsplit(url).hostname}, {model}", _openai_style(url, model, key)) if model else None
    name = model or CLOUD_MODEL

    def ask(text: str) -> str:
        got = _post(f"{wire.ANTHROPIC}/v1/messages", {"model": name, "max_tokens": 1000, "messages": [
            {"role": "user", "content": text}]}, {"x-api-key": key, "anthropic-version": "2023-06-01"})
        return "".join(str(b.get("text") or "") for b in got.get("content") or [] if isinstance(b, dict))
    return f"Anthropic, {name}", ask


# ---------------------------------------------------------------- what is known about each tool here
def _load(path: Path, empty: Any) -> Any:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return empty
    return data if isinstance(data, type(empty)) else empty


def state(data_dir: Path) -> dict[str, dict[str, Any]]:
    """{tool: {"state": waiting | works | failed | nothing | out, "by", "at_ms", "recipes", "changes"}}."""
    return {k: v for k, v in _load(Path(data_dir) / STATE, {}).items() if isinstance(v, dict)}


def _save(data_dir: Path, rows: dict[str, dict[str, Any]]) -> None:
    Path(data_dir).mkdir(parents=True, exist_ok=True)
    wire._atomic_write(Path(data_dir) / STATE, json.dumps(rows, indent=1) + "\n")  # noqa: SLF001


def _row(r: Recipe) -> dict[str, Any]:
    """As it is kept: a place in a list by its host, as the entries may stand in another order next time."""
    return {"tool": r.tool, "file": r.file, "path": ["*" if isinstance(k, int) else k for k in r.path],
            "protocol": r.protocol, "host": r.host}


def recipes(data_dir: Path) -> list[Recipe]:
    """What worked here before. Read with the same rules as a model's answer: the file is a text file like any other."""
    out = []
    for r in _load(Path(data_dir) / RECIPES, []):
        try:
            got = Recipe(str(r["tool"]), str(r["file"]), tuple(str(k) for k in r["path"]), str(r["protocol"]),
                         host=str(r["host"]))
        except (KeyError, TypeError):
            continue
        if got.tool in FILES and got.file in FILES[got.tool] and got.protocol in ROUTES and got.host and got.path and allowed(got.path, None):
            out.append(got)
    return out


def learn(data_dir: Path, tool: str) -> None:
    """The tool's calls come through: what was done becomes a rule here, used from now on without any model."""
    rows = state(data_dir)
    mine = rows.get(tool)
    if not mine or mine.get("state") != "waiting":
        return
    if mine.get("by") != OWN:  # first, so that a tool that "works" has its rule
        path = Path(data_dir) / RECIPES
        old = [r for r in _load(path, []) if isinstance(r, dict) and r.get("tool") != tool]
        wire._atomic_write(path, json.dumps(old + mine.get("recipes", []), indent=1) + "\n")  # noqa: SLF001
    mine["state"] = "works"
    _save(data_dir, rows)


def _changes(rows: list[dict[str, Any]]) -> list[wire.Change]:
    return [wire.Change(**r) for r in rows]


def put_back(data_dir: Path, tool: str, now: str, why: str = "") -> bool:
    """The tool's settings as they were. ``now``: failed (its calls did), or out (a person said so)."""
    rows = state(data_dir)
    mine = rows.get(tool)
    if not mine or mine.get("state") not in ("waiting", "works"):
        return False
    changes = _changes(mine.get("changes") or [])
    done = set(wire.revert(Path(data_dir), changes))
    for c in changes:
        if c.file not in done and (target := Path(c.file)).exists():  # changed since: only our address goes
            text = target.read_text(encoding="utf-8")
            before = Path(c.backup).read_text(encoding="utf-8") if c.backup and Path(c.backup).exists() else None
            kept = take_out(target, text, before, {c.base or ""})
            if kept is not None:
                wire._atomic_write(target, kept)  # noqa: SLF001
    mine.update(state=now, why=why, changes=[], at_ms=int(time.time() * 1000))
    _save(data_dir, rows)
    path = Path(data_dir) / RECIPES
    if any(r.tool == tool for r in recipes(data_dir)):
        wire._atomic_write(path, json.dumps([r for r in _load(path, []) if r.get("tool") != tool], indent=1) + "\n")  # noqa: SLF001
    return True


def take_out(target: Path, current: str, before: str | None, bases: set[str]) -> str | None:
    """``current`` with each address of Haltdog's as it was in ``before``; one that was not there is taken out."""
    kind = form(target)
    data, old = parse(current, kind), parse(before or "", kind) or {}
    if data is None:
        return None
    for path, value in list(_leaves(data)):
        if not wire._ours_url(value, bases):  # noqa: SLF001
            continue
        was = _at(old, path)
        if isinstance(was, str):
            new = write_value(current, kind, path, was)
        elif kind == "json":
            gone = parse(current, kind)
            _at(gone, path[:-1]).pop(path[-1])
            new = json.dumps(gone, indent=2, ensure_ascii=False) + "\n"
        else:
            new = "".join(ln for ln in current.splitlines(keepends=True) if str(value) not in ln)
        if new is None or parse(new, kind) is None:
            return None
        current = new
    return "" if before is None and not parse(current, kind) else current


# ---------------------------------------------------------------- the work
class Adapter:
    def __init__(self, data_dir: Path, home: Path, base: str, *, providers: dict[str, Any] | None = None,
                 model: Callable[[], tuple[str, Ask] | None] = local_model) -> None:
        self.data_dir, self.home, self.base, self.model = Path(data_dir), home, base, model
        self.providers = providers or {}

    def files(self, tool: str) -> list[tuple[str, dict[str, Any]]]:
        out = []
        for name in FILES.get(tool, ()):
            path = self.home / name
            try:
                if path.is_file() and path.stat().st_size <= MOST_BYTES:
                    data = parse(path.read_text(encoding="utf-8"), form(path))
                    if data is not None:
                        out.append((name, data))
            except (OSError, UnicodeDecodeError):
                continue
        return out

    def todo(self) -> list[str]:
        """Tools here that nobody has connected, tried or taken out."""
        from . import discover  # noqa: PLC0415

        known = state(self.data_dir)
        return [name for name, _ in discover.others(self.home) if name in FILES and (
            name not in known or known[name].get("state") == "nothing" and self._changed(name, known[name]))]

    def _stamp(self, tool: str) -> str:
        return wire._sha("|".join(f"{n}:{(self.home / n).stat().st_mtime_ns if (self.home / n).exists() else 0}"  # noqa: SLF001
                                  for n in FILES[tool]))[:16]

    def _changed(self, tool: str, row: dict[str, Any]) -> bool:
        """Nothing could be done then; the person has set the tool up since, or chosen a model."""
        return row.get("stamp") != self._stamp(tool) or row.get("needs_model") and self.model() is not None

    def connect(self, tool: str) -> dict[str, Any]:
        """Try the ways in order. Returns the tool's new row; its state is "waiting" for its first call, or "nothing"."""
        files = self.files(tool)
        row: dict[str, Any] = {"state": "nothing", "by": "", "at_ms": int(time.time() * 1000), "recipes": [], "changes": [],
                               "stamp": "", "needs_model": False}
        ways: list[tuple[str, Callable[[], list[Recipe]]]] = [
            ("what worked here before", lambda: [r for r in recipes(self.data_dir) if r.tool == tool]),
            (OWN, lambda: [r for r in BUILT_IN if r.tool == tool]),
            ("the address in its settings", lambda: self._known_addresses(tool, files))]
        for by, way in ways:
            done, changes = self.apply(tool, way())
            if done:
                row.update(state="waiting", by=by, recipes=[_row(r) for r in done], changes=[c.__dict__ for c in changes])
                break
        else:
            open_ = bool(places(files))
            found = self.model() if open_ else None
            row["needs_model"] = open_ and found is None
            if found:
                row["model"], ask = found
                done, changes = self._ask(tool, files, ask)
                if done:
                    row.update(state="waiting", by="an AI model", recipes=[_row(r) for r in done],
                               changes=[c.__dict__ for c in changes])
        row["stamp"] = self._stamp(tool)
        rows = state(self.data_dir)
        rows[tool] = row
        _save(self.data_dir, rows)
        return row

    def _known_addresses(self, tool: str, files: list[tuple[str, dict[str, Any]]]) -> list[Recipe]:
        from . import upstreams  # noqa: PLC0415
        from .config import DEFAULT_PROVIDERS  # noqa: PLC0415

        every = {**DEFAULT_PROVIDERS, **self.providers}
        out = []
        for name, data in files:
            for path, value in _leaves(data):
                if path and isinstance(value, str) and value and allowed(path, value):
                    for protocol in ROUTES:
                        if upstreams.find(value, protocol, every):
                            out.append(_exactly(tool, name, data, path, protocol))
                            break
        return list(dict.fromkeys(out))

    def _ask(self, tool: str, files: list[tuple[str, dict[str, Any]]], ask: Ask) -> tuple[list[Recipe], list[wire.Change]]:
        out = []
        every = places(files)
        for place in every:
            try:
                protocol = picked(ask(question(tool, picture(files, place, every))))
            except Exception as e:  # noqa: BLE001 - a model that can't answer is no reason to stop
                log.warning("the AI model did not answer about %s: %r", tool, e)
                return [], []
            if protocol:
                out.append(_exactly(tool, *files[place[0]], place[1], protocol))
        return self.apply(tool, out)

    def apply(self, tool: str, todo: list[Recipe]) -> tuple[list[Recipe], list[wire.Change]]:
        """Write Haltdog's address where the recipes say, all of them or none."""
        w = wire.Wiring(self.home, self.data_dir, self.base, providers=self.providers)
        new: dict[str, str] = {}
        used = []
        for r in todo:
            path = self.home / r.file
            if r.file not in FILES.get(tool, ()) or r.only_if and not self._holds(r.only_if):
                continue
            kind = form(path)
            try:
                text = new.get(r.file, path.read_text(encoding="utf-8") if path.exists() else "")
            except (OSError, UnicodeDecodeError):
                continue
            data = parse(text, kind)
            if data is None or not text and not r.add:
                continue
            for at in _expand(data, r.path):
                now = _at(data, at)
                if r.host and _host(now) != r.host:
                    continue
                if not allowed(at, now) or not now and not r.add or now and w._enters(now) is not None:  # noqa: SLF001
                    continue
                route = w._route(tool, now, r.protocol, ROUTES[r.protocol])  # noqa: SLF001 - and on to where it went before
                if route is None:
                    return [], []
                value = w.url(route, tool)
                changed = write_value(text, kind, at, value)
                if changed is None:
                    return [], []
                text = changed
                new[r.file] = text
                used.append(r)
        for name, text in new.items():
            w._write(tool, self.home / name, text, f"its model calls go through {brand.NAME}", extra=True)  # noqa: SLF001
        w._save()  # noqa: SLF001
        return list(dict.fromkeys(used)), w.changes

    def _holds(self, rule: tuple[str, tuple[str, ...], str]) -> bool:
        path = self.home / rule[0]
        try:
            return _at(parse(path.read_text(encoding="utf-8"), form(path)), rule[1]) == rule[2]
        except OSError:
            return False

    def still_there(self, tool: str) -> bool:
        """Haltdog's address is still in the tool's settings; the person may have taken it out."""
        for c in state(self.data_dir).get(tool, {}).get("changes") or []:
            try:
                data = parse(Path(c["file"]).read_text(encoding="utf-8"), form(Path(c["file"])))
            except OSError:
                return False
            if not any(wire._ours_url(v, {c.get("base")}) for _, v in _leaves(data)):  # noqa: SLF001
                return False
        return True


class Watch:
    """The first calls of a tool just connected, as the proxy sees them pass."""

    def __init__(self) -> None:
        self.waiting: dict[str, int] = {}  # tool -> calls that failed so far
        self.unreached: dict[str, tuple[int, float]] = {}  # tool -> calls that reached nobody, since when

    def seen(self, tool: str, status: int) -> str:
        """"works", "failed", or "" while it is open. A bad key, a limit or trouble at the model's maker says nothing
        about the address; an answer that there is no such page does."""
        if tool not in self.waiting:
            return ""
        if 200 <= status < 300:
            del self.waiting[tool]
            self.unreached.pop(tool, None)
            return "works"
        if status in (502, 504):
            # its provider can't be reached from here, though the tool may know a way (a proxy or certificate of its
            # own). Not at once: a network that is gone for a moment looks the same
            n, since = self.unreached.get(tool, (0, time.monotonic()))
            self.unreached[tool] = (n + 1, since)
            if n + 1 >= FAILS and time.monotonic() - since >= UNREACHED_S:
                del self.waiting[tool], self.unreached[tool]
                return "failed"
        if status in (400, 404, 405, 415, 421, 422):
            self.waiting[tool] += 1
            if self.waiting[tool] >= FAILS:
                del self.waiting[tool]
                return "failed"
        return ""

