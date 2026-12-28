"""Agent tools that appear on this computer after `haltdog setup`: found and connected without anyone asking.

Haltdog looks every 10 minutes (core.py) and with each self-check. A tool it can connect is connected the way setup
does it: its file copied first, `haltdog setup --undo` puts it back. Each tool is tried once: one the person then
takes out again stays out. Nothing happens on a computer where setup connected no agent (`--no-agents`, a container,
after `setup --undo`), or with ``auto_connect`` off.

AI apps that Haltdog cannot sit in front of are named in the coverage map, so nobody thinks they are watched."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

from . import brand, connections, selfcheck, wire

_VENDOR = "It talks to its maker's servers in a way that cannot be routed on this computer."
_BY_HAND = f"It can use another address: set its Base URL to {brand.NAME}'s, from the Connect page."
# (name, folders under the home folder, macOS apps, commands, what to know)
OTHERS: list[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...], str]] = [
    ("Claude app", (), ("Claude",), (), _VENDOR),
    ("ChatGPT app", (), ("ChatGPT",), (), _VENDOR),
    ("CodeBuddy CN app", (), ("CodeBuddy CN",), (), _VENDOR),
    ("Grok Bot", (".grokbot",), ("Grok Bot",), (), _VENDOR),
    ("Perplexity", (), ("Perplexity",), (), _VENDOR),
    ("Gemini CLI", (".gemini",), (), ("gemini",), _BY_HAND),
    ("Qwen Code", (".qwen",), (), ("qwen",), _BY_HAND),
    ("OpenCode", (".config/opencode",), (), ("opencode",), _BY_HAND),
    ("Goose", (".config/goose",), ("Goose",), ("goose",), _BY_HAND),
    ("Aider", (), (), ("aider",), _BY_HAND),
    ("Continue", (".continue",), (), (), _BY_HAND),
    ("Docker Agent (cagent)", (".cagent", ".config/cagent"), (), ("cagent",), _BY_HAND),
    ("AingDesk", (".AingDesk",), ("AingDesk",), (), _BY_HAND),
    ("Enconvo", (".config/enconvo",), ("Enconvo",), (), _BY_HAND),
]


def others(home: Path) -> list[tuple[str, str]]:
    """(name, what to know) of each AI app here that Haltdog does not connect by itself."""
    here = home == Path.home()  # another home folder (a test) says nothing about this computer's programs
    folders = [home / "Applications"] + ([Path("/Applications")] if here and sys.platform == "darwin" else [])
    return [(name, why) for name, dirs, apps, commands, why in OTHERS
            if any((home / d).is_dir() for d in dirs)
            or any((f / f"{a}.app").is_dir() for f in folders for a in apps)
            or (here and any(shutil.which(c) for c in commands))]


def _tried(data_dir: Path) -> set[str]:
    try:
        data = json.loads((data_dir / wire.AUTO_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    return {str(x) for x in data} if isinstance(data, list) else set()


def _new_tools(data_dir: Path, home: Path, base: str, asked: bool = False) -> list[str]:
    manifest = selfcheck._manifest(data_dir)  # noqa: SLF001
    if not asked and not any(base in rec["bases"] for rec in manifest.values()):
        return []  # setup connected nothing to this Haltdog, so the person hasn't asked for that
    if wire.temporary_install() or not selfcheck._runnable(wire.hook_command()):  # noqa: SLF001
        return []
    tried = _tried(data_dir)
    return [t for t in wire.detect(home) if t in selfcheck.NAME_OF and t not in tried
            and selfcheck.NAME_OF[t] not in manifest]


def _new_models(data_dir: Path, home: Path) -> list[str]:
    """CodeBuddy and WorkBuddy, when connected and given a model since."""
    out = []
    manifest = selfcheck._manifest(data_dir)  # noqa: SLF001
    for slug, (name, _) in wire.BUDDIES.items():
        if name not in manifest:
            continue
        path = wire.folder_of(slug, home) / "models.json"
        handled = set(wire._wrote(data_dir, path)) | {t.split(":", 1)[1] for t in _tried(data_dir)  # noqa: SLF001
                                                       if t.startswith(f"{slug}:")}
        if any(str(m.get("id") or m["url"]) not in handled
               and not wire._ours_url(m["url"], manifest[name]["bases"])  # noqa: SLF001
               for m in wire._models(wire._load_json(path))):  # noqa: SLF001
            out.append(slug)
    return out


def _new_folders(data_dir: Path, home: Path) -> list[tuple[str, Path]]:
    """Another settings folder of a tool that is connected (a second account), seen on an agent that runs now."""
    manifest = selfcheck._manifest(data_dir)  # noqa: SLF001
    if not manifest or wire.temporary_install() or not selfcheck._runnable(wire.hook_command()):  # noqa: SLF001
        return []
    tried = _tried(data_dir)
    return [(slug, p) for slug, ps in wire.other_folders(home).items() for p in ps
            if selfcheck.NAME_OF[slug] in manifest and f"{slug}@{p}" not in tried]


def pending(data_dir: Path, home: Path, base: str) -> bool:
    """Whether there is something to connect. Reads a few files, changes nothing."""
    return bool(_new_tools(data_dir, home, base) or _new_models(data_dir, home) or _new_folders(data_dir, home))


def connect(data_dir: Path, home: Path, base: str, providers: dict[str, Any] | None = None, *, machine: str = "",
            asked: bool = False) -> dict[str, str]:
    """Connect what is new. Returns {tool: what was done, in one sentence}. ``machine``: the name this computer joined
    another one's Haltdog under. ``asked``: it did join, so it wants this also when it had no agent then."""
    done: dict[str, str] = {}
    tried = _tried(data_dir)
    before = set(tried)
    models = _new_models(data_dir, home)
    for slug in _new_tools(data_dir, home, base, asked):
        w = wire.Wiring(home, data_dir, base, providers=providers, machine=machine)
        w.auto = True
        tried.add(slug)
        if w.run([slug]):
            why = connections.take_back_what_fails(data_dir, home, w.changes).get(selfcheck.NAME_OF[slug])
            done[selfcheck.NAME_OF[slug]] = (f"{brand.NAME} found it and tried to connect it, but the test failed, so its "
                                             f"settings are as they were. {why}") if why else (
                                             f"{brand.NAME} found it on this computer and connected it by itself. Start "
                                             f"a new session of it to use it.")
    for slug, folder in _new_folders(data_dir, home):
        w = wire.Wiring(home, data_dir, base, providers=providers, machine=machine)
        w.auto = True
        tried.add(f"{slug}@{folder}")
        if w.connect_folder(slug, folder):
            done.setdefault(selfcheck.NAME_OF[slug], f"Its settings in {folder} go through {brand.NAME} too.")
    for slug in models:
        w = wire.Wiring(home, data_dir, base, providers=providers, machine=machine)
        w.auto = True
        w.buddy_models(slug)
        w._save()  # noqa: SLF001
        path = wire.folder_of(slug, home) / "models.json"
        tried |= {f"{slug}:{m.get('id') or m['url']}" for m in wire._models(wire._load_json(path))}  # noqa: SLF001
        if w.changes:
            done[wire.BUDDIES[slug][0]] = f"The models you added to it since now go through {brand.NAME} too."
    if tried != before:
        data_dir.mkdir(parents=True, exist_ok=True)
        wire._atomic_write(data_dir / wire.AUTO_FILE, json.dumps(sorted(tried)) + "\n")  # noqa: SLF001
    return done
