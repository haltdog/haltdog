"""`haltdog migrate --from langsmith|langfuse|helicone|litellm` (Wave I1): move a project over in one command.

It reads the project's code, .env files and configs for the other tool's addresses, headers, environment variables
and settings, and says for each what Haltdog does instead. Changes that are only a name or an address (Helicone's
base URLs and user, session and project headers) are made for you with ``--write``, which first copies each file it
changes into ``.haltdog-migrate-backup/`` (``--undo`` puts them back). Settings that have a Haltdog equivalent
(LiteLLM's models, budget and fallbacks; a LangSmith or Langfuse project name) are written to
``haltdog.migrate.yaml`` and ``.haltdog.json``. Nothing is sent anywhere, and keys are never copied or shown.

These tools trace and evaluate; Haltdog stops. Keeping one of them for its traces next to Haltdog works too, and
the report says when that is the better choice.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import brand

SOURCES = ("langsmith", "langfuse", "helicone", "litellm")
BACKUP = ".haltdog-migrate-backup"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".next", ".tox",
             ".mypy_cache", ".pytest_cache", ".ruff_cache", BACKUP, "site-packages", ".idea", ".vscode"}
TEXT_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".yaml", ".yml", ".toml", ".json", ".sh", ".ini",
            ".cfg", ".env", ".ipynb", ".md", ".txt", ".go", ".rb", ".java", ".kt", ".cs", ".php", ".rs"}
MAX_FILE = 1_000_000
MAX_FILES = 20_000


@dataclass
class Item:
    file: str
    line: int
    found: str  # the text found, with any key in it masked
    means: str  # what Haltdog does instead, or what to do
    change: tuple[str, str] | None = None  # (old, new) when --write makes the change


@dataclass
class Report:
    source: str
    root: str
    items: list[Item] = field(default_factory=list)
    config: dict[str, Any] = field(default_factory=dict)  # for haltdog.migrate.yaml
    project: str | None = None  # for .haltdog.json
    files_read: int = 0

    def to_json(self) -> dict[str, Any]:
        out = asdict(self)
        out["changes"] = sum(1 for i in self.items if i.change)
        return out


# ------------------------------------------------------------------ rules: (pattern, meaning, replacement or None)
_KEYISH = re.compile(r"(sk-[A-Za-z0-9_-]{6,}|pk-lf-[A-Za-z0-9-]{6,}|sk-lf-[A-Za-z0-9-]{6,}|lsv2_[A-Za-z0-9_]{6,}|"
                     r"sk-helicone-[A-Za-z0-9-]{4,}|[A-Za-z0-9_-]{32,})")


_AUTH_ENTRY = re.compile(r"""\s*["']?(?i:helicone-auth)["']?\s*[:=]\s*(?:f?["'][^"']*["']|[\w.\[\]"'()]+)\s*,?\s*""")


def _masked(text: str) -> str:
    return _KEYISH.sub(lambda m: m.group(0)[:4] + "…", text.strip())[:160]


def _rules(source: str, url: str) -> list[tuple[re.Pattern[str], str, Any]]:
    h = brand.HEADER_PREFIX
    keep_traces = "Keep it if you still want their traces; Haltdog does not need it."
    common_key = "Not needed: Haltdog runs on your computer and asks for no key of its own."
    if source == "helicone":
        return [
            (re.compile(r"https?://oai\.helicone\.ai(?:/v1)?"), "OpenAI calls go through Haltdog instead.",
             f"{url}/openai/v1"),
            (re.compile(r"https?://anthropic\.helicone\.ai"), "Anthropic calls go through Haltdog instead.",
             f"{url}/anthropic"),
            (re.compile(r"https?://gateway\.helicone\.ai[^\s'\"]*"),
             "Helicone's gateway picks the provider from Helicone-Target-Url; point the SDK at that provider's "
             f"Haltdog address instead ({url}/openai/v1, {url}/anthropic, or another provider set up in Haltdog).",
             None),
            (re.compile(r"https?://(?!oai\.|anthropic\.|gateway\.)[a-z0-9-]+\.helicone\.ai[^\s'\"]*"),
             "Point this provider's SDK at its Haltdog address (Providers in the dashboard lists them).", None),
            (re.compile(r"(?i)helicone-auth"), common_key + " Remove this header.", None),
            (re.compile(r"(?i)helicone-user-id"), "The same in Haltdog: each user's spend, and a daily budget each.",
             f"{h}user"),
            (re.compile(r"(?i)helicone-session-id"), "The same in Haltdog: calls of one task are grouped.",
             f"{h}task"),
            (re.compile(r"(?i)helicone-property-(?:project|client|customer)\b"),
             "Haltdog's project: its own budget, and a stop that holds only that project.", f"{h}project"),
            (re.compile(r"(?i)helicone-property-[a-z0-9_-]+"),
             "Haltdog has no free-form properties; it keeps the header and ignores it.", None),
            (re.compile(r"(?i)helicone-(?:retry-enabled|fallbacks)"),
             "Haltdog pauses a provider that keeps failing and can send calls to a fallback model "
             "(fallback_models in haltdog.yaml).", None),
            (re.compile(r"(?i)helicone-cache-enabled"), "Haltdog does not cache answers; this header is ignored.",
             None),
            (re.compile(r"\bHELICONE_API_KEY\b"), common_key, None),
        ]
    if source == "langsmith":
        return [
            (re.compile(r"\b(?:LANGCHAIN_TRACING_V2|LANGSMITH_TRACING)\b"), keep_traces, None),
            (re.compile(r"\b(?:LANGCHAIN_API_KEY|LANGSMITH_API_KEY)\b"), common_key, None),
            (re.compile(r"\b(?:LANGCHAIN_ENDPOINT|LANGSMITH_ENDPOINT)\b"), keep_traces, None),
            (re.compile(r"\b(?:LANGCHAIN_PROJECT|LANGSMITH_PROJECT)\b"),
             "Haltdog's project (its own budget and stop). Written to .haltdog.json.", None),
            (re.compile(r"@traceable\b|\bwrap_openai\(|\bwrap_anthropic\("),
             "Tracing stays LangSmith's. To check a tool before it runs, use haltdog.adapters.guard.", None),
            (re.compile(r"\b(?:ChatOpenAI|ChatAnthropic|AzureChatOpenAI)\("),
             "Give it base_url=haltdog.adapters.base_url(\"openai\" or \"anthropic\", agent=..., project=...) and "
             "callbacks=[haltdog.adapters.langchain_callback()].", None),
        ]
    if source == "langfuse":
        return [
            (re.compile(r"\bLANGFUSE_(?:PUBLIC_KEY|SECRET_KEY)\b"), common_key + " " + keep_traces, None),
            (re.compile(r"\bLANGFUSE_(?:HOST|BASE_URL|BASEURL)\b"), keep_traces, None),
            (re.compile(r"from\s+langfuse\.openai\s+import|langfuse\.openai\b"),
             "Langfuse's OpenAI wrapper still works through Haltdog: give the client "
             "base_url=haltdog.adapters.base_url(\"openai\").", None),
            (re.compile(r"@observe\b"),
             "Tracing stays Langfuse's. To check a tool before it runs, add @haltdog.adapters.guard.", None),
            (re.compile(r"\bCallbackHandler\("),
             "Add haltdog.adapters.langchain_callback() next to it: it refuses a dangerous tool call.", None),
            (re.compile(r"\blangfuse_(?:session_id|user_id)\b"),
             f"Send {h}task / {h}user (haltdog.adapters.headers(task=..., user=...)) for the same grouping.", None),
        ]
    if source == "litellm":
        return [
            (re.compile(r"\bfrom\s+litellm\s+import\b|\bimport\s+litellm\b"),
             "LiteLLM's SDK can go through Haltdog: pass api_base=haltdog.adapters.base_url(provider) or run "
             "eval \"$(haltdog env)\" first.", None),
            (re.compile(r"https?://(?:0\.0\.0\.0|localhost|127\.0\.0\.1):4000\b[^\s'\"]*"),
             "Your LiteLLM proxy. To keep its routing, set each model's api_base to Haltdog's address "
             "(haltdog.migrate.yaml lists them); to drop it, point the SDK at Haltdog.", None),
            (re.compile(r"\bLITELLM_MASTER_KEY\b"), common_key, None),
        ]
    raise ValueError(f"unknown source {source!r}; use one of {', '.join(SOURCES)}")


# ------------------------------------------------------------------ reading the project
def _files(root: Path):
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".haltdog"))
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.suffix.lower() not in TEXT_EXT and not name.startswith(".env") and name not in ("Dockerfile",):
                continue
            if p.is_symlink():
                continue
            try:
                if p.stat().st_size > MAX_FILE:
                    continue
            except OSError:
                continue
            n += 1
            if n > MAX_FILES:
                return
            yield p


def _litellm_config(data: Any, url: str) -> dict[str, Any]:
    """haltdog.yaml settings from a LiteLLM proxy config: its providers, budget and fallbacks."""
    out: dict[str, Any] = {}
    if not isinstance(data, dict):
        return out
    known = {"anthropic": "anthropic", "openai": "openai", "gemini": "gemini", "deepseek": "deepseek",
             "ollama": "ollama", "ollama_chat": "ollama", "openrouter": "openrouter", "mistral": "mistral",
             "groq": "groq", "xai": "xai"}
    providers: dict[str, Any] = {}
    models: list[dict[str, str]] = []
    for entry in data.get("model_list") or []:
        if not isinstance(entry, dict):
            continue
        params = entry.get("litellm_params") or {}
        model = str(params.get("model") or "")
        prefix, _, name = model.partition("/")
        base = params.get("api_base")
        target = known.get(prefix)
        row = {"model_name": str(entry.get("model_name") or name), "model": name or model}
        if isinstance(base, str) and base.startswith(("http://", "https://")):
            pname = re.sub(r"[^a-z0-9-]", "-", f"{prefix or 'custom'}-{entry.get('model_name') or name}".lower())[:40]
            providers[pname] = {"base_url": base.rstrip("/"),
                                "protocol": "anthropic" if prefix == "anthropic" else "openai",
                                "label": str(entry.get("model_name") or name)[:60]}
            row["haltdog_api_base"] = f"{url}/{pname}" + ("" if prefix == "anthropic" else "/v1")
        elif target:
            row["haltdog_api_base"] = f"{url}/{target}" + ("/v1" if target == "openai" else "")
        else:
            row["note"] = f"{prefix or model}: not a provider Haltdog speaks to directly; add it under providers:"
        models.append(row)
    if providers:
        out["providers"] = providers
    if models:
        out["litellm_models"] = models
    settings = data.get("litellm_settings") or {}
    budget = settings.get("max_budget") if isinstance(settings, dict) else None
    duration = str(settings.get("budget_duration") or "") if isinstance(settings, dict) else ""
    m = re.fullmatch(r"(\d+)\s*([dhm])", duration.strip())
    if isinstance(budget, (int, float)) and budget > 0 and m:
        n, unit = int(m.group(1)), m.group(2)
        days = n if unit == "d" else n / 24 if unit == "h" else n / 1440
        if days > 0:
            out["daily_budget_usd"] = round(float(budget) / days, 2) if days >= 1 else float(budget)
    fallbacks: dict[str, str] = {}
    for holder in (data.get("router_settings"), settings):
        for item in (holder or {}).get("fallbacks") or [] if isinstance(holder, dict) else []:
            if isinstance(item, dict):
                for src, dst in item.items():
                    if isinstance(dst, list) and dst and isinstance(dst[0], str):
                        fallbacks.setdefault(str(src), dst[0])
    if fallbacks:
        names = {r["model_name"]: r["model"] for r in models}
        out["fallback_models"] = {names.get(a, a): names.get(b, b) for a, b in fallbacks.items()}
    return out


def _project_name(text: str) -> str | None:
    m = re.search(r"\b(?:LANGCHAIN_PROJECT|LANGSMITH_PROJECT)\b\s*[=:]\s*[\"']?([A-Za-z0-9 _.\-/]{1,64}?)[\"']?\s*$",
                  text, re.M)
    return m.group(1).strip() if m else None


def scan(root: str | Path, source: str, url: str | None = None) -> Report:
    from .adapters import haltdog_url  # noqa: PLC0415

    url = haltdog_url(url)
    root = Path(root).resolve()
    rules = _rules(source, url)
    report = Report(source=source, root=str(root))
    for path in _files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        report.files_read += 1
        rel = str(path.relative_to(root))
        for lineno, line in enumerate(text.splitlines(), 1):
            if len(line) > 4000:
                continue
            taken: list[tuple[int, int]] = []
            for rx, means, new in rules:
                for m in rx.finditer(line):
                    if any(a < m.end() and m.start() < b for a, b in taken):
                        continue  # an earlier, more exact rule already read this part
                    taken.append((m.start(), m.end()))
                    change = None
                    if source == "helicone" and _AUTH_ENTRY.fullmatch(line):
                        change = (line, "")  # the whole line is the Helicone key entry: --write takes it out
                    elif new is not None:
                        old = m.group(0)
                        repl = new.lower() if old.islower() and new.startswith(brand.HEADER_PREFIX) else new
                        change = (old, repl)
                    report.items.append(Item(rel, lineno, _masked(m.group(0) if len(line) > 160 else line),
                                             means, change))
        if source in ("langsmith",) and report.project is None:
            report.project = _project_name(text)
        if source == "litellm" and path.suffix.lower() in (".yaml", ".yml") and "model_list" in text:
            try:
                import yaml  # noqa: PLC0415

                cfg = _litellm_config(yaml.safe_load(text), url)
            except Exception:  # noqa: BLE001 - a file that is not a LiteLLM config is just skipped
                cfg = {}
            if cfg and not report.config:
                report.config = cfg
                report.items.append(Item(rel, 1, "model_list", "LiteLLM proxy config: its providers, budget and "
                                         "fallbacks are in haltdog.migrate.yaml."))
    if source == "langfuse" and report.project is None:
        report.project = None  # Langfuse projects are named in its web app, not in the code
    return report


# ------------------------------------------------------------------ writing
def write(report: Report) -> list[str]:
    """Make the changes the report can make; returns the files written. Each changed file is first copied to
    .haltdog-migrate-backup/ (kept from the first run, so --undo always gets the originals back)."""
    root = Path(report.root)
    done: list[str] = []
    by_file: dict[str, list[Item]] = {}
    for item in report.items:
        if item.change:
            by_file.setdefault(item.file, []).append(item)
    for rel, items in by_file.items():
        path = root / rel
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines(keepends=True)
        for item in items:
            old, new = item.change  # type: ignore[misc]
            i = item.line - 1
            if not 0 <= i < len(lines):
                continue
            if new == "" and lines[i].rstrip("\r\n") == old:
                lines[i] = ""
            else:
                lines[i] = lines[i].replace(old, new, 1)
        new_text = "".join(lines)
        if new_text == text:
            continue
        backup = root / BACKUP / rel
        if not backup.exists():
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, backup)
        path.write_text(new_text, encoding="utf-8")
        done.append(rel)
    created: list[str] = []
    if report.config:
        import yaml  # noqa: PLC0415

        cfg_path = root / "haltdog.migrate.yaml"
        if not cfg_path.exists():
            created.append(cfg_path.name)
        head = (f"# Made by `{brand.SLUG} migrate --from {report.source}`. Copy what you want into haltdog.yaml.\n"
                "# litellm_models lists each model's Haltdog address, to keep LiteLLM in front if you like.\n")
        cfg_path.write_text(head + yaml.safe_dump(report.config, sort_keys=False, allow_unicode=True), encoding="utf-8")
        done.append(cfg_path.name)
    if report.project:
        proj = root / ".haltdog.json"
        if not proj.exists():
            proj.write_text(json.dumps({"project": report.project}, ensure_ascii=False) + "\n", encoding="utf-8")
            done.append(proj.name)
            created.append(proj.name)
    if created:  # files this run made: --undo takes them away again
        listed = root / BACKUP / "created.json"
        listed.parent.mkdir(parents=True, exist_ok=True)
        before = json.loads(listed.read_text(encoding="utf-8")) if listed.is_file() else []
        listed.write_text(json.dumps(sorted(set(before) | set(created))), encoding="utf-8")
    return done


def undo(root: str | Path) -> list[str]:
    """Put back every file the last --write changed."""
    root = Path(root).resolve()
    backup = root / BACKUP
    restored: list[str] = []
    if not backup.is_dir():
        return restored
    listed = backup / "created.json"
    made = json.loads(listed.read_text(encoding="utf-8")) if listed.is_file() else []
    for p in sorted(backup.rglob("*")):
        if p.is_file() and p != listed:
            rel = p.relative_to(backup)
            shutil.copy2(p, root / rel)
            restored.append(str(rel))
    for name in made:
        if isinstance(name, str) and "/" not in name and (root / name).is_file():
            (root / name).unlink()
            restored.append(f"{name} (taken away)")
    shutil.rmtree(backup)
    return restored


def text_report(report: Report, written: list[str] | None = None) -> str:
    name = {"langsmith": "LangSmith", "langfuse": "Langfuse", "helicone": "Helicone", "litellm": "LiteLLM"}[report.source]
    lines = []
    if not report.items:
        lines.append(f"No {name} found in {report.files_read} files under {report.root}.")
    else:
        changes = sum(1 for i in report.items if i.change)
        lines.append(f"{name} in {len({i.file for i in report.items})} file(s), {len(report.items)} place(s); "
                     f"{changes} can be changed for you.")
        for i in report.items[:200]:
            mark = ("→ " + (i.change[1] or "(line taken out)")) if i.change else ""
            lines.append(f"  {i.file}:{i.line}  {i.found}")
            lines.append(f"      {i.means} {mark}".rstrip())
        if len(report.items) > 200:
            lines.append(f"  … and {len(report.items) - 200} more (--json lists all).")
    if report.config:
        import yaml  # noqa: PLC0415

        lines.append("Settings for haltdog.yaml (haltdog.migrate.yaml with --write):")
        dumped = yaml.safe_dump(report.config, sort_keys=False, allow_unicode=True).rstrip().splitlines()
        lines += ["  " + ln for ln in dumped[:60]]
    if report.project:
        lines.append(f"Project name: {report.project} (for .haltdog.json).")
    if written is None:
        if any(i.change for i in report.items) or report.config or report.project:
            lines.append(f"Run again with --write to make these changes (originals kept in {BACKUP}/; --undo puts "
                         "them back).")
    elif written:
        lines.append("Written: " + ", ".join(written) + f". Originals are in {BACKUP}/ (`{brand.SLUG} migrate --undo`).")
    lines.append(f"Then start your agents with eval \"$({brand.SLUG} env)\" or the base URL above, and watch the "
                 "dashboard's Overview for the first call.")
    return "\n".join(lines)


def main(args: Any) -> int:
    root = Path(getattr(args, "path", None) or ".")
    if getattr(args, "undo", False):
        restored = undo(root)
        print(f"Put back {len(restored)} file(s)." if restored else "Nothing to put back.")
        return 0
    if not args.source:
        print(f"Say what you are moving from: --from {'|'.join(SOURCES)}")
        return 2
    report = scan(root, args.source, getattr(args, "url", None))
    written = write(report) if getattr(args, "write", False) else None
    if getattr(args, "json", False):
        out = report.to_json()
        out["written"] = written
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(text_report(report, written))
    return 0
