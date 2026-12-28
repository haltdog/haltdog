"""Zero-token fingerprints. Hashes only; no raw content needs to be kept.

Every pattern here runs on untrusted text (tool output, model replies) on the hot path, so each
one must stay linear: bounded repeats, and a look-behind wherever a match could start at every
character of a long run. tests/test_redos.py checks this with adversarial inputs.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from . import lazyre

_ANSI = lazyre.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_ISO_TS = lazyre.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?\b")
_CLOCK = lazyre.compile(r"\b\d{1,2}:\d{2}:\d{2}(\.\d+)?\b")
_EPOCH = lazyre.compile(r"\b1[5-9]\d{8}(\d{3})?\b")
_UUID = lazyre.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_HEX = lazyre.compile(r"\b(0x)?[0-9a-fA-F]{16,}\b")
_TMP = lazyre.compile(r"(/tmp/|/var/folders/|\\Temp\\)[\w.\-/\\]+")
_DURATION = lazyre.compile(r"\b\d+(\.\d+)?\s?(ms|s|sec|secs|seconds|m|min|minutes)\b", re.I)
_PID = lazyre.compile(r"\b(pid|PID|process)\s{0,3}[:=]?\s{0,3}\d{1,10}\b")
_ADDR = lazyre.compile(r"\bat 0x[0-9a-fA-F]+\b")
_WS = lazyre.compile(r"\s+")


def _h(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:16]


_SCRUB_MAX = 100_000  # characters; a longer text keeps its start and end, and its length


def scrub(text: str) -> str:
    if len(text) > _SCRUB_MAX:
        half = _SCRUB_MAX // 2
        return f"{_scrub(text[:half])} <{len(text) - _SCRUB_MAX} chars> {_scrub(text[-half:])}"
    return _scrub(text)


def _scrub(text: str) -> str:
    text = _ANSI.sub("", text)
    text = _ISO_TS.sub("<ts>", text)
    text = _CLOCK.sub("<clock>", text)
    text = _UUID.sub("<uuid>", text)
    text = _TMP.sub("<tmp>", text)
    text = _HEX.sub("<hex>", text)
    text = _EPOCH.sub("<epoch>", text)
    text = _DURATION.sub("<dur>", text)
    text = _PID.sub("<pid>", text)
    text = _ADDR.sub("at <addr>", text)
    return _WS.sub(" ", text).strip()


_STRING_REST = lazyre.compile(r'(?:[^"\\]|\\.)*+"', re.S)  # the rest of a JSON string after its opening quote


def json_strings(text: str) -> list[str]:
    """Every whole JSON string in ``text``, in order (keys too), found in one pass."""
    out: list[str] = []
    i = text.find('"')
    while i != -1 and len(out) < 200_000:
        m = _STRING_REST.match(text, i + 1)
        if m is None:
            break  # no closing quote: nothing after this one is a whole string
        try:
            out.append(json.loads(text[i:m.end()]))
        except ValueError:
            pass
        i = text.find('"', m.end())
    return out


def parse_args(text: str) -> Any:
    """``json.loads`` for tool arguments. Arguments nested deeper than Python's parser goes (a JavaScript agent
    reads them, and drops a field it does not know) come back as the list of their strings, so a command in them
    is still read. Text that is not JSON raises ValueError, as ``json.loads`` does."""
    try:
        return json.loads(text)
    except RecursionError:
        return json_strings(text)


def _canon(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _canon(value[k]) for k in sorted(value)}
    if isinstance(value, list):
        return [_canon(v) for v in value]
    if isinstance(value, str):
        return scrub(value)
    return value


def action_fp(name: str, args: Any) -> str:
    if isinstance(args, str):
        try:
            args = parse_args(args)
        except ValueError:
            pass
    return _h(name + "|" + json.dumps(_canon(args), sort_keys=True, ensure_ascii=False, default=str))


_LOOSE_DIGITS = lazyre.compile(r"\d+")
_LOOSE_WORD = lazyre.compile(r"[a-z#_./-]{2,40}|[^\x00-\x7f]")


def loose_tokens(name: str, args: Any) -> frozenset[str]:
    """The words of a tool call with numbers, ids, times, case and quoting taken out. A retry that changes only
    those, or a word or two, shares most of its words with the call before (see ``near``)."""
    if isinstance(args, str):
        try:
            args = parse_args(args)
        except ValueError:
            pass
    text = json.dumps(_canon(args), sort_keys=True, ensure_ascii=False, default=str)[:4000].lower()
    words = _LOOSE_WORD.findall(_LOOSE_DIGITS.sub("#", text))[:400]
    return frozenset([f"tool:{(name or '').lower()}", *words])


def near(a: frozenset[str], b: frozenset[str], at_least: float = 0.7) -> bool:
    """Same tool and most words shared (Jaccard)."""
    if a == b:
        return True
    if not a or not b or len(a | b) < 4 or next((w for w in a if w.startswith("tool:")), "") not in b:
        return False
    return len(a & b) / len(a | b) >= at_least


def loose_fp(tokens: frozenset[str]) -> str:
    return _h("|".join(sorted(tokens)))


_ERROR_HEAD = lazyre.compile(r"(\b[A-Za-z_][\w.]{0,100}?(Error|Exception)\b|FAILED|failed|error)[^\n]{0,160}")


def error_head(text: str) -> str:
    """The error's first line, for a person to read (mask it before showing it)."""
    clean = scrub(text[:20_000])
    m = _ERROR_HEAD.search(clean)
    return (m.group(0) if m else clean[:160]).strip()


def result_fp(text: str, is_error: bool = False) -> str:
    clean = scrub(text)
    if is_error:
        # keep the error type and its first line; drop the noisy rest (stack frames, timings)
        m = _ERROR_HEAD.search(clean)
        clean = m.group(0) if m else clean[:200]
    return _h(clean)


def simhash(text: str, bits: int = 64) -> int:
    tokens = re.findall(r"\w+", text[:40_000].lower())[:4000]  # a long reply's opening is enough to compare
    if not tokens:
        return 0
    shingles = [" ".join(tokens[i:i + 3]) for i in range(max(1, len(tokens) - 2))]
    v = [0] * bits
    for s in shingles:
        h = int(hashlib.md5(s.encode()).hexdigest()[:16], 16)
        for i in range(bits):
            v[i] += 1 if (h >> i) & 1 else -1
    out = 0
    for i in range(bits):
        if v[i] > 0:
            out |= 1 << i
    return out


def hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


def similar(a: int, b: int, max_bits: int = 8) -> bool:
    return hamming(a, b) <= max_bits


_TEST_COUNTS = [
    (lazyre.compile(r"(?<!\d)(\d{1,9})\s{1,5}failed", re.I), "failed"),
    (lazyre.compile(r"(?<!\d)(\d{1,9})\s{1,5}passed", re.I), "passed"),
    (lazyre.compile(r"(?<!\d)(\d{1,9})\s{1,5}errors?\b", re.I), "errors"),
    (lazyre.compile(r"Tests?:\s{1,5}(\d{1,9})\s{1,5}failed", re.I), "failed"),
    (lazyre.compile(r"exit (?:code|status)[:\s]{1,5}(\d{1,9})", re.I), "exit"),
]
_SUMMARY_TAIL = 100_000  # test runners print their counts at the end


def verification_signature(text: str) -> dict[str, int] | None:
    sig: dict[str, int] = {}
    text = text[-_SUMMARY_TAIL:]
    for rx, key in _TEST_COUNTS:
        m = rx.search(text)
        if m:
            sig[key] = int(m.group(1))
    return sig or None


def verification_improved(prev: dict[str, int] | None, cur: dict[str, int] | None) -> bool:
    if not prev or not cur:
        return False
    pf = prev.get("failed", 0) + prev.get("errors", 0)
    cf = cur.get("failed", 0) + cur.get("errors", 0)
    if cf < pf:
        return True
    if cur.get("passed", 0) > prev.get("passed", 0) and cf <= pf:
        return True
    return prev.get("exit", 0) != 0 and cur.get("exit", 1) == 0


_MUTATING_NAME = lazyre.compile(r"(write|edit|create|update|delete|remove|insert|patch|move|rename|apply|commit|push|send|post|put|upload|deploy|execute_sql|replace)", re.I)
_MUTATING_CMD = lazyre.compile(r"(>|>>|\bsed -i\b|\bmv\b|\bcp\b|\brm\b|\bgit (commit|push|merge|rebase|apply)\b|\bnpm (i|install)\b|\bpip install\b|\btouch\b|\bmkdir\b|\bcat <<)")
_WAIT = lazyre.compile(r"(^|_)(sleep|wait|poll|status|get_status|check_status|bashoutput|tail)($|_)", re.I)
_WAIT_CMD = lazyre.compile(r"^\s*(sleep\b|watch\b|while .*sleep)")
_VERIFY = lazyre.compile(r"\b(pytest|py\.test|unittest|npm (run )?test|yarn test|pnpm test|bun test|deno test|go test|go build|go vet|"
                     r"cargo (test|build|check|clippy)|make( test| check| build)?|jest|vitest|mvn (test|verify)|"
                     r"gradlew? (test|build|check)|tsc\b|eslint|ruff|mypy|pyright|npm run (build|lint|typecheck)|"
                     r"dotnet (test|build)|rspec|phpunit|swift (test|build)|manage\.py test|playwright test|node --test|"
                     r"tox|nox|ctest|bazel test)\b")
# Writes that change source code (a commit, install or mkdir is not an edit that needs re-testing)
_EDIT_NAME = lazyre.compile(r"(^|_)(write|edit|multiedit|create_file|str_replace\w*|replace|patch|apply_patch|insert)($|_)", re.I)
_EDIT_CMD = lazyre.compile(r"(\bsed -i\b|\bcat <<|\btee\b|\bapply_patch\b|\bpatch -p|>\s*[\w./-]+\.(py|js|ts|tsx|jsx|go|rs|java|kt|rb|php|cs|c|cc|cpp|h|swift|sql)\b)")


_SHELL_ARGV = ("bash", "sh", "zsh", "dash", "pwsh", "powershell", "cmd")


def command_of(name: str, args: Any) -> str:
    if isinstance(args, str):
        try:
            args = parse_args(args)
        except ValueError:
            return args
    if isinstance(args, dict):
        # `chars` is what Codex CLI's write_stdin types into a shell it opened with exec_command
        for key in ("command", "cmd", "script", "code", "sql", "query", "input", "CommandLine", "commandLine", "chars"):
            if isinstance(args.get(key), str):
                return args[key]
        # argv-style tools (exec, subprocess, container runners): ["rm", "-rf", "/"] is the command rm -rf /
        for key in ("command", "cmd", "argv", "args"):
            value = args.get(key)
            if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
                # ["bash", "-lc", "cd app && ./x.sh"] (Codex CLI's shell tool) runs its last item as a script
                if len(value) == 3 and value[0].rsplit("/", 1)[-1].lower().removesuffix(".exe") in _SHELL_ARGV \
                        and value[1].lower() in ("-c", "-lc", "-ic", "-command", "/c"):
                    return value[2]
                return " ".join(value)
        if isinstance(args.get("action"), dict) and "command" in args["action"]:  # OpenAI's local_shell
            return command_of(name, args["action"])
        value = args.get("commands")  # several commands, one after another (OpenAI's shell tool, LangChain's)
        if isinstance(value, str):
            return value
        if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
            return "\n".join(value)
    return ""


def is_mutating(name: str, args: Any) -> bool:
    if _MUTATING_NAME.search(name or ""):
        return True
    cmd = command_of(name, args)
    return bool(cmd and _MUTATING_CMD.search(cmd) and not _VERIFY.search(cmd))


def is_code_edit(name: str, args: Any) -> bool:
    if _EDIT_NAME.search(name or ""):
        return True
    cmd = command_of(name, args)
    return bool(cmd and _EDIT_CMD.search(cmd[:4000]))


def is_wait(name: str, args: Any) -> bool:
    if _WAIT.search(name or ""):
        return True
    cmd = command_of(name, args)
    return bool(cmd and _WAIT_CMD.search(cmd))


def is_verify(name: str, args: Any) -> bool:
    if re.search(r"(^|_)(test|tests|build|lint|check)($|_)", name or "", re.I):
        return True
    cmd = command_of(name, args)
    return bool(cmd and _VERIFY.search(cmd))


_TEST_RUN = lazyre.compile(r"\b(pytest|py\.test|unittest|npm (run )?test|yarn test|pnpm test|bun test|deno test|go test|"
                       r"cargo test|make (test|check)|jest|vitest|mvn (test|verify)|gradlew? (test|check)|dotnet test|"
                       r"rspec|phpunit|swift test|manage\.py test|playwright test|node --test|tox|nox|ctest|bazel test)\b")


def verify_kind(name: str, args: Any) -> str:
    """"test" for a test run, "check" for a build, lint or type check (AUD-16: a passing lint after failing tests must
    not make the tests look passed)."""
    cmd = command_of(name, args)
    if (cmd and _TEST_RUN.search(cmd)) or re.search(r"(^|_)(test|tests)($|_)", name or "", re.I):
        return "test"
    return "check"


def state_fp(name: str, args: Any) -> str:
    """Target + new content: returning to an earlier hash means the agent is flip-flopping."""
    return action_fp("state:" + (name or ""), args)
