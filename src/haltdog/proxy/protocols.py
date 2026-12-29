"""Read just enough of each wire format to meter it and guard it.

Supported:
- Anthropic Messages API (``/v1/messages``), JSON and SSE
- OpenAI Chat Completions (``/v1/chat/completions``), JSON and SSE; also DeepSeek, Ollama,
  OpenRouter, Gemini's OpenAI-compatible endpoint and anything else that speaks it
- OpenAI Responses API (``/v1/responses``), JSON and SSE (usage + function calls)
- Gemini native (``:generateContent`` and ``:streamGenerateContent?alt=sse``)
- Ollama native (``/api/chat`` and ``/api/generate``), JSON and NDJSON streams
- Amazon Bedrock's runtime (``/model/{model}/converse`` and ``/invoke`` with Claude, and their streams): see bedrock.py

Reasoning text (DeepSeek ``reasoning_content``, Ollama ``thinking``, ``<think>`` blocks) counts as
the model being alive, but never as its answer: a model that thinks the same thoughts twice is not
looping, so it must not feed the repeat detectors.

Nothing here changes a byte of what is forwarded.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from . import bedrock

log = logging.getLogger("haltdog")


def sha(text: str, n: int = 16) -> str:
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:n]


@dataclass
class ToolCall:
    name: str
    args: str  # JSON text (as sent by the model)
    id: str | None = None

    def __post_init__(self) -> None:
        # A provider (or a proxy in front of one) can send odd shapes; the guards downstream expect text.
        if not isinstance(self.name, str):
            self.name = "" if self.name is None else json.dumps(self.name, sort_keys=True, default=str)
        if not isinstance(self.args, str):
            self.args = "" if self.args is None else json.dumps(self.args, sort_keys=True, default=str)
        if self.id is not None and not isinstance(self.id, str):
            self.id = json.dumps(self.id, default=str)

    def args_obj(self) -> Any:
        try:
            return json.loads(self.args) if self.args else {}
        except (ValueError, TypeError, RecursionError):
            return self.args


@dataclass
class ToolResult:
    text: str
    is_error: bool = False
    tool_use_id: str | None = None
    name: str | None = None


@dataclass
class RequestInfo:
    protocol: str
    kind: str  # chat | responses | gemini | other
    model: str | None = None
    stream: bool = False
    n_messages: int = 0
    system_text: str = ""
    first_user_text: str = ""
    new_user_text: str = ""
    tool_results: list[ToolResult] = field(default_factory=list)
    tools_available: int = 0
    body_hash: str = ""
    prefix_hash: str = ""
    new_chars: int = 0
    total_chars: int = 0
    end_user: str = ""  # who the agent is talking to, when the request says (metadata.user_id, user, ...)
    # the same, only from fields that name a person (not prompt_cache_key, which an app may set once for everyone):
    # what a per-customer budget counts by
    customer: str = ""
    max_output: int = 0  # the most output tokens the call asked for (max_tokens and the like), 0 when it did not say
    input_tokens_guess: int = 0  # about how many tokens the request is (see token_guess)
    cache_1h: bool = False  # asks Anthropic to keep a cache for an hour: its writes cost twice the input price
    tier: str = ""  # how fast it asks to be served, when it says (Claude Code's /fast, OpenAI's service_tier)
    geo: str = ""  # Anthropic's inference_geo: "us" costs a tenth more
    helper: str = ""  # which of a task's subagents sent it (Claude Code names them); "" for the main conversation
    frames: bool = False  # the answer comes as Amazon's binary event stream (bedrock.py)
    at_a_desk: bool = False  # from a coding agent its owner types to, so a new message means that they are there

    @property
    def conversation_key(self) -> str:
        # The end user keeps two customers apart who open with the same words to the same support bot;
        # otherwise their identical, correct answers would look like one agent repeating itself.
        return sha(f"{self.protocol}|{self.system_text[:2000]}|{self.first_user_text[:2000]}|{self.end_user}", 20)


def _text_of(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for block in content:
            if isinstance(block, str):
                out.append(block)
            elif isinstance(block, dict):
                if "text" in block and isinstance(block["text"], str):
                    out.append(block["text"])
                elif block.get("type") == "tool_result":
                    out.append(_text_of(block.get("content")))
        return "\n".join(out)
    if isinstance(content, dict):
        return _text_of(content.get("text") or content.get("content"))
    if isinstance(content, (int, float)) and not isinstance(content, bool):
        return str(content)  # a number is still text the model reads (an ID sent as a JSON number)
    return ""


def _dicts(value: Any) -> list[dict[str, Any]]:
    """The dict items of a list; anything else is no items. Bodies come from agents and may be malformed."""
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _count(value: Any) -> int:
    return len(value) if isinstance(value, list) else 0


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


# Tool call items of the Responses API: functions, custom (freeform) tools such as Codex CLI's apply_patch, and
# the built-in shell and apply_patch tools. A guard that only knew function_call never saw `shell_call` commands.
RESPONSES_CALLS = ("function_call", "custom_tool_call", "shell_call", "local_shell_call", "apply_patch_call")
_RESPONSES_OUTPUTS = tuple(t + "_output" for t in RESPONSES_CALLS)


def responses_call(item: dict[str, Any]) -> ToolCall | None:
    """The ToolCall of a Responses API output item, or None when the item is not a tool call."""
    t = item.get("type")
    if t not in RESPONSES_CALLS:
        return None
    cid = _str(item.get("call_id")) or _str(item.get("id"))
    if t == "function_call":
        return ToolCall(name=item.get("name", ""), args=item.get("arguments", ""), id=item.get("call_id"))
    if t == "custom_tool_call":
        raw = item.get("input")
        return ToolCall(name=item.get("name", ""), args=raw if isinstance(raw, str) else json.dumps(raw, default=str),
                        id=cid)
    action = _dict(item.get("action"))
    if t == "shell_call":  # {"action": {"commands": ["ls -la", ...], "timeout_ms": ...}}
        return ToolCall(name="shell", args=json.dumps({"commands": action.get("commands")}, default=str), id=cid)
    if t == "local_shell_call":  # {"action": {"type": "exec", "command": ["bash", "-lc", "..."]}}
        return ToolCall(name="local_shell", args=json.dumps({"command": action.get("command")}, default=str), id=cid)
    return ToolCall(name="apply_patch", args=json.dumps(_dict(item.get("operation")), default=str), id=cid)


def _chat_call(tc: dict[str, Any]) -> tuple[str, Any]:
    """(name, arguments) of a Chat Completions tool call: a function, or a custom (freeform) tool's text input."""
    fn = _dict(tc.get("function"))
    if not fn and isinstance(tc.get("custom"), dict):
        return tc["custom"].get("name", ""), tc["custom"].get("input", "")
    return fn.get("name", ""), fn.get("arguments", "")


_OLLAMA_NATIVE = ("api/chat", "api/generate")
_THINK_RE = re.compile(r"<think>.*?(?:</think>|\Z)", re.S)


def _ollama_native(path: str) -> str | None:
    p = path.lower().lstrip("/").rstrip("/")
    for name in _OLLAMA_NATIVE:
        if p == name:
            return name.split("/")[1]
    return None


def detect_kind(protocol: str, path: str, body: bytes = b"") -> str:
    if (aws := bedrock.call(path)) is not None:
        return "other" if _aws_protocol(aws, body) is None else "chat"
    p = re.sub(r"/{2,}", "/", path.lower())
    if protocol == "ollama":
        return "generate" if _ollama_native(path) == "generate" else "chat"
    if protocol == "gemini" and "/openai/" not in p:
        return "gemini" if (":generatecontent" in p or ":streamgeneratecontent" in p) else "other"
    if p.rstrip("/").endswith("/responses") or p.rstrip("/") == "responses":
        return "responses"
    if p.rstrip("/").endswith("messages") or "chat/completions" in p or _CLOUD_CLAUDE.search(p):
        return "chat"
    return "other"


_SAYS_ANTHROPIC = re.compile(r"(?:^|/)v\d\w*/messages$|^messages$")  # not OpenAI's /v1/threads/{id}/messages
_SAYS_OPENAI = re.compile(r"(?:^|/)(?:chat/completions|responses)$")
# Claude at Google (Vertex AI): the body and the answer are Claude's own, the model is in the path
_CLOUD_CLAUDE = re.compile(r"/publishers/anthropic/models/(?!count-tokens)([^/:]+):(?:stream)?rawpredict$", re.I)


def at_google(path: str) -> bool:
    return _CLOUD_CLAUDE.search("/" + path.strip("/")) is not None


def _aws_protocol(aws: tuple[str, str], body: bytes) -> str | None:
    """What a call to Bedrock speaks: ``converse`` a form of its own, ``invoke`` that of the model's maker. Only
    Claude's is read there (None for the others)."""
    model, op = aws
    if op.startswith("converse"):
        return "bedrock"
    return "anthropic" if bedrock.is_claude(model, body) else None


def not_read(path: str, body: bytes = b"") -> bool:
    """A call that can bring back a tool call Haltdog does not see: ``invoke`` with another maker's model and tools."""
    aws = bedrock.call(path)
    return aws is not None and _aws_protocol(aws, body) is None and b'"tool' in body


def effective_protocol(protocol: str, path: str, body: bytes = b"") -> str:
    """What this call speaks. Many providers answer in more than one protocol at one address (DeepSeek, Ollama and most
    gateways also take Claude's, Anthropic and Gemini also OpenAI's), so the path decides where it says it: read as the
    wrong one, a dangerous tool call in the answer would not be seen."""
    if (aws := bedrock.call(path)) is not None:
        return _aws_protocol(aws, body) or protocol
    p = re.sub(r"/{2,}", "/", path.lower()).strip("/")
    if _SAYS_OPENAI.search(p) or protocol == "gemini" and "/openai/" in path.lower():
        return "openai"
    if _SAYS_ANTHROPIC.search(p) or _CLOUD_CLAUDE.search("/" + p):
        return "anthropic"
    if ":generatecontent" in p or ":streamgeneratecontent" in p:
        return "gemini"
    if _ollama_native(path):
        return "ollama"  # Ollama's own API, not its OpenAI-compatible /v1
    return protocol


def _chat_messages(info: RequestInfo, msgs: list[Any]) -> None:
    """OpenAI-style ``messages`` (also Ollama's /api/chat, whose tool results carry ``tool_name``)."""
    msgs = _dicts(msgs)
    info.n_messages = len(msgs)
    names = {}
    for m in msgs:
        if m.get("role") in ("system", "developer"):
            info.system_text += _text_of(m.get("content"))
        if m.get("role") == "assistant":
            for tc in _dicts(m.get("tool_calls")):
                names[_str(tc.get("id"))] = _str(_dict(tc.get("function")).get("name"))
    for m in msgs:
        if m.get("role") == "user":
            info.first_user_text = _text_of(m.get("content"))
            break
    for m in reversed(msgs):
        role = m.get("role")
        if role == "tool":
            text = _text_of(m.get("content"))
            call_id = _str(m.get("tool_call_id"))
            info.tool_results.insert(0, ToolResult(text=text, tool_use_id=call_id,
                                                   name=(_str(m.get("tool_name")) or _str(m.get("name"))
                                                         or names.get(call_id)),
                                                   is_error=looks_like_error(text)))
        elif role == "user":
            if not info.tool_results:
                info.new_user_text = _text_of(m.get("content"))
            break
        elif role not in _NOTES:
            break
    msgs = _without_notes(msgs)
    prefix = json.dumps(msgs[:-1], sort_keys=True, default=str) if msgs else ""
    info.prefix_hash = sha(prefix)
    info.new_chars = len(json.dumps(msgs[-1], default=str)) if msgs else 0


_NOTES = ("system", "developer")


def _without_notes(messages: list[Any]) -> list[Any]:
    """The conversation up to its newest message from a person or a tool. An agent may add notes of its own after that
    one: Claude Code does, as messages with the role "system", so what was typed or read is not always the last."""
    n = len(messages)
    while n and _dict(messages[n - 1]).get("role") in _NOTES:
        n -= 1
    return messages[:n] if n else messages


def _end_user(data: dict[str, Any], person_only: bool = False) -> str:
    md = data.get("metadata")
    for v in ((md.get("user_id") if isinstance(md, dict) else None), data.get("user"),
              data.get("safety_identifier"), None if person_only else data.get("prompt_cache_key")):
        if isinstance(v, str) and v.strip():
            return v.strip()[:200]
    return ""


_CACHE_1H = re.compile(rb'"ttl"\s*:\s*"1h"')


def token_guess(body: bytes) -> int:
    """About how many tokens a request is, before the provider says: a token is about four letters of English,
    but about one character of Chinese, Japanese or Korean, which UTF-8 writes in three bytes. Counted by bytes
    alone, a Chinese prompt looked about four times cheaper than it is (AUD-13)."""
    if not body:
        return 0
    if body.isascii():
        return len(body) // 4
    text = body.decode("utf-8", "replace")
    plain = len(text.encode("ascii", "ignore"))
    return plain // 4 + (len(text) - plain)


def parse_request(protocol: str, path: str, query: str, body: bytes) -> RequestInfo:
    protocol = effective_protocol(protocol, path, body)
    kind = detect_kind(protocol, path, body)
    info = RequestInfo(protocol=protocol, kind=kind, body_hash=sha(body.decode("utf-8", "ignore"), 24))
    info.total_chars = len(body)
    info.input_tokens_guess = token_guess(body)
    aws = bedrock.call(path) if kind == "chat" else None
    info.frames = aws is not None and aws[1].endswith("-stream")
    info.cache_1h = protocol in ("anthropic", "bedrock") and _CACHE_1H.search(body[:20_000_000]) is not None
    try:
        data = json.loads(body) if body else {}
    except RecursionError:  # nested deeper than Python parses: the gate still runs, and X09 reads every string
        from ..rules.fingerprints import json_strings

        info.new_user_text = "\n".join(json_strings(body.decode("utf-8", "replace")))
        info.stream = b'"stream":true' in body[:10_000_000].replace(b" ", b"")
        return info
    except ValueError:
        return info
    if not isinstance(data, dict):
        return info
    if aws is not None:
        name = bedrock.model_name(aws[0])
        data = bedrock.request_as_claude(data, name, info.frames) if protocol == "bedrock" else {
            **data, "model": name, "stream": info.frames}
    info.end_user = _end_user(data)
    info.customer = _end_user(data, person_only=True)
    info.max_output = _max_output(data)
    info.tier = _str(data.get("speed") if protocol == "anthropic" else data.get("service_tier")) or ""
    info.geo = (_str(data.get("inference_geo")) or "") if protocol == "anthropic" else ""
    try:
        _parse_body(info, "anthropic" if protocol == "bedrock" else protocol, kind, path, data)
    except Exception:  # noqa: BLE001 - keep what was read; the gate still runs on it
        log.debug("could not read all of a %s request", protocol, exc_info=True)
    if b"\\ud" in body or b"\\uD" in body:
        _no_lone_surrogates(info)
    return info


def _max_output(data: dict[str, Any]) -> int:
    gen = data.get("generationConfig") if isinstance(data.get("generationConfig"), dict) else {}
    opts = data.get("options") if isinstance(data.get("options"), dict) else {}
    for v in (data.get("max_tokens"), data.get("max_output_tokens"), data.get("max_completion_tokens"),
              gen.get("maxOutputTokens"), opts.get("num_predict")):
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            return v
    return 0


def _fix(text: str | None) -> str | None:
    if not text:
        return text
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8")


def _no_lone_surrogates(info: RequestInfo) -> None:
    """JSON can escape half of an emoji ("\\ud83d" alone). Python keeps it, but no database or UTF-8 file can,
    so the call would not be recorded. Replace such halves with "?" in what Haltdog keeps (never in what it sends)."""
    for name in ("model", "system_text", "first_user_text", "new_user_text", "end_user", "customer"):
        setattr(info, name, _fix(getattr(info, name)))
    for r in info.tool_results:
        r.text, r.name, r.tool_use_id = _fix(r.text) or "", _fix(r.name), _fix(r.tool_use_id)


def _parse_body(info: RequestInfo, protocol: str, kind: str, path: str, data: dict[str, Any]) -> None:
    if protocol == "anthropic":
        info.model = _str(data.get("model"))
        info.stream = bool(data.get("stream"))
        if not info.model and (at := _CLOUD_CLAUDE.search("/" + path.strip("/"))):  # `claude-opus-5-6@20261001`
            info.model = re.sub(r"@[\w-]+$", "", at[1])
            info.stream = info.stream or ":streamrawpredict" in path.lower()
        info.system_text = _text_of(data.get("system"))
        info.tools_available = _count(data.get("tools"))
        msgs = _dicts(data.get("messages"))
        info.n_messages = len(msgs)
        names = {}
        for m in msgs:
            if m.get("role") == "assistant" and isinstance(m.get("content"), list):
                for b in m["content"]:
                    if isinstance(b, dict) and b.get("type") == "tool_use":
                        names[_str(b.get("id"))] = _str(b.get("name"))
        for m in msgs:
            if m.get("role") == "user":
                info.first_user_text = _text_of(m.get("content"))
                break
        msgs = _without_notes(msgs)
        if msgs and msgs[-1].get("role") == "user":
            for m in reversed(msgs[:-1]):  # results sent on their own, before what the person typed meanwhile
                if m.get("role") not in ("user", *_NOTES):
                    break
                info.tool_results[:0] = [
                    ToolResult(text=_text_of(b.get("content")), is_error=b.get("is_error") is True,
                               tool_use_id=_str(b.get("tool_use_id")), name=names.get(_str(b.get("tool_use_id"))))
                    for b in _dicts(m.get("content")) if b.get("type") == "tool_result"]
            content = msgs[-1].get("content")
            if isinstance(content, list):
                for b in content:
                    if isinstance(b, dict) and b.get("type") == "tool_result":
                        use_id = _str(b.get("tool_use_id"))
                        info.tool_results.append(ToolResult(
                            text=_text_of(b.get("content")), is_error=b.get("is_error") is True,
                            tool_use_id=use_id, name=names.get(use_id),
                        ))
                    elif isinstance(b, dict) and b.get("type") == "text":
                        info.new_user_text += _text_of(b.get("text"))
                    elif isinstance(b, str):
                        info.new_user_text += b
            else:
                info.new_user_text = _text_of(content)
        prefix = json.dumps(msgs[:-1], sort_keys=True, default=str) if msgs else ""
        info.prefix_hash = sha(info.system_text + prefix)
        info.new_chars = len(json.dumps(msgs[-1], default=str)) if msgs else 0

    elif protocol == "openai" and kind == "responses":
        info.model = _str(data.get("model"))
        info.stream = bool(data.get("stream"))
        info.system_text = _text_of(data.get("instructions"))
        info.tools_available = _count(data.get("tools"))
        items = data.get("input")
        if isinstance(items, str):
            info.first_user_text = info.new_user_text = items
            info.n_messages = 1
        elif isinstance(items, list):
            info.n_messages = len(items)
            names = {}
            for it in items:
                call = responses_call(it) if isinstance(it, dict) else None
                if call:
                    names[call.id] = call.name
            for it in items:
                if isinstance(it, dict) and it.get("role") == "user":
                    info.first_user_text = _text_of(it.get("content"))
                    break
            for it in reversed(items):
                if not isinstance(it, dict):
                    break
                if it.get("type") in _RESPONSES_OUTPUTS:
                    out = it.get("output")
                    call_id = _str(it.get("call_id"))
                    text = json.dumps(out, sort_keys=True, default=str) if it.get("type") == "shell_call_output" \
                        else _text_of(out)  # shell output is [{stdout, stderr, outcome}]
                    info.tool_results.insert(0, ToolResult(text=text, tool_use_id=call_id, name=names.get(call_id)))
                elif it.get("role") == "user":
                    info.new_user_text = _text_of(it.get("content"))
                    break
                elif it.get("role") not in _NOTES:
                    break
            items = _without_notes(items)
            prefix = json.dumps(items[:-1], sort_keys=True, default=str)
            info.prefix_hash = sha(info.system_text + prefix)
            info.new_chars = len(json.dumps(items[-1], default=str)) if items else 0

    elif protocol == "openai":
        info.model = _str(data.get("model"))
        info.stream = bool(data.get("stream"))
        info.tools_available = _count(data.get("tools")) or _count(data.get("functions"))
        _chat_messages(info, data.get("messages"))

    elif protocol == "ollama":
        info.model = _str(data.get("model"))
        info.stream = data.get("stream", True) is not False  # Ollama streams unless told not to
        info.tools_available = _count(data.get("tools"))
        if kind == "generate":
            info.system_text = _text_of(data.get("system"))
            info.first_user_text = info.new_user_text = _text_of(data.get("prompt"))
            info.n_messages = 1
            info.prefix_hash = sha(info.system_text)
            info.new_chars = len(info.new_user_text)
        else:
            _chat_messages(info, data.get("messages"))

    elif protocol == "gemini":
        m = re.search(r"models/([^:/]+)", path)
        info.model = m.group(1) if m else _str(data.get("model"))
        info.stream = ":streamgeneratecontent" in path.lower()
        system = _dict(data.get("systemInstruction") or data.get("system_instruction"))
        info.system_text = _text_of(system.get("parts"))
        info.tools_available = sum(_count(t.get("functionDeclarations") or t.get("function_declarations"))
                                   for t in _dicts(data.get("tools")))
        contents = _dicts(data.get("contents"))
        info.n_messages = len(contents)
        for c in contents:
            if c.get("role", "user") == "user":
                info.first_user_text = _text_of(c.get("parts"))
                break
        if contents and contents[-1].get("role", "user") == "user":
            for part in _dicts(contents[-1].get("parts")):
                if isinstance(part.get("functionResponse"), dict):
                    fr = part["functionResponse"]
                    text = json.dumps(fr.get("response"), sort_keys=True, default=str)
                    info.tool_results.append(ToolResult(text=text, name=_str(fr.get("name")),
                                                        is_error=looks_like_error(text)))
                elif "text" in part:
                    info.new_user_text += _text_of(part["text"])
        prefix = json.dumps(contents[:-1], sort_keys=True, default=str) if contents else ""
        info.prefix_hash = sha(info.system_text + prefix)
        info.new_chars = len(json.dumps(contents[-1], default=str)) if contents else 0


_ERROR_RE = re.compile(
    r"(Traceback \(most recent call last\)|\bError:|\bERROR\b|\bFAILED\b|\bfailed\b|exit code [1-9]|"
    r"command not found|No such file or directory|Permission denied|\bException\b)"
)


_FAIL_CODES = ("errcode", "err_code", "error_code", "errno", "retcode", "ret_code")  # any value but 0 is a failure
_NEG_CODES = ("code", "ret", "rettype", "ret_type", "status", "status_code", "result_code", "resultcode")  # < 0 fails
_FAIL_WORDS = {"error", "fail", "failed", "failure", "errored",
               # D4B2-P1-03: an order the broker turned down, said in the order's own status
               "rejected", "declined", "denied"}
_STATUS_KEYS = ("status", "order_status", "orderstatus", "state", "order_state")
# a positive business code (OKX "51008", Alpaca 40310000, Tiger 1010) counts when its message says what failed
_FAIL_MSG = re.compile(r"(?i)insufficient|not enough|reject|denied|declin|invalid|exceed|forbidden|unauthori[sz]ed|"
                       r"not allowed|not permitted|failed|failure|error|margin call|halted|suspended|"
                       r"餘額不足|余额不足|保證金不足|保证金不足|拒絕|拒绝|失敗|失败|錯誤|错误")
_MSG_KEYS = ("msg", "message", "ret_msg", "retmsg", "error_msg", "errmsg", "smsg", "s_msg", "reason", "reject_reason")
_OK_CODES = {0, 200, 201, 202, 204}


def _int_of(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and re.fullmatch(r"-?\d{1,9}", v.strip()):
        return int(v)
    return None


def json_error(text: str) -> bool:
    """A JSON answer that reports a failure in its own fields (D3B-P1-05): {"success": false}, {"errcode": 40001},
    {"code": -1, "msg": "..."}, {"status": "error"}, {"error": {...}} or GraphQL's {"errors": [...]}."""
    s = text.lstrip()[:4000]
    if not s.startswith("{"):
        return False
    try:
        data = json.loads(text) if len(text) <= 50_000 else None  # a big answer is data, not a status
    except (ValueError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    low = {str(k).lower(): v for k, v in data.items()}
    if low.get("success") is False or low.get("ok") is False:
        return True
    err = low.get("error")
    if err not in (None, False, "", 0, {}, []) and not (isinstance(err, str) and err.lower() in ("none", "null")):
        return True
    if isinstance(low.get("errors"), list) and low["errors"]:
        return True
    for k in _FAIL_CODES:
        n = _int_of(low.get(k))
        if n is not None and n != 0:
            return True
    for k in _NEG_CODES:
        v = low.get(k)
        n = _int_of(v)
        if n is not None and n < 0:
            return True
    return _business_error(low) or any(_business_error({str(k).lower(): v for k, v in d.items()})
                                       for d in _inner(low.get("data")) + _inner(low.get("result")))


def _inner(value: Any) -> list[dict[str, Any]]:
    """The order a broker answers with: {"data": {...}} or {"data": [{...}]} (first few)."""
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [v for v in value[:5] if isinstance(v, dict)]
    return []


def _business_error(low: dict[str, Any]) -> bool:
    """D4B2-P1-03: a broker that answers HTTP 200 and says no in the body: an order status of rejected, or a
    code other than 0 or 2xx whose message says what failed (OKX sCode 51008 "Insufficient balance")."""
    for k in _STATUS_KEYS:
        v = low.get(k)
        if isinstance(v, str) and v.strip().lower() in _FAIL_WORDS:
            return True
    msg = " ".join(str(low[k]) for k in _MSG_KEYS if isinstance(low.get(k), str))[:500]
    if msg and _FAIL_MSG.search(msg):
        for k in ("code", "scode", "s_code", "ret", "status_code", "result_code", *_FAIL_CODES):
            n = _int_of(low.get(k))
            if n is not None and n not in _OK_CODES:
                return True
    return False


def looks_like_error(text: str) -> bool:
    return bool(_ERROR_RE.search(text[:4000])) or json_error(text)


def _tokens(value: Any) -> int:
    """A token count from a usage object: a whole number of at least 0, anything else counts as 0."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or value in (float("inf"), float("-inf")):
        return 0
    return max(0, int(value))


def _index(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


@dataclass
class Usage:
    input_tokens: int = 0  # uncached input
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cache_write_1h_tokens: int = 0  # of the cache writes, those kept long (an hour at Anthropic, 12 at OpenAI)
    searches: int = 0  # web searches the provider made itself, charged on top of the tokens
    tier: str = ""  # how the provider says it served the call ("fast", "standard", "priority", "flex", ...)
    geo: str = ""
    reported: bool = False  # True when the upstream told us (not estimated)


def _block_call(b: dict[str, Any]) -> ToolCall:
    """An Anthropic streamed tool_use: its input_json_delta pieces, or, when none came, the input that
    content_block_start carried (some Anthropic-compatible servers send it whole there; the SDK then runs that)."""
    args = b.get("json") or ""
    if not args and b.get("input"):
        try:
            args = json.dumps(b["input"], ensure_ascii=False)
        except (TypeError, ValueError):
            args = str(b["input"])
    return ToolCall(name=b.get("name") or "", args=args or "{}", id=b.get("id"))


class ResponseAccumulator:
    """Collects usage, text, tool calls and stop reason from a response, JSON or SSE."""

    def __init__(self, protocol: str, kind: str) -> None:
        self.converse = protocol == "bedrock"  # read as Claude's: bedrock.py turns its events and answers into those
        self.protocol = "anthropic" if self.converse else protocol
        self.kind = kind
        self.usage = Usage()
        self.text_parts: list[str] = []
        self.tool_calls: list[ToolCall] = []
        self.stop_reason: str | None = None
        self.model: str | None = None
        self.error: str | None = None
        self.content_started = False
        # streaming scratch
        self._blocks: dict[int, dict[str, Any]] = {}
        self.next_block = 0  # Anthropic: the index a new content block would take
        self._oa_calls: dict[int, dict[str, Any]] = {}
        self._gm_call: dict[str, Any] | None = None  # a Gemini call whose arguments are still streaming
        self._resp_items: dict[str, dict[str, Any]] = {}

    # ---------- output ----------
    @property
    def text(self) -> str:
        """The model's answer, without any ``<think>`` reasoning (DeepSeek R1, Qwen and others via Ollama)."""
        out = "".join(p for p in self.text_parts if isinstance(p, str))
        return _THINK_RE.sub("", out) if "<think>" in out else out

    def finish(self, request: RequestInfo | None = None) -> None:
        self.model = _str(self.model)
        self.stop_reason = _str(self.stop_reason)
        for idx in sorted(self._oa_calls):
            c = self._oa_calls[idx]
            self.tool_calls.append(ToolCall(name=c.get("name") or "", args=c.get("args") or "", id=c.get("id")))
        self._oa_calls.clear()
        self._gemini_partial_done()
        for idx in sorted(self._blocks):  # an Anthropic tool_use the stream never closed
            b = self._blocks[idx]
            if b.get("type") == "tool_use":
                self.tool_calls.append(_block_call(b))
        self._blocks.clear()
        if not self.usage.reported:
            # Upstream did not report usage (e.g. OpenAI stream without include_usage): estimate ~4 chars/token.
            if request is not None:
                self.usage.input_tokens = max(1, request.total_chars // 4)
            out_chars = len(self.text) + sum(len(t.args) + len(t.name) for t in self.tool_calls)
            self.usage.output_tokens = max(0, out_chars // 4)

    # ---------- JSON bodies ----------
    def on_body(self, data: Any) -> None:
        if self.protocol == "gemini" and isinstance(data, list):
            # streamGenerateContent without alt=sse answers with a JSON array of the chunks
            for chunk in _dicts(data):
                self.on_body(chunk)
            return
        if self.converse:
            data = bedrock.body_as_claude(data)
        if not isinstance(data, dict):
            return
        # "error": null is part of every OpenAI Responses object; only a real error counts
        if data.get("error") and data.get("type") in (None, "error") and not data.get("choices"):
            err = data["error"]
            self.error = (err.get("type") or err.get("status") or "error") if isinstance(err, dict) else str(err)
        if self.protocol == "anthropic":
            self.model = data.get("model")
            for b in _dicts(data.get("content")):
                if b.get("type") == "text":
                    self.text_parts.append(_text_of(b.get("text")))
                elif b.get("type") == "tool_use":
                    self.tool_calls.append(ToolCall(name=b.get("name", ""), args=json.dumps(b.get("input"), sort_keys=True),
                                                    id=b.get("id")))
            self.stop_reason = data.get("stop_reason")
            self._anthropic_usage(_dict(data.get("usage")))
        elif self.protocol == "openai" and self.kind == "responses":
            self._responses_final(data)
        elif self.protocol == "openai":
            self.model = data.get("model")
            self.usage.tier = _str(data.get("service_tier")) or ""
            for ch in _dicts(data.get("choices")):
                msg = _dict(ch.get("message"))
                if msg.get("content"):
                    self.text_parts.append(_text_of(msg.get("content")))
                for tc in _dicts(msg.get("tool_calls")):
                    name, args = _chat_call(tc)
                    self.tool_calls.append(ToolCall(name=name, args=args, id=tc.get("id")))
                if isinstance(msg.get("function_call"), dict):  # the older `functions` API: one call, no id
                    fc = msg["function_call"]
                    self.tool_calls.append(ToolCall(name=fc.get("name", ""), args=fc.get("arguments", "")))
                self.stop_reason = ch.get("finish_reason") or self.stop_reason
            self._openai_usage(data.get("usage"))
        elif self.protocol == "gemini":
            self._gemini_chunk(data)
        elif self.protocol == "ollama":
            self._ollama_chunk(data)

    # ---------- SSE events ----------
    def on_event(self, event: str | None, data: Any) -> None:
        if not isinstance(data, dict):
            return
        if self.protocol == "anthropic":
            t = data.get("type") or event
            if t == "message_start":
                msg = _dict(data.get("message"))
                self.model = msg.get("model")
                self._anthropic_usage(_dict(msg.get("usage")))
                for b in _dicts(msg.get("content")):  # empty from Anthropic; the SDK keeps what a server puts here
                    if b.get("type") == "tool_use":
                        self.tool_calls.append(_block_call({**b, "json": ""}))
            elif t == "content_block_start":
                block = _dict(data.get("content_block"))
                self.next_block = max(self.next_block, _index(data.get("index", 0)) + 1)
                self._blocks[_index(data.get("index", 0))] = {"type": block.get("type"), "name": block.get("name"),
                                                              "id": block.get("id"), "json": "",
                                                              "input": block.get("input")}
                if block.get("type") == "text" and block.get("text"):
                    self.text_parts.append(_text_of(block["text"]))
            elif t == "content_block_delta":
                self.content_started = True
                d = _dict(data.get("delta"))
                if d.get("type") == "text_delta":
                    at = _index(data.get("index", 0))
                    if at not in self._blocks:  # Converse says nothing when a text begins
                        self._blocks[at] = {"type": "text"}
                        self.next_block = max(self.next_block, at + 1)
                    self.text_parts.append(_text_of(d.get("text")))
                elif d.get("type") == "input_json_delta":
                    b = self._blocks.setdefault(_index(data.get("index", 0)), {"type": "tool_use", "json": ""})
                    b["json"] += _text_of(d.get("partial_json"))
            elif t == "content_block_stop":
                b = self._blocks.pop(_index(data.get("index", 0)), None)
                if b and b.get("type") == "tool_use":
                    self.tool_calls.append(_block_call(b))
            elif t == "message_delta":
                self.stop_reason = _dict(data.get("delta")).get("stop_reason") or self.stop_reason
                self._anthropic_usage(_dict(data.get("usage")), delta=True)
            elif t == "error":
                err = data.get("error")
                self.error = str(err.get("type", "error")) if isinstance(err, dict) else "error"
        elif self.protocol == "openai" and self.kind == "responses":
            t = data.get("type") or event or ""
            if t == "response.output_text.delta":
                self.content_started = True
                self.text_parts.append(_text_of(data.get("delta")))
            elif t == "response.output_item.done":
                call = responses_call(_dict(data.get("item")))
                if call:
                    self.content_started = True
                    self.tool_calls.append(call)
            elif t in ("response.completed", "response.incomplete", "response.failed"):
                self._responses_final(_dict(data.get("response")), text=False)
        elif self.protocol == "openai":
            if data.get("error"):
                err = data["error"]
                self.error = err.get("type", "error") if isinstance(err, dict) else str(err)
            self.model = data.get("model") or self.model
            self.usage.tier = _str(data.get("service_tier")) or self.usage.tier
            for ch in _dicts(data.get("choices")):
                d = _dict(ch.get("delta") or ch.get("message"))  # some gateways send a whole message in one event
                if d.get("reasoning_content") or d.get("reasoning"):
                    self.content_started = True  # alive and thinking; not part of the answer
                if d.get("content"):
                    self.content_started = True
                    self.text_parts.append(_text_of(d["content"]))
                calls = _dicts(d.get("tool_calls"))
                if isinstance(d.get("function_call"), dict):  # the older `functions` API streams one call
                    calls = [*calls, {"index": -1, "function": d["function_call"]}]
                for tc in calls:
                    self.content_started = True
                    slot = self._oa_calls.setdefault(_index(tc.get("index", 0)), {"name": "", "args": "", "id": None})
                    fn = _dict(tc.get("function"))
                    if not fn and isinstance(tc.get("custom"), dict):  # a custom tool: its text input
                        fn = {"name": tc["custom"].get("name"), "arguments": tc["custom"].get("input")}
                    if isinstance(tc.get("id"), str) and tc["id"]:
                        slot["id"] = tc["id"]
                    if isinstance(fn.get("name"), str):
                        slot["name"] += fn["name"]
                    if fn.get("arguments"):
                        slot["args"] += fn["arguments"] if isinstance(fn["arguments"], str) else json.dumps(
                            fn["arguments"], sort_keys=True, default=str)
                if ch.get("finish_reason"):
                    self.stop_reason = ch["finish_reason"]
            if data.get("usage"):
                self._openai_usage(data["usage"])
        elif self.protocol == "gemini":
            self._gemini_chunk(data)
        elif self.protocol == "ollama":
            self._ollama_chunk(data)

    # ---------- per protocol helpers ----------
    def _anthropic_usage(self, u: dict[str, Any], delta: bool = False) -> None:
        if not u or not isinstance(u, dict):
            return
        self.usage.reported = True
        if "input_tokens" in u and (u["input_tokens"] or not delta):
            self.usage.input_tokens = _tokens(u.get("input_tokens"))
        if "cache_read_input_tokens" in u and (u["cache_read_input_tokens"] or not delta):
            self.usage.cache_read_tokens = _tokens(u.get("cache_read_input_tokens"))
        if "cache_creation_input_tokens" in u and (u["cache_creation_input_tokens"] or not delta):
            self.usage.cache_write_tokens = _tokens(u.get("cache_creation_input_tokens"))
        split = u.get("cache_creation")
        if isinstance(split, dict) and (split.get("ephemeral_1h_input_tokens") or not delta):
            # D4B1-P2-01: a 1-hour cache write costs twice the input price, not the 5-minute 1.25 times
            self.usage.cache_write_1h_tokens = min(_tokens(split.get("ephemeral_1h_input_tokens")),
                                                   self.usage.cache_write_tokens)
        if "output_tokens" in u:
            self.usage.output_tokens = _tokens(u.get("output_tokens"))
        self.usage.searches = _tokens(_dict(u.get("server_tool_use")).get("web_search_requests")) or self.usage.searches
        self.usage.tier = _str(u.get("speed")) or self.usage.tier
        self.usage.geo = _str(u.get("inference_geo")) or self.usage.geo

    def _openai_usage(self, u: dict[str, Any] | None) -> None:
        if not u or not isinstance(u, dict):
            return
        self.usage.reported = True
        prompt = _tokens(u.get("prompt_tokens") or u.get("input_tokens"))
        details = _dict(u.get("prompt_tokens_details") or u.get("input_tokens_details"))
        cached = _tokens(details.get("cached_tokens") or u.get("prompt_cache_hit_tokens"))
        written = min(_tokens(details.get("cache_write_tokens")), max(0, prompt - cached))  # GPT-5.6 on: in the prompt
        self.usage.cache_read_tokens = cached
        self.usage.cache_write_tokens = written
        self.usage.cache_write_1h_tokens = min(
            _tokens(_dict(details.get("cache_write_tokens_details")).get("ttl_12h_tokens")), written)
        self.usage.input_tokens = max(0, prompt - cached - written)
        self.usage.output_tokens = _tokens(u.get("completion_tokens") or u.get("output_tokens"))

    def _responses_final(self, data: dict[str, Any], text: bool = True) -> None:
        self.model = data.get("model") or self.model
        self.stop_reason = data.get("status") or self.stop_reason
        self.usage.tier = _str(data.get("service_tier")) or self.usage.tier
        # one `web_search_call` can also open a page it found, which is not charged
        self.usage.searches = sum(1 for i in _dicts(data.get("output")) if i.get("type") == "web_search_call"
                                  and _dict(i.get("action")).get("type", "search") == "search")
        known = {c.id for c in self.tool_calls}
        for item in _dicts(data.get("output")):
            call = responses_call(item)
            if call:
                if call.id not in known:
                    self.tool_calls.append(call)
            elif item.get("type") == "message" and text:
                for c in _dicts(item.get("content")):
                    if c.get("type") in ("output_text", "text"):
                        self.text_parts.append(_text_of(c.get("text")))
        self._openai_usage(data.get("usage"))

    def _gemini_chunk(self, data: dict[str, Any]) -> None:
        if data.get("error"):
            err = data["error"]
            self.error = err.get("status", "error") if isinstance(err, dict) else str(err)
        self.model = data.get("modelVersion") or self.model
        for cand in _dicts(data.get("candidates")):
            for part in _dicts(_dict(cand.get("content")).get("parts")):
                if "text" in part and not part.get("thought"):
                    self.content_started = True
                    self.text_parts.append(_text_of(part["text"]))
                fc = part.get("functionCall") or part.get("function_call")
                if isinstance(fc, dict):
                    self.content_started = True
                    if "partialArgs" in fc or fc.get("willContinue") or self._gm_call is not None:
                        self._gemini_partial(fc)
                    else:
                        self.tool_calls.append(ToolCall(name=fc.get("name", ""), args=json.dumps(fc.get("args"), sort_keys=True)))
            if cand.get("finishReason"):
                self.stop_reason = cand["finishReason"]
                self._gemini_partial_done()
        um = data.get("usageMetadata")
        if um and isinstance(um, dict):
            self.usage.reported = True
            cached = _tokens(um.get("cachedContentTokenCount"))
            self.usage.cache_read_tokens = cached
            self.usage.input_tokens = max(0, _tokens(um.get("promptTokenCount")) - cached)
            self.usage.output_tokens = _tokens(um.get("candidatesTokenCount")) + _tokens(um.get("thoughtsTokenCount"))


    def _gemini_partial(self, fc: dict[str, Any]) -> None:
        """Gemini 3's streamed arguments (`streamFunctionCallArguments`): a call arrives as fragments
        (`partialArgs` with a `jsonPath` each, a long string split over several) and ends with a functionCall
        without `willContinue`. The call is only checked once whole."""
        call = self._gm_call
        if call is not None and fc.get("name") and call["name"] and call["args"]:
            self._gemini_partial_done()  # the next of several calls starts
            call = None
        if call is None:
            call = self._gm_call = {"name": "", "args": {}, "last": None, "more": False}
        if isinstance(fc.get("name"), str):
            call["name"] = fc["name"]
        if isinstance(fc.get("args"), dict):
            call["args"].update(fc["args"])
        for pa in _dicts(fc.get("partialArgs")):
            path = _str(pa.get("jsonPath")) or "$"
            key = path[2:] if path.startswith("$.") else path
            kind = next((k for k in ("stringValue", "numberValue", "boolValue", "nullValue") if k in pa), None)
            value = pa.get(kind) if kind else None
            if kind == "stringValue" and call["more"] and call["last"] == key and isinstance(call["args"].get(key), str):
                call["args"][key] += value if isinstance(value, str) else ""
            else:
                call["args"][key] = value
            call["last"], call["more"] = key, bool(pa.get("willContinue"))
        if not fc.get("willContinue"):
            self._gemini_partial_done()

    def _gemini_partial_done(self) -> None:
        call, self._gm_call = self._gm_call, None
        if call is not None and (call["name"] or call["args"]):
            self.tool_calls.append(ToolCall(name=call["name"], args=json.dumps(call["args"], sort_keys=True, default=str)))

    def _ollama_chunk(self, data: dict[str, Any]) -> None:
        """One Ollama /api/chat or /api/generate object (a whole JSON body or one NDJSON line)."""
        if data.get("error"):
            self.error = str(data["error"])[:200]
        self.model = data.get("model") or self.model
        msg = data.get("message") if isinstance(data.get("message"), dict) else {}
        text = msg.get("content") if self.kind == "chat" else data.get("response")
        if msg.get("thinking") or data.get("thinking"):
            self.content_started = True
        if isinstance(text, str) and text:
            self.content_started = True
            self.text_parts.append(text)
        for tc in _dicts(msg.get("tool_calls")):
            fn = _dict(tc.get("function"))
            args = fn.get("arguments")
            args_text = args if isinstance(args, str) else json.dumps(args if args is not None else {}, sort_keys=True)
            self.content_started = True
            self.tool_calls.append(ToolCall(name=fn.get("name", ""), args=args_text, id=tc.get("id")))
        if data.get("done"):
            self.stop_reason = data.get("done_reason") or "stop"
            if "prompt_eval_count" in data or "eval_count" in data:
                self.usage.reported = True
                self.usage.input_tokens = _tokens(data.get("prompt_eval_count"))
                self.usage.output_tokens = _tokens(data.get("eval_count"))


def block_payload(protocol: str, kind: str, message: str, code: str) -> dict[str, Any]:
    """Error body in the client's own format, so every SDK surfaces it as a normal API error."""
    if protocol == "anthropic":
        return {"type": "error", "error": {"type": "permission_error", "message": message}}
    if protocol == "gemini":
        return {"error": {"code": 403, "message": message, "status": "PERMISSION_DENIED"}}
    if protocol == "bedrock":
        return {"message": message}
    if protocol == "ollama":
        return {"error": message}  # Ollama clients raise ResponseError(error)
    return {"error": {"message": message, "type": "haltdog_blocked", "param": None, "code": code}}


def sse_error_event(protocol: str, kind: str, message: str, code: str) -> bytes:
    payload = json.dumps(block_payload(protocol, kind, message, code))
    if protocol == "anthropic":
        return f"event: error\ndata: {payload}\n\n".encode()
    if kind == "responses":
        return f"event: error\ndata: {json.dumps({'type': 'error', 'code': code, 'message': message})}\n\n".encode()
    return f"data: {payload}\n\n".encode()
