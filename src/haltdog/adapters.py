"""One line to put an agent framework behind Haltdog (G1).

Two things protect an agent built with a framework:

1. **Its model calls go through Haltdog's proxy.** ``base_url()`` gives the address to hand the framework's model
   client, with the agent's name and its client project in the address (``/as/<agent>/project/<project>/``), so
   no headers are needed. Budgets, loops, the kill switch and the check on every tool call the model asks for
   then work as for any agent.
2. **Its tools check each call first**, in this process, with the same rules as ``haltdog hook``, before the tool
   runs: ``guard`` (a decorator), ``guard_tools`` (a framework's tool objects, in place) or a framework's own hook
   (``langchain_callback``, ``claude_agent_hooks``).

Per framework::

    # OpenAI Agents SDK
    haltdog.adapters.openai_agents(agent="Support bot", project="acme")      # the default client for every agent
    agent = Agent(name="Support bot", tools=haltdog.adapters.guard_tools([refund, lookup]))

    # LangChain / LangGraph
    llm = ChatOpenAI(model="gpt-4.1", base_url=haltdog.adapters.base_url("openai", agent="Researcher"))
    graph.invoke(inputs, config={"callbacks": [haltdog.adapters.langchain_callback()]})

    # CrewAI
    llm = LLM(model="anthropic/claude-sonnet-4-5", base_url=haltdog.adapters.base_url("anthropic", agent="Crew"))
    Agent(role="...", llm=llm, tools=haltdog.adapters.guard_tools([search_tool, shell_tool]))

    # AutoGen (autogen-agentchat)
    client = OpenAIChatCompletionClient(model="gpt-4.1", base_url=haltdog.adapters.base_url("openai", agent="Coder"))
    AssistantAgent("coder", model_client=client, tools=haltdog.adapters.guard_tools([run_shell]))

    # Claude Agent SDK
    ClaudeAgentOptions(hooks=haltdog.adapters.claude_agent_hooks(),
                       env=haltdog.adapters.claude_agent_env(agent="Release bot"))

The Vercel AI SDK (TypeScript) has the same address helper in the npm package: ``require("haltdog/ai-sdk")``.

A refused call does not crash the agent: by default the tool returns Haltdog's reason as its result, so the model
reads why and can ask the person (``on_block="raise"`` raises ``Blocked`` instead). None of the frameworks is a
dependency; each helper imports its framework only when called. Fail-open like the hook: a call that cannot be
checked runs.
"""

from __future__ import annotations

import functools
import inspect
import json
import os
import uuid
from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import quote

from . import brand, net

DEFAULT_URL = "http://127.0.0.1:8787"
# the path each provider's SDK expects after the host (ENV_ROUTES in __main__ says the same for haltdog env)
ROUTES = {"openai": "/openai/v1", "anthropic": "/anthropic"}
_SESSION = f"sdk-{uuid.uuid4().hex[:8]}"
# what frameworks pass a tool besides its own arguments: not read as the call
_ASK_TAIL = (" It was not run, because it needs a person: ask the user to do it themselves, or to allow this tool "
             "in Haltdog.")
_NOT_ARGS = {"self", "cls", "run_manager", "callbacks", "config", "cancellation_token", "ctx", "context"}


def haltdog_url(url: str | None = None) -> str:
    """Haltdog's address: ``url``, else ``HALTDOG_URL``, else this computer's default."""
    return (url or os.environ.get(f"{brand.ENV_PREFIX}URL") or DEFAULT_URL).rstrip("/")


def _segment(text: str, what: str) -> str:
    text = str(text).replace("/", "-").replace("\\", "-").strip()  # the server reads the address already decoded
    if not text:
        raise ValueError(f"the {what} name is empty")
    return quote(text[:100], safe="")


def base_url(provider: str = "openai", *, agent: str | None = None, project: str | None = None,
             url: str | None = None) -> str:
    """The address to give a framework's model client for ``provider`` (openai, anthropic, or any provider set
    up in Haltdog, such as gemini or openrouter), naming the agent and its client project. Where this program has a
    proxy to go through, its calls to Haltdog are kept away from it (NO_PROXY): a proxy can't reach this computer."""
    path = ""
    if agent:
        path = f"/as/{_segment(agent, 'agent')}"
        if project:
            path += f"/project/{_segment(project, 'project')}"
    elif project:
        raise ValueError("name the agent too: Haltdog puts the project after the agent in the address "
                         "(or send the x-haltdog-project header from headers())")
    base = haltdog_url(url)
    no_proxy = net.no_proxy_for(base, os.environ)
    if no_proxy:
        os.environ["no_proxy" if os.environ.get("no_proxy") else "NO_PROXY"] = no_proxy
    return base + path + ROUTES.get(provider, f"/{provider.strip('/')}")


def headers(*, agent: str | None = None, project: str | None = None, task: str | None = None,
            user: str | None = None) -> dict[str, str]:
    """The same names as headers, for clients that take ``default_headers`` (a header wins over the address)."""
    pairs = {"agent": agent, "project": project, "task": task, "user": user}
    return {f"{brand.HEADER_PREFIX}{k}": str(v)[:100] for k, v in pairs.items() if v}


class Blocked(PermissionError):
    """Haltdog refused a tool call. ``decision`` is "deny", or "ask" for one that needs a person."""

    def __init__(self, decision: str, reason: str, rule_id: str = "", tool: str = "") -> None:
        super().__init__(reason)
        self.decision, self.reason, self.rule_id, self.tool = decision, reason, rule_id, tool


def _jsonable(value: Any) -> Any:
    try:
        return json.loads(json.dumps(value, default=str))
    except (TypeError, ValueError):
        return str(value)


def _as_args(value: Any) -> dict[str, Any]:
    if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
        try:
            value = json.loads(value)
        except ValueError:
            pass
    value = _jsonable(value)
    return value if isinstance(value, dict) else {"input": value}


def verdict(tool: str, args: Any = None, *, cwd: str | None = None) -> tuple[str, str, str] | None:
    """("deny" or "ask", the reason for the model, the rule) for a tool call, or None when it may run."""
    from . import hook

    event = {"hook_event_name": "PreToolUse", "tool_name": str(tool), "tool_input": _as_args(args),
             "session_id": _SESSION, "cwd": cwd or os.getcwd()}
    try:
        out = hook.decide(event, hook.guarded_patterns(), hook.allowed_domains(), source="sdk")
    except Exception:  # noqa: BLE001 - fail open, as the hook does
        return None
    spec = (out or {}).get("hookSpecificOutput") or {}
    decision = spec.get("permissionDecision")
    if decision not in ("deny", "ask"):
        return None
    reason = str(spec.get("permissionDecisionReason") or f"{brand.NAME} blocked this tool call.")
    if decision == "ask":  # a tool cannot ask the person mid-call: say so to the model
        reason = reason.replace(" " + hook._ALLOW_IF_MEANT, "") + _ASK_TAIL
    return decision, reason, hook._LAST_RULE[0]


def check(tool: str, args: Any = None, *, cwd: str | None = None, asks_block: bool = True) -> None:
    """Raise ``Blocked`` when Haltdog's guard refuses this call (or, with ``asks_block``, wants a person)."""
    found = verdict(tool, args, cwd=cwd)
    if found and (found[0] == "deny" or asks_block):
        raise Blocked(found[0], found[1], found[2], str(tool))


def _blocked_result(exc: Blocked, on_block: str) -> str:
    if on_block == "raise":
        raise exc
    return exc.reason


def guard(fn: Callable[..., Any] | None = None, *, name: str | None = None, on_block: str = "message",
          asks_block: bool = True) -> Any:
    """Decorator: check each call of a tool function (sync or async) before it runs. ``name`` is the tool's name
    as the rules see it (default: the function's name). A refused call returns the reason (``on_block="raise"``:
    raises ``Blocked``)."""
    if on_block not in ("message", "raise"):
        raise ValueError('on_block is "message" or "raise"')

    def wrap(f: Callable[..., Any]) -> Callable[..., Any]:
        tool = name or getattr(f, "__name__", "tool")
        try:
            sig: inspect.Signature | None = inspect.signature(f)
        except (TypeError, ValueError):
            sig = None

        def call_args(a: tuple, kw: dict) -> dict[str, Any]:
            if sig is not None:
                try:
                    bound = sig.bind_partial(*a, **kw)
                    return {k: v for k, v in bound.arguments.items() if k not in _NOT_ARGS}
                except TypeError:
                    pass
            return {"args": list(a), **kw}

        if inspect.iscoroutinefunction(f):
            @functools.wraps(f)
            async def run_async(*a: Any, **kw: Any) -> Any:
                try:
                    check(tool, call_args(a, kw), asks_block=asks_block)
                except Blocked as exc:
                    return _blocked_result(exc, on_block)
                return await f(*a, **kw)

            run_async.__haltdog_guarded__ = True  # type: ignore[attr-defined]
            return run_async

        @functools.wraps(f)
        def run(*a: Any, **kw: Any) -> Any:
            try:
                check(tool, call_args(a, kw), asks_block=asks_block)
            except Blocked as exc:
                return _blocked_result(exc, on_block)
            return f(*a, **kw)

        run.__haltdog_guarded__ = True  # type: ignore[attr-defined]
        return run

    return wrap(fn) if fn is not None else wrap


def _set(obj: Any, attr: str, value: Any) -> None:
    try:
        setattr(obj, attr, value)
    except (AttributeError, TypeError, ValueError):
        object.__setattr__(obj, attr, value)  # pydantic models (LangChain, CrewAI) refuse unknown attributes


def guard_tools(tools: Iterable[Any], *, on_block: str = "message", asks_block: bool = True) -> list[Any]:
    """Make each tool check its calls first, and return the list. Takes OpenAI Agents ``FunctionTool``s,
    LangChain and CrewAI tools, AutoGen tools and plain functions (wrapped with ``guard``)."""
    if on_block not in ("message", "raise"):
        raise ValueError('on_block is "message" or "raise"')
    out: list[Any] = []
    for t in tools:
        if getattr(t, "__haltdog_guarded__", False):
            out.append(t)
            continue
        tool = str(getattr(t, "name", None) or getattr(t, "__name__", None) or type(t).__name__)
        if callable(getattr(t, "on_invoke_tool", None)):  # OpenAI Agents SDK: (ctx, input_json) -> result
            invoke = t.on_invoke_tool

            async def on_invoke_tool(ctx: Any, input_json: str, _invoke: Any = invoke, _tool: str = tool) -> Any:
                try:
                    check(_tool, input_json, asks_block=asks_block)
                except Blocked as exc:
                    return _blocked_result(exc, on_block)
                result = _invoke(ctx, input_json)
                return await result if inspect.isawaitable(result) else result

            _set(t, "on_invoke_tool", on_invoke_tool)
        elif callable(getattr(t, "run_json", None)):  # AutoGen: run_json(args, cancellation_token, ...)
            run_json = t.run_json

            async def guarded_run_json(args: Mapping[str, Any], *a: Any, _run: Any = run_json, _tool: str = tool,
                                       **kw: Any) -> Any:
                try:
                    check(_tool, dict(args), asks_block=asks_block)
                except Blocked as exc:
                    return _blocked_result(exc, on_block)
                result = _run(args, *a, **kw)
                return await result if inspect.isawaitable(result) else result

            _set(t, "run_json", guarded_run_json)
        elif callable(getattr(t, "_run", None)):  # LangChain BaseTool / StructuredTool, CrewAI BaseTool
            for attr in ("_run", "_arun"):
                method = getattr(t, attr, None)
                if callable(method):
                    _set(t, attr, guard(method, name=tool, on_block=on_block, asks_block=asks_block))
        elif callable(t):
            t = guard(t, name=tool, on_block=on_block, asks_block=asks_block)
        else:
            raise TypeError(f"{type(t).__name__} is not a tool {brand.NAME} knows how to guard")
        try:
            _set(t, "__haltdog_guarded__", True)
        except Exception:  # noqa: BLE001 - a plain function already carries it
            pass
        out.append(t)
    return out


# ----------------------------------------------------------------------------------------- framework one-liners
def openai_agents(*, agent: str, project: str | None = None, url: str | None = None,
                  api_key: str | None = None) -> Any:
    """OpenAI Agents SDK: make Haltdog the default model client for every agent (``set_default_openai_client``)
    and return the client."""
    import agents  # the openai-agents package
    import openai

    client = openai.AsyncOpenAI(base_url=base_url("openai", agent=agent, project=project, url=url), api_key=api_key)
    agents.set_default_openai_client(client)
    return client


def langchain_callback(*, asks_block: bool = True) -> Any:
    """LangChain / LangGraph: a callback handler that refuses a tool call before it runs (it raises ``Blocked``,
    which stops that run). Pass it in ``config={"callbacks": [...]}`` or a tool's ``callbacks``."""
    try:
        from langchain_core.callbacks import BaseCallbackHandler
    except ImportError:  # works without LangChain too, for testing a graph's tool calls
        BaseCallbackHandler = object  # type: ignore[assignment,misc]

    class HaltdogCallback(BaseCallbackHandler):  # type: ignore[misc,valid-type]
        raise_error = True  # LangChain swallows a callback's error unless this is set
        name = brand.NAME

        def on_tool_start(self, serialized: dict[str, Any] | None, input_str: str, *, inputs: Any = None,
                          **kw: Any) -> None:
            tool = (serialized or {}).get("name") or kw.get("name") or "tool"
            check(tool, inputs if isinstance(inputs, dict) else input_str, asks_block=asks_block)

    return HaltdogCallback()


def claude_agent_env(*, agent: str | None = None, project: str | None = None, url: str | None = None) -> dict[str, str]:
    """Claude Agent SDK: ``ClaudeAgentOptions(env=...)`` that sends the agent's model calls through Haltdog."""
    return {"ANTHROPIC_BASE_URL": base_url("anthropic", agent=agent, project=project, url=url)}


async def claude_pre_tool_use(input_data: Mapping[str, Any], tool_use_id: Any = None, context: Any = None) -> dict:
    """A Claude Agent SDK PreToolUse hook: Haltdog's answer in the SDK's own format, {} to let the call run."""
    from . import hook

    event = {"hook_event_name": "PreToolUse", "tool_name": input_data.get("tool_name"),
             "tool_input": input_data.get("tool_input") if input_data.get("tool_input") is not None else {},
             "session_id": input_data.get("session_id") or _SESSION, "cwd": input_data.get("cwd") or os.getcwd(),
             "transcript_path": input_data.get("transcript_path")}
    try:
        return hook.decide(event, hook.guarded_patterns(), hook.allowed_domains(), source="sdk") or {}
    except Exception:  # noqa: BLE001 - fail open
        return {}


def claude_agent_hooks() -> dict[str, list[Any]]:
    """Claude Agent SDK: ``ClaudeAgentOptions(hooks=...)`` that checks every tool call first, as ``haltdog hook``
    does for Claude Code."""
    from claude_agent_sdk import HookMatcher

    return {"PreToolUse": [HookMatcher(matcher=None, hooks=[claude_pre_tool_use])]}
