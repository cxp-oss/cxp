"""OpenAI Agents SDK tool and handoff enforcement backed by CXP.

No OpenAI package import is required. Wrap any FunctionTool-like object
exposing ``on_invoke_tool(ctx, args)`` and any Handoff-like object exposing
``on_invoke(ctx, input)``. Every tool invocation is evaluated before the
handler runs; a denied call raises ``CxpAdapterDeniedError`` fail-closed.
Handoffs enforce strictly monotonic delegation attenuation and raise on any
scope widening before a grant is signed.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Mapping
from typing import Any, Callable

from ..wrappers import (
    CxpAdapterDeniedError,
    CxpLocalGate,
    _is_denied,
    attenuate_sub_agent_handoff,
    build_mcp_tool_call_payload,
    create_adapter_gate,
)

__all__ = [
    "protect_function_tool",
    "protect_openai_agents_handoff",
    "wrap_openai_agents_tool",
    "wrap_openai_agents_tools",
]


def _coerce_gate(gate: Any) -> CxpLocalGate:
    if isinstance(gate, CxpLocalGate):
        return gate
    if isinstance(gate, dict):
        return create_adapter_gate(gate)
    inner = getattr(gate, "gate", None)
    if isinstance(inner, CxpLocalGate):
        return inner
    if gate is None:
        raise ValueError("openai_agents adapter requires a CxpLocalGate or adapter options mapping")
    raise TypeError("Expected a CxpLocalGate or adapter options mapping")


def _split_adapter_options(
    gate: Any, aliases: dict[str, tuple[str, ...]]
) -> tuple[CxpLocalGate, dict[str, Any]]:
    if not isinstance(gate, dict):
        return _coerce_gate(gate), {}
    opts = dict(gate)
    extracted: dict[str, Any] = {}
    for target, keys in aliases.items():
        for key in keys:
            if key in opts:
                extracted[target] = opts.pop(key)
                break
    return create_adapter_gate(opts), extracted


def _parse_tool_input(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
        except Exception:
            if text.startswith("{") or text.startswith("["):
                raise ValueError("invalid_tool_input_json") from None
            return {"input": raw}
        if isinstance(parsed, dict):
            return parsed
        return {"input": parsed}
    if raw is None:
        return {}
    return {"input": raw}


def _context_rpc_id(ctx: Any) -> str | int | None:
    if ctx is None:
        return None
    keys = ("tool_call_id", "toolCallId", "call_id", "callId")
    for key in keys:
        value = ctx.get(key) if isinstance(ctx, dict) else getattr(ctx, key, None)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            return value
    call = ctx.get("tool_call") if isinstance(ctx, dict) else getattr(ctx, "tool_call", None)
    if call is not None:
        cid = call.get("id") if isinstance(call, dict) else getattr(call, "id", None)
        if isinstance(cid, (str, int)) and not isinstance(cid, bool):
            return cid
    return None


def _evaluate(gate: CxpLocalGate, tool_name: str, raw: Any, ctx: Any) -> None:
    rpc_id = _context_rpc_id(ctx)
    resolved_rpc_id = rpc_id if rpc_id is not None else f"openai_{tool_name}"
    try:
        arguments = _parse_tool_input(raw)
        payload = build_mcp_tool_call_payload(
            tool_name,
            arguments,
            rpc_id=resolved_rpc_id,
        )
        result = gate.evaluate_payload(payload)
    except Exception:
        fallback = build_mcp_tool_call_payload(
            tool_name,
            {},
            rpc_id=resolved_rpc_id,
        )
        result = gate.evaluate_rejected(fallback, "adapter_extract_failed")
    if _is_denied(result):
        raise CxpAdapterDeniedError(result)


class _ProtectedTool:
    """Proxy over an OpenAI Agents tool exposing a guarded ``on_invoke_tool``."""

    def __init__(self, tool: Any, name: str, on_invoke_tool: Callable[..., Any]) -> None:
        self._tool = tool
        self.name = name
        self.on_invoke_tool = on_invoke_tool

    def __getattr__(self, item: str) -> Any:
        return getattr(self._tool, item)


def wrap_openai_agents_tool(
    tool: Any,
    gate: Any = None,
    *,
    name: str | None = None,
    tool_name: str | None = None,
) -> Any:
    """Wraps a FunctionTool-like object so every call is evaluated by CXP.

    ``tool`` must expose ``on_invoke_tool`` (sync or async) taking
    ``(ctx, args)`` where ``args`` may be a JSON string or a mapping.
    """
    compiled, extracted = _split_adapter_options(
        gate, {"tool_name": ("toolName", "tool_name", "name")}
    )
    resolved_name = (
        name
        or tool_name
        or extracted.get("tool_name")
        or getattr(tool, "name", None)
        or "unknown_tool"
    )
    original = getattr(tool, "on_invoke_tool", None)
    if not callable(original):
        raise TypeError("wrap_openai_agents_tool requires a tool exposing on_invoke_tool(ctx, args)")

    if inspect.iscoroutinefunction(original):

        async def guarded_async(ctx: Any, args: Any = None) -> Any:
            _evaluate(compiled, resolved_name, args, ctx)
            return await original(ctx, args)

        return _ProtectedTool(tool, resolved_name, guarded_async)

    def guarded_sync(ctx: Any, args: Any = None) -> Any:
        _evaluate(compiled, resolved_name, args, ctx)
        return original(ctx, args)

    return _ProtectedTool(tool, resolved_name, guarded_sync)


def wrap_openai_agents_tools(
    tools: Any,
    gate: Any = None,
    *,
    name: str | None = None,
    tool_name: str | None = None,
) -> Any:
    """Wraps a list/tuple or mapping of tools with one shared gate.

    Mirrors ``wrapOpenAIAgentsTools``: a list returns a list of wrapped tools,
    a mapping returns a mapping keyed identically, with each key used as the
    default tool name. A widening or malformed input still fails closed.
    """
    compiled, extracted = _split_adapter_options(
        gate, {"tool_name": ("toolName", "tool_name", "name")}
    )
    base_name = name or tool_name or extracted.get("tool_name")
    if isinstance(tools, Mapping):
        return {
            key: wrap_openai_agents_tool(tool, compiled, name=key)
            for key, tool in tools.items()
        }
    if isinstance(tools, (list, tuple)):
        return [wrap_openai_agents_tool(tool, compiled, name=base_name) for tool in tools]
    raise TypeError("wrap_openai_agents_tools requires a list, tuple, or mapping of tools")


def protect_function_tool(
    gate: Any = None,
    *,
    name: str | None = None,
    tool_name: str | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator for an OpenAI Agents ``on_invoke_tool(ctx, args)`` function."""

    compiled, extracted = _split_adapter_options(
        gate, {"tool_name": ("toolName", "tool_name", "name")}
    )

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        resolved_name = (
            name
            or tool_name
            or extracted.get("tool_name")
            or getattr(fn, "__name__", "unknown_tool")
        )

        if inspect.iscoroutinefunction(fn):

            async def wrapped_async(ctx: Any, args: Any = None, *rest: Any, **kwargs: Any) -> Any:
                _evaluate(compiled, resolved_name, args, ctx)
                return await fn(ctx, args, *rest, **kwargs)

            wrapped_async.__name__ = resolved_name
            wrapped_async.name = resolved_name  # type: ignore[attr-defined]
            return wrapped_async

        def wrapped_sync(ctx: Any, args: Any = None, *rest: Any, **kwargs: Any) -> Any:
            _evaluate(compiled, resolved_name, args, ctx)
            return fn(ctx, args, *rest, **kwargs)

        wrapped_sync.__name__ = resolved_name
        wrapped_sync.name = resolved_name  # type: ignore[attr-defined]
        return wrapped_sync

    return decorator


class _ProtectedHandoff:
    """Proxy over an OpenAI Agents Handoff exposing a guarded ``on_invoke``."""

    def __init__(self, handoff: Any, on_invoke: Callable[..., Any]) -> None:
        self._handoff = handoff
        self.on_invoke = on_invoke

    def __getattr__(self, item: str) -> Any:
        return getattr(self._handoff, item)


def protect_openai_agents_handoff(
    handoff: Any,
    gate: Any = None,
    *,
    child_scope: dict[str, Any] | None = None,
    child_kid: str | None = None,
    target_name: str | None = None,
    grant_id: str | None = None,
    not_before: str | None = None,
    expires_at: str | None = None,
    tool_name: str | None = None,
) -> dict[str, Any]:
    """Wraps an OpenAI Agents Handoff with monotonic delegation enforcement.

    Attenuation is computed up front; a widening child scope raises before any
    grant is signed. The wrapped ``on_invoke`` evaluates the handoff itself.
    """
    compiled, extracted = _split_adapter_options(
        gate,
        {
            "child_scope": ("childScope", "child_scope"),
            "child_kid": ("childKid", "child_kid"),
            "target_name": ("targetName", "target_name"),
            "grant_id": ("grantId", "grant_id"),
            "not_before": ("notBefore", "not_before"),
            "expires_at": ("expiresAt", "expires_at"),
            "tool_name": ("toolName", "tool_name"),
        },
    )
    child_scope = child_scope if child_scope is not None else extracted.get("child_scope")
    child_kid = child_kid if child_kid is not None else extracted.get("child_kid")
    target_name = target_name if target_name is not None else extracted.get("target_name")
    grant_id = grant_id if grant_id is not None else extracted.get("grant_id")
    not_before = not_before if not_before is not None else extracted.get("not_before")
    expires_at = expires_at if expires_at is not None else extracted.get("expires_at")
    tool_name = tool_name if tool_name is not None else extracted.get("tool_name")
    if not isinstance(child_scope, dict):
        raise ValueError("protect_openai_agents_handoff requires child_scope")
    resolved_child_kid = child_kid or "cxp_child_agent"
    handoff_result = attenuate_sub_agent_handoff(
        compiled.agent_private_key,
        compiled.delegation_chain,
        resolved_child_kid,
        child_scope,
        grant_id=grant_id,
        not_before=not_before,
        expires_at=expires_at,
    )
    target = (
        target_name
        or getattr(handoff, "target_name", None)
        or getattr(handoff, "targetName", None)
        or getattr(handoff, "agent_name", None)
        or "handoff"
    )
    resolved_tool_name = tool_name or f"handoff:{target}"
    original = getattr(handoff, "on_invoke", None)
    if not callable(original):
        raise TypeError("protect_openai_agents_handoff requires a handoff exposing on_invoke(ctx, input)")

    if inspect.iscoroutinefunction(original):

        async def guarded_async(ctx: Any, args: Any = None) -> Any:
            _evaluate(compiled, resolved_tool_name, args, ctx)
            return await original(ctx, args)

        protected = _ProtectedHandoff(handoff, guarded_async)
    else:

        def guarded_sync(ctx: Any, args: Any = None) -> Any:
            _evaluate(compiled, resolved_tool_name, args, ctx)
            return original(ctx, args)

        protected = _ProtectedHandoff(handoff, guarded_sync)

    return {
        "handoff": protected,
        "chain": handoff_result["chain"],
        "child_grant": handoff_result["child_grant"],
        "childGrant": handoff_result["child_grant"],
        "parent_grant": handoff_result["parent_grant"],
        "parentGrant": handoff_result["parent_grant"],
        "child_kid": resolved_child_kid,
        "childKid": resolved_child_kid,
        "childScope": child_scope,
        "tool_name": resolved_tool_name,
        "toolName": resolved_tool_name,
    }
