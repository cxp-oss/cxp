"""CrewAI tool-call hooks backed by CXP enforcement.

CrewAI registers tool hooks globally. The active gate lives in a
``contextvars.ContextVar`` so concurrent tasks/crews binding different gates
remain isolated. Denied calls return ``False`` so CrewAI blocks the tool body
fail-closed before execution.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
from typing import Any, Iterator

from ..wrappers import (
    CxpLocalGate,
    _is_denied,
    build_mcp_tool_call_payload,
    create_adapter_gate,
)

__all__ = [
    "after_tool_call",
    "before_tool_call",
    "bind",
    "export_merkle_batch",
    "get_active_gate",
    "get_receipt_batch",
    "protect_crewai_agent",
]

_DEFAULT_SCOPE = {
    "allowed_tools": ["__cxp_unconfigured_tool__"],
    "allowed_envs": ["default"],
    "max_amount_usd": 1.0,
    "max_window_spend_usd": 1.0,
    "max_calls_per_window": 21,
    "window_seconds": 60,
    "require_human_quorum": False,
}

_active_gate: contextvars.ContextVar[CxpLocalGate | None] = contextvars.ContextVar(
    "cxp_crewai_active_gate", default=None
)
_last_result: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "cxp_crewai_last_result", default=None
)
_receipt_batch: contextvars.ContextVar[list[dict[str, Any]] | None] = contextvars.ContextVar(
    "cxp_crewai_receipt_batch", default=None
)
_hooks_registered = False


def get_active_gate() -> CxpLocalGate | None:
    return _active_gate.get()


def _coerce_gate(gate: Any) -> CxpLocalGate:
    if isinstance(gate, CxpLocalGate):
        return gate
    if isinstance(gate, dict):
        return create_adapter_gate(gate)
    inner = getattr(gate, "gate", None)
    if isinstance(inner, CxpLocalGate):
        return inner
    if gate is None:
        return create_adapter_gate({"scope": dict(_DEFAULT_SCOPE)})
    raise TypeError("Expected a CxpLocalGate, adapter options mapping, or None")


def _register_hooks() -> bool:
    global _hooks_registered
    if _hooks_registered:
        return True
    try:
        from crewai.hooks import (  # type: ignore
            register_after_tool_call_hook,
            register_before_tool_call_hook,
        )
    except Exception:
        return False
    register_before_tool_call_hook(before_tool_call)
    register_after_tool_call_hook(after_tool_call)
    _hooks_registered = True
    return True


def _activate_gate(gate: Any, *, register_hooks: bool) -> CxpLocalGate:
    compiled = _coerce_gate(gate)
    try:
        from ..guard import _log_pq_diagnostic

        alg = compiled.agent_private_key.get("alg", "")
        _log_pq_diagnostic(str(alg))
    except Exception:
        pass
    if register_hooks and not _register_hooks():
        raise RuntimeError(
            "CrewAI hooks unavailable; pass bind=False for manual "
            "before_tool_call/after_tool_call wiring"
        )
    return compiled


def protect_crewai_agent(gate: Any = None, bind: bool = True) -> contextvars.Token:
    """Bind a gate for the current context and register CrewAI global hooks."""
    compiled = _activate_gate(gate, register_hooks=bind)
    token = _active_gate.set(compiled)
    _receipt_batch.set([])
    return token


@contextlib.contextmanager
def bind(gate: Any = None, *, register_hooks: bool = True) -> Iterator[CxpLocalGate | None]:
    """Context manager that binds a gate and always resets the ContextVars."""
    batch_token = _receipt_batch.set([])
    try:
        compiled = _activate_gate(gate, register_hooks=register_hooks)
        token = _active_gate.set(compiled)
        try:
            yield _active_gate.get()
        finally:
            _active_gate.reset(token)
    finally:
        _receipt_batch.reset(batch_token)


def get_receipt_batch() -> list[dict[str, Any]]:
    batch = _receipt_batch.get()
    return list(batch) if batch is not None else []


def export_merkle_batch(
    *,
    ledger_id: str = "cxp_crewai",
    timestamp: str | None = None,
    signing_key: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build and sign a Merkle batch over receipts recorded by after_tool_call."""
    from ..merkle import build_merkle_tree, sign_tree_head

    receipts = get_receipt_batch()
    tree = build_merkle_tree(receipts)
    gate = get_active_gate()
    key = signing_key
    if key is None and gate is not None:
        key = gate.gate_private_key
    if key is None:
        raise ValueError("export_merkle_batch requires an active gate or signing_key")
    sth = sign_tree_head(
        key,
        ledger_id=ledger_id,
        tree_size=tree["treeSize"],
        root_hash=tree["rootHash"],
        timestamp=timestamp,
    )
    return {
        "ledgerId": ledger_id,
        "tree": tree,
        "sth": sth,
        "receiptCount": len(receipts),
        "receipts": receipts,
    }


def _extract_call(context: Any, args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    tool_name = kwargs.get("tool_name")
    tool_input = kwargs.get("tool_input", kwargs.get("arguments"))
    if tool_name is None and context is not None:
        if isinstance(context, dict):
            tool_name = context.get("tool_name", context.get("name"))
            if tool_input is None:
                tool_input = context.get("tool_input", context.get("arguments", context.get("args")))
        else:
            tool_name = getattr(context, "tool_name", None) or getattr(context, "name", None)
            if tool_input is None:
                tool_input = getattr(context, "tool_input", None)
                if tool_input is None:
                    tool_input = getattr(context, "arguments", None)
    if tool_name is None and args:
        first = args[0]
        if isinstance(first, str):
            tool_name = first
            if len(args) > 1 and tool_input is None:
                tool_input = args[1]
        elif isinstance(first, dict):
            tool_name = first.get("tool_name", first.get("name"))
            tool_input = first.get("tool_input", first.get("arguments"))
    if not isinstance(tool_name, str) or not tool_name:
        raise ValueError("missing_tool_name")
    if tool_input is None:
        return tool_name, {}
    if isinstance(tool_input, str):
        try:
            parsed = json.loads(tool_input)
        except Exception:
            raise ValueError("invalid_tool_input") from None
        if not isinstance(parsed, dict):
            raise ValueError("invalid_tool_input")
        return tool_name, parsed
    if not isinstance(tool_input, dict):
        raise ValueError("invalid_tool_input")
    return tool_name, tool_input


def before_tool_call(context: Any = None, *args: Any, **kwargs: Any) -> bool | None:
    """CrewAI before-hook: evaluate the tool call and block on DENY."""
    _last_result.set(None)
    gate = _active_gate.get()
    if gate is None:
        return False
    try:
        tool_name, tool_input = _extract_call(context, args, kwargs)
        payload = build_mcp_tool_call_payload(tool_name, tool_input, rpc_id="crewai_tool_call")
        result = gate.evaluate_payload(payload)
    except Exception:
        return False
    _last_result.set(result)
    if _is_denied(result):
        receipt = result.get("receipt")
        batch = _receipt_batch.get()
        if isinstance(receipt, dict) and batch is not None:
            batch.append(receipt)
        _last_result.set(None)
        return False
    return None


def after_tool_call(context: Any = None, *args: Any, **kwargs: Any) -> None:
    """CrewAI after-hook: batches the signed evaluation receipt in context."""
    result = _last_result.get()
    if isinstance(result, dict) and isinstance(result.get("receipt"), dict):
        batch = _receipt_batch.get()
        if batch is not None:
            batch.append(result["receipt"])
    return None
