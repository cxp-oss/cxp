"""
Drop-in 5-Line Client SDK Wrappers for Enforce Mode (LangGraph & FastMCP).

Enables production Python agents to cryptographically sign outbound MCP `tools/call`
payloads with a local agent key + human-signed CXP-001 Delegation Grant in 5 lines of code.
"""

from __future__ import annotations

import functools
import inspect
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .crypto import CXP_VERSION, generate_key_pair, is_hybrid_algorithm
from .gate import (
    AuditBlastRadiusTracker,
    InMemoryNonceStore,
    InMemoryVelocityTracker,
    attenuate_delegation,
    delegation_grant_sha256,
    evaluate_gate,
    evaluate_gate_async,
    evaluate_missing_mandate as evaluate_gate_missing_mandate,
    evaluate_rejected_call as evaluate_gate_rejected_call,
    verify_delegation_chain,
    create_delegation_grant,
    create_execution_mandate,
    public_key_to_principal_entry,
)


CXP_DEFAULT_RPC_ID_PREFIX = "cxp"


def _base36(value: int) -> str:
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
    if value == 0:
        return "0"
    out = ""
    while value:
        value, rem = divmod(value, 36)
        out = alphabet[rem] + out
    return out


def default_rpc_id(prefix: str = CXP_DEFAULT_RPC_ID_PREFIX) -> str:
    return f"{prefix}_{_base36(int(time.time() * 1000))}"


_default_rpc_id = default_rpc_id


class CxpGateDeniedError(RuntimeError):
    """Raised when a downstream CXP Gate rejects an agent tool call fail-closed."""

    def __init__(
        self,
        reason: str,
        receipt: dict[str, Any] | None = None,
        *,
        receipt_sha256: str | None = None,
        decision: str = "DENY",
    ) -> None:
        super().__init__(f"CXP Gate DENY: {reason}")
        self.reason = reason
        self.receipt = receipt
        self.receipt_sha256 = receipt_sha256
        self.receiptSha256 = receipt_sha256
        self.decision = decision


class CxpAdapterDeniedError(CxpGateDeniedError):
    """Adapter-facing denial error; accepts either a reason or a gate result."""

    def __init__(
        self,
        result_or_reason: dict[str, Any] | str,
        receipt: dict[str, Any] | None = None,
        *,
        decision: str | None = None,
        receipt_sha256: str | None = None,
    ) -> None:
        if isinstance(result_or_reason, dict):
            result = result_or_reason
            reason = str(result.get("reason") or "denied")
            if receipt is None:
                receipt = result.get("receipt")
            if decision is None:
                decision = result.get("decision")
            if receipt_sha256 is None:
                receipt_sha256 = result.get("receiptSha256", result.get("receipt_sha256"))
        else:
            reason = str(result_or_reason)
        super().__init__(
            reason,
            receipt,
            receipt_sha256=receipt_sha256,
            decision=decision or "DENY",
        )
        from .diagnostics import denial_hint

        hint = denial_hint(reason)
        if hint is not None:
            self.args = (f"{self.args[0]} — {hint}",)


def is_denied(result: dict[str, Any]) -> bool:
    return _is_denied(result)


def build_mcp_tool_call_payload(
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    rpc_id: str | int | None = None,
    mandate: dict[str, Any] | None = None,
) -> dict[str, Any]:
    resolved_id = rpc_id if rpc_id is not None else _default_rpc_id()
    params: dict[str, Any] = {
        "name": tool_name,
        "arguments": arguments if arguments is not None else {},
    }
    if mandate is not None:
        params["_meta"] = {"cxp_mandate": mandate}
    return {
        "jsonrpc": "2.0",
        "id": resolved_id,
        "method": "tools/call",
        "params": params,
    }


def extract_mcp_mandate(message: Any) -> dict[str, Any] | None:
    return _extract_mcp_mandate(message)


def strip_mcp_mandate(message: Any) -> Any:
    return _strip_mcp_mandate(message)


class CxpMandateSigner:
    """Signs outbound MCP `tools/call` payloads using an agent key + human Delegation Grant."""

    def __init__(
        self,
        agent_private_key: dict[str, Any],
        delegation_chain: list[dict[str, Any]],
        *,
        ttl_seconds: int = 60,
    ) -> None:
        self.agent_private_key = agent_private_key
        self.delegation_chain = list(delegation_chain)
        self.ttl_seconds = ttl_seconds

    def build_mcp_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str | int | None = None,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Builds a JSON-RPC 2.0 `tools/call` payload with `params._meta.cxp_mandate` attached."""
        resolved_id = _default_rpc_id() if rpc_id is None else rpc_id
        raw_payload = build_mcp_tool_call_payload(
            tool_name, arguments, rpc_id=resolved_id
        )
        mandate = create_execution_mandate(
            self.agent_private_key,
            raw_payload,
            delegation_chain=self.delegation_chain,
            ttl_seconds=self.ttl_seconds if ttl_seconds is None else ttl_seconds,
        )
        return build_mcp_tool_call_payload(
            tool_name, arguments, rpc_id=resolved_id, mandate=mandate
        )


def _normalize_tool_call_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    if args:
        first = args[0]
        if isinstance(first, dict):
            merged.update(first)
        elif len(args) > 1 and isinstance(args[1], dict):
            merged["input"] = first
            merged.update(args[1])
        else:
            merged["input"] = first
    if kwargs:
        merged.update(kwargs)
    return merged


def _invoke_tool_fn(tool: Any, *args: Any, **kwargs: Any) -> Any:
    if isinstance(tool, dict):
        if "func" in tool and callable(tool["func"]):
            return tool["func"](*args, **kwargs)
        for key in ("execute", "handler", "invoke", "call"):
            fn = tool.get(key)
            if callable(fn):
                if args and isinstance(args[0], dict):
                    return fn(args[0])
                return fn(*args, **kwargs)
    if hasattr(tool, "invoke") or hasattr(tool, "call"):
        fn = getattr(tool, "call", None)
        if not callable(fn):
            fn = getattr(tool, "invoke", None)
        if callable(fn):
            input_val = args[0] if args else None
            config_val = args[1] if len(args) > 1 else kwargs.get("config")
            if config_val is not None:
                return fn(input_val, config_val)
            return fn(input_val)
    if callable(tool):
        return tool(*args, **kwargs)
    raise TypeError("wrap_langgraph_tool requires a callable or invoke/call tool")


class _WrappedLangChainTool:
    def __init__(self, tool: Any, invoke_fn: Callable[..., Any], name: str) -> None:
        self._tool = tool
        self._invoke_fn = invoke_fn
        self.name = name
        description = getattr(tool, "description", None)
        if description is not None:
            self.description = description

    def __getattr__(self, item: str) -> Any:
        return getattr(self._tool, item)

    def invoke(self, input: Any, config: Any = None) -> Any:
        return self._invoke_fn(input, config)

    def call(self, input: Any, config: Any = None) -> Any:
        return self._invoke_fn(input, config)

    def __call__(self, input: Any, *rest: Any) -> Any:
        return self._invoke_fn(input, *rest)


def _default_denial_body(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "decision": "DENY",
        "reason": result.get("reason"),
        "receipt_sha256": result.get("receiptSha256"),
        "receipt": result.get("receipt"),
    }


class ToolWrapper:
    """Shared adapter tool wrapper; mirrors TypeScript ``createToolWrapper``."""

    def __init__(
        self,
        tool_name: str,
        gate: CxpLocalGate,
        options: dict[str, Any],
        *,
        extract: Callable[[tuple[Any, ...], dict[str, Any]], dict[str, Any]],
        rpc_id: Callable[[tuple[Any, ...], dict[str, Any]], str | int | None] | None = None,
        denial_formatter: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        receipt_emitter: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.tool_name = tool_name
        self.gate = gate
        self.options = options
        self._extract = extract
        self._rpc_id = rpc_id
        self._denial_formatter = denial_formatter or _default_denial_body
        self._receipt_emitter = receipt_emitter

    def build_payload(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        arguments = self._extract(args, kwargs)
        rpc_id = self._rpc_id(args, kwargs) if self._rpc_id is not None else None
        return build_mcp_tool_call_payload(self.tool_name, arguments, rpc_id=rpc_id)

    def evaluate(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            payload = self.build_payload(*args, **kwargs)
            result = self.gate.evaluate_payload(payload)
        except Exception:
            fallback = build_mcp_tool_call_payload(self.tool_name, {})
            result = self.gate.evaluate_rejected(fallback, "adapter_extract_failed")
        if self._receipt_emitter is not None:
            self._receipt_emitter(result)
        return result

    def intercept(self, *args: Any, **kwargs: Any) -> str:
        return "deny" if _is_denied(self.evaluate(*args, **kwargs)) else "pass"

    def enforce(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        result = self.evaluate(*args, **kwargs)
        if _is_denied(result):
            raise CxpAdapterDeniedError(result)
        return result

    def format_denial(self, result: dict[str, Any]) -> dict[str, Any]:
        return self._denial_formatter(result)


def create_tool_wrapper(
    tool_name: str,
    options: dict[str, Any] | CxpLocalGate | None = None,
    *,
    gate: CxpLocalGate | None = None,
    existing_gate: CxpLocalGate | None = None,
    extract: Callable[[tuple[Any, ...], dict[str, Any]], dict[str, Any]] | None = None,
    rpc_id: Callable[[tuple[Any, ...], dict[str, Any]], str | int | None] | None = None,
    denial_formatter: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    receipt_emitter: Callable[[dict[str, Any]], None] | None = None,
) -> ToolWrapper:
    """Resolves the gate and builds a fail-closed tool wrapper."""
    gate_options: dict[str, Any] = {}
    if isinstance(options, CxpLocalGate):
        if gate is None:
            gate = options
    elif isinstance(options, dict):
        opts = dict(options)
        opts.pop("toolName", None)
        opts.pop("tool_name", None)
        gate_value = opts.pop("gate", None)
        if isinstance(gate_value, CxpLocalGate):
            gate = gate_value
        elif existing_gate is not None:
            gate = existing_gate
        gate_options = opts
    elif options is None:
        if gate is None and existing_gate is not None:
            gate = existing_gate
    else:
        raise TypeError("Expected a CxpLocalGate or adapter options mapping")
    if gate is None:
        gate = create_adapter_gate(gate_options)
    extractor = extract or (lambda args, kwargs: _normalize_tool_call_args(args, kwargs))
    return ToolWrapper(
        tool_name,
        gate,
        gate_options,
        extract=extractor,
        rpc_id=rpc_id,
        denial_formatter=denial_formatter,
        receipt_emitter=receipt_emitter,
    )


def wrap_langgraph_tool(
    tool_fn: Any,
    options: dict[str, Any] | CxpLocalGate | None = None,
    *,
    signer: CxpMandateSigner | None = None,
    gate_url: str | None = None,
    evaluator: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    gate: CxpLocalGate | None = None,
    tool_name: str | None = None,
    existing_gate: CxpLocalGate | None = None,
) -> Any:
    """
    Drop-in wrapper for LangGraph / LangChain Python tools.

    Accepts either legacy signer/evaluator/gate_url/gate arguments or the same
    adapter options mapping used by the TypeScript adapters. Raises
    ``CxpAdapterDeniedError`` fail-closed on DENY.
    """
    if isinstance(options, dict):
        tool_name = tool_name or options.get("toolName", options.get("tool_name"))
    resolved_tool = (
        tool_name
        or (tool_fn.get("name") if isinstance(tool_fn, dict) else None)
        or getattr(tool_fn, "name", None)
        or getattr(tool_fn, "__name__", None)
        or "unknown_tool"
    )
    has_gate_path = (
        isinstance(options, (CxpLocalGate, dict))
        or gate is not None
        or existing_gate is not None
    )
    tool_wrapper = (
        create_tool_wrapper(
            resolved_tool, options, gate=gate, existing_gate=existing_gate
        )
        if has_gate_path
        else None
    )

    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if tool_wrapper is not None:
            tool_wrapper.enforce(*args, **kwargs)
            return _invoke_tool_fn(tool_fn, *args, **kwargs)

        call_args = _normalize_tool_call_args(args, kwargs)

        if signer is None:
            raise ValueError("wrap_langgraph_tool requires signer, gate, evaluator, or gate_url")
        signed_envelope = signer.build_mcp_call(resolved_tool, call_args)

        if evaluator is not None:
            verdict = evaluator(signed_envelope)
            if not verdict.get("allowed", False):
                raise CxpAdapterDeniedError(
                    {
                        "reason": verdict.get("reason", "denied"),
                        "receipt": verdict.get("receipt"),
                        "decision": verdict.get("decision", "DENY"),
                        "receipt_sha256": verdict.get("receiptSha256"),
                    }
                )
            return _invoke_tool_fn(tool_fn, *args, **kwargs)

        if gate_url:
            req = urllib.request.Request(
                gate_url,
                data=json.dumps(signed_envelope).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                raw_err = exc.read().decode("utf-8", errors="replace")
                try:
                    err_body = json.loads(raw_err)
                except Exception:
                    err_body = {}
                err_data = (err_body.get("error") or {}).get("data") or err_body
                raise CxpAdapterDeniedError(
                    {
                        "reason": err_data.get("reason", f"http_{exc.code}"),
                        "receipt": err_data.get("receipt"),
                        "decision": "DENY",
                        "receipt_sha256": err_data.get("receipt_sha256"),
                    }
                ) from exc

        return signed_envelope

    if callable(tool_fn) and not isinstance(tool_fn, dict) and not hasattr(tool_fn, "invoke") and not hasattr(tool_fn, "call"):
        try:
            functools.update_wrapper(wrapped, tool_fn)
        except (AttributeError, TypeError):
            wrapped.__doc__ = getattr(tool_fn, "__doc__", None)
        wrapped.__name__ = resolved_tool
        wrapped.name = resolved_tool
        return wrapped
    if isinstance(tool_fn, dict):
        return wrapped
    return _WrappedLangChainTool(tool_fn, wrapped, resolved_tool)


def wrap_langgraph_tools(
    tools: dict[str, Any] | list[Any] | tuple[Any, ...],
    options: dict[str, Any] | CxpLocalGate,
    existing_gate: CxpLocalGate | None = None,
) -> dict[str, Any] | list[Any]:
    if isinstance(options, CxpLocalGate):
        gate = options
        opts: dict[str, Any] = {}
    else:
        opts = dict(options)
        gate = existing_gate if existing_gate is not None else create_adapter_gate(opts)
    if isinstance(tools, dict):
        out: dict[str, Any] = {}
        for name, tool in tools.items():
            tool_opts = dict(opts)
            tool_opts["toolName"] = name
            out[name] = wrap_langgraph_tool(tool, tool_opts, existing_gate=gate)
        return out
    return [
        wrap_langgraph_tool(tool, opts, existing_gate=gate)
        for tool in tools
    ]


class CxpFastMcpClient:
    """
    Drop-in 5-line client wrapper for FastMCP Streamable HTTP or custom MCP transports.

    Automatically signs every `call_tool(name, arguments)` invocation with a CXP-001
    Execution Mandate before forwarding to `cxp-gate proxy --mode enforce`.
    """

    def __init__(
        self,
        gate_url: str,
        signer: CxpMandateSigner,
        *,
        transport: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.gate_url = gate_url
        self.signer = signer
        self._transport = transport
        self._seq = 0

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self._seq += 1
        signed_payload = self.signer.build_mcp_call(name, arguments, rpc_id=f"fastmcp_{self._seq}")
        if self._transport is not None:
            resp = self._transport(signed_payload)
            if isinstance(resp, dict) and "error" in resp:
                data = resp["error"].get("data") or {}
                raise CxpGateDeniedError(str(data.get("reason", resp["error"].get("message", "denied"))), data.get("receipt"))
            return resp

        req = urllib.request.Request(
            self.gate_url,
            data=json.dumps(signed_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            try:
                err_body = json.loads(raw_err)
            except Exception:
                err_body = {}
            err_data = (err_body.get("error") or {}).get("data") or err_body
            raise CxpGateDeniedError(
                str(err_data.get("reason", f"http_{exc.code}")),
                err_data.get("receipt"),
            ) from exc


def _utc_iso(offset_seconds: int = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _mcp_tool_call_payload(
    tool_name: str, arguments: dict[str, Any], rpc_id: str | int | None = None
) -> dict[str, Any]:
    return build_mcp_tool_call_payload(tool_name, arguments, rpc_id=rpc_id)


def _extract_mcp_mandate(message: Any) -> dict[str, Any] | None:
    if not isinstance(message, dict):
        return None
    params = message.get("params")
    if not isinstance(params, dict):
        return None
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        return None
    mandate = meta.get("cxp_mandate")
    return mandate if isinstance(mandate, dict) else None


def _strip_mcp_mandate(message: Any) -> Any:
    if not isinstance(message, dict):
        return message
    params = message.get("params")
    if not isinstance(params, dict):
        return message
    meta = params.get("_meta")
    if not isinstance(meta, dict) or "cxp_mandate" not in meta:
        return message
    rest_meta = {k: v for k, v in meta.items() if k != "cxp_mandate"}
    next_params = dict(params)
    if rest_meta:
        next_params["_meta"] = rest_meta
    else:
        next_params.pop("_meta", None)
    return {**message, "params": next_params}


def _is_denied(result: dict[str, Any]) -> bool:
    return not result.get("allowed", False) and result.get("decision") != "AUDIT_ONLY"


class CxpLocalGate:
    """Local fail-closed CXP evaluation context for Python framework adapters."""

    def __init__(
        self,
        *,
        scope: dict[str, Any] | None = None,
        default_scope: dict[str, Any] | None = None,
        agent_key: dict[str, Any] | None = None,
        agent_private_key: dict[str, Any] | None = None,
        delegation_chain: list[dict[str, Any]] | None = None,
        directory: dict[str, Any] | None = None,
        get_directory: Callable[[], dict[str, Any]] | None = None,
        gate_key: dict[str, Any] | None = None,
        gate_private_key: dict[str, Any] | None = None,
        mode: str = "enforce",
        nonce_store: Any | None = None,
        velocity_tracker: Any | None = None,
        blast_radius_tracker: AuditBlastRadiusTracker | None = None,
        on_receipt: Callable[[dict[str, Any]], Any] | None = None,
        tool_policies: dict[str, Any] | None = None,
        require_tool_policy_contract: bool = False,
        ttl_seconds: int = 60,
        require_mandate: bool = False,
        algorithm: str = "hybrid-ecdsa-p256-mldsa65",
        now: Callable[[], str] | str | None = None,
    ) -> None:
        if not is_hybrid_algorithm(algorithm):
            raise ValueError(
                f"CXP machine-principal signing requires a hybrid algorithm, got: {algorithm}"
            )
        if scope is None and default_scope is not None:
            scope = default_scope
        if agent_key is None and agent_private_key is not None:
            agent_key = agent_private_key
        if gate_key is None and gate_private_key is not None:
            gate_key = gate_private_key
        self.mode = mode
        self.ttl_seconds = ttl_seconds
        self.require_mandate = require_mandate
        self.nonce_store = nonce_store or InMemoryNonceStore()
        self.velocity_tracker = velocity_tracker or InMemoryVelocityTracker()
        self.blast_radius = blast_radius_tracker or AuditBlastRadiusTracker()
        self.on_receipt = on_receipt
        self.tool_policies = tool_policies
        self.require_tool_policy_contract = require_tool_policy_contract
        self._now = now
        now_str = self._now_iso()
        not_before = _utc_iso(-60)
        not_after = _utc_iso(365 * 24 * 3600)
        self.gate_key = gate_key or generate_key_pair(
            kid="cxp_adapter_verifier_ephemeral", alg=algorithm
        )
        if isinstance(self.gate_key.get("privateKey"), dict):
            self.gate_private_key = self.gate_key["privateKey"]
            self.gate_public_key = self.gate_key.get("publicKey")
        else:
            self.gate_private_key = self.gate_key
            self.gate_public_key = None
            self.gate_key = {"privateKey": self.gate_private_key}
        local_keys: list[dict[str, Any]] = []
        if agent_key is not None:
            self.agent_key = agent_key
            if isinstance(agent_key.get("privateKey"), dict):
                self.agent_private_key = agent_key["privateKey"]
            else:
                self.agent_private_key = agent_key
            self.delegation_chain = list(delegation_chain or [])
        else:
            if scope is None:
                raise ValueError("CxpLocalGate requires either agent_key or scope")
            auth_kid = (
                agent_key.get("kid")
                if isinstance(agent_key, dict) and agent_key.get("kid")
                else "cxp_adapter_agent_ephemeral"
            )
            authority = generate_key_pair(kid="cxp_adapter_authority_ephemeral", alg="ecdsa-p256")
            workload = generate_key_pair(kid=auth_kid, alg=algorithm)
            self.agent_key = workload
            self.agent_private_key = workload["privateKey"]
            root = create_delegation_grant(
                authority["privateKey"],
                workload["publicKey"]["kid"],
                scope,
                not_before=not_before,
                expires_at=not_after,
            )
            self.delegation_chain = [root]
            local_keys = [
                public_key_to_principal_entry(
                    authority["publicKey"], "human", not_before=not_before, not_after=not_after
                ),
                public_key_to_principal_entry(
                    workload["publicKey"], "ai-agent", not_before=not_before, not_after=not_after
                ),
            ]
        self._directory_option = directory
        self._get_directory = get_directory
        self._local_keys = local_keys
        self._ephemeral_updated_at = now_str
        self.options = {
            "scope": scope,
            "agent_key": agent_key,
            "delegation_chain": self.delegation_chain,
            "directory": directory,
            "get_directory": get_directory,
            "gate_key": gate_key,
            "mode": mode,
            "nonce_store": self.nonce_store,
            "velocity_tracker": self.velocity_tracker,
            "blast_radius_tracker": self.blast_radius,
            "on_receipt": on_receipt,
            "tool_policies": tool_policies,
            "require_tool_policy_contract": require_tool_policy_contract,
            "ttl_seconds": ttl_seconds,
            "require_mandate": require_mandate,
            "algorithm": algorithm,
            "now": now,
        }

    def _now_iso(self) -> str:
        if callable(self._now):
            return self._now()
        if isinstance(self._now, str):
            return self._now
        return _utc_iso()

    def _ephemeral_directory(self) -> dict[str, Any]:
        return {
            "v": CXP_VERSION,
            "issuer": "cxp-adapter-ephemeral",
            "updated_at": self._now_iso(),
            "keys": list(self._local_keys),
            "circuit_breakers": [],
        }

    def _merge_local_keys(self, base: dict[str, Any] | None) -> dict[str, Any]:
        if base is None:
            base = {
                "v": CXP_VERSION,
                "issuer": "cxp-adapter",
                "updated_at": self._now_iso(),
                "keys": [],
                "circuit_breakers": [],
            }
        if not self._local_keys:
            return base
        existing = {k["kid"] for k in base.get("keys", [])}
        return {
            **base,
            "keys": [
                *base.get("keys", []),
                *[k for k in self._local_keys if k["kid"] not in existing],
            ],
        }

    @property
    def directory(self) -> dict[str, Any]:
        if self._directory_option is None:
            return self._ephemeral_directory()
        return self._merge_local_keys(self._directory_option)

    def resolve_directory(self) -> dict[str, Any]:
        if self._directory_option is None and self._get_directory is None:
            return self._ephemeral_directory()
        base = (
            self._directory_option
            if self._directory_option is not None
            else self._get_directory()
        )
        return self._merge_local_keys(base)

    def _record_result(self, result: dict[str, Any], signed: bool) -> dict[str, Any]:
        mutation = result.get("mutation") or {}
        receipt = result.get("receipt") or {}
        body = receipt.get("body") or {}
        self.blast_radius.record(
            {
                "ts": body.get("ts"),
                "tool": mutation.get("tool"),
                "env": mutation.get("env"),
                "amountUsd": mutation.get("amountUsd", 0.0),
                "signed": signed,
                "contractApplied": mutation.get("contractApplied", False),
                "wouldBlock": not result.get("allowed", False),
                "wouldBlockReason": None if result.get("allowed") else result.get("reason"),
                "mutationSha256": mutation.get("mutationSha256"),
                "receiptSha256": result.get("receiptSha256"),
            }
        )
        if self.on_receipt is not None:
            self.on_receipt(result)
        return result

    def _evaluation_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "mode": self.mode,
            "tool_policies": self.tool_policies,
            "require_tool_policy_contract": self.require_tool_policy_contract,
        }
        if self._now is not None:
            kwargs["now"] = self._now_iso()
        return kwargs

    def mint_mandate(
        self,
        payload: Any,
        *,
        ttl_seconds: int | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        return create_execution_mandate(
            self.agent_private_key,
            payload,
            delegation_chain=self.delegation_chain,
            ttl_seconds=self.ttl_seconds if ttl_seconds is None else ttl_seconds,
            ts=ts if ts is not None else self._now_iso(),
        )

    def build_signed_mcp_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str | int | None = None,
        ttl_seconds: int | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        resolved_id = _default_rpc_id() if rpc_id is None else rpc_id
        raw = _mcp_tool_call_payload(tool_name, arguments, resolved_id)
        mandate = self.mint_mandate(raw, ttl_seconds=ttl_seconds, ts=ts)
        return build_mcp_tool_call_payload(
            tool_name, arguments, rpc_id=resolved_id, mandate=mandate
        )

    def build_signed_mcp_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str | int | None = None,
        ttl_seconds: int | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        resolved_id = rpc_id if rpc_id is not None else _default_rpc_id()
        base = build_mcp_tool_call_payload(tool_name, arguments, rpc_id=resolved_id)
        mandate = self.mint_mandate(base, ttl_seconds=ttl_seconds, ts=ts)
        return {
            "payload": build_mcp_tool_call_payload(
                tool_name, arguments, rpc_id=resolved_id, mandate=mandate
            ),
            "mandate": mandate,
        }

    def evaluate_payload(
        self, payload: Any, mandate: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        incoming = mandate if mandate is not None else _extract_mcp_mandate(payload)
        clean = _strip_mcp_mandate(payload) if incoming is not None else payload
        if incoming is None and self.require_mandate:
            return self.evaluate_missing_mandate(clean)
        signed = incoming is not None
        if incoming is None:
            incoming = self.mint_mandate(clean)
        result = evaluate_gate(
            clean,
            incoming,
            self.resolve_directory(),
            self.gate_private_key,
            velocity_tracker=self.velocity_tracker,
            nonce_store=self.nonce_store,
            **self._evaluation_kwargs(),
        )
        return self._record_result(result, signed)

    async def evaluate_payload_async(
        self, payload: Any, mandate: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        incoming = mandate if mandate is not None else _extract_mcp_mandate(payload)
        clean = _strip_mcp_mandate(payload) if incoming is not None else payload
        if incoming is None and self.require_mandate:
            return self.evaluate_missing_mandate(clean)
        signed = incoming is not None
        if incoming is None:
            incoming = self.mint_mandate(clean)
        result = await evaluate_gate_async(
            clean,
            incoming,
            self.resolve_directory(),
            self.gate_private_key,
            velocity_tracker=self.velocity_tracker,
            nonce_store=self.nonce_store,
            **self._evaluation_kwargs(),
        )
        return self._record_result(result, signed)

    def evaluate_missing_mandate(self, payload: dict[str, Any]) -> dict[str, Any]:
        result = evaluate_gate_missing_mandate(
            payload,
            self.gate_private_key,
            **self._evaluation_kwargs(),
        )
        return self._record_result(result, False)

    def evaluate_rejected(self, payload: dict[str, Any], reason: str) -> dict[str, Any]:
        result = evaluate_gate_rejected_call(
            payload,
            self.gate_private_key,
            reason=reason,
            **self._evaluation_kwargs(),
        )
        return self._record_result(result, False)

    def evaluate_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str | int | None = None,
        mandate: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        resolved_id = _default_rpc_id() if rpc_id is None else rpc_id
        payload = _mcp_tool_call_payload(tool_name, arguments, resolved_id)
        return self.evaluate_payload(payload, mandate)

    async def evaluate_tool_async(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str | int | None = None,
        mandate: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        resolved_id = _default_rpc_id() if rpc_id is None else rpc_id
        payload = _mcp_tool_call_payload(tool_name, arguments, resolved_id)
        return await self.evaluate_payload_async(payload, mandate)

    evaluate = evaluate_payload

    def bind(self, *, register_hooks: bool = True) -> Any:
        """Context manager binding this gate for CrewAI tool-call hooks."""
        from .adapters.crewai import bind as crewai_bind

        return crewai_bind(self, register_hooks=register_hooks)


_ADAPTER_OPTION_ALIASES = {
    "defaultScope": "scope",
    "agentPrivateKey": "agent_key",
    "gatePrivateKey": "gate_key",
    "delegationChain": "delegation_chain",
    "getDirectory": "get_directory",
    "toolPolicies": "tool_policies",
    "requireToolPolicyContract": "require_tool_policy_contract",
    "nonceStore": "nonce_store",
    "velocityTracker": "velocity_tracker",
    "blastRadiusTracker": "blast_radius_tracker",
    "onReceipt": "on_receipt",
    "ttlSeconds": "ttl_seconds",
    "requireMandate": "require_mandate",
    "algorithm": "algorithm",
}

_GATE_OPTION_KEYS = frozenset(
    {
        "scope",
        "default_scope",
        "agent_key",
        "agent_private_key",
        "delegation_chain",
        "directory",
        "get_directory",
        "gate_key",
        "gate_private_key",
        "mode",
        "nonce_store",
        "velocity_tracker",
        "blast_radius_tracker",
        "on_receipt",
        "tool_policies",
        "require_tool_policy_contract",
        "ttl_seconds",
        "require_mandate",
        "algorithm",
        "now",
    }
)


def _normalize_gate_options(options: dict[str, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for key, value in options.items():
        mapped = _ADAPTER_OPTION_ALIASES.get(key, key)
        if mapped not in _GATE_OPTION_KEYS:
            raise ValueError(f"Unknown CXP adapter gate option: {key}")
        normalized[mapped] = value
    return normalized


def create_adapter_gate(
    options: dict[str, Any] | CxpLocalGate | None = None, **kwargs: Any
) -> CxpLocalGate:
    if isinstance(options, CxpLocalGate):
        if kwargs:
            raise TypeError("create_adapter_gate cannot combine a gate with options")
        return options
    merged: dict[str, Any] = {}
    if isinstance(options, dict):
        merged.update(options)
    elif options is not None:
        raise TypeError("create_adapter_gate expects an options mapping")
    merged.update(kwargs)
    return CxpLocalGate(**_normalize_gate_options(merged))


def build_signed_mcp_tool_call(
    ctx: CxpLocalGate,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    rpc_id: str | int | None = None,
    ttl_seconds: int | None = None,
    ts: str | None = None,
) -> dict[str, Any]:
    return ctx.build_signed_mcp_tool_call(
        tool_name,
        arguments,
        rpc_id=rpc_id,
        ttl_seconds=ttl_seconds,
        ts=ts,
    )


class McpGateMiddleware:
    """JSON-RPC 2.0 MCP `tools/call` enforcement middleware (fail-closed DENY)."""

    def __init__(self, gate: CxpLocalGate, *, require_mandate: bool = True) -> None:
        self.gate = gate
        self.require_mandate = require_mandate

    def _deny_response(self, message: Any, result: dict[str, Any]) -> dict[str, Any]:
        rpc_id = message.get("id") if isinstance(message, dict) else None
        return {
            "action": "deny",
            "result": result,
            "response": {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32003,
                    "message": f"CXP Gate DENY: {result.get('reason')}",
                    "data": {
                        "decision": "DENY",
                        "reason": result.get("reason"),
                        "receipt_sha256": result.get("receiptSha256"),
                        "receipt": result.get("receipt"),
                    },
                },
            },
        }

    def intercept(self, message: Any) -> dict[str, Any]:
        if isinstance(message, list):
            result = self.gate.evaluate_rejected(
                {"tool": "jsonrpc_batch"}, "jsonrpc_batch_not_supported"
            )
            return self._deny_response(message, result)
        if not isinstance(message, dict):
            result = self.gate.evaluate_rejected({"tool": "invalid_jsonrpc"}, "invalid_jsonrpc")
            return self._deny_response(message, result)
        if message.get("jsonrpc") != "2.0" or message.get("method") != "tools/call":
            if getattr(self.gate, "mode", None) == "lockdown":
                result = self.gate.evaluate_rejected(message, "lockdown_mode")
                return self._deny_response(message, result)
            return {"action": "passthrough", "message": message}
        incoming = _extract_mcp_mandate(message)
        clean = _strip_mcp_mandate(message)
        result = (
            self.gate.evaluate_missing_mandate(clean)
            if incoming is None and self.require_mandate
            else self.gate.evaluate_payload(clean, incoming)
        )
        if _is_denied(result):
            return self._deny_response(message, result)
        return {"action": "forward", "message": clean, "result": result}

    def handle(self, message: Any, next_handler: Callable[[Any], Any]) -> Any:
        intercepted = self.intercept(message)
        if intercepted["action"] == "deny":
            return intercepted["response"]
        return next_handler(intercepted.get("message", message))

    def wrap(self, next_handler: Callable[[Any], Any]) -> Callable[[Any], Any]:
        return lambda message: self.handle(message, next_handler)


def _resolve_gate(
    options_or_gate: CxpLocalGate | dict[str, Any] | None,
    existing_gate: CxpLocalGate | None = None,
) -> tuple[CxpLocalGate, dict[str, Any]]:
    options: dict[str, Any] = {}
    if isinstance(options_or_gate, CxpLocalGate):
        gate = options_or_gate
        if existing_gate is not None:
            gate = existing_gate
    elif isinstance(options_or_gate, dict):
        options = options_or_gate
        gate = existing_gate if existing_gate is not None else create_adapter_gate(options)
    elif options_or_gate is None and existing_gate is not None:
        gate = existing_gate
    else:
        raise TypeError("Expected a CxpLocalGate or adapter options mapping")
    return gate, options


def create_mcp_gate_middleware(
    options_or_gate: CxpLocalGate | dict[str, Any],
    existing_gate: CxpLocalGate | None = None,
) -> McpGateMiddleware:
    gate, options = _resolve_gate(options_or_gate, existing_gate)
    require_mandate = options.get(
        "requireMandate", options.get("require_mandate", True)
    )
    return McpGateMiddleware(gate, require_mandate=bool(require_mandate))


def _deny_tool_result(result: dict[str, Any]) -> dict[str, Any]:
    body = {
        "decision": "DENY",
        "reason": result.get("reason"),
        "receipt_sha256": result.get("receiptSha256"),
        "receipt": result.get("receipt"),
    }
    return {
        "isError": True,
        "content": [{"type": "text", "text": json.dumps(body)}],
        "structuredContent": body,
    }


def protect_mcp_tool_handler(
    handler: Callable[[dict[str, Any]], Any],
    options_or_gate: CxpLocalGate | dict[str, Any],
) -> Callable[[dict[str, Any]], Any]:
    """Wraps an MCP SDK CallToolRequest handler so every call is evaluated first."""
    gate, options = _resolve_gate(options_or_gate)
    require_mandate = bool(options.get("requireMandate", options.get("require_mandate", True)))
    try:
        sig = inspect.signature(handler)
        positional = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        accepts_extra = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values()) or len(positional) >= 2
    except (TypeError, ValueError):
        accepts_extra = False

    def wrapped(request: dict[str, Any], extra: Any = None) -> Any:
        params = request.get("params") if isinstance(request, dict) else None
        if not isinstance(params, dict):
            params = {}
        name = params.get("name") if isinstance(params.get("name"), str) else "unknown_tool"
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        mandate = _extract_mcp_mandate(request)
        payload = build_mcp_tool_call_payload(name, args, rpc_id="mcp_tool_call")
        if mandate is None and require_mandate:
            result = gate.evaluate_missing_mandate(payload)
        else:
            result = gate.evaluate_payload(payload, mandate)
        if _is_denied(result):
            return _deny_tool_result(result)
        clean_request = _strip_mcp_mandate(request)
        if accepts_extra:
            return handler(clean_request, extra)
        return handler(clean_request)

    return wrapped


class ProtectedMcpServer:
    """Protects an in-process Python MCP tool registry."""

    def __init__(
        self,
        handlers: dict[str, Callable[[dict[str, Any]], Any]],
        gate: CxpLocalGate,
        *,
        require_mandate: bool = True,
    ) -> None:
        self._handlers = dict(handlers)
        self.gate = gate
        self.require_mandate = require_mandate
        self.middleware = McpGateMiddleware(gate, require_mandate=require_mandate)
        self.tools = {
            name: (lambda args, _name=name: self.call_tool(_name, args)) for name in self._handlers
        }

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        mandate: dict[str, Any] | None = None,
        rpc_id: str | int | None = None,
    ) -> dict[str, Any]:
        payload = build_mcp_tool_call_payload(
            name, arguments, rpc_id=_default_rpc_id() if rpc_id is None else rpc_id
        )
        incoming = mandate if mandate is not None else _extract_mcp_mandate(payload)
        if incoming is None and self.require_mandate:
            result = self.gate.evaluate_missing_mandate(payload)
        else:
            result = self.gate.evaluate_payload(payload, incoming)
        if _is_denied(result):
            return _deny_tool_result(result)
        handler = self._handlers.get(name)
        if handler is None:
            return {
                "isError": True,
                "content": [
                    {"type": "text", "text": json.dumps({"error": f"unknown_tool:{name}"})}
                ],
            }
        value = handler(arguments)
        if isinstance(value, dict) and "content" in value:
            return value
        text = value if isinstance(value, str) else json.dumps(value)
        return {"content": [{"type": "text", "text": text}]}


def protect_mcp_server(
    handlers: dict[str, Callable[[dict[str, Any]], Any]],
    options_or_gate: CxpLocalGate | dict[str, Any],
) -> ProtectedMcpServer:
    gate, options = _resolve_gate(options_or_gate)
    require_mandate = bool(options.get("requireMandate", options.get("require_mandate", True)))
    return ProtectedMcpServer(handlers, gate, require_mandate=require_mandate)


class ClaudeMcpBridge:
    """Bridges Claude tool calls to an MCP JSON-RPC transport with signed mandates."""

    def __init__(
        self,
        client: Any,
        gate: CxpLocalGate,
        *,
        rpc_id_prefix: str = "claude_mcp",
    ) -> None:
        self.client = client
        self.gate = gate
        self.rpc_id_prefix = rpc_id_prefix
        self._counter = 0

    def _next_rpc_id(self) -> str:
        self._counter += 1
        return f"{self.rpc_id_prefix}_{_base36(int(time.time() * 1000))}_{self._counter}"

    def _rpc(self, message: dict[str, Any]) -> dict[str, Any]:
        response = self.client.request(message)
        return response if isinstance(response, dict) else {}

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str | int | None = None,
    ) -> Any:
        signed = self.gate.build_signed_mcp_tool_call(
            name, arguments, rpc_id=rpc_id if rpc_id is not None else self._next_rpc_id()
        )
        response = self._rpc(signed["payload"])
        if "error" in response:
            error = response.get("error") or {}
            data = error.get("data") if isinstance(error, dict) else None
            if isinstance(data, dict) and data.get("decision") == "DENY":
                raise CxpAdapterDeniedError(
                    {
                        "decision": "DENY",
                        "allowed": False,
                        "reason": data.get("reason") if isinstance(data.get("reason"), str) else "mcp_denied",
                        "receipt": data.get("receipt"),
                        "receipt_sha256": data.get("receipt_sha256")
                        if isinstance(data.get("receipt_sha256"), str)
                        else "",
                    }
                )
            message = error.get("message") if isinstance(error, dict) else None
            raise RuntimeError(f"mcp_rpc_error:{message if isinstance(message, str) else 'unknown'}")
        return response.get("result")

    callTool = call_tool

    def list_tools(self, *, rpc_id: str | int | None = None) -> list[dict[str, Any]]:
        response = self._rpc(
            {
                "jsonrpc": "2.0",
                "id": rpc_id if rpc_id is not None else self._next_rpc_id(),
                "method": "tools/list",
                "params": {},
            }
        )
        if "error" in response:
            raise RuntimeError(f"mcp_tools_list_failed:{json.dumps(response['error'])}")
        result = response.get("result") if isinstance(response.get("result"), dict) else {}
        tools = result.get("tools")
        if not isinstance(tools, list):
            raise RuntimeError("mcp_tools_list_invalid_response")
        defs: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = tool.get("name")
            if not isinstance(name, str) or not name:
                continue
            schema = tool.get("inputSchema")
            if not isinstance(schema, dict):
                schema = {"type": "object"}
            entry: dict[str, Any] = {"name": name, "input_schema": schema}
            if isinstance(tool.get("description"), str):
                entry["description"] = tool["description"]
            defs.append(entry)
        return defs

    listTools = list_tools

    def claude_tools(self, *, rpc_id: str | int | None = None) -> list[dict[str, Any]]:
        defs = self.list_tools(rpc_id=rpc_id)
        out: list[dict[str, Any]] = []
        for definition in defs:
            tool_name = definition["name"]
            entry = dict(definition)
            entry["execute"] = (
                lambda input_args, _name=tool_name: self.call_tool(_name, input_args)
            )
            out.append(entry)
        return out

    claudeTools = claude_tools


def create_claude_mcp_bridge(
    options_or_client: dict[str, Any] | Any,
    *,
    client: Any = None,
    gate: CxpLocalGate | None = None,
    rpc_id_prefix: str | None = None,
    **gate_options: Any,
) -> ClaudeMcpBridge:
    if isinstance(options_or_client, dict):
        options = dict(options_or_client)
        resolved_client = options.pop("client", client)
        resolved_prefix = options.pop(
            "rpcIdPrefix", options.pop("rpc_id_prefix", rpc_id_prefix or "claude_mcp")
        )
        gate_value = options.pop("gate", gate)
        if isinstance(gate_value, CxpLocalGate):
            resolved_gate = gate_value
        elif isinstance(gate_value, dict):
            resolved_gate = create_adapter_gate({**options, **gate_value})
        else:
            resolved_gate = create_adapter_gate(options)
    else:
        resolved_client = options_or_client if options_or_client is not None else client
        resolved_prefix = rpc_id_prefix or "claude_mcp"
        resolved_gate = gate if gate is not None else create_adapter_gate(gate_options)
    if resolved_client is None:
        raise ValueError("create_claude_mcp_bridge requires client")
    return ClaudeMcpBridge(resolved_client, resolved_gate, rpc_id_prefix=resolved_prefix)


def _field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def create_claude_tool_loop(
    client: Any = None,
    *,
    model: str | None = None,
    tools: list[Any] | None = None,
    gate: CxpLocalGate | None = None,
    prompt: str | None = None,
    messages: list[dict[str, Any]] | None = None,
    max_tokens: int = 1024,
    system: str | None = None,
    max_turns: int = 8,
    request_options: dict[str, Any] | None = None,
    **gate_options: Any,
) -> dict[str, Any]:
    """Claude Messages API tool-use loop with CXP enforcement on every tool block.

    Accepts either the legacy ``(client, model=..., tools=..., gate=...)`` form or
    a single adapter options mapping (``client``, ``model``, ``tools``, ``prompt``
    plus gate options such as ``agentPrivateKey``/``delegationChain``).
    """
    if isinstance(client, dict) and model is None and tools is None:
        options = dict(client)
        client = options.pop("client")
        model = options.pop("model")
        tools_value = options.pop("tools")
        prompt = options.pop("prompt", None)
        messages = options.pop("messages", None)
        max_tokens = options.pop("maxTokens", options.pop("max_tokens", 1024))
        system = options.pop("system", None)
        max_turns = options.pop("maxTurns", options.pop("max_turns", 8))
        request_options = options.pop(
            "requestOptions", options.pop("request_options", None)
        )
        gate_value = options.pop("gate", None)
        if isinstance(gate_value, CxpLocalGate):
            gate = gate_value
        elif isinstance(gate_value, dict):
            gate = create_adapter_gate({**options, **gate_value})
        else:
            gate = create_adapter_gate(options)
        tools = list(tools_value)
    else:
        if client is None:
            raise ValueError("create_claude_tool_loop requires client")
        if model is None:
            raise ValueError("create_claude_tool_loop requires model")
        tools = list(tools or [])
        if gate is None:
            gate = create_adapter_gate(gate_options)
    bindings: dict[str, Callable[[dict[str, Any]], Any]] = {}
    tool_defs: list[dict[str, Any]] = []
    for tool in tools:
        name = _field(tool, "name")
        execute = _field(tool, "execute") or _field(tool, "handler")
        if name and execute is not None:
            bindings[name] = execute
        definition: dict[str, Any] = {
            "name": name,
            "input_schema": _field(tool, "input_schema", {"type": "object"}),
        }
        description = _field(tool, "description")
        if description is not None:
            definition["description"] = description
        tool_defs.append(definition)

    msg_list: list[dict[str, Any]] = list(messages or [])
    if prompt is not None:
        msg_list.append({"role": "user", "content": prompt})
    if not msg_list:
        raise ValueError("create_claude_tool_loop requires prompt or messages")

    def build_request() -> dict[str, Any]:
        req: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "messages": msg_list,
        }
        if system is not None:
            req["system"] = system
        if tool_defs:
            req["tools"] = tool_defs
        if request_options:
            req.update(request_options)
        return req

    decisions: list[dict[str, Any]] = []
    final_message: Any = None
    for turn in range(max_turns):
        response = client.messages.create(**build_request())
        blocks = list(_field(response, "content", []) or [])
        msg_list.append({"role": "assistant", "content": blocks})
        tool_uses = [b for b in blocks if _field(b, "type") == "tool_use"]
        if not tool_uses:
            final_message = response
            break
        results: list[dict[str, Any]] = []
        seen_tool_use_ids: set[str] = set()
        for idx, block in enumerate(tool_uses):
            raw_id = _field(block, "id")
            if isinstance(raw_id, str) and raw_id and raw_id not in seen_tool_use_ids:
                tool_use_id = raw_id
            else:
                tool_use_id = f"toolu_{turn}_{idx}"
            seen_tool_use_ids.add(tool_use_id)
            tool_name = _field(block, "name", "unknown_tool")
            raw_input = _field(block, "input", {})
            input_args = raw_input if isinstance(raw_input, dict) else {}
            evaluation = gate.evaluate_tool(
                tool_name,
                input_args,
                rpc_id=f"claude_tool_call_{turn}_{idx}",
            )
            allowed = not _is_denied(evaluation)
            decisions.append(
                {
                    "toolUseId": tool_use_id,
                    "tool": tool_name,
                    "decision": evaluation.get("decision"),
                    "reason": evaluation.get("reason"),
                    "receiptSha256": evaluation.get("receiptSha256"),
                    "allowed": allowed,
                }
            )
            if not allowed:
                results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "is_error": True,
                        "content": json.dumps(
                            {
                                "decision": evaluation.get("decision"),
                                "reason": evaluation.get("reason"),
                                "receipt_sha256": evaluation.get("receiptSha256"),
                                "receipt": evaluation.get("receipt"),
                            }
                        ),
                    }
                )
                continue
            execute = bindings.get(tool_name)
            if execute is None:
                results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "is_error": True,
                        "content": json.dumps({"error": f"unknown_tool:{tool_name}"}),
                    }
                )
                continue
            try:
                output = execute(input_args)
                results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "content": output if isinstance(output, str) else json.dumps(output, default=str),
                    }
                )
            except Exception as exc:  # pragma: no cover - defensive
                results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "is_error": True,
                        "content": str(exc),
                    }
                )
        msg_list.append({"role": "user", "content": results})

    if final_message is None:
        final_message = client.messages.create(**build_request())

    return {
        "finalMessage": final_message,
        "final_message": final_message,
        "messages": msg_list,
        "decisions": decisions,
        "gate": gate,
    }


protect_claude_tool_loop = create_claude_tool_loop


def create_langgraph_tool_node(
    tools: Any,
    options_or_gate: CxpLocalGate | dict[str, Any] | None = None,
    *,
    gate: CxpLocalGate | None = None,
    tool_names: list[str] | None = None,
    existing_gate: CxpLocalGate | None = None,
) -> Any:
    """Creates a LangGraph tool-node function enforcing CXP on every tool call."""
    if isinstance(options_or_gate, CxpLocalGate):
        resolved_gate = options_or_gate
        opts: dict[str, Any] = {}
    elif isinstance(options_or_gate, dict):
        opts = dict(options_or_gate)
        named = opts.pop("toolNames", None)
        if named is None:
            named = opts.pop("tool_names", None)
        if tool_names is None:
            tool_names = named
        gate_value = opts.pop("gate", None)
        if isinstance(gate_value, CxpLocalGate):
            resolved_gate = gate_value
        elif gate is not None:
            resolved_gate = gate
        elif existing_gate is not None:
            resolved_gate = existing_gate
        else:
            resolved_gate = create_adapter_gate(opts)
    elif gate is not None:
        resolved_gate = gate
    elif existing_gate is not None:
        resolved_gate = existing_gate
    else:
        raise TypeError("Expected a CxpLocalGate or adapter options mapping")

    tool_map: dict[str, Any] = {}
    if isinstance(tools, dict):
        tool_map = dict(tools)
    elif isinstance(tools, (list, tuple)):
        for index, tool in enumerate(tools):
            name = (
                tool_names[index]
                if tool_names and index < len(tool_names)
                else _field(tool, "name", None)
            )
            if name is None:
                fn = _field(tool, "func") if isinstance(tool, dict) else tool
                name = getattr(fn, "__name__", f"tool_{index}")
            tool_map[name] = tool

    def invoke(state: dict[str, Any]) -> dict[str, Any]:
        messages = state.get("messages", []) if isinstance(state, dict) else []
        last_assistant: Any = None
        for message in reversed(messages):
            calls = _field(message, "tool_calls")
            if isinstance(calls, list) and calls:
                last_assistant = message
                break
        if last_assistant is None:
            return {"messages": []}
        out: list[dict[str, Any]] = []
        for call in _field(last_assistant, "tool_calls", []) or []:
            name = _field(call, "name", "unknown_tool")
            args = _field(call, "args", {})
            if not isinstance(args, dict):
                args = {}
            raw_call_id = _field(call, "id") or _field(call, "tool_call_id") or ""
            call_id = raw_call_id
            evaluation = resolved_gate.evaluate_tool(
                name,
                args,
                rpc_id=call_id or _default_rpc_id(),
            )
            if _is_denied(evaluation):
                out.append(
                    {
                        "role": "tool",
                        "name": name,
                        "tool_call_id": call_id,
                        "content": json.dumps(
                            {
                                "decision": evaluation.get("decision"),
                                "reason": evaluation.get("reason"),
                                "receipt_sha256": evaluation.get("receiptSha256"),
                                "receipt": evaluation.get("receipt"),
                            }
                        ),
                        "status": "error",
                    }
                )
                continue
            tool = tool_map.get(name)
            if tool is None:
                out.append(
                    {
                        "role": "tool",
                        "name": name,
                        "tool_call_id": call_id,
                        "content": json.dumps({"error": f"unknown_tool:{name}"}),
                        "status": "error",
                    }
                )
                continue
            try:
                value = _invoke_tool_fn(tool, args)
                out.append(
                    {
                        "role": "tool",
                        "name": name,
                        "tool_call_id": call_id,
                        "content": value if isinstance(value, str) else json.dumps(value, default=str),
                    }
                )
            except Exception as exc:
                out.append(
                    {
                        "role": "tool",
                        "name": name,
                        "tool_call_id": call_id,
                        "content": str(exc),
                        "status": "error",
                    }
                )
        return {"messages": out}

    invoke.invoke = invoke
    return invoke


def attenuate_sub_agent_handoff(
    parent_key: dict[str, Any],
    parent_chain: list[dict[str, Any]] | None = None,
    child_kid: str | None = None,
    child_scope: dict[str, Any] | None = None,
    *,
    grant_id: str | None = None,
    not_before: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    """Attenuates a parent chain for a sub-agent; raises on any widening.

    Accepts either the legacy positional form or a single TS-style options mapping
    (``parentPrivateKey``, ``parentChain``, ``childKid``, ``childScope``).
    """
    if parent_chain is None and child_kid is None and child_scope is None and isinstance(parent_key, dict):
        if any(k in parent_key for k in ("parentPrivateKey", "parentChain", "childKid", "childScope", "parent_private_key", "parent_chain", "child_kid", "child_scope")):
            options = parent_key
            parent_key = options.get("parentPrivateKey", options.get("parent_private_key"))
            parent_chain = options.get("parentChain", options.get("parent_chain"))
            child_kid = options.get("childKid", options.get("child_kid"))
            child_scope = options.get("childScope", options.get("child_scope"))
            grant_id = options.get("grantId", options.get("grant_id", grant_id))
            not_before = options.get("notBefore", options.get("not_before", not_before))
            expires_at = options.get("expiresAt", options.get("expires_at", expires_at))
    if not parent_chain:
        raise ValueError("subagent_handoff_requires_parent_chain")
    if not isinstance(parent_key, dict) or not isinstance(child_scope, dict) or not isinstance(child_kid, str):
        raise ValueError("subagent_handoff_invalid_input")
    parent_priv = parent_key["privateKey"] if "privateKey" in parent_key else parent_key
    parent_grant = parent_chain[-1]
    if parent_grant["body"]["subject_kid"] != parent_priv["kid"]:
        raise ValueError("subagent_handoff_signer_mismatch")
    chain = attenuate_delegation(
        parent_priv,
        parent_chain,
        child_kid,
        child_scope,
        grant_id=grant_id,
        not_before=not_before,
        expires_at=expires_at,
    )
    return {
        "chain": chain,
        "child_grant": chain[-1],
        "childGrant": chain[-1],
        "parent_grant": parent_grant,
        "parentGrant": parent_grant,
    }


def verify_sub_agent_handoff(
    parent_chain: list[dict[str, Any]],
    child_chain: list[dict[str, Any]],
    directory: dict[str, Any] | None = None,
    *,
    now: str | None = None,
) -> dict[str, Any]:
    """Verifies a child chain cryptographically attenuates a known parent chain."""
    if not parent_chain:
        return {"valid": False, "error": "missing_parent_chain"}
    if len(child_chain) <= len(parent_chain):
        return {"valid": False, "error": "handoff_did_not_extend_chain"}
    for parent, child in zip(parent_chain, child_chain):
        if (
            parent["body"]["grant_id"] != child["body"]["grant_id"]
            or delegation_grant_sha256(parent) != delegation_grant_sha256(child)
        ):
            return {"valid": False, "error": "handoff_chain_prefix_mismatch"}
    if directory is None:
        return {"valid": False, "error": "missing_principal_directory"}
    verified = verify_delegation_chain(child_chain, directory, now=now)
    if not verified["valid"]:
        return {"valid": False, "error": verified.get("error", "delegation_verification_failed")}
    return {"valid": True}
