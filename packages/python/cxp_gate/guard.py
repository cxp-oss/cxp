"""Ergonomic one-call guard facade for Python MCP tool registries.

Thin resolver over the existing adapter gate: resolves store DSNs fail-closed,
maps ``pq_mode`` to the required hybrid algorithm, translates per-tool
budgets/SQL/role policy into server-bound Tool Policy Contracts, and delegates
evaluation to ``create_adapter_gate`` so receipts stay canonical and verifiable.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import sys
import threading
import time
from typing import Any, Callable

from .crypto import (
    generate_key_pair,
    get_mldsa65_backend,
    get_mldsa87_backend,
    has_native_mldsa65,
    has_native_mldsa87,
)
from .gate import (
    InMemoryNonceStore,
    InMemoryVelocityTracker,
    public_key_to_principal_entry,
)
from .merkle import build_merkle_tree, sign_tree_head
from .gate_store import create_postgres_stores, create_redis_stores
from .policy import ArgumentPredicate, MonetaryExtractorContract, ToolPolicyContract
from .wrappers import (
    CxpLocalGate,
    McpGateMiddleware,
    _base36,
    _is_denied,
    attenuate_sub_agent_handoff,
    build_mcp_tool_call_payload,
    create_adapter_gate,
)


class GuardConfigurationError(RuntimeError, ValueError):
    """Raised when guard store or PQ configuration cannot resolve fail-closed."""


DEFAULT_ALLOWED_ENVS = (
    "unspecified",
    "default",
    "dev",
    "development",
    "staging",
    "stage",
    "prod",
    "production",
    "test",
    "testing",
    "local",
)

HIGH_FINITE_CAP = 1e12
HIGH_CALL_CAP = 1_000_000

_pq_diagnostic_logged = False
_pq_log_lock = threading.Lock()


def _log_pq_diagnostic(algorithm: str) -> None:
    global _pq_diagnostic_logged
    with _pq_log_lock:
        if _pq_diagnostic_logged:
            return
        _pq_diagnostic_logged = True
    if os.environ.get("CXP_DEBUG") != "1":
        return
    is_87 = algorithm == "hybrid-ecdsa-p384-mldsa87"
    backend = get_mldsa87_backend() if is_87 else get_mldsa65_backend()
    label = "ML-DSA-87" if is_87 else "ML-DSA-65"
    sys.stderr.write(f"[cxp] {label} backend: {backend}\n")
    sys.stderr.flush()


class _RemoteLoop:
    """Runs async Redis/PostgreSQL store calls on a dedicated background loop."""

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(
            target=self._run, name="cxp-guard-store", daemon=True
        )
        self._thread.start()
        self._ready.wait()
        self._closed = False

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._ready.set()
        self._loop.run_forever()

    def run(self, coro: Any) -> Any:
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return future.result()

    def bind(self, *, register_hooks: bool = True) -> Any:
        """Context manager binding this guard for CrewAI tool-call hooks."""
        from .adapters.crewai import bind as crewai_bind

        return crewai_bind(self, register_hooks=register_hooks)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=2.0)
        try:
            self._loop.close()
        except Exception:
            pass


def resolve_stores(store: Any = "memory") -> dict[str, Any]:
    """Resolve a store DSN fail-closed.

    Only the literal ``"memory"`` selects in-process stores. Redis/PostgreSQL
    must answer a liveness probe at bootstrap or this raises.
    """
    if store == "memory":
        nonce_store = InMemoryNonceStore()
        velocity_tracker = InMemoryVelocityTracker()
        return {
            "nonce_store": nonce_store,
            "velocity_tracker": velocity_tracker,
            "nonceStore": nonce_store,
            "velocityTracker": velocity_tracker,
            "close": None,
            "loop": None,
        }
    if not isinstance(store, str):
        raise GuardConfigurationError("CXP guard store DSN must be a string")
    if store.startswith(("redis://", "rediss://")):
        loop = _RemoteLoop()
        stores: dict[str, Any] | None = None
        try:
            stores = create_redis_stores({"url": store})
            pong = loop.run(stores["client"].command(["PING"]))
            if pong != "PONG":
                raise RuntimeError(f"Redis PING returned unexpected reply: {pong!r}")
        except Exception as exc:
            if stores is not None:
                try:
                    loop.run(stores["close"]())
                except Exception:
                    pass
            loop.close()
            raise GuardConfigurationError(
                f"CXP guard store unreachable (redis): {exc}"
            ) from exc
        assert stores is not None
        return {
            "nonce_store": stores["nonceStore"],
            "velocity_tracker": stores["velocityTracker"],
            "nonceStore": stores["nonceStore"],
            "velocityTracker": stores["velocityTracker"],
            "close": stores["close"],
            "loop": loop,
        }
    if store.startswith(("postgres://", "postgresql://")):
        loop = _RemoteLoop()
        stores = None
        try:
            stores = create_postgres_stores({"connectionString": store})
            loop.run(stores["client"].query("SELECT 1"))
        except Exception as exc:
            if stores is not None:
                try:
                    loop.run(stores["close"]())
                except Exception:
                    pass
            loop.close()
            raise GuardConfigurationError(
                f"CXP guard store unreachable (postgres): {exc}"
            ) from exc
        assert stores is not None
        return {
            "nonce_store": stores["nonceStore"],
            "velocity_tracker": stores["velocityTracker"],
            "nonceStore": stores["nonceStore"],
            "velocityTracker": stores["velocityTracker"],
            "close": stores["close"],
            "loop": loop,
        }
    raise GuardConfigurationError(
        f"Unsupported CXP guard store DSN: {store} "
        '(expected "memory", redis://, postgres://, or postgresql://)'
    )


def _validate_non_negative_finite(name: str, value: Any) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or float(value) < 0
    ):
        raise GuardConfigurationError(
            f"CXP guard {name} must be a non-negative finite number"
        )
    return float(value)


_READ_SQL_DENY = (
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|MERGE|"
    r"REPLACE|CALL|EXEC|EXECUTE|COPY|VACUUM|ATTACH|DETACH|PRAGMA|SET|LOCK|"
    r"COMMIT|ROLLBACK)\b"
)
_WRITE_SQL_DENY = (
    r"\b(DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|ATTACH|DETACH|VACUUM|PRAGMA)\b"
)


def _build_tool_policies(
    tools: Any,
    global_cap: float,
    budget_provided: bool,
) -> dict[str, ToolPolicyContract] | None:
    if tools is None:
        return None
    if not isinstance(tools, dict):
        raise GuardConfigurationError("CXP guard tools must be a mapping")
    if not tools:
        return None
    policies: dict[str, ToolPolicyContract] = {}
    for tool, cfg in tools.items():
        if not isinstance(tool, str) or not tool.strip():
            raise GuardConfigurationError("CXP guard tool names must be strings")
        if not isinstance(cfg, dict):
            raise GuardConfigurationError(
                f"CXP guard tool policy for {tool} must be a mapping"
            )
        predicates: list[ArgumentPredicate] = []
        monetary: MonetaryExtractorContract | None = None
        cap = cfg.get("maxAmountUsd", cfg.get("max_amount_usd"))
        if cap is not None:
            cap_value = _validate_non_negative_finite(f"tools.{tool}.maxAmountUsd", cap)
            monetary = MonetaryExtractorContract(path="amount_usd", scale=1.0)
            if not budget_provided or cap_value < global_cap:
                predicates.append(
                    ArgumentPredicate(path="amount_usd", op="lte", value=cap_value)
                )
        allow_sql = cfg.get("allowSql", cfg.get("allow_sql"))
        if allow_sql is not None:
            if allow_sql == "read":
                predicates.append(
                    ArgumentPredicate(
                        path="sql",
                        op="not_regex",
                        value=_READ_SQL_DENY,
                        normalize="sql",
                    )
                )
                predicates.append(
                    ArgumentPredicate(
                        path="sql",
                        op="regex",
                        value=r"^(SELECT|WITH)\b",
                        normalize="sql",
                    )
                )
            elif allow_sql == "write":
                predicates.append(
                    ArgumentPredicate(
                        path="sql",
                        op="not_regex",
                        value=_WRITE_SQL_DENY,
                        normalize="sql",
                    )
                )
                predicates.append(
                    ArgumentPredicate(
                        path="sql",
                        op="regex",
                        value=r"^(SELECT|WITH|INSERT|UPDATE|DELETE|MERGE|REPLACE)\b",
                        normalize="sql",
                    )
                )
            elif allow_sql != "ddl":
                raise GuardConfigurationError(
                    f"Invalid CXP guard allowSql mode for {tool}: {allow_sql}"
                )
        roles = cfg.get("roles")
        if roles is not None:
            if not isinstance(roles, (list, tuple)):
                raise GuardConfigurationError(
                    f"CXP guard tools.{tool}.roles must be a list"
                )
            predicates.append(
                ArgumentPredicate(path="role", op="in", value=list(roles))
            )
        if monetary is not None or predicates:
            policies[tool] = ToolPolicyContract(
                tool=tool,
                monetary=monetary,
                predicates=tuple(predicates),
            )
    return policies or None


def _evaluate_sync_or_remote(
    gate: CxpLocalGate,
    stores: dict[str, Any],
    payload: dict[str, Any],
    mandate: dict[str, Any] | None,
) -> dict[str, Any]:
    loop: _RemoteLoop | None = stores.get("loop")
    if loop is None:
        return gate.evaluate_payload(payload, mandate)
    return loop.run(gate.evaluate_payload_async(payload, mandate))


class GuardProtectedMcpServer:
    """MCP tool registry protected by the ergonomic guard facade."""

    def __init__(
        self,
        handlers: dict[str, Callable[[dict[str, Any]], Any]],
        gate: CxpLocalGate,
        stores: dict[str, Any],
        *,
        require_mandate: bool = False,
    ) -> None:
        self._handlers = dict(handlers)
        self._stores = stores
        self.gate = gate
        self.require_mandate = require_mandate
        self.middleware = McpGateMiddleware(gate, require_mandate=require_mandate)
        self._receipts: list[dict[str, Any]] = []
        self.tools = {
            name: (lambda args, _name=name: self.call_tool(_name, args))
            for name in self._handlers
        }
        self._closed = False

    def _recorded_result(self, name: str, arguments: dict[str, Any], mandate: Any, rpc_id: Any) -> dict[str, Any]:
        resolved_id = (
            rpc_id
            if rpc_id is not None
            else f"mcp_{_base36(int(time.time() * 1000))}"
        )
        payload = build_mcp_tool_call_payload(
            name, arguments if isinstance(arguments, dict) else {}, rpc_id=resolved_id
        )
        result = _evaluate_sync_or_remote(self.gate, self._stores, payload, mandate)
        if isinstance(result.get("receipt"), dict):
            self._receipts.append(result["receipt"])
        return result

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        mandate: dict[str, Any] | None = None,
        rpc_id: str | int | None = None,
    ) -> dict[str, Any]:
        args = arguments if isinstance(arguments, dict) else {}
        result = self._recorded_result(name, args, mandate, rpc_id)
        receipt = result.get("receipt")
        receipt_sha256 = result.get("receiptSha256", result.get("receipt_sha256"))
        if _is_denied(result):
            body = {
                "decision": result.get("decision") or "DENY",
                "reason": result.get("reason"),
                "receipt_sha256": receipt_sha256,
                "receipt": receipt,
            }
            return {
                **body,
                "isError": True,
                "content": [{"type": "text", "text": json.dumps(body)}],
                "structuredContent": body,
            }
        handler = self._handlers.get(name)
        if handler is None:
            return {
                "isError": True,
                "content": [
                    {"type": "text", "text": json.dumps({"error": f"unknown_tool:{name}"})}
                ],
            }
        value = handler(args)
        if isinstance(value, dict) and "content" in value:
            base = dict(value)
        else:
            text = value if isinstance(value, str) else json.dumps(value)
            base = {"content": [{"type": "text", "text": text}]}
        return {
            **base,
            "decision": result.get("decision") or "ALLOW",
            "reason": result.get("reason"),
            "receipt_sha256": receipt_sha256,
            "receipt": receipt,
        }

    callTool = call_tool

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        loop: _RemoteLoop | None = self._stores.get("loop")
        if loop is not None:
            close_fn = self._stores.get("close")
            if close_fn is not None:
                try:
                    loop.run(close_fn())
                except Exception:
                    pass
            loop.close()

    @property
    def gate_public_key(self) -> dict[str, Any] | None:
        return getattr(self.gate, "gate_public_key", None)

    @property
    def gatePublicKey(self) -> dict[str, Any] | None:
        return self.gate_public_key

    @property
    def ml_dsa65_backend(self) -> str:
        return get_mldsa65_backend()

    @property
    def mlDsa65Backend(self) -> str:
        return self.ml_dsa65_backend

    def export_merkle_batch(
        self,
        *,
        ledger_id: str = "cxp_guard",
        timestamp: str | None = None,
        signing_key: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build a Merkle tree over collected receipts and sign its tree head."""
        receipts = list(self._receipts)
        tree = build_merkle_tree(receipts)
        key = signing_key if signing_key is not None else self.gate.gate_private_key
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

    exportMerkleBatch = export_merkle_batch

    def attenuate(
        self,
        child_kid: str,
        child_scope: dict[str, Any],
        *,
        grant_id: str | None = None,
        not_before: str | None = None,
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        """Mint a strictly narrower child delegation chain (fails closed on widening)."""
        return attenuate_sub_agent_handoff(
            self.gate.agent_private_key,
            list(self.gate.delegation_chain),
            child_kid,
            child_scope,
            grant_id=grant_id,
            not_before=not_before,
            expires_at=expires_at,
        )

    def child_gate(
        self,
        child_scope: dict[str, Any],
        *,
        child_kid: str | None = None,
        grant_id: str | None = None,
        expires_at: str | None = None,
    ) -> CxpLocalGate:
        """Generate a child key and return a gate bound to its narrowed chain."""
        parent_alg = self.gate.agent_private_key.get("alg")
        kid = child_kid or "cxp_child_agent"
        child_key = generate_key_pair(kid=kid, alg=parent_alg)
        handoff = self.attenuate(
            kid,
            child_scope,
            grant_id=grant_id,
            expires_at=expires_at,
        )
        parent_body = self.gate.delegation_chain[-1]["body"]
        child_entry = public_key_to_principal_entry(
            child_key["publicKey"],
            "ai-agent",
            not_before=parent_body["not_before"],
            not_after=parent_body["expires_at"],
        )
        directory = self.gate.resolve_directory()
        existing = {k.get("kid") for k in directory.get("keys", [])}
        if kid not in existing:
            directory = {
                **directory,
                "keys": [*directory.get("keys", []), child_entry],
            }
        return CxpLocalGate(
            agent_key=child_key,
            delegation_chain=list(handoff["chain"]),
            gate_key=self.gate.gate_key,
            directory=directory,
            mode=self.gate.mode,
            nonce_store=self.gate.nonce_store,
            velocity_tracker=self.gate.velocity_tracker,
            tool_policies=self.gate.tool_policies,
            require_tool_policy_contract=self.gate.require_tool_policy_contract,
            ttl_seconds=self.gate.ttl_seconds,
            require_mandate=self.gate.require_mandate,
            algorithm=parent_alg,
        )

    childGate = child_gate


def _protect_mcp_server_guard(
    handlers: dict[str, Callable[[dict[str, Any]], Any]],
    *,
    store: Any = "memory",
    pq_mode: str = "compliance",
    budget_usd: float | None = None,
    window_seconds: int = 60,
    require_mandate: bool = False,
    require_native_pq: bool = False,
    tools: dict[str, Any] | None = None,
) -> GuardProtectedMcpServer:
    """Protect an MCP tool registry in one call, fail-closed by default."""
    if not isinstance(handlers, dict) or not handlers:
        raise GuardConfigurationError(
            "CXP guard protect_mcp_server requires at least one tool handler"
        )
    for name, handler in handlers.items():
        if not isinstance(name, str) or not callable(handler):
            raise GuardConfigurationError(
                "CXP guard handlers must map tool names to callables"
            )
    if pq_mode not in ("compliance", "cnsa20", "classical"):
        raise GuardConfigurationError(f"Unknown CXP guard pq_mode: {pq_mode}")
    if pq_mode == "classical":
        raise GuardConfigurationError(
            'CXP guard pq_mode "classical" is not permitted: CXP-001 requires '
            "hybrid post-quantum signatures for machine principals"
        )
    algorithm = (
        "hybrid-ecdsa-p384-mldsa87"
        if pq_mode == "cnsa20"
        else "hybrid-ecdsa-p256-mldsa65"
    )
    _log_pq_diagnostic(algorithm)
    if require_native_pq:
        if algorithm == "hybrid-ecdsa-p384-mldsa87":
            if not has_native_mldsa87():
                raise GuardConfigurationError(
                    "CXP guard require_native_pq requires a native ML-DSA-87 binding"
                )
        elif not has_native_mldsa65():
            raise GuardConfigurationError(
                "CXP guard require_native_pq requires a native ML-DSA-65 binding"
            )

    budget_provided = budget_usd is not None
    global_cap = (
        _validate_non_negative_finite("budget_usd", budget_usd)
        if budget_provided
        else HIGH_FINITE_CAP
    )
    if (
        isinstance(window_seconds, bool)
        or not isinstance(window_seconds, int)
        or window_seconds < 1
    ):
        raise GuardConfigurationError(
            "CXP guard window_seconds must be a positive integer"
        )

    policies = _build_tool_policies(tools, global_cap, budget_provided)
    scope = {
        "allowed_tools": list(handlers.keys()),
        "allowed_envs": list(DEFAULT_ALLOWED_ENVS),
        "max_amount_usd": global_cap,
        "max_window_spend_usd": global_cap,
        "max_calls_per_window": HIGH_CALL_CAP,
        "window_seconds": window_seconds,
        "require_human_quorum": False,
    }
    stores = resolve_stores(store)
    gate_options: dict[str, Any] = {
        "scope": scope,
        "algorithm": algorithm,
        "nonce_store": stores["nonce_store"],
        "velocity_tracker": stores["velocity_tracker"],
        "require_mandate": bool(require_mandate),
    }
    if policies is not None:
        gate_options["tool_policies"] = policies
    try:
        gate = create_adapter_gate(gate_options)
    except Exception:
        loop: _RemoteLoop | None = stores.get("loop")
        close_fn = stores.get("close")
        if loop is not None:
            if close_fn is not None:
                try:
                    loop.run(close_fn())
                except Exception:
                    pass
            loop.close()
        raise
    return GuardProtectedMcpServer(
        handlers, gate, stores, require_mandate=bool(require_mandate)
    )


_GUARD_ONLY_KEYS = {
    "store",
    "pq_mode",
    "pqMode",
    "budget_usd",
    "budgetUsd",
    "window_seconds",
    "windowSeconds",
    "require_native_pq",
    "requireNativePq",
    "tools",
}


def protect_mcp_server(
    handlers: dict[str, Callable[[dict[str, Any]], Any]],
    options_or_gate: Any = None,
    **kwargs: Any,
) -> Any:
    """One-call guard facade, also accepting legacy adapter gate arguments."""

    def _run_guard(raw: dict[str, Any]) -> GuardProtectedMcpServer:
        mapped = {
            "store": raw.get("store", "memory"),
            "pq_mode": raw.get("pq_mode", raw.get("pqMode", "compliance")),
            "budget_usd": raw.get("budget_usd", raw.get("budgetUsd")),
            "window_seconds": raw.get("window_seconds", raw.get("windowSeconds", 60)),
            "require_mandate": raw.get(
                "require_mandate", raw.get("requireMandate", False)
            ),
            "require_native_pq": raw.get(
                "require_native_pq", raw.get("requireNativePq", False)
            ),
            "tools": raw.get("tools"),
        }
        return _protect_mcp_server_guard(handlers, **mapped)

    if isinstance(options_or_gate, CxpLocalGate):
        if kwargs:
            raise TypeError("protect_mcp_server cannot combine a gate with options")
        from .wrappers import protect_mcp_server as _legacy

        return _legacy(handlers, options_or_gate)
    if isinstance(options_or_gate, dict):
        if any(key in options_or_gate for key in _GUARD_ONLY_KEYS):
            merged = dict(options_or_gate)
            merged.update(kwargs)
            return _run_guard(merged)
        if kwargs:
            raise TypeError("protect_mcp_server cannot combine options mappings")
        from .wrappers import protect_mcp_server as _legacy

        return _legacy(handlers, options_or_gate)
    if options_or_gate is not None:
        raise TypeError("Expected adapter options, a CxpLocalGate, or keyword options")
    legacy_only = (
        set(kwargs)
        - _GUARD_ONLY_KEYS
        - {"require_mandate", "requireMandate", "require_native_pq", "requireNativePq"}
    )
    if legacy_only:
        from .wrappers import protect_mcp_server as _legacy

        return _legacy(handlers, kwargs)
    return _run_guard(kwargs)
