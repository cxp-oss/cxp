"""PostgreSQL / SQL driver execution-sink enforcement backed by CXP.

No ``pg`` / driver package import is required. CXP sits at the query choke point
(a bare ``query(sql, params)`` function or a client exposing ``query`` and an
optional ``transaction``) and evaluates a deterministic SQL call before any
statement reaches the socket. Denied calls raise ``CxpAdapterDeniedError`` and
never run.
"""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from typing import Any, Callable

from ..policy import ArgumentPredicate, ToolPolicyContract, lookup_tool_policy_contract
from ..wrappers import (
    CxpAdapterDeniedError,
    CxpLocalGate,
    _is_denied,
    build_mcp_tool_call_payload,
    create_adapter_gate,
)

__all__ = [
    "CXP_POSTGRES_CALL_RPC_ID",
    "DEFAULT_POSTGRES_TOOL",
    "build_postgres_payload",
    "build_postgres_tool_policy",
    "evaluate_postgres_query",
    "wrap_postgres_client",
    "wrap_postgres_query",
]

CXP_POSTGRES_CALL_RPC_ID = "cxp_postgres_call"
DEFAULT_POSTGRES_TOOL = "postgres.query"

_SQL_READ_FORBIDDEN = (
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|MERGE|REPLACE|CALL|EXEC|EXECUTE|COPY|VACUUM|ATTACH|DETACH|PRAGMA|SET|LOCK|COMMIT|ROLLBACK|DO|PREPARE|DEALLOCATE|LOAD|REINDEX|CLUSTER|DISCARD|RESET|LISTEN|NOTIFY)\b"
)
_SQL_WRITE_FORBIDDEN = (
    r"\b(DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|ATTACH|DETACH|VACUUM|PRAGMA|DO|PREPARE|DEALLOCATE|LOAD|REINDEX|CLUSTER|DISCARD|RESET|LISTEN|NOTIFY)\b"
)
_SQL_SINGLE_STATEMENT = r";\s*\S"
_UNSET = object()


def build_postgres_tool_policy(
    tool_name: str = DEFAULT_POSTGRES_TOOL, allow_sql: str = "read"
) -> ToolPolicyContract:
    """Builds the server-bound ToolPolicyContract for a normalized SQL verb mode."""
    predicates: list[ArgumentPredicate] = []
    if allow_sql == "read":
        predicates.append(
            ArgumentPredicate(
                path="sql", op="not_regex", normalize="sql", value=_SQL_READ_FORBIDDEN
            )
        )
        predicates.append(
            ArgumentPredicate(
                path="sql", op="not_regex", normalize="sql", value=_SQL_SINGLE_STATEMENT
            )
        )
        predicates.append(
            ArgumentPredicate(
                path="sql", op="regex", normalize="sql", value=r"^(SELECT|WITH)\b"
            )
        )
    elif allow_sql == "write":
        predicates.append(
            ArgumentPredicate(
                path="sql", op="not_regex", normalize="sql", value=_SQL_WRITE_FORBIDDEN
            )
        )
        predicates.append(
            ArgumentPredicate(
                path="sql", op="not_regex", normalize="sql", value=_SQL_SINGLE_STATEMENT
            )
        )
        predicates.append(
            ArgumentPredicate(
                path="sql",
                op="regex",
                normalize="sql",
                value=r"^(SELECT|WITH|INSERT|UPDATE|DELETE|MERGE|REPLACE)\b",
            )
        )
    elif allow_sql != "ddl":
        raise ValueError(f"Invalid CXP postgres allowSql mode: {allow_sql}")
    return ToolPolicyContract(tool=tool_name, predicates=tuple(predicates))


def _normalize_params(params: Any) -> list[Any]:
    if params is None:
        return []
    out: list[Any] = []
    for value in params:
        if value is None or isinstance(value, (str, int, float, bool)):
            out.append(value)
        else:
            out.append(str(value))
    return out


def build_postgres_payload(
    call: Mapping[str, Any],
    *,
    tool_name: str = DEFAULT_POSTGRES_TOOL,
    env: str | None = None,
    max_rows: int | None = None,
    database: str | None = None,
) -> dict[str, Any]:
    args: dict[str, Any] = {
        "sql": call.get("sql", ""),
        "params": _normalize_params(call.get("params")),
        "env": env if env is not None else "default",
    }
    if database is not None:
        args["database"] = database
    if max_rows is not None:
        args["row_cap"] = max_rows
    return build_mcp_tool_call_payload(
        tool_name, args, rpc_id=CXP_POSTGRES_CALL_RPC_ID
    )


def _coerce_gate(gate: Any) -> CxpLocalGate:
    if isinstance(gate, CxpLocalGate):
        return gate
    if isinstance(gate, Mapping):
        return create_adapter_gate(dict(gate))
    inner = getattr(gate, "gate", None)
    if isinstance(inner, CxpLocalGate):
        return inner
    if gate is None:
        raise ValueError("postgres adapter requires a CxpLocalGate or adapter options mapping")
    raise TypeError("Expected a CxpLocalGate or adapter options mapping")


def evaluate_postgres_query(
    call: Mapping[str, Any],
    gate: Any,
    incoming_mandate: dict[str, Any] | None = None,
    *,
    tool_name: str = DEFAULT_POSTGRES_TOOL,
    env: str | None = None,
    max_rows: int | None = None,
    database: str | None = None,
) -> dict[str, Any]:
    """Evaluates a SQL call through a CXP gate without throwing on DENY."""
    compiled = _coerce_gate(gate)
    payload = build_postgres_payload(
        call,
        tool_name=tool_name,
        env=env,
        max_rows=max_rows,
        database=database,
    )
    return compiled.evaluate_payload(payload, incoming_mandate)


class _PostgresRuntime:
    def __init__(
        self,
        gate: CxpLocalGate,
        *,
        tool_name: str,
        env: str | None,
        max_rows: int | None,
        database: str | None,
        resolve_mandate: Callable[[Mapping[str, Any]], dict[str, Any] | None] | None,
    ) -> None:
        self.gate = gate
        self.tool_name = tool_name
        self.env = env
        self.max_rows = max_rows
        self.database = database
        self.resolve_mandate = resolve_mandate

    def payload(self, call: Mapping[str, Any]) -> dict[str, Any]:
        return build_postgres_payload(
            call,
            tool_name=self.tool_name,
            env=self.env,
            max_rows=self.max_rows,
            database=self.database,
        )


def _pop_alias(opts: dict[str, Any], *keys: str, default: Any = _UNSET) -> Any:
    for key in keys:
        if key in opts:
            return opts.pop(key)
    return default


def _build_runtime(
    options: Any,
    existing_gate: CxpLocalGate | None,
    *,
    tool_name: str | None,
    env: str | None,
    max_rows: int | None,
    database: str | None,
    allow_sql: str | None,
    resolve_mandate: Callable[..., Any] | None,
) -> _PostgresRuntime:
    gate: CxpLocalGate | None = None
    opts: dict[str, Any] | None = None
    if existing_gate is not None:
        gate = _coerce_gate(existing_gate)
    if isinstance(options, CxpLocalGate) or hasattr(options, "gate"):
        if gate is None:
            gate = _coerce_gate(options)
    elif isinstance(options, Mapping):
        opts = dict(options)
        mapped_tool = _pop_alias(opts, "toolName", "tool_name", default=_UNSET)
        if tool_name is None and mapped_tool is not _UNSET:
            tool_name = mapped_tool
        mapped_env = _pop_alias(opts, "env", default=_UNSET)
        if env is None and mapped_env is not _UNSET:
            env = mapped_env
        mapped_rows = _pop_alias(opts, "maxRows", "max_rows", default=_UNSET)
        if max_rows is None and mapped_rows is not _UNSET:
            max_rows = mapped_rows
        mapped_db = _pop_alias(opts, "database", default=_UNSET)
        if database is None and mapped_db is not _UNSET:
            database = mapped_db
        mapped_sql = _pop_alias(opts, "allowSql", "allow_sql", default=_UNSET)
        if allow_sql is None and mapped_sql is not _UNSET:
            allow_sql = mapped_sql
        mapped_resolver = _pop_alias(opts, "resolveMandate", "resolve_mandate", default=_UNSET)
        if resolve_mandate is None and mapped_resolver is not _UNSET:
            resolve_mandate = mapped_resolver
        if gate is None:
            resolved_tool = tool_name or DEFAULT_POSTGRES_TOOL
            if allow_sql is not None:
                raw_policies = _pop_alias(opts, "toolPolicies", "tool_policies", default=None)
                policies = dict(raw_policies or {})
                if lookup_tool_policy_contract(policies, resolved_tool) is None:
                    policies[resolved_tool] = build_postgres_tool_policy(resolved_tool, allow_sql)
                opts["tool_policies"] = policies
            gate = create_adapter_gate(opts)
    elif options is None and gate is not None:
        pass
    elif options is None:
        raise ValueError("postgres adapter requires a CxpLocalGate or adapter options mapping")
    else:
        raise TypeError("Expected a CxpLocalGate or adapter options mapping")

    assert gate is not None
    resolved_tool = tool_name or DEFAULT_POSTGRES_TOOL
    if allow_sql is not None and (
        existing_gate is not None or isinstance(options, CxpLocalGate) or hasattr(options, "gate")
    ):
        current = gate.tool_policies
        if current is None:
            raise ValueError(
                "postgres adapter allowSql with existing gate requires toolPolicies"
            )
        if lookup_tool_policy_contract(current, resolved_tool) is None:
            merged = dict(current)
            merged[resolved_tool] = build_postgres_tool_policy(resolved_tool, allow_sql)
            gate.tool_policies = merged

    return _PostgresRuntime(
        gate,
        tool_name=resolved_tool,
        env=env,
        max_rows=max_rows,
        database=database,
        resolve_mandate=resolve_mandate,
    )


def _cap_rows(result: Any, max_rows: int | None) -> Any:
    if max_rows is None or not isinstance(result, Mapping):
        return result
    rows = result.get("rows")
    if not isinstance(rows, list) or len(rows) <= max_rows:
        return result
    out = dict(result)
    out["rows"] = rows[:max_rows]
    return out


async def _await_and_cap(awaitable: Any, max_rows: int | None) -> Any:
    return _cap_rows(await awaitable, max_rows)


def _guard_query_fn(runtime: _PostgresRuntime, query_fn: Callable[..., Any]) -> Callable[..., Any]:
    def guarded(sql: str, params: Any = None) -> Any:
        call = {"sql": sql, "params": params if params is not None else []}
        payload = runtime.payload(call)
        has_resolver = runtime.resolve_mandate is not None
        mandate = None
        if has_resolver:
            try:
                mandate = runtime.resolve_mandate(call)
            except Exception:
                rejected = runtime.gate.evaluate_rejected(
                    payload, "mandate_resolve_failed"
                )
                raise CxpAdapterDeniedError(rejected) from None
        if has_resolver and mandate is None:
            result = runtime.gate.evaluate_missing_mandate(payload)
        else:
            result = runtime.gate.evaluate_payload(payload, mandate)
        if _is_denied(result):
            raise CxpAdapterDeniedError(result)
        call_params = params if params is not None else []
        out = query_fn(sql, call_params)
        if inspect.isawaitable(out):
            return _await_and_cap(out, runtime.max_rows)
        return _cap_rows(out, runtime.max_rows)

    return guarded


class _WrappedPostgresClient:
    """Proxy over a pg-like client with guarded query and transaction methods."""

    def __init__(self, client: Any, runtime: _PostgresRuntime) -> None:
        self._client = client
        self._runtime = runtime

    def __getattr__(self, item: str) -> Any:
        original = getattr(self._client, item)
        if item == "query" and callable(original):
            return _guard_query_fn(self._runtime, original)
        if item == "transaction" and callable(original):
            def guarded_transaction(fn: Callable[[Any], Any]) -> Any:
                def wrapped_fn(q_original: Callable[..., Any]) -> Any:
                    return fn(_guard_query_fn(self._runtime, q_original))

                return original(wrapped_fn)

            return guarded_transaction
        return original


def wrap_postgres_query(
    query_fn: Callable[..., Any],
    options: Any,
    existing_gate: CxpLocalGate | None = None,
    *,
    tool_name: str | None = None,
    env: str | None = None,
    max_rows: int | None = None,
    database: str | None = None,
    allow_sql: str | None = None,
    resolve_mandate: Callable[[Mapping[str, Any]], dict[str, Any] | None] | None = None,
) -> Callable[..., Any]:
    """Wraps a bare ``query(sql, params)`` function with CXP enforcement."""
    runtime = _build_runtime(
        options,
        existing_gate,
        tool_name=tool_name,
        env=env,
        max_rows=max_rows,
        database=database,
        allow_sql=allow_sql,
        resolve_mandate=resolve_mandate,
    )
    return _guard_query_fn(runtime, query_fn)


def wrap_postgres_client(
    client: Any,
    options: Any,
    existing_gate: CxpLocalGate | None = None,
    *,
    tool_name: str | None = None,
    env: str | None = None,
    max_rows: int | None = None,
    database: str | None = None,
    allow_sql: str | None = None,
    resolve_mandate: Callable[[Mapping[str, Any]], dict[str, Any] | None] | None = None,
) -> Any:
    """Wraps a ``pg``-like client (``query`` and optional ``transaction``)."""
    runtime = _build_runtime(
        options,
        existing_gate,
        tool_name=tool_name,
        env=env,
        max_rows=max_rows,
        database=database,
        allow_sql=allow_sql,
        resolve_mandate=resolve_mandate,
    )
    return _WrappedPostgresClient(client, runtime)
