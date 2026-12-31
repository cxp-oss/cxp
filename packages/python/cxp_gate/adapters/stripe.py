"""Stripe payments execution-sink enforcement backed by CXP.

No ``stripe`` package import is required. CXP wraps a fetch-like
``(input, init)`` implementation and derives a deterministic
``stripe.<resource>.<action>`` operation from the REST path, method and body
before the request leaves the process. Denied calls raise
``CxpAdapterDeniedError`` and never reach Stripe.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from typing import Any, Callable
from urllib.parse import parse_qsl, urlsplit

from ..canonicalize import parse_json_strict
from ..policy import (
    MonetaryExtractorContract,
    ToolPolicyContract,
    lookup_tool_policy_contract,
)
from ..wrappers import (
    CxpAdapterDeniedError,
    CxpLocalGate,
    _is_denied,
    build_mcp_tool_call_payload,
    create_adapter_gate,
)

__all__ = [
    "CXP_STRIPE_CALL_RPC_ID",
    "DEFAULT_STRIPE_TOOL_PREFIX",
    "FINANCIAL_STRIPE_ACTIONS",
    "FINANCIAL_STRIPE_RESOURCES",
    "build_stripe_monetary_policy",
    "build_stripe_payload",
    "evaluate_stripe_operation",
    "is_financial_stripe_operation",
    "parse_stripe_body",
    "parse_stripe_request",
    "stripe_tool_name",
    "wrap_stripe_fetch",
    "wrap_stripe_sink",
]

CXP_STRIPE_CALL_RPC_ID = "cxp_stripe_call"
DEFAULT_STRIPE_TOOL_PREFIX = "stripe"

FINANCIAL_STRIPE_RESOURCES = frozenset(
    {
        "charges",
        "payment_intents",
        "refunds",
        "payouts",
        "transfers",
        "invoices",
        "subscriptions",
    }
)
FINANCIAL_STRIPE_ACTIONS = frozenset({"create", "update", "capture", "confirm"})

_NUMERIC_FIELDS = frozenset(
    {"amount", "amount_cents", "unit_amount", "unit_amount_decimal"}
)
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_]+$")
_INT_RE = re.compile(r"^-?\d+$")
_UNSET = object()


def _as_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def stripe_tool_name(
    operation: Mapping[str, Any], prefix: str = DEFAULT_STRIPE_TOOL_PREFIX
) -> str:
    return f"{prefix}.{operation['resource']}.{operation['action']}"


def is_financial_stripe_operation(operation: Mapping[str, Any]) -> bool:
    return (
        operation.get("resource") in FINANCIAL_STRIPE_RESOURCES
        and operation.get("action") in FINANCIAL_STRIPE_ACTIONS
    )


def build_stripe_monetary_policy(
    tool: str, allowed_currencies: tuple[str, ...] | list[str] = ("USD",)
) -> ToolPolicyContract:
    return ToolPolicyContract(
        tool=tool,
        monetary=MonetaryExtractorContract(
            path="amount_cents",
            scale=0.01,
            currency_path="currency",
            allowed_currencies=tuple(allowed_currencies),
        ),
    )


def _coerce_numeric(key: str, value: Any) -> Any:
    if (
        isinstance(value, str)
        and (key in _NUMERIC_FIELDS or key.endswith("_amount"))
        and _INT_RE.match(value.strip())
    ):
        return int(value.strip())
    return value


class StripeBodyError(ValueError):
    """Raised when a Stripe request body is malformed or ambiguous."""

    reason = "invalid_stripe_body"

    def __init__(self, detail: str) -> None:
        super().__init__(f"invalid_stripe_body: {detail}")


def _validate_body_value(value: Any, depth: int = 0) -> None:
    if depth > 128:
        raise StripeBodyError("body nesting depth exceeded")
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise StripeBodyError("non-finite number")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise StripeBodyError("body keys must be strings")
            _validate_body_value(item, depth + 1)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _validate_body_value(item, depth + 1)
        return
    raise StripeBodyError("unsupported body value")


def _normalize_body(record: Mapping[str, Any]) -> dict[str, Any]:
    _validate_body_value(record)
    out = {key: _coerce_numeric(key, value) for key, value in record.items()}
    _validate_body_value(out)
    return out


def parse_stripe_body(body: Any) -> dict[str, Any]:
    """Parses a Stripe body (strict JSON, form-encoded, mapping or bytes)."""
    if body is None or body is _UNSET:
        return {}
    if isinstance(body, (bytes, bytearray)):
        try:
            body = bytes(body).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StripeBodyError("invalid UTF-8") from exc
    if isinstance(body, str):
        trimmed = body.strip()
        if not trimmed:
            return {}
        if trimmed.startswith("{") or trimmed.startswith("["):
            try:
                parsed = parse_json_strict(trimmed)
            except (ValueError, TypeError) as exc:
                raise StripeBodyError("malformed JSON") from exc
            if not isinstance(parsed, Mapping):
                raise StripeBodyError("JSON body must be an object")
            return _normalize_body(parsed)
        pairs = parse_qsl(body, keep_blank_values=True)
        out: dict[str, Any] = {}
        seen: set[str] = set()
        for key, value in pairs:
            if key in seen:
                raise StripeBodyError(f"duplicate form key: {key}")
            seen.add(key)
            out[key] = value
        return _normalize_body(out)
    if isinstance(body, Mapping):
        return _normalize_body(body)
    raise StripeBodyError("unsupported body type")


def _get_field(obj: Any, *keys: str, default: Any = _UNSET) -> Any:
    if isinstance(obj, Mapping):
        for key in keys:
            if key in obj:
                return obj[key]
        return default
    for key in keys:
        if hasattr(obj, key):
            value = getattr(obj, key)
            if value is not None:
                return value
    return default


def parse_stripe_request(request: Any) -> dict[str, Any] | None:
    """Parses a Stripe REST path + HTTP method into a canonical operation."""
    raw = _get_field(request, "path")
    if raw is _UNSET or raw is None:
        raw = _get_field(request, "url")
    if not isinstance(raw, str) or not raw:
        return None
    path = raw
    if re.match(r"(?i)^https?://", path):
        try:
            path = urlsplit(path).path
        except ValueError:
            return None
    hash_index = path.find("#")
    if hash_index >= 0:
        path = path[:hash_index]
    query_index = path.find("?")
    if query_index >= 0:
        path = path[:query_index]
    segments = [segment for segment in path.split("/") if segment]
    if len(segments) < 2 or segments[0] not in ("v1", "v2"):
        return None
    rest = segments[1:]
    if len(rest) > 3:
        return None
    resource = rest[0]
    id_value = rest[1] if len(rest) > 1 else ""
    if not _SEGMENT_RE.match(resource):
        return None
    if id_value and not _SEGMENT_RE.match(id_value):
        return None
    sub = rest[2] if len(rest) > 2 else ""
    if sub and not _SEGMENT_RE.match(sub):
        return None

    method_raw = _get_field(request, "method", default="GET")
    if method_raw is None or method_raw is _UNSET:
        method_raw = "GET"
    if not isinstance(method_raw, str):
        return None
    method = method_raw.upper()
    if method in ("GET", "HEAD"):
        action = "list" if len(rest) == 1 else ("get" if len(rest) == 2 else sub)
    elif method == "POST":
        action = "create" if len(rest) == 1 else ("update" if len(rest) == 2 else sub)
    elif method == "DELETE":
        action = "delete"
    elif method in ("PUT", "PATCH"):
        action = "update"
    else:
        return None

    body = _get_field(request, "body", default=None)
    return {
        "resource": resource,
        "action": action,
        "id": id_value,
        "body": parse_stripe_body(body),
    }


def build_stripe_payload(
    operation: Mapping[str, Any],
    *,
    tool_name_prefix: str = DEFAULT_STRIPE_TOOL_PREFIX,
    env: str | None = None,
) -> dict[str, Any]:
    tool = stripe_tool_name(operation, tool_name_prefix)
    args: dict[str, Any] = dict(operation.get("body") or {})
    args["resource"] = operation["resource"]
    args["action"] = operation["action"]
    args["env"] = env if env is not None else "default"
    if operation.get("id"):
        args["id"] = operation["id"]
    if not _as_number(args.get("amount_cents")) and _as_number(args.get("amount")):
        args["amount_cents"] = args["amount"]
    return build_mcp_tool_call_payload(tool, args, rpc_id=CXP_STRIPE_CALL_RPC_ID)


def evaluate_stripe_operation(
    operation: Mapping[str, Any],
    gate: Any,
    incoming_mandate: dict[str, Any] | None = None,
    *,
    tool_name_prefix: str = DEFAULT_STRIPE_TOOL_PREFIX,
    env: str | None = None,
) -> dict[str, Any]:
    """Evaluates a parsed Stripe operation without throwing on DENY."""
    compiled = gate if isinstance(gate, CxpLocalGate) else create_adapter_gate(gate)
    return compiled.evaluate_payload(
        build_stripe_payload(operation, tool_name_prefix=tool_name_prefix, env=env),
        incoming_mandate,
    )


class _StripeRuntime:
    def __init__(
        self,
        gate: CxpLocalGate,
        *,
        tool_name_prefix: str,
        env: str | None,
        allowed_currencies: tuple[str, ...],
        auto_monetary: bool,
        policies: dict[str, Any] | None,
        resolve_mandate: Callable[..., Any] | None,
    ) -> None:
        self.gate = gate
        self.tool_name_prefix = tool_name_prefix
        self.env = env
        self.allowed_currencies = allowed_currencies
        self.auto_monetary = auto_monetary
        self.policies = policies
        self.resolve_mandate = resolve_mandate

    def ensure_policy(self, operation: Mapping[str, Any]) -> None:
        tool = stripe_tool_name(operation, self.tool_name_prefix)
        if (
            self.auto_monetary
            and self.policies is not None
            and is_financial_stripe_operation(operation)
            and lookup_tool_policy_contract(self.policies, tool) is None
        ):
            self.policies[tool] = build_stripe_monetary_policy(
                tool, self.allowed_currencies
            )

    def evaluate(
        self, operation: Mapping[str, Any], mandate: dict[str, Any] | None
    ) -> dict[str, Any]:
        self.ensure_policy(operation)
        payload = build_stripe_payload(
            operation, tool_name_prefix=self.tool_name_prefix, env=self.env
        )
        return self.gate.evaluate_payload(payload, mandate)


def _pop_alias(opts: dict[str, Any], *keys: str, default: Any = _UNSET) -> Any:
    for key in keys:
        if key in opts:
            return opts.pop(key)
    return default


def _build_runtime(
    options: Any,
    existing_gate: CxpLocalGate | None,
    *,
    tool_name_prefix: str | None,
    env: str | None,
    allowed_currencies: tuple[str, ...] | list[str] | None,
    monetary: bool | None,
    resolve_mandate: Callable[..., Any] | None,
) -> _StripeRuntime:
    gate: CxpLocalGate | None = None
    policies: dict[str, Any] | None = None
    if existing_gate is not None:
        gate = existing_gate if isinstance(existing_gate, CxpLocalGate) else create_adapter_gate(existing_gate)
    if isinstance(options, CxpLocalGate) or hasattr(options, "gate"):
        if gate is None:
            gate = options if isinstance(options, CxpLocalGate) else getattr(options, "gate")
    elif isinstance(options, Mapping):
        opts = dict(options)
        mapped_prefix = _pop_alias(opts, "toolNamePrefix", "tool_name_prefix", default=_UNSET)
        if tool_name_prefix is None and mapped_prefix is not _UNSET:
            tool_name_prefix = mapped_prefix
        mapped_env = _pop_alias(opts, "env", default=_UNSET)
        if env is None and mapped_env is not _UNSET:
            env = mapped_env
        mapped_cur = _pop_alias(opts, "allowedCurrencies", "allowed_currencies", default=_UNSET)
        if allowed_currencies is None and mapped_cur is not _UNSET:
            allowed_currencies = mapped_cur
        mapped_mon = _pop_alias(opts, "monetary", default=_UNSET)
        if monetary is None and mapped_mon is not _UNSET:
            monetary = mapped_mon
        mapped_resolver = _pop_alias(opts, "resolveMandate", "resolve_mandate", default=_UNSET)
        if resolve_mandate is None and mapped_resolver is not _UNSET:
            resolve_mandate = mapped_resolver
        if gate is None:
            raw_policies = _pop_alias(opts, "toolPolicies", "tool_policies", default=None)
            policies = dict(raw_policies or {})
            opts["tool_policies"] = policies
            gate = create_adapter_gate(opts)
    elif options is None and gate is not None:
        pass
    elif options is None:
        raise ValueError("stripe adapter requires a CxpLocalGate or adapter options mapping")
    else:
        raise TypeError("Expected a CxpLocalGate or adapter options mapping")

    currencies = tuple(allowed_currencies) if allowed_currencies is not None else ("USD",)
    auto_monetary = True if monetary is None else bool(monetary)
    if gate is None:
        raise ValueError("stripe adapter requires a gate")
    existing_policies = gate.tool_policies
    policies = dict(existing_policies) if isinstance(existing_policies, Mapping) else {}
    gate.tool_policies = policies
    return _StripeRuntime(
        gate,
        tool_name_prefix=tool_name_prefix or DEFAULT_STRIPE_TOOL_PREFIX,
        env=env,
        allowed_currencies=currencies,
        auto_monetary=auto_monetary,
        policies=policies,
        resolve_mandate=resolve_mandate,
    )


def _header_value(headers: Any, name: str) -> str | None:
    if headers is None:
        return None
    lower = name.lower()
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if isinstance(key, str) and key.lower() == lower and isinstance(value, str):
                return value
        return None
    if isinstance(headers, (list, tuple)):
        for entry in headers:
            if (
                isinstance(entry, (list, tuple))
                and len(entry) >= 2
                and isinstance(entry[0], str)
                and entry[0].lower() == lower
                and isinstance(entry[1], str)
            ):
                return entry[1]
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        value = getter(name)
        return value if isinstance(value, str) else None
    return None


def _build_request_like(input_value: Any, init: Any) -> dict[str, Any]:
    init_method = _get_field(init, "method") if init is not None else _UNSET
    init_body = _get_field(init, "body") if init is not None else _UNSET
    init_headers = _get_field(init, "headers") if init is not None else _UNSET
    if isinstance(input_value, str):
        request: dict[str, Any] = {
            "path": input_value,
            "method": (
                init_method
                if init_method is not _UNSET and init_method is not None
                else "GET"
            ),
        }
        if init_body is not _UNSET:
            request["body"] = init_body
        if init_headers is not _UNSET:
            request["headers"] = init_headers
        return request
    path = _get_field(input_value, "path")
    if path is _UNSET or path is None:
        path = _get_field(input_value, "url")
    method = _get_field(input_value, "method")
    if method is _UNSET or method is None:
        method = (
            init_method
            if init_method is not _UNSET and init_method is not None
            else "GET"
        )
    body = _get_field(input_value, "body")
    if body is _UNSET:
        body = init_body
    headers = _get_field(input_value, "headers")
    if headers is _UNSET:
        headers = init_headers
    if path is _UNSET:
        path = ""
    request = {"path": path, "method": method}
    if body is not _UNSET:
        request["body"] = body
    if headers is not _UNSET:
        request["headers"] = headers
    return request


def wrap_stripe_fetch(
    fetch_fn: Callable[..., Any],
    options: Any,
    existing_gate: CxpLocalGate | None = None,
    *,
    tool_name_prefix: str | None = None,
    env: str | None = None,
    allowed_currencies: tuple[str, ...] | list[str] | None = None,
    monetary: bool | None = None,
    resolve_mandate: Callable[..., Any] | None = None,
) -> Callable[..., Any]:
    """Wraps a fetch-like ``(input, init)`` implementation with CXP enforcement."""
    runtime = _build_runtime(
        options,
        existing_gate,
        tool_name_prefix=tool_name_prefix,
        env=env,
        allowed_currencies=allowed_currencies,
        monetary=monetary,
        resolve_mandate=resolve_mandate,
    )

    def wrapped(input_value: Any, init: Any = None) -> Any:
        request_like = _build_request_like(input_value, init)
        safe_request = {
            "path": request_like.get("path") if isinstance(request_like.get("path"), str) else "",
            "method": request_like.get("method") if isinstance(request_like.get("method"), str) else "",
        }
        try:
            operation = parse_stripe_request(request_like)
        except Exception as exc:
            rejected = runtime.gate.evaluate_rejected(
                {"tool": "stripe.unknown", "request": safe_request},
                "invalid_stripe_body"
                if isinstance(exc, StripeBodyError)
                else "adapter_extract_failed",
            )
            raise CxpAdapterDeniedError(rejected) from None
        if operation is None:
            rejected = runtime.gate.evaluate_rejected(
                {"tool": "stripe.unknown", "request": safe_request},
                "unknown_stripe_operation",
            )
            raise CxpAdapterDeniedError(rejected)
        if operation["id"]:
            idem = _header_value(request_like.get("headers"), "idempotency-key")
            if idem is not None and "idempotency_key" not in operation["body"]:
                operation["body"]["idempotency_key"] = idem
        has_resolver = runtime.resolve_mandate is not None
        mandate = None
        if has_resolver:
            try:
                mandate = runtime.resolve_mandate(request_like, operation)
            except Exception:
                rejected = runtime.gate.evaluate_rejected(
                    {"tool": "stripe.unknown", "request": safe_request},
                    "mandate_resolve_failed",
                )
                raise CxpAdapterDeniedError(rejected) from None
        if has_resolver and mandate is None:
            runtime.ensure_policy(operation)
            result = runtime.gate.evaluate_missing_mandate(
                build_stripe_payload(
                    operation,
                    tool_name_prefix=runtime.tool_name_prefix,
                    env=runtime.env,
                )
            )
        else:
            result = runtime.evaluate(operation, mandate)
        if _is_denied(result):
            raise CxpAdapterDeniedError(result)
        return fetch_fn(input_value, init)

    return wrapped


wrap_stripe_sink = wrap_stripe_fetch
