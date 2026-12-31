"""AWS SDK control-plane execution-sink enforcement backed by CXP.

No ``boto3`` / ``@aws-sdk/*`` package import is required. CXP sits at the SDK
request choke point, evaluating a deterministic ``aws.<service>.<operation>``
operation before the call can mutate cloud infrastructure. Denied calls raise
``CxpAdapterDeniedError`` and never reach the runner.

Mutation sealing: the full request ``params`` are RFC 8785-canonicalized and
SHA-256 hashed into ``mutation_sha256``, which is bound into the operation
payload (and therefore into a detached mandate's ``mutation_sha256``).
Mutating operations must supply an explicit ``resource`` (ARN, bucket, role,
...) -- CXP never guesses resources from provider-specific params.

Scope mapping reuses existing CXP capability-scope primitives:

- ``allowed_tools``   -> operation gate (``aws.s3.PutObject``, ...)
- ``allowed_envs``    -> environment gate (``default``, ``prod``, ...)
- ``arg_constraints`` -> service / operation / region / resource / mutation_sha256 predicates
"""

from __future__ import annotations

import inspect
import re
from collections.abc import Mapping
from typing import Any, Callable

from ..canonicalize import canonicalize_to_bytes, parse_json_strict
from ..crypto import sha256_hex
from ..wrappers import (
    CxpAdapterDeniedError,
    CxpLocalGate,
    _is_denied,
    build_mcp_tool_call_payload,
    create_adapter_gate,
)

__all__ = [
    "CXP_AWS_CALL_RPC_ID",
    "DEFAULT_AWS_TOOL_PREFIX",
    "build_aws_payload",
    "evaluate_aws_operation",
    "hash_aws_mutation",
    "is_aws_mutating_operation",
    "is_aws_mutation_operation",
    "parse_aws_call",
    "wrap_aws_request",
    "wrap_aws_sink",
]

CXP_AWS_CALL_RPC_ID = "cxp_aws_call"
DEFAULT_AWS_TOOL_PREFIX = "aws"

_SERVICE_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_OPERATION_RE = re.compile(r"^[A-Z][A-Za-z0-9]*$")
_READ_OPERATION_PREFIXES = (
    "Get",
    "List",
    "Describe",
    "Head",
    "Query",
    "Scan",
    "Lookup",
    "Search",
    "BatchGet",
    "Check",
    "Validate",
    "Preview",
    "Test",
)
_UNSET = object()


def _normalize_params(raw: Any) -> dict[str, Any]:
    if raw is _UNSET or raw is None:
        return {}
    if isinstance(raw, Mapping):
        canonicalize_to_bytes(raw)
        return dict(raw)
    if isinstance(raw, (str, bytes, bytearray)):
        parsed = parse_json_strict(raw)
        if not isinstance(parsed, dict):
            raise ValueError("AWS params must be a JSON object")
        return parsed
    raise TypeError("AWS params must be a JSON object")


def hash_aws_mutation(params: Any) -> str:
    """RFC 8785 canonical SHA-256 of AWS request params."""
    normalized = _normalize_params(params)
    return sha256_hex(canonicalize_to_bytes(normalized))


def is_aws_mutating_operation(operation: str) -> bool:
    """Treat anything that is not an explicit read verb as mutating (fail-closed)."""
    return not any(operation.startswith(prefix) for prefix in _READ_OPERATION_PREFIXES)


# Alias matching the TypeScript export name ``isAwsMutationOperation``.
is_aws_mutation_operation = is_aws_mutating_operation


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


def _normalize_call(
    input_value: Any,
    *,
    params: Any = _UNSET,
    resource: str | None = None,
    region: str | None = None,
    env: str | None = None,
) -> dict[str, Any]:
    call: dict[str, Any] = {"service": "", "operation": ""}
    if input_value is not None:
        raw_service = _get_field(input_value, "service", default=_UNSET)
        if isinstance(raw_service, str):
            call["service"] = raw_service
        raw_operation = _get_field(
            input_value, "operation", "action", default=_UNSET
        )
        if isinstance(raw_operation, str):
            call["operation"] = raw_operation
        raw_params = _get_field(input_value, "params", default=_UNSET)
        if raw_params is not _UNSET:
            call["params"] = raw_params
        raw_resource = _get_field(input_value, "resource", default=_UNSET)
        if isinstance(raw_resource, str) and raw_resource.strip():
            call["resource"] = raw_resource
        raw_region = _get_field(input_value, "region", default=_UNSET)
        if isinstance(raw_region, str) and raw_region:
            call["region"] = raw_region
        raw_env = _get_field(input_value, "env", default=_UNSET)
        if isinstance(raw_env, str) and raw_env:
            call["env"] = raw_env

    if params is not _UNSET:
        call["params"] = params
    if resource is not None and resource.strip():
        call["resource"] = resource
    if region is not None and region:
        call["region"] = region
    if env is not None and env:
        call["env"] = env
    return call


def parse_aws_call(call_input: Any) -> dict[str, Any] | None:
    """Parses an AWS SDK-style invocation into a canonical operation (fail-closed)."""
    call = _normalize_call(call_input)
    service = call["service"]
    operation = call["operation"]
    if not _SERVICE_RE.fullmatch(service):
        return None
    if not _OPERATION_RE.fullmatch(operation):
        return None
    normalized_params = _normalize_params(call.get("params", _UNSET))
    mutation_sha256 = sha256_hex(canonicalize_to_bytes(normalized_params))
    result: dict[str, Any] = {
        "service": service,
        "operation": operation,
        "params": normalized_params,
        "mutation_sha256": mutation_sha256,
    }
    if call.get("resource"):
        result["resource"] = call["resource"]
    if call.get("region"):
        result["region"] = call["region"]
    if call.get("env"):
        result["env"] = call["env"]
    return result


def build_aws_payload(
    operation: Mapping[str, Any],
    *,
    env: str | None = None,
    region: str | None = None,
    tool_name_prefix: str = DEFAULT_AWS_TOOL_PREFIX,
) -> dict[str, Any]:
    if not operation.get("mutation_sha256"):
        raise ValueError(
            "AWS payload requires mutation_sha256 from canonicalized params"
        )
    if (
        is_aws_mutating_operation(operation["operation"])
        and operation.get("resource") is None
    ):
        raise ValueError(
            "AWS mutating operation payload requires an explicit resource"
        )
    arguments: dict[str, Any] = {
        "service": operation["service"],
        "operation": operation["operation"],
        "region": (
            operation.get("region")
            if operation.get("region") is not None
            else (region if region is not None else "default")
        ),
        "env": (
            operation.get("env")
            if operation.get("env") is not None
            else (env if env is not None else "default")
        ),
        "mutation_sha256": operation["mutation_sha256"],
    }
    if operation.get("resource") is not None:
        arguments["resource"] = operation["resource"]
    tool = f"{tool_name_prefix}.{operation['service']}.{operation['operation']}"
    return build_mcp_tool_call_payload(
        tool, arguments, rpc_id=CXP_AWS_CALL_RPC_ID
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
        raise ValueError("aws adapter requires a CxpLocalGate or adapter options mapping")
    raise TypeError("Expected a CxpLocalGate or adapter options mapping")


def evaluate_aws_operation(
    operation: Mapping[str, Any],
    gate: Any,
    incoming_mandate: dict[str, Any] | None = None,
    *,
    env: str | None = None,
    region: str | None = None,
    tool_name_prefix: str = DEFAULT_AWS_TOOL_PREFIX,
) -> dict[str, Any]:
    """Evaluates an AWS operation through a CXP gate without throwing on DENY."""
    compiled = _coerce_gate(gate)
    payload = build_aws_payload(
        operation,
        env=env,
        region=region,
        tool_name_prefix=tool_name_prefix,
    )
    return compiled.evaluate_payload(payload, incoming_mandate)


class _AwsRuntime:
    def __init__(
        self,
        gate: CxpLocalGate,
        *,
        env: str | None,
        region: str | None,
        tool_name_prefix: str,
        resolve_mandate: Callable[..., Any] | None,
    ) -> None:
        self.gate = gate
        self.env = env
        self.region = region
        self.tool_name_prefix = tool_name_prefix
        self.resolve_mandate = resolve_mandate


def _pop_alias(opts: dict[str, Any], *keys: str, default: Any = _UNSET) -> Any:
    for key in keys:
        if key in opts:
            return opts.pop(key)
    return default


def _build_runtime(
    options: Any,
    existing_gate: CxpLocalGate | None,
    *,
    env: str | None,
    region: str | None,
    tool_name_prefix: str | None,
    resolve_mandate: Callable[..., Any] | None,
) -> _AwsRuntime:
    gate: CxpLocalGate | None = None
    if existing_gate is not None:
        gate = _coerce_gate(existing_gate)
    if isinstance(options, CxpLocalGate) or hasattr(options, "gate"):
        if gate is None:
            gate = _coerce_gate(options)
    elif isinstance(options, Mapping):
        opts = dict(options)
        mapped_prefix = _pop_alias(
            opts, "toolNamePrefix", "tool_name_prefix", default=_UNSET
        )
        if tool_name_prefix is None and mapped_prefix is not _UNSET:
            tool_name_prefix = mapped_prefix
        mapped_env = _pop_alias(opts, "env", default=_UNSET)
        if env is None and mapped_env is not _UNSET:
            env = mapped_env
        mapped_region = _pop_alias(opts, "region", default=_UNSET)
        if region is None and mapped_region is not _UNSET:
            region = mapped_region
        mapped_resolver = _pop_alias(
            opts, "resolveMandate", "resolve_mandate", default=_UNSET
        )
        if resolve_mandate is None and mapped_resolver is not _UNSET:
            resolve_mandate = mapped_resolver
        if gate is None:
            gate = create_adapter_gate(opts)
    elif options is None and gate is not None:
        pass
    elif options is None:
        raise ValueError(
            "aws adapter requires a CxpLocalGate or adapter options mapping"
        )
    else:
        raise TypeError("Expected a CxpLocalGate or adapter options mapping")

    if gate is None:
        raise ValueError("aws adapter requires a gate")
    return _AwsRuntime(
        gate,
        env=env,
        region=region,
        tool_name_prefix=tool_name_prefix or DEFAULT_AWS_TOOL_PREFIX,
        resolve_mandate=resolve_mandate,
    )


def wrap_aws_request(
    run: Callable[[dict[str, Any]], Any],
    options: Any,
    existing_gate: CxpLocalGate | None = None,
    *,
    env: str | None = None,
    region: str | None = None,
    tool_name_prefix: str | None = None,
    resolve_mandate: Callable[..., Any] | None = None,
) -> Callable[..., Any]:
    """Wraps an AWS SDK-style runner so every invocation is gated fail-closed."""
    runtime = _build_runtime(
        options,
        existing_gate,
        env=env,
        region=region,
        tool_name_prefix=tool_name_prefix,
        resolve_mandate=resolve_mandate,
    )

    def guarded(
        call_input: Any = _UNSET,
        *,
        params: Any = _UNSET,
        resource: str | None = None,
        region: str | None = None,
        env: str | None = None,
    ) -> Any:
        if call_input is _UNSET:
            call_input = None
        call = _normalize_call(
            call_input,
            params=params,
            resource=resource,
            region=region,
            env=env,
        )
        try:
            operation = parse_aws_call(call)
        except Exception:
            rejected = runtime.gate.evaluate_rejected(
                {
                    "tool": "aws.unknown",
                    "args": {
                        "service": call.get("service", ""),
                        "operation": call.get("operation", ""),
                    },
                },
                "invalid_aws_params",
            )
            raise CxpAdapterDeniedError(rejected) from None
        if operation is None:
            rejected = runtime.gate.evaluate_rejected(
                {
                    "tool": "aws.unknown",
                    "args": {
                        "service": call.get("service", ""),
                        "operation": call.get("operation", ""),
                    },
                },
                "unknown_aws_operation",
            )
            raise CxpAdapterDeniedError(rejected)
        if is_aws_mutating_operation(operation["operation"]) and operation.get(
            "resource"
        ) is None:
            rejected = runtime.gate.evaluate_rejected(
                {
                    "tool": (
                        f"{runtime.tool_name_prefix}.{operation['service']}."
                        f"{operation['operation']}"
                    ),
                    "args": {
                        "service": operation["service"],
                        "operation": operation["operation"],
                        "region": (
                            operation.get("region")
                            or runtime.region
                            or "default"
                        ),
                        "env": operation.get("env") or runtime.env or "default",
                    },
                },
                "missing_aws_resource",
            )
            raise CxpAdapterDeniedError(rejected)
        payload = build_aws_payload(
            operation,
            env=runtime.env,
            region=runtime.region,
            tool_name_prefix=runtime.tool_name_prefix,
        )
        has_resolver = runtime.resolve_mandate is not None
        mandate = None
        if has_resolver:
            try:
                mandate = runtime.resolve_mandate(call, operation)
                if inspect.isawaitable(mandate):
                    raise TypeError(
                        "resolveMandate must be synchronous for the python aws adapter"
                    )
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
        normalized_call: dict[str, Any] = {
            "service": operation["service"],
            "operation": operation["operation"],
            "params": operation["params"],
        }
        if operation.get("resource") is not None:
            normalized_call["resource"] = operation["resource"]
        if operation.get("region") is not None:
            normalized_call["region"] = operation["region"]
        if operation.get("env") is not None:
            normalized_call["env"] = operation["env"]
        return run(normalized_call)

    return guarded


wrap_aws_sink = wrap_aws_request
