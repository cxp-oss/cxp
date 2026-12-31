"""Terraform control-plane execution-sink enforcement backed by CXP.

No ``terraform`` / HashiCorp package import is required. CXP sits at the CLI
subprocess choke point, parsing ``plan`` / ``apply`` / ``destroy`` invocations
and evaluating a deterministic ``terraform.<verb>`` operation before the command
can mutate real infrastructure. Denied calls raise ``CxpAdapterDeniedError`` and
never reach the runner.

Plan→apply TOCTOU sealing: ``terraform show -json <plan>`` output is
RFC 8785-canonicalized and SHA-256 hashed into ``plan_sha256``, which is bound
into the operation payload (and therefore into a detached mandate's
``mutation_sha256``). Applying a drifted plan fails closed.

Scope mapping reuses existing CXP capability-scope primitives:

- ``allowed_tools``   -> verb gate (``terraform.plan``, ``terraform.apply``, ``terraform.destroy``)
- ``allowed_envs``    -> environment gate (``default``, ``prod``, ...)
- ``arg_constraints`` -> workspace / plan_sha256 / args predicates
"""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from typing import Any, Callable

from ..canonicalize import canonicalize_json, canonicalize_to_bytes, parse_json_strict
from ..crypto import sha256_hex
from ..wrappers import (
    CxpAdapterDeniedError,
    CxpLocalGate,
    _is_denied,
    build_mcp_tool_call_payload,
    create_adapter_gate,
)

__all__ = [
    "CXP_TERRAFORM_CALL_RPC_ID",
    "DEFAULT_TERRAFORM_TOOL_PREFIX",
    "TERRAFORM_VERBS",
    "build_terraform_payload",
    "evaluate_terraform_operation",
    "hash_terraform_plan",
    "parse_terraform_cli",
    "wrap_terraform_cli",
    "wrap_terraform_sink",
    "wrap_terraform_subprocess",
]

CXP_TERRAFORM_CALL_RPC_ID = "cxp_terraform_call"
DEFAULT_TERRAFORM_TOOL_PREFIX = "terraform"
TERRAFORM_VERBS = frozenset({"plan", "apply", "destroy"})

_FLAGS_WITH_VALUE = frozenset(
    {
        "-var",
        "-var-file",
        "-target",
        "-replace",
        "-state",
        "-state-out",
        "-backup",
        "-parallelism",
        "-lock-timeout",
        "-chdir",
    }
)
_UNSET = object()


def hash_terraform_plan(plan: Any) -> str:
    """RFC 8785 canonical SHA-256 of a full ``terraform show -json`` plan."""
    if isinstance(plan, (str, bytes, bytearray)):
        canonical = canonicalize_json(plan)
        return sha256_hex(canonical.encode("utf-8"))
    return sha256_hex(canonicalize_to_bytes(plan))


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
    plan_json: Any = _UNSET,
    workspace: str | None = None,
    env: str | None = None,
) -> dict[str, Any]:
    call: dict[str, Any] = {"args": []}
    if isinstance(input_value, str):
        trimmed = input_value.strip()
        call["args"] = trimmed.split() if trimmed else []
    elif isinstance(input_value, (list, tuple)):
        if all(isinstance(arg, str) for arg in input_value):
            call["args"] = list(input_value)
    elif input_value is not None:
        raw_args = _get_field(input_value, "args", default=_UNSET)
        if isinstance(raw_args, (list, tuple)) and all(
            isinstance(arg, str) for arg in raw_args
        ):
            call["args"] = list(raw_args)
        raw_plan = _get_field(input_value, "planJson", "plan_json", default=_UNSET)
        if raw_plan is not _UNSET:
            call["planJson"] = raw_plan
        raw_ws = _get_field(input_value, "workspace", default=_UNSET)
        if isinstance(raw_ws, str) and raw_ws:
            call["workspace"] = raw_ws
        raw_env = _get_field(input_value, "env", default=_UNSET)
        if isinstance(raw_env, str) and raw_env:
            call["env"] = raw_env

    if plan_json is not _UNSET:
        call["planJson"] = plan_json
    if workspace is not None and workspace:
        call["workspace"] = workspace
    if env is not None and env:
        call["env"] = env
    return call


def parse_terraform_cli(call_input: Any) -> dict[str, Any] | None:
    """Parses a Terraform CLI invocation into a canonical operation (fail-closed)."""
    call = _normalize_call(call_input)
    args = call["args"]
    if not args:
        return None

    verb_index = -1
    for index, arg in enumerate(args):
        if not arg.startswith("-"):
            verb_index = index
            break
    if verb_index < 0:
        return None
    verb = args[verb_index]
    if verb not in TERRAFORM_VERBS:
        return None
    rest = args[verb_index + 1 :]

    plan_file: str | None = None
    workspace_flag: str | None = None
    i = 0
    while i < len(rest):
        token = rest[i]
        if token in ("-workspace", "--workspace"):
            if i + 1 >= len(rest):
                return None
            workspace_flag = rest[i + 1]
            i += 2
            continue
        if token.startswith("-workspace=") or token.startswith("--workspace="):
            workspace_flag = token.split("=", 1)[1]
            i += 1
            continue
        if token in ("-out", "--out"):
            if i + 1 >= len(rest):
                return None
            value = rest[i + 1]
            if verb == "plan":
                plan_file = value
            i += 2
            continue
        if token.startswith("-out=") or token.startswith("--out="):
            value = token.split("=", 1)[1]
            if verb == "plan":
                plan_file = value
            i += 1
            continue
        if token.startswith("-"):
            if "=" not in token and token in _FLAGS_WITH_VALUE:
                if i + 1 >= len(rest):
                    return None
                i += 2
                continue
            i += 1
            continue
        if verb == "apply":
            if plan_file is not None:
                return None
            plan_file = token
            i += 1
            continue
        return None

    if plan_file is not None and not plan_file:
        return None
    if workspace_flag is not None and not workspace_flag:
        return None

    plan_sha256: str | None = None
    if verb == "apply" and "planJson" in call:
        plan_sha256 = hash_terraform_plan(call["planJson"])

    operation: dict[str, Any] = {"verb": verb, "args": list(args)}
    workspace = call.get("workspace") or workspace_flag
    if workspace:
        operation["workspace"] = workspace
    if call.get("env"):
        operation["env"] = call["env"]
    if plan_file is not None:
        operation["plan_file"] = plan_file
    if plan_sha256 is not None:
        operation["plan_sha256"] = plan_sha256
    return operation


def build_terraform_payload(
    operation: Mapping[str, Any],
    *,
    env: str | None = None,
    workspace: str | None = None,
    tool_name_prefix: str = DEFAULT_TERRAFORM_TOOL_PREFIX,
) -> dict[str, Any]:
    verb = operation["verb"]
    if verb == "apply" and not operation.get("plan_sha256"):
        raise ValueError(
            "Terraform apply payload requires plan_sha256 from a canonicalized plan JSON"
        )
    arguments: dict[str, Any] = {
        "verb": verb,
        "args": list(operation.get("args") or []),
        "workspace": (
            operation.get("workspace")
            if operation.get("workspace") is not None
            else (workspace if workspace is not None else "default")
        ),
        "env": (
            operation.get("env")
            if operation.get("env") is not None
            else (env if env is not None else "default")
        ),
    }
    if operation.get("plan_file") is not None:
        arguments["plan_file"] = operation["plan_file"]
    if operation.get("plan_sha256") is not None:
        arguments["plan_sha256"] = operation["plan_sha256"]
    tool = f"{tool_name_prefix}.{verb}"
    return build_mcp_tool_call_payload(
        tool, arguments, rpc_id=CXP_TERRAFORM_CALL_RPC_ID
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
        raise ValueError("terraform adapter requires a CxpLocalGate or adapter options mapping")
    raise TypeError("Expected a CxpLocalGate or adapter options mapping")


def evaluate_terraform_operation(
    operation: Mapping[str, Any],
    gate: Any,
    incoming_mandate: dict[str, Any] | None = None,
    *,
    env: str | None = None,
    workspace: str | None = None,
    tool_name_prefix: str = DEFAULT_TERRAFORM_TOOL_PREFIX,
) -> dict[str, Any]:
    """Evaluates a Terraform operation through a CXP gate without throwing on DENY."""
    compiled = _coerce_gate(gate)
    payload = build_terraform_payload(
        operation,
        env=env,
        workspace=workspace,
        tool_name_prefix=tool_name_prefix,
    )
    return compiled.evaluate_payload(payload, incoming_mandate)


class _TerraformRuntime:
    def __init__(
        self,
        gate: CxpLocalGate,
        *,
        env: str | None,
        workspace: str | None,
        tool_name_prefix: str,
        resolve_mandate: Callable[..., Any] | None,
    ) -> None:
        self.gate = gate
        self.env = env
        self.workspace = workspace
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
    workspace: str | None,
    tool_name_prefix: str | None,
    resolve_mandate: Callable[..., Any] | None,
) -> _TerraformRuntime:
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
        mapped_ws = _pop_alias(opts, "workspace", default=_UNSET)
        if workspace is None and mapped_ws is not _UNSET:
            workspace = mapped_ws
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
            "terraform adapter requires a CxpLocalGate or adapter options mapping"
        )
    else:
        raise TypeError("Expected a CxpLocalGate or adapter options mapping")

    if gate is None:
        raise ValueError("terraform adapter requires a gate")
    return _TerraformRuntime(
        gate,
        env=env,
        workspace=workspace,
        tool_name_prefix=tool_name_prefix or DEFAULT_TERRAFORM_TOOL_PREFIX,
        resolve_mandate=resolve_mandate,
    )


def _extract_show_plan(output: Any) -> dict[str, Any]:
    raw = output
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("terraform show output is not valid UTF-8") from exc
    if isinstance(raw, Mapping):
        exit_code = raw.get("exitCode", raw.get("exit_code"))
        if isinstance(exit_code, int) and exit_code != 0:
            raise ValueError("terraform show failed")
        if isinstance(raw.get("stdout"), str):
            raw = raw["stdout"]
        elif isinstance(raw.get("json"), str):
            raw = raw["json"]
        elif isinstance(raw.get("json"), Mapping):
            raw = raw["json"]
    if isinstance(raw, str):
        canonical = canonicalize_json(raw)
        raw = parse_json_strict(canonical)
    if not isinstance(raw, Mapping):
        raise ValueError("terraform show returned invalid plan JSON")
    if not any(
        key in raw
        for key in (
            "format_version",
            "planned_values",
            "resource_changes",
            "prior_state",
            "configuration",
            "terraform_version",
        )
    ):
        raise ValueError("terraform show output is not a plan document")
    return dict(raw)


def wrap_terraform_cli(
    run: Callable[[list[str]], Any],
    options: Any,
    existing_gate: CxpLocalGate | None = None,
    *,
    env: str | None = None,
    workspace: str | None = None,
    tool_name_prefix: str | None = None,
    resolve_mandate: Callable[..., Any] | None = None,
) -> Callable[..., Any]:
    """Wraps a Terraform CLI runner so every invocation is gated fail-closed."""
    runtime = _build_runtime(
        options,
        existing_gate,
        env=env,
        workspace=workspace,
        tool_name_prefix=tool_name_prefix,
        resolve_mandate=resolve_mandate,
    )

    def guarded(
        call_input: Any = _UNSET,
        plan_json: Any = _UNSET,
        *,
        args: Any = _UNSET,
        workspace: str | None = None,
        env: str | None = None,
    ) -> Any:
        if call_input is _UNSET and args is not _UNSET:
            call_input = args
        if call_input is _UNSET:
            call_input = None
        call = _normalize_call(
            call_input,
            plan_json=plan_json,
            workspace=workspace,
            env=env,
        )
        try:
            operation = parse_terraform_cli(call)
        except Exception:
            rejected = runtime.gate.evaluate_rejected(
                {"tool": "terraform.unknown", "args": call["args"]},
                "invalid_terraform_plan_json",
            )
            raise CxpAdapterDeniedError(rejected) from None
        if operation is None:
            rejected = runtime.gate.evaluate_rejected(
                {"tool": "terraform.unknown", "args": call["args"]},
                "unknown_terraform_operation",
            )
            raise CxpAdapterDeniedError(rejected)
        if operation["verb"] == "apply":
            plan_file = operation.get("plan_file")
            if not plan_file:
                rejected = runtime.gate.evaluate_rejected(
                    {
                        "tool": "terraform.apply",
                        "args": call["args"],
                        "workspace": operation.get("workspace")
                        or runtime.workspace
                        or "default",
                        "env": operation.get("env") or runtime.env or "default",
                    },
                    "missing_terraform_plan_json",
                )
                raise CxpAdapterDeniedError(rejected)
            try:
                shown = run(["show", "-json", plan_file])
                if inspect.isawaitable(shown):
                    raise TypeError("terraform show runner must be synchronous")
                operation = {
                    **operation,
                    "plan_sha256": hash_terraform_plan(_extract_show_plan(shown)),
                }
            except Exception:
                rejected = runtime.gate.evaluate_rejected(
                    {
                        "tool": "terraform.apply",
                        "args": call["args"],
                        "workspace": operation.get("workspace")
                        or runtime.workspace
                        or "default",
                        "env": operation.get("env") or runtime.env or "default",
                    },
                    "invalid_terraform_plan_json",
                )
                raise CxpAdapterDeniedError(rejected) from None
        payload = build_terraform_payload(
            operation,
            env=runtime.env,
            workspace=runtime.workspace,
            tool_name_prefix=runtime.tool_name_prefix,
        )
        has_resolver = runtime.resolve_mandate is not None
        mandate = None
        if has_resolver:
            try:
                mandate = runtime.resolve_mandate(call, operation)
                if inspect.isawaitable(mandate):
                    raise TypeError(
                        "resolveMandate must be synchronous for the python terraform adapter"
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
        return run(list(call["args"]))

    return guarded


wrap_terraform_subprocess = wrap_terraform_cli
wrap_terraform_sink = wrap_terraform_cli
