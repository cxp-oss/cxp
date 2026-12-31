"""Kubernetes / kubectl execution-sink enforcement backed by CXP.

No Kubernetes package import is required. CXP sits at the HTTP choke point (a
``request`` function, a ``fetch``-like implementation, or a generated
``kubernetes`` Python client API object) and evaluates a deterministic
``verb/group/resource/namespace`` operation before any call can mutate cluster
state. Denied calls raise ``CxpAdapterDeniedError`` and never reach the API
server.

Scope mapping reuses existing CXP capability-scope primitives so monotonic
sub-agent delegation is enforced by the gate itself:

- ``allowed_tools``   -> verb gate (``k8s.get``, ``k8s.list``, ``k8s.delete``, ...)
- ``allowed_envs``    -> namespace gate (``prod``, ``payments``, or ``cluster``)
- ``arg_constraints`` -> resource/group/name predicates over the call args
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Callable
from urllib.parse import urlsplit

from ..wrappers import (
    CxpAdapterDeniedError,
    CxpLocalGate,
    _is_denied,
    build_mcp_tool_call_payload,
    create_adapter_gate,
)

__all__ = [
    "CXP_K8S_CALL_RPC_ID",
    "build_kubernetes_payload",
    "evaluate_kubernetes_operation",
    "k8s_resource_key",
    "parse_kubernetes_request",
    "wrap_kubernetes_api",
    "wrap_kubernetes_fetch",
    "wrap_kubernetes_request",
]

# Sentinel distinguishing an absent request body from an explicit JSON null.
_UNSET = object()

# Deterministic JSON-RPC id so detached mandates bind a stable payload.
CXP_K8S_CALL_RPC_ID = "cxp_k8s_call"

_CLUSTER_SCOPED_RESOURCES = frozenset(
    {
        "namespaces",
        "nodes",
        "persistentvolumes",
        "clusterroles",
        "clusterrolebindings",
        "storageclasses",
        "customresourcedefinitions",
        "priorityclasses",
        "runtimeclasses",
        "mutatingwebhookconfigurations",
        "validatingwebhookconfigurations",
        "apiservices",
        "certificatesigningrequests",
        "flowschemas",
        "prioritylevelconfigurations",
    }
)

_K8S_RESOURCE_MAP: dict[str, tuple[str, str]] = {
    "Pod": ("pods", ""),
    "Service": ("services", ""),
    "ConfigMap": ("configmaps", ""),
    "Secret": ("secrets", ""),
    "Namespace": ("namespaces", ""),
    "ServiceAccount": ("serviceaccounts", ""),
    "PersistentVolumeClaim": ("persistentvolumeclaims", ""),
    "PersistentVolume": ("persistentvolumes", ""),
    "Node": ("nodes", ""),
    "Event": ("events", ""),
    "Endpoints": ("endpoints", ""),
    "ReplicationController": ("replicationcontrollers", ""),
    "Deployment": ("deployments", "apps"),
    "StatefulSet": ("statefulsets", "apps"),
    "DaemonSet": ("daemonsets", "apps"),
    "ReplicaSet": ("replicasets", "apps"),
    "Role": ("roles", "rbac.authorization.k8s.io"),
    "RoleBinding": ("rolebindings", "rbac.authorization.k8s.io"),
    "ClusterRole": ("clusterroles", "rbac.authorization.k8s.io"),
    "ClusterRoleBinding": ("clusterrolebindings", "rbac.authorization.k8s.io"),
    "Job": ("jobs", "batch"),
    "CronJob": ("cronjobs", "batch"),
    "Ingress": ("ingresses", "networking.k8s.io"),
    "NetworkPolicy": ("networkpolicies", "networking.k8s.io"),
    "PodDisruptionBudget": ("poddisruptionbudgets", "policy"),
    "HorizontalPodAutoscaler": ("horizontalpodautoscalers", "autoscaling"),
    "StorageClass": ("storageclasses", "storage.k8s.io"),
    "Lease": ("leases", "coordination.k8s.io"),
    "CustomResourceDefinition": ("customresourcedefinitions", "apiextensions.k8s.io"),
    "MutatingWebhookConfiguration": (
        "mutatingwebhookconfigurations",
        "admissionregistration.k8s.io",
    ),
    "ValidatingWebhookConfiguration": (
        "validatingwebhookconfigurations",
        "admissionregistration.k8s.io",
    ),
}

_METHOD_VERB_PREFIXES: list[tuple[str, str, bool]] = [
    ("deleteCollectionNamespaced", "deletecollection", True),
    ("deleteCollection", "deletecollection", False),
    ("listNamespaced", "list", True),
    ("list", "list", False),
    ("readNamespaced", "get", True),
    ("read", "get", False),
    ("createNamespaced", "create", True),
    ("create", "create", False),
    ("replaceNamespaced", "update", True),
    ("replace", "update", False),
    ("patchNamespaced", "patch", True),
    ("patch", "patch", False),
    ("deleteNamespaced", "delete", True),
    ("delete", "delete", False),
]

_METHOD_SUBRESOURCE_SUFFIXES: list[tuple[str, str]] = [
    ("EphemeralContainers", "ephemeralcontainers"),
    ("Portforward", "portforward"),
    ("PortForward", "portforward"),
    ("Status", "status"),
    ("Scale", "scale"),
    ("Log", "log"),
    ("Exec", "exec"),
    ("Attach", "attach"),
    ("Proxy", "proxy"),
    ("Eviction", "eviction"),
    ("Binding", "binding"),
    ("Token", "token"),
]

_WATCH_QUERY_RE = re.compile(r"(?:^|&)watch=(?:true|1)(?:&|$)", re.IGNORECASE)
_CONNECT_RE = re.compile(r"^connect(?:Get|Post|Put|Delete|Head|Patch|Options)(.*)$")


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


def k8s_resource_key(operation: Mapping[str, Any]) -> str:
    """Canonical determinism key for a Kubernetes operation."""
    return "{}/{}/{}/{}".format(
        operation.get("verb", ""),
        operation.get("group", ""),
        operation.get("resource", ""),
        operation.get("namespace", ""),
    )


def _split_path(raw_path: str) -> tuple[list[str], str] | None:
    path = raw_path
    if re.match(r"(?i)^https?://", path):
        try:
            path = urlsplit(path).path
        except ValueError:
            return None
    hash_index = path.find("#")
    if hash_index >= 0:
        path = path[:hash_index]
    query_index = path.find("?")
    query = path[query_index + 1 :] if query_index >= 0 else ""
    if query_index >= 0:
        path = path[:query_index]
    segments = [segment for segment in path.split("/") if segment]
    return segments, query


def parse_kubernetes_request(request: Any) -> dict[str, Any] | None:
    """Parses a Kubernetes REST path + HTTP method into a canonical operation."""
    raw = _get_field(request, "path")
    if raw is _UNSET or raw is None:
        raw = _get_field(request, "url")
    if not isinstance(raw, str) or len(raw) == 0:
        return None
    split = _split_path(raw)
    if split is None:
        return None
    segments, query = split

    if segments and segments[0] == "api":
        group = ""
        rest = segments[2:]
    elif segments and segments[0] == "apis":
        group = segments[1] if len(segments) > 1 else ""
        rest = segments[3:]
    else:
        return None

    namespace = ""
    name = ""
    subresource = ""
    if rest and rest[0] == "namespaces":
        if len(rest) == 1:
            resource = "namespaces"
        elif len(rest) == 2:
            resource = "namespaces"
            name = rest[1]
        else:
            namespace = rest[1]
            resource = rest[2]
            name = rest[3] if len(rest) > 3 else ""
            subresource = rest[4] if len(rest) > 4 else ""
    else:
        resource = rest[0] if len(rest) > 0 else ""
        name = rest[1] if len(rest) > 1 else ""
        subresource = rest[2] if len(rest) > 2 else ""
        if resource and resource not in _CLUSTER_SCOPED_RESOURCES:
            namespace = "*"
    if not resource:
        return None

    method_raw = _get_field(request, "method")
    if method_raw is _UNSET or method_raw is None:
        method_raw = _get_field(request, "httpMethod", "http_method", default="GET")
    if not isinstance(method_raw, str):
        return None
    method = method_raw.upper()

    if subresource == "exec":
        verb = "exec"
    elif subresource == "attach":
        verb = "attach"
    elif subresource == "portforward":
        verb = "portforward"
    elif method in ("GET", "HEAD"):
        if _WATCH_QUERY_RE.search(query):
            verb = "watch"
        else:
            verb = "get" if name else "list"
    elif method == "POST":
        verb = "create"
    elif method == "PUT":
        verb = "update"
    elif method == "PATCH":
        verb = "patch"
    elif method == "DELETE":
        verb = "delete" if name else "deletecollection"
    else:
        return None

    operation: dict[str, Any] = {
        "verb": verb,
        "group": group,
        "resource": resource,
        "namespace": namespace,
        "name": name,
    }
    if subresource:
        operation["subresource"] = subresource
    return operation


def _k8s_env(namespace: str) -> str:
    return namespace if namespace else "cluster"


def build_kubernetes_payload(
    operation: Mapping[str, Any], request_body: Any = _UNSET
) -> dict[str, Any]:
    tool = f"k8s.{operation['verb']}"
    args: dict[str, Any] = {
        "verb": operation["verb"],
        "group": operation["group"],
        "resource": operation["resource"],
        "namespace": operation["namespace"],
        "name": operation["name"],
        "env": _k8s_env(operation["namespace"]),
    }
    if "subresource" in operation and operation["subresource"] is not None:
        args["subresource"] = operation["subresource"]
    if request_body is not _UNSET:
        args["request"] = request_body
    return build_mcp_tool_call_payload(tool, args, rpc_id=CXP_K8S_CALL_RPC_ID)


def _coerce_gate(gate: Any) -> CxpLocalGate:
    if isinstance(gate, CxpLocalGate):
        return gate
    if isinstance(gate, Mapping):
        return create_adapter_gate(dict(gate))
    inner = getattr(gate, "gate", None)
    if isinstance(inner, CxpLocalGate):
        return inner
    if gate is None:
        raise ValueError("k8s adapter requires a CxpLocalGate or adapter options mapping")
    raise TypeError("Expected a CxpLocalGate or adapter options mapping")


def evaluate_kubernetes_operation(
    operation: Mapping[str, Any],
    gate: Any,
    request_body: Any = _UNSET,
    incoming_mandate: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluates a parsed Kubernetes operation without throwing on DENY."""
    compiled = _coerce_gate(gate)
    return compiled.evaluate_payload(
        build_kubernetes_payload(operation, request_body), incoming_mandate
    )

def _extract_adapter_options(
    options: Any,
    operation_resolver: Callable[[Any], Mapping[str, Any] | None] | None,
    resolve_mandate: Callable[[Any, Mapping[str, Any]], dict[str, Any] | None] | None,
) -> tuple[CxpLocalGate, Callable[[Any], Mapping[str, Any] | None] | None, Callable[..., Any] | None]:
    if isinstance(options, CxpLocalGate):
        return options, operation_resolver, resolve_mandate
    inner = getattr(options, "gate", None)
    if isinstance(inner, CxpLocalGate):
        return inner, operation_resolver, resolve_mandate
    if isinstance(options, Mapping):
        opts = dict(options)
        for key in ("operationResolver", "operation_resolver"):
            value = opts.pop(key, _UNSET)
            if value is not _UNSET and operation_resolver is None:
                operation_resolver = value
        for key in ("resolveMandate", "resolve_mandate"):
            value = opts.pop(key, _UNSET)
            if value is not _UNSET and resolve_mandate is None:
                resolve_mandate = value
        return create_adapter_gate(opts), operation_resolver, resolve_mandate
    if options is None:
        raise ValueError("k8s adapter requires a CxpLocalGate or adapter options mapping")
    raise TypeError("Expected a CxpLocalGate or adapter options mapping")


def _request_body(request: Any) -> Any:
    body = _get_field(request, "body")
    return body


def _snake_to_camel(name: str) -> str:
    if "_" not in name:
        return name
    parts = name.split("_")
    return parts[0] + "".join(part[:1].upper() + part[1:] for part in parts[1:])


def _as_str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _arg(args: tuple[Any, ...], index: int) -> Any:
    return args[index] if len(args) > index else None


def parse_kubernetes_method_call(
    method_name: str,
    args: tuple[Any, ...],
    kwargs: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Parses a generated Python/JS Kubernetes client method call."""
    name = _snake_to_camel(method_name)
    kwargs = kwargs or {}
    connect = False
    match = _CONNECT_RE.match(name)
    if name.startswith("connect"):
        if not match:
            return None
        connect = True
        name = match.group(1)

    matched: tuple[str, str, bool] | None = None
    if connect:
        namespaced_for_connect = False
        if name.startswith("Namespaced"):
            namespaced_for_connect = True
            name = name[len("Namespaced") :]
        matched = ("", "get", namespaced_for_connect)
    else:
        for candidate in _METHOD_VERB_PREFIXES:
            if name.startswith(candidate[0]):
                matched = candidate
                name = name[len(candidate[0]) :]
                break
    if matched is None:
        return None

    all_namespaces = False
    if name.endswith("ForAllNamespaces"):
        all_namespaces = True
        name = name[: -len("ForAllNamespaces")]

    subresource: str | None = None
    for suffix, sub in _METHOD_SUBRESOURCE_SUFFIXES:
        if name.endswith(suffix) and len(name) > len(suffix):
            subresource = sub
            name = name[: -len(suffix)]
            break

    info = _K8S_RESOURCE_MAP.get(name)
    if info is None:
        return None
    resource, group = info

    verb = matched[1]
    if connect:
        if subresource == "exec":
            verb = "exec"
        elif subresource == "attach":
            verb = "attach"
        elif subresource == "portforward":
            verb = "portforward"
        else:
            verb = "get"

    namespace = ""
    req_name = ""
    body: Any = _UNSET
    bag: Mapping[str, Any] | None = None
    if args and isinstance(args[0], Mapping) and any(
        key in args[0] for key in ("namespace", "name", "body")
    ):
        bag = args[0]
    elif any(key in kwargs for key in ("namespace", "name", "body")):
        bag = kwargs

    namespaced = matched[2]
    if bag is not None:
        namespace = _as_str(bag.get("namespace"))
        req_name = _as_str(bag.get("name"))
        if "body" in bag:
            body = bag.get("body")
    elif verb in ("list", "deletecollection"):
        namespace = _as_str(_arg(args, 0)) if namespaced else ""
    elif verb in ("get", "delete"):
        req_name = _as_str(_arg(args, 0))
        namespace = _as_str(_arg(args, 1)) if namespaced else ""
    elif verb == "create":
        if namespaced:
            namespace = _as_str(_arg(args, 0))
            body = _arg(args, 1) if len(args) > 1 else _UNSET
        else:
            body = _arg(args, 0)
    elif verb in ("update", "patch"):
        req_name = _as_str(_arg(args, 0))
        if namespaced:
            namespace = _as_str(_arg(args, 1))
            body = _arg(args, 2) if len(args) > 2 else _UNSET
        else:
            body = _arg(args, 1) if len(args) > 1 else _UNSET
    else:
        req_name = _as_str(_arg(args, 0))
        namespace = _as_str(_arg(args, 1)) if namespaced else ""

    if all_namespaces:
        namespace = "*"
    if namespaced and not all_namespaces and namespace == "":
        return None
    if verb in ("get", "delete", "update", "patch") and req_name == "":
        return None

    operation: dict[str, Any] = {
        "verb": verb,
        "group": group,
        "resource": resource,
        "namespace": namespace,
        "name": req_name,
    }
    if subresource is not None:
        operation["subresource"] = subresource
    return {"operation": operation, "body": body}


def _unknown_operation_error(gate: CxpLocalGate, payload: dict[str, Any], reason: str) -> CxpAdapterDeniedError:
    rejected = gate.evaluate_rejected(payload, reason)
    return CxpAdapterDeniedError(rejected)


def wrap_kubernetes_request(
    request: Callable[[Any], Any],
    options: Any,
    existing_gate: CxpLocalGate | None = None,
    *,
    operation_resolver: Callable[[Any], Mapping[str, Any] | None] | None = None,
    resolve_mandate: Callable[[Any, Mapping[str, Any]], dict[str, Any] | None] | None = None,
) -> Callable[[Any], Any]:
    """Wraps a Kubernetes HTTP ``request(config)`` function with CXP enforcement."""
    gate, op_resolver, mandate_resolver = _extract_adapter_options(
        options, operation_resolver, resolve_mandate
    )
    if existing_gate is not None:
        gate = _coerce_gate(existing_gate)

    def wrapped(config: Any) -> Any:
        try:
            operation = op_resolver(config) if op_resolver else parse_kubernetes_request(config)
        except Exception:
            raise _unknown_operation_error(
                gate, {"tool": "k8s.unknown", "request": config}, "adapter_extract_failed"
            ) from None
        if not operation:
            raise _unknown_operation_error(
                gate, {"tool": "k8s.unknown", "request": config}, "unknown_k8s_operation"
            )
        payload = build_kubernetes_payload(operation, _request_body(config))
        has_resolver = mandate_resolver is not None
        mandate = None
        if has_resolver:
            try:
                mandate = mandate_resolver(config, operation)
            except Exception:
                raise _unknown_operation_error(
                    gate, payload, "mandate_resolve_failed"
                ) from None
        if has_resolver and mandate is None:
            result = gate.evaluate_missing_mandate(payload)
        else:
            result = gate.evaluate_payload(payload, mandate)
        if _is_denied(result):
            raise CxpAdapterDeniedError(result)
        return request(config)

    return wrapped


def wrap_kubernetes_fetch(
    fetch_fn: Callable[..., Any],
    options: Any,
    existing_gate: CxpLocalGate | None = None,
    *,
    operation_resolver: Callable[[Any], Mapping[str, Any] | None] | None = None,
    resolve_mandate: Callable[[Any, Mapping[str, Any]], dict[str, Any] | None] | None = None,
) -> Callable[..., Any]:
    """Wraps a fetch-like ``(input, init=None)`` implementation with CXP enforcement."""
    gate, op_resolver, mandate_resolver = _extract_adapter_options(
        options, operation_resolver, resolve_mandate
    )
    if existing_gate is not None:
        gate = _coerce_gate(existing_gate)

    def wrapped(input_value: Any, init: Any = None) -> Any:
        if isinstance(input_value, str):
            init_method = _get_field(init, "method", "httpMethod", "http_method") if init is not None else _UNSET
            init_body = _get_field(init, "body") if init is not None else _UNSET
            request_like: dict[str, Any] = {
                "path": input_value,
                "method": init_method if init_method is not _UNSET and init_method is not None else "GET",
            }
            if init_body is not _UNSET:
                request_like["body"] = init_body
        else:
            path = _get_field(input_value, "path")
            if path is _UNSET or path is None:
                path = _get_field(input_value, "url")
            method = _get_field(input_value, "method")
            if method is _UNSET or method is None:
                method = _get_field(input_value, "httpMethod", "http_method")
            if method is _UNSET or method is None:
                init_method = _get_field(init, "method", "httpMethod", "http_method") if init is not None else _UNSET
                method = init_method if init_method is not _UNSET and init_method is not None else "GET"
            input_body = _get_field(input_value, "body")
            if input_body is _UNSET:
                init_body = _get_field(init, "body") if init is not None else _UNSET
                input_body = init_body
            request_like = {"path": path, "method": method}
            if input_body is not _UNSET:
                request_like["body"] = input_body

        try:
            operation = op_resolver(request_like) if op_resolver else parse_kubernetes_request(request_like)
        except Exception:
            raise _unknown_operation_error(
                gate, {"tool": "k8s.unknown", "request": request_like}, "adapter_extract_failed"
            ) from None
        if not operation:
            raise _unknown_operation_error(
                gate, {"tool": "k8s.unknown", "request": request_like}, "unknown_k8s_operation"
            )
        payload = build_kubernetes_payload(operation, _request_body(request_like))
        has_resolver = mandate_resolver is not None
        mandate = None
        if has_resolver:
            try:
                mandate = mandate_resolver(request_like, operation)
            except Exception:
                raise _unknown_operation_error(
                    gate, payload, "mandate_resolve_failed"
                ) from None
        if has_resolver and mandate is None:
            result = gate.evaluate_missing_mandate(payload)
        else:
            result = gate.evaluate_payload(payload, mandate)
        if _is_denied(result):
            raise CxpAdapterDeniedError(result)
        return fetch_fn(input_value, init)

    return wrapped


class _WrappedKubernetesApi:
    """Proxy over a generated Kubernetes API object with guarded methods."""

    def __init__(self, api: Any, gate: CxpLocalGate) -> None:
        self._api = api
        self._gate = gate

    def __getattr__(self, item: str) -> Any:
        original = getattr(self._api, item)
        if not callable(original):
            return original

        def guarded(*args: Any, **kwargs: Any) -> Any:
            try:
                parsed = parse_kubernetes_method_call(item, args, kwargs)
            except Exception:
                raise _unknown_operation_error(
                    self._gate,
                    {"tool": "k8s.unknown", "method": item},
                    "adapter_extract_failed",
                ) from None
            if parsed is None:
                raise _unknown_operation_error(
                    self._gate,
                    {"tool": "k8s.unknown", "method": item},
                    f"unknown_k8s_operation:{item}",
                )
            result = evaluate_kubernetes_operation(
                parsed["operation"], self._gate, parsed["body"]
            )
            if _is_denied(result):
                raise CxpAdapterDeniedError(result)
            return original(*args, **kwargs)

        return guarded


def wrap_kubernetes_api(api: Any, options: Any) -> Any:
    """Wraps a generated ``kubernetes`` client API object with CXP enforcement."""
    gate = _coerce_gate(options)
    return _WrappedKubernetesApi(api, gate)

