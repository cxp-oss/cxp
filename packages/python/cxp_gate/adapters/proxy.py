"""HTTP transport-gate enforcement adapter backed by CXP.

Enforces CXP Execution Mandates at the HTTP wire, outside any agent framework,
mirroring ``@cxp-js/adapters/proxy``:

- ``create_cxp_proxy_server`` — inbound reverse proxy for ``mcp``, ``openapi``,
  ``raw-json``, and ``passthrough`` routes.
- ``create_cxp_fetch_agent`` — outbound fetch interceptor that gates every call
  from any client before it leaves the process.
- ``resolve_detached_mandate`` — compact ``X-CXP-Mandate-SHA256`` header
  resolution with RFC 8785 digest re-computation (hybrid signatures never ride
  headers).
- ``build_proxy_tool_policies`` / ``default_proxy_tool_name`` helpers.

Zero third-party runtime dependencies: Python standard library only.
"""

from __future__ import annotations

import asyncio
import hmac
import inspect
import json
import re
from collections.abc import Mapping
from dataclasses import replace
from typing import Any, Callable
from urllib.parse import urlsplit

from ..canonicalize import canonicalize_to_bytes, parse_json_strict
from ..crypto import CXP_VERSION, sha256_hex
from ..gate import (
    _PayloadTooLarge,
    _http_forward,
    _make_handler,
    _server_bind_options,
)
from ..policy import (
    ArgumentPredicate,
    MonetaryExtractorContract,
    ToolPolicyContract,
)
from ..wrappers import (
    CxpAdapterDeniedError,
    CxpLocalGate,
    _is_denied,
    build_mcp_tool_call_payload,
    create_adapter_gate,
    extract_mcp_mandate,
    strip_mcp_mandate,
)

__all__ = [
    "CXP_PROXY_CALL_RPC_ID",
    "CXP_PROXY_ENDPOINTS",
    "CxpFetchAgent",
    "build_proxy_tool_policies",
    "create_cxp_fetch_agent",
    "create_cxp_proxy_server",
    "default_proxy_tool_name",
    "resolve_detached_mandate",
    "wrap_proxy_fetch",
]

CXP_PROXY_ENDPOINTS = {
    "healthz": "/healthz",
    "blastRadius": "/_cxp/blast-radius",
    "inferredPolicies": "/_cxp/inferred-policies",
}

# Deterministic JSON-RPC id used when reconstructing a proxy route payload.
CXP_PROXY_CALL_RPC_ID = "cxp_proxy_call"

_UNSET = object()

_DEFAULT_GATED_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_HOP_BY_HOP = frozenset(
    {
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "accept-encoding",
    }
)

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_SQL_READ_FORBIDDEN = (
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|MERGE|"
    r"REPLACE|CALL|EXEC|EXECUTE|COPY|VACUUM|ATTACH|DETACH|PRAGMA|SET|LOCK|"
    r"COMMIT|ROLLBACK)\b"
)
_SQL_WRITE_FORBIDDEN = (
    r"\b(DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|ATTACH|DETACH|VACUUM|PRAGMA)\b"
)


def _field(obj: Any, *keys: str, default: Any = _UNSET) -> Any:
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


def _header_value(headers: Any, name: str) -> str | None:
    if headers is None:
        return None
    lower = name.lower()
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if isinstance(key, str) and key.lower() == lower:
                if isinstance(value, str):
                    return value
                if isinstance(value, (list, tuple)) and value and isinstance(value[0], str):
                    return value[0]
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


def _req_headers(req: Any) -> Any:
    if isinstance(req, Mapping) and "headers" in req:
        return req["headers"]
    if hasattr(req, "headers"):
        return req.headers
    return req


def _clean_tool_fragment(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw).strip("_")
    return cleaned if cleaned else "unknown_tool"


def default_proxy_tool_name(route: Any) -> str:
    """Deterministic tool name for a proxy route."""
    raw_tool = _field(route, "tool", default=_UNSET)
    if isinstance(raw_tool, str) and raw_tool.strip():
        return raw_tool.strip()
    contract = _field(route, "contract", default=_UNSET)
    contract_tool = _field(contract, "tool", default=_UNSET) if contract is not _UNSET else _UNSET
    if isinstance(contract_tool, str) and contract_tool.strip():
        return contract_tool.strip()
    raw_path = _field(route, "path", default="")
    path = raw_path if isinstance(raw_path, str) else ""
    return _clean_tool_fragment(path.lstrip("/"))


def _contract_from_mapping(tool: str, raw: Mapping[str, Any]) -> ToolPolicyContract:
    tool_name = raw.get("tool")
    if not isinstance(tool_name, str) or not tool_name.strip():
        tool_name = tool
    required_args = raw.get("requiredArgs", raw.get("required_args", ())) or ()
    env_path = raw.get("envPath", raw.get("env_path"))
    env_required = raw.get("envRequired", raw.get("env_required", True))
    monetary_raw = raw.get("monetary")
    monetary: MonetaryExtractorContract | None = None
    if isinstance(monetary_raw, MonetaryExtractorContract):
        monetary = monetary_raw
    elif isinstance(monetary_raw, Mapping):
        allowed = monetary_raw.get(
            "allowedCurrencies", monetary_raw.get("allowed_currencies", ())
        )
        monetary = MonetaryExtractorContract(
            path=str(monetary_raw.get("path", "")),
            scale=float(monetary_raw.get("scale", 1)),
            currency_path=monetary_raw.get(
                "currencyPath", monetary_raw.get("currency_path")
            ),
            allowed_currencies=tuple(allowed) if allowed else (),
            required=bool(monetary_raw.get("required", True)),
        )
    predicates: list[ArgumentPredicate] = []
    for raw_pred in raw.get("predicates", ()) or ():
        if isinstance(raw_pred, ArgumentPredicate):
            predicates.append(raw_pred)
        elif isinstance(raw_pred, Mapping):
            predicates.append(
                ArgumentPredicate(
                    path=str(raw_pred.get("path", "")),
                    op=str(raw_pred.get("op", "")),
                    value=raw_pred.get("value"),
                    required=bool(raw_pred.get("required", True)),
                    normalize=raw_pred.get("normalize"),
                )
            )
    return ToolPolicyContract(
        tool=tool_name,
        required_args=tuple(required_args),
        env_path=env_path if isinstance(env_path, str) else None,
        env_required=bool(env_required),
        monetary=monetary,
        predicates=tuple(predicates),
    )


def _normalize_contract(tool: str, contract: Any) -> ToolPolicyContract:
    if isinstance(contract, ToolPolicyContract):
        return contract if contract.tool == tool else replace(contract, tool=tool)
    if isinstance(contract, Mapping):
        return _contract_from_mapping(tool, contract)
    raise TypeError("Proxy route contract must be a ToolPolicyContract or mapping")


def _policy_to_contract(tool: str, policy: Any) -> ToolPolicyContract:
    predicates: list[ArgumentPredicate] = []
    monetary: MonetaryExtractorContract | None = None
    max_amount = _field(policy, "maxAmountUsd", "max_amount_usd", default=None)
    if max_amount is not None:
        monetary = MonetaryExtractorContract(path="amount_usd", scale=1)
        predicates.append(ArgumentPredicate(path="amount_usd", op="lte", value=max_amount))
    allow_sql = _field(policy, "allowSql", "allow_sql", default=None)
    if allow_sql == "read":
        predicates.append(
            ArgumentPredicate(
                path="sql",
                op="not_regex",
                normalize="sql",
                value=_SQL_READ_FORBIDDEN,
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
                path="sql",
                op="not_regex",
                normalize="sql",
                value=_SQL_WRITE_FORBIDDEN,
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
    elif allow_sql is not None and allow_sql != "ddl":
        raise ValueError(f"Invalid CXP proxy allowSql mode for {tool}: {allow_sql!r}")
    roles = _field(policy, "roles", default=None)
    if roles is not None:
        predicates.append(ArgumentPredicate(path="role", op="in", value=list(roles)))
    return ToolPolicyContract(
        tool=tool,
        monetary=monetary,
        predicates=tuple(predicates),
    )


def build_proxy_tool_policies(routes: Any) -> dict[str, ToolPolicyContract]:
    """Builds the gate ``tool_policies`` map implied by route contracts/policies."""
    policies: dict[str, ToolPolicyContract] = {}
    for route in routes or ():
        tool = default_proxy_tool_name(route)
        contract = _field(route, "contract", default=None)
        if contract is not None:
            policies[tool] = _normalize_contract(tool, contract)
            continue
        policy = _field(route, "policy", default=None)
        if policy is not None:
            converted = _policy_to_contract(tool, policy)
            if converted.monetary is not None or converted.predicates:
                policies[tool] = converted
    return policies


def resolve_detached_mandate(
    req: Any,
    resolve: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Resolves a detached mandate from compact CXP headers.

    Verifies profile version, re-computes the RFC 8785 digest, and asserts the
    SHA-256 header and principal match before returning. Hybrid signature sets
    never travel in proxy headers.
    """
    headers = _req_headers(req)
    version = _header_value(headers, "x-cxp-version")
    if version is not None and version != CXP_VERSION:
        return {"reason": "profile_version_unsupported"}
    sha = _header_value(headers, "x-cxp-mandate-sha256")
    if sha is None:
        return {"reason": "missing_cxp_mandate"}
    if not isinstance(sha, str) or not _SHA256_RE.match(sha):
        return {"reason": "invalid_mandate_sha256"}
    wanted = sha.lower()
    if resolve is None:
        return {"reason": "mandate_resolver_unavailable"}
    try:
        mandate = resolve(wanted)
        if inspect.isawaitable(mandate):
            mandate = asyncio.run(mandate)
    except Exception:
        return {"reason": "mandate_resolve_failed"}
    if not isinstance(mandate, dict):
        return {"reason": "mandate_not_found", "sha256": wanted}
    try:
        actual = sha256_hex(canonicalize_to_bytes(mandate))
    except Exception:
        return {"reason": "invalid_mandate"}
    if not hmac.compare_digest(actual, wanted):
        return {"reason": "mandate_sha256_mismatch", "sha256": actual}
    principal = _header_value(headers, "x-cxp-principal")
    body = mandate.get("body")
    executor_kid = body.get("executor_kid") if isinstance(body, Mapping) else None
    if principal is not None and principal != executor_kid:
        return {"reason": "principal_mismatch"}
    return {"mandate": mandate, "sha256": actual}


# ---------------------------------------------------------------------------
# Route / request helpers
# ---------------------------------------------------------------------------


def _method_gated(route: Any, method: str) -> bool:
    methods = _field(route, "methods", default=None)
    upper = method.upper()
    if methods is not None:
        return any(isinstance(m, str) and m.upper() == upper for m in methods)
    return upper in _DEFAULT_GATED_METHODS


def _route_path(route: Any) -> str:
    raw = _field(route, "path", default="")
    return raw if isinstance(raw, str) else ""


def _route_kind(route: Any) -> str:
    raw = _field(route, "kind", default=None)
    return raw if isinstance(raw, str) and raw else "raw-json"


def _route_matches(route_path: str, pathname: str) -> bool:
    if pathname == route_path:
        return True
    base = route_path[:-1] if route_path.endswith("/") and len(route_path) > 1 else route_path
    return len(base) > 1 and pathname.startswith(base + "/")


def _match_route(routes: Any, pathname: str) -> Any | None:
    best: Any | None = None
    best_len = -1
    for route in routes or ():
        rp = _route_path(route)
        if not _route_matches(rp, pathname):
            continue
        if best is None or len(rp) > best_len:
            best = route
            best_len = len(rp)
    return best


def _is_safe_request_target(req_url: str) -> bool:
    if not isinstance(req_url, str) or not req_url.startswith("/"):
        return False
    if req_url.startswith("//") or "@" in req_url or "\\" in req_url:
        return False
    lower = req_url.lower()
    if any(bad in lower for bad in ("..", "%2e", "%2f", "%5c")):
        return False
    for ch in req_url:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            return False
    return True


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _is_plain_object(value: Any) -> bool:
    return isinstance(value, Mapping)


def _forward_request_headers(raw_headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if raw_headers is None:
        return out
    items = raw_headers.items() if hasattr(raw_headers, "items") else raw_headers
    for key, value in items:
        if not isinstance(key, str):
            continue
        lower = key.lower()
        if lower in _HOP_BY_HOP or lower.startswith("x-cxp-"):
            continue
        if isinstance(value, str):
            out[key] = value
        elif isinstance(value, (list, tuple)):
            out[key] = ", ".join(str(v) for v in value)
    return out


def _deny_body(kind: str, result: dict[str, Any], rpc_id: Any = None) -> dict[str, Any]:
    data = {
        "decision": "DENY",
        "reason": result["reason"],
        "receipt_sha256": result["receiptSha256"],
        "receipt": result.get("receipt"),
    }
    if kind == "mcp":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32003,
                "message": f"CXP Gate DENY: {result['reason']}",
                "data": data,
            },
        }
    return data


def _coerce_gate(value: Any) -> CxpLocalGate:
    if isinstance(value, CxpLocalGate):
        return value
    if isinstance(value, Mapping):
        inner = value.get("gate")
        if isinstance(inner, CxpLocalGate):
            return inner
        return create_adapter_gate(dict(value))
    inner = getattr(value, "gate", None)
    if isinstance(inner, CxpLocalGate):
        return inner
    if value is None:
        raise ValueError("proxy adapter requires a CxpLocalGate or adapter options mapping")
    raise TypeError("Expected a CxpLocalGate or adapter options mapping")


def _merge_route_policies(gate: CxpLocalGate, routes: Any) -> None:
    route_policies = build_proxy_tool_policies(routes)
    existing = gate.tool_policies
    merged = dict(existing) if isinstance(existing, Mapping) else {}
    merged.update(route_policies)
    if merged:
        gate.tool_policies = merged


_PROXY_OPTION_KEYS = {
    "upstreamUrl": "upstream_url",
    "upstream_url": "upstream_url",
    "routes": "routes",
    "mandateLocation": "mandate_location",
    "mandate_location": "mandate_location",
    "maxBodyBytes": "max_body_bytes",
    "max_body_bytes": "max_body_bytes",
    "resolveMandate": "resolve_mandate",
    "resolve_mandate": "resolve_mandate",
    "host": "host",
    "port": "port",
}


def _pop_proxy_options(options: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    if not isinstance(options, Mapping):
        raise TypeError("proxy adapter options must be a mapping")
    rest = dict(options)
    popped: dict[str, Any] = {}
    for key in list(rest.keys()):
        mapped = _PROXY_OPTION_KEYS.get(key)
        if mapped is None:
            continue
        value = rest.pop(key)
        if mapped not in popped:
            popped[mapped] = value
    return rest, popped


# ---------------------------------------------------------------------------
# Inbound reverse proxy
# ---------------------------------------------------------------------------


def create_cxp_proxy_server(options: Any):
    """Creates a fail-closed CXP transport-gate reverse proxy server."""
    gate_options, proxy_options = _pop_proxy_options(options)
    upstream_url = proxy_options.get("upstream_url")
    if not isinstance(upstream_url, str) or not upstream_url.strip():
        raise ValueError("proxy adapter requires upstreamUrl")
    routes = list(proxy_options.get("routes") or ())
    default_mandate_location = proxy_options.get("mandate_location")
    max_body_bytes = int(proxy_options.get("max_body_bytes", 1024 * 1024))
    resolve_mandate = proxy_options.get("resolve_mandate")
    mode = gate_options.get("mode") or "enforce"

    gate = create_adapter_gate(gate_options)
    _merge_route_policies(gate, routes)
    upstream_base = upstream_url.rstrip("/")

    def dispatch(h: Any) -> None:
        try:
            req_url = h.path or "/"
            method = (h.command or "GET").upper()
            if not _is_safe_request_target(req_url):
                h.send_json(400, {"error": "invalid_request_target"})
                return
            split = urlsplit(req_url)
            pathname = split.path or "/"
            upstream_target = f"{pathname}?{split.query}" if split.query else pathname

            if pathname == CXP_PROXY_ENDPOINTS["healthz"] and method == "GET":
                h.send_json(
                    200,
                    {
                        "status": "ok",
                        "component": "cxp-adapters-proxy",
                        "mode": mode,
                        "v": CXP_VERSION,
                    },
                )
                return

            def send_deny(
                result: dict[str, Any],
                kind: str,
                rpc_id: Any = None,
            ) -> None:
                h.send_json(
                    403,
                    _deny_body(kind, result, rpc_id),
                    headers={
                        "X-CXP-Decision": "DENY",
                        "X-CXP-Reason": result["reason"],
                        "X-CXP-Receipt-SHA256": result["receiptSha256"],
                    },
                )

            def finish(
                result: dict[str, Any],
                kind: str,
                rpc_id: Any,
                forward_body: bytes | None,
                principal: str,
            ) -> None:
                if _is_denied(result):
                    send_deny(result, kind, rpc_id)
                    return
                extra_headers = {
                    "X-CXP-Decision": result["decision"],
                    "X-CXP-Receipt-SHA256": result["receiptSha256"],
                    "X-CXP-Principal": principal,
                }
                if result["decision"] == "AUDIT_ONLY":
                    extra_headers["X-CXP-Audit-Would-Block"] = result["reason"]
                if result.get("gracePeriodUsed"):
                    extra_headers["X-CXP-Key-Status"] = "grace-period"
                fwd_headers = _forward_request_headers(h.headers)
                fwd_headers.update(extra_headers)
                can_have_body = method not in ("GET", "HEAD")
                if (
                    forward_body is not None
                    and can_have_body
                    and not any(k.lower() == "content-type" for k in fwd_headers)
                ):
                    fwd_headers["content-type"] = "application/json"
                status, up_hdrs, body = _http_forward(
                    method,
                    f"{upstream_base}{upstream_target}",
                    fwd_headers,
                    forward_body if can_have_body else None,
                    max_response_bytes=max_body_bytes,
                )
                out_headers: dict[str, str] = {
                    "Content-Type": up_hdrs.get("content-type")
                    or "application/json; charset=utf-8",
                    **extra_headers,
                }
                sid = up_hdrs.get("mcp-session-id")
                if sid:
                    out_headers["Mcp-Session-Id"] = sid
                h.send_bytes(status, body, out_headers)

            def forward_passthrough(raw_body: bytes | None) -> None:
                status, up_hdrs, body = _http_forward(
                    method,
                    f"{upstream_base}{upstream_target}",
                    _forward_request_headers(h.headers),
                    raw_body if method not in ("GET", "HEAD") else None,
                    max_response_bytes=max_body_bytes,
                )
                out_headers: dict[str, str] = {
                    "Content-Type": up_hdrs.get("content-type")
                    or "application/json; charset=utf-8",
                    "X-CXP-Decision": "PASSTHROUGH",
                }
                sid = up_hdrs.get("mcp-session-id")
                if sid:
                    out_headers["Mcp-Session-Id"] = sid
                h.send_bytes(status, body, out_headers)

            if mode == "lockdown":
                locked_route = _match_route(routes, pathname)
                locked_kind = (
                    "mcp"
                    if locked_route is not None and _route_kind(locked_route) == "mcp"
                    else (_route_kind(locked_route) if locked_route is not None else "raw-json")
                )
                locked_tool = (
                    default_proxy_tool_name(locked_route)
                    if locked_route is not None
                    else "proxy_passthrough"
                )
                payload = build_mcp_tool_call_payload(
                    locked_tool, {}, rpc_id=CXP_PROXY_CALL_RPC_ID
                )
                result = gate.evaluate_rejected(payload, "lockdown_mode")
                finish(result, locked_kind, None, None, "unsigned_caller")
                return

            if pathname == CXP_PROXY_ENDPOINTS["blastRadius"] and method == "GET":
                h.send_json(200, gate.blast_radius.report(mode), pretty=True)
                return
            if pathname == CXP_PROXY_ENDPOINTS["inferredPolicies"] and method == "GET":
                h.send_json(
                    200, gate.blast_radius.get_inferred_policies_snapshot(), pretty=True
                )
                return

            route = _match_route(routes, pathname)
            if route is None:
                if mode == "audit":
                    raw = (
                        None
                        if method in ("GET", "HEAD")
                        else h.read_body(max_body_bytes)
                    )
                    forward_passthrough(raw)
                    return
                h.send_json(
                    403,
                    {"decision": "DENY", "reason": "route_not_registered"},
                    headers={
                        "X-CXP-Decision": "DENY",
                        "X-CXP-Reason": "route_not_registered",
                    },
                )
                return

            kind = _route_kind(route)
            if kind == "passthrough":
                raw = None if method in ("GET", "HEAD") else h.read_body(max_body_bytes)
                forward_passthrough(raw)
                return

            if not _method_gated(route, method):
                raw = None if method in ("GET", "HEAD") else h.read_body(max_body_bytes)
                forward_passthrough(raw)
                return

            try:
                body = h.read_body(max_body_bytes)
            except _PayloadTooLarge:
                h.send_json(413, {"error": "payload_too_large"})
                return
            except ValueError:
                h.send_json(400, {"error": "invalid_json"})
                return

            if kind == "mcp":
                try:
                    parsed = parse_json_strict(body)
                except Exception:
                    h.send_json(400, {"error": "invalid_json"})
                    return
                if isinstance(parsed, list):
                    result = gate.evaluate_rejected(
                        build_mcp_tool_call_payload(
                            "jsonrpc_batch", {}, rpc_id=CXP_PROXY_CALL_RPC_ID
                        ),
                        "jsonrpc_batch_not_supported",
                    )
                    finish(result, "mcp", None, body, "unsigned_caller")
                    return
                if (
                    not isinstance(parsed, Mapping)
                    or parsed.get("jsonrpc") != "2.0"
                    or parsed.get("method") != "tools/call"
                ):
                    forward_passthrough(body)
                    return
                msg = dict(parsed)
                raw_id = msg.get("id")
                rpc_id = raw_id if isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool) else None
                incoming = extract_mcp_mandate(msg)
                clean = strip_mcp_mandate(msg)
                result = (
                    gate.evaluate_missing_mandate(clean)
                    if incoming is None
                    else gate.evaluate_payload(clean, incoming)
                )
                principal = (
                    incoming.get("body", {}).get("executor_kid")
                    if isinstance(incoming, Mapping)
                    and isinstance(incoming.get("body"), Mapping)
                    else None
                )
                finish(
                    result,
                    "mcp",
                    rpc_id,
                    _json_bytes(clean),
                    principal if isinstance(principal, str) else "unsigned_caller",
                )
                return

            # Generic JSON / OpenAPI route
            route_location = _field(
                route, "mandateLocation", "mandate_location", default=None
            )
            if isinstance(route_location, str) and route_location:
                location = route_location
            elif isinstance(default_mandate_location, str) and default_mandate_location:
                location = default_mandate_location
            else:
                location = "header-sha256"
            tool = default_proxy_tool_name(route)
            body_text = body.decode("utf-8", errors="replace") if body else ""
            has_body = len(body_text.strip()) > 0
            parsed: Any = {}
            mandate: dict[str, Any] | None = None
            forward_body: bytes | None = body if has_body else None
            args: dict[str, Any] = {}

            if location == "body-envelope":
                if not has_body:
                    h.send_json(400, {"error": "invalid_json"})
                    return
                try:
                    parsed = parse_json_strict(body_text)
                except Exception:
                    h.send_json(400, {"error": "invalid_json"})
                    return
                if not isinstance(parsed, Mapping):
                    h.send_json(400, {"error": "invalid_envelope"})
                    return
                env = dict(parsed)
                raw_mandate = env.get("cxp_mandate")
                if isinstance(raw_mandate, Mapping):
                    mandate = dict(raw_mandate)
                if "payload" in env:
                    parsed = env.get("payload")
                    forward_body = _json_bytes(parsed)
                args = dict(parsed) if isinstance(parsed, Mapping) else {}
            else:
                if has_body:
                    try:
                        parsed = parse_json_strict(body_text)
                    except Exception:
                        h.send_json(400, {"error": "invalid_json"})
                        return
                if location == "inline-meta" and isinstance(parsed, Mapping):
                    obj = dict(parsed)
                    raw_meta = obj.get("_meta")
                    stripped = False
                    if isinstance(raw_meta, Mapping) and isinstance(
                        raw_meta.get("cxp_mandate"), Mapping
                    ):
                        mandate = dict(raw_meta["cxp_mandate"])
                        rest_meta = dict(raw_meta)
                        rest_meta.pop("cxp_mandate", None)
                        if rest_meta:
                            obj["_meta"] = rest_meta
                        else:
                            obj.pop("_meta", None)
                        stripped = True
                    elif isinstance(obj.get("cxp_mandate"), Mapping):
                        mandate = dict(obj["cxp_mandate"])
                        obj.pop("cxp_mandate", None)
                        stripped = True
                    args = obj
                    if stripped:
                        forward_body = _json_bytes(obj)
                else:
                    args = dict(parsed) if isinstance(parsed, Mapping) else {}

            payload = build_mcp_tool_call_payload(
                tool, args, rpc_id=CXP_PROXY_CALL_RPC_ID
            )
            fail_closed = _field(route, "failClosed", "fail_closed", default=True) is not False
            if location == "header-sha256":
                resolution = resolve_detached_mandate(
                    {"headers": h.headers}, resolve_mandate
                )
                if mode == "lockdown":
                    result = gate.evaluate_rejected(payload, "lockdown_mode")
                elif resolution.get("mandate") is not None:
                    mandate = resolution["mandate"]
                    result = gate.evaluate_payload(payload, mandate)
                elif resolution.get("reason") == "missing_cxp_mandate" and not fail_closed:
                    forward_passthrough(forward_body)
                    return
                elif resolution.get("reason") == "missing_cxp_mandate":
                    result = gate.evaluate_missing_mandate(payload)
                else:
                    result = gate.evaluate_rejected(
                        payload, str(resolution.get("reason") or "missing_cxp_mandate")
                    )
            elif mode == "lockdown":
                result = gate.evaluate_rejected(payload, "lockdown_mode")
            elif mandate is None:
                if not fail_closed:
                    forward_passthrough(forward_body)
                    return
                result = gate.evaluate_missing_mandate(payload)
            else:
                result = gate.evaluate_payload(payload, mandate)

            principal = (
                mandate.get("body", {}).get("executor_kid")
                if isinstance(mandate, Mapping)
                and isinstance(mandate.get("body"), Mapping)
                else None
            )
            finish(
                result,
                kind,
                None,
                forward_body,
                principal if isinstance(principal, str) else "unsigned_caller",
            )
        except _PayloadTooLarge:
            h.send_json(413, {"error": "payload_too_large"})
        except Exception:
            h.send_json(500, {"error": "gate_internal_error"})

    handler_cls = _make_handler(dispatch)
    host, port = _server_bind_options(options)
    from http.server import ThreadingHTTPServer

    server = ThreadingHTTPServer((host, port), handler_cls)
    server.daemon_threads = True
    return server


# ---------------------------------------------------------------------------
# Outbound fetch interceptor
# ---------------------------------------------------------------------------


def _header_map_merge(*sources: Any) -> dict[str, str]:
    merged: dict[str, str] = {}
    for source in sources:
        if source is None:
            continue
        items = source.items() if hasattr(source, "items") else source
        for key, value in items:
            if isinstance(key, str) and isinstance(value, str):
                merged[key] = value
    return merged


def _normalize_fetch_request(input_value: Any, init: Any) -> dict[str, Any]:
    if isinstance(input_value, str):
        url = input_value
        input_method = _UNSET
        input_headers = _UNSET
        input_body = _UNSET
    else:
        raw_url = _field(input_value, "url", "path", default="")
        url = raw_url if isinstance(raw_url, str) else ""
        input_method = _field(input_value, "method", default=_UNSET)
        input_headers = _field(input_value, "headers", default=_UNSET)
        input_body = _field(input_value, "body", default=_UNSET)
    init_method = _field(init, "method", default=_UNSET) if init is not None else _UNSET
    init_headers = _field(init, "headers", default=_UNSET) if init is not None else _UNSET
    init_body = _field(init, "body", default=_UNSET) if init is not None else _UNSET
    method = (
        init_method
        if init_method is not _UNSET and init_method is not None
        else (
            input_method
            if input_method is not _UNSET and input_method is not None
            else "GET"
        )
    )
    headers = _header_map_merge(
        None if input_headers is _UNSET else input_headers,
        None if init_headers is _UNSET else init_headers,
    )
    body = (
        init_body
        if init_body is not _UNSET
        else (input_body if input_body is not _UNSET else None)
    )
    raw_path = urlsplit(url).path if ("://" in url or url.startswith("//")) else url.split("?", 1)[0]
    path = raw_path if raw_path else "/"
    return {
        "url": url,
        "path": path,
        "method": str(method).upper(),
        "headers": headers,
        "body": body,
    }


def _default_fetch(input_value: Any, init: Any, request: dict[str, Any], max_body_bytes: int) -> Any:
    body = request.get("body")
    raw: bytes | None = None
    if isinstance(body, Mapping):
        raw = _json_bytes(body)
    elif isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
    elif isinstance(body, str):
        raw = body.encode("utf-8")
    status, hdrs, data = _http_forward(
        request["method"],
        request["url"],
        request["headers"],
        raw if request["method"] not in ("GET", "HEAD") else None,
        max_response_bytes=max_body_bytes,
    )
    return {"status": status, "headers": hdrs, "body": data}


class CxpFetchAgent:
    """Outbound fetch interceptor that gates every call before it leaves the process."""

    def __init__(
        self,
        gate: CxpLocalGate,
        *,
        routes: list[Any] | tuple[Any, ...] = (),
        resolve_mandate: Callable[..., Any] | None = None,
        sign_unsigned: bool = True,
        max_body_bytes: int = 1024 * 1024,
        base_fetch: Callable[..., Any] | None = None,
        on_decision: Callable[[dict[str, Any]], Any] | None = None,
    ) -> None:
        self.gate = gate
        self.routes = list(routes)
        self.resolve_mandate = resolve_mandate
        self.sign_unsigned = sign_unsigned
        self.max_body_bytes = max_body_bytes
        self.base_fetch = base_fetch
        self.on_decision = on_decision

    def _notify(self, decision: dict[str, Any]) -> None:
        if callable(self.on_decision):
            self.on_decision(decision)

    def fetch(self, input_value: Any, init: Any = None) -> Any:
        request = _normalize_fetch_request(input_value, init)
        path = request["path"]
        method = request["method"]
        route = _match_route(self.routes, path)

        def deny(result: dict[str, Any]) -> Any:
            self._notify(
                {
                    "path": path,
                    "method": method,
                    "decision": "DENY",
                    "reason": result.get("reason"),
                    "receiptSha256": result.get("receiptSha256"),
                }
            )
            raise CxpAdapterDeniedError(result)

        if self.routes and route is None:
            rejected = self.gate.evaluate_rejected(
                build_mcp_tool_call_payload(
                    "proxy_passthrough", {}, rpc_id=CXP_PROXY_CALL_RPC_ID
                ),
                "route_not_registered",
            )
            return deny(rejected)
        if route is not None and _route_kind(route) == "passthrough":
            return self._forward(input_value, init, request)
        if route is not None and not _method_gated(route, method):
            return self._forward(input_value, init, request)

        tool = (
            default_proxy_tool_name(route)
            if route is not None
            else default_proxy_tool_name({"path": path})
        )
        body = request.get("body")
        parsed: Any = {}
        content_type = _header_value(request["headers"], "content-type") or ""
        if isinstance(body, Mapping):
            parsed = dict(body)
        elif isinstance(body, (str, bytes, bytearray)):
            raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
            if len(raw) > self.max_body_bytes:
                rejected = self.gate.evaluate_rejected(
                    build_mcp_tool_call_payload(
                        tool, {}, rpc_id=CXP_PROXY_CALL_RPC_ID
                    ),
                    "payload_too_large",
                )
                return deny(rejected)
            if len(raw) > 0:
                if content_type and "json" not in content_type.lower():
                    rejected = self.gate.evaluate_rejected(
                        build_mcp_tool_call_payload(
                            tool, {}, rpc_id=CXP_PROXY_CALL_RPC_ID
                        ),
                        "unsupported_content_type",
                    )
                    return deny(rejected)
                try:
                    parsed = parse_json_strict(raw)
                except Exception:
                    rejected = self.gate.evaluate_rejected(
                        build_mcp_tool_call_payload(
                            tool, {}, rpc_id=CXP_PROXY_CALL_RPC_ID
                        ),
                        "invalid_json",
                    )
                    return deny(rejected)
        args = dict(parsed) if isinstance(parsed, Mapping) else {}
        payload = build_mcp_tool_call_payload(
            tool, args, rpc_id=CXP_PROXY_CALL_RPC_ID
        )

        sha_header = _header_value(request["headers"], "x-cxp-mandate-sha256")
        if sha_header is not None:
            if self.resolve_mandate is None:
                result = self.gate.evaluate_rejected(
                    payload, "mandate_resolver_unavailable"
                )
            else:
                resolution = resolve_detached_mandate(
                    {"headers": request["headers"]}, self.resolve_mandate
                )
                if resolution.get("mandate") is not None:
                    result = self.gate.evaluate_payload(payload, resolution["mandate"])
                elif resolution.get("reason") == "missing_cxp_mandate":
                    result = (
                        self.gate.evaluate_payload(payload)
                        if self.sign_unsigned
                        else self.gate.evaluate_missing_mandate(payload)
                    )
                else:
                    result = self.gate.evaluate_rejected(
                        payload, str(resolution.get("reason") or "missing_cxp_mandate")
                    )
        elif self.sign_unsigned:
            result = self.gate.evaluate_payload(payload)
        else:
            result = self.gate.evaluate_missing_mandate(payload)

        if _is_denied(result):
            return deny(result)
        self._notify(
            {
                "path": path,
                "method": method,
                "decision": result.get("decision"),
                "reason": result.get("reason"),
                "receiptSha256": result.get("receiptSha256"),
            }
        )
        return self._forward(input_value, init, request)

    def _forward(self, input_value: Any, init: Any, request: dict[str, Any]) -> Any:
        if self.base_fetch is not None:
            return self.base_fetch(input_value, init)
        return _default_fetch(input_value, init, request, self.max_body_bytes)

    def close(self) -> None:
        return None


def create_cxp_fetch_agent(
    gate: Any,
    options: Any = None,
) -> CxpFetchAgent:
    """Wraps outbound fetch-like calls with fail-closed CXP enforcement."""
    opts = dict(options) if isinstance(options, Mapping) else {}
    if isinstance(gate, Mapping) and not isinstance(gate.get("gate"), CxpLocalGate):
        gate_options, proxy_options = _pop_proxy_options(gate)
        merged_options = dict(proxy_options)
        merged_options.update(opts)
        opts = merged_options
        coerced_gate = create_adapter_gate(gate_options)
    else:
        coerced_gate = _coerce_gate(gate)
    raw_routes = _field(opts, "routes", default=None)
    routes = list(raw_routes) if raw_routes is not None else []
    resolve_mandate = _field(opts, "resolveMandate", "resolve_mandate", default=None)
    sign_unsigned = _field(opts, "signUnsigned", "sign_unsigned", default=True)
    max_body_bytes = int(
        _field(opts, "maxBodyBytes", "max_body_bytes", default=1024 * 1024)
    )
    base_fetch = _field(opts, "baseFetch", "base_fetch", default=None)
    on_decision = _field(opts, "onDecision", "on_decision", default=None)
    _merge_route_policies(coerced_gate, routes)
    return CxpFetchAgent(
        coerced_gate,
        routes=routes,
        resolve_mandate=resolve_mandate,
        sign_unsigned=sign_unsigned is not False,
        max_body_bytes=max_body_bytes,
        base_fetch=base_fetch,
        on_decision=on_decision,
    )


def wrap_proxy_fetch(
    fetch_fn: Callable[..., Any],
    options: Any,
    existing_gate: CxpLocalGate | None = None,
    *,
    routes: Any = None,
    resolve_mandate: Callable[..., Any] | None = None,
    sign_unsigned: bool = True,
    max_body_bytes: int = 1024 * 1024,
    on_decision: Callable[[dict[str, Any]], Any] | None = None,
) -> Callable[..., Any]:
    """Wraps a fetch-like ``(input, init)`` function with CXP enforcement."""
    gate: CxpLocalGate | None = None
    if existing_gate is not None:
        gate = _coerce_gate(existing_gate)
    if isinstance(options, CxpLocalGate) or hasattr(options, "gate"):
        if gate is None:
            gate = _coerce_gate(options)
        route_list = list(routes or ())
    elif isinstance(options, Mapping):
        gate_options, proxy_options = _pop_proxy_options(options)
        if routes is None:
            routes = proxy_options.get("routes")
        if resolve_mandate is None:
            resolve_mandate = proxy_options.get("resolve_mandate")
        if "max_body_bytes" in proxy_options:
            max_body_bytes = int(proxy_options["max_body_bytes"])
        if gate is None:
            gate = create_adapter_gate(gate_options)
        route_list = list(routes or ())
    elif options is None and gate is not None:
        route_list = list(routes or ())
    else:
        raise TypeError("Expected a CxpLocalGate or adapter options mapping")

    if gate is None:
        raise ValueError("proxy adapter requires a gate")
    _merge_route_policies(gate, route_list)
    agent = CxpFetchAgent(
        gate,
        routes=route_list,
        resolve_mandate=resolve_mandate,
        sign_unsigned=sign_unsigned,
        max_body_bytes=max_body_bytes,
        base_fetch=fetch_fn,
        on_decision=on_decision,
    )

    def wrapped(input_value: Any, init: Any = None) -> Any:
        return agent.fetch(input_value, init)

    wrapped.agent = agent  # type: ignore[attr-defined]
    return wrapped
