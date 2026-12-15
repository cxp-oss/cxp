"""
Drop-in 5-Line Client SDK Wrappers for Enforce Mode (LangGraph & FastMCP).

Enables production Python agents to cryptographically sign outbound MCP `tools/call`
payloads with a local agent key + human-signed CXP-001 Delegation Grant in 5 lines of code.
"""

from __future__ import annotations

import functools
import json
import urllib.error
import urllib.request
from typing import Any, Callable

from .gate import create_execution_mandate


class CxpGateDeniedError(RuntimeError):
    """Raised when a downstream CXP Gate rejects an agent tool call fail-closed."""

    def __init__(self, reason: str, receipt: dict[str, Any] | None = None) -> None:
        super().__init__(f"CXP Gate DENY: {reason}")
        self.reason = reason
        self.receipt = receipt


class CxpMandateSigner:
    """Signs outbound MCP `tools/call` payloads using an agent key + human Delegation Grant."""

    def __init__(
        self,
        agent_private_key: dict[str, Any],
        delegation_chain: list[dict[str, Any]],
        *,
        ttl_seconds: int = 120,
    ) -> None:
        self.agent_private_key = agent_private_key
        self.delegation_chain = list(delegation_chain)
        self.ttl_seconds = ttl_seconds

    def build_mcp_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str | int = "mcp_1",
    ) -> dict[str, Any]:
        """Builds a JSON-RPC 2.0 `tools/call` payload with `params._meta.cxp_mandate` attached."""
        raw_payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
            },
        }
        mandate = create_execution_mandate(
            self.agent_private_key,
            raw_payload,
            delegation_chain=self.delegation_chain,
            ttl_seconds=self.ttl_seconds,
        )
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
                "_meta": {"cxp_mandate": mandate},
            },
        }


def wrap_langgraph_tool(
    tool_fn: Callable[..., Any],
    *,
    signer: CxpMandateSigner,
    gate_url: str | None = None,
    evaluator: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    tool_name: str | None = None,
) -> Callable[..., Any]:
    """
    Drop-in 5-line wrapper for LangGraph / LangChain Python tools.

    Signs the tool invocation arguments with `signer` and either verifies locally via `evaluator`
    or enforces against a running `cxp-gate proxy --mode enforce` endpoint (`gate_url`) before
    executing `tool_fn`. Raises `CxpGateDeniedError` fail-closed on DENY.
    """
    resolved_tool = tool_name or getattr(tool_fn, "name", None) or getattr(tool_fn, "__name__", "unknown_tool")

    @functools.wraps(tool_fn)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        call_args = dict(kwargs)
        if args and not call_args and isinstance(args[0], dict):
            call_args = dict(args[0])
        signed_envelope = signer.build_mcp_call(resolved_tool, call_args)

        if evaluator is not None:
            verdict = evaluator(signed_envelope)
            if not verdict.get("allowed", False):
                raise CxpGateDeniedError(
                    str(verdict.get("reason", "denied")),
                    verdict.get("receipt"),
                )
            return tool_fn(*args, **kwargs)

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
                raise CxpGateDeniedError(
                    str(err_data.get("reason", f"http_{exc.code}")),
                    err_data.get("receipt"),
                ) from exc

        return signed_envelope

    return wrapped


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
