"""Tests for the HTTP transport-gate CXP adapter (Python)."""

from __future__ import annotations

import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CXP_PROXY_CALL_RPC_ID,
    CxpAdapterDeniedError,
    InMemoryNonceStore,
    InMemoryVelocityTracker,
    ToolPolicyContract,
    build_compact_mandate_headers,
    build_mcp_tool_call_payload,
    build_proxy_tool_policies,
    create_adapter_gate,
    create_delegation_grant,
    create_execution_mandate,
    create_cxp_fetch_agent,
    create_cxp_proxy_server,
    default_proxy_tool_name,
    generate_key_pair,
    public_key_to_principal_entry,
    resolve_detached_mandate,
    verify_execution_receipt,
    wrap_proxy_fetch,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
NOW = "2026-12-09T12:00:00Z"
NOT_BEFORE = "2026-12-09T11:00:00Z"
EXPIRES_AT = "2026-12-10T12:00:00Z"
KEY_NB = "2026-01-01T00:00:00Z"
KEY_NA = "2028-01-01T00:00:00Z"

REFUND_ROUTE = {
    "path": "/v1/refund",
    "kind": "raw-json",
    "tool": "refund",
    "contract": {
        "tool": "refund",
        "monetary": {"path": "amount_usd", "scale": 1},
        "predicates": [{"path": "amount_usd", "op": "lte", "value": 100}],
    },
}
CHARGE_ROUTE = {
    "path": "/v1/charge",
    "kind": "raw-json",
    "tool": "charge",
    "policy": {"maxAmountUsd": 500},
}


def base_scope(**overrides):
    scope = {
        "allowed_tools": ["refund", "charge"],
        "allowed_envs": ["unspecified", "default", "staging"],
        "max_amount_usd": 500,
        "max_window_spend_usd": 1000,
        "max_calls_per_window": 10,
        "window_seconds": 300,
        "require_human_quorum": False,
    }
    scope.update(overrides)
    return scope


class Fixture:
    def __init__(self, **scope_overrides):
        self.human = generate_key_pair(kid="human_proxy_01", alg="ecdsa-p256")
        self.agent = generate_key_pair(kid="agent_proxy_01", alg=MACHINE)
        self.gate_key = generate_key_pair(kid="gate_proxy_01", alg=MACHINE)
        self.scope = base_scope(**scope_overrides)
        self.grant = create_delegation_grant(
            self.human["privateKey"],
            self.agent["publicKey"]["kid"],
            self.scope,
            not_before=NOT_BEFORE,
            expires_at=EXPIRES_AT,
        )
        self.directory = {
            "v": "1.0",
            "issuer": "https://proxy.example.test",
            "updated_at": NOW,
            "keys": [
                public_key_to_principal_entry(
                    self.human["publicKey"], "human", not_before=KEY_NB, not_after=KEY_NA
                ),
                public_key_to_principal_entry(
                    self.agent["publicKey"], "ai-agent", not_before=KEY_NB, not_after=KEY_NA
                ),
                public_key_to_principal_entry(
                    self.gate_key["publicKey"], "witness", not_before=KEY_NB, not_after=KEY_NA
                ),
            ],
            "circuit_breakers": [],
        }

    def gate_options(self, **extra):
        opts = {
            "agentPrivateKey": self.agent["privateKey"],
            "delegationChain": [self.grant],
            "directory": self.directory,
            "gatePrivateKey": self.gate_key["privateKey"],
            "defaultScope": self.scope,
            "now": NOW,
        }
        opts.update(extra)
        return opts

    def sign(self, route, args, ttl=60):
        payload = build_mcp_tool_call_payload(
            default_proxy_tool_name(route), args, rpc_id=CXP_PROXY_CALL_RPC_ID
        )
        mandate = create_execution_mandate(
            self.agent["privateKey"],
            payload,
            [self.grant],
            ttl_seconds=ttl,
            ts=NOW,
        )
        return mandate, build_compact_mandate_headers(mandate)["headers"]


class _Upstream:
    def __init__(self):
        self.calls = 0
        self.bodies = []
        self.headers = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):  # noqa: A003
                return

            def _respond(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length > 0 else b""
                outer.calls += 1
                outer.bodies.append(raw)
                outer.headers.append({k.lower(): v for k, v in self.headers.items()})
                body = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                self._respond()

            def do_GET(self):  # noqa: N802
                self._respond()

            def do_DELETE(self):  # noqa: N802
                self._respond()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _start_server(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server.server_address[1]


def _stop_server(server):
    server.shutdown()
    server.server_close()


def _http(method, url, headers=None, body=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as res:
            return res.status, dict(res.headers.items()), res.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def _reason(headers):
    for key, value in headers.items():
        if key.lower() == "x-cxp-reason":
            return value
    return None


def _header(headers, name):
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


class ProxyAdapterTests(unittest.TestCase):
    def test_default_proxy_tool_name_and_policies(self):
        self.assertEqual(default_proxy_tool_name(REFUND_ROUTE), "refund")
        self.assertEqual(default_proxy_tool_name({"path": "/v1/refund"}), "v1_refund")
        self.assertEqual(default_proxy_tool_name({"path": "/"}), "unknown_tool")
        policies = build_proxy_tool_policies([REFUND_ROUTE, CHARGE_ROUTE])
        self.assertIsInstance(policies["refund"], ToolPolicyContract)
        self.assertIsInstance(policies["charge"], ToolPolicyContract)
        self.assertEqual(policies["charge"].monetary.path, "amount_usd")
        self.assertEqual(policies["charge"].predicates[0].op, "lte")

    def test_resolve_detached_mandate_verifies_digest_principal_version_and_tamper(self):
        fx = Fixture()
        mandate, headers = fx.sign(REFUND_ROUTE, {"amount_usd": 25})
        sha = headers["X-CXP-Mandate-SHA256"]

        ok = resolve_detached_mandate({"headers": headers}, lambda s: mandate if s == sha else None)
        self.assertIsNotNone(ok.get("mandate"))
        self.assertEqual(ok.get("sha256"), sha)

        missing = resolve_detached_mandate({"headers": {}}, lambda _s: mandate)
        self.assertEqual(missing["reason"], "missing_cxp_mandate")

        bad_version = resolve_detached_mandate(
            {"headers": {**headers, "X-CXP-Version": "9.9"}}, lambda _s: mandate
        )
        self.assertEqual(bad_version["reason"], "profile_version_unsupported")

        bad_sha = resolve_detached_mandate(
            {"headers": {**headers, "X-CXP-Mandate-SHA256": "not-a-digest"}},
            lambda _s: mandate,
        )
        self.assertEqual(bad_sha["reason"], "invalid_mandate_sha256")

        no_resolver = resolve_detached_mandate({"headers": headers}, None)
        self.assertEqual(no_resolver["reason"], "mandate_resolver_unavailable")

        def failing(_s):
            raise RuntimeError("boom")

        self.assertEqual(
            resolve_detached_mandate({"headers": headers}, failing)["reason"],
            "mandate_resolve_failed",
        )
        self.assertEqual(
            resolve_detached_mandate({"headers": headers}, lambda _s: None)["reason"],
            "mandate_not_found",
        )

        # Foreign digest resolves to the right mandate? Return wrong mandate -> mismatch.
        other, _ = fx.sign(REFUND_ROUTE, {"amount_usd": 10})
        mismatch = resolve_detached_mandate({"headers": headers}, lambda _s: other)
        self.assertEqual(mismatch["reason"], "mandate_sha256_mismatch")

        wrong_principal = resolve_detached_mandate(
            {"headers": {**headers, "X-CXP-Principal": "someone_else"}},
            lambda _s: mandate,
        )
        self.assertEqual(wrong_principal["reason"], "principal_mismatch")

    def test_proxy_allows_valid_detached_mandate_and_rejects_replay(self):
        fx = Fixture()
        upstream = _Upstream()
        mandate, headers = fx.sign(REFUND_ROUTE, {"amount_usd": 25})
        receipts = []
        proxy = create_cxp_proxy_server(
            {
                **fx.gate_options(
                    resolveMandate=lambda sha: mandate
                    if sha == headers["X-CXP-Mandate-SHA256"]
                    else None,
                    onReceipt=lambda r: receipts.append(r),
                ),
                "upstreamUrl": upstream.url,
                "routes": [REFUND_ROUTE],
                "nonceStore": InMemoryNonceStore(),
                "velocityTracker": InMemoryVelocityTracker(),
            }
        )
        port = _start_server(proxy)
        try:
            url = f"http://127.0.0.1:{port}/v1/refund"
            status, res_headers, _ = _http(
                "POST",
                url,
                {**headers, "Content-Type": "application/json"},
                json.dumps({"amount_usd": 25}).encode("utf-8"),
            )
            self.assertEqual(status, 200)
            self.assertEqual(_header(res_headers, "x-cxp-decision"), "ALLOW")
            self.assertEqual(upstream.calls, 1)
            self.assertTrue(receipts)
            self.assertTrue(
                verify_execution_receipt(receipts[0]["receipt"], fx.gate_key["publicKey"])["valid"]
            )
            # Replay must fail closed without reaching upstream.
            status2, res_headers2, _ = _http(
                "POST",
                url,
                {**headers, "Content-Type": "application/json"},
                json.dumps({"amount_usd": 25}).encode("utf-8"),
            )
            self.assertEqual(status2, 403)
            self.assertEqual(_reason(res_headers2), "mandate_replay_detected")
            self.assertEqual(upstream.calls, 1)
        finally:
            _stop_server(proxy)
            upstream.close()

    def test_proxy_fails_closed_on_missing_mandate_and_predicate_violation(self):
        fx = Fixture()
        upstream = _Upstream()
        over_mandate, over_headers = fx.sign(REFUND_ROUTE, {"amount_usd": 200})
        proxy = create_cxp_proxy_server(
            {
                **fx.gate_options(
                    resolveMandate=lambda sha: over_mandate
                    if sha == over_headers["X-CXP-Mandate-SHA256"]
                    else None
                ),
                "upstreamUrl": upstream.url,
                "routes": [REFUND_ROUTE],
                "nonceStore": InMemoryNonceStore(),
                "velocityTracker": InMemoryVelocityTracker(),
            }
        )
        port = _start_server(proxy)
        try:
            url = f"http://127.0.0.1:{port}/v1/refund"
            status, headers, _ = _http(
                "POST", url, {"Content-Type": "application/json"}, b'{"amount_usd":25}'
            )
            self.assertEqual(status, 403)
            self.assertEqual(_reason(headers), "missing_cxp_mandate")

            status2, headers2, _ = _http(
                "POST",
                url,
                {**over_headers, "Content-Type": "application/json"},
                json.dumps({"amount_usd": 200}).encode("utf-8"),
            )
            self.assertEqual(status2, 403)
            self.assertEqual(_reason(headers2), "policy_predicate_failed:amount_usd:lte")
            self.assertEqual(upstream.calls, 0)
        finally:
            _stop_server(proxy)
            upstream.close()

    def test_proxy_inline_meta_mandate_is_stripped_before_forwarding(self):
        fx = Fixture()
        upstream = _Upstream()
        inline_route = {**REFUND_ROUTE, "mandateLocation": "inline-meta"}
        args = {"amount_usd": 25}
        payload = build_mcp_tool_call_payload(
            "refund", args, rpc_id=CXP_PROXY_CALL_RPC_ID
        )
        mandate = create_execution_mandate(
            fx.agent["privateKey"], payload, [fx.grant], ttl_seconds=60, ts=NOW
        )
        proxy = create_cxp_proxy_server(
            {
                **fx.gate_options(),
                "upstreamUrl": upstream.url,
                "routes": [inline_route],
                "nonceStore": InMemoryNonceStore(),
                "velocityTracker": InMemoryVelocityTracker(),
            }
        )
        port = _start_server(proxy)
        try:
            body = {
                "amount_usd": 25,
                "_meta": {"cxp_mandate": mandate},
            }
            status, headers, _ = _http(
                "POST",
                f"http://127.0.0.1:{port}/v1/refund",
                {"Content-Type": "application/json"},
                json.dumps(body).encode("utf-8"),
            )
            self.assertEqual(status, 200)
            self.assertEqual(_header(headers, "x-cxp-decision"), "ALLOW")
            self.assertEqual(upstream.calls, 1)
            forwarded = json.loads(upstream.bodies[0].decode("utf-8"))
            self.assertEqual(forwarded, {"amount_usd": 25})
        finally:
            _stop_server(proxy)
            upstream.close()

    def test_proxy_mcp_route_enforces_tools_call_and_strips_mandate(self):
        fx = Fixture()
        upstream = _Upstream()
        mcp_route = {"path": "/mcp", "kind": "mcp", "tool": "refund"}
        args = {"amount_usd": 25, "env": "staging"}
        payload = build_mcp_tool_call_payload("refund", args, rpc_id="mcp_1")
        mandate = create_execution_mandate(
            fx.agent["privateKey"], payload, [fx.grant], ttl_seconds=60, ts=NOW
        )
        proxy = create_cxp_proxy_server(
            {
                **fx.gate_options(),
                "upstreamUrl": upstream.url,
                "routes": [mcp_route],
                "nonceStore": InMemoryNonceStore(),
                "velocityTracker": InMemoryVelocityTracker(),
            }
        )
        port = _start_server(proxy)
        try:
            message = build_mcp_tool_call_payload(
                "refund", args, rpc_id="mcp_1", mandate=mandate
            )
            status, headers, _ = _http(
                "POST",
                f"http://127.0.0.1:{port}/mcp",
                {"Content-Type": "application/json"},
                json.dumps(message).encode("utf-8"),
            )
            self.assertEqual(status, 200)
            self.assertEqual(_header(headers, "x-cxp-decision"), "ALLOW")
            forwarded = json.loads(upstream.bodies[0].decode("utf-8"))
            self.assertNotIn("_meta", forwarded["params"])
            # Missing mandate fails closed.
            unsigned = {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "refund", "arguments": args},
            }
            status2, headers2, body2 = _http(
                "POST",
                f"http://127.0.0.1:{port}/mcp",
                {"Content-Type": "application/json"},
                json.dumps(unsigned).encode("utf-8"),
            )
            self.assertEqual(status2, 403)
            self.assertEqual(_reason(headers2), "missing_cxp_mandate")
            parsed = json.loads(body2.decode("utf-8"))
            self.assertEqual(parsed["error"]["code"], -32003)
        finally:
            _stop_server(proxy)
            upstream.close()

    def test_proxy_rejects_unsafe_targets_and_lockdown_denies_all_routes(self):
        fx = Fixture()
        upstream = _Upstream()
        proxy = create_cxp_proxy_server(
            {
                **fx.gate_options(),
                "upstreamUrl": upstream.url,
                "routes": [REFUND_ROUTE],
                "mode": "lockdown",
                "nonceStore": InMemoryNonceStore(),
                "velocityTracker": InMemoryVelocityTracker(),
            }
        )
        port = _start_server(proxy)
        try:
            # Direct raw socket request with an unsafe path.
            import socket

            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            sock.sendall(b"GET /../evil HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            raw = sock.recv(4096).decode("latin1")
            sock.close()
            self.assertIn("400", raw.splitlines()[0])

            status, headers, _ = _http("GET", f"http://127.0.0.1:{port}/healthz")
            self.assertEqual(status, 200)

            status2, headers2, _ = _http(
                "POST",
                f"http://127.0.0.1:{port}/v1/refund",
                {"Content-Type": "application/json"},
                b'{"amount_usd":25}',
            )
            self.assertEqual(status2, 403)
            self.assertEqual(_reason(headers2), "lockdown_mode")
            self.assertEqual(upstream.calls, 0)
        finally:
            _stop_server(proxy)
            upstream.close()

    def test_fetch_agent_allows_denies_and_stops_spend_loop(self):
        fx = Fixture()
        upstream = _Upstream()
        gate_opts = fx.gate_options()
        gate = create_adapter_gate(gate_opts)
        mandate, headers = fx.sign(REFUND_ROUTE, {"amount_usd": 25})
        fetch = create_cxp_fetch_agent(
            gate,
            {
                "routes": [REFUND_ROUTE, CHARGE_ROUTE],
                "resolveMandate": lambda sha: (
                    mandate if sha == headers["X-CXP-Mandate-SHA256"] else None
                ),
                "baseFetch": lambda input_value, init=None: {
                    "ok": True,
                    "url": input_value,
                },
            },
        )
        allowed = fetch.fetch(
            f"{upstream.url}/v1/refund",
            {
                "method": "POST",
                "headers": {**headers, "Content-Type": "application/json"},
                "body": json.dumps({"amount_usd": 25}),
            },
        )
        self.assertTrue(allowed["ok"])
        # Replay must raise.
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            fetch.fetch(
                f"{upstream.url}/v1/refund",
                {
                    "method": "POST",
                    "headers": {**headers, "Content-Type": "application/json"},
                    "body": json.dumps({"amount_usd": 25}),
                },
            )
        self.assertEqual(ctx.exception.reason, "mandate_replay_detected")

        # Cumulative spend loop on unsigned calls (signUnsigned default true).
        loop_fetch = wrap_proxy_fetch(
            lambda input_value, init=None: {"ok": True},
            {
                **fx.gate_options(),
                "nonceStore": InMemoryNonceStore(),
                "velocityTracker": InMemoryVelocityTracker(),
            },
            routes=[CHARGE_ROUTE],
        )
        loop_fetch(
            f"{upstream.url}/v1/charge",
            {"method": "POST", "headers": {"Content-Type": "application/json"}, "body": '{"amount_usd":400}'},
        )
        loop_fetch(
            f"{upstream.url}/v1/charge",
            {"method": "POST", "headers": {"Content-Type": "application/json"}, "body": '{"amount_usd":400}'},
        )
        with self.assertRaises(CxpAdapterDeniedError) as loop_ctx:
            loop_fetch(
                f"{upstream.url}/v1/charge",
                {"method": "POST", "headers": {"Content-Type": "application/json"}, "body": '{"amount_usd":400}'},
            )
        self.assertEqual(loop_ctx.exception.reason, "velocity_spend_cap_exceeded")
        self.assertTrue(
            verify_execution_receipt(
                loop_ctx.exception.receipt, fx.gate_key["publicKey"]
            )["valid"]
        )
        upstream.close()

    def test_fetch_agent_fails_closed_on_bad_content_type_json_and_routes(self):
        fx = Fixture()
        gate = create_adapter_gate(fx.gate_options())
        agent = create_cxp_fetch_agent(
            gate,
            {
                "routes": [REFUND_ROUTE],
                "baseFetch": lambda input_value, init=None: {"ok": True},
            },
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            agent.fetch(
                "https://api.example.test/unregistered",
                {"method": "POST", "headers": {"Content-Type": "application/json"}, "body": "{}"},
            )
        self.assertEqual(ctx.exception.reason, "route_not_registered")

        with self.assertRaises(CxpAdapterDeniedError) as ctx2:
            agent.fetch(
                "https://api.example.test/v1/refund",
                {"method": "POST", "headers": {"Content-Type": "text/plain"}, "body": "not-json"},
            )
        self.assertEqual(ctx2.exception.reason, "unsupported_content_type")

        with self.assertRaises(CxpAdapterDeniedError) as ctx3:
            agent.fetch(
                "https://api.example.test/v1/refund",
                {"method": "POST", "headers": {"Content-Type": "application/json"}, "body": "{broken"},
            )
        self.assertEqual(ctx3.exception.reason, "invalid_json")

        with self.assertRaises(CxpAdapterDeniedError) as ctx4:
            agent.fetch(
                "https://api.example.test/v1/refund",
                {
                    "method": "POST",
                    "headers": {
                        "Content-Type": "application/json",
                        "X-CXP-Mandate-SHA256": "0" * 64,
                    },
                    "body": '{"amount_usd":10}',
                },
            )
        self.assertEqual(ctx4.exception.reason, "mandate_resolver_unavailable")

        # Missing-route deny when routes list is configured already covered; tampered digest covered.
        mandate, headers = fx.sign(REFUND_ROUTE, {"amount_usd": 10})
        tampered_agent = create_cxp_fetch_agent(
            gate,
            {
                "routes": [REFUND_ROUTE],
                "resolveMandate": lambda _sha: mandate,
                "baseFetch": lambda input_value, init=None: {"ok": True},
            },
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx5:
            tampered_agent.fetch(
                "https://api.example.test/v1/refund",
                {
                    "method": "POST",
                    "headers": {
                        "Content-Type": "application/json",
                        "X-CXP-Mandate-SHA256": "f" * 64,
                        "X-CXP-Principal": headers["X-CXP-Principal"],
                    },
                    "body": '{"amount_usd":10}',
                },
            )
        self.assertEqual(ctx5.exception.reason, "mandate_sha256_mismatch")


if __name__ == "__main__":
    unittest.main()
