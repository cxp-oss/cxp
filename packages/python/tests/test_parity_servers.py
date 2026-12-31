"""Parity tests for Python ML-DSA/sign helpers, async gate, and HTTP/stdio gate servers."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import socket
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
    CXP_CNSA20_ALG,
    CXP_PQ_COMPLIANCE_ALG,
    AuditBlastRadiusTracker,
    InMemoryNonceStore,
    InMemoryVelocityTracker,
    attach_mandate_to_payload,
    build_compact_mandate_headers,
    compare_utf16_code_units,
    create_delegation_grant,
    create_execution_mandate,
    create_gate_proxy_server,
    create_local_signer,
    create_signing_sidecar_server,
    create_stdio_mcp_gate_proxy,
    create_unified_gateway_server,
    decode_mldsa65_spki,
    decode_mldsa87_spki,
    encode_mldsa65_spki,
    encode_mldsa87_spki,
    evaluate_gate,
    evaluate_gate_async,
    generate_key_pair,
    get_mldsa65_backend,
    has_native_mldsa65,
    has_native_mldsa87,
    infer_tool_policy_contracts,
    is_mcp_passthrough_message,
    ml_dsa65_key_gen,
    ml_dsa65_sign,
    ml_dsa65_verify,
    ml_dsa87_key_gen,
    ml_dsa87_sign,
    ml_dsa87_verify,
    process_stdio_mcp_line,
    public_key_to_principal_entry,
    sdk_info,
    unwrap_payload_and_mandate,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"


def _scope(**overrides):
    scope = {
        "allowed_tools": ["issue_refund", "db.execute_query"],
        "allowed_envs": ["staging"],
        "max_amount_usd": 500,
        "max_window_spend_usd": 1000,
        "max_calls_per_window": 10,
        "window_seconds": 300,
        "require_human_quorum": False,
    }
    scope.update(overrides)
    return scope


def _mcp_call(name, arguments, call_id="req-1"):
    return {
        "jsonrpc": "2.0",
        "id": call_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


class _Fixture:
    def __init__(self):
        self.human = generate_key_pair(kid="h_root", alg="ecdsa-p256")
        self.agent = generate_key_pair(kid="a_bot", alg=MACHINE)
        self.gate_key = generate_key_pair(kid="g_verifier", alg=MACHINE)
        self.scope = _scope()
        self.grant = create_delegation_grant(
            self.human["privateKey"], self.agent["publicKey"]["kid"], self.scope
        )
        self.directory = {
            "v": "1.0",
            "issuer": "https://example.test",
            "updated_at": "2026-12-20T00:00:00Z",
            "keys": [
                public_key_to_principal_entry(self.human["publicKey"], "human"),
                public_key_to_principal_entry(self.agent["publicKey"], "ai-agent"),
                public_key_to_principal_entry(self.gate_key["publicKey"], "witness"),
            ],
            "circuit_breakers": [],
        }


def _request(method, url, body=None, headers=None):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, raw


def _start(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server.server_address[1]


def _stop(server):
    server.shutdown()
    server.server_close()


class _UpstreamState:
    def __init__(self):
        self.hits = 0
        self.bodies = []


def _make_upstream(state=None):
    state = state or _UpstreamState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            raw = json.dumps({"sse": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Mcp-Session-Id", "sess_01")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_DELETE(self):
            state.hits += 1
            self.send_response(204)
            self.send_header("Mcp-Session-Id", "sess_01")
            self.end_headers()

        def do_POST(self):
            state.hits += 1
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            body = json.loads(raw.decode("utf-8"))
            state.bodies.append(body)
            if body.get("method") == "tools/list":
                resp = {
                    "jsonrpc": "2.0",
                    "id": body.get("id", 1),
                    "result": {
                        "tools": [
                            {
                                "name": "db.execute_query",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {
                                        "sql": {"type": "string"},
                                        "env": {"type": "string"},
                                    },
                                    "required": ["sql", "env"],
                                },
                            }
                        ]
                    },
                }
            else:
                resp = {
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "result": {"ok": True, "echo": body.get("method")},
                }
            out = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Mcp-Session-Id", "sess_01")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    return server, state


class ParityHelperTests(unittest.TestCase):
    def test_mldsa_spki_local_signer_and_options_dict(self) -> None:
        backend = get_mldsa65_backend()
        self.assertIn(backend, ("openssl-native", "cryptography", "pure-python"))
        native = backend != "pure-python"
        self.assertEqual(has_native_mldsa65(), native)
        self.assertEqual(has_native_mldsa87(), native)
        self.assertEqual(CXP_PQ_COMPLIANCE_ALG, "hybrid-ecdsa-p256-mldsa65")
        self.assertEqual(CXP_CNSA20_ALG, "hybrid-ecdsa-p384-mldsa87")
        self.assertEqual(sdk_info.version, "1.0")
        self.assertEqual(sdk_info.mlDsa65Backend, backend)

        kp65 = ml_dsa65_key_gen()
        msg = b"cxp parity message"
        sig65 = ml_dsa65_sign(kp65["secretKey"], msg)
        self.assertTrue(ml_dsa65_verify(kp65["publicKey"], msg, sig65))
        self.assertFalse(ml_dsa65_verify(kp65["publicKey"], msg + b"!", sig65))
        self.assertEqual(decode_mldsa65_spki(encode_mldsa65_spki(kp65["publicKey"])), kp65["publicKey"])

        sig65_det = ml_dsa65_sign(kp65["secretKey"], msg, {"rnd": b"\x00" * 32})
        self.assertTrue(ml_dsa65_verify(kp65["publicKey"], msg, sig65_det))
        sig65_hedged = ml_dsa65_sign(kp65["secretKey"], msg, {"rnd": b"\x01" * 32})
        self.assertTrue(ml_dsa65_verify(kp65["publicKey"], msg, sig65_hedged))
        self.assertNotEqual(sig65_det, sig65_hedged)
        with self.assertRaisesRegex(ValueError, "must be 32 bytes"):
            ml_dsa65_sign(kp65["secretKey"], msg, {"rnd": b"\x00" * 31})

        kp87 = ml_dsa87_key_gen()
        sig87 = ml_dsa87_sign(kp87["secretKey"], msg)
        self.assertTrue(ml_dsa87_verify(kp87["publicKey"], msg, sig87))
        sig87_hedged = ml_dsa87_sign(kp87["secretKey"], msg, {"rnd": b"\x02" * 32})
        self.assertTrue(ml_dsa87_verify(kp87["publicKey"], msg, sig87_hedged))
        self.assertNotEqual(sig87, sig87_hedged)
        self.assertEqual(decode_mldsa87_spki(encode_mldsa87_spki(kp87["publicKey"])), kp87["publicKey"])

        kp = generate_key_pair({"alg": MACHINE, "kid": "opt_agent", "createdAt": "2026-12-20T00:00:00Z"})
        self.assertEqual(kp["kid"], "opt_agent")
        signer = create_local_signer(kp["privateKey"])
        sig = asyncio.run(signer.signBytes(b"raw-bytes"))
        self.assertIn("ecdsa-p256", sig)
        self.assertIn("ml-dsa-65", sig)
        self.assertEqual(compare_utf16_code_units("a", "b"), -1)
        self.assertEqual(compare_utf16_code_units("b", "a"), 1)
        self.assertEqual(compare_utf16_code_units("a", "a"), 0)

    def test_mldsa_backend_overrides(self) -> None:
        previous = os.environ.get("CXP_MLDSA_BACKEND")
        seed = bytes(range(32))
        msg = b"backend override"
        backends = ["pure-python"]
        try:
            has_crypto_mldsa = (
                importlib.util.find_spec("cryptography") is not None
                and importlib.util.find_spec("cryptography.hazmat.primitives.asymmetric.mldsa")
                is not None
            )
        except Exception:
            has_crypto_mldsa = False
        if has_crypto_mldsa:
            backends.append("cryptography")
        try:
            for backend in backends:
                os.environ["CXP_MLDSA_BACKEND"] = backend
                self.assertEqual(get_mldsa65_backend(), backend)
                kp65 = ml_dsa65_key_gen(seed)
                sig65 = ml_dsa65_sign(kp65["secretKey"], msg)
                self.assertTrue(ml_dsa65_verify(kp65["publicKey"], msg, sig65))
                kp87 = ml_dsa87_key_gen(seed)
                sig87 = ml_dsa87_sign(kp87["secretKey"], msg)
                self.assertTrue(ml_dsa87_verify(kp87["publicKey"], msg, sig87))
        finally:
            if previous is None:
                os.environ.pop("CXP_MLDSA_BACKEND", None)
            else:
                os.environ["CXP_MLDSA_BACKEND"] = previous

    def test_async_gate_and_compact_headers_passthrough(self) -> None:
        fx = _Fixture()
        call = _mcp_call("issue_refund", {"amount_usd": 25, "env": "staging"})
        mandate = create_execution_mandate(fx.agent["privateKey"], call, [fx.grant])

        async def _run():
            class AsyncNonces:
                async def hasAndMark(self, key, expires_at_ms, now_ms):
                    return False

            class AsyncVelocity:
                async def checkAndReserve(self, *args):
                    return {
                        "allowed": True,
                        "currentSpendUsd": 25,
                        "currentCalls": 1,
                    }

            return await evaluate_gate_async(
                payload=call,
                mandate=mandate,
                directory=fx.directory,
                gate_private_key=fx.gate_key["privateKey"],
                velocity_tracker=AsyncVelocity(),
                nonce_store=AsyncNonces(),
            )

        res = asyncio.run(_run())
        self.assertTrue(res["allowed"])
        self.assertEqual(res["decision"], "ALLOW")
        with self.assertRaises(TypeError):
            evaluate_gate(
                payload=call,
                mandate=mandate,
                directory=fx.directory,
                gate_private_key=fx.gate_key["privateKey"],
                nonce_store=type(
                    "AsyncNonces",
                    (),
                    {"has_and_mark": lambda self, *a: asyncio.sleep(0, result=False)},
                )(),
            )

        headers = build_compact_mandate_headers(mandate)
        self.assertEqual(headers["headers"]["X-CXP-Principal"], fx.agent["kid"])
        self.assertGreater(headers["headerBytes"], 0)
        self.assertLess(headers["headerBytes"], 400)

        attached = attach_mandate_to_payload(fx.agent["privateKey"], call, {"delegationChain": [fx.grant]})
        self.assertIn("cxp_mandate", attached["signedBody"]["params"]["_meta"])
        self.assertIn("X-CXP-Mandate-SHA256", attached["compactHeaders"])
        unwrapped = unwrap_payload_and_mandate(attached["signedBody"])
        self.assertEqual(unwrapped["mandate"]["body"]["mandate_id"], attached["mandate"]["body"]["mandate_id"])
        self.assertTrue(unwrapped["isMcpJsonRpc"])
        self.assertEqual(unwrapped["rpcId"], "req-1")
        self.assertTrue(is_mcp_passthrough_message({"jsonrpc": "2.0", "method": "tools/list"}))
        self.assertTrue(is_mcp_passthrough_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertFalse(is_mcp_passthrough_message({"jsonrpc": "2.0", "method": "tools/call"}))

    def test_inferred_policies_contracts_view(self) -> None:
        result = infer_tool_policy_contracts(
            [
                {
                    "name": "db.execute_query",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"sql": {"type": "string"}, "env": {"type": "string"}},
                        "required": ["sql", "env"],
                    },
                }
            ]
        )
        self.assertIn("db.execute_query", result)
        self.assertIn("db.execute_query", result.policies)
        self.assertEqual(result.details[0]["policyPack"], "database-sql")
        self.assertTrue(result.details[0]["rationale"])

    def test_stdio_options_mapping_and_async_enforce(self) -> None:
        fx = _Fixture()
        line = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "issue_refund", "arguments": {"amount_usd": 10, "env": "staging"}},
            }
        )
        out = process_stdio_mcp_line(
            line,
            {
                "getDirectory": lambda: fx.directory,
                "gatePrivateKey": fx.gate_key["privateKey"],
                "mode": "enforce",
            },
        )
        parsed = json.loads(out["blockResponseLine"])
        self.assertEqual(parsed["id"], 4)
        self.assertEqual(parsed["error"]["code"], -32003)
        self.assertIn("missing_cxp_mandate", parsed["error"]["message"])


class ProxyServerTests(unittest.TestCase):
    def test_gate_proxy_enforce_allows_denies_and_passthrough(self) -> None:
        fx = _Fixture()
        upstream, state = _make_upstream()
        up_port = _start(upstream)
        proxy = create_gate_proxy_server(
            {
                "upstreamUrl": f"http://127.0.0.1:{up_port}",
                "getDirectory": lambda: fx.directory,
                "gatePrivateKey": fx.gate_key["privateKey"],
                "mode": "enforce",
            }
        )
        proxy_port = _start(proxy)
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            status, headers, body = _request("GET", f"{base}/healthz")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["component"], "cxp-gate-proxy")

            ok_call = _mcp_call("issue_refund", {"amount_usd": 95, "env": "staging"}, "mcp-1")
            attached = attach_mandate_to_payload(
                fx.agent["privateKey"], ok_call, {"delegationChain": [fx.grant]}
            )
            status, headers, body = _request("POST", f"{base}/mcp", attached["signedBody"])
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("x-cxp-decision"), "ALLOW")
            self.assertTrue(headers.get("x-cxp-receipt-sha256"))
            self.assertTrue(json.loads(body)["result"]["ok"])

            bad_call = _mcp_call("issue_refund", {"amount_usd": 9999, "env": "staging"}, "mcp-2")
            bad_mandate = create_execution_mandate(
                fx.agent["privateKey"], bad_call, {"delegationChain": [fx.grant]}
            )
            status, headers, body = _request(
                "POST", f"{base}/mcp", {"payload": bad_call, "cxp_mandate": bad_mandate}
            )
            self.assertEqual(status, 403)
            self.assertEqual(headers.get("x-cxp-decision"), "DENY")
            self.assertEqual(headers.get("x-cxp-reason"), "amount_cap_exceeded")

            status, headers, _ = _request(
                "POST",
                f"{base}/mcp",
                _mcp_call("issue_refund", {"amount_usd": 10, "env": "staging"}, "u1"),
            )
            self.assertEqual(status, 403)
            self.assertEqual(headers.get("x-cxp-reason"), "missing_cxp_mandate")

            status, headers, _ = _request(
                "POST", f"{base}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("x-cxp-decision"), "PASSTHROUGH")
            status, _, body = _request("GET", f"{base}/_cxp/inferred-policies")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["totalTools"], 1)

            status, headers, _ = _request("GET", f"{base}/mcp", headers={"Accept": "text/event-stream"})
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("mcp-session-id"), "sess_01")
            status, _, _ = _request("DELETE", f"{base}/mcp")
            self.assertEqual(status, 204)
        finally:
            _stop(proxy)
            _stop(upstream)

    def test_gate_proxy_audit_mode_records_unsigned_blast_radius(self) -> None:
        fx = _Fixture()
        upstream, _ = _make_upstream()
        up_port = _start(upstream)
        tracker = AuditBlastRadiusTracker()
        proxy = create_gate_proxy_server(
            {
                "upstreamUrl": f"http://127.0.0.1:{up_port}",
                "getDirectory": lambda: fx.directory,
                "gatePrivateKey": fx.gate_key["privateKey"],
                "mode": "audit",
                "blastRadiusTracker": tracker,
            }
        )
        proxy_port = _start(proxy)
        base = f"http://127.0.0.1:{proxy_port}"
        try:
            status, headers, _ = _request(
                "POST",
                f"{base}/mcp",
                _mcp_call(
                    "issue_refund",
                    {"order_id": "ord_7", "amount_usd": 1200, "env": "prod"},
                    2,
                ),
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("x-cxp-decision"), "AUDIT_ONLY")
            self.assertIn("missing_cxp_mandate", headers.get("x-cxp-audit-would-block", ""))
            status, _, body = _request("GET", f"{base}/_cxp/blast-radius")
            report = json.loads(body)
            self.assertEqual(report["totalToolCalls"], 1)
            self.assertEqual(report["unsignedCalls"], 1)
            self.assertEqual(report["cumulativeExposureUsd"], 1200)
        finally:
            _stop(proxy)
            _stop(upstream)

    def test_signing_sidecar_enforces_zero_code_change(self) -> None:
        fx = _Fixture()
        upstream, _ = _make_upstream()
        up_port = _start(upstream)
        gate_proxy = create_gate_proxy_server(
            {
                "upstreamUrl": f"http://127.0.0.1:{up_port}",
                "getDirectory": lambda: fx.directory,
                "gatePrivateKey": fx.gate_key["privateKey"],
                "mode": "enforce",
            }
        )
        gate_port = _start(gate_proxy)
        sidecar = create_signing_sidecar_server(
            {
                "upstreamGateUrl": f"http://127.0.0.1:{gate_port}",
                "agentPrivateKey": fx.agent["privateKey"],
                "getDelegationChain": lambda: [fx.grant],
            }
        )
        sidecar_port = _start(sidecar)
        try:
            status, headers, _ = _request(
                "POST",
                f"http://127.0.0.1:{sidecar_port}/mcp",
                _mcp_call(
                    "issue_refund",
                    {"order_id": "ord_1", "amount_usd": 120, "env": "staging"},
                    "sidecar-ok",
                ),
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("x-cxp-decision"), "ALLOW")
            self.assertEqual(headers.get("x-cxp-sidecar-signed-by"), fx.agent["kid"])
            status, headers, _ = _request(
                "POST",
                f"http://127.0.0.1:{sidecar_port}/mcp",
                _mcp_call(
                    "issue_refund",
                    {"order_id": "ord_1", "amount_usd": 50000, "env": "staging"},
                    "sidecar-atk",
                ),
            )
            self.assertEqual(status, 403)
            self.assertEqual(headers.get("x-cxp-decision"), "DENY")
            self.assertEqual(headers.get("x-cxp-reason"), "amount_cap_exceeded")
        finally:
            _stop(sidecar)
            _stop(gate_proxy)
            _stop(upstream)

    def test_unified_gateway_auto_infers_and_enforces_sql(self) -> None:
        upstream, _ = _make_upstream()
        up_port = _start(upstream)
        gateway = create_unified_gateway_server(
            {
                "upstreamUrl": f"http://127.0.0.1:{up_port}",
                "defaultScope": _scope(),
                "mode": "enforce",
            }
        )
        gw_port = _start(gateway)
        base = f"http://127.0.0.1:{gw_port}"
        try:
            status, _, _ = _request("GET", f"{base}/healthz")
            self.assertEqual(status, 200)
            status, headers, _ = _request(
                "POST", f"{base}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("x-cxp-decision"), "PASSTHROUGH")
            status, _, body = _request("GET", f"{base}/_cxp/inferred-policies")
            inferred = json.loads(body)
            self.assertEqual(inferred["totalTools"], 1)
            self.assertIn("db.execute_query", inferred["policies"])

            safe = _mcp_call(
                "db.execute_query",
                {"sql": "SELECT id FROM orders LIMIT 10", "env": "staging"},
                2,
            )
            status, headers, _ = _request("POST", f"{base}/mcp", safe)
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("x-cxp-decision"), "ALLOW")

            drop = _mcp_call("db.execute_query", {"sql": "DROP TABLE customers;", "env": "staging"}, 3)
            status, headers, _ = _request("POST", f"{base}/mcp", drop)
            self.assertEqual(status, 403)
            self.assertEqual(headers.get("x-cxp-decision"), "DENY")
            self.assertIn("policy_predicate_failed:sql:not_regex", headers.get("x-cxp-reason", ""))
        finally:
            _stop(gateway)
            _stop(upstream)

    def test_proxy_request_target_crlf_lockdown_and_wire_hardening(self) -> None:
        from cxp_gate.gate import _strip_header_control, _validate_request_target

        for bad in ("//evil.example/x", "/a@b", "/a\\b", "/x\r\nInjected: 1", "/x\x00y", "relative"):
            with self.assertRaises(ValueError):
                _validate_request_target(bad)
        self.assertEqual(_strip_header_control("a\r\nb\x00c\nd"), "abcd")

        fx = _Fixture()
        upstream, state = _make_upstream()
        up_port = _start(upstream)
        proxy = create_gate_proxy_server(
            {
                "upstreamUrl": f"http://127.0.0.1:{up_port}",
                "getDirectory": lambda: fx.directory,
                "gatePrivateKey": fx.gate_key["privateKey"],
                "mode": "lockdown",
            }
        )
        port = _start(proxy)

        def raw_http(raw_request: bytes) -> tuple[int, str]:
            with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
                sock.sendall(raw_request)
                chunks = []
                while True:
                    data = sock.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
            raw = b"".join(chunks)
            head, _, body = raw.partition(b"\r\n\r\n")
            status_line = head.split(b"\r\n", 1)[0].decode()
            return int(status_line.split()[1]), body.decode("utf-8", "replace")

        try:
            # Lockdown blocks GET/DELETE without forwarding upstream.
            status, _ = raw_http(b"GET /mcp HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            self.assertEqual(status, 403)
            status, _ = raw_http(b"DELETE /mcp HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            self.assertEqual(status, 403)
            self.assertEqual(state.hits, 0)

            status, body = raw_http(
                b"POST /a@b HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            )
            self.assertEqual(status, 400)
            self.assertIn("invalid_request_target", body)

            # Duplicate JSON keys are rejected strictly.
            dup = b'{"jsonrpc":"2.0","jsonrpc":"2.0","method":"tools/list"}'
            status, body = raw_http(
                b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(dup)}\r\nConnection: close\r\n\r\n".encode()
                + dup
            )
            self.assertEqual(status, 400)
            self.assertIn("invalid_json", body)

            # Negative chunk size rejected.
            neg_chunk = b"-5\r\nhello\r\n0\r\n\r\n"
            status, body = raw_http(
                b"POST /mcp HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                + neg_chunk
            )
            self.assertEqual(status, 400)
            self.assertIn("invalid_json", body)

            # Negative Content-Length rejected.
            status, body = raw_http(
                b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\nConnection: close\r\n\r\n"
            )
            self.assertEqual(status, 400)
            self.assertIn("invalid_json", body)
        finally:
            _stop(proxy)
            _stop(upstream)

    def test_unified_gateway_hybrid_receipt_and_empty_mandate_rejection(self) -> None:
        upstream, _ = _make_upstream()
        up_port = _start(upstream)
        received = []
        gateway = create_unified_gateway_server(
            {
                "upstreamUrl": f"http://127.0.0.1:{up_port}",
                "defaultScope": _scope(),
                "mode": "enforce",
                "onReceipt": received.append,
            }
        )
        port = _start(gateway)
        base = f"http://127.0.0.1:{port}"
        try:
            status, headers, body = _request(
                "POST",
                f"{base}/mcp",
                _mcp_call("issue_refund", {"amount_usd": 25, "env": "staging"}, 1),
            )
            self.assertEqual(status, 200, body)
            self.assertEqual(headers.get("x-cxp-decision"), "ALLOW")
            self.assertEqual(len(received), 1)
            receipt = received[0]["receipt"]
            self.assertEqual(receipt["alg"], MACHINE)
            self.assertIn("ecdsa-p256", receipt["sigs"])
            self.assertIn("ml-dsa-65", receipt["sigs"])

            # A present-but-empty mandate must not be replaced with a minted one.
            status, headers, body = _request(
                "POST",
                f"{base}/mcp",
                {
                    "payload": _mcp_call("issue_refund", {"amount_usd": 25, "env": "staging"}, 2),
                    "cxp_mandate": {},
                },
            )
            self.assertEqual(status, 403)
            self.assertEqual(headers.get("x-cxp-decision"), "DENY")
            self.assertEqual(headers.get("x-cxp-reason"), "malformed_mandate")
        finally:
            _stop(gateway)
            _stop(upstream)


class _CollectingSink:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self._buf = ""
        self._lock = threading.Lock()
        self.event = threading.Event()
        self.expected = 99

    def write(self, text: str) -> int:
        with self._lock:
            self._buf += text
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                if line.strip():
                    self.lines.append(line.strip())
            if len(self.lines) >= self.expected:
                self.event.set()
        return len(text)

    def flush(self) -> None:
        return


class StdioProxyServerTests(unittest.TestCase):
    def test_create_stdio_proxy_spawns_child_and_audits_unsigned(self) -> None:
        fx = _Fixture()
        code = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    if not line.strip(): continue\n"
            "    msg = json.loads(line)\n"
            "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':msg.get('id'),"
            "'result':{'echoed':msg.get('method')}}, separators=(',',':'))+'\\n')\n"
            "    sys.stdout.flush()\n"
        )
        sink = _CollectingSink()
        sink.expected = 2
        client_in = (
            json.dumps({"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}})
            + "\n"
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "issue_refund",
                        "arguments": {"amount_usd": 77, "env": "staging"},
                    },
                }
            )
            + "\n"
        )
        import io

        log_sink = _CollectingSink()
        handle = create_stdio_mcp_gate_proxy(
            {
                "command": sys.executable,
                "args": ["-u", "-c", code],
                "gateOptions": {
                    "getDirectory": lambda: fx.directory,
                    "gatePrivateKey": fx.gate_key["privateKey"],
                    "mode": "audit",
                },
                "clientIn": io.StringIO(client_in),
                "clientOut": sink,
                "logOut": log_sink,
            }
        )
        try:
            self.assertTrue(sink.event.wait(5.0), f"child output timed out; logs={log_sink.lines}")
            handle["child"].wait(timeout=5)
            out = [json.loads(line) for line in sink.lines]
            self.assertEqual(out[0]["id"], 10)
            self.assertEqual(out[1]["id"], 11)
            report = handle["blastRadius"].report("audit")
            self.assertEqual(report["totalToolCalls"], 1)
            self.assertEqual(report["cumulativeExposureUsd"], 77)
        finally:
            if handle["child"].poll() is None:
                handle["child"].kill()
