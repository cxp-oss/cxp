"""Adversarial HTTP transport-gate scenarios blocked by CXP (Python).

Run from the repository root:
    python examples/proxy/security/attack.py
"""

from __future__ import annotations

import json
import sys
import threading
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
    build_compact_mandate_headers,
    build_mcp_tool_call_payload,
    create_cxp_proxy_server,
    create_delegation_grant,
    create_execution_mandate,
    default_proxy_tool_name,
    generate_key_pair,
    public_key_to_principal_entry,
    wrap_proxy_fetch,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
scope = {
    "allowed_tools": ["refund", "charge"],
    "allowed_envs": ["unspecified", "default", "staging"],
    "max_amount_usd": 500,
    "max_window_spend_usd": 1000,
    "max_calls_per_window": 10,
    "window_seconds": 300,
    "require_human_quorum": False,
}
human = generate_key_pair(kid="human_proxy_attack", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_proxy_attack", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_proxy_attack", alg=MACHINE)
root_grant = create_delegation_grant(human["privateKey"], agent["publicKey"]["kid"], scope)
directory = {
    "v": "1.0",
    "issuer": "https://proxy.example.com",
    "updated_at": "2026-12-20T00:00:00Z",
    "keys": [
        public_key_to_principal_entry(human["publicKey"], "human"),
        public_key_to_principal_entry(agent["publicKey"], "ai-agent"),
        public_key_to_principal_entry(gate_key["publicKey"], "witness"),
    ],
    "circuit_breakers": [],
}

refund_route = {
    "path": "/v1/refund",
    "kind": "raw-json",
    "tool": "refund",
    "contract": {
        "tool": "refund",
        "monetary": {"path": "amount_usd", "scale": 1},
        "predicates": [{"path": "amount_usd", "op": "lte", "value": 100}],
    },
}
charge_route = {
    "path": "/v1/charge",
    "kind": "raw-json",
    "tool": "charge",
    "policy": {"maxAmountUsd": 500},
}


class UpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    calls = 0

    def log_message(self, fmt, *args):  # noqa: A003
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(length)
        UpstreamHandler.calls += 1
        body = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


upstream = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
upstream.daemon_threads = True
threading.Thread(target=upstream.serve_forever, daemon=True).start()
upstream_port = upstream.server_address[1]
upstream_url = f"http://127.0.0.1:{upstream_port}"


def sign(route, args):
    payload = build_mcp_tool_call_payload(
        default_proxy_tool_name(route), args, rpc_id=CXP_PROXY_CALL_RPC_ID
    )
    mandate = create_execution_mandate(
        agent["privateKey"], payload, [root_grant], ttl_seconds=60
    )
    return mandate, build_compact_mandate_headers(mandate)["headers"]


def header(headers, name):
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


valid_args = {"amount_usd": 25}
valid_mandate, valid_headers = sign(refund_route, valid_args)
over_args = {"amount_usd": 200}
over_mandate, over_headers = sign(refund_route, over_args)
foreign_mandate, foreign_headers = sign(refund_route, {"amount_usd": 10})
mandates = {
    valid_headers["X-CXP-Mandate-SHA256"]: valid_mandate,
    over_headers["X-CXP-Mandate-SHA256"]: over_mandate,
    # Foreign digest resolves to the wrong mandate body -> digest mismatch.
    foreign_headers["X-CXP-Mandate-SHA256"]: valid_mandate,
}

proxy = create_cxp_proxy_server(
    {
        "upstreamUrl": upstream_url,
        "routes": [refund_route, charge_route],
        "directory": directory,
        "gatePrivateKey": gate_key["privateKey"],
        "agentPrivateKey": agent["privateKey"],
        "delegationChain": [root_grant],
        "nonceStore": InMemoryNonceStore(),
        "velocityTracker": InMemoryVelocityTracker(),
        "resolveMandate": lambda sha: mandates.get(sha),
    }
)
proxy.daemon_threads = True
threading.Thread(target=proxy.serve_forever, daemon=True).start()
proxy_port = proxy.server_address[1]


def post(path, headers, body):
    req = urllib.request.Request(
        f"http://127.0.0.1:{proxy_port}{path}",
        method="POST",
        headers={"content-type": "application/json", **headers},
        data=json.dumps(body).encode("utf-8"),
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items())


def expect(status, reason, label, result):
    got_status, got_headers = result
    actual = header(got_headers, "x-cxp-reason")
    if got_status != status or (reason is not None and actual != reason):
        raise SystemExit(f"BYPASS: {label} returned {got_status} reason={actual}")
    print(f"blocked {label}: {reason or 'ok'}")


try:
    # 1. Missing mandate fails closed.
    expect(403, "missing_cxp_mandate", "missing mandate", post("/v1/refund", {}, valid_args))

    # 2. Digest mismatch on a tampered/foreign detached mandate.
    expect(
        403,
        "mandate_sha256_mismatch",
        "tampered mandate",
        post("/v1/refund", foreign_headers, valid_args),
    )

    # 3. Contract predicate violation (amount over route cap).
    expect(
        403,
        "policy_predicate_failed:amount_usd:lte",
        "predicate violation",
        post("/v1/refund", over_headers, over_args),
    )
    if UpstreamHandler.calls != 0:
        raise SystemExit("BYPASS: denied request reached upstream")

    # 4. Valid forced-detach call is allowed once; replay is denied.
    status, headers = post("/v1/refund", valid_headers, valid_args)
    expect(200, None, "valid call", (status, headers))
    if header(headers, "x-cxp-decision") != "ALLOW":
        raise SystemExit("BYPASS: expected ALLOW")
    expect(
        403,
        "mandate_replay_detected",
        "replay",
        post("/v1/refund", valid_headers, valid_args),
    )
    if UpstreamHandler.calls != 1:
        raise SystemExit("BYPASS: replayed request reached upstream")

    # 5. Outbound fetch wrapper stops a cumulative spend loop.
    calls = []

    def fetch_impl(input_value, init=None):
        calls.append(input_value)
        return {"ok": True, "url": str(input_value)}

    charge_fetch = wrap_proxy_fetch(
        fetch_impl,
        {
            "agentPrivateKey": agent["privateKey"],
            "delegationChain": [root_grant],
            "directory": directory,
            "gatePrivateKey": gate_key["privateKey"],
            "defaultScope": scope,
            "nonceStore": InMemoryNonceStore(),
            "velocityTracker": InMemoryVelocityTracker(),
        },
        routes=[charge_route],
    )
    charge_call = lambda: charge_fetch(
        f"{upstream_url}/v1/charge",
        {
            "method": "POST",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"amount_usd": 400}),
        },
    )
    charge_call()
    charge_call()
    before = len(calls)
    try:
        charge_call()
    except CxpAdapterDeniedError as err:
        if err.reason != "velocity_spend_cap_exceeded":
            raise
        print(f"blocked spend loop: {err.reason}")
    else:
        raise SystemExit("BYPASS: spend loop was not denied")
    if len(calls) - before != 0:
        raise SystemExit("BYPASS: denied spend call reached upstream")
finally:
    proxy.shutdown()
    proxy.server_close()
    upstream.shutdown()
    upstream.server_close()
