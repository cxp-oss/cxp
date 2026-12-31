"""Minimal runnable CXP transport-gate proxy example (Python).

The proxy enforces a detached signed mandate on a raw JSON HTTP route before
forwarding the request to the upstream service. Run from the repository root:

    python examples/proxy/main.py
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CXP_PROXY_CALL_RPC_ID,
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
    verify_execution_receipt,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
scope = {
    "allowed_tools": ["refund"],
    "allowed_envs": ["unspecified", "default", "staging"],
    "max_amount_usd": 500,
    "max_window_spend_usd": 1000,
    "max_calls_per_window": 10,
    "window_seconds": 300,
    "require_human_quorum": False,
}
human = generate_key_pair(kid="human_proxy_demo", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_proxy_demo", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_proxy_demo", alg=MACHINE)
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

route = {
    "path": "/v1/refund",
    "kind": "raw-json",
    "tool": "refund",
    "contract": {
        "tool": "refund",
        "monetary": {"path": "amount_usd", "scale": 1},
        "predicates": [{"path": "amount_usd", "op": "lte", "value": 100}],
    },
}


class UpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(length)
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

# Sign the exact payload the proxy will reconstruct.
args = {"amount_usd": 25}
payload = build_mcp_tool_call_payload(
    default_proxy_tool_name(route), args, rpc_id=CXP_PROXY_CALL_RPC_ID
)
mandate = create_execution_mandate(
    agent["privateKey"], payload, [root_grant], ttl_seconds=60
)
headers = build_compact_mandate_headers(mandate)["headers"]
receipts = []

proxy = create_cxp_proxy_server(
    {
        "upstreamUrl": f"http://127.0.0.1:{upstream_port}",
        "routes": [route],
        "directory": directory,
        "gatePrivateKey": gate_key["privateKey"],
        "agentPrivateKey": agent["privateKey"],
        "delegationChain": [root_grant],
        "nonceStore": InMemoryNonceStore(),
        "velocityTracker": InMemoryVelocityTracker(),
        "resolveMandate": lambda sha: (
            mandate if sha == headers["X-CXP-Mandate-SHA256"] else None
        ),
        "onReceipt": lambda result: receipts.append(result),
    }
)
proxy.daemon_threads = True
threading.Thread(target=proxy.serve_forever, daemon=True).start()
proxy_port = proxy.server_address[1]


def send():
    req = urllib.request.Request(
        f"http://127.0.0.1:{proxy_port}/v1/refund",
        method="POST",
        headers={**headers, "content-type": "application/json"},
        data=json.dumps(args).encode("utf-8"),
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items())


try:
    status, res_headers = send()
    print("allowed:", status, res_headers.get("x-cxp-decision", res_headers.get("X-CXP-Decision")))
    print(
        "receipt valid:",
        verify_execution_receipt(receipts[0]["receipt"], gate_key["publicKey"])["valid"],
    )
    replay_status, replay_headers = send()
    print(
        "replay:",
        replay_status,
        replay_headers.get("x-cxp-reason", replay_headers.get("X-CXP-Reason")),
    )
finally:
    proxy.shutdown()
    proxy.server_close()
    upstream.shutdown()
    upstream.server_close()
