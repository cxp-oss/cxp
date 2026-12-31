"""Minimal runnable Kubernetes execution-sink enforcement example (Python).

Run from the repository root:
    python examples/k8s/main.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    create_delegation_grant,
    generate_key_pair,
    public_key_to_principal_entry,
    verify_execution_receipt,
    wrap_kubernetes_request,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
scope = {
    "allowed_tools": ["k8s.get", "k8s.list", "k8s.delete"],
    "allowed_envs": ["prod"],
    "max_amount_usd": 0,
    "max_window_spend_usd": 0,
    "max_calls_per_window": 5,
    "window_seconds": 300,
    "require_human_quorum": False,
    "arg_constraints": {
        "k8s.delete": [{"path": "resource", "op": "eq", "value": "deployments"}],
    },
}
human = generate_key_pair(kid="human_k8s_demo", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_k8s_demo", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_k8s_demo", alg=MACHINE)
root_grant = create_delegation_grant(human["privateKey"], agent["publicKey"]["kid"], scope)
directory = {
    "v": "1.0",
    "issuer": "https://k8s.example.com",
    "updated_at": "2026-12-20T00:00:00Z",
    "keys": [
        public_key_to_principal_entry(human["publicKey"], "human"),
        public_key_to_principal_entry(agent["publicKey"], "ai-agent"),
        public_key_to_principal_entry(gate_key["publicKey"], "witness"),
    ],
    "circuit_breakers": [],
}
options = {
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [root_grant],
    "directory": directory,
    "gatePrivateKey": gate_key["privateKey"],
    "defaultScope": scope,
}


def upstream(config):
    return {"ok": True, "path": config["path"]}


# Wrap the HTTP request function used by the Kubernetes client.
k8s_request = wrap_kubernetes_request(upstream, options)

allowed = k8s_request(
    {"method": "GET", "path": "/apis/apps/v1/namespaces/prod/deployments/web"}
)
print("allowed:", allowed)

try:
    k8s_request({"method": "DELETE", "path": "/api/v1/namespaces/prod/secrets/db-password"})
except CxpAdapterDeniedError as err:
    print(
        "denied:",
        err.reason,
        "receipt valid:",
        verify_execution_receipt(err.receipt, gate_key["publicKey"])["valid"],
    )

# A delete in an out-of-scope namespace is denied unless the mandate grants it.
try:
    k8s_request(
        {"method": "DELETE", "path": "/apis/apps/v1/namespaces/staging/deployments/web"}
    )
except CxpAdapterDeniedError as err:
    print("namespace denied:", err.reason)
