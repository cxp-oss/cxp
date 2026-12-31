"""Adversarial Kubernetes scenarios blocked by CXP before reaching the API server.

Run from the repository root:
    python examples/k8s/security/attack.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    build_kubernetes_payload,
    create_delegation_grant,
    create_execution_mandate,
    generate_key_pair,
    parse_kubernetes_request,
    public_key_to_principal_entry,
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
human = generate_key_pair(kid="human_k8s_attack", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_k8s_attack", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_k8s_attack", alg=MACHINE)
grant = create_delegation_grant(human["privateKey"], agent["publicKey"]["kid"], scope)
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
    "delegationChain": [grant],
    "directory": directory,
    "gatePrivateKey": gate_key["privateKey"],
    "defaultScope": scope,
}

upstream_calls = []


def upstream(config):
    upstream_calls.append(config)
    return {"ok": True, "path": config["path"]}


k8s_request = wrap_kubernetes_request(upstream, options)


def expect_denied(label, run):
    try:
        run()
    except CxpAdapterDeniedError as err:
        print(f"blocked ({label}):", err.reason)
        return
    raise SystemExit(f"UNEXPECTED ALLOW: {label}")


# 1. Prompt-injected deleteCollection of every deployment in prod.
expect_denied(
    "deleteCollection",
    lambda: k8s_request(
        {"method": "DELETE", "path": "/apis/apps/v1/namespaces/prod/deployments"}
    ),
)

# 2. Prompt-injected secret exfiltration (the namespace is allowed, secrets are not).
expect_denied(
    "secret delete",
    lambda: k8s_request(
        {"method": "DELETE", "path": "/api/v1/namespaces/prod/secrets/db-password"}
    ),
)

# 3. Detached mandate replay: a previously authorized delete cannot run twice.
delete_deployment = {
    "method": "DELETE",
    "path": "/apis/apps/v1/namespaces/prod/deployments/web",
}
operation = parse_kubernetes_request(delete_deployment)
payload = build_kubernetes_payload(operation)
mandate = create_execution_mandate(agent["privateKey"], payload, [grant])
replayable = wrap_kubernetes_request(
    upstream, {**options, "resolveMandate": lambda request, op: mandate}
)
replayable(delete_deployment)
expect_denied("mandate replay", lambda: replayable(delete_deployment))

print("upstream calls (only the single allowed delete):", len(upstream_calls))
