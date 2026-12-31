"""Minimal runnable Stripe payments execution-sink enforcement example (Python).

Run from the repository root:
    python examples/stripe/main.py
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
    wrap_stripe_fetch,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
scope = {
    "allowed_tools": ["stripe.charges.create", "stripe.charges.get"],
    "allowed_envs": ["default"],
    "max_amount_usd": 100,
    "max_window_spend_usd": 1000,
    "max_calls_per_window": 5,
    "window_seconds": 300,
    "require_human_quorum": False,
}
human = generate_key_pair(kid="human_stripe_demo", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_stripe_demo", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_stripe_demo", alg=MACHINE)
root_grant = create_delegation_grant(human["privateKey"], agent["publicKey"]["kid"], scope)
directory = {
    "v": "1.0",
    "issuer": "https://stripe.example.com",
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


def upstream(input_value, init=None):
    return {
        "ok": True,
        "url": str(input_value),
        "method": (init or {}).get("method", "GET"),
    }


# Wrap the fetch implementation used by your Stripe client.
stripe_fetch = wrap_stripe_fetch(upstream, options)

# $5.00 charge falls inside the per-call cap.
allowed = stripe_fetch(
    "https://api.stripe.example.com/v1/charges",
    {"method": "POST", "body": "amount=500&currency=usd"},
)
print("allowed:", allowed)

try:
    # $200.00 charge exceeds the $100 per-call cap.
    stripe_fetch(
        "https://api.stripe.example.com/v1/charges",
        {"method": "POST", "body": {"amount": 20000, "currency": "usd"}},
    )
except CxpAdapterDeniedError as err:
    print(
        "denied:",
        err.reason,
        "receipt valid:",
        verify_execution_receipt(err.receipt, gate_key["publicKey"])["valid"],
    )
