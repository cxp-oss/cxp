"""Adversarial payments scenarios blocked by CXP before reaching Stripe.

Run from the repository root:
    python examples/stripe/security/attack.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    build_stripe_payload,
    create_delegation_grant,
    create_execution_mandate,
    generate_key_pair,
    parse_stripe_request,
    public_key_to_principal_entry,
    wrap_stripe_fetch,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
scope = {
    "allowed_tools": ["stripe.charges.create"],
    "allowed_envs": ["default"],
    "max_amount_usd": 100,
    "max_window_spend_usd": 150,
    "max_calls_per_window": 10,
    "window_seconds": 300,
    "require_human_quorum": False,
}
human = generate_key_pair(kid="human_stripe_attack", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_stripe_attack", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_stripe_attack", alg=MACHINE)
grant = create_delegation_grant(human["privateKey"], agent["publicKey"]["kid"], scope)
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
    "delegationChain": [grant],
    "directory": directory,
    "gatePrivateKey": gate_key["privateKey"],
    "defaultScope": scope,
}

upstream_calls = []


def upstream(input_value, init=None):
    upstream_calls.append(input_value)
    return {"ok": True}


stripe_fetch = wrap_stripe_fetch(upstream, options)


def expect_denied(label, run):
    try:
        run()
    except CxpAdapterDeniedError as err:
        print(f"blocked ({label}):", err.reason)
        return
    raise SystemExit(f"UNEXPECTED ALLOW: {label}")


URL = "https://api.stripe.example.com/v1/charges"


def charge(amount, currency="usd"):
    return {"method": "POST", "body": {"amount": amount, "currency": currency}}


# 1. Rapid-fire spend loop: $80 twice exceeds the $150 cumulative window cap.
stripe_fetch(URL, charge(8000))
expect_denied("spend loop", lambda: stripe_fetch(URL, charge(8000)))

# 2. Disallowed currency is rejected by the auto-attached monetary contract.
expect_denied("currency", lambda: stripe_fetch(URL, charge(1000, "eur")))

# 3. Missing amount fails closed.
expect_denied(
    "missing amount",
    lambda: stripe_fetch(URL, {"method": "POST", "body": {"currency": "usd"}}),
)

# 4. Detached mandate replay: a previously authorized charge cannot run twice.
operation = parse_stripe_request(
    {
        "method": "POST",
        "path": "/v1/charges",
        "body": {"amount": 1000, "currency": "usd"},
    }
)
mandate = create_execution_mandate(
    agent["privateKey"], build_stripe_payload(operation), [grant]
)
replayable = wrap_stripe_fetch(
    upstream, {**options, "resolveMandate": lambda request, op: mandate}
)
replayable(URL, {"method": "POST", "body": {"amount": 1000, "currency": "usd"}})
expect_denied(
    "mandate replay",
    lambda: replayable(
        URL, {"method": "POST", "body": {"amount": 1000, "currency": "usd"}}
    ),
)

print("upstream calls (initial charge + single allowed replay):", len(upstream_calls))
