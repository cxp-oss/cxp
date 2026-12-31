"""Minimal runnable OpenAI Agents SDK enforcement example (Python).

Run from the repository root:
    python examples/openai-agents/main.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    create_adapter_gate,
    create_delegation_grant,
    generate_key_pair,
    protect_function_tool,
    protect_openai_agents_handoff,
    public_key_to_principal_entry,
    verify_execution_receipt,
    verify_sub_agent_handoff,
    wrap_openai_agents_tool,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
scope = {
    "allowed_tools": ["issue_refund", "lookup_order", "handoff:billing_agent"],
    "allowed_envs": ["staging"],
    "max_amount_usd": 500,
    "max_window_spend_usd": 1000,
    "max_calls_per_window": 5,
    "window_seconds": 300,
    "require_human_quorum": False,
}
human = generate_key_pair(kid="human_oai_demo", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_oai_demo", alg=MACHINE)
child = generate_key_pair(kid="child_oai_demo", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_oai_demo", alg=MACHINE)
root_grant = create_delegation_grant(human["privateKey"], agent["publicKey"]["kid"], scope)
directory = {
    "v": "1.0",
    "issuer": "https://openai-agents.example.com",
    "updated_at": "2026-12-20T00:00:00Z",
    "keys": [
        public_key_to_principal_entry(human["publicKey"], "human"),
        public_key_to_principal_entry(agent["publicKey"], "ai-agent"),
        public_key_to_principal_entry(child["publicKey"], "ai-agent"),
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


class RefundTool:
    name = "issue_refund"
    description = "Issue a refund"

    def on_invoke_tool(self, ctx, args):
        data = json.loads(args) if isinstance(args, str) else args
        return {"refunded": data["amount_usd"]}


# 1. Wrap a FunctionTool-like object; every call is gated before the handler.
refund_tool = wrap_openai_agents_tool(RefundTool(), options)
print("allowed:", refund_tool.on_invoke_tool({}, json.dumps({"amount_usd": 40, "env": "staging"})))
try:
    refund_tool.on_invoke_tool({}, json.dumps({"amount_usd": 900, "env": "staging"}))
except CxpAdapterDeniedError as err:
    print(
        "denied:",
        err.reason,
        "receipt valid:",
        verify_execution_receipt(err.receipt, gate_key["publicKey"])["valid"],
    )


# 2. Decorator form for an on_invoke_tool function.
@protect_function_tool(options, name="lookup_order")
def lookup_order(ctx, args):
    data = json.loads(args) if isinstance(args, str) else args
    return {"order_id": data.get("order_id"), "status": "paid"}


print("decorated:", lookup_order({}, {"order_id": "ord_1", "env": "staging"}))


# 3. Handoff attenuation: narrowed child chain verifies, widening raises.
class BillingHandoff:
    target_name = "billing_agent"

    def on_invoke(self, ctx, args):
        return {"switched": True}


narrowed = {
    **scope,
    "allowed_tools": ["issue_refund", "handoff:billing_agent"],
    "max_amount_usd": 100,
    "max_window_spend_usd": 200,
    "max_calls_per_window": 2,
}
protected = protect_openai_agents_handoff(
    BillingHandoff(), options, child_scope=narrowed, child_kid=child["publicKey"]["kid"]
)
print(
    "handoff chain valid:",
    verify_sub_agent_handoff([root_grant], protected["chain"], directory)["valid"],
)
print(
    "handoff allowed:",
    protected["handoff"].on_invoke({}, json.dumps({"to": "billing_agent", "env": "staging"})),
)
try:
    protect_openai_agents_handoff(
        BillingHandoff(),
        options,
        child_scope={**narrowed, "allowed_tools": ["issue_refund", "delete_database"]},
        child_kid=child["publicKey"]["kid"],
    )
except Exception as err:  # noqa: BLE001
    print("handoff widening blocked:", err)

# Silence unused import when running the minimal example.
_ = create_adapter_gate
