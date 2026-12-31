"""Security regression: OpenAI Agents (Python) escalation, spend loop, handoff
widening, attenuated child caps, and tampered receipts fail closed.

Run from the repository root:
    python examples/openai-agents/security/attack.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    attenuate_sub_agent_handoff,
    create_delegation_grant,
    create_execution_mandate,
    evaluate_gate,
    generate_key_pair,
    protect_openai_agents_handoff,
    public_key_to_principal_entry,
    verify_execution_receipt,
    verify_sub_agent_handoff,
    wrap_openai_agents_tool,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
scope = {
    "allowed_tools": ["issue_refund", "lookup_order"],
    "allowed_envs": ["staging"],
    "max_amount_usd": 500,
    "max_window_spend_usd": 150,
    "max_calls_per_window": 5,
    "window_seconds": 300,
    "require_human_quorum": False,
}
human = generate_key_pair(kid="human_oai_attack", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_oai_attack", alg=MACHINE)
child = generate_key_pair(kid="child_oai_attack", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_oai_attack", alg=MACHINE)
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
executed = []


class RefundTool:
    name = "issue_refund"

    def on_invoke_tool(self, ctx, args):
        executed.append(args)
        data = json.loads(args) if isinstance(args, str) else args
        return {"refunded": data["amount_usd"]}


wrapped = wrap_openai_agents_tool(RefundTool(), options)


def expect_denied(label: str, args: dict, reason: str) -> CxpAdapterDeniedError:
    try:
        wrapped.on_invoke_tool({}, json.dumps(args))
    except CxpAdapterDeniedError as err:
        if err.reason != reason:
            raise SystemExit(f"unexpected reason for {label}: {err.reason}")
        if not verify_execution_receipt(err.receipt, gate_key["publicKey"])["valid"]:
            raise SystemExit(f"receipt failed verification for {label}")
        print(f"blocked {label}: {err.reason}")
        return err
    raise SystemExit(f"BYPASS: {label} was not denied")


# 1-2. Amount and environment escalation.
denied = expect_denied("amount escalation", {"amount_usd": 900, "env": "staging"}, "amount_cap_exceeded")
expect_denied("env escalation", {"amount_usd": 10, "env": "prod"}, "env_not_allowed")

# 3. Tool escalation through a tool outside the granted tool list.
class DeleteTool:
    name = "delete_database"

    def on_invoke_tool(self, ctx, args):
        return {"ok": True}


delete_tool = wrap_openai_agents_tool(DeleteTool(), options)
try:
    delete_tool.on_invoke_tool({}, json.dumps({"env": "staging"}))
    raise SystemExit("BYPASS: tool escalation was not denied")
except CxpAdapterDeniedError as err:
    if err.reason != "tool_not_allowed":
        raise SystemExit(f"unexpected tool escalation reason: {err.reason}")
    print(f"blocked tool escalation: {err.reason}")

# 4. Rapid-fire spend loop: cap allows one $80 call, then rejects.
wrapped.on_invoke_tool({}, json.dumps({"amount_usd": 80, "env": "staging"}))
expect_denied("spend loop", {"amount_usd": 80, "env": "staging"}, "velocity_spend_cap_exceeded")
if len(executed) != 1:
    raise SystemExit(f"BYPASS: denied calls executed ({len(executed)})")

# 5. Handoff widening is rejected before any grant is signed.
class BillingHandoff:
    target_name = "billing_agent"

    def on_invoke(self, ctx, args):
        return {"switched": True}


try:
    protect_openai_agents_handoff(
        BillingHandoff(),
        options,
        child_scope={**scope, "allowed_tools": ["issue_refund", "delete_database"]},
        child_kid=child["publicKey"]["kid"],
    )
    raise SystemExit("BYPASS: handoff widening accepted")
except ValueError as err:
    if "delegation_widening_violation" not in str(err):
        raise
    print("blocked handoff widening")

child_scope = {
    **scope,
    "allowed_tools": ["issue_refund"],
    "max_amount_usd": 100,
    "max_window_spend_usd": 100,
    "max_calls_per_window": 1,
}
attenuated = attenuate_sub_agent_handoff(
    agent["privateKey"], [root_grant], child["publicKey"]["kid"], child_scope
)
if not verify_sub_agent_handoff([root_grant], attenuated["chain"], directory)["valid"]:
    raise SystemExit("valid handoff rejected")

child_call = {
    "jsonrpc": "2.0",
    "id": "child_1",
    "method": "tools/call",
    "params": {"name": "issue_refund", "arguments": {"amount_usd": 150, "env": "staging"}},
}
child_res = evaluate_gate(
    payload=child_call,
    mandate=create_execution_mandate(child["privateKey"], child_call, attenuated["chain"]),
    directory=directory,
    gate_private_key=gate_key["privateKey"],
)
if child_res["allowed"] is not False or child_res["reason"] != "amount_cap_exceeded":
    raise SystemExit(f"BYPASS: child exceeded attenuated cap: {child_res.get('reason')}")
print(f"blocked child cap escalation: {child_res['reason']}")

# 6. Tampered receipt must not verify.
tampered = json.loads(json.dumps(denied.receipt))
tampered["body"]["reason"] = "authorized_delegation"
if verify_execution_receipt(tampered, gate_key["publicKey"])["valid"]:
    raise SystemExit("BYPASS: tampered receipt verified")
print("blocked tampered receipt")
