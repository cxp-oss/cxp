"""Security regression: LangGraph tool escalation, rapid-fire spend loop,
sub-agent handoff widening, and tampered receipts must fail closed.

Run from the repository root with Python 3.11+ and zero third-party packages:
    python examples/langgraph/security/attack.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    CxpLocalGate,
    attenuate_sub_agent_handoff,
    create_delegation_grant,
    create_execution_mandate,
    create_langgraph_tool_node,
    evaluate_gate,
    generate_key_pair,
    now_utc_iso,
    public_key_to_principal_entry,
    verify_execution_receipt,
    wrap_langgraph_tool,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"


def main() -> None:
    scope = {
        "allowed_tools": ["issue_refund", "lookup_order"],
        "allowed_envs": ["staging"],
        "max_amount_usd": 500,
        "max_window_spend_usd": 150,
        "max_calls_per_window": 5,
        "window_seconds": 300,
        "require_human_quorum": False,
    }
    human = generate_key_pair(kid="human_lg_attack", alg="ecdsa-p256")
    agent = generate_key_pair(kid="agent_lg_attack", alg=MACHINE)
    child = generate_key_pair(kid="child_lg_attack", alg=MACHINE)
    gate_key = generate_key_pair(kid="gate_lg_attack", alg=MACHINE)
    root_grant = create_delegation_grant(
        human["privateKey"], agent["publicKey"]["kid"], scope
    )
    directory = {
        "v": "1.0",
        "issuer": "https://example.test",
        "updated_at": now_utc_iso(),
        "keys": [
            public_key_to_principal_entry(human["publicKey"], "human"),
            public_key_to_principal_entry(agent["publicKey"], "ai-agent"),
            public_key_to_principal_entry(child["publicKey"], "ai-agent"),
            public_key_to_principal_entry(gate_key["publicKey"], "witness"),
        ],
        "circuit_breakers": [],
    }
    gate = CxpLocalGate(
        scope=scope,
        agent_key=agent,
        delegation_chain=[root_grant],
        directory=directory,
        gate_key=gate_key,
    )
    executed = 0

    def issue_refund(args: dict) -> dict:
        nonlocal executed
        executed += 1
        return {"refunded": args.get("amount_usd")}

    wrapped = wrap_langgraph_tool(
        issue_refund, gate=gate, tool_name="issue_refund"
    )

    def expect_denied(label: str, args: dict, reason: str) -> CxpAdapterDeniedError:
        try:
            wrapped(args)
        except CxpAdapterDeniedError as exc:
            if exc.reason != reason:
                raise RuntimeError(
                    f"unexpected reason for {label}: {exc.reason}"
                ) from exc
            if not verify_execution_receipt(exc.receipt, gate_key["publicKey"])["valid"]:
                raise RuntimeError(f"receipt failed verification for {label}")
            print(f"blocked {label}: {exc.reason}")
            return exc
        raise RuntimeError(f"BYPASS: {label} was not denied")

    # 1-2. Amount and environment escalation.
    denied = expect_denied(
        "amount escalation",
        {"amount_usd": 900, "env": "staging"},
        "amount_cap_exceeded",
    )
    expect_denied(
        "env escalation",
        {"amount_usd": 10, "env": "prod"},
        "env_not_allowed",
    )
    if executed != 0:
        raise RuntimeError("BYPASS: denied tool executed")

    # 3. Tool escalation through a graph tool node.
    node = create_langgraph_tool_node(
        {"issue_refund": issue_refund}, gate, tool_names=["issue_refund"]
    )
    node_out = node(
        {
            "messages": [
                {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "c_tool",
                            "name": "delete_database",
                            "args": {"env": "staging"},
                        }
                    ],
                }
            ]
        }
    )
    tool_denied = json.loads(node_out["messages"][0]["content"])
    if (
        node_out["messages"][0].get("status") != "error"
        or tool_denied.get("reason") != "tool_not_allowed"
    ):
        raise RuntimeError(
            f"BYPASS: tool escalation returned {node_out['messages'][0]}"
        )
    print(f"blocked tool escalation: {tool_denied['reason']}")

    # 4. Rapid-fire spend loop via tool node calls.
    calls = [
        {
            "id": f"loop_{index}",
            "name": "issue_refund",
            "args": {"amount_usd": 80, "env": "staging"},
        }
        for index in range(6)
    ]
    loop_out = node(
        {"messages": [{"role": "assistant", "tool_calls": calls}]}
    )
    loop_allowed = sum(1 for m in loop_out["messages"] if "status" not in m)
    if loop_allowed != 1 or executed != 1:
        raise RuntimeError(
            f"BYPASS: rapid-fire allowed={loop_allowed} executed={executed}"
        )
    print(f"blocked rapid-fire spend loop after {loop_allowed} call")

    # 5. Sub-agent scope widening must be rejected and child cap still enforced.
    child_scope = {
        **scope,
        "allowed_tools": ["issue_refund"],
        "max_amount_usd": 100,
        "max_window_spend_usd": 150,
    }
    handoff = attenuate_sub_agent_handoff(
        agent, [root_grant], child["publicKey"]["kid"], child_scope
    )
    widened_rejected = False
    try:
        attenuate_sub_agent_handoff(
            agent,
            [root_grant],
            child["publicKey"]["kid"],
            {**scope, "allowed_tools": ["issue_refund", "delete_database"]},
        )
    except ValueError as exc:
        if "delegation_widening_violation" in str(exc):
            widened_rejected = True
    if not widened_rejected:
        raise RuntimeError("BYPASS: sub-agent scope widening accepted")
    print("blocked sub-agent scope widening")

    child_call = {
        "jsonrpc": "2.0",
        "id": "child_1",
        "method": "tools/call",
        "params": {
            "name": "issue_refund",
            "arguments": {"order_id": "ord_1", "amount_usd": 150, "env": "staging"},
        },
    }
    child_mandate = create_execution_mandate(
        child["privateKey"], child_call, handoff["chain"]
    )
    child_res = evaluate_gate(
        child_call, child_mandate, directory, gate_key["privateKey"]
    )
    if child_res.get("decision") != "DENY" or child_res.get("reason") != "amount_cap_exceeded":
        raise RuntimeError(
            f"BYPASS: child exceeded attenuated cap: {child_res.get('reason')}"
        )
    print(f"blocked child cap escalation: {child_res['reason']}")

    # 6. Tampered receipt must not verify.
    tampered = json.loads(json.dumps(denied.receipt))
    tampered["body"]["reason"] = "authorized_delegation"
    if verify_execution_receipt(tampered, gate_key["publicKey"])["valid"]:
        raise RuntimeError("BYPASS: tampered receipt verified")
    print("blocked tampered receipt")


if __name__ == "__main__":
    main()
