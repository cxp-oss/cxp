"""Minimal runnable LangGraph/LangChain tool enforcement example.

Run from the repository root with Python 3.11+ and zero third-party packages:
    python examples/langgraph/main.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    CxpLocalGate,
    create_delegation_grant,
    create_langgraph_tool_node,
    generate_key_pair,
    now_utc_iso,
    public_key_to_principal_entry,
    verify_execution_receipt,
    wrap_langgraph_tool,
)


def main() -> None:
    machine = "hybrid-ecdsa-p256-mldsa65"
    scope = {
        "allowed_tools": ["issue_refund", "lookup_order"],
        "allowed_envs": ["staging"],
        "max_amount_usd": 500,
        "max_window_spend_usd": 1000,
        "max_calls_per_window": 5,
        "window_seconds": 300,
        "require_human_quorum": False,
    }
    human = generate_key_pair(kid="human_lg_demo", alg="ecdsa-p256")
    agent = generate_key_pair(kid="agent_lg_demo", alg=machine)
    gate_key = generate_key_pair(kid="gate_lg_demo", alg=machine)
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

    def issue_refund(args: dict) -> dict:
        return {"refunded": args.get("amount_usd")}

    refund_tool = wrap_langgraph_tool(issue_refund, gate=gate, tool_name="issue_refund")
    print("allowed:", refund_tool({"amount_usd": 50, "env": "staging"}))
    try:
        refund_tool({"amount_usd": 900, "env": "staging"})
    except CxpAdapterDeniedError as exc:
        print(
            "denied:",
            exc.reason,
            "receipt valid:",
            verify_execution_receipt(exc.receipt, gate_key["publicKey"])["valid"],
        )

    node = create_langgraph_tool_node({"issue_refund": issue_refund}, gate)
    out = node(
        {
            "messages": [
                {"role": "user", "content": "refund"},
                {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "name": "issue_refund",
                            "args": {"amount_usd": 20, "env": "staging"},
                        },
                        {
                            "id": "call_2",
                            "name": "issue_refund",
                            "args": {"amount_usd": 800, "env": "staging"},
                        },
                    ],
                },
            ]
        }
    )
    for message in out["messages"]:
        print(
            "tool message",
            message.get("tool_call_id"),
            message.get("status", "ok"),
            message.get("content"),
        )


if __name__ == "__main__":
    main()
