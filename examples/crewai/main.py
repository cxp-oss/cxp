"""Minimal runnable CrewAI hook enforcement example (Python).

Run from the repository root:
    python examples/crewai/main.py
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    after_tool_call,
    before_tool_call,
    bind,
    export_merkle_batch,
    get_active_gate,
    get_receipt_batch,
    protect_mcp_server,
    verify_execution_receipt,
    verify_tree_head,
)


def main() -> None:
    server = protect_mcp_server(
        {"issue_refund": lambda args: {"refunded": args.get("amount_usd")}},
        store="memory",
        pq_mode="compliance",
        budget_usd=50,
        tools={"issue_refund": {"maxAmountUsd": 50}},
    )

    # 1. Without an active gate, hooks fail closed.
    unbound = SimpleNamespace(tool_name="issue_refund", tool_input={"amount_usd": 10})
    print("no gate bound -> before_tool_call:", before_tool_call(unbound))

    # 2. Bind a gate for the current context; hooks enforce every CrewAI tool call.
    with bind(server) as guard:
        allowed_ctx = SimpleNamespace(
            tool_name="issue_refund",
            tool_input={"amount_usd": 10, "env": "default"},
        )
        print("allowed before_tool_call:", before_tool_call(allowed_ctx))  # None
        after_tool_call(allowed_ctx)

        denied_ctx = SimpleNamespace(
            tool_name="issue_refund",
            tool_input={"amount_usd": 5000, "env": "default"},
        )
        print("denied before_tool_call:", before_tool_call(denied_ctx))  # False
        # CrewAI does not run the tool body or after-hook when before_tool_call blocks.

        receipts = get_receipt_batch()
        print("batched receipts:", len(receipts))
        print(
            "receipt valid:",
            verify_execution_receipt(receipts[0], server.gate_public_key)["valid"],
        )
        batch = export_merkle_batch(ledger_id="crew-demo")
        print(
            "merkle tree size:",
            batch["tree"]["treeSize"],
            "sth valid:",
            verify_tree_head(batch["sth"], server.gate_public_key)["valid"],
        )
        print("active gate bound:", guard is not None)

    print("gate after bind:", get_active_gate())
    server.close()


if __name__ == "__main__":
    main()
