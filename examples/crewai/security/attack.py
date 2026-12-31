"""Security regression: CrewAI hooks fail closed on unbound gates, amount and
tool escalation, and cumulative spend loops.

Run from the repository root:
    python examples/crewai/security/attack.py
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    after_tool_call,
    before_tool_call,
    bind,
    get_receipt_batch,
    protect_mcp_server,
    verify_execution_receipt,
)


def ctx(name: str, args: dict) -> SimpleNamespace:
    return SimpleNamespace(tool_name=name, tool_input=args)


# 0. Unbound hooks fail closed.
if before_tool_call(ctx("issue_refund", {"amount_usd": 1, "env": "default"})) is not False:
    raise SystemExit("BYPASS: unbound hook did not fail closed")
print("blocked unbound gate")

server = protect_mcp_server(
    {"issue_refund": lambda args: {"refunded": args.get("amount_usd")}},
    store="memory",
    pq_mode="compliance",
    budget_usd=150,
    tools={"issue_refund": {"maxAmountUsd": 150}},
)

try:
    with bind(server):
        # 1. Amount escalation is blocked before the tool body runs.
        if before_tool_call(ctx("issue_refund", {"amount_usd": 5000, "env": "default"})) is not False:
            raise SystemExit("BYPASS: amount escalation was not denied")
        print("blocked amount escalation")

        # 2. Tool escalation is blocked.
        if before_tool_call(ctx("delete_database", {"env": "default"})) is not False:
            raise SystemExit("BYPASS: tool escalation was not denied")
        print("blocked tool escalation")

        # 3. Cumulative spend loop: one $80 call fits the $150 window, the next does not.
        first = ctx("issue_refund", {"amount_usd": 80, "env": "default"})
        if before_tool_call(first) is not None:
            raise SystemExit("BYPASS: in-window call was denied")
        after_tool_call(first)
        if before_tool_call(ctx("issue_refund", {"amount_usd": 80, "env": "default"})) is not False:
            raise SystemExit("BYPASS: spend loop was not denied")
        print("blocked spend loop")

        receipts = get_receipt_batch()
        if len(receipts) != 1:
            raise SystemExit(f"expected 1 allowed receipt, got {len(receipts)}")
        if not verify_execution_receipt(receipts[0], server.gate_public_key)["valid"]:
            raise SystemExit("BYPASS: receipt failed verification")
        print("verified allowed receipt and denied all escalation paths")
finally:
    server.close()
