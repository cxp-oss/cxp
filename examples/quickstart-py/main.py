"""15-line guard quickstart: a $5,000 refund and DROP TABLE are denied before
either handler runs, with signed receipts you can verify offline.

Works from the repository root with Python 3.11+ and zero third-party packages,
and from a project where `pip install cxp-py` was used:
    python examples/quickstart-py/main.py
"""

from __future__ import annotations

import sys
from pathlib import Path

try:
    from cxp_gate import protect_mcp_server, verify_execution_receipt
except ImportError:
    ROOT = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT / "packages" / "python"))
    from cxp_gate import protect_mcp_server, verify_execution_receipt


def main() -> None:
    server = protect_mcp_server(
        {
            "refund": lambda args: {"refunded": args.get("amount_usd")},
            "run_sql": lambda args: {"rows": [{"ok": True, "sql": args.get("sql")}]},
        },
        store="memory",
        pq_mode="compliance",
        budget_usd=50,
        tools={
            "refund": {"maxAmountUsd": 50},
            "run_sql": {"allowSql": "read"},
        },
    )

    denied = server.call_tool(
        "refund", {"amount_usd": 5000, "env": "default"}
    )
    sql_denied = server.call_tool(
        "run_sql", {"sql": "DROP TABLE users", "env": "default"}
    )
    allowed = server.call_tool("run_sql", {"sql": "SELECT 1", "env": "default"})

    print("refund:", denied["decision"], denied["reason"], denied["receipt_sha256"])
    print("sql:", sql_denied["decision"], sql_denied["reason"])
    print("select:", allowed["decision"])
    gate_key = server.gate_public_key
    assert gate_key is not None
    verified = verify_execution_receipt(denied["receipt"], gate_key)
    print("receipt valid:", verified["valid"])
    server.close()


if __name__ == "__main__":
    main()
