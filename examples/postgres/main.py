"""Minimal runnable PostgreSQL / SQL execution-sink enforcement example (Python).

Run from the repository root:
    python examples/postgres/main.py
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
    wrap_postgres_query,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
scope = {
    "allowed_tools": ["postgres.query"],
    "allowed_envs": ["default"],
    "max_amount_usd": 0,
    "max_window_spend_usd": 0,
    "max_calls_per_window": 5,
    "window_seconds": 300,
    "require_human_quorum": False,
}
human = generate_key_pair(kid="human_pg_demo", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_pg_demo", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_pg_demo", alg=MACHINE)
root_grant = create_delegation_grant(human["privateKey"], agent["publicKey"]["kid"], scope)
directory = {
    "v": "1.0",
    "issuer": "https://postgres.example.com",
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
    "allowSql": "read",
}


def upstream(sql, params=None):
    return {"rows": [{"id": 1, "sql": sql, "params": list(params or [])}]}


# Wrap the `query(sql, params)` function used by your SQL driver.
query = wrap_postgres_query(upstream, options)

allowed = query("SELECT id FROM users WHERE id = $1", [1])
print("allowed:", allowed)

try:
    query("INSERT INTO users (email) VALUES ($1)", ["agent@example.com"])
except CxpAdapterDeniedError as err:
    print(
        "denied:",
        err.reason,
        "receipt valid:",
        verify_execution_receipt(err.receipt, gate_key["publicKey"])["valid"],
    )
