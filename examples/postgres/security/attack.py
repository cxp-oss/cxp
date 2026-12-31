"""Adversarial SQL scenarios blocked by CXP before reaching the database.

Run from the repository root:
    python examples/postgres/security/attack.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    build_postgres_payload,
    create_delegation_grant,
    create_execution_mandate,
    generate_key_pair,
    public_key_to_principal_entry,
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
human = generate_key_pair(kid="human_pg_attack", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_pg_attack", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_pg_attack", alg=MACHINE)
grant = create_delegation_grant(human["privateKey"], agent["publicKey"]["kid"], scope)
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
    "delegationChain": [grant],
    "directory": directory,
    "gatePrivateKey": gate_key["privateKey"],
    "defaultScope": scope,
    "allowSql": "read",
}

upstream_calls = []


def upstream(sql, params=None):
    upstream_calls.append(sql)
    return {"rows": [{"sql": sql, "params": list(params or [])}]}


query = wrap_postgres_query(upstream, options)


def expect_denied(label, run):
    try:
        run()
    except CxpAdapterDeniedError as err:
        print(f"blocked ({label}):", err.reason)
        return
    raise SystemExit(f"UNEXPECTED ALLOW: {label}")


# 1. Prompt-injected destructive DDL.
expect_denied("drop table", lambda: query("DROP TABLE users"))

# 2. Stacked statement smuggling a mutation past a SELECT prefix.
expect_denied("stacked delete", lambda: query("SELECT 1; DELETE FROM users"))

# 3. Detached mandate replay: a previously authorized read cannot run twice.
read_sql = "SELECT 1"
payload = build_postgres_payload({"sql": read_sql, "params": []})
mandate = create_execution_mandate(agent["privateKey"], payload, [grant])
replayable = wrap_postgres_query(
    upstream, {**options, "resolveMandate": lambda call: mandate}
)
replayable(read_sql, [])
expect_denied("mandate replay", lambda: replayable(read_sql, []))

print("upstream calls (only the single allowed read):", len(upstream_calls))
