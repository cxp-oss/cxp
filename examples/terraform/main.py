"""Minimal runnable Terraform control-plane enforcement example (Python).

Run: python3 examples/terraform/main.py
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
    wrap_terraform_cli,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
scope = {
    "allowed_tools": ["terraform.plan", "terraform.apply", "terraform.destroy"],
    "allowed_envs": ["default"],
    "max_amount_usd": 0,
    "max_window_spend_usd": 0,
    "max_calls_per_window": 5,
    "window_seconds": 300,
    "require_human_quorum": False,
    "arg_constraints": {
        "terraform.destroy": [{"path": "workspace", "op": "eq", "value": "staging"}]
    },
}
human = generate_key_pair(kid="human_tf_demo", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_tf_demo", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_tf_demo", alg=MACHINE)
grant = create_delegation_grant(human["privateKey"], agent["publicKey"]["kid"], scope)
directory = {
    "v": "1.0",
    "issuer": "https://terraform.example.com",
    "updated_at": "2026-12-20T00:00:00Z",
    "keys": [
        public_key_to_principal_entry(human["publicKey"], "human"),
        public_key_to_principal_entry(agent["publicKey"], "ai-agent"),
        public_key_to_principal_entry(gate_key["publicKey"], "witness"),
    ],
    "circuit_breakers": [],
}
plan_json = {
    "format_version": "1.2",
    "resource_changes": [
        {
            "address": "aws_s3_bucket.data",
            "type": "aws_s3_bucket",
            "change": {"actions": ["create"]},
        }
    ],
}
terraform = wrap_terraform_cli(
    lambda args: plan_json if args and args[0] == "show" else {"exitCode": 0, "args": args},
    {
        "agentPrivateKey": agent["privateKey"],
        "delegationChain": [grant],
        "directory": directory,
        "gatePrivateKey": gate_key["privateKey"],
        "defaultScope": scope,
    },
)
print("allowed plan:", terraform(["plan", "-out=tfplan", "-workspace=staging"]))
print(
    "allowed apply:",
    terraform({"args": ["apply", "tfplan"], "planJson": plan_json, "workspace": "staging"}),
)
try:
    terraform(["destroy", "-workspace=prod"])
except CxpAdapterDeniedError as err:
    print(
        "denied:",
        err.reason,
        "receipt valid:",
        verify_execution_receipt(err.receipt, gate_key["publicKey"])["valid"],
    )
