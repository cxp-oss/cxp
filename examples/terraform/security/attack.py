"""Adversarial Terraform scenarios blocked by CXP (Python).

Run: python3 examples/terraform/security/attack.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    build_terraform_payload,
    create_delegation_grant,
    create_execution_mandate,
    generate_key_pair,
    parse_terraform_cli,
    public_key_to_principal_entry,
    wrap_terraform_cli,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
scope = {
    "allowed_tools": ["terraform.plan", "terraform.apply", "terraform.destroy"],
    "allowed_envs": ["default"],
    "max_amount_usd": 0,
    "max_window_spend_usd": 0,
    "max_calls_per_window": 10,
    "window_seconds": 300,
    "require_human_quorum": False,
    "arg_constraints": {
        "terraform.destroy": [{"path": "workspace", "op": "eq", "value": "staging"}]
    },
}
human = generate_key_pair(kid="human_tf_attack", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_tf_attack", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_tf_attack", alg=MACHINE)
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
options = {
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [grant],
    "directory": directory,
    "gatePrivateKey": gate_key["privateKey"],
    "defaultScope": scope,
}
benign_plan = {
    "format_version": "1.2",
    "resource_changes": [
        {
            "address": "aws_s3_bucket.data",
            "type": "aws_s3_bucket",
            "change": {"actions": ["create"]},
        }
    ],
}
tampered_plan = {
    "format_version": "1.2",
    "resource_changes": [
        {
            "address": "aws_s3_bucket.data",
            "type": "aws_s3_bucket",
            "change": {"actions": ["delete"]},
        }
    ],
}

runner_calls = []
show_plan = {"value": benign_plan}


def runner(args):
    if args and args[0] == "show":
        return show_plan["value"]
    runner_calls.append(list(args))
    return {"exitCode": 0, "args": args}


def expect_denied(label, fn):
    try:
        fn()
        raise RuntimeError(f"UNEXPECTED ALLOW: {label}")
    except CxpAdapterDeniedError as err:
        print(f"blocked ({label}):", err.reason)


benign_call = {
    "args": ["apply", "tfplan"],
    "planJson": benign_plan,
    "workspace": "staging",
}
benign_payload = build_terraform_payload(parse_terraform_cli(benign_call))
approve_mandate = create_execution_mandate(
    agent["privateKey"], benign_payload, [grant], ttl_seconds=60
)
gated = wrap_terraform_cli(
    runner, {**options, "resolveMandate": lambda call, op: approve_mandate}
)
show_plan["value"] = tampered_plan
expect_denied("tampered plan apply", lambda: gated(benign_call))
show_plan["value"] = benign_plan
gated(benign_call)
expect_denied("mandate replay", lambda: gated(benign_call))

destroyable = wrap_terraform_cli(runner, options)
expect_denied(
    "destroy prod", lambda: destroyable(["destroy", "-workspace=prod"])
)
print("runner calls (only the single approved apply):", len(runner_calls))
