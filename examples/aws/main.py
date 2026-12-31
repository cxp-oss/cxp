"""Minimal runnable AWS SDK control-plane enforcement example (Python).

Run: python3 examples/aws/main.py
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
    wrap_aws_request,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
BUCKET_ARN = "arn:aws:s3:::staging-bucket"
scope = {
    "allowed_tools": ["aws.s3.GetObject", "aws.s3.PutObject", "aws.s3.DeleteObject"],
    "allowed_envs": ["default"],
    "max_amount_usd": 0,
    "max_window_spend_usd": 0,
    "max_calls_per_window": 5,
    "window_seconds": 300,
    "require_human_quorum": False,
    "arg_constraints": {
        "aws.s3.PutObject": [{"path": "resource", "op": "eq", "value": BUCKET_ARN}],
        "aws.s3.DeleteObject": [{"path": "resource", "op": "eq", "value": BUCKET_ARN}],
    },
}
human = generate_key_pair(kid="human_aws_demo", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_aws_demo", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_aws_demo", alg=MACHINE)
grant = create_delegation_grant(human["privateKey"], agent["publicKey"]["kid"], scope)
directory = {
    "v": "1.0",
    "issuer": "https://aws.example.com",
    "updated_at": "2026-12-20T00:00:00Z",
    "keys": [
        public_key_to_principal_entry(human["publicKey"], "human"),
        public_key_to_principal_entry(agent["publicKey"], "ai-agent"),
        public_key_to_principal_entry(gate_key["publicKey"], "witness"),
    ],
    "circuit_breakers": [],
}
aws = wrap_aws_request(
    lambda call: {"ok": True, "service": call["service"], "operation": call["operation"]},
    {
        "agentPrivateKey": agent["privateKey"],
        "delegationChain": [grant],
        "directory": directory,
        "gatePrivateKey": gate_key["privateKey"],
        "defaultScope": scope,
    },
)
print(
    "allowed read:",
    aws(
        {
            "service": "s3",
            "operation": "GetObject",
            "params": {"Bucket": "staging-bucket", "Key": "config.json"},
        }
    ),
)
print(
    "allowed put:",
    aws(
        {
            "service": "s3",
            "operation": "PutObject",
            "params": {"Bucket": "staging-bucket", "Key": "data.json", "Body": "hello"},
            "resource": BUCKET_ARN,
        }
    ),
)
try:
    aws(
        {
            "service": "s3",
            "operation": "DeleteObject",
            "params": {"Bucket": "prod-bucket", "Key": "data.json"},
            "resource": "arn:aws:s3:::prod-bucket",
        }
    )
except CxpAdapterDeniedError as err:
    print(
        "denied:",
        err.reason,
        "receipt valid:",
        verify_execution_receipt(err.receipt, gate_key["publicKey"])["valid"],
    )
