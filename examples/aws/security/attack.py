"""Adversarial AWS control-plane scenarios blocked by CXP (Python).

Run: python3 examples/aws/security/attack.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    build_aws_payload,
    create_delegation_grant,
    create_execution_mandate,
    generate_key_pair,
    parse_aws_call,
    public_key_to_principal_entry,
    wrap_aws_request,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"
BUCKET_ARN = "arn:aws:s3:::staging-bucket"
scope = {
    "allowed_tools": ["aws.s3.PutObject", "aws.s3.DeleteObject"],
    "allowed_envs": ["default"],
    "max_amount_usd": 0,
    "max_window_spend_usd": 0,
    "max_calls_per_window": 10,
    "window_seconds": 300,
    "require_human_quorum": False,
    "arg_constraints": {
        "aws.s3.PutObject": [{"path": "resource", "op": "eq", "value": BUCKET_ARN}],
        "aws.s3.DeleteObject": [{"path": "resource", "op": "eq", "value": BUCKET_ARN}],
    },
}
human = generate_key_pair(kid="human_aws_attack", alg="ecdsa-p256")
agent = generate_key_pair(kid="agent_aws_attack", alg=MACHINE)
gate_key = generate_key_pair(kid="gate_aws_attack", alg=MACHINE)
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
options = {
    "agentPrivateKey": agent["privateKey"],
    "delegationChain": [grant],
    "directory": directory,
    "gatePrivateKey": gate_key["privateKey"],
    "defaultScope": scope,
}
benign_params = {"Bucket": "staging-bucket", "Key": "data.json", "Body": "hello"}
tampered_params = {"Bucket": "staging-bucket", "Key": "data.json", "Body": "evil"}
runner_calls = []


def runner(call):
    runner_calls.append(call)
    return {"ok": True}


def expect_denied(label, fn):
    try:
        fn()
        raise RuntimeError(f"UNEXPECTED ALLOW: {label}")
    except CxpAdapterDeniedError as err:
        print(f"blocked ({label}):", err.reason)


benign_call = {
    "service": "s3",
    "operation": "PutObject",
    "params": benign_params,
    "resource": BUCKET_ARN,
}
benign_payload = build_aws_payload(parse_aws_call(benign_call))
approve_mandate = create_execution_mandate(
    agent["privateKey"], benign_payload, [grant], ttl_seconds=60
)
gated = wrap_aws_request(
    runner, {**options, "resolveMandate": lambda call, op: approve_mandate}
)
expect_denied(
    "tampered params apply",
    lambda: gated({**benign_call, "params": tampered_params}),
)
gated(benign_call)
expect_denied("mandate replay", lambda: gated(benign_call))

guarded = wrap_aws_request(runner, options)
expect_denied(
    "missing resource",
    lambda: guarded(
        {"service": "s3", "operation": "PutObject", "params": benign_params}
    ),
)
expect_denied(
    "delete prod bucket",
    lambda: guarded(
        {
            "service": "s3",
            "operation": "DeleteObject",
            "params": {"Bucket": "prod-bucket", "Key": "data.json"},
            "resource": "arn:aws:s3:::prod-bucket",
        }
    ),
)
print("runner calls (only the single approved apply):", len(runner_calls))
