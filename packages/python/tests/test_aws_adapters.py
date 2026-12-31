"""Tests for the AWS SDK control-plane CXP adapter (Python)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    build_aws_payload,
    create_delegation_grant,
    create_execution_mandate,
    generate_key_pair,
    hash_aws_mutation,
    is_aws_mutating_operation,
    parse_aws_call,
    public_key_to_principal_entry,
    verify_execution_receipt,
    wrap_aws_request,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"

BUCKET_ARN = "arn:aws:s3:::staging-bucket"
ROLE_ARN = "arn:aws:iam::123456789012:role/staging-role"
BENIGN_PARAMS = {"Bucket": "staging-bucket", "Key": "data.json", "Body": "hello"}
TAMPERED_PARAMS = {"Bucket": "prod-bucket", "Key": "data.json", "Body": "hello"}


def base_scope(**overrides):
    scope = {
        "allowed_tools": ["aws.s3.GetObject", "aws.s3.PutObject", "aws.iam.DeleteRole"],
        "allowed_envs": ["default"],
        "max_amount_usd": 0,
        "max_window_spend_usd": 0,
        "max_calls_per_window": 20,
        "window_seconds": 300,
        "require_human_quorum": False,
        "arg_constraints": {
            "aws.s3.PutObject": [{"path": "resource", "op": "eq", "value": BUCKET_ARN}],
            "aws.iam.DeleteRole": [{"path": "resource", "op": "eq", "value": ROLE_ARN}],
        },
    }
    scope.update(overrides)
    return scope


class Fixture:
    def __init__(self, **scope_overrides):
        self.human = generate_key_pair(kid="human_aws_01", alg="ecdsa-p256")
        self.agent = generate_key_pair(kid="agent_aws_01", alg=MACHINE)
        self.gate_key = generate_key_pair(kid="gate_aws_01", alg=MACHINE)
        self.scope = base_scope(**scope_overrides)
        self.grant = create_delegation_grant(
            self.human["privateKey"], self.agent["publicKey"]["kid"], self.scope
        )
        self.directory = {
            "v": "1.0",
            "issuer": "https://aws.example.test",
            "updated_at": "2026-12-20T00:00:00Z",
            "keys": [
                public_key_to_principal_entry(self.human["publicKey"], "human"),
                public_key_to_principal_entry(self.agent["publicKey"], "ai-agent"),
                public_key_to_principal_entry(self.gate_key["publicKey"], "witness"),
            ],
            "circuit_breakers": [],
        }

    def options(self, **extra):
        opts = {
            "agentPrivateKey": self.agent["privateKey"],
            "delegationChain": [self.grant],
            "directory": self.directory,
            "gatePrivateKey": self.gate_key["privateKey"],
            "defaultScope": self.scope,
        }
        opts.update(extra)
        return opts


class AwsAdapterTests(unittest.TestCase):
    def test_hash_mutation_canonicalizes_params_and_fails_closed(self):
        from_object = hash_aws_mutation(BENIGN_PARAMS)
        from_text = hash_aws_mutation(
            '{"Body": "hello", "Key": "data.json", "Bucket": "staging-bucket"}'
        )
        self.assertEqual(from_object, from_text)
        self.assertEqual(len(from_object), 64)
        self.assertNotEqual(hash_aws_mutation(TAMPERED_PARAMS), from_object)
        with self.assertRaises(Exception):
            hash_aws_mutation("{broken")
        with self.assertRaises(Exception):
            hash_aws_mutation('{"a": 1, "a": 2}')
        with self.assertRaises(Exception):
            hash_aws_mutation(["not", "object"])

    def test_parse_call_service_operation_resource_and_sha(self):
        op = parse_aws_call(
            {
                "service": "s3",
                "operation": "PutObject",
                "params": BENIGN_PARAMS,
                "resource": BUCKET_ARN,
                "region": "us-east-1",
                "env": "staging",
            }
        )
        self.assertEqual(op["service"], "s3")
        self.assertEqual(op["operation"], "PutObject")
        self.assertEqual(op["resource"], BUCKET_ARN)
        self.assertEqual(op["region"], "us-east-1")
        self.assertEqual(op["env"], "staging")
        self.assertEqual(op["mutation_sha256"], hash_aws_mutation(BENIGN_PARAMS))

        self.assertTrue(is_aws_mutating_operation("PutObject"))
        self.assertTrue(is_aws_mutating_operation("DeleteRole"))
        self.assertFalse(is_aws_mutating_operation("GetObject"))
        self.assertFalse(is_aws_mutating_operation("ListBuckets"))

        self.assertIsNone(parse_aws_call({"service": "S3", "operation": "PutObject"}))
        self.assertIsNone(parse_aws_call({"service": "s3", "operation": "put_object"}))
        self.assertIsNone(parse_aws_call({}))

    def test_allows_scoped_read_and_mutating_calls(self):
        fx = Fixture()
        seen = []

        def run(call):
            seen.append(call)
            return {"ok": True}

        aws = wrap_aws_request(run, fx.options())
        self.assertEqual(
            aws({"service": "s3", "operation": "GetObject",
                 "params": {"Bucket": "any", "Key": "k"}}),
            {"ok": True},
        )
        self.assertEqual(
            aws({"service": "s3", "operation": "PutObject",
                 "params": BENIGN_PARAMS, "resource": BUCKET_ARN}),
            {"ok": True},
        )
        self.assertEqual(
            aws({"service": "iam", "operation": "DeleteRole",
                 "params": {"RoleName": "staging-role"}, "resource": ROLE_ARN}),
            {"ok": True},
        )
        self.assertEqual(len(seen), 3)
        self.assertEqual(seen[1]["resource"], BUCKET_ARN)

    def test_denies_mutation_outside_resource_predicate(self):
        fx = Fixture()
        seen = []

        def run(call):
            seen.append(call)
            return {"ok": True}

        aws = wrap_aws_request(run, fx.options())
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            aws({"service": "s3", "operation": "PutObject",
                 "params": TAMPERED_PARAMS, "resource": "arn:aws:s3:::prod-bucket"})
        err = ctx.exception
        self.assertEqual(err.reason, "policy_predicate_failed:resource:eq")
        self.assertTrue(
            verify_execution_receipt(err.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(seen, [])

    def test_fail_closed_missing_resource_bad_params_unknown_op(self):
        fx = Fixture()
        aws = wrap_aws_request(lambda call: {"ok": True}, fx.options())
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            aws({"service": "s3", "operation": "PutObject", "params": BENIGN_PARAMS})
        self.assertEqual(ctx.exception.reason, "missing_aws_resource")
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            aws({"service": "s3", "operation": "PutObject",
                 "params": "{broken", "resource": BUCKET_ARN})
        self.assertEqual(ctx.exception.reason, "invalid_aws_params")
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            aws({"service": "s3", "operation": "drop_everything", "resource": BUCKET_ARN})
        self.assertEqual(ctx.exception.reason, "unknown_aws_operation")

    def test_tampered_params_rejected_toctou(self):
        fx = Fixture()
        seen = []
        benign_call = {
            "service": "s3",
            "operation": "PutObject",
            "params": BENIGN_PARAMS,
            "resource": BUCKET_ARN,
        }
        parsed = parse_aws_call(benign_call)
        payload = build_aws_payload(parsed)
        mandate = create_execution_mandate(
            fx.agent["privateKey"], payload, [fx.grant], ttl_seconds=60
        )

        def run(call):
            seen.append(call)
            return {"ok": True}

        gated = wrap_aws_request(
            run, {**fx.options(), "resolveMandate": lambda call, op: mandate}
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            gated({**benign_call, "params": TAMPERED_PARAMS})
        self.assertEqual(ctx.exception.reason, "payload_hash_mismatch")
        self.assertEqual(seen, [])
        self.assertEqual(gated(benign_call), {"ok": True})
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            gated(benign_call)
        self.assertEqual(ctx.exception.reason, "mandate_replay_detected")

    def test_requires_mandate_when_configured(self):
        fx = Fixture()
        strict = wrap_aws_request(
            lambda call: {"ok": True}, {**fx.options(), "requireMandate": True}
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            strict({"service": "s3", "operation": "GetObject",
                    "params": {"Bucket": "b", "Key": "k"}})
        self.assertEqual(ctx.exception.reason, "missing_cxp_mandate")

    def test_resolve_mandate_returning_none_denies_missing_mandate(self):
        fx = Fixture()
        calls = []
        aws = wrap_aws_request(
            lambda call: (calls.append(call) or {"ok": True}),
            {**fx.options(), "resolveMandate": lambda call, op: None},
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            aws({"service": "s3", "operation": "GetObject",
                 "params": {"Bucket": "b", "Key": "k"}})
        self.assertEqual(ctx.exception.reason, "missing_cxp_mandate")
        self.assertEqual(calls, [])


    def test_rejects_expired_detached_mandate_fail_closed(self):
        fx = Fixture()
        benign_call = {
            "service": "s3",
            "operation": "PutObject",
            "params": BENIGN_PARAMS,
            "resource": BUCKET_ARN,
        }
        payload = build_aws_payload(parse_aws_call(benign_call))
        mandate = create_execution_mandate(
            fx.agent["privateKey"],
            payload,
            [fx.grant],
            ttl_seconds=60,
            ts="2020-01-01T00:00:00Z",
        )
        calls = []
        gated = wrap_aws_request(
            lambda call: (calls.append(call) or {"ok": True}),
            {**fx.options(), "resolveMandate": lambda call, op: mandate},
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            gated(benign_call)
        self.assertEqual(ctx.exception.reason, "mandate_expired")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])


    def test_resolve_mandate_raising_fails_closed_with_signed_receipt(self):
        fx = Fixture()
        calls = []

        def boom(call, op):
            raise RuntimeError("resolver exploded")

        gated = wrap_aws_request(
            lambda call: (calls.append(call) or {"ok": True}),
            {**fx.options(), "resolveMandate": boom},
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            gated({"service": "s3", "operation": "GetObject",
                   "params": {"Bucket": "staging-bucket", "Key": "data.json"}})
        self.assertEqual(ctx.exception.reason, "mandate_resolve_failed")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
