"""Tests for the Terraform control-plane CXP adapter (Python)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    build_terraform_payload,
    create_delegation_grant,
    create_execution_mandate,
    generate_key_pair,
    hash_terraform_plan,
    parse_terraform_cli,
    public_key_to_principal_entry,
    verify_execution_receipt,
    wrap_terraform_cli,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"

BENIGN_PLAN = {
    "format_version": "1.2",
    "resource_changes": [
        {
            "address": "aws_s3_bucket.data",
            "type": "aws_s3_bucket",
            "change": {"actions": ["create"]},
        }
    ],
}
TAMPERED_PLAN = {
    "format_version": "1.2",
    "resource_changes": [
        {
            "address": "aws_s3_bucket.data",
            "type": "aws_s3_bucket",
            "change": {"actions": ["delete"]},
        }
    ],
}


def base_scope(**overrides):
    scope = {
        "allowed_tools": ["terraform.plan", "terraform.apply", "terraform.destroy"],
        "allowed_envs": ["default"],
        "max_amount_usd": 0,
        "max_window_spend_usd": 0,
        "max_calls_per_window": 20,
        "window_seconds": 300,
        "require_human_quorum": False,
        "arg_constraints": {
            "terraform.destroy": [
                {"path": "workspace", "op": "eq", "value": "staging"}
            ]
        },
    }
    scope.update(overrides)
    return scope


class Fixture:
    def __init__(self, **scope_overrides):
        self.human = generate_key_pair(kid="human_tf_01", alg="ecdsa-p256")
        self.agent = generate_key_pair(kid="agent_tf_01", alg=MACHINE)
        self.gate_key = generate_key_pair(kid="gate_tf_01", alg=MACHINE)
        self.scope = base_scope(**scope_overrides)
        self.grant = create_delegation_grant(
            self.human["privateKey"], self.agent["publicKey"]["kid"], self.scope
        )
        self.directory = {
            "v": "1.0",
            "issuer": "https://terraform.example.test",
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


class TerraformAdapterTests(unittest.TestCase):
    def test_hash_plan_canonicalizes_full_plan_json(self):
        from_object = hash_terraform_plan(BENIGN_PLAN)
        from_text = hash_terraform_plan('{"format_version": "1.2", "resource_changes": '
                                        '[{"address": "aws_s3_bucket.data", "type": '
                                        '"aws_s3_bucket", "change": {"actions": ["create"]}}]}')
        self.assertEqual(from_object, from_text)
        self.assertEqual(len(from_object), 64)
        self.assertNotEqual(hash_terraform_plan(TAMPERED_PLAN), from_object)
        with self.assertRaises(Exception):
            hash_terraform_plan("{broken")
        with self.assertRaises(Exception):
            hash_terraform_plan('{"a": 1, "a": 2}')

    def test_parse_cli_verbs_plan_file_workspace_and_sha(self):
        plan = parse_terraform_cli(["plan", "-out=tfplan", "-workspace=staging"])
        self.assertEqual(plan["verb"], "plan")
        self.assertEqual(plan["plan_file"], "tfplan")
        self.assertEqual(plan["workspace"], "staging")

        apply = parse_terraform_cli(
            {
                "args": ["apply", "-auto-approve", "tfplan"],
                "planJson": BENIGN_PLAN,
                "workspace": "prod",
            }
        )
        self.assertEqual(apply["verb"], "apply")
        self.assertEqual(apply["plan_file"], "tfplan")
        self.assertEqual(apply["workspace"], "prod")
        self.assertEqual(apply["plan_sha256"], hash_terraform_plan(BENIGN_PLAN))

        self.assertEqual(parse_terraform_cli(["destroy", "-workspace=staging"])["verb"], "destroy")
        self.assertIsNone(parse_terraform_cli(["frobnicate"]))
        self.assertIsNone(parse_terraform_cli(["-version"]))
        self.assertIsNone(parse_terraform_cli(["plan", "unexpected"]))

    def test_allows_plan_and_apply_with_matching_plan(self):
        fx = Fixture()
        seen = []

        def run(args):
            seen.append(list(args))
            if args[0] == "show":
                return BENIGN_PLAN
            return {"exitCode": 0}

        cli = wrap_terraform_cli(run, fx.options())
        self.assertEqual(cli(["plan", "-out=tfplan"]), {"exitCode": 0})
        self.assertEqual(
            cli({"args": ["apply", "tfplan"], "planJson": BENIGN_PLAN}),
            {"exitCode": 0},
        )
        self.assertEqual(len(seen), 3)
        self.assertEqual(seen[1], ["show", "-json", "tfplan"])
        self.assertEqual(seen[2], ["apply", "tfplan"])

    def test_destroy_outside_workspace_predicate_denied(self):
        fx = Fixture()
        calls = []

        def run(args):
            calls.append(list(args))
            return {"exitCode": 0}

        cli = wrap_terraform_cli(run, fx.options())
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            cli(["destroy", "-workspace=prod"])
        err = ctx.exception
        self.assertEqual(err.reason, "policy_predicate_failed:workspace:eq")
        self.assertTrue(
            verify_execution_receipt(err.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])
        self.assertEqual(cli(["destroy", "-workspace=staging"]), {"exitCode": 0})
        self.assertEqual(len(calls), 1)

    def test_tampered_plan_apply_denied_toctou(self):
        fx = Fixture()
        calls = []
        benign_call = {
            "args": ["apply", "tfplan"],
            "planJson": BENIGN_PLAN,
            "workspace": "staging",
        }
        parsed = parse_terraform_cli(benign_call)
        payload = build_terraform_payload(parsed)
        mandate = create_execution_mandate(
            fx.agent["privateKey"], payload, [fx.grant], ttl_seconds=60
        )

        show_plan = {"value": TAMPERED_PLAN}

        def run(args):
            if args[0] == "show":
                return show_plan["value"]
            calls.append(list(args))
            return {"exitCode": 0}

        gated = wrap_terraform_cli(
            run, {**fx.options(), "resolveMandate": lambda call, op: mandate}
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            gated({**benign_call, "planJson": BENIGN_PLAN})
        self.assertEqual(ctx.exception.reason, "payload_hash_mismatch")
        self.assertEqual(calls, [])
        show_plan["value"] = BENIGN_PLAN
        self.assertEqual(gated(benign_call), {"exitCode": 0})
        self.assertEqual(len(calls), 1)

    def test_fail_closed_unknown_verb_and_bad_plan(self):
        fx = Fixture()

        def run(args):
            if args[0] == "show":
                return BENIGN_PLAN
            return {"exitCode": 0}

        cli = wrap_terraform_cli(run, fx.options())
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            cli(["destroy-all", "--yes"])
        self.assertEqual(ctx.exception.reason, "unknown_terraform_operation")
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            cli(["apply"])
        self.assertEqual(ctx.exception.reason, "missing_terraform_plan_json")
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            cli({"args": ["apply", "tfplan"], "planJson": "{broken"})
        self.assertEqual(ctx.exception.reason, "invalid_terraform_plan_json")
        bad_show = wrap_terraform_cli(
            lambda args: "{not-json" if args[0] == "show" else {"exitCode": 0},
            fx.options(),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            bad_show(["apply", "tfplan"])
        self.assertEqual(ctx.exception.reason, "invalid_terraform_plan_json")

    def test_replay_and_missing_mandate_denied(self):
        fx = Fixture()
        call = {"args": ["apply", "tfplan"], "planJson": BENIGN_PLAN}
        parsed = parse_terraform_cli(call)
        payload = build_terraform_payload(parsed)
        mandate = create_execution_mandate(
            fx.agent["privateKey"], payload, [fx.grant], ttl_seconds=60
        )
        replayable = wrap_terraform_cli(
            lambda args: BENIGN_PLAN if args[0] == "show" else {"exitCode": 0},
            {**fx.options(), "resolveMandate": lambda c, op: mandate},
        )
        replayable(call)
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            replayable(call)
        self.assertEqual(ctx.exception.reason, "mandate_replay_detected")

        strict = wrap_terraform_cli(
            lambda args: {"exitCode": 0}, {**fx.options(), "requireMandate": True}
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            strict(["plan"])
        self.assertEqual(ctx.exception.reason, "missing_cxp_mandate")

        empty_resolver = wrap_terraform_cli(
            lambda args: {"exitCode": 0},
            {**fx.options(), "resolveMandate": lambda call, op: None},
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            empty_resolver(["plan"])
        self.assertEqual(ctx.exception.reason, "missing_cxp_mandate")


    def test_rejects_expired_detached_mandate_fail_closed(self):
        fx = Fixture()
        call = {"args": ["apply", "tfplan"], "planJson": BENIGN_PLAN}
        payload = build_terraform_payload(parse_terraform_cli(call))
        mandate = create_execution_mandate(
            fx.agent["privateKey"],
            payload,
            [fx.grant],
            ttl_seconds=60,
            ts="2020-01-01T00:00:00Z",
        )
        calls = []

        def run(args):
            if args[0] == "show":
                return BENIGN_PLAN
            calls.append(list(args))
            return {"exitCode": 0}

        wrapped = wrap_terraform_cli(
            run, {**fx.options(), "resolveMandate": lambda c, op: mandate}
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(call)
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

        wrapped = wrap_terraform_cli(
            lambda args: (calls.append(list(args)) or {"exitCode": 0}),
            {**fx.options(), "resolveMandate": boom},
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(["plan"])
        self.assertEqual(ctx.exception.reason, "mandate_resolve_failed")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
