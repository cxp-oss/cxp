"""Tests for the Stripe payments execution-sink CXP adapter (Python)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    build_stripe_payload,
    create_adapter_gate,
    create_delegation_grant,
    create_execution_mandate,
    generate_key_pair,
    parse_stripe_body,
    parse_stripe_request,
    public_key_to_principal_entry,
    stripe_tool_name,
    verify_execution_receipt,
    wrap_stripe_fetch,
    wrap_stripe_sink,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"


def base_scope(**overrides):
    scope = {
        "allowed_tools": [
            "stripe.charges.create",
            "stripe.charges.get",
            "stripe.payment_intents.confirm",
        ],
        "allowed_envs": ["default"],
        "max_amount_usd": 100,
        "max_window_spend_usd": 1000,
        "max_calls_per_window": 20,
        "window_seconds": 300,
        "require_human_quorum": False,
    }
    scope.update(overrides)
    return scope


class Fixture:
    def __init__(self, **scope_overrides):
        self.human = generate_key_pair(kid="human_stripe_01", alg="ecdsa-p256")
        self.agent = generate_key_pair(kid="agent_stripe_01", alg=MACHINE)
        self.gate_key = generate_key_pair(kid="gate_stripe_01", alg=MACHINE)
        self.scope = base_scope(**scope_overrides)
        self.root_grant = create_delegation_grant(
            self.human["privateKey"], self.agent["publicKey"]["kid"], self.scope
        )
        self.directory = {
            "v": "1.0",
            "issuer": "https://stripe.example.test",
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
            "delegationChain": [self.root_grant],
            "directory": self.directory,
            "gatePrivateKey": self.gate_key["privateKey"],
            "defaultScope": self.scope,
        }
        opts.update(extra)
        return opts


class StripeAdapterTests(unittest.TestCase):
    def test_parse_derives_canonical_operation(self):
        self.assertEqual(
            parse_stripe_request(
                {
                    "method": "POST",
                    "path": "/v1/charges",
                    "body": "amount=500&currency=usd",
                }
            ),
            {
                "resource": "charges",
                "action": "create",
                "id": "",
                "body": {"amount": 500, "currency": "usd"},
            },
        )
        self.assertEqual(
            parse_stripe_request(
                {"method": "GET", "path": "https://api.stripe.com/v1/charges/ch_123"}
            ),
            {"resource": "charges", "action": "get", "id": "ch_123", "body": {}},
        )
        self.assertEqual(
            parse_stripe_request(
                {
                    "method": "POST",
                    "path": "/v1/payment_intents/pi_123/confirm",
                    "body": '{"amount": 1000, "currency": "usd"}',
                }
            ),
            {
                "resource": "payment_intents",
                "action": "confirm",
                "id": "pi_123",
                "body": {"amount": 1000, "currency": "usd"},
            },
        )
        self.assertIsNone(parse_stripe_request({"method": "GET", "path": "/not-stripe"}))
        self.assertIsNone(parse_stripe_request({"method": "GET", "path": "/v1"}))
        self.assertEqual(
            parse_stripe_body({"amount": "250", "currency": "usd"}),
            {"amount": 250, "currency": "usd"},
        )
        self.assertEqual(
            stripe_tool_name({"resource": "charges", "action": "create"}),
            "stripe.charges.create",
        )

    def test_fetch_allows_in_scope_charge_and_records_amount(self):
        fx = Fixture()
        seen = []
        receipts = []

        def fetch_fn(input_value, init=None):
            seen.append(input_value)
            return {"ok": True}

        wrapped = wrap_stripe_fetch(
            fetch_fn,
            fx.options(
                onReceipt=lambda result: receipts.append(
                    {
                        "tool": result["mutation"]["tool"],
                        "amountUsd": result["mutation"]["amountUsd"],
                        "allowed": result["allowed"],
                    }
                )
            ),
        )
        result = wrapped(
            "https://api.stripe.com/v1/charges",
            {"method": "POST", "body": "amount=500&currency=usd"},
        )
        self.assertEqual(result, {"ok": True})
        self.assertEqual(len(seen), 1)
        self.assertEqual(
            receipts[-1],
            {"tool": "stripe.charges.create", "amountUsd": 5.0, "allowed": True},
        )

    def test_fetch_denies_per_call_amount_over_cap(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_stripe_fetch(
            lambda input_value, init=None: (calls.append(input_value) or {"ok": True}),
            fx.options(),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(
                "https://api.stripe.com/v1/charges",
                {"method": "POST", "body": {"amount": 20000, "currency": "usd"}},
            )
        err = ctx.exception
        self.assertEqual(err.reason, "amount_cap_exceeded")
        self.assertTrue(
            verify_execution_receipt(err.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])

    def test_fetch_enforces_cumulative_velocity_spend_cap(self):
        fx = Fixture(max_amount_usd=100, max_window_spend_usd=150)
        wrapped = wrap_stripe_fetch(
            lambda input_value, init=None: {"ok": True}, fx.options()
        )
        init = {"method": "POST", "body": {"amount": 10000, "currency": "usd"}}
        self.assertEqual(
            wrapped("https://api.stripe.com/v1/charges", init), {"ok": True}
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("https://api.stripe.com/v1/charges", init)
        self.assertEqual(ctx.exception.reason, "velocity_spend_cap_exceeded")

    def test_fetch_fails_closed_on_missing_amount_and_bad_currency(self):
        fx = Fixture()
        wrapped = wrap_stripe_fetch(
            lambda input_value, init=None: {"ok": True}, fx.options()
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(
                "https://api.stripe.com/v1/charges",
                {"method": "POST", "body": {"currency": "usd"}},
            )
        self.assertEqual(
            ctx.exception.reason, "missing_required_monetary_arg:amount_cents"
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(
                "https://api.stripe.com/v1/charges",
                {"method": "POST", "body": {"amount": 1000, "currency": "eur"}},
            )
        self.assertEqual(ctx.exception.reason, "currency_not_allowed:EUR")

    def test_fetch_denies_unlisted_tool_and_unknown_path(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_stripe_fetch(
            lambda input_value, init=None: (calls.append(input_value) or {"ok": True}),
            fx.options(),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("https://api.stripe.com/v1/customers", {"method": "GET"})
        self.assertEqual(ctx.exception.reason, "tool_not_allowed")
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("https://api.stripe.com/not-stripe", {"method": "GET"})
        self.assertIn("unknown_stripe_operation", ctx.exception.reason)
        self.assertEqual(calls, [])

    def test_fetch_rejects_replay_of_detached_mandate(self):
        fx = Fixture()
        operation = parse_stripe_request(
            {
                "method": "POST",
                "path": "/v1/charges",
                "body": {"amount": 500, "currency": "usd"},
            }
        )
        payload = build_stripe_payload(operation, env="default")
        mandate = create_execution_mandate(
            fx.agent["privateKey"], payload, [fx.root_grant]
        )
        calls = []
        wrapped = wrap_stripe_sink(
            lambda input_value, init=None: (calls.append(input_value) or {"ok": True}),
            fx.options(resolveMandate=lambda request, op: mandate),
        )
        init = {"method": "POST", "body": {"amount": 500, "currency": "usd"}}
        self.assertEqual(
            wrapped("https://api.stripe.com/v1/charges", init), {"ok": True}
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("https://api.stripe.com/v1/charges", init)
        self.assertEqual(ctx.exception.reason, "mandate_replay_detected")
        self.assertEqual(len(calls), 1)

    def test_fetch_fails_closed_when_require_mandate(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_stripe_fetch(
            lambda input_value, init=None: (calls.append(input_value) or {"ok": True}),
            fx.options(requireMandate=True),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("https://api.stripe.com/v1/charges/ch_1", {"method": "GET"})
        self.assertIn("mandate", ctx.exception.reason)
        self.assertEqual(calls, [])

    def test_enforces_monetary_policy_with_existing_gate(self):
        fx = Fixture()
        gate = create_adapter_gate({**fx.options(), "tool_policies": {}})
        calls = []
        wrapped = wrap_stripe_fetch(
            lambda input_value, init=None: (calls.append(input_value) or {"ok": True}),
            {"monetary": True},
            existing_gate=gate,
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(
                "https://api.stripe.com/v1/charges",
                {"method": "POST", "body": {"amount": 20000, "currency": "usd"}},
            )
        self.assertEqual(ctx.exception.reason, "amount_cap_exceeded")
        self.assertEqual(calls, [])

    def test_resolve_mandate_returning_none_denies_missing_mandate(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_stripe_fetch(
            lambda input_value, init=None: (calls.append(input_value) or {"ok": True}),
            fx.options(resolveMandate=lambda request, op: None),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(
                "https://api.stripe.com/v1/charges",
                {"method": "POST", "body": {"amount": 500, "currency": "usd"}},
            )
        self.assertEqual(ctx.exception.reason, "missing_cxp_mandate")
        self.assertEqual(calls, [])

    def test_rejects_malformed_nonfinite_and_duplicate_bodies(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_stripe_fetch(
            lambda input_value, init=None: (calls.append(input_value) or {"ok": True}),
            fx.options(),
        )
        bad_bodies = [
            "{broken",
            '{"amount": NaN, "currency": "usd"}',
            '{"amount": 1e400, "currency": "usd"}',
            '{"amount": 100, "amount": 200, "currency": "usd"}',
            "amount=100&amount=200&currency=usd",
            {"amount": float("nan"), "currency": "usd"},
            {"amount": float("inf"), "currency": "usd"},
            b"\xff\xfe",
        ]
        for body in bad_bodies:
            with self.assertRaises(CxpAdapterDeniedError) as ctx:
                wrapped(
                    "https://api.stripe.com/v1/charges",
                    {"method": "POST", "body": body},
                )
            self.assertEqual(ctx.exception.reason, "invalid_stripe_body")
        self.assertEqual(calls, [])

    def test_spend_cap_boundary_cap_allowed_cap_plus_one_denied(self):
        fx = Fixture(max_amount_usd=100, max_window_spend_usd=10000)
        wrapped = wrap_stripe_fetch(
            lambda input_value, init=None: {"ok": True}, fx.options()
        )
        self.assertEqual(
            wrapped(
                "https://api.stripe.com/v1/charges",
                {"method": "POST", "body": {"amount": 10000, "currency": "usd"}},
            ),
            {"ok": True},
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(
                "https://api.stripe.com/v1/charges",
                {"method": "POST", "body": {"amount": 10001, "currency": "usd"}},
            )
        self.assertEqual(ctx.exception.reason, "amount_cap_exceeded")


    def test_rejects_expired_detached_mandate_fail_closed(self):
        fx = Fixture()
        operation = parse_stripe_request(
            {
                "method": "POST",
                "path": "/v1/charges",
                "body": {"amount": 500, "currency": "usd"},
            }
        )
        payload = build_stripe_payload(operation, env="default")
        mandate = create_execution_mandate(
            fx.agent["privateKey"],
            payload,
            [fx.root_grant],
            ttl_seconds=60,
            ts="2020-01-01T00:00:00Z",
        )
        calls = []
        wrapped = wrap_stripe_sink(
            lambda input_value, init=None: (calls.append(input_value) or {"ok": True}),
            fx.options(resolveMandate=lambda request, op: mandate),
        )
        init = {"method": "POST", "body": {"amount": 500, "currency": "usd"}}
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("https://api.stripe.com/v1/charges", init)
        self.assertEqual(ctx.exception.reason, "mandate_expired")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])


    def test_rejects_tampered_body_against_detached_mandate(self):
        fx = Fixture()
        operation = parse_stripe_request(
            {
                "method": "POST",
                "path": "/v1/charges",
                "body": {"amount": 500, "currency": "usd"},
            }
        )
        payload = build_stripe_payload(operation, env="default")
        mandate = create_execution_mandate(
            fx.agent["privateKey"], payload, [fx.root_grant]
        )
        calls = []
        wrapped = wrap_stripe_sink(
            lambda input_value, init=None: (calls.append(input_value) or {"ok": True}),
            fx.options(resolveMandate=lambda request, op: mandate),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(
                "https://api.stripe.com/v1/charges",
                {"method": "POST", "body": {"amount": 900, "currency": "usd"}},
            )
        self.assertEqual(ctx.exception.reason, "payload_hash_mismatch")
        self.assertEqual(calls, [])

    def test_resolve_mandate_raising_fails_closed_with_signed_receipt(self):
        fx = Fixture()
        calls = []

        def boom(request, op):
            raise RuntimeError("resolver exploded")

        wrapped = wrap_stripe_sink(
            lambda input_value, init=None: (calls.append(input_value) or {"ok": True}),
            fx.options(resolveMandate=boom),
        )
        init = {"method": "POST", "body": {"amount": 500, "currency": "usd"}}
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("https://api.stripe.com/v1/charges", init)
        self.assertEqual(ctx.exception.reason, "mandate_resolve_failed")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
