"""Tests for the Kubernetes execution-sink CXP adapter (Python)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    attenuate_sub_agent_handoff,
    build_kubernetes_payload,
    create_delegation_grant,
    create_execution_mandate,
    generate_key_pair,
    k8s_resource_key,
    parse_kubernetes_request,
    public_key_to_principal_entry,
    verify_execution_receipt,
    wrap_kubernetes_api,
    wrap_kubernetes_fetch,
    wrap_kubernetes_request,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"

GET_DEPLOYMENT = {
    "method": "GET",
    "path": "/apis/apps/v1/namespaces/prod/deployments/web",
}
DELETE_SECRET = {
    "method": "DELETE",
    "path": "/api/v1/namespaces/prod/secrets/db-password",
}
DELETE_DEPLOYMENT = {
    "method": "DELETE",
    "path": "/apis/apps/v1/namespaces/prod/deployments/web",
}


def base_scope(**overrides):
    scope = {
        "allowed_tools": ["k8s.get", "k8s.list", "k8s.delete"],
        "allowed_envs": ["prod"],
        "max_amount_usd": 0,
        "max_window_spend_usd": 0,
        "max_calls_per_window": 20,
        "window_seconds": 300,
        "require_human_quorum": False,
        "arg_constraints": {
            "k8s.delete": [{"path": "resource", "op": "eq", "value": "deployments"}],
        },
    }
    scope.update(overrides)
    return scope


class Fixture:
    def __init__(self, **scope_overrides):
        self.human = generate_key_pair(kid="human_k8s_01", alg="ecdsa-p256")
        self.agent = generate_key_pair(kid="agent_k8s_01", alg=MACHINE)
        self.child = generate_key_pair(kid="child_k8s_01", alg=MACHINE)
        self.gate_key = generate_key_pair(kid="gate_k8s_01", alg=MACHINE)
        self.scope = base_scope(**scope_overrides)
        self.root_grant = create_delegation_grant(
            self.human["privateKey"], self.agent["publicKey"]["kid"], self.scope
        )
        self.directory = {
            "v": "1.0",
            "issuer": "https://k8s.example.test",
            "updated_at": "2026-12-20T00:00:00Z",
            "keys": [
                public_key_to_principal_entry(self.human["publicKey"], "human"),
                public_key_to_principal_entry(self.agent["publicKey"], "ai-agent"),
                public_key_to_principal_entry(self.child["publicKey"], "ai-agent"),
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


class KubernetesAdapterTests(unittest.TestCase):
    def test_parse_derives_canonical_operation(self):
        self.assertEqual(
            parse_kubernetes_request(GET_DEPLOYMENT),
            {
                "verb": "get",
                "group": "apps",
                "resource": "deployments",
                "namespace": "prod",
                "name": "web",
            },
        )
        self.assertEqual(
            parse_kubernetes_request({"method": "GET", "path": "/api/v1/pods"}),
            {
                "verb": "list",
                "group": "",
                "resource": "pods",
                "namespace": "*",
                "name": "",
            },
        )
        self.assertEqual(
            parse_kubernetes_request(
                {"method": "POST", "path": "/api/v1/namespaces/prod/pods/web/exec"}
            ),
            {
                "verb": "exec",
                "group": "",
                "resource": "pods",
                "namespace": "prod",
                "name": "web",
                "subresource": "exec",
            },
        )
        self.assertEqual(
            k8s_resource_key(
                {
                    "verb": "delete",
                    "group": "apps",
                    "resource": "deployments",
                    "namespace": "prod",
                }
            ),
            "delete/apps/deployments/prod",
        )

    def test_request_allows_in_scope_get_and_forwards(self):
        fx = Fixture()
        seen = []
        wrapped = wrap_kubernetes_request(
            lambda config: (seen.append(config) or {"ok": True}), fx.options()
        )
        self.assertEqual(wrapped(GET_DEPLOYMENT), {"ok": True})
        self.assertEqual(len(seen), 1)

    def test_request_denies_disallowed_resource_without_forwarding(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_kubernetes_request(
            lambda config: (calls.append(config) or {"ok": True}), fx.options()
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(DELETE_SECRET)
        err = ctx.exception
        self.assertEqual(err.decision, "DENY")
        self.assertEqual(err.reason, "policy_predicate_failed:resource:eq")
        self.assertTrue(
            verify_execution_receipt(err.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])

        allowed = wrap_kubernetes_request(lambda config: {"ok": True}, fx.options())
        self.assertEqual(allowed(DELETE_DEPLOYMENT), {"ok": True})

    def test_request_denies_out_of_scope_namespace(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_kubernetes_request(
            lambda config: (calls.append(config) or {"ok": True}), fx.options()
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(
                {
                    "method": "GET",
                    "path": "/apis/apps/v1/namespaces/staging/deployments/web",
                }
            )
        self.assertEqual(ctx.exception.reason, "env_not_allowed")
        self.assertEqual(calls, [])

    def test_request_fails_closed_on_unknown_path(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_kubernetes_request(
            lambda config: (calls.append(config) or {"ok": True}), fx.options()
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped({"method": "GET", "path": "/not-a-k8s-path"})
        self.assertIn("unknown_k8s_operation", ctx.exception.reason)
        self.assertEqual(calls, [])

    def test_request_fails_closed_when_require_mandate(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_kubernetes_request(
            lambda config: (calls.append(config) or {"ok": True}),
            fx.options(requireMandate=True),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(GET_DEPLOYMENT)
        self.assertIn("mandate", ctx.exception.reason)
        self.assertEqual(calls, [])

    def test_rejects_replay_of_detached_mandate(self):
        fx = Fixture()
        operation = parse_kubernetes_request(DELETE_DEPLOYMENT)
        payload = build_kubernetes_payload(operation)
        mandate = create_execution_mandate(
            fx.agent["privateKey"], payload, [fx.root_grant]
        )
        calls = []
        wrapped = wrap_kubernetes_request(
            lambda config: (calls.append(config) or {"ok": True}),
            fx.options(resolveMandate=lambda request, op: mandate),
        )
        self.assertEqual(wrapped(DELETE_DEPLOYMENT), {"ok": True})
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(DELETE_DEPLOYMENT)
        self.assertEqual(ctx.exception.reason, "mandate_replay_detected")
        self.assertEqual(len(calls), 1)

    def test_resolve_mandate_returning_none_denies_missing_mandate(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_kubernetes_request(
            lambda config: (calls.append(config) or {"ok": True}),
            fx.options(resolveMandate=lambda request, op: None),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(GET_DEPLOYMENT)
        self.assertEqual(ctx.exception.reason, "missing_cxp_mandate")
        self.assertEqual(calls, [])

    def test_sub_agent_cannot_widen_resource_constraints(self):
        fx = Fixture()
        with self.assertRaises(ValueError) as ctx:
            attenuate_sub_agent_handoff(
                fx.agent["privateKey"],
                [fx.root_grant],
                fx.child["publicKey"]["kid"],
                base_scope(arg_constraints={}),
            )
        self.assertIn("delegation_widening_violation", str(ctx.exception))

        narrowed = attenuate_sub_agent_handoff(
            fx.agent["privateKey"],
            [fx.root_grant],
            fx.child["publicKey"]["kid"],
            base_scope(allowed_tools=["k8s.get"], arg_constraints={}),
        )
        self.assertEqual(
            len(narrowed["child_grant"]["body"]["scope"]["allowed_tools"]), 1
        )

    def test_api_wrapper_parses_methods_and_gates_them(self):
        fx = Fixture()
        calls = []

        class FakeApi:
            def read_namespaced_deployment(self, name, namespace):
                calls.append(f"read:{namespace}/{name}")
                return {"ok": True}

            def delete_namespaced_secret(self, name, namespace):
                calls.append(f"secret:{namespace}/{name}")
                return {"ok": True}

            def delete_namespaced_deployment(self, name, namespace):
                calls.append(f"deploy:{namespace}/{name}")
                return {"ok": True}

        wrapped = wrap_kubernetes_api(FakeApi(), fx.options())
        self.assertEqual(wrapped.read_namespaced_deployment("web", "prod"), {"ok": True})
        with self.assertRaises(CxpAdapterDeniedError):
            wrapped.delete_namespaced_secret("db", "prod")
        self.assertEqual(wrapped.delete_namespaced_deployment("web", "prod"), {"ok": True})
        self.assertEqual(calls, ["read:prod/web", "deploy:prod/web"])

    def test_api_wrapper_fails_closed_for_unknown_method(self):
        fx = Fixture()

        class FakeApi:
            def get_api_resources(self):
                return {}

        wrapped = wrap_kubernetes_api(FakeApi(), fx.options())
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped.get_api_resources()
        self.assertIn("unknown_k8s_operation", ctx.exception.reason)

    def test_fetch_wrapper_gates_before_forwarding(self):
        fx = Fixture()
        seen = []

        def fetch_fn(input_value, init=None):
            seen.append(input_value)
            return {"ok": True}

        wrapped = wrap_kubernetes_fetch(fetch_fn, fx.options())
        self.assertEqual(
            wrapped(
                "https://cluster.example.test/apis/apps/v1/namespaces/prod/deployments/web"
            ),
            {"ok": True},
        )
        with self.assertRaises(CxpAdapterDeniedError):
            wrapped(
                "https://cluster.example.test/api/v1/namespaces/prod/secrets/db",
                {"method": "DELETE"},
            )
        self.assertEqual(len(seen), 1)


    def test_rejects_expired_detached_mandate_fail_closed(self):
        fx = Fixture()
        operation = parse_kubernetes_request(DELETE_DEPLOYMENT)
        payload = build_kubernetes_payload(operation)
        mandate = create_execution_mandate(
            fx.agent["privateKey"],
            payload,
            [fx.root_grant],
            ttl_seconds=60,
            ts="2020-01-01T00:00:00Z",
        )
        calls = []
        wrapped = wrap_kubernetes_request(
            lambda config: (calls.append(config) or {"ok": True}),
            fx.options(resolveMandate=lambda request, op: mandate),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(DELETE_DEPLOYMENT)
        self.assertEqual(ctx.exception.reason, "mandate_expired")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])


    def test_resolve_mandate_raising_fails_closed_with_signed_receipt(self):
        fx = Fixture()
        calls = []

        def boom(request, op):
            raise RuntimeError("resolver exploded")

        wrapped = wrap_kubernetes_request(
            lambda config: (calls.append(config) or {"ok": True}),
            fx.options(resolveMandate=boom),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(GET_DEPLOYMENT)
        self.assertEqual(ctx.exception.reason, "mandate_resolve_failed")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])

    def test_operation_resolver_raising_fails_closed_with_signed_receipt(self):
        fx = Fixture()
        calls = []

        def boom(_config):
            raise RuntimeError("bad parser")

        wrapped = wrap_kubernetes_request(
            lambda config: (calls.append(config) or {"ok": True}),
            fx.options(operationResolver=boom),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped(GET_DEPLOYMENT)
        self.assertEqual(ctx.exception.reason, "adapter_extract_failed")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
