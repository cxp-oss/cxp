"""Tests for the OpenAI Agents SDK CXP adapter (Python)."""

from __future__ import annotations

import asyncio
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    protect_function_tool,
    protect_mcp_server,
    protect_openai_agents_handoff,
    create_adapter_gate,
    create_delegation_grant,
    generate_key_pair,
    public_key_to_principal_entry,
    verify_execution_receipt,
    verify_sub_agent_handoff,
    wrap_openai_agents_tool,
    wrap_openai_agents_tools,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"


def base_scope(**overrides):
    scope = {
        "allowed_tools": ["issue_refund", "lookup_order"],
        "allowed_envs": ["staging"],
        "max_amount_usd": 500,
        "max_window_spend_usd": 1000,
        "max_calls_per_window": 5,
        "window_seconds": 300,
        "require_human_quorum": False,
    }
    scope.update(overrides)
    return scope


class Fixture:
    def __init__(self, **scope_overrides):
        self.human = generate_key_pair(kid="human_root_01", alg="ecdsa-p256")
        self.agent = generate_key_pair(kid="agent_bot_01", alg=MACHINE)
        self.child = generate_key_pair(kid="agent_child_01", alg=MACHINE)
        self.gate_key = generate_key_pair(kid="gate_verifier_01", alg=MACHINE)
        self.scope = base_scope(**scope_overrides)
        self.root_grant = create_delegation_grant(
            self.human["privateKey"], self.agent["publicKey"]["kid"], self.scope
        )
        self.directory = {
            "v": "1.0",
            "issuer": "https://example.test",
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


class FakeTool:
    def __init__(self, name, fn):
        self.name = name
        self.description = f"{name} tool"
        self.on_invoke_tool = fn


class OpenAIAgentsAdapterTests(unittest.TestCase):
    def test_wrap_tool_denies_and_allows_without_running_denied_handler(self):
        fx = Fixture()
        calls = []

        async def invoke(ctx, args):
            calls.append(args)
            return {"ok": True}

        tool = wrap_openai_agents_tool(FakeTool("issue_refund", invoke), fx.options())
        self.assertEqual(tool.name, "issue_refund")

        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            asyncio.run(tool.on_invoke_tool({}, json.dumps({"amount_usd": 900, "env": "staging"})))
        self.assertEqual(ctx.exception.reason, "amount_cap_exceeded")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])

        result = asyncio.run(
            tool.on_invoke_tool({}, json.dumps({"amount_usd": 40, "env": "staging"}))
        )
        self.assertEqual(result, {"ok": True})
        self.assertEqual(len(calls), 1)

    def test_wrap_tools_wraps_mapping_and_list_with_shared_gate(self):
        fx = Fixture()
        refund_calls = []
        lookup_calls = []

        async def refund(ctx, args):
            refund_calls.append(args)
            return {"ok": True}

        async def lookup(ctx, args):
            lookup_calls.append(args)
            return {"ok": True}

        tools = {
            "issue_refund": FakeTool("issue_refund", refund),
            "lookup_order": FakeTool("lookup_order", lookup),
        }
        wrapped = wrap_openai_agents_tools(tools, fx.options())
        self.assertEqual(sorted(wrapped), ["issue_refund", "lookup_order"])
        self.assertEqual(wrapped["issue_refund"].name, "issue_refund")
        asyncio.run(
            wrapped["issue_refund"].on_invoke_tool({}, {"amount_usd": 10, "env": "staging"})
        )
        self.assertEqual(len(refund_calls), 1)
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            asyncio.run(
                wrapped["lookup_order"].on_invoke_tool({}, {"amount_usd": 10, "env": "prod"})
            )
        self.assertEqual(ctx.exception.reason, "env_not_allowed")
        self.assertEqual(lookup_calls, [])

        wrapped_list = wrap_openai_agents_tools(
            [FakeTool("issue_refund", refund)], fx.options()
        )
        self.assertEqual(len(wrapped_list), 1)
        self.assertEqual(wrapped_list[0].name, "issue_refund")
        with self.assertRaises(TypeError):
            wrap_openai_agents_tools("not-a-tool-collection", fx.options())

    def test_malformed_json_string_input_fails_closed(self):
        fx = Fixture(allowed_envs=["default"])
        calls = []

        async def invoke(ctx, args):
            calls.append(args)
            return {"ok": True}

        tool = wrap_openai_agents_tool(FakeTool("issue_refund", invoke), fx.options())
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            asyncio.run(tool.on_invoke_tool({}, "{not-json"))
        self.assertEqual(ctx.exception.reason, "adapter_extract_failed")
        self.assertNotEqual(ctx.exception.reason, "env_not_allowed")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])

    def test_expired_adapter_minted_mandate_fails_closed(self):
        fx = Fixture()
        calls = []
        from datetime import datetime, timedelta, timezone

        current = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        old = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        now_calls = []

        def fake_now():
            now_calls.append(1)
            # __init__ then mint_mandate see the old clock; evaluation sees now.
            return old if len(now_calls) <= 2 else current

        async def invoke(ctx, args):
            calls.append(args)
            return {"ok": True}

        tool = wrap_openai_agents_tool(
            FakeTool("issue_refund", invoke), fx.options(now=fake_now)
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            asyncio.run(tool.on_invoke_tool({}, {"amount_usd": 10, "env": "staging"}))
        self.assertEqual(ctx.exception.reason, "mandate_expired")
        self.assertEqual(calls, [])

    def test_adapter_gate_rejects_replayed_signed_payload(self):
        fx = Fixture()
        gate = create_adapter_gate(fx.options())
        signed = gate.build_signed_mcp_call(
            "issue_refund", {"amount_usd": 10, "env": "staging"}, rpc_id="replay_call"
        )
        first = gate.evaluate_payload(signed)
        self.assertEqual(first["decision"], "ALLOW")
        second = gate.evaluate_payload(signed)
        self.assertEqual(second["decision"], "DENY")
        self.assertEqual(second["reason"], "mandate_replay_detected")

    def test_protect_function_tool_blocks_before_async_body_runs(self):
        fx = Fixture()
        body_runs = []

        @protect_function_tool(fx.options())
        async def issue_refund(ctx, args):
            body_runs.append(args)
            return {"ok": True}

        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            asyncio.run(issue_refund({}, json.dumps({"amount_usd": 900, "env": "staging"})))
        self.assertEqual(ctx.exception.reason, "amount_cap_exceeded")
        self.assertEqual(body_runs, [])

        out = asyncio.run(issue_refund({}, {"amount_usd": 10, "env": "staging"}))
        self.assertEqual(out, {"ok": True})
        self.assertEqual(len(body_runs), 1)

    def test_handoff_rejects_widening_and_verifies_narrowed_chain(self):
        fx = Fixture()
        invoked = []

        class Handoff:
            target_name = "billing_agent"

            async def on_invoke(self, ctx, args):
                invoked.append(args)
                return {"switched": True}

        with self.assertRaises(ValueError) as ctx:
            protect_openai_agents_handoff(
                Handoff(),
                fx.options(),
                child_scope=base_scope(allowed_tools=["issue_refund", "delete_database"]),
                child_kid=fx.child["publicKey"]["kid"],
            )
        self.assertIn("delegation_widening_violation", str(ctx.exception))
        self.assertEqual(invoked, [])

        narrowed = base_scope(
            allowed_tools=["issue_refund"],
            max_amount_usd=100,
            max_window_spend_usd=200,
            max_calls_per_window=2,
        )
        protected = protect_openai_agents_handoff(
            Handoff(),
            fx.options(),
            child_scope=narrowed,
            child_kid=fx.child["publicKey"]["kid"],
        )
        self.assertEqual(len(protected["chain"]), 2)
        self.assertEqual(protected["child_grant"]["body"]["scope"]["max_amount_usd"], 100)
        self.assertTrue(
            verify_sub_agent_handoff([fx.root_grant], protected["chain"], fx.directory)["valid"]
        )

        # handoff:billing_agent is not in scope -> gated before on_invoke runs.
        with self.assertRaises(CxpAdapterDeniedError):
            asyncio.run(
                protected["handoff"].on_invoke({}, json.dumps({"to": "billing_agent"}))
            )
        self.assertEqual(invoked, [])

    def test_receipt_mutation_sha_matches_mcp_for_same_call(self):
        fx = Fixture()
        args = {"amount_usd": 30, "env": "staging"}

        openai_receipts = []
        gate = create_adapter_gate(fx.options(onReceipt=openai_receipts.append))
        calls = []

        async def invoke(ctx, tool_args):
            calls.append(tool_args)
            return {"ok": True}

        wrapped = wrap_openai_agents_tool(
            FakeTool("issue_refund", invoke), gate
        )
        asyncio.run(wrapped.on_invoke_tool({"tool_call_id": "same-call"}, args))
        self.assertEqual(len(calls), 1)

        mcp_receipts = []
        server = protect_mcp_server(
            {"issue_refund": lambda a: {"ok": True}},
            fx.options(onReceipt=mcp_receipts.append),
        )
        server.call_tool("issue_refund", args, rpc_id="same-call")

        self.assertTrue(openai_receipts)
        self.assertTrue(mcp_receipts)
        self.assertEqual(
            openai_receipts[0]["receipt"]["body"]["mutation_sha256"],
            mcp_receipts[0]["receipt"]["body"]["mutation_sha256"],
        )


if __name__ == "__main__":
    unittest.main()
