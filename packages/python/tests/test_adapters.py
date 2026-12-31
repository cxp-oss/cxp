"""Integration and security tests for Python CXP framework adapters."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    AuditBlastRadiusTracker,
    CxpAdapterDeniedError,
    CxpGateDeniedError,
    CxpLocalGate,
    attenuate_sub_agent_handoff,
    build_mcp_tool_call_payload,
    build_signed_mcp_tool_call,
    create_adapter_gate,
    create_claude_mcp_bridge,
    create_claude_tool_loop,
    create_delegation_grant,
    create_execution_mandate,
    create_langgraph_tool_node,
    create_mcp_gate_middleware,
    create_tool_wrapper,
    evaluate_gate,
    extract_mcp_mandate,
    generate_key_pair,
    is_denied,
    protect_claude_tool_loop,
    protect_mcp_server,
    protect_mcp_tool_handler,
    public_key_to_principal_entry,
    strip_mcp_mandate,
    verify_execution_receipt,
    verify_sub_agent_handoff,
    wrap_langgraph_tool,
    wrap_langgraph_tools,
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


def mcp_call(name, arguments, call_id="req-1"):
    return {
        "jsonrpc": "2.0",
        "id": call_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


class AdapterFixture:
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

    def local_gate(self, **overrides):
        kwargs = {
            "scope": self.scope,
            "agent_key": self.agent,
            "delegation_chain": [self.root_grant],
            "directory": self.directory,
            "gate_key": self.gate_key,
        }
        kwargs.update(overrides)
        return CxpLocalGate(**kwargs)


class McpAdapterTests(unittest.TestCase):
    def test_middleware_allows_with_verified_receipt_and_blocks_escalation(self):
        fx = AdapterFixture()
        gate = fx.local_gate()
        mw = create_mcp_gate_middleware(gate)
        signed_ok = gate.build_signed_mcp_call(
            "issue_refund", {"amount_usd": 120, "env": "staging"}, rpc_id="in-scope-1"
        )
        ok = mw.intercept(signed_ok)
        self.assertEqual(ok["action"], "forward")
        self.assertEqual(ok["result"]["decision"], "ALLOW")
        self.assertTrue(verify_execution_receipt(ok["result"]["receipt"], fx.gate_key["publicKey"])["valid"])

        cases = [
            ("issue_refund", {"amount_usd": 600, "env": "staging"}, "amount_cap_exceeded"),
            ("issue_refund", {"amount_usd": 10, "env": "prod"}, "env_not_allowed"),
            ("delete_database", {"env": "staging"}, "tool_not_allowed"),
        ]
        for tool, args, reason in cases:
            forwarded = []

            def next_handler(msg):
                forwarded.append(msg)
                return {"ok": True}

            signed = gate.build_signed_mcp_call(tool, args, rpc_id=f"deny-{reason}")
            response = mw.handle(signed, next_handler)
            self.assertEqual(len(forwarded), 0)
            self.assertEqual(response["error"]["code"], -32003)
            self.assertEqual(response["error"]["data"]["decision"], "DENY")
            self.assertEqual(response["error"]["data"]["reason"], reason)
            self.assertTrue(
                verify_execution_receipt(
                    response["error"]["data"]["receipt"], fx.gate_key["publicKey"]
                )["valid"]
            )

        passed = []
        mw.handle({"jsonrpc": "2.0", "id": "i1", "method": "initialize", "params": {}}, lambda m: passed.append(m))
        self.assertEqual(len(passed), 1)

    def test_signed_mandate_stripped_and_replay_rejected(self):
        fx = AdapterFixture()
        gate = fx.local_gate()
        mw = create_mcp_gate_middleware(gate)
        signed = gate.build_signed_mcp_call(
            "issue_refund", {"amount_usd": 50, "env": "staging"}, rpc_id="signed-1"
        )
        first = mw.intercept(signed)
        self.assertEqual(first["action"], "forward")
        self.assertNotIn("_meta", first["message"]["params"])
        second = mw.intercept(signed)
        self.assertEqual(second["action"], "deny")
        self.assertEqual(second["result"]["reason"], "mandate_replay_detected")

    def test_server_and_handler_fail_closed_before_handlers(self):
        fx = AdapterFixture()
        invocations = []

        def issue_refund(args):
            invocations.append(args)
            return {"refunded": args["amount_usd"]}

        server = protect_mcp_server(
            {"issue_refund": issue_refund}, adapter_options(fx, requireMandate=False)
        )
        denied = server.call_tool("issue_refund", {"amount_usd": 700, "env": "staging"})
        self.assertTrue(denied["isError"])
        self.assertEqual(len(invocations), 0)
        allowed = server.call_tool("issue_refund", {"amount_usd": 50, "env": "staging"})
        self.assertNotIn("isError", allowed)
        self.assertEqual(len(invocations), 1)

        def sdk_handler(request):
            return issue_refund(request["params"]["arguments"])

        handler_gate = fx.local_gate()
        handled = protect_mcp_tool_handler(sdk_handler, handler_gate)
        bad = handled(
            {"params": {"name": "issue_refund", "arguments": {"amount_usd": 900, "env": "staging"}}}
        )
        self.assertTrue(bad["isError"])
        self.assertEqual(len(invocations), 1)
        good = handled(
            handler_gate.build_signed_mcp_call(
                "issue_refund", {"amount_usd": 20, "env": "staging"}, rpc_id="mcp_tool_call"
            )
        )
        self.assertNotIn("isError", good)
        self.assertEqual(len(invocations), 2)


class ClaudeAdapterTests(unittest.TestCase):
    def test_tool_loop_blocks_escalation_and_verifies_receipt(self):
        fx = AdapterFixture()
        calls = []

        def execute(args):
            calls.append(args)
            return {"ok": True}

        responses = [
            {
                "id": "msg_1",
                "role": "assistant",
                "stop_reason": "tool_use",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_denied",
                        "name": "issue_refund",
                        "input": {"amount_usd": 900, "env": "staging"},
                    }
                ],
            },
            {
                "id": "msg_2",
                "role": "assistant",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "blocked"}],
            },
        ]

        class Messages:
            def __init__(self):
                self.requests = []
                self.turn = 0

            def create(self, **kwargs):
                self.requests.append(kwargs)
                resp = responses[min(self.turn, len(responses) - 1)]
                self.turn += 1
                return resp

        class Client:
            def __init__(self):
                self.messages = Messages()

        client = Client()
        result = create_claude_tool_loop(
            client,
            model="claude-test",
            prompt="refund 900",
            gate=fx.local_gate(),
            tools=[
                {
                    "name": "issue_refund",
                    "description": "refund",
                    "input_schema": {"type": "object"},
                    "execute": execute,
                }
            ],
        )
        self.assertEqual(len(calls), 0)
        self.assertEqual(result["final_message"]["id"], "msg_2")
        self.assertEqual(len(result["decisions"]), 1)
        self.assertEqual(result["decisions"][0]["decision"], "DENY")
        self.assertEqual(result["decisions"][0]["reason"], "amount_cap_exceeded")
        self.assertFalse(result["decisions"][0]["allowed"])
        self.assertGreaterEqual(len(client.messages.requests), 2)
        tool_result_msg = next(
            m
            for m in result["messages"]
            if m["role"] == "user"
            and isinstance(m["content"], list)
            and any(b.get("type") == "tool_result" for b in m["content"])
        )
        block = tool_result_msg["content"][0]
        self.assertTrue(block["is_error"])
        parsed = json.loads(block["content"])
        self.assertEqual(parsed["decision"], "DENY")
        self.assertTrue(
            verify_execution_receipt(parsed["receipt"], fx.gate_key["publicKey"])["valid"]
        )

    def test_tool_loop_executes_allowed_tool(self):
        fx = AdapterFixture()
        calls = []
        responses = [
            {
                "id": "msg_a",
                "role": "assistant",
                "stop_reason": "tool_use",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_ok",
                        "name": "issue_refund",
                        "input": {"amount_usd": 40, "env": "staging"},
                    }
                ],
            },
            {"id": "msg_b", "role": "assistant", "stop_reason": "end_turn", "content": [{"type": "text", "text": "done"}]},
        ]

        class Messages:
            def __init__(self):
                self.turn = 0

            def create(self, **kwargs):
                resp = responses[min(self.turn, len(responses) - 1)]
                self.turn += 1
                return resp

        class Client:
            def __init__(self):
                self.messages = Messages()

        result = create_claude_tool_loop(
            Client(),
            model="claude-test",
            prompt="refund 40",
            gate=fx.local_gate(),
            tools=[
                {
                    "name": "issue_refund",
                    "input_schema": {"type": "object"},
                    "execute": lambda args: (calls.append(args), {"refunded": 40})[1],
                }
            ],
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(result["decisions"][0]["decision"], "ALLOW")
        self.assertTrue(result["decisions"][0]["allowed"])


class LangGraphAdapterTests(unittest.TestCase):
    def test_wrap_tool_local_gate_denies_without_executing(self):
        fx = AdapterFixture()
        calls = []

        def issue_refund(args):
            calls.append(args)
            return {"refunded": args["amount_usd"]}

        wrapped = wrap_langgraph_tool(issue_refund, gate=fx.local_gate(), tool_name="issue_refund")
        with self.assertRaises(CxpGateDeniedError) as ctx:
            wrapped({"amount_usd": 900, "env": "staging"})
        self.assertEqual(ctx.exception.reason, "amount_cap_exceeded")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(len(calls), 0)
        self.assertEqual(wrapped({"amount_usd": 30, "env": "staging"}), {"refunded": 30})
        self.assertEqual(len(calls), 1)

    def test_tool_node_mixed_calls(self):
        fx = AdapterFixture()
        calls = []

        def issue_refund(args):
            calls.append(args)
            return {"refunded": args["amount_usd"]}

        node = create_langgraph_tool_node(
            {"issue_refund": issue_refund}, fx.local_gate(), tool_names=["issue_refund"]
        )
        out = node(
            {
                "messages": [
                    {"role": "user", "content": "do both"},
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {"id": "c1", "name": "issue_refund", "args": {"amount_usd": 900, "env": "staging"}},
                            {"id": "c2", "name": "issue_refund", "args": {"amount_usd": 10, "env": "staging"}},
                        ],
                    },
                ]
            }
        )
        self.assertEqual(len(out["messages"]), 2)
        self.assertEqual(out["messages"][0]["status"], "error")
        self.assertEqual(out["messages"][0]["tool_call_id"], "c1")
        denied_body = json.loads(out["messages"][0]["content"])
        self.assertEqual(denied_body["decision"], "DENY")
        self.assertTrue(
            verify_execution_receipt(denied_body["receipt"], fx.gate_key["publicKey"])["valid"]
        )
        self.assertNotIn("status", out["messages"][1])
        self.assertEqual(len(calls), 1)


class LangGraphAdapterSecurityTests(unittest.TestCase):
    def test_adapter_module_blocks_tampered_args_and_spend_cap(self) -> None:
        from cxp_gate.adapters.langgraph import (
            create_langgraph_tool_node,
            wrap_langgraph_tool,
        )

        fx = AdapterFixture(max_window_spend_usd=100)
        gate = fx.local_gate()
        calls = []

        def issue_refund(args):
            calls.append(args)
            return {"refunded": args["amount_usd"]}

        wrapped = wrap_langgraph_tool(
            issue_refund, gate=gate, tool_name="issue_refund"
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped({"amount_usd": 900, "env": "staging"})
        self.assertEqual(ctx.exception.reason, "amount_cap_exceeded")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])

        self.assertEqual(
            wrapped({"amount_usd": 60, "env": "staging"}), {"refunded": 60}
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped({"amount_usd": 60, "env": "staging"})
        self.assertEqual(ctx.exception.reason, "velocity_spend_cap_exceeded")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(len(calls), 1)

        node = create_langgraph_tool_node(
            {"issue_refund": issue_refund}, gate, tool_names=["issue_refund"]
        )
        out = node(
            {
                "messages": [
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {
                                "id": "tampered",
                                "name": "issue_refund",
                                "args": {"amount_usd": 400, "env": "staging"},
                            }
                        ],
                    }
                ]
            }
        )
        self.assertEqual(out["messages"][0]["status"], "error")
        denied_body = json.loads(out["messages"][0]["content"])
        self.assertEqual(denied_body["decision"], "DENY")
        self.assertTrue(
            verify_execution_receipt(denied_body["receipt"], fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(len(calls), 1)

    def test_langgraph_shared_gate_binds_args_and_rejects_replay(self) -> None:
        from cxp_gate.adapters.langgraph import wrap_langgraph_tool

        fx = AdapterFixture()
        gate = fx.local_gate()
        calls = []

        def issue_refund(args):
            calls.append(args)
            return {"refunded": args["amount_usd"]}

        wrap_langgraph_tool(issue_refund, gate=gate, tool_name="issue_refund")
        signed = gate.build_signed_mcp_call(
            "issue_refund", {"amount_usd": 10, "env": "staging"}, rpc_id="lg-bound-1"
        )
        mandate = extract_mcp_mandate(signed)
        self.assertIsNotNone(mandate)

        tampered = json.loads(json.dumps(signed))
        tampered["params"]["arguments"]["amount_usd"] = 900
        tampered_result = gate.evaluate_payload(tampered, mandate)
        self.assertTrue(is_denied(tampered_result))
        self.assertEqual(tampered_result["reason"], "payload_hash_mismatch")
        self.assertTrue(
            verify_execution_receipt(
                tampered_result["receipt"], fx.gate_key["publicKey"]
            )["valid"]
        )
        self.assertEqual(calls, [])

        good = gate.evaluate_payload(json.loads(json.dumps(signed)), mandate)
        self.assertFalse(is_denied(good))
        replay = gate.evaluate_payload(json.loads(json.dumps(signed)), mandate)
        self.assertTrue(is_denied(replay))
        self.assertEqual(replay["reason"], "mandate_replay_detected")
        self.assertTrue(
            verify_execution_receipt(
                replay["receipt"], fx.gate_key["publicKey"]
            )["valid"]
        )


class HandoffAdapterTests(unittest.TestCase):
    def test_handoff_attenuation_and_widening_rejection(self):
        fx = AdapterFixture()
        child_scope = base_scope(
            allowed_tools=["issue_refund"],
            max_amount_usd=100,
            max_window_spend_usd=200,
            max_calls_per_window=2,
        )
        handoff = attenuate_sub_agent_handoff(
            fx.agent, [fx.root_grant], fx.child["publicKey"]["kid"], child_scope
        )
        self.assertEqual(len(handoff["chain"]), 2)
        self.assertEqual(handoff["child_grant"]["body"]["scope"]["max_amount_usd"], 100)
        self.assertTrue(verify_sub_agent_handoff([fx.root_grant], handoff["chain"], fx.directory)["valid"])

        with self.assertRaises(ValueError) as ctx:
            attenuate_sub_agent_handoff(
                fx.agent,
                [fx.root_grant],
                fx.child["publicKey"]["kid"],
                base_scope(allowed_tools=["issue_refund", "delete_database"]),
            )
        self.assertIn("delegation_widening_violation", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            attenuate_sub_agent_handoff(
                fx.agent,
                [fx.root_grant],
                fx.child["publicKey"]["kid"],
                child_scope,
                expires_at="2030-01-01T00:00:00Z",
            )
        self.assertIn("delegation_widening_violation", str(ctx.exception))

        allowed_call = mcp_call("issue_refund", {"amount_usd": 50, "env": "staging"})
        allowed_mandate = create_execution_mandate(
            fx.child["privateKey"], allowed_call, handoff["chain"]
        )
        allowed = evaluate_gate(
            allowed_call,
            allowed_mandate,
            fx.directory,
            fx.gate_key["privateKey"],
        )
        self.assertEqual(allowed["decision"], "ALLOW")
        self.assertTrue(
            verify_execution_receipt(allowed["receipt"], fx.gate_key["publicKey"])["valid"]
        )

        over_call = mcp_call("issue_refund", {"amount_usd": 150, "env": "staging"})
        over_mandate = create_execution_mandate(fx.child["privateKey"], over_call, handoff["chain"])
        denied = evaluate_gate(over_call, over_mandate, fx.directory, fx.gate_key["privateKey"])
        self.assertEqual(denied["decision"], "DENY")
        self.assertEqual(denied["reason"], "amount_cap_exceeded")

        from cxp_gate import attenuate_delegation

        forged = attenuate_delegation(
            fx.agent["privateKey"],
            [fx.root_grant],
            fx.child["publicKey"]["kid"],
            base_scope(allowed_tools=["delete_database"]),
            unsafe_allow_widening_for_test=True,
        )
        verified = verify_sub_agent_handoff([fx.root_grant], forged, fx.directory)
        self.assertFalse(verified["valid"])
        self.assertIn("delegation_widening_violation", verified.get("error", ""))


if __name__ == "__main__":
    unittest.main()


class AdapterSecurityRegressionTests(unittest.TestCase):
    def test_middleware_rejects_unsigned_batch_and_invalid_jsonrpc(self):
        fx = AdapterFixture()
        gate = fx.local_gate()
        mw = create_mcp_gate_middleware(gate)
        forwarded = []

        def next_handler(msg):
            forwarded.append(msg)
            return {"ok": True}

        unsigned = mw.handle(
            mcp_call("issue_refund", {"amount_usd": 10, "env": "staging"}), next_handler
        )
        self.assertEqual(len(forwarded), 0)
        self.assertEqual(unsigned["error"]["code"], -32003)
        self.assertEqual(unsigned["error"]["data"]["decision"], "DENY")
        self.assertEqual(unsigned["error"]["data"]["reason"], "missing_cxp_mandate")
        self.assertTrue(
            verify_execution_receipt(unsigned["error"]["data"]["receipt"], fx.gate_key["publicKey"])[
                "valid"
            ]
        )

        batch = mw.handle(
            [mcp_call("issue_refund", {"amount_usd": 10, "env": "staging"})], next_handler
        )
        self.assertEqual(batch["error"]["data"]["decision"], "DENY")
        self.assertEqual(batch["error"]["data"]["reason"], "jsonrpc_batch_not_supported")
        self.assertTrue(
            verify_execution_receipt(batch["error"]["data"]["receipt"], fx.gate_key["publicKey"])[
                "valid"
            ]
        )

        for invalid in ("not-an-object", None, 42):
            response = mw.handle(invalid, next_handler)
            self.assertEqual(response["error"]["code"], -32003)
            self.assertEqual(response["error"]["data"]["decision"], "DENY")
            self.assertEqual(response["error"]["data"]["reason"], "invalid_jsonrpc")
            self.assertTrue(
                verify_execution_receipt(
                    response["error"]["data"]["receipt"], fx.gate_key["publicKey"]
                )["valid"]
            )
        self.assertEqual(len(forwarded), 0)

        audit_mw = create_mcp_gate_middleware(fx.local_gate(mode="audit"))
        audited = audit_mw.intercept(
            mcp_call("issue_refund", {"amount_usd": 10, "env": "staging"})
        )
        self.assertEqual(audited["action"], "forward")
        self.assertEqual(audited["result"]["decision"], "AUDIT_ONLY")
        self.assertIn("audit_would_block:missing_cxp_mandate", audited["result"]["reason"])
        self.assertTrue(
            verify_execution_receipt(
                audited["result"]["receipt"], fx.gate_key["publicKey"]
            )["valid"]
        )

    def test_protect_handler_rejects_unsigned_and_checks_signed_cap(self):
        fx = AdapterFixture()
        runs = []
        seen_meta = []

        def sdk_handler(request):
            runs.append(request)
            seen_meta.append((request.get("params") or {}).get("_meta"))
            return {"content": [{"type": "text", "text": "ok"}]}

        gate = fx.local_gate()
        handled = protect_mcp_tool_handler(sdk_handler, gate)
        unsigned = handled(
            {"params": {"name": "issue_refund", "arguments": {"amount_usd": 10, "env": "staging"}}}
        )
        self.assertTrue(unsigned["isError"])
        self.assertEqual(len(runs), 0)
        self.assertEqual(unsigned["structuredContent"]["reason"], "missing_cxp_mandate")
        self.assertIn("receipt_sha256", unsigned["structuredContent"])
        self.assertNotIn("receiptSha256", unsigned["structuredContent"])
        self.assertTrue(
            verify_execution_receipt(
                unsigned["structuredContent"]["receipt"], fx.gate_key["publicKey"]
            )["valid"]
        )

        over = handled(
            gate.build_signed_mcp_call(
                "issue_refund",
                {"amount_usd": 900, "env": "staging"},
                rpc_id="mcp_tool_call",
            )
        )
        self.assertTrue(over["isError"])
        self.assertEqual(over["structuredContent"]["reason"], "amount_cap_exceeded")
        self.assertEqual(len(runs), 0)

        good = handled(
            gate.build_signed_mcp_call(
                "issue_refund",
                {"amount_usd": 20, "env": "staging"},
                rpc_id="mcp_tool_call",
            )
        )
        self.assertNotIn("isError", good)
        self.assertEqual(len(runs), 1)
        self.assertIsNone(seen_meta[0])

    def test_protect_server_shares_one_gate_with_middleware(self):
        fx = AdapterFixture(max_calls_per_window=1)
        gate = fx.local_gate(require_mandate=False)
        runs = []

        def issue_refund(args):
            runs.append(args)
            return {"refunded": args["amount_usd"]}

        server = protect_mcp_server({"issue_refund": issue_refund}, gate)
        first_signed = gate.build_signed_mcp_call(
            "issue_refund", {"amount_usd": 10, "env": "staging"}, rpc_id="shared-call-1"
        )
        first = server.call_tool(
            "issue_refund",
            {"amount_usd": 10, "env": "staging"},
            mandate=extract_mcp_mandate(first_signed),
            rpc_id="shared-call-1",
        )
        self.assertNotIn("isError", first)
        self.assertEqual(len(runs), 1)
        signed = gate.build_signed_mcp_call(
            "issue_refund", {"amount_usd": 10, "env": "staging"}, rpc_id="shared-gate"
        )
        forwarded = []
        second = server.middleware.handle(signed, lambda msg: forwarded.append(msg) or {"ok": True})
        self.assertEqual(len(forwarded), 0)
        self.assertEqual(second["error"]["code"], -32003)
        self.assertEqual(second["error"]["data"]["reason"], "velocity_call_cap_exceeded")
        self.assertEqual(len(runs), 1)

    def test_handoff_verification_requires_directory_and_detects_tampering(self):
        fx = AdapterFixture()
        child_scope = base_scope(
            allowed_tools=["issue_refund"],
            max_amount_usd=100,
            max_window_spend_usd=200,
            max_calls_per_window=2,
        )
        handoff = attenuate_sub_agent_handoff(
            fx.agent, [fx.root_grant], fx.child["publicKey"]["kid"], child_scope
        )
        missing_dir = verify_sub_agent_handoff([fx.root_grant], handoff["chain"])
        self.assertFalse(missing_dir["valid"])
        self.assertEqual(missing_dir["error"], "missing_principal_directory")

        prefix_tampered = json.loads(json.dumps(handoff["chain"]))
        prefix_tampered[0]["body"]["scope"]["max_amount_usd"] = 999
        prefix_check = verify_sub_agent_handoff([fx.root_grant], prefix_tampered, fx.directory)
        self.assertFalse(prefix_check["valid"])
        self.assertEqual(prefix_check["error"], "handoff_chain_prefix_mismatch")

        hop_tampered = json.loads(json.dumps(handoff["chain"]))
        hop_tampered[1]["body"]["scope"]["max_amount_usd"] = 50
        hop_check = verify_sub_agent_handoff([fx.root_grant], hop_tampered, fx.directory)
        self.assertFalse(hop_check["valid"])
        self.assertRegex(
            hop_check.get("error", ""),
            r"delegation_widening_violation|invalid_delegation_signature",
        )

        sig_tampered = json.loads(json.dumps(handoff["chain"]))
        sig = sig_tampered[1]["sigs"]["ecdsa-p256"]
        sig_tampered[1]["sigs"]["ecdsa-p256"] = sig[:-2] + ("AB" if sig.endswith("AA") else "AA")
        sig_check = verify_sub_agent_handoff([fx.root_grant], sig_tampered, fx.directory)
        self.assertFalse(sig_check["valid"])
        self.assertIn("invalid_delegation_signature", sig_check.get("error", ""))

        no_extend = verify_sub_agent_handoff([fx.root_grant], [fx.root_grant], fx.directory)
        self.assertFalse(no_extend["valid"])
        self.assertEqual(no_extend["error"], "handoff_did_not_extend_chain")


def adapter_options(fx, **extra):
    options = {
        "agentPrivateKey": fx.agent["privateKey"],
        "delegationChain": [fx.root_grant],
        "directory": fx.directory,
        "gatePrivateKey": fx.gate_key["privateKey"],
        "defaultScope": fx.scope,
    }
    options.update(extra)
    return options


class AdapterParityTests(unittest.TestCase):
    def test_create_adapter_gate_helpers_and_denial_error(self):
        fx = AdapterFixture()
        ctx = create_adapter_gate(adapter_options(fx))
        self.assertTrue(ctx.directory["keys"])
        signed = build_signed_mcp_tool_call(
            ctx,
            "issue_refund",
            {"amount_usd": 25, "env": "staging"},
            rpc_id="helper-1",
        )
        self.assertEqual(signed["payload"]["id"], "helper-1")
        self.assertEqual(extract_mcp_mandate(signed["payload"]), signed["mandate"])
        clean = strip_mcp_mandate(signed["payload"])
        self.assertIsNone(extract_mcp_mandate(clean))
        plain = build_mcp_tool_call_payload(
            "issue_refund", {"amount_usd": 25, "env": "staging"}, rpc_id="plain-1"
        )
        self.assertEqual(plain["method"], "tools/call")
        result = ctx.evaluate_payload(signed["payload"])
        self.assertFalse(is_denied(result))
        denied = ctx.evaluate_tool("issue_refund", {"amount_usd": 900, "env": "staging"})
        self.assertTrue(is_denied(denied))
        err = CxpAdapterDeniedError(denied)
        self.assertEqual(err.reason, "amount_cap_exceeded")
        self.assertIn(" — ", str(err))
        self.assertIn("max_amount_usd", str(err))
        self.assertEqual(err.decision, "DENY")
        self.assertEqual(err.receipt_sha256, denied["receiptSha256"])
        self.assertEqual(err.receiptSha256, denied["receiptSha256"])
        self.assertTrue(
            verify_execution_receipt(err.receipt, fx.gate_key["publicKey"])["valid"]
        )

    def test_middleware_options_require_mandate_audit_and_shared_receipts(self):
        fx = AdapterFixture()
        strict = create_mcp_gate_middleware(adapter_options(fx))
        unsigned = strict.intercept(
            mcp_call("issue_refund", {"amount_usd": 10, "env": "staging"})
        )
        self.assertEqual(unsigned["action"], "deny")
        self.assertEqual(unsigned["result"]["reason"], "missing_cxp_mandate")

        auto = create_mcp_gate_middleware(
            adapter_options(fx, requireMandate=False)
        )
        forwarded = []
        allowed = auto.handle(
            mcp_call("issue_refund", {"amount_usd": 10, "env": "staging"}),
            lambda msg: forwarded.append(msg) or {"ok": True},
        )
        self.assertEqual(len(forwarded), 1)
        self.assertEqual(allowed, {"ok": True})

        receipts = []
        tracker = AuditBlastRadiusTracker()
        tracked_gate = create_adapter_gate(
            adapter_options(
                fx,
                onReceipt=receipts.append,
                blastRadiusTracker=tracker,
            )
        )
        tracked_gate.evaluate_tool("issue_refund", {"amount_usd": 20, "env": "staging"})
        tracked_gate.evaluate_tool("issue_refund", {"amount_usd": 900, "env": "staging"})
        self.assertEqual(len(receipts), 2)
        report = tracker.report()
        self.assertEqual(report["totalToolCalls"], 2)
        self.assertEqual(report["wouldBlockCalls"], 1)

        audit = create_mcp_gate_middleware(adapter_options(fx, mode="audit"))
        audited = audit.intercept(
            mcp_call("issue_refund", {"amount_usd": 10, "env": "staging"})
        )
        self.assertEqual(audited["action"], "forward")
        self.assertEqual(audited["result"]["decision"], "AUDIT_ONLY")

    def test_live_directory_kill_switch_and_lockdown(self):
        fx = AdapterFixture()
        live = {"directory": json.loads(json.dumps(fx.directory))}
        gate = create_adapter_gate(
            {
                **adapter_options(fx),
                "directory": None,
                "getDirectory": lambda: live["directory"],
            }
        )
        ok = gate.evaluate_tool("issue_refund", {"amount_usd": 20, "env": "staging"})
        self.assertFalse(is_denied(ok))
        live["directory"]["circuit_breakers"] = [
            {"scope_type": "tool", "target": "issue_refund", "active": True}
        ]
        tripped = gate.evaluate_tool(
            "issue_refund", {"amount_usd": 20, "env": "staging"}
        )
        self.assertTrue(is_denied(tripped))
        self.assertIn("circuit_breaker_tripped", tripped["reason"])

        locked = fx.local_gate(mode="lockdown")
        signed = locked.build_signed_mcp_call(
            "issue_refund", {"amount_usd": 20, "env": "staging"}, rpc_id="lock-1"
        )
        denied = locked.evaluate_payload(signed)
        self.assertTrue(is_denied(denied))
        self.assertEqual(denied["reason"], "lockdown_mode")

    def test_handler_options_can_auto_mint_and_server_accepts_options(self):
        fx = AdapterFixture()
        runs = []

        def handler(request):
            runs.append(request["params"]["name"])
            return {"content": [{"type": "text", "text": "ok"}]}

        protected = protect_mcp_tool_handler(
            handler, adapter_options(fx, requireMandate=False)
        )
        allowed = protected(
            {"params": {"name": "issue_refund", "arguments": {"amount_usd": 10, "env": "staging"}}}
        )
        self.assertNotIn("isError", allowed)
        self.assertEqual(runs, ["issue_refund"])

        server = protect_mcp_server(
            {"issue_refund": lambda args: {"refunded": args["amount_usd"]}},
            adapter_options(fx, requireMandate=False),
        )
        result = server.call_tool("issue_refund", {"amount_usd": 15, "env": "staging"})
        self.assertNotIn("isError", result)


class ClaudeMcpBridgeParityTests(unittest.TestCase):
    def _setup(self):
        fx = AdapterFixture()
        server_runs = []
        receipts = []
        server_mw = create_mcp_gate_middleware(
            adapter_options(fx, onReceipt=receipts.append)
        )
        handlers = {
            "issue_refund": lambda args: (
                server_runs.append(args),
                {"refunded": args["amount_usd"]},
            )[1],
            "lookup_order": lambda args: {"order": args.get("order_id")},
        }

        class Transport:
            def request(self, message):
                def next_handler(msg):
                    params = msg.get("params") or {}
                    if msg.get("method") == "tools/list":
                        return {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "result": {
                                "tools": [
                                    {
                                        "name": name,
                                        "description": f"{name} tool",
                                        "inputSchema": {"type": "object"},
                                    }
                                    for name in handlers
                                ]
                            },
                        }
                    fn = handlers.get(params.get("name"))
                    if fn is None:
                        return {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {"code": -32601, "message": "unknown_tool"},
                        }
                    return {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "result": {
                            "content": [
                                {"type": "text", "text": json.dumps(fn(params.get("arguments") or {}))}
                            ]
                        },
                    }
                return server_mw.handle(message, next_handler)
        return fx, Transport(), server_runs, receipts

    def test_bridge_list_call_and_denial(self):
        fx, transport, runs, receipts = self._setup()
        bridge = create_claude_mcp_bridge({**adapter_options(fx), "client": transport})
        discovered = bridge.list_tools()
        self.assertEqual([d["name"] for d in discovered], ["issue_refund", "lookup_order"])
        bindings = bridge.claude_tools()
        self.assertEqual(len(bindings), 2)
        allowed = bridge.call_tool("issue_refund", {"amount_usd": 25, "env": "staging"})
        self.assertIn("25", json.dumps(allowed))
        self.assertEqual(len(runs), 1)
        self.assertTrue(
            verify_execution_receipt(receipts[-1]["receipt"], fx.gate_key["publicKey"])["valid"]
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            bridge.call_tool("issue_refund", {"amount_usd": 900, "env": "staging"})
        self.assertEqual(ctx.exception.reason, "amount_cap_exceeded")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(len(runs), 1)

    def test_bridge_tools_in_claude_loop_and_protect_alias(self):
        fx, transport, runs, _ = self._setup()
        bridge = create_claude_mcp_bridge({**adapter_options(fx), "client": transport})
        loop_tools = bridge.claude_tools()
        responses = [
            {
                "id": "cm1",
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_ok",
                        "name": "issue_refund",
                        "input": {"amount_usd": 30, "env": "staging"},
                    },
                    {
                        "type": "tool_use",
                        "id": "toolu_bad",
                        "name": "issue_refund",
                        "input": {"amount_usd": 900, "env": "staging"},
                    },
                ],
            },
            {"id": "cm2", "role": "assistant", "content": [{"type": "text", "text": "done"}]},
        ]
        turn = {"n": 0}

        class Messages:
            def create(self, **kwargs):
                resp = responses[min(turn["n"], 1)]
                turn["n"] += 1
                return resp

        class Client:
            messages = Messages()

        result = protect_claude_tool_loop(
            {
                **adapter_options(fx),
                "client": Client(),
                "model": "claude-test",
                "prompt": "refund",
                "tools": loop_tools,
            }
        )
        self.assertEqual(result["finalMessage"]["id"], "cm2")
        self.assertEqual(result["final_message"]["id"], "cm2")
        decisions = {d["toolUseId"]: d for d in result["decisions"]}
        self.assertTrue(decisions["toolu_ok"]["allowed"])
        self.assertEqual(decisions["toolu_bad"]["reason"], "amount_cap_exceeded")
        self.assertEqual(len(runs), 1)


class LangGraphParityTests(unittest.TestCase):
    def test_wrap_tools_share_velocity_state_and_preserve_names(self):
        fx = AdapterFixture(max_calls_per_window=1)
        runs = []

        def function_name_must_not_win(args):
            runs.append(("refund", args))
            return {"refunded": args["amount_usd"]}

        wrapped = wrap_langgraph_tools(
            {
                "issue_refund": function_name_must_not_win,
                "lookup_order": lambda args: (
                    runs.append(("lookup", args)),
                    {"ok": True},
                )[1],
            },
            adapter_options(fx),
        )
        self.assertEqual(wrapped["issue_refund"].__name__, "issue_refund")
        self.assertEqual(wrapped["lookup_order"].__name__, "lookup_order")
        self.assertEqual(
            wrapped["issue_refund"]({"amount_usd": 10, "env": "staging"}),
            {"refunded": 10},
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped["lookup_order"]({"order_id": "ord_1", "env": "staging"})
        self.assertEqual(ctx.exception.reason, "velocity_call_cap_exceeded")
        self.assertEqual(len(runs), 1)

        def issue_refund(args):
            return {"refunded": args["amount_usd"]}

        arr = wrap_langgraph_tools([issue_refund], adapter_options(AdapterFixture()))
        self.assertEqual(arr[0].__name__, "issue_refund")
        self.assertEqual(arr[0]({"amount_usd": 5, "env": "staging"}), {"refunded": 5})

    def test_individually_wrapped_tools_share_existing_gate(self):
        fx = AdapterFixture(max_calls_per_window=1)
        gate = create_adapter_gate(adapter_options(fx))

        def issue_refund(args):
            return {"refunded": args["amount_usd"]}

        def lookup_order(args):
            return {"order": args["order_id"]}

        refund = wrap_langgraph_tool(
            issue_refund,
            tool_name="issue_refund",
            existing_gate=gate,
        )
        lookup = wrap_langgraph_tool(
            lookup_order,
            tool_name="lookup_order",
            existing_gate=gate,
        )
        self.assertEqual(
            refund({"amount_usd": 10, "env": "staging"}), {"refunded": 10}
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            lookup({"order_id": "ord_1", "env": "staging"})
        self.assertEqual(ctx.exception.reason, "velocity_call_cap_exceeded")

    def test_wrap_tool_langchain_object_and_tool_node_options(self):
        fx = AdapterFixture()
        calls = []

        class Tool:
            name = "issue_refund"
            description = "refund"

            def invoke(self, input):
                calls.append(input)
                return {"refunded": input["amount_usd"]}

        wrapped = wrap_langgraph_tool(Tool(), adapter_options(fx))
        self.assertEqual(wrapped.name, "issue_refund")
        with self.assertRaises(CxpAdapterDeniedError):
            wrapped.invoke({"amount_usd": 900, "env": "staging"})
        self.assertEqual(len(calls), 0)
        self.assertEqual(
            wrapped.invoke({"amount_usd": 30, "env": "staging"}),
            {"refunded": 30},
        )
        self.assertEqual(len(calls), 1)

        node = create_langgraph_tool_node(
            [Tool()],
            {**adapter_options(fx), "toolNames": ["issue_refund"]},
        )
        out = node.invoke(
            {
                "messages": [
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {"id": "c1", "name": "issue_refund", "args": {"amount_usd": 20, "env": "staging"}},
                            {"id": "c2", "name": "issue_refund", "args": {"amount_usd": 900, "env": "staging"}},
                        ],
                    }
                ]
            }
        )
        self.assertEqual(out["messages"][0]["content"], json.dumps({"refunded": 20}))
        self.assertEqual(out["messages"][1]["status"], "error")

    def test_handoff_accepts_ts_style_input_mapping(self):
        fx = AdapterFixture()
        child_scope = base_scope(
            allowed_tools=["issue_refund"],
            max_amount_usd=100,
            max_window_spend_usd=200,
            max_calls_per_window=2,
        )
        handoff = attenuate_sub_agent_handoff(
            {
                "parentPrivateKey": fx.agent["privateKey"],
                "parentChain": [fx.root_grant],
                "childKid": fx.child["publicKey"]["kid"],
                "childScope": child_scope,
            }
        )
        self.assertEqual(handoff["childGrant"]["body"]["scope"]["max_amount_usd"], 100)
        self.assertIs(handoff["childGrant"], handoff["child_grant"])
        self.assertIs(handoff["parentGrant"], handoff["parent_grant"])
        self.assertTrue(
            verify_sub_agent_handoff([fx.root_grant], handoff["chain"], fx.directory)["valid"]
        )
        with self.assertRaises(ValueError) as ctx:
            attenuate_sub_agent_handoff(
                {
                    "parentPrivateKey": fx.agent["privateKey"],
                    "parentChain": [fx.root_grant],
                    "childKid": fx.child["publicKey"]["kid"],
                    "childScope": base_scope(allowed_tools=["issue_refund", "delete_database"]),
                }
            )
        self.assertIn("delegation_widening_violation", str(ctx.exception))


class AdapterAdversarialRegressionTests(unittest.TestCase):
    def test_langgraph_preserves_original_positional_and_kwargs(self) -> None:
        fx = AdapterFixture()
        seen = []

        def issue_refund(args, *, note=None):
            seen.append((args, note))
            return {"refunded": args["amount_usd"], "note": note}

        wrapped = wrap_langgraph_tool(
            issue_refund, gate=fx.local_gate(), tool_name="issue_refund"
        )
        out = wrapped({"amount_usd": 12, "env": "staging"}, note="n1")
        self.assertEqual(out, {"refunded": 12, "note": "n1"})
        self.assertEqual(seen[0][1], "n1")

        fx2 = AdapterFixture(allowed_envs=["staging", "default"])
        positional_seen = []

        def positional(amount, env):
            positional_seen.append((amount, env))
            return {"amount": amount, "env": env}

        wrapped_pos = wrap_langgraph_tool(
            positional, gate=fx2.local_gate(), tool_name="issue_refund"
        )
        result = wrapped_pos(10, "staging")
        self.assertEqual(result, {"amount": 10, "env": "staging"})
        self.assertEqual(positional_seen, [(10, "staging")])

    def test_protected_mcp_server_requires_mandate_by_default(self) -> None:
        fx = AdapterFixture()
        runs = []
        gate = fx.local_gate()

        def issue_refund(args):
            runs.append(args)
            return {"refunded": args["amount_usd"]}

        server = protect_mcp_server({"issue_refund": issue_refund}, gate)
        denied = server.call_tool(
            "issue_refund", {"amount_usd": 15, "env": "staging"}
        )
        self.assertTrue(denied.get("isError"))
        self.assertEqual(denied["structuredContent"]["reason"], "missing_cxp_mandate")
        self.assertEqual(runs, [])

        signed = gate.build_signed_mcp_call(
            "issue_refund",
            {"amount_usd": 15, "env": "staging"},
            rpc_id="protected-1",
        )
        allowed = server.call_tool(
            "issue_refund",
            {"amount_usd": 15, "env": "staging"},
            mandate=extract_mcp_mandate(signed),
            rpc_id="protected-1",
        )
        self.assertNotIn("isError", allowed)
        self.assertEqual(runs, [{"amount_usd": 15, "env": "staging"}])

    def test_tool_wrapper_extractor_error_fails_closed(self) -> None:
        fx = AdapterFixture()

        def broken_extract(args, kwargs):
            raise ValueError("malformed tool input")

        wrapper = create_tool_wrapper(
            "issue_refund",
            adapter_options(fx),
            extract=broken_extract,
        )
        denied = wrapper.evaluate({"bad": True})
        self.assertFalse(denied["allowed"])
        self.assertEqual(denied["decision"], "DENY")
        self.assertEqual(denied["reason"], "adapter_extract_failed")
        self.assertTrue(denied.get("receipt"))
        self.assertTrue(denied.get("receiptSha256"))
        self.assertEqual(wrapper.intercept({"bad": True}), "deny")
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapper.enforce({"bad": True})
        self.assertEqual(ctx.exception.reason, "adapter_extract_failed")

    def test_adapter_option_typo_rejected(self) -> None:
        fx = AdapterFixture()
        with self.assertRaisesRegex(ValueError, "Unknown CXP adapter gate option"):
            create_adapter_gate({**adapter_options(fx), "upstreamUrl": "http://127.0.0.1"})
        with self.assertRaisesRegex(ValueError, "Unknown CXP adapter gate option"):
            wrap_langgraph_tool(
                {"name": "issue_refund", "func": lambda args: args},
                {"defaultScope": fx.scope, "typoOption": True},
            )

    def test_middleware_lockdown_blocks_non_tools_call_passthrough(self) -> None:
        fx = AdapterFixture()
        mw = create_mcp_gate_middleware(fx.local_gate(mode="lockdown"))
        forwarded = []

        def next_handler(msg):
            forwarded.append(msg)
            return {"ok": True}

        for frame in (
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "x"}},
        ):
            out = mw.handle(frame, next_handler)
            self.assertEqual(out["error"]["code"], -32003)
            self.assertEqual(out["error"]["data"]["reason"], "lockdown_mode")
        self.assertEqual(forwarded, [])
