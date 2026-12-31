"""Tests for the ergonomic guard facade and CrewAI tool hooks."""

from __future__ import annotations

import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    bind,
    export_merkle_batch,
    protect_crewai_agent,
    protect_mcp_server,
    verify_execution_receipt,
    verify_sub_agent_handoff,
    verify_tree_head,
)
from cxp_gate.adapters import crewai  # noqa: E402
from cxp_gate.guard import GuardConfigurationError, resolve_stores  # noqa: E402


class GuardTests(unittest.TestCase):
    def test_canonical_refund_and_sql_failure_demo(self) -> None:
        calls = []

        def issue_refund(args):
            calls.append(args)
            return {"refunded": args.get("order_id")}

        def run_sql(args):
            calls.append(args)
            return {"rows": [{"ok": 1}]}

        server = protect_mcp_server(
            {"issue_refund": issue_refund, "run_sql": run_sql},
            store="memory",
            pq_mode="compliance",
            budget_usd=50,
            tools={
                "issue_refund": {"maxAmountUsd": 50},
                "run_sql": {"allowSql": "read"},
            },
        )
        deny = server.call_tool(
            "issue_refund",
            {"order_id": "ord_1", "amount_usd": 5000, "env": "default"},
        )
        self.assertTrue(deny["isError"])
        self.assertEqual(deny["decision"], "DENY")
        self.assertEqual(deny["reason"], "amount_cap_exceeded")
        self.assertTrue(
            verify_execution_receipt(deny["receipt"], server.gate_public_key)["valid"]
        )
        self.assertEqual(calls, [])

        sql_deny = server.tools["run_sql"]({"sql": "DROP TABLE users", "env": "default"})
        self.assertTrue(sql_deny["isError"])
        self.assertEqual(sql_deny["decision"], "DENY")
        self.assertTrue(str(sql_deny["reason"]).startswith("policy_predicate_failed:sql:"))
        self.assertTrue(
            verify_execution_receipt(sql_deny["receipt"], server.gate_public_key)["valid"]
        )

        allowed = server.call_tool(
            "run_sql", {"sql": "SELECT 1", "env": "default"}
        )
        self.assertFalse(allowed.get("isError", False))
        self.assertEqual(allowed["decision"], "ALLOW")
        self.assertTrue(
            verify_execution_receipt(allowed["receipt"], server.gate_public_key)["valid"]
        )
        self.assertEqual(len(calls), 1)
        server.close()

    def test_per_tool_budget_roles_and_require_mandate(self) -> None:
        server = protect_mcp_server(
            {"pay": lambda args: {"paid": True}},
            budget_usd=100,
            tools={"pay": {"maxAmountUsd": 25, "roles": ["admin"]}},
            require_mandate=True,
        )
        missing = server.call_tool("pay", {"amount_usd": 10, "role": "admin"})
        self.assertTrue(missing["isError"])
        self.assertEqual(missing["decision"], "DENY")
        # Even without require_mandate the role predicate denies non-admin.
        open_server = protect_mcp_server(
            {"pay": lambda args: {"paid": True}},
            budget_usd=100,
            tools={"pay": {"maxAmountUsd": 25, "roles": ["admin"]}},
        )
        bad_role = open_server.call_tool("pay", {"amount_usd": 10, "role": "guest"})
        self.assertTrue(bad_role["isError"])
        self.assertTrue(
            str(bad_role["reason"]).startswith("policy_predicate_failed:role:")
        )
        ok_role = open_server.call_tool("pay", {"amount_usd": 10, "role": "admin"})
        self.assertEqual(ok_role["decision"], "ALLOW")
        too_much = open_server.call_tool("pay", {"amount_usd": 25.01, "role": "admin"})
        self.assertTrue(too_much["isError"])
        open_server.close()
        server.close()

    def test_store_and_pq_configuration_fail_closed(self) -> None:
        with self.assertRaises(GuardConfigurationError):
            resolve_stores("mysql://example.invalid/db")
        with self.assertRaises(GuardConfigurationError):
            resolve_stores(123)
        with self.assertRaises(GuardConfigurationError):
            resolve_stores("redis://127.0.0.1:1/0")
        with self.assertRaises(GuardConfigurationError):
            protect_mcp_server({"t": lambda a: a}, pq_mode="classical")
        with self.assertRaises(GuardConfigurationError):
            protect_mcp_server({"t": lambda a: a}, window_seconds=0)
        with self.assertRaises(GuardConfigurationError):
            protect_mcp_server({"t": lambda a: a}, budget_usd=float("nan"))
        with self.assertRaises(GuardConfigurationError):
            protect_mcp_server({"t": lambda a: a}, pq_mode="bogus")
        with self.assertRaises(GuardConfigurationError):
            protect_mcp_server({"t": lambda a: a}, tools={"t": {"allowSql": "bogus"}})
        with self.assertRaises(GuardConfigurationError):
            protect_mcp_server({"t": lambda a: a}, tools={"t": {"roles": "admin"}})

    def test_cnsa20_velocity_spend_and_sql_write(self) -> None:
        server = protect_mcp_server(
            {"pay": lambda args: {"paid": args["amount_usd"]}},
            store="memory",
            pq_mode="cnsa20",
            budget_usd=50,
            window_seconds=60,
            tools={"pay": {"maxAmountUsd": 40}},
        )
        first = server.call_tool(
            "pay", {"amount_usd": 30, "env": "default"}
        )
        self.assertEqual(first["decision"], "ALLOW")
        second = server.call_tool(
            "pay", {"amount_usd": 30, "env": "default"}
        )
        self.assertEqual(second["decision"], "DENY")
        self.assertEqual(second["reason"], "velocity_spend_cap_exceeded")
        self.assertTrue(
            verify_execution_receipt(second["receipt"], server.gate_public_key)["valid"]
        )
        server.close()

        writer = protect_mcp_server(
            {"db": lambda args: {"ok": True}},
            store="memory",
            tools={"db": {"allowSql": "write"}},
        )
        try:
            update = writer.call_tool(
                "db", {"sql": "UPDATE users SET name='a'", "env": "default"}
            )
            self.assertEqual(update["decision"], "ALLOW")
            ddl = writer.call_tool(
                "db", {"sql": "DROP TABLE users", "env": "default"}
            )
            self.assertEqual(ddl["decision"], "DENY")
            self.assertTrue(str(ddl["reason"]).startswith("policy_predicate_failed:sql:"))
        finally:
            writer.close()


class EnterpriseGuardDxTests(unittest.TestCase):
    def test_export_merkle_batch_and_backend_diagnostic(self) -> None:
        server = protect_mcp_server(
            {"pay": lambda args: {"paid": args["amount_usd"]}},
            budget_usd=50,
            tools={"pay": {"maxAmountUsd": 25}},
        )
        try:
            server.call_tool("pay", {"amount_usd": 10, "env": "default"})
            server.call_tool("pay", {"amount_usd": 5000, "env": "default"})
            batch = server.export_merkle_batch(ledger_id="test-ledger")
            self.assertEqual(batch["receiptCount"], 2)
            self.assertEqual(batch["tree"]["treeSize"], 2)
            verified = verify_tree_head(batch["sth"], server.gate_public_key)
            self.assertTrue(verified["valid"])
            self.assertIn(
                server.ml_dsa65_backend,
                ("openssl-native", "cryptography", "pure-python"),
            )
        finally:
            server.close()

    def test_attenuate_and_child_gate_narrow_scope(self) -> None:
        server = protect_mcp_server(
            {
                "refund": lambda args: {"ok": True},
                "run_sql": lambda args: {"ok": True},
            },
            budget_usd=50,
        )
        try:
            parent_scope = dict(server.gate.options["scope"])
            child_scope = {
                **parent_scope,
                "allowed_tools": ["refund"],
                "max_amount_usd": 10,
                "max_window_spend_usd": 10,
            }
            handoff = server.attenuate("child-agent", child_scope)
            self.assertIn("chain", handoff)
            with self.assertRaises(Exception):
                server.attenuate(
                    "child-agent",
                    {**child_scope, "max_amount_usd": 999, "max_window_spend_usd": 999},
                )
            child = server.child_gate(child_scope, child_kid="child-gate")
            self.assertIsNotNone(child)
            verified = verify_sub_agent_handoff(
                list(server.gate.delegation_chain),
                list(child.delegation_chain),
                child.resolve_directory(),
            )
            self.assertTrue(verified["valid"])
        finally:
            server.close()


class CrewAiHookTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = {k: sys.modules.get(k) for k in ("crewai", "crewai.hooks")}
        fake_crewai = types.ModuleType("crewai")
        fake_hooks = types.ModuleType("crewai.hooks")
        fake_hooks.register_before_tool_call_hook = lambda fn: None
        fake_hooks.register_after_tool_call_hook = lambda fn: None
        fake_crewai.hooks = fake_hooks
        sys.modules["crewai"] = fake_crewai
        sys.modules["crewai.hooks"] = fake_hooks
        crewai._hooks_registered = False

    def tearDown(self) -> None:
        for key, value in self._saved.items():
            if value is None:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = value
        crewai._hooks_registered = False

    def test_missing_crewai_hooks_fail_closed_when_bind_true(self) -> None:
        sys.modules.pop("crewai", None)
        sys.modules.pop("crewai.hooks", None)
        crewai._hooks_registered = False
        with self.assertRaisesRegex(RuntimeError, "CrewAI hooks unavailable"):
            crewai.protect_crewai_agent(None)
        token = crewai.protect_crewai_agent(None, bind=False)
        crewai._active_gate.reset(token)

    def test_hooks_allow_deny_and_context_isolation(self) -> None:
        server = protect_mcp_server(
            {"issue_refund": lambda args: {"ok": True}}, budget_usd=50
        )
        token = crewai.protect_crewai_agent(server)
        try:
            self.assertIs(crewai.get_active_gate(), server.gate)
            ctx_ok = SimpleNamespace(
                tool_name="issue_refund",
                tool_input={"amount_usd": 10, "env": "default"},
            )
            self.assertIsNone(crewai.before_tool_call(ctx_ok))
            self.assertIsNone(crewai.after_tool_call(ctx_ok))
            ctx_deny = SimpleNamespace(
                tool_name="issue_refund",
                tool_input={"amount_usd": 5000, "env": "default"},
            )
            self.assertIs(crewai.before_tool_call(ctx_deny), False)
            dict_deny = {"tool_name": "other_tool", "tool_input": {}}
            self.assertIs(crewai.before_tool_call(dict_deny), False)
            self.assertIsNone(crewai.after_tool_call(dict_deny))
        finally:
            crewai._active_gate.reset(token)
        self.assertIs(crewai.before_tool_call(ctx_ok), False)
        default_token = crewai.protect_crewai_agent(None)
        try:
            self.assertIs(crewai.before_tool_call(ctx_ok), False)
        finally:
            crewai._active_gate.reset(default_token)
        server.close()

    def test_nested_bind_restores_outer_gate_and_batch(self) -> None:
        server = protect_mcp_server(
            {"issue_refund": lambda args: {"ok": True}}, budget_usd=50
        )
        sentinel = [{"sentinel": True}]
        batch_token = crewai._receipt_batch.set(sentinel)
        try:
            with crewai.bind(server, register_hooks=False):
                outer_gate = crewai.get_active_gate()
                self.assertEqual(crewai.get_receipt_batch(), [])
                with crewai.bind(server, register_hooks=False):
                    self.assertIs(crewai.get_active_gate(), server.gate)
                self.assertIs(crewai.get_active_gate(), outer_gate)
            self.assertIsNone(crewai.get_active_gate())
            self.assertEqual(crewai.get_receipt_batch(), sentinel)
        finally:
            crewai._receipt_batch.reset(batch_token)
            server.close()

    def test_before_tool_call_fails_closed_on_extract_error(self) -> None:
        server = protect_mcp_server(
            {"issue_refund": lambda args: {"ok": True}}, budget_usd=50
        )
        token = crewai.protect_crewai_agent(server)
        try:
            class RaisingContext:
                @property
                def tool_name(self):
                    raise RuntimeError("boom")

            self.assertIs(crewai.before_tool_call(RaisingContext()), False)
        finally:
            crewai._active_gate.reset(token)
            server.close()

    def test_denied_receipt_is_batched_once_and_extract_error_clears_stale_result(self) -> None:
        server = protect_mcp_server(
            {"issue_refund": lambda args: {"ok": True}}, budget_usd=50
        )
        token = crewai.protect_crewai_agent(server)
        try:
            ctx_ok = SimpleNamespace(
                tool_name="issue_refund",
                tool_input={"amount_usd": 10, "env": "default"},
            )
            ctx_deny = SimpleNamespace(
                tool_name="issue_refund",
                tool_input={"amount_usd": 5000, "env": "default"},
            )
            self.assertIsNone(crewai.before_tool_call(ctx_ok))
            self.assertIs(crewai.before_tool_call(ctx_deny), False)
            self.assertIsNone(crewai.after_tool_call(ctx_deny))
            batch = crewai.get_receipt_batch()
            self.assertEqual(len(batch), 1)
            self.assertEqual(batch[0]["body"]["decision"], "DENY")
            self.assertTrue(
                verify_execution_receipt(batch[0], server.gate_public_key)["valid"]
            )

            class RaisingContext:
                @property
                def tool_name(self):
                    raise RuntimeError("boom")

            self.assertIsNone(crewai.before_tool_call(ctx_ok))
            self.assertIs(crewai.before_tool_call(RaisingContext()), False)
            self.assertIsNone(crewai.after_tool_call(ctx_ok))
            self.assertEqual(len(crewai.get_receipt_batch()), 1)
        finally:
            crewai._active_gate.reset(token)
            server.close()

    def test_stringified_and_malformed_tool_input_fail_closed(self) -> None:
        server = protect_mcp_server(
            {"issue_refund": lambda args: {"ok": True}}, budget_usd=50
        )
        token = crewai.protect_crewai_agent(server)
        try:
            ctx_string_cap = SimpleNamespace(
                tool_name="issue_refund",
                tool_input='{"amount_usd": 5000, "env": "default"}',
            )
            self.assertIs(crewai.before_tool_call(ctx_string_cap), False)
            ctx_malformed = SimpleNamespace(
                tool_name="issue_refund",
                tool_input='{"amount_usd": ',
            )
            self.assertIs(crewai.before_tool_call(ctx_malformed), False)
            ctx_non_dict = SimpleNamespace(
                tool_name="issue_refund",
                tool_input=["amount_usd", 5000],
            )
            self.assertIs(crewai.before_tool_call(ctx_non_dict), False)
            ctx_missing_name = {"tool_input": '{"amount_usd": 10}'}
            self.assertIs(crewai.before_tool_call(ctx_missing_name), False)
            ctx_string_ok = SimpleNamespace(
                tool_name="issue_refund",
                tool_input='{"amount_usd": 10, "env": "default"}',
            )
            self.assertIsNone(crewai.before_tool_call(ctx_string_ok))
        finally:
            crewai._active_gate.reset(token)
            server.close()

    def test_top_level_bind_context_and_merkle_batch(self) -> None:
        server = protect_mcp_server(
            {"issue_refund": lambda args: {"ok": True}}, budget_usd=50
        )
        ctx_ok = SimpleNamespace(
            tool_name="issue_refund",
            tool_input={"amount_usd": 10, "env": "default"},
        )
        try:
            with bind(server):
                self.assertIs(crewai.get_active_gate(), server.gate)
                self.assertIsNone(crewai.before_tool_call(ctx_ok))
                self.assertIsNone(crewai.after_tool_call(ctx_ok))
                batch = export_merkle_batch(ledger_id="crew")
                self.assertEqual(batch["receiptCount"], 1)
                self.assertTrue(
                    verify_tree_head(batch["sth"], server.gate_public_key)["valid"]
                )
            self.assertIsNone(crewai.get_active_gate())
            self.assertIs(crewai.before_tool_call(ctx_ok), False)
        finally:
            crewai._active_gate.set(None)
            server.close()


if __name__ == "__main__":
    unittest.main()
