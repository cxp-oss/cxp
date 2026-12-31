"""Tests for the PostgreSQL / SQL execution-sink CXP adapter (Python)."""

from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    CxpAdapterDeniedError,
    build_postgres_payload,
    build_postgres_tool_policy,
    create_adapter_gate,
    create_delegation_grant,
    create_execution_mandate,
    generate_key_pair,
    public_key_to_principal_entry,
    verify_execution_receipt,
    wrap_postgres_client,
    wrap_postgres_query,
)

MACHINE = "hybrid-ecdsa-p256-mldsa65"


def base_scope(**overrides):
    scope = {
        "allowed_tools": ["postgres.query"],
        "allowed_envs": ["default"],
        "max_amount_usd": 0,
        "max_window_spend_usd": 0,
        "max_calls_per_window": 20,
        "window_seconds": 300,
        "require_human_quorum": False,
    }
    scope.update(overrides)
    return scope


class Fixture:
    def __init__(self, **scope_overrides):
        self.human = generate_key_pair(kid="human_pg_01", alg="ecdsa-p256")
        self.agent = generate_key_pair(kid="agent_pg_01", alg=MACHINE)
        self.gate_key = generate_key_pair(kid="gate_pg_01", alg=MACHINE)
        self.scope = base_scope(**scope_overrides)
        self.root_grant = create_delegation_grant(
            self.human["privateKey"], self.agent["publicKey"]["kid"], self.scope
        )
        self.directory = {
            "v": "1.0",
            "issuer": "https://pg.example.test",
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
            "allowSql": "read",
        }
        opts.update(extra)
        return opts


class PostgresAdapterTests(unittest.TestCase):
    def test_tool_policy_maps_sql_modes(self):
        read = build_postgres_tool_policy("postgres.query", "read")
        self.assertEqual(read.tool, "postgres.query")
        self.assertEqual(len(read.predicates), 3)
        write = build_postgres_tool_policy("postgres.query", "write")
        self.assertEqual(len(write.predicates), 3)
        ddl = build_postgres_tool_policy("postgres.query", "ddl")
        self.assertEqual(len(ddl.predicates), 0)
        with self.assertRaises(ValueError):
            build_postgres_tool_policy("postgres.query", "bogus")

    def test_query_allows_select_and_forwards(self):
        fx = Fixture()
        seen = []

        def query(sql, params=None):
            seen.append(sql)
            return {"rows": [{"id": 1}]}

        wrapped = wrap_postgres_query(query, fx.options())
        self.assertEqual(
            wrapped("SELECT * FROM users WHERE id = $1", [1]), {"rows": [{"id": 1}]}
        )
        self.assertEqual(seen, ["SELECT * FROM users WHERE id = $1"])

    def test_query_read_mode_denies_mutations_without_calling_driver(self):
        fx = Fixture()
        calls = []

        def query(sql, params=None):
            calls.append(sql)
            return {"rows": []}

        wrapped = wrap_postgres_query(query, fx.options())
        for sql in (
            "INSERT INTO users (name) VALUES ($1)",
            "DROP TABLE users",
            "SELECT 1; DROP TABLE users",
        ):
            with self.assertRaises(CxpAdapterDeniedError) as ctx:
                wrapped(sql)
            err = ctx.exception
            self.assertEqual(err.decision, "DENY")
            self.assertTrue(
                verify_execution_receipt(err.receipt, fx.gate_key["publicKey"])["valid"]
            )
        self.assertEqual(calls, [])

    def test_query_denies_out_of_scope_env(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_postgres_query(
            lambda sql, params=None: (calls.append(sql) or {"rows": []}),
            fx.options(env="prod"),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("SELECT 1")
        self.assertEqual(ctx.exception.reason, "env_not_allowed")
        self.assertEqual(calls, [])

    def test_query_write_mode_allows_insert_but_denies_ddl(self):
        fx = Fixture()
        wrapped = wrap_postgres_query(
            lambda sql, params=None: {"rows": []}, fx.options(allowSql="write")
        )
        self.assertEqual(
            wrapped("INSERT INTO users (name) VALUES ($1)", ["a"]), {"rows": []}
        )
        with self.assertRaises(CxpAdapterDeniedError):
            wrapped("DROP TABLE users")

    def test_client_wraps_query_transaction_and_caps_rows(self):
        fx = Fixture()
        executed = []

        class FakeClient:
            async def query(self, sql, params=None):
                executed.append(sql)
                return {"rows": [{"id": 1}, {"id": 2}, {"id": 3}]}

            async def transaction(self, fn):
                async def q(sql, params=None):
                    executed.append(sql)
                    return {"rows": [{"id": 1}]}

                return await fn(q)

        wrapped = wrap_postgres_client(FakeClient(), fx.options(maxRows=2))
        result = asyncio.run(wrapped.query("SELECT * FROM t"))
        self.assertEqual(len(result["rows"]), 2)

        async def good_tx(q):
            return await q("SELECT 1")

        tx_result = asyncio.run(wrapped.transaction(good_tx))
        self.assertEqual(len(tx_result["rows"]), 1)

        async def bad_tx(q):
            await q("DELETE FROM users")
            return {"rows": []}

        with self.assertRaises(CxpAdapterDeniedError):
            asyncio.run(wrapped.transaction(bad_tx))
        self.assertEqual(executed, ["SELECT * FROM t", "SELECT 1"])

    def test_rejects_replay_of_detached_mandate(self):
        fx = Fixture()
        payload = build_postgres_payload({"sql": "SELECT 1", "params": []}, env="default")
        mandate = create_execution_mandate(
            fx.agent["privateKey"], payload, [fx.root_grant]
        )
        calls = []
        wrapped = wrap_postgres_query(
            lambda sql, params=None: (calls.append(sql) or {"rows": []}),
            fx.options(resolveMandate=lambda call: mandate),
        )
        self.assertEqual(wrapped("SELECT 1"), {"rows": []})
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("SELECT 1")
        self.assertEqual(ctx.exception.reason, "mandate_replay_detected")
        self.assertEqual(len(calls), 1)

    def test_fails_closed_when_require_mandate(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_postgres_query(
            lambda sql, params=None: (calls.append(sql) or {"rows": []}),
            fx.options(requireMandate=True),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("SELECT 1")
        self.assertIn("mandate", ctx.exception.reason)
        self.assertEqual(calls, [])

    def test_existing_gate_merges_allow_sql_or_fails_closed_without_policies(self):
        fx = Fixture()
        gate_options = fx.options()
        gate_options.pop("allowSql")
        gate = create_adapter_gate({**gate_options, "tool_policies": {}})
        calls = []
        wrapped = wrap_postgres_query(
            lambda sql, params=None: (calls.append(sql) or {"rows": []}),
            {"allowSql": "read"},
            existing_gate=gate,
        )
        with self.assertRaises(CxpAdapterDeniedError):
            wrapped("INSERT INTO users VALUES (1)")
        self.assertEqual(wrapped("SELECT 1"), {"rows": []})
        self.assertEqual(calls, ["SELECT 1"])

        missing = create_adapter_gate(gate_options)
        with self.assertRaises(ValueError):
            wrap_postgres_query(
                lambda sql, params=None: {"rows": []},
                {"allowSql": "read"},
                existing_gate=missing,
            )

    def test_resolve_mandate_returning_none_denies_missing_mandate(self):
        fx = Fixture()
        calls = []
        wrapped = wrap_postgres_query(
            lambda sql, params=None: (calls.append(sql) or {"rows": []}),
            fx.options(resolveMandate=lambda call: None),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("SELECT 1")
        self.assertEqual(ctx.exception.reason, "missing_cxp_mandate")
        self.assertEqual(calls, [])


    def test_rejects_expired_detached_mandate_fail_closed(self):
        fx = Fixture()
        payload = build_postgres_payload({"sql": "SELECT 1", "params": []}, env="default")
        mandate = create_execution_mandate(
            fx.agent["privateKey"],
            payload,
            [fx.root_grant],
            ttl_seconds=60,
            ts="2020-01-01T00:00:00Z",
        )
        calls = []
        wrapped = wrap_postgres_query(
            lambda sql, params=None: (calls.append(sql) or {"rows": []}),
            fx.options(resolveMandate=lambda call: mandate),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("SELECT 1")
        self.assertEqual(ctx.exception.reason, "mandate_expired")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])


    def test_read_and_write_policies_deny_stacked_statements_and_do_blocks(self):
        for allow_sql in ("read", "write"):
            fx = Fixture()
            calls = []
            wrapped = wrap_postgres_query(
                lambda sql, params=None: (calls.append(sql) or {"rows": []}),
                fx.options(allowSql=allow_sql),
            )
            for sql in (
                "SELECT 1; SELECT 2",
                "SELECT 1; DO $$ BEGIN PERFORM 1; END $$;",
                "PREPARE q AS SELECT 1",
            ):
                with self.assertRaises(CxpAdapterDeniedError) as ctx:
                    wrapped(sql)
                self.assertEqual(
                    ctx.exception.reason, "policy_predicate_failed:sql:not_regex"
                )
            self.assertEqual(calls, [])

    def test_rejects_tampered_sql_against_detached_mandate(self):
        fx = Fixture()
        payload = build_postgres_payload({"sql": "SELECT 1", "params": []}, env="default")
        mandate = create_execution_mandate(
            fx.agent["privateKey"], payload, [fx.root_grant]
        )
        calls = []
        wrapped = wrap_postgres_query(
            lambda sql, params=None: (calls.append(sql) or {"rows": []}),
            fx.options(resolveMandate=lambda call: mandate),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("SELECT 2")
        self.assertEqual(ctx.exception.reason, "payload_hash_mismatch")
        self.assertEqual(calls, [])

    def test_resolve_mandate_raising_fails_closed_with_signed_receipt(self):
        fx = Fixture()
        calls = []

        def boom(call):
            raise RuntimeError("resolver exploded")

        wrapped = wrap_postgres_query(
            lambda sql, params=None: (calls.append(sql) or {"rows": []}),
            fx.options(resolveMandate=boom),
        )
        with self.assertRaises(CxpAdapterDeniedError) as ctx:
            wrapped("SELECT 1")
        self.assertEqual(ctx.exception.reason, "mandate_resolve_failed")
        self.assertTrue(
            verify_execution_receipt(ctx.exception.receipt, fx.gate_key["publicKey"])["valid"]
        )
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
