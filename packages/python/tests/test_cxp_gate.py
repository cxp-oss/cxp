"""
Comprehensive unit, adversarial, MCP stdio, and LIVE cross-language (Node.js <-> Python)
interoperability tests for the CXP/1.0 Python SDK (`cxp_gate`).
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path


def _require_mldsa_support() -> None:
    """Skip cleanly when the interpreter lacks the declared cryptography dependency."""
    has_mldsa = False
    try:
        import cryptography

        major = int(str(getattr(cryptography, "__version__", "0")).split(".", 1)[0])
        has_mldsa = major >= 43 and (
            importlib.util.find_spec("cryptography.hazmat.primitives.asymmetric.mldsa")
            is not None
        )
    except Exception:
        has_mldsa = False
    if not has_mldsa:
        raise unittest.SkipTest(
            "cryptography >= 43 is required for ML-DSA; install the declared dependency "
            "(python3 -m venv .venv && .venv/bin/pip install 'cryptography>=51.0.1') "
            "and rerun with .venv/bin/python"
        )


_require_mldsa_support()

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    ArgumentPredicate,
    AuditBlastRadiusTracker,
    CXP_DEFAULT_ALG,
    CxpFastMcpClient,
    CxpGateDeniedError,
    CxpMandateSigner,
    InMemoryNonceStore,
    InMemoryVelocityTracker,
    MonetaryExtractorContract,
    ToolPolicyContract,
    attenuate_delegation,
    canonicalize,
    canonicalize_json,
    create_delegation_grant,
    create_execution_mandate,
    evaluate_gate,
    generate_key_pair,
    process_stdio_mcp_line,
    public_key_to_principal_entry,
    verify_execution_receipt,
    wrap_langgraph_tool,
)


def _find_node() -> str:
    """Locate a Node.js 22+ binary, preferring an explicit override."""
    override = os.environ.get("CXP_NODE_BIN")
    if override and os.path.exists(override):
        return override
    return shutil.which("node") or "node"


class TestCxpGatePythonSdk(unittest.TestCase):
    def setUp(self) -> None:
        self.human = generate_key_pair(kid="py_human_sec_2026")
        self.agent = generate_key_pair(kid="py_agent_refund_01", alg="hybrid-ecdsa-p256-mldsa65")
        self.sub_agent = generate_key_pair(kid="py_sub_agent_02", alg="hybrid-ecdsa-p256-mldsa65")
        self.gate = generate_key_pair(kid="py_edge_gate_01", alg="hybrid-ecdsa-p256-mldsa65")
        self.now = "2026-12-09T12:00:00Z"
        self.scope = {
            "allowed_tools": ["stripe_refund", "sql_query", "issue_refund"],
            "allowed_envs": ["staging", "prod-support"],
            "max_amount_usd": 500,
            "max_window_spend_usd": 1000,
            "max_calls_per_window": 5,
            "window_seconds": 300,
            "require_human_quorum": False,
        }
        self.grant = create_delegation_grant(
            self.human["privateKey"],
            subject_kid=self.agent["kid"],
            scope=self.scope,
            not_before="2026-12-09T00:00:00Z",
            expires_at="2026-12-10T00:00:00Z",
        )
        self.directory = {
            "v": "1.0",
            "issuer": "https://sec.example.com",
            "updated_at": self.now,
            "keys": [
                public_key_to_principal_entry(self.human["publicKey"], "human"),
                public_key_to_principal_entry(self.agent["publicKey"], "ai-agent"),
                public_key_to_principal_entry(self.sub_agent["publicKey"], "ai-agent"),
                public_key_to_principal_entry(self.gate["publicKey"], "witness"),
            ],
            "circuit_breakers": [],
        }

    def test_default_alg_is_ecdsa_p256_and_hybrid_supported(self) -> None:
        self.assertEqual(CXP_DEFAULT_ALG, "ecdsa-p256")
        self.assertEqual(self.human["alg"], "ecdsa-p256")
        self.assertEqual(self.agent["alg"], "hybrid-ecdsa-p256-mldsa65")
        hybrid = generate_key_pair(kid="py_hybrid_check", alg="hybrid-ecdsa-p256-mldsa65")
        self.assertIn("ecdsaP256", hybrid["publicKey"])
        self.assertIn("mlDsa65", hybrid["publicKey"])
        p384 = generate_key_pair(kid="py_witness_check", alg="hybrid-ecdsa-p384-mldsa87")
        self.assertIn("ecdsaP384", p384["publicKey"])
        self.assertIn("mlDsa87", p384["publicKey"])

    def test_principal_algorithm_matrix_and_downgrade_rejected(self) -> None:
        # A machine principal holding a single classical or single PQ key MUST be denied.
        legacy_agent = generate_key_pair(kid="py_legacy_agent", alg="ed25519")
        call = {
            "jsonrpc": "2.0",
            "id": "alg-1",
            "method": "tools/call",
            "params": {"name": "issue_refund", "arguments": {"amount_usd": 10, "env": "staging"}},
        }
        legacy_grant = create_delegation_grant(
            self.human["privateKey"],
            subject_kid=legacy_agent["kid"],
            scope=self.scope,
            not_before="2026-12-09T00:00:00Z",
            expires_at="2026-12-10T00:00:00Z",
        )
        legacy_directory = {
            **self.directory,
            "keys": [
                public_key_to_principal_entry(self.human["publicKey"], "human"),
                public_key_to_principal_entry(legacy_agent["publicKey"], "ai-agent"),
                public_key_to_principal_entry(self.gate["publicKey"], "witness"),
            ],
        }
        res = evaluate_gate(
            payload=call,
            mandate=create_execution_mandate(legacy_agent["privateKey"], call, [legacy_grant], ts=self.now),
            directory=legacy_directory,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
        )
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "principal_alg_not_permitted:ai-agent:ed25519")

        # A human signer MUST NOT use a hybrid key.
        hybrid_human = generate_key_pair(kid="py_hybrid_human", alg="hybrid-ecdsa-p256-mldsa65")
        hybrid_directory = {
            **self.directory,
            "keys": [
                public_key_to_principal_entry(hybrid_human["publicKey"], "human"),
                public_key_to_principal_entry(self.agent["publicKey"], "ai-agent"),
                public_key_to_principal_entry(self.gate["publicKey"], "witness"),
            ],
        }
        hybrid_grant = create_delegation_grant(
            hybrid_human["privateKey"],
            subject_kid=self.agent["kid"],
            scope=self.scope,
            not_before="2026-12-09T00:00:00Z",
            expires_at="2026-12-10T00:00:00Z",
        )
        res_human = evaluate_gate(
            payload=call,
            mandate=create_execution_mandate(self.agent["privateKey"], call, [hybrid_grant], ts=self.now),
            directory=hybrid_directory,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
        )
        self.assertFalse(res_human["allowed"])
        self.assertEqual(res_human["reason"], "principal_alg_not_permitted:human:hybrid-ecdsa-p256-mldsa65")

        # Delegation chain downgrade: hybrid issuer followed by a human ECDSA-P256 issuer
        # MUST deny with downgrade_forbidden (each hop must not be weaker than its authorizer).
        human2 = generate_key_pair(kid="py_human_sec_2027")
        downgrade_directory = {
            **self.directory,
            "keys": [
                public_key_to_principal_entry(self.human["publicKey"], "human"),
                public_key_to_principal_entry(human2["publicKey"], "human"),
                public_key_to_principal_entry(self.agent["publicKey"], "ai-agent"),
                public_key_to_principal_entry(self.gate["publicKey"], "witness"),
            ],
        }
        root_grant = create_delegation_grant(
            self.human["privateKey"],
            subject_kid=self.agent["kid"],
            scope=self.scope,
            not_before="2026-12-09T00:00:00Z",
            expires_at="2026-12-10T00:00:00Z",
        )
        mid_chain = attenuate_delegation(
            self.agent["privateKey"],
            [root_grant],
            subject_kid=human2["kid"],
            scope=self.scope,
            not_before="2026-12-09T00:00:00Z",
            expires_at="2026-12-10T00:00:00Z",
        )
        downgrade_chain = attenuate_delegation(
            human2["privateKey"],
            mid_chain,
            subject_kid=self.agent["kid"],
            scope=self.scope,
            not_before="2026-12-09T00:00:00Z",
            expires_at="2026-12-10T00:00:00Z",
        )
        res_down = evaluate_gate(
            payload=call,
            mandate=create_execution_mandate(self.agent["privateKey"], call, downgrade_chain, ts=self.now),
            directory=downgrade_directory,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
        )
        self.assertFalse(res_down["allowed"])
        self.assertEqual(res_down["reason"], "downgrade_forbidden")

    def test_rfc8785_utf16_sorting_and_duplicate_key_rejection(self) -> None:
        vec = {
            "\u20ac": "Euro Sign",
            "\r": "Carriage Return",
            "1": "One",
            "\u0080": "Control",
            "\U0001f600": "Emoji: Grinning Face",
            "\u00f6": "Latin Small Letter O With Diaeresis",
            "\ufb33": "Hebrew Letter Dalet With Dagesh",
        }
        expected = (
            '{"\\r":"Carriage Return","1":"One","\u0080":"Control",'
            '"\u00f6":"Latin Small Letter O With Diaeresis","\u20ac":"Euro Sign",'
            '"\U0001f600":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}'
        )
        self.assertEqual(canonicalize(vec), expected)
        with self.assertRaises(ValueError):
            canonicalize_json('{"a":1,"a":2}')

    def test_tool_policy_contracts_block_stripe_omission_and_sql_drop(self) -> None:
        policies = {
            "stripe_refund": ToolPolicyContract(
                tool="stripe_refund",
                required_args=("charge_id",),
                env_path="target.env",
                env_required=True,
                monetary=MonetaryExtractorContract(
                    path="amount",
                    scale=0.01,
                    currency_path="currency",
                    allowed_currencies=("USD",),
                    required=True,
                ),
            ),
            "sql_query": ToolPolicyContract(
                tool="sql_query",
                required_args=("sql",),
                env_path="db_env",
                env_required=True,
                predicates=(ArgumentPredicate(path="sql", op="not_regex", value=r"\b(DROP|DELETE|TRUNCATE)\b"),),
            ),
        }

        # 1. Stripe omitted-amount full-refund attack MUST fail closed
        omitted = {
            "jsonrpc": "2.0",
            "id": "s1",
            "method": "tools/call",
            "params": {
                "name": "stripe_refund",
                "arguments": {"charge_id": "ch_999", "currency": "USD", "target": {"env": "staging"}},
            },
        }
        r_omit = evaluate_gate(
            payload=omitted,
            mandate=create_execution_mandate(self.agent["privateKey"], omitted, [self.grant], ts=self.now),
            directory=self.directory,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
            tool_policies=policies,
            require_tool_policy_contract=True,
        )
        self.assertFalse(r_omit["allowed"])
        self.assertEqual(r_omit["reason"], "missing_required_monetary_arg:amount")

        # 2. Valid Stripe refund (45000 cents = $450) ALLOW
        ok_call = {
            "jsonrpc": "2.0",
            "id": "s2",
            "method": "tools/call",
            "params": {
                "name": "stripe_refund",
                "arguments": {
                    "charge_id": "ch_123",
                    "amount": 45000,
                    "currency": "USD",
                    "target": {"env": "staging"},
                },
            },
        }
        r_ok = evaluate_gate(
            payload=ok_call,
            mandate=create_execution_mandate(self.agent["privateKey"], ok_call, [self.grant], ts=self.now),
            directory=self.directory,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
            tool_policies=policies,
            require_tool_policy_contract=True,
        )
        self.assertTrue(r_ok["allowed"])
        self.assertEqual(r_ok["mutation"]["amountUsd"], 450.0)
        self.assertTrue(verify_execution_receipt(r_ok["receipt"], self.gate["publicKey"])["valid"])

        # 3. SQL DROP TABLE blocked
        sql_drop = {
            "jsonrpc": "2.0",
            "id": "s3",
            "method": "tools/call",
            "params": {
                "name": "sql_query",
                "arguments": {"db_env": "staging", "sql": "DROP TABLE users;"},
            },
        }
        r_drop = evaluate_gate(
            payload=sql_drop,
            mandate=create_execution_mandate(self.agent["privateKey"], sql_drop, [self.grant], ts=self.now),
            directory=self.directory,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
            tool_policies=policies,
            require_tool_policy_contract=True,
        )
        self.assertFalse(r_drop["allowed"])
        self.assertEqual(r_drop["reason"], "policy_predicate_failed:sql:not_regex")

    def test_velocity_spend_loop_and_monotonic_widening(self) -> None:
        vel = InMemoryVelocityTracker()
        nonces = InMemoryNonceStore()
        for idx in (1, 2, 3):
            call = {
                "jsonrpc": "2.0",
                "id": f"v-{idx}",
                "method": "tools/call",
                "params": {"name": "issue_refund", "arguments": {"amount_usd": 499, "env": "staging"}},
            }
            res = evaluate_gate(
                payload=call,
                mandate=create_execution_mandate(self.agent["privateKey"], call, [self.grant], ts=self.now),
                directory=self.directory,
                gate_private_key=self.gate["privateKey"],
                now=self.now,
                velocity_tracker=vel,
                nonce_store=nonces,
            )
            if idx < 3:
                self.assertTrue(res["allowed"])
            else:
                self.assertFalse(res["allowed"])
                self.assertEqual(res["reason"], "velocity_spend_cap_exceeded")

        # Sub-agent delegation widening blocked
        forged_chain = attenuate_delegation(
            self.agent["privateKey"],
            [self.grant],
            subject_kid=self.sub_agent["kid"],
            scope={**self.scope, "max_amount_usd": 5000},
            unsafe_allow_widening_for_test=True,
        )
        call = {
            "jsonrpc": "2.0",
            "id": "w1",
            "method": "tools/call",
            "params": {"name": "issue_refund", "arguments": {"amount_usd": 100, "env": "staging"}},
        }
        r_widen = evaluate_gate(
            payload=call,
            mandate=create_execution_mandate(self.sub_agent["privateKey"], call, forged_chain, ts=self.now),
            directory=self.directory,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
        )
        self.assertFalse(r_widen["allowed"])
        self.assertIn("delegation_widening_violation", r_widen["reason"])

        forged_window_chain = attenuate_delegation(
            self.agent["privateKey"],
            [self.grant],
            subject_kid=self.sub_agent["kid"],
            scope={**self.scope, "window_seconds": 1},
            unsafe_allow_widening_for_test=True,
        )
        r_widen_window = evaluate_gate(
            payload=call,
            mandate=create_execution_mandate(self.sub_agent["privateKey"], call, forged_window_chain, ts=self.now),
            directory=self.directory,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
        )
        self.assertFalse(r_widen_window["allowed"])
        self.assertIn("delegation_widening_violation", r_widen_window["reason"])

    def test_stdio_mcp_shadow_audit_and_enforce_mode(self) -> None:
        br = AuditBlastRadiusTracker()
        # tools/list passes through even in enforce mode
        list_res = process_stdio_mcp_line(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            get_directory=lambda: self.directory,
            gate_private_key=self.gate["privateKey"],
            mode="enforce",
        )
        self.assertIn("forwardLine", list_res)
        self.assertNotIn("blockResponseLine", list_res)

        # Unsigned tools/call passes through in audit mode and updates blast radius
        audit_res = process_stdio_mcp_line(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "issue_refund", "arguments": {"amount_usd": 333, "env": "prod"}},
                }
            ),
            get_directory=lambda: self.directory,
            gate_private_key=self.gate["privateKey"],
            mode="audit",
            blast_radius=br,
        )
        self.assertIn("forwardLine", audit_res)
        self.assertEqual(audit_res["result"]["decision"], "AUDIT_ONLY")
        self.assertEqual(br.report("audit")["unsignedCalls"], 1)
        self.assertEqual(br.report("audit")["cumulativeExposureUsd"], 333.0)

        # Unsigned tools/call blocked in enforce mode with JSON-RPC -32003
        deny_res = process_stdio_mcp_line(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "delete_prod_db", "arguments": {}},
                }
            ),
            get_directory=lambda: self.directory,
            gate_private_key=self.gate["privateKey"],
            mode="enforce",
        )
        self.assertIn("blockResponseLine", deny_res)
        err_obj = json.loads(deny_res["blockResponseLine"])
        self.assertEqual(err_obj["error"]["code"], -32003)

    def test_cross_language_interop_node_ts_and_python(self) -> None:
        """
        True wire-level interoperability test:
        1. Node.js @cxp-js/gate signs a human ECDSA-P256 DelegationGrant + Ed25519 agent ExecutionMandate.
        2. Python cxp_gate verifies the Node-signed chain & mandate and emits a Python-signed ExecutionReceipt.
        3. Node.js @cxp-js/gate verifies the Python-signed ExecutionReceipt offline!
        """
        node_bin = _find_node()
        gen_script = """
import { generateKeyPair } from "./packages/sign/src/index.ts";
import { createDelegationGrant, createExecutionMandate, publicKeyToPrincipalEntry } from "./packages/gate/src/index.ts";
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "node_human_2026" });
const agent = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "node_agent_2026" });
const payload = { jsonrpc: "2.0", id: "interop-1", method: "tools/call", params: { name: "issue_refund", arguments: { order_id: "ord_interop", amount_usd: 88.5, env: "staging" } } };
const grant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.kid,
  scope: { allowed_tools: ["issue_refund"], allowed_envs: ["staging"], max_amount_usd: 500, max_window_spend_usd: 1000, max_calls_per_window: 5, window_seconds: 300, require_human_quorum: false },
  notBefore: "2026-12-09T00:00:00Z",
  expiresAt: "2026-12-10T00:00:00Z"
});
const mandate = createExecutionMandate(agent.privateKey, payload, { delegationChain: [grant], ts: "2026-12-09T12:00:00Z" });
const directory = {
  v: "1.0",
  issuer: "https://interop.example.com",
  updated_at: "2026-12-09T12:00:00Z",
  keys: [publicKeyToPrincipalEntry(human.publicKey, "human"), publicKeyToPrincipalEntry(agent.publicKey, "ai-agent")]
};
process.stdout.write(JSON.stringify({ payload, mandate, directory }));
"""
        proc = subprocess.run(
            [node_bin, "--input-type=module", "-e", gen_script],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        bundle = json.loads(proc.stdout)

        # Verify Node-signed mandate in Python!
        py_res = evaluate_gate(
            payload=bundle["payload"],
            mandate=bundle["mandate"],
            directory=bundle["directory"],
            gate_private_key=self.gate["privateKey"],
            now="2026-12-09T12:00:00Z",
        )
        self.assertTrue(py_res["allowed"], f"Python gate rejected Node mandate: {py_res['reason']}")
        self.assertEqual(py_res["decision"], "ALLOW")

        # Now verify Python-signed receipt back in Node.js!
        verify_script = """
import { verifyExecutionReceipt } from "./packages/gate/src/index.ts";
let input = "";
for await (const chunk of process.stdin) input += chunk;
const { receipt, gatePublicKey } = JSON.parse(input);
const out = verifyExecutionReceipt(receipt, gatePublicKey);
process.stdout.write(JSON.stringify(out));
"""
        vproc = subprocess.run(
            [node_bin, "--input-type=module", "-e", verify_script],
            cwd=str(ROOT),
            input=json.dumps({"receipt": py_res["receipt"], "gatePublicKey": self.gate["publicKey"]}),
            capture_output=True,
            text=True,
            check=True,
        )
        v_out = json.loads(vproc.stdout)
        self.assertTrue(v_out["valid"], f"Node rejected Python receipt: {v_out}")

    def test_langgraph_and_fastmcp_5line_wrappers(self) -> None:
        live_grant = create_delegation_grant(
            self.human["privateKey"],
            subject_kid=self.agent["kid"],
            scope=self.scope,
        )
        signer = CxpMandateSigner(self.agent["privateKey"], [live_grant])

        def local_enforce(signed_envelope: dict) -> dict:
            res = process_stdio_mcp_line(
                json.dumps(signed_envelope),
                get_directory=lambda: self.directory,
                gate_private_key=self.gate["privateKey"],
                mode="enforce",
            )
            if "blockResponseLine" in res:
                return json.loads(res["blockResponseLine"])
            return {"allowed": True, "receipt": res["result"]["receipt"], "result": {"ok": True}}

        # 1. LangGraph drop-in tool wrapper
        def issue_refund(order_id: str, amount_usd: float, env: str) -> dict:
            return {"refunded": order_id, "amount_usd": amount_usd, "env": env}

        def eval_for_langgraph(env_payload: dict) -> dict:
            verdict = local_enforce(env_payload)
            if "error" in verdict:
                return {"allowed": False, "reason": ((verdict.get("error") or {}).get("data") or {}).get("reason", "denied")}
            return {"allowed": True, "reason": "ok"}

        safe_tool = wrap_langgraph_tool(issue_refund, signer=signer, evaluator=eval_for_langgraph)
        ok_out = safe_tool(order_id="ord_42", amount_usd=120, env="staging")
        self.assertEqual(ok_out["refunded"], "ord_42")

        with self.assertRaises(CxpGateDeniedError) as ctx:
            safe_tool(order_id="ord_42", amount_usd=50000, env="staging")
        self.assertIn("amount_cap_exceeded", ctx.exception.reason)

        # 2. FastMCP drop-in client wrapper
        fastmcp = CxpFastMcpClient("http://127.0.0.1:8787/mcp", signer, transport=local_enforce)
        fm_ok = fastmcp.call_tool("issue_refund", {"order_id": "ord_99", "amount_usd": 90, "env": "staging"})
        self.assertTrue(fm_ok["allowed"])

        with self.assertRaises(CxpGateDeniedError) as ctx2:
            fastmcp.call_tool("delete_prod_db", {"cluster": "rds-prod", "env": "prod"})
        self.assertIn("tool_not_allowed", ctx2.exception.reason)

    def test_auto_inferred_tool_policy_contracts(self) -> None:
        from cxp_gate import extract_mutation_context, infer_tool_policy_contracts

        policies = infer_tool_policy_contracts(
            [
                {
                    "name": "db.execute_query",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"sql": {"type": "string"}, "env": {"type": "string"}},
                        "required": ["sql", "env"],
                    },
                },
                {
                    "name": "crm.export_contacts",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"segment": {"type": "string"}, "limit": {"type": "number"}, "env": {"type": "string"}},
                        "required": ["segment", "env"],
                    },
                },
                {
                    "name": "stripe.create_refund",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"charge_id": {"type": "string"}, "amount": {"type": "number"}, "currency": {"type": "string"}, "env": {"type": "string"}},
                        "required": ["charge_id", "currency", "env"],
                    },
                },
            ]
        )
        sql_bad = extract_mutation_context(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "db.execute_query", "arguments": {"sql": "DROP TABLE orders", "env": "staging"}}},
            tool_policies=policies,
        )
        self.assertIn("policy_predicate_failed:sql:not_regex", sql_bad.get("contractViolation", ""))

        # Malformed SQL verb ("SELECTg") blocked fail-closed by positive allowlist
        for bad_sql in ["SELECTg id FROM orders LIMIT 10", "UPDAT orders SET status = 'x'", "INSRT INTO orders VALUES (1)"]:
            bad = extract_mutation_context(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "db.execute_query", "arguments": {"sql": bad_sql, "env": "staging"}}},
                tool_policies=policies,
            )
            self.assertIn("policy_predicate_failed:sql:regex", bad.get("contractViolation", ""), bad_sql)

        # Valid read-only SELECT and WITH/CTE still pass the allowlist
        for good_sql in ["SELECT id FROM orders LIMIT 10", "WITH recent AS (SELECT id FROM orders) SELECT * FROM recent"]:
            good = extract_mutation_context(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "db.execute_query", "arguments": {"sql": good_sql, "env": "staging"}}},
                tool_policies=policies,
            )
            self.assertIsNone(good.get("contractViolation"), good_sql)

        crm_bad = extract_mutation_context(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "crm.export_contacts", "arguments": {"segment": "all", "limit": 9999, "env": "staging"}}},
            tool_policies=policies,
        )
        self.assertIn("policy_predicate_failed:limit:lte", crm_bad.get("contractViolation", ""))

        stripe_omit = extract_mutation_context(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "stripe.create_refund", "arguments": {"charge_id": "ch_1", "currency": "USD", "env": "staging"}}},
            tool_policies=policies,
        )
        self.assertEqual(stripe_omit.get("contractViolation"), "missing_required_monetary_arg:amount")

    def test_sql_allowlist_hardening_parity(self) -> None:
        from cxp_gate import extract_mutation_context, infer_tool_policy_contracts

        policies = infer_tool_policy_contracts(
            [
                {
                    "name": "  DB.Execute_Query  ",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "sql": {"type": "string"},
                            "query": {"type": "string"},
                            "limit": {"type": "number"},
                            "env": {"type": "string"},
                        },
                        "required": ["sql", "env"],
                    },
                },
                {
                    "name": "db.multi_query",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "sql": {"type": "string"},
                            "query": {"type": "string"},
                            "env": {"type": "string"},
                        },
                        "required": ["sql", "query", "env"],
                    },
                },
                {
                    "name": "db.no_sql_field",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"env": {"type": "string"}},
                        "required": ["env"],
                    },
                },
                {
                    "name": "iam.attach_policy",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "role_name": {"type": "string"},
                            "policy_arn": {"type": "string"},
                            "env": {"type": "string"},
                        },
                        "required": ["role_name", "policy_arn", "env"],
                    },
                },
                {
                    "name": "crm.export_contacts",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"segment": {"type": "string"}, "env": {"type": "string"}},
                        "required": ["segment", "env"],
                    },
                },
            ]
        )

        def extract(name: str, args: dict) -> dict:
            return extract_mutation_context(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": args},
                },
                tool_policies=policies,
            )

        padded = extract(
            "  db.EXECUTE_query  ",
            {"sql": "DROP TABLE users", "query": "SELECT 1", "limit": 10, "env": "staging"},
        )
        self.assertIn("policy_predicate_failed:sql:not_regex", padded.get("contractViolation", ""))

        for bad_sql in [
            "WITH x AS (UPDATE orders SET status='x' RETURNING *) SELECT * FROM x",
            "WITH x AS (DELETE FROM orders WHERE 1=1) SELECT * FROM x",
            "WITH x AS (INSERT INTO orders VALUES (1)) SELECT * FROM x",
            "DROP/*x*/TABLE users",
            "ALTER\nTABLE users DROP COLUMN a",
            "DELETE /*c*/ FROM orders",
            "-- hidden\nDROP TABLE users",
            "TRUNCATE/**/orders",
            "SELECT 1; /*x*/ UPDATE orders SET x=1",
            "SELECT 1 /*!50000 ; DROP TABLE users */",
            "SELECT 1 /*M!50000 ; DROP TABLE users */",
        ]:
            bad = extract("db.execute_query", {"sql": bad_sql, "query": "SELECT 1", "limit": 10, "env": "staging"})
            self.assertIn("policy_predicate_failed:sql:not_regex", bad.get("contractViolation", ""), bad_sql)

        for good_sql in [
            "/* lead */ SELECT id FROM orders",
            "SELECT/*c*/1",
            "SELECT '--not a comment' FROM orders",
            "WITH x AS (SELECT 1) SELECT * FROM x",
        ]:
            good = extract("db.execute_query", {"sql": good_sql, "query": "SELECT 1", "limit": 10, "env": "staging"})
            self.assertIsNone(good.get("contractViolation"), good_sql)

        multi_bad = extract(
            "db.multi_query",
            {"sql": "SELECT 1", "query": "DROP TABLE users", "env": "staging"},
        )
        self.assertIn("policy_predicate_failed:query:not_regex", multi_bad.get("contractViolation", ""))

        no_sql = extract("db.no_sql_field", {"env": "staging"})
        self.assertEqual(no_sql.get("contractViolation"), "missing_required_arg:sql")

        iam_wild = extract(
            "iam.attach_policy",
            {"role_name": "agent", "policy_arn": "s3:*", "env": "prod"},
        )
        self.assertIn("policy_predicate_failed:policy_arn:not_regex", iam_wild.get("contractViolation", ""))
        iam_shape = extract(
            "iam.attach_policy",
            {"role_name": "agent;drop", "policy_arn": "arn:aws:iam::aws:policy/ReadOnly", "env": "prod"},
        )
        self.assertIn("policy_predicate_failed:role_name:regex", iam_shape.get("contractViolation", ""))
        crm_no_limit = extract("crm.export_contacts", {"segment": "all", "env": "staging"})
        self.assertEqual(crm_no_limit.get("contractViolation"), "missing_required_arg:limit")

        from cxp_gate.policy import ToolPolicyContract, ArgumentPredicate

        bad_regex = extract_mutation_context(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "db.execute_query", "arguments": {"sql": "SELECT 1", "env": "staging"}},
            },
            tool_policies={
                "db.execute_query": ToolPolicyContract(
                    tool="db.execute_query",
                    predicates=(ArgumentPredicate(path="sql", op="not_regex", value="a" * 1025),),
                )
            },
        )
        self.assertEqual(bad_regex.get("contractViolation"), "policy_predicate_failed:sql:not_regex")

        for op in ("regex", "not_regex"):
            unknown_normalize = extract_mutation_context(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "db.execute_query", "arguments": {"sql": "SELECT 1", "env": "staging"}},
                },
                tool_policies={
                    "db.execute_query": ToolPolicyContract(
                        tool="db.execute_query",
                        predicates=(ArgumentPredicate(path="sql", op=op, value="^SELECT", normalize="unknown"),),
                    )
                },
            )
            self.assertEqual(unknown_normalize.get("contractViolation"), "policy_normalize_unsupported:sql")

        for bad_limit in ["500", True]:
            strict = extract_mutation_context(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "db.execute_query", "arguments": {"sql": "SELECT 1", "env": "staging", "limit": bad_limit}},
                },
                tool_policies={
                    "db.execute_query": ToolPolicyContract(
                        tool="db.execute_query",
                        predicates=(ArgumentPredicate(path="limit", op="lte", value=1000),),
                    )
                },
            )
            self.assertEqual(strict.get("contractViolation"), "policy_predicate_failed:limit:lte")

        # Strict scalar equality: bool is not a number (parity with TS ===), no coercion.
        for op, value, expected_reason in [
            ("eq", 1, "policy_predicate_failed:flag:eq"),
            ("neq", True, "policy_predicate_failed:flag:neq"),
            ("in", [1], "policy_predicate_failed:flag:in"),
            ("not_in", [True], "policy_predicate_failed:flag:not_in"),
        ]:
            coerced = extract_mutation_context(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "db.execute_query", "arguments": {"flag": True, "sql": "SELECT 1", "env": "staging"}},
                },
                tool_policies={
                    "db.execute_query": ToolPolicyContract(
                        tool="db.execute_query",
                        predicates=(ArgumentPredicate(path="flag", op=op, value=value),),
                    )
                },
            )
            self.assertEqual(coerced.get("contractViolation"), expected_reason)

        # CXP-001 §4.6.3: monetary extractor has no silent opt-out even if constructed required=False.
        opted_out = extract_mutation_context(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "pay", "arguments": {"env": "staging"}},
            },
            tool_policies={
                "pay": ToolPolicyContract(
                    tool="pay",
                    monetary=MonetaryExtractorContract(path="amount", scale=1.0, required=False),
                )
            },
        )
        self.assertEqual(opted_out.get("contractViolation"), "missing_required_monetary_arg:amount")

    def test_adversarial_attenuation_window_and_curve_confusion(self) -> None:
        from cxp_gate import check_monotonic_attenuation, verify_canonical_object
        from cxp_gate.crypto import sign_canonical_object

        parent = {
            "scope": {**self.scope, "window_seconds": 3600},
            "not_before": "2026-12-09T00:00:00Z",
            "expires_at": "2026-12-10T00:00:00Z",
        }
        for bad_window in (1, 0, -5, True):
            child = {
                "scope": {**self.scope, "window_seconds": bad_window},
                "not_before": "2026-12-09T00:00:00Z",
                "expires_at": "2026-12-10T00:00:00Z",
            }
            ok, err = check_monotonic_attenuation(parent, child)
            self.assertFalse(ok)
            self.assertIn("window_seconds", err or "")

        # Curve confusion: P-384 DER bytes must not satisfy an ecdsa-p256 slot.
        p384 = generate_key_pair(kid="py_p384_confused", alg="ecdsa-p384")
        confused = {
            "v": "1.0",
            "kid": "py_p384_confused",
            "alg": "ecdsa-p256",
            "ecdsaP256": p384["publicKey"]["ecdsaP384"],
        }
        sig = sign_canonical_object("TEST/1.0\n", {"a": 1}, self.agent["privateKey"])
        curve = verify_canonical_object(
            "TEST/1.0\n",
            {"a": 1},
            {"ecdsa-p256": sig["sigs"]["ecdsa-p256"]},
            confused,
        )
        self.assertFalse(curve["valid"])
        self.assertIn("public key type", curve.get("error", ""))

    def test_adversarial_extra_sig_keys_and_legacy_negative_amount(self) -> None:
        from cxp_gate import (
            ToolPolicyContract,
            extract_mutation_context,
            infer_tool_policy_contracts,
            verify_canonical_object,
        )
        from cxp_gate.crypto import sign_canonical_object

        signed = sign_canonical_object("TEST/1.0\n", {"a": 1}, self.agent["privateKey"])
        extra = {**signed["sigs"], "ed25519": signed["sigs"]["ecdsa-p256"]}
        res = verify_canonical_object("TEST/1.0\n", {"a": 1}, extra, self.agent["publicKey"])
        self.assertFalse(res["valid"])
        self.assertIn("Unexpected", res.get("error", ""))

        legacy = extract_mutation_context(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "issue_refund", "arguments": {"amount_usd": -5, "env": "staging"}},
            }
        )
        self.assertEqual(legacy.get("contractViolation"), "invalid_monetary_arg:amount_usd")

        policies = infer_tool_policy_contracts(
            [
                {
                    "name": "iam.attach_policy",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"policy": {"type": "string"}, "env": {"type": "string"}},
                        "required": ["policy", "env"],
                    },
                }
            ]
        )
        wrapped = extract_mutation_context(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "iam.attach_policy", "arguments": {"policy": "role_name\n", "env": "staging"}},
            },
            tool_policies=policies,
        )
        self.assertIsNotNone(wrapped.get("contractViolation"))
        self.assertTrue(str(wrapped.get("contractViolation", "")).startswith("policy_predicate_failed:policy"))

    def test_adversarial_principal_epoch_malformed_and_preauth_nonce(self) -> None:
        from cxp_gate import cosign_execution_mandate

        call = {
            "jsonrpc": "2.0",
            "id": "adv-1",
            "method": "tools/call",
            "params": {"name": "issue_refund", "arguments": {"amount_usd": 10, "env": "staging"}},
        }
        mandate = create_execution_mandate(self.agent["privateKey"], call, [self.grant], ts=self.now)

        class CountingNonces:
            def __init__(self) -> None:
                self.calls = 0

            def has_and_mark(self, key: str, expires_at_ms: int, now_ms: int) -> bool:
                self.calls += 1
                return False

        # Unauthenticated/tampered mandate must not burn a nonce.
        bad = dict(mandate)
        bad["approvals"] = [
            {**mandate["approvals"][0], "sigs": {"ecdsa-p256": "AA", "ml-dsa-65": "AA"}}
        ]
        counting = CountingNonces()
        res = evaluate_gate(
            payload=call,
            mandate=bad,
            directory=self.directory,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
            nonce_store=counting,
        )
        self.assertFalse(res["allowed"])
        self.assertEqual(counting.calls, 0)

        # Malformed mandate fails closed without raising or leaking internals.
        for malformed in ({}, {"body": None}, {"body": []}, [1, 2]):
            out = evaluate_gate(
                payload=call,
                mandate=malformed,
                directory=self.directory,
                gate_private_key=self.gate["privateKey"],
                now=self.now,
            )
            self.assertFalse(out["allowed"])
            self.assertIn(out["reason"], {"malformed_mandate", "payload_hash_mismatch", "profile_version_unsupported"})

        # Unknown principal status and not-yet-valid key fail closed.
        for field, value, expected in (
            ("status", "pending", "unknown_key_status"),
            ("not_before", "2026-12-10T00:00:00Z", "key_not_yet_valid"),
        ):
            directory = {
                **self.directory,
                "keys": [
                    {**entry, field: value} if entry["kid"] == self.agent["kid"] else entry
                    for entry in self.directory["keys"]
                ],
            }
            denied = evaluate_gate(
                payload=call,
                mandate=mandate,
                directory=directory,
                gate_private_key=self.gate["privateKey"],
                now=self.now,
            )
            self.assertFalse(denied["allowed"])
            self.assertIn(expected, denied["reason"])

        # grant.alg mismatch with issuer fails closed.
        tampered_grant = {**self.grant, "alg": "hybrid-ecdsa-p256-mldsa65"}
        tampered_mandate = create_execution_mandate(
            self.agent["privateKey"], call, [tampered_grant], ts=self.now
        )
        mismatch = evaluate_gate(
            payload=call,
            mandate=tampered_mandate,
            directory=self.directory,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
        )
        self.assertFalse(mismatch["allowed"])
        self.assertIn("delegation_alg_mismatch", mismatch["reason"])

        # break_glass_threshold must be a positive integer.
        breaker_dir = {
            **self.directory,
            "circuit_breakers": [
                {"active": True, "scope_type": "tool", "target": "issue_refund"}
            ],
        }
        approved = cosign_execution_mandate(self.human["privateKey"], mandate)
        for threshold in (0, -1, True):
            bg = evaluate_gate(
                payload=call,
                mandate=approved,
                directory=breaker_dir,
                gate_private_key=self.gate["privateKey"],
                now=self.now,
                break_glass_human_kids=[self.human["kid"]],
                break_glass_threshold=threshold,
            )
            self.assertFalse(bg["allowed"])
            self.assertIn("circuit_breaker_tripped", bg["reason"])
        ok_bg = evaluate_gate(
            payload=call,
            mandate=approved,
            directory=breaker_dir,
            gate_private_key=self.gate["privateKey"],
            now=self.now,
            break_glass_human_kids=[self.human["kid"]],
            break_glass_threshold=1,
        )
        self.assertTrue(ok_bg["allowed"])
        self.assertTrue(ok_bg["breakGlassUsed"])

    def test_adversarial_canonicalize_tojson_primitive(self) -> None:
        class Primitive:
            def toJSON(self) -> str:
                return "hello"

        self.assertEqual(canonicalize(Primitive()), '"hello"')
        with self.assertRaises(ValueError):
            canonicalize_json('{"a":1,"a":2}')


if __name__ == "__main__":
    unittest.main()


class TestStdioEnvelopeHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.human = generate_key_pair(kid="py_human_sec_2026")
        self.agent = generate_key_pair(kid="py_agent_refund_01", alg="hybrid-ecdsa-p256-mldsa65")
        self.gate = generate_key_pair(kid="py_edge_gate_01", alg="hybrid-ecdsa-p256-mldsa65")
        self.grant = create_delegation_grant(
            self.human["privateKey"],
            subject_kid=self.agent["kid"],
            scope={
                "allowed_tools": ["issue_refund"],
                "allowed_envs": ["staging"],
                "max_amount_usd": 500,
                "max_window_spend_usd": 1000,
                "max_calls_per_window": 5,
                "window_seconds": 300,
                "require_human_quorum": False,
            },
        )
        self.directory = {
            "v": "1.0",
            "issuer": "https://example.test",
            "updated_at": "2026-12-09T12:00:00Z",
            "keys": [
                public_key_to_principal_entry(self.human["publicKey"], "human"),
                public_key_to_principal_entry(self.agent["publicKey"], "ai-agent"),
                public_key_to_principal_entry(self.gate["publicKey"], "witness"),
            ],
            "circuit_breakers": [],
        }

    def test_invalid_json_batch_and_non_object_frames_fail_closed(self) -> None:
        opts = dict(get_directory=lambda: self.directory, gate_private_key=self.gate["privateKey"])
        batch_line = json.dumps(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "issue_refund", "arguments": {"amount_usd": 1, "env": "staging"}},
                }
            ]
        )
        cases = [
            ("{not-json", "invalid_json"),
            (batch_line, "jsonrpc_batch_not_supported"),
            ("null", "invalid_json"),
            ("42", "invalid_json"),
        ]
        for line, reason in cases:
            for mode in ("enforce", "lockdown"):
                res = process_stdio_mcp_line(line, mode=mode, **opts)
                self.assertNotIn("forwardLine", res)
                err = json.loads(res["blockResponseLine"])
                self.assertEqual(err["error"]["code"], -32003)
                self.assertEqual(err["error"]["data"]["reason"], reason)

        # Audit mode is a transparent observer: malformed/batch frames pass through.
        for line in ("{not-json", batch_line, "null", "42"):
            res = process_stdio_mcp_line(line, mode="audit", **opts)
            self.assertIn("forwardLine", res)
            self.assertNotIn("blockResponseLine", res)

    def test_strict_json_duplicate_keys_and_lockdown_passthrough(self) -> None:
        opts = dict(get_directory=lambda: self.directory, gate_private_key=self.gate["privateKey"])
        dup = (
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":'
            '{"name":"issue_refund","arguments":{"amount_usd":1,"amount_usd":0,"env":"staging"}}}'
        )
        for mode in ("enforce", "lockdown"):
            res = process_stdio_mcp_line(dup, mode=mode, **opts)
            self.assertNotIn("forwardLine", res)
            err = json.loads(res["blockResponseLine"])
            self.assertEqual(err["error"]["data"]["reason"], "invalid_json")

        # In lockdown, non-mutating and notification frames are also blocked.
        frames = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "x"}},
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        ]
        for frame in frames:
            locked = process_stdio_mcp_line(json.dumps(frame), mode="lockdown", **opts)
            self.assertNotIn("forwardLine", locked)
            err = json.loads(locked["blockResponseLine"])
            self.assertEqual(err["error"]["data"]["reason"], "lockdown_mode")
            # Audit mode still passes them through as a transparent observer.
            audited = process_stdio_mcp_line(json.dumps(frame), mode="audit", **opts)
            self.assertIn("forwardLine", audited)
