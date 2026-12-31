"""Cross-language KAT parity and stdio wrap CLI tests."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "packages" / "python"))

from cxp_gate import (  # noqa: E402
    InMemoryNonceStore,
    InMemoryVelocityTracker,
    canonicalize,
    canonicalize_to_bytes,
    create_delegation_grant,
    create_execution_mandate,
    evaluate_gate,
    extract_mutation_context,
    generate_key_pair,
    sha256_hex,
    verify_execution_receipt,
)
from cxp_gate.cli import (  # noqa: E402
    create_frame_signer,
    resolve_wrap_store,
)
from cxp_gate.guard import GuardConfigurationError  # noqa: E402

KAT_DIR = ROOT / "specs" / "kat"
NEGATIVE_VECTOR = ROOT / "specs" / "conformance" / "negative-canonical.json"


def _find_node() -> str:
    override = os.environ.get("CXP_NODE_BIN")
    if override and os.path.exists(override):
        return override
    found = shutil.which("node")
    if not found:
        raise unittest.SkipTest("node executable not available")
    return found


def _py_evaluate_fixture(doc: dict) -> dict:
    grant = create_delegation_grant(
        doc["keys"]["human"]["privateKey"],
        doc["keys"]["agent"]["privateKey"]["kid"],
        doc["scope"],
        grant_id=doc["grant"]["grant_id"],
        not_before=doc["grant"]["not_before"],
        expires_at=doc["grant"]["expires_at"],
    )
    mandate = create_execution_mandate(
        doc["keys"]["agent"]["privateKey"],
        doc["payload"],
        delegation_chain=[grant],
        ts=doc["mandate"]["ts"],
        nonce=doc["mandate"]["nonce"],
        mandate_id=doc["mandate"]["mandate_id"],
        ttl_seconds=doc["mandate"]["ttl_seconds"],
    )
    return evaluate_gate(
        payload=doc["payload"],
        mandate=mandate,
        directory=doc["directory"],
        gate_private_key=doc["keys"]["gate"]["privateKey"],
        now=doc["now"],
        velocity_tracker=InMemoryVelocityTracker(),
        nonce_store=InMemoryNonceStore(),
        require_human_quorum_by_default=False,
    )


class KatParityTests(unittest.TestCase):
    def test_fixtures_canonical_hashes_and_python_receipts(self) -> None:
        files = sorted(KAT_DIR.glob("*.json"))
        self.assertEqual(len(files), 4)
        for path in files:
            doc = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(canonicalize(doc["payload"]), doc["expected"]["canonical_payload"])
            self.assertEqual(
                sha256_hex(canonicalize_to_bytes(doc["payload"])),
                doc["expected"]["payload_sha256"],
            )
            self.assertEqual(
                extract_mutation_context(doc["payload"])["mutationSha256"],
                doc["expected"]["mutation_sha256"],
            )
            res = _py_evaluate_fixture(doc)
            self.assertTrue(res["allowed"], f"{doc['id']}: {res.get('reason')}")
            self.assertEqual(res["decision"], "ALLOW")
            verified = verify_execution_receipt(
                res["receipt"], doc["keys"]["gate"]["publicKey"]
            )
            self.assertTrue(verified["valid"], f"{doc['id']}: {verified}")
            self.assertEqual(verified["receiptSha256"], res["receiptSha256"])

    def test_negative_conformance_vector_rejected(self) -> None:
        doc = json.loads(NEGATIVE_VECTOR.read_text(encoding="utf-8"))
        self.assertNotEqual(
            canonicalize(doc["payload"]),
            doc["expected"]["canonical_payload"],
            f"{doc['id']}: canonical must mismatch",
        )
        self.assertNotEqual(
            sha256_hex(canonicalize_to_bytes(doc["payload"])),
            doc["expected"]["payload_sha256"],
            f"{doc['id']}: hash must mismatch",
        )

    def test_cross_language_receipt_verification_and_hash_equality(self) -> None:
        node = _find_node()
        docs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(KAT_DIR.glob("*.json"))]
        py_results = []
        for doc in docs:
            res = _py_evaluate_fixture(doc)
            py_results.append(
                {
                    "id": doc["id"],
                    "receipt": res["receipt"],
                    "receiptSha256": res["receiptSha256"],
                    "gatePublicKey": doc["keys"]["gate"]["publicKey"],
                }
            )
        script = r"""
import { readFileSync, readdirSync } from "node:fs";
import { canonicalize } from "./packages/canonicalize/src/index.ts";
import {
  createDelegationGrant, createExecutionMandate, evaluateGate,
  InMemoryNonceStore, InMemoryVelocityTracker, verifyExecutionReceipt,
} from "./packages/gate/src/index.ts";
let raw = "";
for await (const chunk of process.stdin) raw += chunk;
const input = JSON.parse(raw);
const dir = "specs/kat";
const docs = readdirSync(dir).filter(f => f.endsWith(".json")).sort()
  .map(f => JSON.parse(readFileSync(`${dir}/${f}`, "utf8")));
const checked = [];
const nodeReceipts = [];
for (const item of input.pyReceipts) {
  const v = verifyExecutionReceipt(item.receipt, item.gatePublicKey);
  checked.push({
    id: item.id, valid: v.valid, sha: v.receiptSha256,
    expectedSha: item.receiptSha256, error: v.error ?? null,
  });
}
for (const doc of docs) {
  const grant = createDelegationGrant(doc.keys.human.privateKey, {
    subjectKid: doc.keys.agent.privateKey.kid,
    scope: doc.scope,
    grantId: doc.grant.grant_id,
    notBefore: doc.grant.not_before,
    expiresAt: doc.grant.expires_at,
  });
  const mandate = createExecutionMandate(doc.keys.agent.privateKey, doc.payload, {
    delegationChain: [grant],
    ts: doc.mandate.ts,
    nonce: doc.mandate.nonce,
    mandateId: doc.mandate.mandate_id,
    ttlSeconds: doc.mandate.ttl_seconds,
  });
  const res = evaluateGate({
    payload: doc.payload, mandate, directory: doc.directory,
    gatePrivateKey: doc.keys.gate.privateKey, now: doc.now,
    nonceStore: new InMemoryNonceStore(),
    velocityTracker: new InMemoryVelocityTracker(),
    requireHumanQuorumByDefault: false,
  });
  nodeReceipts.push({
    id: doc.id, allowed: res.allowed, receipt: res.receipt,
    receiptSha256: res.receiptSha256,
    gatePublicKey: doc.keys.gate.publicKey,
    canonicalOk: canonicalize(doc.payload) === doc.expected.canonical_payload,
  });
}
process.stdout.write(JSON.stringify({ checked, nodeReceipts }));
"""
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script],
            cwd=str(ROOT),
            input=json.dumps({"pyReceipts": py_results}),
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        for item in out["checked"]:
            self.assertTrue(item["valid"], f"{item['id']}: {item.get('error')}")
            self.assertEqual(item["sha"], item["expectedSha"])
        for item in out["nodeReceipts"]:
            self.assertTrue(item["allowed"])
            self.assertTrue(item["canonicalOk"])
            verified = verify_execution_receipt(item["receipt"], item["gatePublicKey"])
            self.assertTrue(verified["valid"], item["id"])
            self.assertEqual(verified["receiptSha256"], item["receiptSha256"])


FAKE_MCP_SERVER = r"""
import json, sys
for line in sys.stdin:
    line = line.rstrip("\n")
    if not line:
        continue
    try:
        obj = json.loads(line)
    except Exception:
        obj = {"raw": line}
    if "id" in obj:
        out = {"jsonrpc": "2.0", "id": obj["id"], "result": {"received": obj}}
    else:
        out = {"jsonrpc": "2.0", "result": {"received": obj}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"""


class WrapCliTests(unittest.TestCase):
    def test_wrap_signs_tools_call_and_passes_lifecycle(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "packages" / "python")
        frames = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "issue_refund", "arguments": {"amount_usd": 10}},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ]
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "cxp_gate.cli",
                "wrap",
                "--store",
                "memory",
                "--pq",
                "compliance",
                "--",
                sys.executable,
                "-c",
                FAKE_MCP_SERVER,
            ],
            input="".join(json.dumps(f) + "\n" for f in frames),
            capture_output=True,
            text=True,
            env=env,
            cwd=str(ROOT),
            timeout=30,
            check=True,
        )
        outputs = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(outputs), 3)
        self.assertNotIn("_meta", outputs[0]["result"]["received"]["params"])
        signed_params = outputs[1]["result"]["received"]["params"]
        self.assertIn("cxp_mandate", signed_params["_meta"])
        self.assertIn("ml-dsa-65", signed_params["_meta"]["cxp_mandate"]["approvals"][0]["sigs"])
        self.assertNotIn("_meta", outputs[2]["result"]["received"].get("params", {}))

    def test_wrap_rejects_classical_missing_env_and_bad_store(self) -> None:
        with self.assertRaises(GuardConfigurationError):
            create_frame_signer(pq="classical")
        with self.assertRaises(GuardConfigurationError):
            create_frame_signer(key="env:CXP_TEST_MISSING_KEY_ABC")
        with self.assertRaises(GuardConfigurationError):
            resolve_wrap_store("mysql://example.invalid/db")
        kp = generate_key_pair(kid="wrap_hybrid_agent", alg="hybrid-ecdsa-p256-mldsa65")
        os.environ["CXP_TEST_WRAP_KEY"] = json.dumps({"privateKey": kp["privateKey"]})
        try:
            signer = create_frame_signer(key="env:CXP_TEST_WRAP_KEY")
            line = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "lookup_order", "arguments": {"id": "1"}},
                }
            )
            signed = signer.sign_line(line)
            self.assertIsNotNone(signed)
            frame = json.loads(signed)
            mandate = frame["params"]["_meta"]["cxp_mandate"]
            self.assertEqual(mandate["body"]["executor_kid"], "wrap_hybrid_agent")
            self.assertIsNone(signer.sign_line(signed))
        finally:
            os.environ.pop("CXP_TEST_WRAP_KEY", None)

    def test_wrap_fails_closed_and_never_forwards_when_signing_throws(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "packages" / "python")
        frame = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "issue_refund", "arguments": {"amount_usd": 10}},
            }
        )
        with tempfile.TemporaryDirectory(prefix="cxp-py-wrap-failclosed-") as tmp:
            key_path = Path(tmp) / "bad-key.json"
            key_path.write_text(
                json.dumps(
                    {
                        "privateKey": {
                            "kid": "bad_key",
                            "alg": "hybrid-ecdsa-p256-mldsa65",
                            "ecdsaP256": "not-base64",
                            "mlDsa65": "not-base64",
                        }
                    }
                ),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "cxp_gate.cli",
                    "wrap",
                    "--store",
                    "memory",
                    "--pq",
                    "compliance",
                    "--key",
                    str(key_path),
                    "--",
                    sys.executable,
                    "-c",
                    FAKE_MCP_SERVER,
                ],
                input=frame + "\n",
                capture_output=True,
                text=True,
                env=env,
                cwd=str(ROOT),
                timeout=30,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("failed to sign frame", proc.stderr)
        self.assertEqual(proc.stdout.strip(), "")
        self.assertNotIn("issue_refund", proc.stdout)

    def test_wrap_key_file_path_cnsa20_and_ttl(self) -> None:
        kp = generate_key_pair(kid="wrap_cnsa_agent", alg="hybrid-ecdsa-p384-mldsa87")
        with tempfile.TemporaryDirectory(prefix="cxp-py-wrap-") as tmp:
            key_path = Path(tmp) / "key.json"
            key_path.write_text(
                json.dumps({"privateKey": kp["privateKey"]}), encoding="utf-8"
            )
            signer = create_frame_signer(
                pq="cnsa20", key=str(key_path), ttl_seconds=30
            )
            line = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {"name": "lookup_order", "arguments": {"id": "1"}},
                }
            )
            signed = signer.sign_line(line)
            self.assertIsNotNone(signed)
            mandate = json.loads(signed)["params"]["_meta"]["cxp_mandate"]
            self.assertEqual(mandate["body"]["executor_kid"], "wrap_cnsa_agent")
            self.assertIn("ml-dsa-87", mandate["approvals"][0]["sigs"])
            body = mandate["body"]
            ttl = (
                datetime.fromisoformat(body["expires_at"].replace("Z", "+00:00"))
                - datetime.fromisoformat(body["ts"].replace("Z", "+00:00"))
            )
            self.assertEqual(int(ttl.total_seconds()), 30)
            with self.assertRaises(GuardConfigurationError):
                create_frame_signer(key=str(Path(tmp) / "missing.json"))
            with self.assertRaises(GuardConfigurationError):
                create_frame_signer(ttl_seconds=0)


class CliCommandTests(unittest.TestCase):
    def _run_cli(self, args: list[str], cwd: str | None = None):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "packages" / "python")
        return subprocess.run(
            [sys.executable, "-m", "cxp_gate", *args],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(cwd or ROOT),
            timeout=60,
        )

    def test_init_sign_inspect_golden_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cxp-py-cli-") as tmp:
            key_path = Path(tmp) / "key.json"
            init = self._run_cli(
                ["init", "--pq", "compliance", "--kid", "cli_agent", "--out", str(key_path)],
                cwd=tmp,
            )
            self.assertEqual(init.returncode, 0, init.stderr)
            init_out = json.loads(init.stdout)
            self.assertEqual(init_out["kid"], "cli_agent")
            self.assertEqual(init_out["alg"], "hybrid-ecdsa-p256-mldsa65")
            key_file = json.loads(key_path.read_text(encoding="utf-8"))
            self.assertEqual(key_file["privateKey"]["kid"], "cli_agent")
            self.assertEqual(key_file["delegationChain"], [])
            self.assertEqual(stat.S_IMODE(os.stat(key_path).st_mode), 0o600)

            inspect = self._run_cli(["inspect", "--key", str(key_path)])
            self.assertEqual(inspect.returncode, 0, inspect.stderr)
            info = json.loads(inspect.stdout)
            self.assertEqual(info["kind"], "key")
            self.assertTrue(info["hybrid"])
            self.assertEqual(info["principalClass"], "machine")

            sign = self._run_cli(
                [
                    "sign",
                    "--key",
                    str(key_path),
                    "--tool",
                    "issue_refund",
                    "--args",
                    '{"amount_usd":10}',
                    "--ttl-seconds",
                    "45",
                ]
            )
            self.assertEqual(sign.returncode, 0, sign.stderr)
            signed = json.loads(sign.stdout)
            mandate = signed["params"]["_meta"]["cxp_mandate"]
            self.assertEqual(mandate["body"]["executor_kid"], "cli_agent")
            ttl = (
                datetime.fromisoformat(
                    mandate["body"]["expires_at"].replace("Z", "+00:00")
                )
                - datetime.fromisoformat(mandate["body"]["ts"].replace("Z", "+00:00"))
            )
            self.assertEqual(int(ttl.total_seconds()), 45)
            default_sign = self._run_cli(
                [
                    "sign",
                    "--key",
                    str(key_path),
                    "--tool",
                    "issue_refund",
                    "--args",
                    '{"amount_usd":10}',
                ]
            )
            self.assertEqual(default_sign.returncode, 0, default_sign.stderr)
            default_mandate = json.loads(default_sign.stdout)["params"]["_meta"]["cxp_mandate"]
            default_ttl = (
                datetime.fromisoformat(
                    default_mandate["body"]["expires_at"].replace("Z", "+00:00")
                )
                - datetime.fromisoformat(default_mandate["body"]["ts"].replace("Z", "+00:00"))
            )
            self.assertEqual(int(default_ttl.total_seconds()), 60)

    def test_verify_receipt_subcommand_and_inspect_receipt(self) -> None:
        doc = json.loads(
            sorted(KAT_DIR.glob("*.json"))[0].read_text(encoding="utf-8")
        )
        res = _py_evaluate_fixture(doc)
        with tempfile.TemporaryDirectory(prefix="cxp-py-verify-") as tmp:
            receipt_path = Path(tmp) / "receipt.json"
            principals_path = Path(tmp) / "principals.json"
            receipt_path.write_text(json.dumps(res["receipt"]), encoding="utf-8")
            principals_path.write_text(json.dumps(doc["directory"]), encoding="utf-8")
            verify = self._run_cli(
                [
                    "verify",
                    "receipt",
                    "--receipt",
                    str(receipt_path),
                    "--principals",
                    str(principals_path),
                    "--mode",
                    "live",
                    "--now",
                    doc["now"],
                ]
            )
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertTrue(json.loads(verify.stdout)["valid"])
            inspect = self._run_cli(["inspect", "--receipt", str(receipt_path)])
            self.assertEqual(inspect.returncode, 0, inspect.stderr)
            summary = json.loads(inspect.stdout)
            self.assertEqual(summary["kind"], "receipt")
            self.assertEqual(summary["decision"], "ALLOW")
            self.assertEqual(summary["tool"], doc["payload"]["params"]["name"])
            bogus = self._run_cli(["verify", "bogus"])
            self.assertEqual(bogus.returncode, 1)

    def test_cli_diagnostics_and_polish(self) -> None:
        version = self._run_cli(["--version"])
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertIn("0.5.0", version.stdout)
        top_help = self._run_cli(["--help"])
        self.assertEqual(top_help.returncode, 0, top_help.stderr)
        self.assertIn("Version: 0.5.0", top_help.stdout)
        self.assertIn("--version", top_help.stdout)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "packages" / "python")
        legacy_help = subprocess.run(
            [sys.executable, "-m", "cxp_gate.cli", "--help"],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(ROOT),
            timeout=60,
        )
        self.assertEqual(legacy_help.returncode, 0, legacy_help.stderr)
        self.assertIn("Version: 0.5.0", legacy_help.stdout)
        self.assertIn("cxp wrap", legacy_help.stdout)
        self.assertIn("python -m cxp_gate", legacy_help.stdout)
        help_result = self._run_cli(["init", "--help"])
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("legal values: compliance or cnsa20", help_result.stdout)
        for subcommand in ("init", "sign", "wrap"):
            classical = self._run_cli([subcommand, "--pq", "classical"])
            self.assertEqual(classical.returncode, 2, subcommand)
            self.assertIn("invalid choice", classical.stderr)
            self.assertIn("compliance", classical.stderr)
            self.assertIn("cnsa20", classical.stderr)

        with tempfile.TemporaryDirectory(prefix="cxp-py-diagnostics-") as tmp:
            missing = self._run_cli(
                ["inspect", "--receipt", str(Path(tmp) / "missing.json")]
            )
            self.assertEqual(missing.returncode, 1)
            self.assertIn("could not read receipt file", missing.stderr)
            self.assertIn("(check the path)", missing.stderr)

            wrong_shape_path = Path(tmp) / "wrong-shape.json"
            wrong_shape_path.write_text(json.dumps({"not": "a receipt"}), encoding="utf-8")
            wrong_shape = self._run_cli(
                ["inspect", "--receipt", str(wrong_shape_path)]
            )
            self.assertEqual(wrong_shape.returncode, 1)
            self.assertIn("different shape", wrong_shape.stderr)

            deny_path = Path(tmp) / "deny.json"
            deny_path.write_text(
                json.dumps(
                    {
                        "body": {
                            "receipt_id": "rcpt_deny_1",
                            "decision": "DENY",
                            "reason": "amount_cap_exceeded",
                            "tool": "issue_refund",
                            "env": "staging",
                            "executor_kid": "agent_1",
                            "executor_type": "ai-agent",
                            "approver_kids": ["human_1"],
                            "mutation_sha256": "0" * 64,
                            "mandate_sha256": "0" * 64,
                            "gate_kid": "gate_1",
                            "ts": "2026-12-20T12:00:00Z",
                        }
                    }
                ),
                encoding="utf-8",
            )
            deny = self._run_cli(["inspect", "--receipt", str(deny_path)])
            self.assertEqual(deny.returncode, 0, deny.stderr)
            self.assertEqual(json.loads(deny.stdout)["decision"], "DENY")
            self.assertIn("denied: amount_cap_exceeded", deny.stderr)
            self.assertIn("→", deny.stderr)
            self.assertIn("max_amount_usd", deny.stderr)

    def test_mandate_signer_and_langgraph_adapter_parity(self) -> None:
        from cxp_gate import (
            CxpAdapterDeniedError,
            CxpMandateSigner,
            ToolWrapper,
            build_mcp_tool_call_payload,
            create_langgraph_tool_node as top_node,
            create_tool_wrapper,
            wrap_langgraph_tool as top_tool,
            wrap_langgraph_tools as top_tools,
        )
        from cxp_gate.adapters.langgraph import (
            create_langgraph_tool_node,
            wrap_langgraph_tool,
            wrap_langgraph_tools,
        )

        self.assertIs(wrap_langgraph_tool, top_tool)
        self.assertIs(wrap_langgraph_tools, top_tools)
        self.assertIs(create_langgraph_tool_node, top_node)

        kp = generate_key_pair(kid="signer_agent", alg="hybrid-ecdsa-p256-mldsa65")
        signer = CxpMandateSigner(kp["privateKey"], [])
        self.assertEqual(signer.ttl_seconds, 60)
        signed = signer.build_mcp_call(
            "issue_refund", {"amount_usd": 10}, rpc_id="signer-1"
        )
        self.assertEqual(signed["id"], "signer-1")
        raw_signed = dict(signed)
        params = dict(signed["params"])
        params.pop("_meta", None)
        raw_signed["params"] = params
        self.assertEqual(
            canonicalize(raw_signed),
            canonicalize(
                build_mcp_tool_call_payload(
                    "issue_refund", {"amount_usd": 10}, rpc_id="signer-1"
                )
            ),
        )
        self.assertTrue(signer.build_mcp_call("t", {})["id"].startswith("cxp_"))
        self.assertTrue(build_mcp_tool_call_payload("t", {})["id"].startswith("cxp_"))

        wrapper = create_tool_wrapper(
            "issue_refund",
            {
                "defaultScope": {
                    "allowed_tools": ["issue_refund"],
                    "allowed_envs": ["staging"],
                    "max_amount_usd": 50,
                    "max_window_spend_usd": 100,
                    "max_calls_per_window": 5,
                    "window_seconds": 300,
                    "require_human_quorum": False,
                }
            },
        )
        self.assertIsInstance(wrapper, ToolWrapper)
        self.assertEqual(wrapper.tool_name, "issue_refund")
        payload = wrapper.build_payload(amount_usd=10)
        self.assertEqual(
            payload["params"],
            {"name": "issue_refund", "arguments": {"amount_usd": 10}},
        )
        self.assertEqual(
            wrapper.intercept(amount_usd=10, env="staging"), "pass"
        )
        with self.assertRaises(CxpAdapterDeniedError):
            wrapper.enforce(amount_usd=500, env="staging")

        node = _find_node()
        script = (
            'import { buildMcpToolCallPayload } from "./packages/adapters/src/index.ts";'
            "process.stdout.write(JSON.stringify("
            'buildMcpToolCallPayload("issue_refund", { amount_usd: 10 }, { rpcId: "signer-1" })'
            "));"
        )
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(
            canonicalize(
                build_mcp_tool_call_payload(
                    "issue_refund", {"amount_usd": 10}, rpc_id="signer-1"
                )
            ),
            canonicalize(json.loads(proc.stdout)),
        )


class DiagnosticsParityTests(unittest.TestCase):
    def test_denial_hints_cover_adapter_and_policy_reasons(self) -> None:
        from cxp_gate.diagnostics import denial_hint

        cases = {
            "policy_predicate_failed:sql:not_regex": "predicate rejected an argument",
            "missing_required_arg:sql": "requires an argument that is missing",
            "missing_required_env_arg:env": "requires an env argument that is missing",
            "missing_required_monetary_arg:amount_usd": "requires an amount argument",
            "circuit_breaker_tripped:tools:refund": "circuit breaker is active",
            "amount_cap_exceeded": "max_amount_usd",
            "missing_cxp_mandate": "params._meta.cxp_mandate",
            "mandate_expired": "TTL elapsed",
            "mandate_replay_detected": "nonce was already consumed",
        }
        for reason, expected in cases.items():
            hint = denial_hint(reason)
            self.assertIsNotNone(hint, reason)
            self.assertIn(expected, hint, reason)


if __name__ == "__main__":
    unittest.main()
