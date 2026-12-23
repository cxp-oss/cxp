"""Cross-language KAT parity and stdio wrap CLI tests."""

from __future__ import annotations

import json
import os
import shutil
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


if __name__ == "__main__":
    unittest.main()
