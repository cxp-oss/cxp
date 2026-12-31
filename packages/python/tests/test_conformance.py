"""Shared JSON conformance fixtures consumed by both TS and Python."""

from __future__ import annotations

import json
import sys
import unittest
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
    public_key_to_principal_entry,
    sha256_hex,
    verify_execution_receipt,
)

CONFORMANCE_DIR = ROOT / "specs" / "conformance"


def _read(name: str) -> dict:
    return json.loads((CONFORMANCE_DIR / name).read_text(encoding="utf-8"))


def _sha(value: object) -> str:
    return sha256_hex(canonicalize_to_bytes(value))


def _run_scenario(doc: dict) -> tuple[dict, dict]:
    keys = doc["keys"]
    human = generate_key_pair(alg=keys["human_alg"], kid=keys["human_kid"])
    agent = generate_key_pair(alg=keys["agent_alg"], kid=keys["agent_kid"])
    gate = generate_key_pair(alg=keys["gate_alg"], kid=keys["gate_kid"])
    epoch = {
        "not_before": keys["key_not_before"],
        "not_after": keys["key_not_after"],
    }
    directory = {
        "v": "1.0",
        "issuer": "https://conformance.example.com",
        "updated_at": doc["now"],
        "keys": [
            public_key_to_principal_entry(human["publicKey"], "human", epoch),
            public_key_to_principal_entry(agent["publicKey"], "ai-agent", epoch),
            public_key_to_principal_entry(gate["publicKey"], "witness", epoch),
        ],
        "circuit_breakers": [],
    }
    grant = create_delegation_grant(
        human["privateKey"],
        keys["agent_kid"],
        doc["scope"],
        grant_id=doc["grant"]["grant_id"],
        not_before=doc["grant"]["not_before"],
        expires_at=doc["grant"]["expires_at"],
    )
    mandate = create_execution_mandate(
        agent["privateKey"],
        doc["payload"],
        delegation_chain=[grant],
        ts=doc["mandate"]["ts"],
        nonce=doc["mandate"]["nonce"],
        mandate_id=doc["mandate"]["mandate_id"],
        ttl_seconds=doc["mandate"]["ttl_seconds"],
    )
    result = evaluate_gate(
        payload=doc["payload"],
        mandate=mandate,
        directory=directory,
        gate_private_key=gate["privateKey"],
        now=doc["now"],
        nonce_store=InMemoryNonceStore(),
        velocity_tracker=InMemoryVelocityTracker(),
        require_human_quorum_by_default=False,
    )
    return gate, result


class ConformanceFixtureTests(unittest.TestCase):
    def test_shared_conformance_canonicalization(self) -> None:
        doc = _read("canonical.json")
        self.assertEqual(canonicalize(doc["payload"]), doc["expected"]["canonical_payload"])
        self.assertEqual(_sha(doc["payload"]), doc["expected"]["payload_sha256"])
        self.assertEqual(
            extract_mutation_context(doc["payload"])["mutationSha256"],
            doc["expected"]["mutation_sha256"],
        )

    def test_shared_conformance_execution_mandate_body(self) -> None:
        doc = _read("mandate.json")
        agent = generate_key_pair(alg=doc["alg"], kid=doc["executor_kid"])
        mandate = create_execution_mandate(
            agent["privateKey"],
            doc["payload"],
            mandate_id=doc["options"]["mandate_id"],
            nonce=doc["options"]["nonce"],
            ts=doc["options"]["ts"],
            ttl_seconds=doc["options"]["ttl_seconds"],
        )
        self.assertEqual(mandate["body"], doc["expected"]["body"])
        self.assertEqual(canonicalize(mandate["body"]), doc["expected"]["canonical_body"])
        self.assertEqual(_sha(mandate["body"]), doc["expected"]["body_sha256"])
        self.assertEqual(mandate["approvals"][0]["kid"], doc["executor_kid"])
        self.assertEqual(mandate["approvals"][0]["alg"], doc["alg"])

    def test_shared_conformance_allow_and_deny_receipts(self) -> None:
        for filename, expected_decision in (
            ("receipt.json", "ALLOW"),
            ("denial.json", "DENY"),
        ):
            doc = _read(filename)
            gate, result = _run_scenario(doc)
            self.assertEqual(result["decision"], expected_decision, doc["id"])
            self.assertEqual(result["allowed"], doc["expected"]["allowed"], doc["id"])
            self.assertEqual(result["reason"], doc["expected"]["reason"], doc["id"])

            body = result["receipt"]["body"]
            self.assertEqual(body["decision"], expected_decision, doc["id"])
            self.assertEqual(body["tool"], doc["expected"]["tool"], doc["id"])
            self.assertEqual(body["env"], doc["expected"]["env"], doc["id"])
            self.assertEqual(body["amount_usd"], doc["expected"]["amount_usd"], doc["id"])
            self.assertEqual(
                body["mutation_sha256"], doc["expected"]["mutation_sha256"], doc["id"]
            )
            self.assertEqual(
                body["executor_kid"], doc["expected"]["executor_kid"], doc["id"]
            )
            self.assertEqual(
                body["executor_type"], doc["expected"]["executor_type"], doc["id"]
            )
            self.assertEqual(body["gate_kid"], doc["expected"]["gate_kid"], doc["id"])
            if "approver_kids" in doc["expected"]:
                self.assertEqual(
                    body["approver_kids"], doc["expected"]["approver_kids"], doc["id"]
                )
            verified = verify_execution_receipt(
                result["receipt"], gate["publicKey"]
            )
            self.assertTrue(verified["valid"], f"{doc['id']}: {verified}")
            self.assertEqual(
                verified["receiptSha256"], result["receiptSha256"], doc["id"]
            )


if __name__ == "__main__":
    unittest.main()
