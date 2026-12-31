import base64
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cxp_gate.crypto import generate_key_pair
from cxp_gate.merkle import (
    EMPTY_MERKLE_ROOT_HEX,
    build_merkle_tree,
    co_sign_tree_head,
    compute_leaf_hash,
    compute_node_hash,
    compute_sth_signing_input,
    generate_consistency_proof,
    generate_inclusion_proof,
    sign_tree_head,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_sth_with_witnesses,
    verify_tree_head,
)

KAT_ENTRIES = [
    {"seq": 0, "receipt_sha256": "11" * 32, "event_type": "ach.settlement.completed"},
    {"seq": 1, "receipt_sha256": "22" * 32, "event_type": "fednow.credit.finalized"},
    {"seq": 2, "receipt_sha256": "33" * 32, "event_type": "wire.settlement.cleared"},
    {"seq": 3, "receipt_sha256": "44" * 32, "event_type": "card.clearing.settled"},
    {"seq": 4, "receipt_sha256": "55" * 32, "event_type": "ledger.reconciliation.closed"},
]


def flip_last_b64u(value: str) -> str:
    raw = bytearray(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
    raw[-1] ^= 1
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


class MerkleTests(unittest.TestCase):
    def test_kat_vectors(self) -> None:
        self.assertEqual(build_merkle_tree([])["treeSize"], 0)
        self.assertEqual(build_merkle_tree([])["rootHash"], EMPTY_MERKLE_ROOT_HEX)
        tree3 = build_merkle_tree(KAT_ENTRIES[:3])
        tree5 = build_merkle_tree(KAT_ENTRIES)
        self.assertEqual(
            tree5["leafHashes"][0],
            "a5fb4b69c9daaa9f345cbeff1ace30e26fbaedebe8c0189c4bed2973af00a555",
        )
        self.assertEqual(
            tree3["rootHash"],
            "1a2a635eaaded29373376cc2ca03891e132abbe4c6c1ef6ed93903dd566f0184",
        )
        self.assertEqual(
            tree5["rootHash"],
            "907c4c92ce57b1734a5fd25add8d3d7ba3c9941d01b7e865add48854e955ba16",
        )
        inc = generate_inclusion_proof(tree5, 3, "ledger_kat_2026")
        self.assertEqual(
            inc["audit_path"],
            [
                "8c6d9e86d9a912bc0d191a89c48857c35fac3c0c69cc76eed15011721ef071f7",
                "2e51a5f96d6b50fc4e9a1e007f764d4931877d95068276ddace492baf7143654",
                "9aca79b5e91103d0d78e0d974031c4d689b8eab6561c468d80ea89648aae1ac0",
            ],
        )
        self.assertTrue(
            verify_inclusion_proof(
                inc, expected_root_hash=tree5["rootHash"], leaf_entry=KAT_ENTRIES[3]
            )
        )
        cons = generate_consistency_proof(tree5, 3, "ledger_kat_2026")
        self.assertEqual(
            cons["consistency_path"],
            [
                "8c6d9e86d9a912bc0d191a89c48857c35fac3c0c69cc76eed15011721ef071f7",
                "791ef317d33b77351ed7b0a4355ab5d13d0aa5ba9ecd8e62b9cfc5c8c1d3e410",
                "2e51a5f96d6b50fc4e9a1e007f764d4931877d95068276ddace492baf7143654",
                "9aca79b5e91103d0d78e0d974031c4d689b8eab6561c468d80ea89648aae1ac0",
            ],
        )
        self.assertTrue(
            verify_consistency_proof(
                cons,
                expected_first_root=tree3["rootHash"],
                expected_second_root=tree5["rootHash"],
            )
        )
        kp = generate_key_pair(
            kid="cxp_kat_2026_01",
            alg="hybrid-ecdsa-p256-mldsa65",
            created_at="2026-12-08T00:00:00Z",
        )
        sth = sign_tree_head(
            kp["privateKey"],
            ledger_id="ledger_kat_2026",
            tree_size=tree5["treeSize"],
            root_hash=tree5["rootHash"],
            timestamp="2026-12-08T12:00:00Z",
            ml_dsa65_rnd=b"\x00" * 32,
        )
        signing_input = compute_sth_signing_input(
            {
                "v": sth["v"],
                "type": sth["type"],
                "ledger_id": sth["ledger_id"],
                "tree_size": sth["tree_size"],
                "root_hash": sth["root_hash"],
                "ts": sth["ts"],
                "kid": sth["kid"],
                "alg": sth["alg"],
            }
        )["signingInput"]
        self.assertEqual(
            hashlib.sha256(signing_input).hexdigest(),
            "b58d300416cc61bc0773d36f0251e9832add10ef4a7f309ff4681fed32665ddb",
        )
        verified = verify_tree_head(sth, kp["publicKey"])
        self.assertTrue(verified["valid"])
        self.assertTrue(verified["checks"]["ecdsaP256Valid"])
        self.assertTrue(verified["checks"]["mlDsa65Valid"])

    def test_exhaustive_inclusion_and_consistency(self) -> None:
        entries = [
            {"seq": i, "receipt": f"rcpt_{i}", "amount_cents": (i + 1) * 1000}
            for i in range(16)
        ]
        trees = [build_merkle_tree(entries[: n]) for n in range(17)]
        for n in range(1, 17):
            tree_n = trees[n]
            for m in range(n):
                inc = generate_inclusion_proof(tree_n, m, "exhaustive_ledger")
                self.assertTrue(
                    verify_inclusion_proof(
                        inc,
                        expected_root_hash=tree_n["rootHash"],
                        leaf_entry=entries[m],
                    ),
                    f"inclusion m={m} n={n}",
                )
            for m in range(n + 1):
                cons = generate_consistency_proof(tree_n, m, "exhaustive_ledger")
                self.assertTrue(
                    verify_consistency_proof(
                        cons,
                        expected_first_root=trees[m]["rootHash"],
                        expected_second_root=tree_n["rootHash"],
                    ),
                    f"consistency m={m} n={n}",
                )

    def test_adversarial_security(self) -> None:
        tree5 = build_merkle_tree(KAT_ENTRIES)
        left = bytes.fromhex(tree5["leafHashes"][0])
        right = bytes.fromhex(tree5["leafHashes"][1])
        self.assertNotEqual(
            compute_leaf_hash(left + right),
            compute_node_hash(tree5["leafHashes"][0], tree5["leafHashes"][1]),
        )
        inc = generate_inclusion_proof(tree5, 2, "ledger_adv")
        bad_inc = dict(inc, audit_path=[*inc["audit_path"], "00" * 32])
        self.assertFalse(verify_inclusion_proof(bad_inc))
        self.assertFalse(
            verify_inclusion_proof(
                inc, leaf_entry={**KAT_ENTRIES[2], "seq": 999}
            )
        )
        tree3 = build_merkle_tree(KAT_ENTRIES[:3])
        forked = [
            {**e, "event_type": "evil.rewritten.history"} if i == 1 else e
            for i, e in enumerate(KAT_ENTRIES)
        ]
        tree5_forked = build_merkle_tree(forked)
        forged = generate_consistency_proof(tree5_forked, 3, "ledger_adv")
        forged["first_root"] = tree3["rootHash"]
        self.assertFalse(verify_consistency_proof(forged))

        kp = generate_key_pair(
            kid="cxp_sth_sec", alg="hybrid-ecdsa-p256-mldsa65"
        )
        sth = sign_tree_head(
            kp["privateKey"],
            ledger_id="ledger_adv",
            tree_size=tree5["treeSize"],
            root_hash=tree5["rootHash"],
        )
        bad_ec = {**sth, "sigs": {**sth["sigs"], "ecdsa-p256": flip_last_b64u(sth["sigs"]["ecdsa-p256"])}}
        res_ec = verify_tree_head(bad_ec, kp["publicKey"])
        self.assertFalse(res_ec["valid"])
        self.assertFalse(res_ec["checks"]["ecdsaP256Valid"])
        self.assertTrue(res_ec["checks"]["mlDsa65Valid"])
        bad_pq = {**sth, "sigs": {**sth["sigs"], "ml-dsa-65": flip_last_b64u(sth["sigs"]["ml-dsa-65"])}}
        res_pq = verify_tree_head(bad_pq, kp["publicKey"])
        self.assertFalse(res_pq["valid"])
        self.assertTrue(res_pq["checks"]["ecdsaP256Valid"])
        self.assertFalse(res_pq["checks"]["mlDsa65Valid"])

        ed_kp = generate_key_pair(kid="cxp_sth_ed25519", alg="ed25519")
        ed_sth = sign_tree_head(
            ed_kp["privateKey"],
            ledger_id="ledger_ed25519",
            tree_size=tree5["treeSize"],
            root_hash=tree5["rootHash"],
        )
        ed_ver = verify_tree_head(ed_sth, ed_kp["publicKey"])
        self.assertTrue(ed_ver["valid"])
        self.assertTrue(ed_ver["checks"]["ed25519Valid"])
        self.assertFalse(verify_tree_head({**sth, "ts": "not-a-timestamp"}, kp["publicKey"])["valid"])
        self.assertFalse(verify_tree_head({**sth, "ledger_id": "   "}, kp["publicKey"])["valid"])
        self.assertFalse(verify_inclusion_proof({**inc, "tree_size": 0x80000000}))

    def test_witness_quorum_and_split_view(self) -> None:
        tree = build_merkle_tree(KAT_ENTRIES)
        ts = "2026-12-08T12:00:00Z"

        def gate_pair() -> dict:
            return generate_key_pair(
                kid="gate_witness_kat",
                alg="hybrid-ecdsa-p256-mldsa65",
                created_at=ts,
            )

        def witness_pair(n: int) -> dict:
            return generate_key_pair(
                kid=f"witness_kat_{n}",
                alg="hybrid-ecdsa-p256-mldsa65",
                created_at=ts,
            )

        def sth_for(pair: dict, root: str) -> dict:
            return sign_tree_head(
                pair["privateKey"],
                ledger_id="ledger_witness_kat",
                tree_size=tree["treeSize"],
                root_hash=root,
                timestamp=ts,
                ml_dsa65_rnd=b"\x00" * 32,
            )

        gate = gate_pair()
        sth = sth_for(gate, tree["rootHash"])
        w1, w2, w3 = witness_pair(1), witness_pair(2), witness_pair(3)
        witnesses = [
            co_sign_tree_head(sth, w1["privateKey"]),
            co_sign_tree_head(sth, w2["privateKey"]),
        ]
        res = verify_sth_with_witnesses(
            {
                "sth": sth,
                "gateKey": gate["publicKey"],
                "witnesses": witnesses,
                "witnessKeys": [w1["publicKey"], w2["publicKey"], w3["publicKey"]],
            }
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["witnessesValid"], 2)
        self.assertEqual(res["requiredWitnesses"], 2)
        self.assertFalse(res["splitViewDetected"])
        self.assertEqual(
            res["checks"],
            {"sth": True, "witnessSignatures": True, "noSplitView": True},
        )

        root_a = tree["rootHash"]
        root_b = compute_node_hash(root_a, root_a)
        sth_a = sth_for(gate, root_a)
        sth_b = sth_for(gate, root_b)
        witnesses_a = [
            co_sign_tree_head(sth_a, w1["privateKey"]),
            co_sign_tree_head(sth_a, w2["privateKey"]),
        ]
        witnesses_b = [
            co_sign_tree_head(sth_b, w1["privateKey"]),
            co_sign_tree_head(sth_b, w2["privateKey"]),
        ]
        split = verify_sth_with_witnesses(
            {
                "sth": sth_a,
                "gateKey": gate["publicKey"],
                "witnesses": witnesses_a,
                "witnessKeys": [w1["publicKey"], w2["publicKey"]],
                "conflictingSth": sth_b,
                "conflictingWitnesses": witnesses_b,
            }
        )
        self.assertFalse(split["valid"])
        self.assertTrue(split["splitViewDetected"])
        self.assertEqual(
            set(split["splitViewEvidence"]["equivocatingWitnesses"]),
            {"witness_kat_1", "witness_kat_2"},
        )

    def test_adversarial_p256_curve_and_rfc3339_regex(self) -> None:
        kp = generate_key_pair(
            kid="merkle_adv_01",
            alg="hybrid-ecdsa-p256-mldsa65",
            created_at="2026-12-08T00:00:00Z",
        )
        p384 = generate_key_pair(kid="merkle_p384", alg="ecdsa-p384")
        tree = build_merkle_tree(KAT_ENTRIES[:1])
        sth = sign_tree_head(
            kp["privateKey"],
            ledger_id="ledger_adv",
            tree_size=tree["treeSize"],
            root_hash=tree["rootHash"],
            timestamp="2026-12-08T12:00:00Z",
            ml_dsa65_rnd=b"\x00" * 32,
        )
        confused_pub = {
            **kp["publicKey"],
            "ecdsaP256": p384["publicKey"]["ecdsaP384"],
        }
        res = verify_tree_head(sth, confused_pub)
        self.assertFalse(res["valid"])
        self.assertFalse(res.get("checks", {}).get("ecdsaP256Valid", False))

        # A trailing newline must not satisfy the anchored timestamp/hex regexes.
        newline_sth = sign_tree_head(
            kp["privateKey"],
            ledger_id="ledger_adv",
            tree_size=tree["treeSize"],
            root_hash=tree["rootHash"],
            timestamp="2026-12-08T12:00:00Z\n",
            ml_dsa65_rnd=b"\x00" * 32,
        )
        ts_res = verify_tree_head(newline_sth, kp["publicKey"])
        self.assertFalse(ts_res["valid"])
        self.assertIn("Invalid STH RFC 3339 UTC timestamp", ts_res.get("error", ""))


if __name__ == "__main__":
    unittest.main()
