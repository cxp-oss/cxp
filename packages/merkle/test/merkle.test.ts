/**
 * @cxp-js/merkle — CXP-001 Known Answer Tests, Exhaustive Tree Matrix & Adversarial Security Suite
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { generateKeyPair } from "../../sign/src/index.ts";
import {
  EMPTY_MERKLE_ROOT_HEX,
  buildMerkleTree,
  computeLeafHash,
  computeNodeHash,
  computeSthSigningInput,
  coSignTreeHead,
  detectSthSplitView,
  generateConsistencyProof,
  generateInclusionProof,
  signTreeHead,
  verifyConsistencyProof,
  verifyInclusionProof,
  verifySthWithWitnesses,
  verifyTreeHead,
  type SignedTreeHead,
} from "../src/index.ts";

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function flipLastBase64UrlByte(b64u: string): string {
  const buf = Buffer.from(b64u, "base64url");
  buf[buf.length - 1] = (buf[buf.length - 1]! ^ 0x01) & 0xff;
  return buf.toString("base64url");
}

const KAT_ENTRIES = [
  { seq: 0, receipt_sha256: "11".repeat(32), event_type: "ach.settlement.completed" },
  { seq: 1, receipt_sha256: "22".repeat(32), event_type: "fednow.credit.finalized" },
  { seq: 2, receipt_sha256: "33".repeat(32), event_type: "wire.settlement.cleared" },
  { seq: 3, receipt_sha256: "44".repeat(32), event_type: "card.clearing.settled" },
  { seq: 4, receipt_sha256: "55".repeat(32), event_type: "ledger.reconciliation.closed" },
];

describe("@cxp-js/merkle — CXP-001 Verifiable Ledger Merkle Proofs & Hybrid STH", () => {
  it("KAT-MERKLE-01..04: Matches draft-cxp-ledger-00 §7 deterministic KAT vectors verbatim", () => {
    // KAT-MERKLE-01: Empty tree, leaf hashes & roots
    const emptyTree = buildMerkleTree([]);
    assert.equal(emptyTree.treeSize, 0);
    assert.equal(emptyTree.rootHash, EMPTY_MERKLE_ROOT_HEX);

    const tree3 = buildMerkleTree(KAT_ENTRIES.slice(0, 3));
    const tree5 = buildMerkleTree(KAT_ENTRIES);

    assert.equal(
      tree5.leafHashes[0],
      "a5fb4b69c9daaa9f345cbeff1ace30e26fbaedebe8c0189c4bed2973af00a555"
    );
    assert.equal(
      tree3.rootHash,
      "1a2a635eaaded29373376cc2ca03891e132abbe4c6c1ef6ed93903dd566f0184"
    );
    assert.equal(
      tree5.rootHash,
      "907c4c92ce57b1734a5fd25add8d3d7ba3c9941d01b7e865add48854e955ba16"
    );

    // KAT-MERKLE-02: Inclusion proof (leaf_index=3, tree_size=5)
    const inc = generateInclusionProof(tree5, 3, "ledger_kat_2026");
    assert.deepEqual(inc.audit_path, [
      "8c6d9e86d9a912bc0d191a89c48857c35fac3c0c69cc76eed15011721ef071f7",
      "2e51a5f96d6b50fc4e9a1e007f764d4931877d95068276ddace492baf7143654",
      "9aca79b5e91103d0d78e0d974031c4d689b8eab6561c468d80ea89648aae1ac0",
    ]);
    assert.equal(
      verifyInclusionProof(inc, {
        expectedRootHash: tree5.rootHash,
        leafEntry: KAT_ENTRIES[3],
      }),
      true
    );

    // KAT-MERKLE-03: Consistency proof (3 -> 5)
    const cons = generateConsistencyProof(tree5, 3, "ledger_kat_2026");
    assert.deepEqual(cons.consistency_path, [
      "8c6d9e86d9a912bc0d191a89c48857c35fac3c0c69cc76eed15011721ef071f7",
      "791ef317d33b77351ed7b0a4355ab5d13d0aa5ba9ecd8e62b9cfc5c8c1d3e410",
      "2e51a5f96d6b50fc4e9a1e007f764d4931877d95068276ddace492baf7143654",
      "9aca79b5e91103d0d78e0d974031c4d689b8eab6561c468d80ea89648aae1ac0",
    ]);
    assert.equal(
      verifyConsistencyProof(cons, {
        expectedFirstRoot: tree3.rootHash,
        expectedSecondRoot: tree5.rootHash,
      }),
      true
    );

    // KAT-MERKLE-04: Deterministic hybrid STH (Opt-in PQ Archival Compliance Tier)
    const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
    const kp = generateKeyPair({
      alg: "hybrid-ecdsa-p256-mldsa65",
      kid: "cxp_kat_2026_01",
      createdAt: "2026-12-08T00:00:00Z",
      mlDsa65Seed: seed,
    });
    const sth = signTreeHead(kp.privateKey, {
      ledgerId: "ledger_kat_2026",
      treeSize: tree5.treeSize,
      rootHash: tree5.rootHash,
      timestamp: "2026-12-08T12:00:00Z",
      mlDsa65Rnd: new Uint8Array(32),
    });

    const { signingInput } = computeSthSigningInput({
      v: sth.v,
      type: sth.type,
      ledger_id: sth.ledger_id,
      tree_size: sth.tree_size,
      root_hash: sth.root_hash,
      ts: sth.ts,
      kid: sth.kid,
      alg: sth.alg,
    });
    assert.equal(
      sha256Hex(signingInput),
      "b58d300416cc61bc0773d36f0251e9832add10ef4a7f309ff4681fed32665ddb"
    );

    const pqSigBytes = Buffer.from(sth.sigs["ml-dsa-65"]!, "base64url");
    assert.equal(
      pqSigBytes.subarray(0, 16).toString("hex"),
      "dab256038eb0796d61c8195353a587ab"
    );
    assert.equal(
      sha256Hex(pqSigBytes),
      "20a83268d2cae718aa4a7e086e5cd6eafaed7cf88dc5a7fa213e7d9d938f2853"
    );

    const verified = verifyTreeHead(sth, kp.publicKey);
    assert.equal(verified.valid, true);
    assert.equal(verified.checks.ecdsaP256Valid, true);
    assert.equal(verified.checks.mlDsa65Valid, true);
  });

  it("Exhaustive RFC 6962/9162 matrix: verifies all inclusion proofs (1..16) and all consistency pairs (0 <= m <= n <= 16)", () => {
    const entries = Array.from({ length: 16 }, (_, idx) => ({
      seq: idx,
      receipt: `rcpt_${idx}`,
      amount_cents: (idx + 1) * 1000,
    }));

    const trees = Array.from({ length: 17 }, (_, n) =>
      buildMerkleTree(entries.slice(0, n))
    );

    for (let n = 1; n <= 16; n++) {
      const treeN = trees[n]!;
      for (let m = 0; m < n; m++) {
        const inc = generateInclusionProof(treeN, m, "exhaustive_ledger");
        assert.equal(
          verifyInclusionProof(inc, {
            expectedRootHash: treeN.rootHash,
            leafEntry: entries[m],
          }),
          true,
          `Inclusion failed for m=${m}, n=${n}`
        );
      }

      for (let m = 0; m <= n; m++) {
        const cons = generateConsistencyProof(treeN, m, "exhaustive_ledger");
        assert.equal(
          verifyConsistencyProof(cons, {
            expectedFirstRoot: trees[m]!.rootHash,
            expectedSecondRoot: treeN.rootHash,
          }),
          true,
          `Consistency failed for m=${m}, n=${n}`
        );
      }
    }
  });

  it("Adversarial security: rejects second-preimage forgery, tampered audit paths, split-view equivocation, and partial STH forgery", () => {
    const tree5 = buildMerkleTree(KAT_ENTRIES);

    // 1. Second-preimage resistance: leaf(left || right) != node(left, right)
    const left = Buffer.from(tree5.leafHashes[0]!, "hex");
    const right = Buffer.from(tree5.leafHashes[1]!, "hex");
    const fakeLeafOfConcatNodes = computeLeafHash(Buffer.concat([left, right]));
    const realNode = computeNodeHash(tree5.leafHashes[0]!, tree5.leafHashes[1]!);
    assert.notEqual(fakeLeafOfConcatNodes, realNode);

    // 2. Tampered inclusion proof (extra trailing hash or flipped leaf)
    const inc = generateInclusionProof(tree5, 2, "ledger_adv");
    assert.equal(
      verifyInclusionProof({
        ...inc,
        audit_path: [...inc.audit_path, "00".repeat(32)],
      }),
      false
    );
    assert.equal(
      verifyInclusionProof(inc, { leafEntry: { ...KAT_ENTRIES[2], seq: 999 } }),
      false
    );

    // 3. Split-view equivocation: rewriting entry[1] breaks consistency proof from tree3 -> tamperedTree5
    const tree3Original = buildMerkleTree(KAT_ENTRIES.slice(0, 3));
    const forkedEntries = KAT_ENTRIES.map((e, i) =>
      i === 1 ? { ...e, event_type: "evil.rewritten.history" } : e
    );
    const tree5Forked = buildMerkleTree(forkedEntries);
    const forgedConsistency = {
      ...generateConsistencyProof(tree5Forked, 3, "ledger_adv"),
      first_root: tree3Original.rootHash,
    };
    assert.equal(verifyConsistencyProof(forgedConsistency), false);

    // 4. Hybrid STH strict AND enforcement: corrupting EITHER ECDSA or ML-DSA-65 fails
    const kp = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "cxp_sth_sec" });
    const sth = signTreeHead(kp.privateKey, {
      ledgerId: "ledger_adv",
      treeSize: tree5.treeSize,
      rootHash: tree5.rootHash,
    });

    const badEcSth: SignedTreeHead = {
      ...sth,
      sigs: {
        ...sth.sigs,
        "ecdsa-p256": flipLastBase64UrlByte(sth.sigs["ecdsa-p256"]!),
      },
    };
    const resBadEc = verifyTreeHead(badEcSth, kp.publicKey);
    assert.equal(resBadEc.valid, false);
    assert.equal(resBadEc.checks.ecdsaP256Valid, false);
    assert.equal(resBadEc.checks.mlDsa65Valid, true);

    const badPqSth: SignedTreeHead = {
      ...sth,
      sigs: {
        ...sth.sigs,
        "ml-dsa-65": flipLastBase64UrlByte(sth.sigs["ml-dsa-65"]!),
      },
    };
    const resBadPq = verifyTreeHead(badPqSth, kp.publicKey);
    assert.equal(resBadPq.valid, false);
    assert.equal(resBadPq.checks.ecdsaP256Valid, true);
    assert.equal(resBadPq.checks.mlDsa65Valid, false);

    // 5. Ed25519 & ECDSA-P256 STH sign/verify round-trip
    const edKp = generateKeyPair({ alg: "ed25519", kid: "cxp_sth_ed25519" });
    const edSth = signTreeHead(edKp.privateKey, {
      ledgerId: "ledger_ed25519",
      treeSize: tree5.treeSize,
      rootHash: tree5.rootHash,
    });
    const edVer = verifyTreeHead(edSth, edKp.publicKey);
    assert.equal(edVer.valid, true);
    assert.equal(edVer.checks.ed25519Valid, true);

    // 6. Malformed STH timestamp, empty ledger_id, and out-of-range tree_size rejected
    assert.equal(verifyTreeHead({ ...sth, ts: "not-a-timestamp" }, kp.publicKey).valid, false);
    assert.equal(verifyTreeHead({ ...sth, ledger_id: "   " }, kp.publicKey).valid, false);
    assert.equal(
      verifyInclusionProof({ ...inc, tree_size: 0x80000000 }),
      false
    );
  });
});

describe("STH witness co-signatures & split-view KAT", () => {
  const TREE = buildMerkleTree(KAT_ENTRIES);
  const TS = "2026-12-08T12:00:00Z";

  function gatePair() {
    return generateKeyPair({
      alg: "hybrid-ecdsa-p256-mldsa65",
      kid: "gate_witness_kat",
      createdAt: TS,
      mlDsa65Seed: Uint8Array.from({ length: 32 }, (_, i) => i + 1),
    });
  }

  function witnessPair(n: number) {
    return generateKeyPair({
      alg: "hybrid-ecdsa-p256-mldsa65",
      kid: `witness_kat_${n}`,
      createdAt: TS,
      mlDsa65Seed: Uint8Array.from({ length: 32 }, (_, i) => 100 + n + i),
    });
  }

  function sthFor(pair: { privateKey: Parameters<typeof signTreeHead>[0] }, root: string) {
    return signTreeHead(pair.privateKey, {
      ledgerId: "ledger_witness_kat",
      treeSize: TREE.treeSize,
      rootHash: root,
      timestamp: TS,
      mlDsa65Rnd: new Uint8Array(32),
    });
  }

  it("KAT-WITNESS-01: 2-of-3 witness quorum verifies a hybrid STH", () => {
    const gate = gatePair();
    const sth = sthFor(gate, TREE.rootHash);
    const w1 = witnessPair(1);
    const w2 = witnessPair(2);
    const w3 = witnessPair(3);

    const witnesses = [
      coSignTreeHead(sth, w1.privateKey),
      coSignTreeHead(sth, w2.privateKey),
    ];

    const res = verifySthWithWitnesses({
      sth,
      gateKey: gate.publicKey,
      witnesses,
      witnessKeys: [w1.publicKey, w2.publicKey, w3.publicKey],
    });

    assert.equal(res.valid, true);
    assert.equal(res.witnessesValid, 2);
    assert.equal(res.requiredWitnesses, 2);
    assert.equal(res.splitViewDetected, false);
    assert.deepEqual(res.checks, {
      sth: true,
      witnessSignatures: true,
      noSplitView: true,
    });
  });

  it("KAT-WITNESS-02: split view — witnesses co-signing two roots at one tree_size is equivocation", () => {
    const gate = gatePair();
    const w1 = witnessPair(1);
    const w2 = witnessPair(2);

    const rootA = TREE.rootHash;
    const rootB = computeNodeHash(rootA, rootA);

    const sthA = sthFor(gate, rootA);
    const sthB = sthFor(gate, rootB);
    assert.notEqual(sthA.root_hash, sthB.root_hash);

    // The same witness quorum signs both heads: quorum alone would "pass".
    const witnessesA = [
      coSignTreeHead(sthA, w1.privateKey),
      coSignTreeHead(sthA, w2.privateKey),
    ];
    const witnessesB = [
      coSignTreeHead(sthB, w1.privateKey),
      coSignTreeHead(sthB, w2.privateKey),
    ];

    const evidence = verifySthWithWitnesses({
      sth: sthA,
      gateKey: gate.publicKey,
      witnesses: witnessesA,
      witnessKeys: [w1.publicKey, w2.publicKey],
      conflictingSth: sthB,
      conflictingWitnesses: witnessesB,
    });
    assert.equal(evidence.valid, false);
    assert.equal(evidence.splitViewDetected, true);
    assert.equal(evidence.checks.noSplitView, false);
    assert.equal(evidence.checks.witnessSignatures, false);
    assert.match(evidence.error ?? "", /^sth_split_view_detected/);

    // The evidence bundle is portable proof, not a boolean.
    const bundle = evidence.splitViewEvidence!;
    assert.equal(bundle.detected, true);
    assert.equal(bundle.ledgerId, "ledger_witness_kat");
    assert.equal(bundle.treeSize, TREE.treeSize);
    assert.deepEqual(
      bundle.views!.map((v) => v.sth.root_hash),
      [rootA, rootB]
    );
    assert.equal(bundle.views![0].sth_sha256, sha256Hex(
      computeSthSigningInput({
        v: sthA.v,
        type: sthA.type,
        ledger_id: sthA.ledger_id,
        tree_size: sthA.tree_size,
        root_hash: sthA.root_hash,
        ts: sthA.ts,
        kid: sthA.kid,
        alg: sthA.alg,
      }).signingInput
    ));
    assert.notEqual(bundle.views![0].sth_sha256, bundle.views![1].sth_sha256);
    // Same two witnesses signed both roots: direct equivocation evidence.
    assert.deepEqual(bundle.equivocatingWitnesses, ["witness_kat_1", "witness_kat_2"]);
    assert.equal(bundle.views![0].cosignatures.length, 2);
    assert.equal(bundle.views![1].cosignatures.length, 2);
    assert.match(evidence.error ?? "", /co-signed by witness_kat_1, witness_kat_2/);

    // Disjoint witness sets: still a split view, but no witness signed both roots.
    const w3 = witnessPair(3);
    const disjoint = detectSthSplitView(
      { sth: sthA, sth_sha256: "a".repeat(64), cosignatures: witnessesA },
      { sth: sthB, sth_sha256: "b".repeat(64), cosignatures: [coSignTreeHead(sthB, w3.privateKey)] }
    );
    assert.equal(disjoint.detected, true);
    assert.deepEqual(disjoint.equivocatingWitnesses, []);

    // Bare STHs still compare, with digests derived locally.
    const bare = detectSthSplitView(sthA, sthB);
    assert.equal(bare.detected, true);
    assert.equal(bare.views!.length, 2);
    assert.equal(bare.equivocatingWitnesses.length, 0);

    // Both presentations are rejected, so neither view can be laundered.
    const otherView = verifySthWithWitnesses({
      sth: sthB,
      gateKey: gate.publicKey,
      witnesses: witnessesB,
      witnessKeys: [w1.publicKey, w2.publicKey],
      conflictingSth: sthA,
      conflictingWitnesses: witnessesA,
    });
    assert.equal(otherView.valid, false);
    assert.equal(otherView.splitViewDetected, true);
    assert.equal(otherView.splitViewEvidence!.detected, true);

    // Growth on the same ledger is not equivocation.
    const grown = signTreeHead(gate.privateKey, {
      ledgerId: "ledger_witness_kat",
      treeSize: TREE.treeSize + 1,
      rootHash: computeNodeHash(rootA, rootA),
      timestamp: TS,
      mlDsa65Rnd: new Uint8Array(32),
    });
    assert.equal(detectSthSplitView(sthA, grown).detected, false);
  });

  it("KAT-WITNESS-03: quorum, role and algorithm rules fail closed", () => {
    const gate = gatePair();
    const sth = sthFor(gate, TREE.rootHash);
    const w1 = witnessPair(1);
    const w2 = witnessPair(2);
    const w3 = witnessPair(3);
    const co1 = coSignTreeHead(sth, w1.privateKey);
    const co2 = coSignTreeHead(sth, w2.privateKey);

    // Under-quorum: 1 valid witness against the default 2-of-3.
    const underQuorum = verifySthWithWitnesses({
      sth,
      gateKey: gate.publicKey,
      witnesses: [co1],
      witnessKeys: [w1.publicKey, w2.publicKey, w3.publicKey],
    });
    assert.equal(underQuorum.valid, false);
    assert.equal(underQuorum.witnessQuorumMet, false);
    assert.match(underQuorum.error ?? "", /^witness_quorum_unmet: 1\/2/);

    // Duplicate witness entries must not inflate the quorum.
    const duplicated = verifySthWithWitnesses({
      sth,
      gateKey: gate.publicKey,
      witnesses: [co1, co1],
      witnessKeys: [w1.publicKey],
    });
    assert.equal(duplicated.valid, false);
    assert.equal(duplicated.witnessesValid, 1);
    assert.match(duplicated.error ?? "", /witness_kid_duplicated:witness_kat_1/);

    // A gate signature replayed into the witness slot is not a witness co-signature.
    const gateAsWitness = verifySthWithWitnesses({
      sth,
      gateKey: gate.publicKey,
      witnesses: [
        { kid: sth.kid, alg: sth.alg, sigs: sth.sigs },
        co2,
      ],
      witnessKeys: [gate.publicKey, w2.publicKey],
    });
    assert.equal(gateAsWitness.valid, false);
    assert.equal(gateAsWitness.witnessesValid, 1);
    assert.match(gateAsWitness.error ?? "", /witness_kid_reuses_gate_kid/);

    // Swapping signatures between witnesses breaks binding.
    const swapped = verifySthWithWitnesses({
      sth,
      gateKey: gate.publicKey,
      witnesses: [
        { kid: co1.kid, alg: co1.alg, sigs: co2.sigs },
        co2,
      ],
      witnessKeys: [w1.publicKey, w2.publicKey],
    });
    assert.equal(swapped.valid, false);
    assert.equal(swapped.witnessesValid, 1);

    // Single-signature witnesses are non-conformant per the principal matrix.
    const classicalWitness = generateKeyPair({ alg: "ecdsa-p256", kid: "witness_classical" });
    assert.throws(
      () => coSignTreeHead(sth, classicalWitness.privateKey),
      /principal_alg_not_permitted:witness:ecdsa-p256/
    );

    // An untrusted (unknown) witness key is not counted.
    const unknownKey = witnessPair(9);
    const unknown = verifySthWithWitnesses({
      sth,
      gateKey: gate.publicKey,
      witnesses: [co1, co2],
      witnessKeys: [w1.publicKey],
    });
    assert.equal(unknown.valid, false);
    assert.equal(unknown.witnessesValid, 1);
    assert.match(unknown.error ?? "", /unknown_witness_key:witness_kat_2/);
    assert.notEqual(unknownKey.kid, w2.kid);
  });
});


describe("Adversarial parity regressions: STH signature-set strictness and curve binding", () => {
  const tree = buildMerkleTree([{ seq: 1, event: "regression" }]);
  const kp = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "cxp_sth_reg" });
  const sth: SignedTreeHead = signTreeHead(kp.privateKey, {
    ledgerId: "ledger_reg",
    treeSize: tree.treeSize,
    rootHash: tree.rootHash,
  });

  it("rejects malformed or unknown STH signature components", () => {
    const nullSigs = verifyTreeHead({ ...sth, sigs: null as never }, kp.publicKey);
    assert.equal(nullSigs.valid, false);
    assert.match(nullSigs.error ?? "", /Missing or malformed STH sigs/);

    const unknown = verifyTreeHead(
      { ...sth, sigs: { ...sth.sigs, "rsa-pss": "AAAA" } as never },
      kp.publicKey
    );
    assert.equal(unknown.valid, false);
    assert.match(unknown.error ?? "", /Unexpected signature component/);

    const extraEd = verifyTreeHead(
      { ...sth, sigs: { ...sth.sigs, ed25519: "AAAA" } as never },
      kp.publicKey
    );
    assert.equal(extraEd.valid, false);
    assert.match(extraEd.error ?? "", /Unexpected ed25519 signature/);
  });

  it("rejects a P-384 key swapped into the ECDSA-P256 slot", () => {
    const p384 = generateKeyPair({ alg: "hybrid-ecdsa-p384-mldsa87", kid: "cxp_sth_p384" });
    const swapped = { ...kp.publicKey, ecdsaP256: p384.publicKey.ecdsaP384! };
    const res = verifyTreeHead(sth, swapped);
    assert.equal(res.valid, false);
    assert.equal(res.checks.ecdsaP256Valid, false);
  });

  it("fails closed when STH canonicalization fails", () => {
    const loneSurrogate = verifyTreeHead(
      { ...sth, ledger_id: "\ud800" },
      kp.publicKey
    );
    assert.equal(loneSurrogate.valid, false);
    assert.match(loneSurrogate.error ?? "", /canonicalization failed|Invalid STH/i);
  });
});
