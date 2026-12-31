import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { canonicalize, canonicalizeToBytes } from "../../canonicalize/src/index.ts";
import {
  createDelegationGrant,
  createExecutionMandate,
  evaluateGate,
  extractMutationContext,
  InMemoryNonceStore,
  InMemoryVelocityTracker,
  verifyExecutionReceipt,
  type CapabilityScope,
  type CxpPrivateKey,
  type PrincipalDirectory,
  type CxpPublicKey,
} from "../src/index.ts";

const KAT_DIR = join(import.meta.dirname, "..", "..", "..", "specs", "kat");
const NEGATIVE_VECTOR = join(
  import.meta.dirname,
  "..",
  "..",
  "..",
  "specs",
  "conformance",
  "negative-canonical.json"
);

interface KatDoc {
  readonly id: string;
  readonly now: string;
  readonly grant: {
    readonly grant_id: string;
    readonly not_before: string;
    readonly expires_at: string;
  };
  readonly mandate: {
    readonly mandate_id: string;
    readonly ts: string;
    readonly nonce: string;
    readonly ttl_seconds: number;
  };
  readonly scope: CapabilityScope;
  readonly payload: unknown;
  readonly keys: {
    readonly human: { readonly privateKey: CxpPrivateKey };
    readonly agent: { readonly privateKey: CxpPrivateKey };
    readonly gate: { readonly privateKey: CxpPrivateKey; readonly publicKey: CxpPublicKey };
  };
  readonly directory: PrincipalDirectory;
  readonly expected: {
    readonly canonical_payload: string;
    readonly payload_sha256: string;
    readonly mutation_sha256: string;
    readonly allowed: boolean;
  };
}

const fixtureFiles = readdirSync(KAT_DIR).filter((f) => f.endsWith(".json")).sort();

test("KAT fixtures: canonical payload, hashes, and signed receipt parity", () => {
  assert.equal(fixtureFiles.length, 4);
  for (const file of fixtureFiles) {
    const doc = JSON.parse(readFileSync(join(KAT_DIR, file), "utf8")) as KatDoc;
    const canonical = canonicalize(doc.payload);
    assert.equal(canonical, doc.expected.canonical_payload, `${doc.id}: canonical`);
    const payloadSha = createHash("sha256").update(canonicalizeToBytes(doc.payload)).digest("hex");
    assert.equal(payloadSha, doc.expected.payload_sha256, `${doc.id}: payload sha`);
    assert.equal(
      extractMutationContext(doc.payload).mutationSha256,
      doc.expected.mutation_sha256,
      `${doc.id}: mutation sha`
    );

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
      payload: doc.payload,
      mandate,
      directory: doc.directory,
      gatePrivateKey: doc.keys.gate.privateKey,
      now: doc.now,
      nonceStore: new InMemoryNonceStore(),
      velocityTracker: new InMemoryVelocityTracker(),
      requireHumanQuorumByDefault: false,
    });
    assert.equal(res.allowed, doc.expected.allowed, `${doc.id}: allowed`);
    assert.equal(res.decision, "ALLOW");
    const verified = verifyExecutionReceipt(res.receipt, doc.keys.gate.publicKey);
    assert.equal(verified.valid, true, `${doc.id}: receipt valid`);
    assert.equal(verified.receiptSha256, res.receiptSha256);
  }
});

test("negative conformance vector: wrong canonical bytes and hash are rejected", () => {
  const doc = JSON.parse(readFileSync(NEGATIVE_VECTOR, "utf8")) as {
    readonly id: string;
    readonly payload: unknown;
    readonly expected: { readonly canonical_payload: string; readonly payload_sha256: string };
  };
  const canonical = canonicalize(doc.payload);
  assert.notEqual(canonical, doc.expected.canonical_payload, `${doc.id}: canonical must mismatch`);
  const payloadSha = createHash("sha256").update(canonicalizeToBytes(doc.payload)).digest("hex");
  assert.notEqual(payloadSha, doc.expected.payload_sha256, `${doc.id}: hash must mismatch`);
});
