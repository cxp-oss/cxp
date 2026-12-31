import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { canonicalize, canonicalizeToBytes } from "../../canonicalize/src/index.ts";
import { generateKeyPair } from "../../sign/src/index.ts";
import {
  createDelegationGrant,
  createExecutionMandate,
  evaluateGate,
  extractMutationContext,
  InMemoryNonceStore,
  InMemoryVelocityTracker,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
} from "../src/index.ts";

const CONFORMANCE_DIR = join(
  import.meta.dirname,
  "..",
  "..",
  "..",
  "specs",
  "conformance"
);

const readFixture = (name: string) =>
  JSON.parse(readFileSync(join(CONFORMANCE_DIR, name), "utf8")) as any;

const sha256 = (value: unknown) =>
  createHash("sha256").update(canonicalizeToBytes(value)).digest("hex");

function makeScenario(doc: any) {
  const human = generateKeyPair({ alg: doc.keys.human_alg, kid: doc.keys.human_kid });
  const agent = generateKeyPair({ alg: doc.keys.agent_alg, kid: doc.keys.agent_kid });
  const gate = generateKeyPair({ alg: doc.keys.gate_alg, kid: doc.keys.gate_kid });
  const epoch = {
    notBefore: doc.keys.key_not_before,
    notAfter: doc.keys.key_not_after,
  };
  const directory = {
    v: "1.0",
    issuer: "https://conformance.example.com",
    updated_at: doc.now,
    keys: [
      publicKeyToPrincipalEntry(human.publicKey, "human", epoch),
      publicKeyToPrincipalEntry(agent.publicKey, "ai-agent", epoch),
      publicKeyToPrincipalEntry(gate.publicKey, "witness", epoch),
    ],
    circuit_breakers: [],
  };
  const grant = createDelegationGrant(human.privateKey, {
    subjectKid: doc.keys.agent_kid,
    scope: doc.scope,
    grantId: doc.grant.grant_id,
    notBefore: doc.grant.not_before,
    expiresAt: doc.grant.expires_at,
  });
  const mandate = createExecutionMandate(agent.privateKey, doc.payload, {
    delegationChain: [grant],
    ts: doc.mandate.ts,
    nonce: doc.mandate.nonce,
    mandateId: doc.mandate.mandate_id,
    ttlSeconds: doc.mandate.ttl_seconds,
  });
  const result = evaluateGate({
    payload: doc.payload,
    mandate,
    directory,
    gatePrivateKey: gate.privateKey,
    now: doc.now,
    nonceStore: new InMemoryNonceStore(),
    velocityTracker: new InMemoryVelocityTracker(),
    requireHumanQuorumByDefault: false,
  });
  return { gate, result };
}

test("shared conformance fixtures: canonicalization", () => {
  const doc = readFixture("canonical.json");
  assert.equal(canonicalize(doc.payload), doc.expected.canonical_payload);
  assert.equal(sha256(doc.payload), doc.expected.payload_sha256);
  assert.equal(
    extractMutationContext(doc.payload).mutationSha256,
    doc.expected.mutation_sha256
  );
});

test("shared conformance fixtures: execution mandate body", () => {
  const doc = readFixture("mandate.json");
  const agent = generateKeyPair({ alg: doc.alg, kid: doc.executor_kid });
  const mandate = createExecutionMandate(agent.privateKey, doc.payload, {
    mandateId: doc.options.mandate_id,
    nonce: doc.options.nonce,
    ts: doc.options.ts,
    ttlSeconds: doc.options.ttl_seconds,
  });
  assert.deepEqual(mandate.body, doc.expected.body);
  assert.equal(canonicalize(mandate.body), doc.expected.canonical_body);
  assert.equal(sha256(mandate.body), doc.expected.body_sha256);
  assert.equal(mandate.approvals[0]?.kid, doc.executor_kid);
  assert.equal(mandate.approvals[0]?.alg, doc.alg);
});

test("shared conformance fixtures: ALLOW and DENY receipts", () => {
  for (const [file, expectedDecision] of [
    ["receipt.json", "ALLOW"],
    ["denial.json", "DENY"],
  ] as const) {
    const doc = readFixture(file);
    const { gate, result } = makeScenario(doc);
    assert.equal(result.decision, expectedDecision, `${doc.id}: decision`);
    assert.equal(result.allowed, doc.expected.allowed, `${doc.id}: allowed`);
    assert.equal(result.reason, doc.expected.reason, `${doc.id}: reason`);

    const body = result.receipt.body;
    assert.equal(body.decision, expectedDecision, `${doc.id}: receipt decision`);
    assert.equal(body.tool, doc.expected.tool, `${doc.id}: tool`);
    assert.equal(body.env, doc.expected.env, `${doc.id}: env`);
    assert.equal(body.amount_usd, doc.expected.amount_usd, `${doc.id}: amount`);
    assert.equal(
      body.mutation_sha256,
      doc.expected.mutation_sha256,
      `${doc.id}: mutation sha`
    );
    assert.equal(body.executor_kid, doc.expected.executor_kid, `${doc.id}: executor`);
    assert.equal(body.executor_type, doc.expected.executor_type, `${doc.id}: executor type`);
    assert.equal(body.gate_kid, doc.expected.gate_kid, `${doc.id}: gate kid`);
    if (doc.expected.approver_kids !== undefined) {
      assert.deepEqual(body.approver_kids, doc.expected.approver_kids, `${doc.id}: approvers`);
    }
    const verified = verifyExecutionReceipt(result.receipt, gate.publicKey);
    assert.equal(verified.valid, true, `${doc.id}: receipt valid`);
    assert.equal(verified.receiptSha256, result.receiptSha256, `${doc.id}: receipt sha`);
    if (expectedDecision === "DENY") {
      assert.equal(result.receipt.body.decision, "DENY");
      assert.ok(result.receiptSha256);
    }
  }
});
