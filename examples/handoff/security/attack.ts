/**
 * Security regression: sub-agent handoffs must reject scope widening, TTL
 * extension, child cap escalation, mandate replay, and tampered receipts.
 */
import {
  attenuateSubAgentHandoff,
  generateKeyPair,
  verifySubAgentHandoff,
} from "../../../packages/adapters/src/index.ts";
import {
  InMemoryNonceStore,
  InMemoryVelocityTracker,
  attenuateDelegation,
  createDelegationGrant,
  createExecutionMandate,
  evaluateGateAsync,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const parentScope: CapabilityScope = {
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: ["staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 150,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const childScope: CapabilityScope = {
  ...parentScope,
  allowed_tools: ["issue_refund"],
  max_amount_usd: 100,
  max_window_spend_usd: 120,
  max_calls_per_window: 2,
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_handoff_attack" });
const parent = generateKeyPair({ alg: machine, kid: "agent_parent_attack" });
const child = generateKeyPair({ alg: machine, kid: "agent_child_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_handoff_attack" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: parent.publicKey.kid,
  scope: parentScope,
});
const directory = {
  v: "1.0" as const,
  issuer: "https://example.test",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(parent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(child.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};
const handoff = attenuateSubAgentHandoff({
  parentPrivateKey: parent.privateKey,
  parentChain: [rootGrant],
  childKid: child.publicKey.kid,
  childScope,
});
if (!verifySubAgentHandoff([rootGrant], handoff.chain, directory).valid) {
  throw new Error("valid handoff rejected");
}
console.log("validated attenuated handoff");

// 1. Scope widening attempts must throw before signing.
const widenCases: Array<[string, Record<string, unknown>]> = [
  ["tool widening", { ...childScope, allowed_tools: ["issue_refund", "delete_database"] }],
  ["env widening", { ...childScope, allowed_envs: ["staging", "prod"] }],
  ["amount widening", { ...childScope, max_amount_usd: 900 }],
];
for (const [label, scope] of widenCases) {
  let rejected = false;
  try {
    attenuateSubAgentHandoff({
      parentPrivateKey: parent.privateKey,
      parentChain: [rootGrant],
      childKid: child.publicKey.kid,
      childScope: scope as CapabilityScope,
    });
  } catch {
    rejected = true;
  }
  if (!rejected) throw new Error(`BYPASS: ${label} accepted`);
  console.log(`blocked ${label}`);
}
let ttlRejected = false;
try {
  attenuateSubAgentHandoff({
    parentPrivateKey: parent.privateKey,
    parentChain: [rootGrant],
    childKid: child.publicKey.kid,
    childScope,
    expiresAt: new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
  });
} catch {
  ttlRejected = true;
}
if (!ttlRejected) throw new Error("BYPASS: TTL extension accepted");
console.log("blocked TTL extension");

// 2. Forged child chain that widens scope must fail verification.
const forged = attenuateDelegation(parent.privateKey, [rootGrant], {
  subjectKid: child.publicKey.kid,
  scope: { ...childScope, allowed_tools: ["issue_refund", "delete_database"] },
  unsafeAllowWideningForTest: true,
});
const forgedCheck = verifySubAgentHandoff([rootGrant], forged, directory);
if (forgedCheck.valid) throw new Error("BYPASS: widened forged chain verified");
console.log("blocked forged widened chain");

const nonceStore = new InMemoryNonceStore();
const velocityTracker = new InMemoryVelocityTracker();
async function childCall(args: Record<string, unknown>, id: string) {
  const payload = {
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: { name: "issue_refund", arguments: args },
  };
  const mandate = createExecutionMandate(child.privateKey, payload, {
    delegationChain: handoff.chain,
  });
  return {
    payload,
    mandate,
    result: await evaluateGateAsync({
      payload,
      mandate,
      directory,
      gatePrivateKey: gateKey.privateKey,
      nonceStore,
      velocityTracker,
    }),
  };
}

// 3. Child cannot exceed attenuated amount cap.
const overCap = await childCall({ order_id: "ord_1", amount_usd: 150, env: "staging" }, "attack_1");
if (overCap.result.decision !== "DENY" || overCap.result.reason !== "amount_cap_exceeded") {
  throw new Error(`BYPASS child cap: ${overCap.result.reason}`);
}
console.log(`blocked child cap escalation: ${overCap.result.reason}`);

// 4. Replay of an authorized child mandate must fail.
const replayFirst = await childCall({ order_id: "ord_2", amount_usd: 20, env: "staging" }, "attack_2");
if (replayFirst.result.decision !== "ALLOW") {
  throw new Error(`expected first child call ALLOW, got ${replayFirst.result.reason}`);
}
const replaySecond = await evaluateGateAsync({
  payload: replayFirst.payload,
  mandate: replayFirst.mandate,
  directory,
  gatePrivateKey: gateKey.privateKey,
  nonceStore,
  velocityTracker,
});
if (replaySecond.decision !== "DENY" || replaySecond.reason !== "mandate_replay_detected") {
  throw new Error(`BYPASS replay: ${replaySecond.reason}`);
}
console.log("blocked replay: mandate_replay_detected");

// 5. Rapid-fire spend loop above child window cap.
let allowed = 0;
let denied = 0;
for (let i = 0; i < 4; i++) {
  const res = await childCall({ order_id: `loop_${i}`, amount_usd: 80, env: "staging" }, `loop_${i}`);
  if (res.result.decision === "ALLOW") allowed++;
  else if (res.result.decision === "DENY") denied++;
}
if (allowed !== 1 || denied !== 3) {
  throw new Error(`BYPASS rapid-fire: allowed=${allowed} denied=${denied}`);
}
console.log("blocked rapid-fire spend loop");

// 6. Tampered receipt must fail offline verification.
const tampered = JSON.parse(JSON.stringify(replayFirst.result.receipt));
tampered.body.reason = "forged_reason";
if (verifyExecutionReceipt(tampered, gateKey.publicKey).valid) {
  throw new Error("BYPASS: tampered receipt verified");
}
console.log("blocked tampered receipt");
