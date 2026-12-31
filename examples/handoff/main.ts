/**
 * Minimal runnable sub-agent handoff example.
 * Run: node examples/handoff/main.ts
 *
 * A human authorizes a parent agent, the parent attenuates its grant for a
 * child agent, and the child's tool call is still evaluated against the
 * cryptographically verified chain and emits a signed receipt.
 */
import {
  attenuateSubAgentHandoff,
  generateKeyPair,
  verifySubAgentHandoff,
} from "../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  createExecutionMandate,
  evaluateGateAsync,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
} from "../../packages/gate/src/index.ts";

const parentScope: CapabilityScope = {
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: ["staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 1000,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const childScope: CapabilityScope = {
  ...parentScope,
  allowed_tools: ["issue_refund"],
  max_amount_usd: 100,
  max_window_spend_usd: 200,
  max_calls_per_window: 2,
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_handoff_demo" });
const parent = generateKeyPair({ alg: machine, kid: "agent_parent_demo" });
const child = generateKeyPair({ alg: machine, kid: "agent_child_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_handoff_demo" });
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
console.log("handoff chain length:", handoff.chain.length);
console.log("handoff verification:", verifySubAgentHandoff([rootGrant], handoff.chain, directory).valid);
console.log("child scope max amount:", handoff.childGrant.body.scope.max_amount_usd);

const allowedCall = {
  jsonrpc: "2.0",
  id: "child_allow_1",
  method: "tools/call",
  params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: 50, env: "staging" } },
};
const allowedMandate = createExecutionMandate(child.privateKey, allowedCall, {
  delegationChain: handoff.chain,
});
const allowed = await evaluateGateAsync({
  payload: allowedCall,
  mandate: allowedMandate,
  directory,
  gatePrivateKey: gateKey.privateKey,
});
console.log("allowed decision:", allowed.decision, allowed.reason);
console.log("receipt valid:", verifyExecutionReceipt(allowed.receipt, gateKey.publicKey).valid);

const aboveChildCap = {
  jsonrpc: "2.0",
  id: "child_deny_1",
  method: "tools/call",
  params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: 150, env: "staging" } },
};
const deniedMandate = createExecutionMandate(child.privateKey, aboveChildCap, {
  delegationChain: handoff.chain,
});
const denied = await evaluateGateAsync({
  payload: aboveChildCap,
  mandate: deniedMandate,
  directory,
  gatePrivateKey: gateKey.privateKey,
});
console.log("child cap decision:", denied.decision, denied.reason);
