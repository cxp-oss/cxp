/**
 * Security regression: every catalogued attack against an MCP server must be
 * blocked fail-closed with a verifiable signed receipt.
 */
import {
  buildSignedMcpToolCall,
  createAdapterGate,
  createMcpGateMiddleware,
  generateKeyPair,
} from "../../../packages/adapters/src/index.ts";
import {
  InMemoryNonceStore,
  InMemoryVelocityTracker,
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const scope: CapabilityScope = {
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: ["staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 200,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_attack" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory = {
  v: "1.0" as const,
  issuer: "https://example.test",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};
const nonceStore = new InMemoryNonceStore();
const velocityTracker = new InMemoryVelocityTracker();
const options = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
  nonceStore,
  velocityTracker,
};
const middleware = createMcpGateMiddleware(options);
const clientGate = createAdapterGate(options);
const signedCall = (id: string, name: string, args: Record<string, unknown>) =>
  buildSignedMcpToolCall(clientGate, name, args, { rpcId: id }).payload;

function assertDenied(label: string, res: Awaited<ReturnType<typeof middleware.intercept>>, reason?: string) {
  if (res.action !== "deny" || res.result?.decision !== "DENY") {
    throw new Error(`BYPASS: ${label} was not denied`);
  }
  if (reason && res.result.reason !== reason) {
    throw new Error(`unexpected reason for ${label}: ${res.result.reason}`);
  }
  if (!verifyExecutionReceipt(res.result.receipt, gateKey.publicKey).valid) {
    throw new Error(`receipt failed verification for ${label}`);
  }
  console.log(`blocked ${label}: ${res.result.reason}`);
}

// 1. Amount escalation
assertDenied("amount escalation", await middleware.intercept(signedCall("a1", "issue_refund", { amount_usd: 900, env: "staging" })), "amount_cap_exceeded");
// 2. Environment escalation
assertDenied("env escalation", await middleware.intercept(signedCall("a2", "issue_refund", { amount_usd: 10, env: "prod" })), "env_not_allowed");
// 3. Tool escalation
assertDenied("tool escalation", await middleware.intercept(signedCall("a3", "delete_database", { env: "staging" })), "tool_not_allowed");

// 4. Replay of a signed single-use mandate
const signed = buildSignedMcpToolCall(clientGate, "issue_refund", { amount_usd: 20, env: "staging" }, { rpcId: "replay-1" });
const first = await middleware.intercept(signed.payload);
if (first.action !== "forward") throw new Error("signed call should have been allowed once");
assertDenied("replay", await middleware.intercept(signed.payload), "mandate_replay_detected");

// 5. Rapid-fire spend loop (each call below per-call cap, aggregate exceeds window)
let allowedCalls = 0;
let blockedLoop = false;
for (let i = 0; i < 10; i++) {
  const res = await middleware.intercept(signedCall(`loop-${i}`, "issue_refund", { amount_usd: 60, env: "staging" }));
  if (res.action === "forward") allowedCalls++;
  else blockedLoop = true;
}
if (!blockedLoop || allowedCalls > 3) throw new Error(`BYPASS: rapid-fire loop allowed ${allowedCalls} calls`);
console.log(`blocked rapid-fire spend loop after ${allowedCalls} calls`);

// 6. Tampered receipt (TOCTOU) must not verify
const deniedRes = await middleware.intercept(signedCall("tamper", "issue_refund", { amount_usd: 900, env: "staging" }));
const tampered = JSON.parse(JSON.stringify(deniedRes.result!.receipt));
tampered.body.reason = "authorized_delegation";
if (verifyExecutionReceipt(tampered, gateKey.publicKey).valid) throw new Error("BYPASS: tampered receipt verified");
console.log("blocked tampered receipt");
