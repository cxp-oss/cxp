/**
 * Security regression: LangGraph tool escalation, rapid-fire spend loop,
 * sub-agent handoff widening, and tampered receipts must fail closed.
 */
import {
  attenuateSubAgentHandoff,
  createAdapterGate,
  createLangGraphToolNode,
  CxpAdapterDeniedError,
  generateKeyPair,
  verifySubAgentHandoff,
  wrapLangGraphTool,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  createExecutionMandate,
  evaluateGateAsync,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const scope: CapabilityScope = {
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: ["staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 150,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_lg_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_lg_attack" });
const child = generateKeyPair({ alg: machine, kid: "child_lg_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_lg_attack" });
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
    publicKeyToPrincipalEntry(child.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};
const options = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
};
let executed = 0;
const baseTool = {
  name: "issue_refund",
  async invoke(input: Record<string, unknown>) {
    executed++;
    return { refunded: input.amount_usd };
  },
};
const wrapped = wrapLangGraphTool(baseTool, options) as typeof baseTool;

async function expectDenied(label: string, input: Record<string, unknown>, reason: string) {
  try {
    await wrapped.invoke(input);
  } catch (err) {
    if (!(err instanceof CxpAdapterDeniedError)) throw err;
    if (err.reason !== reason) throw new Error(`unexpected reason for ${label}: ${err.reason}`);
    if (!verifyExecutionReceipt(err.receipt!, gateKey.publicKey).valid) {
      throw new Error(`receipt failed verification for ${label}`);
    }
    console.log(`blocked ${label}: ${err.reason}`);
    return err;
  }
  throw new Error(`BYPASS: ${label} was not denied`);
}

// 1-2. Amount and environment escalation.
const deniedErr = await expectDenied("amount escalation", { amount_usd: 900, env: "staging" }, "amount_cap_exceeded");
await expectDenied("env escalation", { amount_usd: 10, env: "prod" }, "env_not_allowed");
if (executed !== 0) throw new Error("BYPASS: denied tool executed");

// 3. Tool escalation through a graph tool node.
const node = createLangGraphToolNode([baseTool], { ...options, toolNames: ["issue_refund"] });
const nodeOut = await node({
  messages: [
    {
      role: "assistant",
      tool_calls: [{ id: "c_tool", name: "delete_database", args: { env: "staging" } }],
    },
  ],
});
const toolDenied = JSON.parse(String(nodeOut.messages[0]!.content));
if (nodeOut.messages[0]!.status !== "error" || toolDenied.reason !== "tool_not_allowed") {
  throw new Error(`BYPASS: tool escalation returned ${JSON.stringify(nodeOut.messages[0])}`);
}
console.log(`blocked tool escalation: ${toolDenied.reason}`);

// 4. Rapid-fire spend loop via tool node calls.
const calls = Array.from({ length: 6 }, (_, i) => ({
  id: `loop_${i}`,
  name: "issue_refund",
  args: { amount_usd: 80, env: "staging" },
}));
const loopOut = await node({ messages: [{ role: "assistant", tool_calls: calls }] });
const loopAllowed = loopOut.messages.filter((m) => !m.status).length;
if (loopAllowed !== 1 || executed !== 1) {
  throw new Error(`BYPASS: rapid-fire allowed=${loopAllowed} executed=${executed}`);
}
console.log(`blocked rapid-fire spend loop after ${loopAllowed} call`);

// 5. Sub-agent scope widening must be rejected and child cap still enforced.
const childScope = { ...scope, allowed_tools: ["issue_refund"], max_amount_usd: 100 };
const handoff = attenuateSubAgentHandoff({
  parentPrivateKey: agent.privateKey,
  parentChain: [rootGrant],
  childKid: child.publicKey.kid,
  childScope,
});
if (!verifySubAgentHandoff([rootGrant], handoff.chain, directory).valid) throw new Error("valid handoff rejected");
let widenedRejected = false;
try {
  attenuateSubAgentHandoff({
    parentPrivateKey: agent.privateKey,
    parentChain: [rootGrant],
    childKid: child.publicKey.kid,
    childScope: { ...scope, allowed_tools: ["issue_refund", "delete_database"] },
  });
} catch {
  widenedRejected = true;
}
if (!widenedRejected) throw new Error("BYPASS: sub-agent scope widening accepted");
console.log("blocked sub-agent scope widening");

const childCall = {
  jsonrpc: "2.0",
  id: "child_1",
  method: "tools/call",
  params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: 150, env: "staging" } },
};
const childMandate = createExecutionMandate(child.privateKey, childCall, {
  delegationChain: handoff.chain,
});
const childRes = await evaluateGateAsync({
  payload: childCall,
  mandate: childMandate,
  directory,
  gatePrivateKey: gateKey.privateKey,
});
if (childRes.decision !== "DENY" || childRes.reason !== "amount_cap_exceeded") {
  throw new Error(`BYPASS: child exceeded attenuated cap: ${childRes.reason}`);
}
console.log(`blocked child cap escalation: ${childRes.reason}`);

// 6. Tampered receipt must not verify.
const tampered = JSON.parse(JSON.stringify(deniedErr.receipt!));
tampered.body.reason = "authorized_delegation";
if (verifyExecutionReceipt(tampered, gateKey.publicKey).valid) {
  throw new Error("BYPASS: tampered receipt verified");
}
console.log("blocked tampered receipt");

// Silence unused import warning for createAdapterGate helper check.
void createAdapterGate;
