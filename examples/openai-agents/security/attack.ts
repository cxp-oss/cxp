/**
 * Security regression: OpenAI Agents tool escalation, rapid-fire spend loop,
 * handoff widening, attenuated child caps, and tampered receipts fail closed.
 */
import {
  attenuateSubAgentHandoff,
  CxpAdapterDeniedError,
  generateKeyPair,
  protectOpenAIAgentsHandoff,
  verifySubAgentHandoff,
  wrapOpenAIAgentsTool,
  type OpenAIAgentsToolLike,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  createExecutionMandate,
  evaluateGateAsync,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const scope: CapabilityScope = {
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: ["staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 150,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_oai_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_oai_attack" });
const child = generateKeyPair({ alg: machine, kid: "child_oai_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_oai_attack" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory = {
  v: "1.0" as const,
  issuer: "https://openai-agents.example.com",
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
const baseTool: OpenAIAgentsToolLike = {
  name: "issue_refund",
  async invoke(_ctx, input) {
    executed++;
    const args = typeof input === "string" ? JSON.parse(input) : (input as Record<string, unknown>);
    return { refunded: args.amount_usd };
  },
};
const wrapped = wrapOpenAIAgentsTool(baseTool, options);

async function expectDenied(label: string, input: Record<string, unknown>, reason: string) {
  try {
    await wrapped.invoke({ toolCallId: label }, JSON.stringify(input));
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

// 3. Tool escalation through a tool outside the granted tool list.
const deleteTool = wrapOpenAIAgentsTool(
  {
    name: "delete_database",
    async invoke() {
      executed++;
      return { ok: true };
    },
  },
  options
);
try {
  await deleteTool.invoke({}, JSON.stringify({ env: "staging" }));
  throw new Error("BYPASS: tool escalation was not denied");
} catch (err) {
  if (!(err instanceof CxpAdapterDeniedError) || err.reason !== "tool_not_allowed") throw err;
  console.log(`blocked tool escalation: ${err.reason}`);
}

// 4. Rapid-fire spend loop: cap allows one $80 call, then rejects.
await wrapped.invoke({ toolCallId: "loop_0" }, JSON.stringify({ amount_usd: 80, env: "staging" }));
await expectDenied("spend loop", { amount_usd: 80, env: "staging" }, "velocity_spend_cap_exceeded");
if (executed !== 1) throw new Error(`BYPASS: denied calls executed (${executed})`);

// 5. Handoff widening is rejected before any grant is signed.
const handoff = {
  targetName: "billing_agent",
  async onInvoke() {
    return { switched: true };
  },
};
let wideningRejected = false;
try {
  protectOpenAIAgentsHandoff(handoff, {
    ...options,
    childKid: child.publicKey.kid,
    childScope: { ...scope, allowed_tools: ["issue_refund", "delete_database"] },
  });
} catch {
  wideningRejected = true;
}
if (!wideningRejected) throw new Error("BYPASS: handoff widening accepted");
console.log("blocked handoff widening");

const childScope: CapabilityScope = {
  ...scope,
  allowed_tools: ["issue_refund"],
  max_amount_usd: 100,
  max_window_spend_usd: 100,
  max_calls_per_window: 1,
};
const attenuated = attenuateSubAgentHandoff({
  parentPrivateKey: agent.privateKey,
  parentChain: [rootGrant],
  childKid: child.publicKey.kid,
  childScope,
});
if (!verifySubAgentHandoff([rootGrant], attenuated.chain, directory).valid) {
  throw new Error("valid handoff rejected");
}

const childCall = {
  jsonrpc: "2.0",
  id: "child_1",
  method: "tools/call",
  params: { name: "issue_refund", arguments: { amount_usd: 150, env: "staging" } },
};
const childRes = await evaluateGateAsync({
  payload: childCall,
  mandate: createExecutionMandate(child.privateKey, childCall, { delegationChain: attenuated.chain }),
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
