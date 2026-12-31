/**
 * Minimal runnable OpenAI Agents SDK tool/handoff enforcement example (TypeScript).
 * Run: node examples/openai-agents/main.ts
 */
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  protectOpenAIAgentsHandoff,
  verifySubAgentHandoff,
  wrapOpenAIAgentsTool,
  type OpenAIAgentsHandoffLike,
  type OpenAIAgentsToolLike,
} from "../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type PrincipalDirectory,
} from "../../packages/gate/src/index.ts";

const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const scope: CapabilityScope = {
  allowed_tools: ["issue_refund", "lookup_order", "handoff:billing_agent"],
  allowed_envs: ["staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 1000,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_oai_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_oai_demo" });
const child = generateKeyPair({ alg: machine, kid: "child_oai_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_oai_demo" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory: PrincipalDirectory = {
  v: "1.0",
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

// 1. Wrap a FunctionTool-like object; every invoke is gated before the handler.
const rawTool: OpenAIAgentsToolLike = {
  name: "issue_refund",
  description: "Issue a refund",
  async invoke(_ctx, input) {
    const args = typeof input === "string" ? JSON.parse(input) : (input as Record<string, unknown>);
    return { refunded: args.amount_usd };
  },
};
const refundTool = wrapOpenAIAgentsTool(rawTool, options);
console.log(
  "allowed:",
  JSON.stringify(await refundTool.invoke({ toolCallId: "call_1" }, JSON.stringify({ amount_usd: 40, env: "staging" })))
);
try {
  await refundTool.invoke({ toolCallId: "call_2" }, JSON.stringify({ amount_usd: 900, env: "staging" }));
} catch (err) {
  if (!(err instanceof CxpAdapterDeniedError)) throw err;
  console.log("denied:", err.reason, "receipt valid:", verifyExecutionReceipt(err.receipt!, gateKey.publicKey).valid);
}

// 2. Protect a handoff with strictly monotonic delegation attenuation.
const handoff: OpenAIAgentsHandoffLike = {
  targetName: "billing_agent",
  async onInvoke(_ctx, input) {
    return { switched: true, input };
  },
};
const narrowedScope: CapabilityScope = {
  ...scope,
  allowed_tools: ["issue_refund", "handoff:billing_agent"],
  max_amount_usd: 100,
  max_window_spend_usd: 200,
  max_calls_per_window: 2,
};
const protectedHandoff = protectOpenAIAgentsHandoff(handoff, {
  ...options,
  childKid: child.publicKey.kid,
  childScope: narrowedScope,
});
console.log(
  "handoff chain valid:",
  verifySubAgentHandoff([rootGrant], protectedHandoff.chain, directory).valid
);
console.log(
  "handoff allowed:",
  JSON.stringify(
    await protectedHandoff.handoff.onInvoke(
      { toolCallId: "h_1" },
      JSON.stringify({ to: "billing_agent", env: "staging" })
    )
  )
);
try {
  protectOpenAIAgentsHandoff(handoff, {
    ...options,
    childKid: child.publicKey.kid,
    childScope: { ...narrowedScope, allowed_tools: ["issue_refund", "delete_database"] },
  });
} catch (err) {
  console.log("handoff widening blocked:", err instanceof Error ? err.message : String(err));
}
