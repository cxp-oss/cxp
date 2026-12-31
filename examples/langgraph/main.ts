/**
 * Minimal runnable LangGraph/LangChain tool enforcement example.
 * Run: node examples/langgraph/main.ts
 */
import {
  createLangGraphToolNode,
  generateKeyPair,
  wrapLangGraphTool,
  CxpAdapterDeniedError,
} from "../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
} from "../../packages/gate/src/index.ts";

const scope: CapabilityScope = {
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: ["staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 1000,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_lg_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_lg_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_lg_demo" });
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
const options = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
};

// 1. Wrap an individual LangChain/LangGraph tool.
const refundTool = wrapLangGraphTool(
  {
    name: "issue_refund",
    async invoke(input: Record<string, unknown>) {
      return { refunded: input.amount_usd };
    },
  },
  options
);
console.log("allowed:", JSON.stringify(await (refundTool as any).invoke({ amount_usd: 50, env: "staging" })));
try {
  await (refundTool as any).invoke({ amount_usd: 900, env: "staging" });
} catch (err) {
  if (err instanceof CxpAdapterDeniedError) {
    console.log(
      "denied:",
      err.reason,
      "receipt valid:",
      verifyExecutionReceipt(err.receipt!, gateKey.publicKey).valid
    );
  } else {
    throw err;
  }
}

// 2. Drop-in tool node for a graph state.
const node = createLangGraphToolNode([refundTool], { ...options, toolNames: ["issue_refund"] });
const out = await node({
  messages: [
    { role: "user", content: "refund" },
    {
      role: "assistant",
      tool_calls: [
        { id: "call_1", name: "issue_refund", args: { amount_usd: 20, env: "staging" } },
        { id: "call_2", name: "issue_refund", args: { amount_usd: 800, env: "staging" } },
      ],
    },
  ],
});
for (const m of out.messages) {
  console.log("tool message", m.tool_call_id, m.status ?? "ok", m.content);
}
