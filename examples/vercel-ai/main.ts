/**
 * Minimal runnable Vercel AI SDK tool enforcement example.
 * Run: node examples/vercel-ai/main.ts
 */
import {
  cxpTools,
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapVercelAITool,
  type VercelAIToolLike,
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
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: ["staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 1000,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_vercel_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_vercel_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_vercel_demo" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory: PrincipalDirectory = {
  v: "1.0",
  issuer: "https://vercel-ai.example.com",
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

// 1. Wrap an individual Vercel AI SDK tool (execute(input, options)).
const rawRefund: VercelAIToolLike = {
  name: "issue_refund",
  description: "Issue a refund",
  async execute(input) {
    const args = input as Record<string, unknown>;
    return { refunded: args.amount_usd };
  },
};
const refundTool = wrapVercelAITool(rawRefund, options);
console.log(
  "allowed:",
  JSON.stringify(await refundTool.execute!({ amount_usd: 40, env: "staging" }, { toolCallId: "call_1" }))
);
try {
  await refundTool.execute!({ amount_usd: 900, env: "staging" }, { toolCallId: "call_2" });
} catch (err) {
  if (!(err instanceof CxpAdapterDeniedError)) throw err;
  console.log("denied:", err.reason, "receipt valid:", verifyExecutionReceipt(err.receipt!, gateKey.publicKey).valid);
}

// 2. Wrap a whole tool set with one shared gate; windows span all tools.
const tools = cxpTools(
  {
    issue_refund: rawRefund,
    lookup_order: {
      description: "Look up an order",
      async execute(input) {
        const args = input as Record<string, unknown>;
        return { order_id: args.order_id, status: "paid" };
      },
    },
  },
  options
) as Record<string, VercelAIToolLike>;

console.log(
  "lookup allowed:",
  JSON.stringify(await tools.lookup_order.execute!({ order_id: "ord_1", env: "staging" }, { toolCallId: "call_3" }))
);
try {
  await tools.lookup_order.execute!({ order_id: "ord_1", env: "prod" }, { toolCallId: "call_4" });
} catch (err) {
  if (!(err instanceof CxpAdapterDeniedError)) throw err;
  console.log("lookup denied:", err.reason);
}
