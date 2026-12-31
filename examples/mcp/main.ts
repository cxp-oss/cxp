/**
 * Minimal runnable MCP server protection example.
 * Run: node examples/mcp/main.ts
 */
import {
  buildSignedMcpToolCall,
  createAdapterGate,
  createMcpGateMiddleware,
  generateKeyPair,
  protectMcpServer,
  type AdapterGateOptions,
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
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_mcp_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_demo" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
const directory = {
  v: "1.0" as const,
  issuer: "https://example.test",
  updated_at: now,
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

const options: AdapterGateOptions = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
  mode: "enforce",
};

const server = protectMcpServer(
  {
    issue_refund: (args) => ({ refunded: args.amount_usd, status: "ok" }),
    lookup_order: (args) => ({ order: args.order_id, status: "paid" }),
  },
  options
);
const middleware = createMcpGateMiddleware(options);
const clientGate = createAdapterGate(options);

const signedCall = (id: string, name: string, args: Record<string, unknown>) =>
  buildSignedMcpToolCall(clientGate, name, args, { rpcId: id }).payload;

const allowed = await middleware.handle(
  signedCall("req-1", "issue_refund", { amount_usd: 120, env: "staging" }),
  async (msg) => {
    const params = msg.params as { name: string; arguments: Record<string, unknown> };
    return server.callTool(params.name, params.arguments);
  }
);
console.log("allowed tool result:", JSON.stringify(allowed));

const denied = await middleware.intercept(
  signedCall("req-2", "issue_refund", { amount_usd: 900, env: "staging" })
);
if (denied.action === "deny") {
  const receipt = denied.result!.receipt;
  console.log(
    "denied:",
    denied.result!.reason,
    "receipt valid:",
    verifyExecutionReceipt(receipt, gateKey.publicKey).valid
  );
}
