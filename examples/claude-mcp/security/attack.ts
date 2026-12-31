/**
 * Security regression: Claude -> MCP calls must block amount/env/tool
 * escalation, replay, rapid-fire spend loops, and tampered receipts.
 */
import {
  buildSignedMcpToolCall,
  createClaudeMcpBridge,
  createMcpGateMiddleware,
  CxpAdapterDeniedError,
  generateKeyPair,
  type McpRpcClient,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type GateEvaluationResult,
} from "../../../packages/gate/src/index.ts";

const scope: CapabilityScope = {
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: ["staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 150,
  max_calls_per_window: 100,
  window_seconds: 300,
  require_human_quorum: false,
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_cm_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_cm_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_cm_attack" });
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

let executions = 0;
let lastReceipt: any;
const options = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
  onReceipt: (r: GateEvaluationResult) => {
    lastReceipt = r.receipt;
  },
};
const serverMw = createMcpGateMiddleware(options);
const handlers: Record<string, (args: Record<string, unknown>) => unknown> = {
  issue_refund: (args) => {
    executions++;
    return { refunded: args.amount_usd };
  },
  lookup_order: () => ({ status: "paid" }),
};
const transport: McpRpcClient = {
  async request(message) {
    return await serverMw.handle(message, async (msg) => {
      const params = (msg.params ?? {}) as Record<string, any>;
      if (msg.method === "tools/list") {
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: { tools: [{ name: "issue_refund", inputSchema: { type: "object" } }] },
        };
      }
      const handler = handlers[params.name as string];
      if (!handler) {
        return { jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "unknown_tool" } };
      }
      return {
        jsonrpc: "2.0",
        id: msg.id,
        result: { content: [{ type: "text", text: JSON.stringify(handler(params.arguments ?? {})) }] },
      };
    });
  },
};
const bridge = createClaudeMcpBridge({ ...options, client: transport });

// 1-3. Amount, environment, and tool escalation fail closed on the MCP server.
const cases: Array<[string, Record<string, unknown>, string]> = [
  ["amount escalation", { amount_usd: 900, env: "staging" }, "amount_cap_exceeded"],
  ["env escalation", { amount_usd: 10, env: "prod" }, "env_not_allowed"],
  ["tool escalation", { env: "staging" }, "tool_not_allowed"],
];
for (const [label, args, reason] of cases) {
  const tool = label === "tool escalation" ? "delete_database" : "issue_refund";
  let caught: CxpAdapterDeniedError | undefined;
  try {
    await bridge.callTool(tool, args);
  } catch (err) {
    if (err instanceof CxpAdapterDeniedError) caught = err;
    else throw err;
  }
  if (!caught || caught.reason !== reason) {
    throw new Error(`BYPASS ${label}: ${caught ? caught.reason : "not denied"}`);
  }
  if (!verifyExecutionReceipt(caught.receipt!, gateKey.publicKey).valid) {
    throw new Error(`receipt verification failed for ${label}`);
  }
  console.log(`blocked ${label}: ${caught.reason}`);
}
if (executions !== 0) throw new Error(`BYPASS: ${executions} handlers executed`);

// 4. Rapid-fire spend loop across MCP calls (each $80, window cap $150).
let allowed = 0;
let denied = 0;
for (let i = 0; i < 4; i++) {
  try {
    await bridge.callTool("issue_refund", { amount_usd: 80, env: "staging" });
    allowed++;
  } catch (err) {
    if (!(err instanceof CxpAdapterDeniedError)) throw err;
    denied++;
  }
}
if (allowed !== 1 || denied !== 3) {
  throw new Error(`BYPASS rapid-fire: allowed=${allowed} denied=${denied}`);
}
console.log(`blocked rapid-fire spend loop after ${allowed} call`);

// 5. Mandate replay against the MCP server.
const signed = buildSignedMcpToolCall(
  bridge.gate,
  "issue_refund",
  { order_id: "ord_replay", amount_usd: 5, env: "staging" },
  { rpcId: "replay_1" }
);
const first = await transport.request(signed.payload);
const second = await transport.request(signed.payload);
const replayData = ((second as any).error?.data ?? {}) as Record<string, unknown>;
if (!(first as any).result || replayData.reason !== "mandate_replay_detected") {
  throw new Error(`BYPASS replay: ${JSON.stringify(second)}`);
}
console.log("blocked replay: mandate_replay_detected");

// 6. Tampered receipt must fail offline verification.
const tampered = JSON.parse(JSON.stringify(lastReceipt));
tampered.body.reason = "authorized_delegation";
if (verifyExecutionReceipt(tampered, gateKey.publicKey).valid) {
  throw new Error("BYPASS: tampered receipt verified");
}
console.log("blocked tampered receipt");
