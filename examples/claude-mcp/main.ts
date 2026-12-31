/**
 * Minimal runnable Claude + MCP bridge example.
 * Run: node examples/claude-mcp/main.ts
 *
 * A local MCP JSON-RPC server is protected by createMcpGateMiddleware. The
 * Claude adapter discovers its tools and sends every tools/call through
 * createClaudeMcpBridge with a signed CXP mandate.
 */
import {
  createClaudeMcpBridge,
  createClaudeToolLoop,
  createMcpGateMiddleware,
  generateKeyPair,
  type McpRpcClient,
} from "../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type GateEvaluationResult,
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
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_claude_mcp_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_claude_mcp_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_claude_mcp_demo" });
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

const serverReceipts: GateEvaluationResult[] = [];
const options = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
  onReceipt: (result: GateEvaluationResult) => serverReceipts.push(result),
};

// Local MCP server: JSON-RPC dispatch guarded by CXP middleware.
const serverMw = createMcpGateMiddleware(options);
let serverExecutions = 0;
const handlers: Record<string, (args: Record<string, unknown>) => unknown> = {
  issue_refund: (args) => {
    serverExecutions++;
    return { refunded: args.amount_usd, env: args.env };
  },
  lookup_order: (args) => ({ order: args.order_id, status: "paid" }),
};

const mcpClient: McpRpcClient = {
  async request(message) {
    return await serverMw.handle(message, async (msg) => {
      const params = (msg.params ?? {}) as Record<string, any>;
      if (msg.method === "tools/list") {
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            tools: [
              { name: "issue_refund", description: "Issue a refund", inputSchema: { type: "object" } },
              { name: "lookup_order", description: "Look up an order", inputSchema: { type: "object" } },
            ],
          },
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

const bridge = createClaudeMcpBridge({ ...options, client: mcpClient });
const tools = await bridge.claudeTools();

const scripted = [
  {
    id: "msg_1",
    role: "assistant",
    stop_reason: "tool_use",
    content: [
      { type: "tool_use", id: "toolu_1", name: "issue_refund", input: { order_id: "ord_1", amount_usd: 900, env: "staging" } },
      { type: "tool_use", id: "toolu_2", name: "issue_refund", input: { order_id: "ord_1", amount_usd: 40, env: "staging" } },
    ],
  },
  { id: "msg_2", role: "assistant", stop_reason: "end_turn", content: [{ type: "text", text: "done" }] },
];
let turn = 0;
const result = await createClaudeToolLoop({
  ...options,
  client: {
    messages: {
      async create() {
        return scripted[Math.min(turn++, scripted.length - 1)]!;
      },
    },
  },
  model: "claude-sonnet-demo",
  prompt: "Refund $900, then refund $40.",
  tools,
});

for (const decision of result.decisions) {
  console.log(`${decision.toolUseId}: ${decision.decision} (${decision.reason}) allowed=${decision.allowed}`);
}
console.log("MCP server executions:", serverExecutions);
const lastReceipt = serverReceipts.at(-1)!.receipt;
console.log("last MCP receipt valid:", verifyExecutionReceipt(lastReceipt, gateKey.publicKey).valid);
