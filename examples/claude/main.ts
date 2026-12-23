/**
 * Minimal runnable Claude Messages API tool-use loop protected by CXP.
 * Run: node examples/claude/main.ts
 *
 * Uses a scripted local client so it runs with zero dependencies. Replace
 * `client` with any Anthropic SDK client exposing `messages.create(request)`.
 */
import {
  createClaudeToolLoop,
  generateKeyPair,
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
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_claude_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_claude_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_claude_demo" });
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

const scripted = [
  {
    id: "msg_1",
    role: "assistant",
    stop_reason: "tool_use",
    content: [
      { type: "tool_use", id: "toolu_1", name: "issue_refund", input: { amount_usd: 900, env: "staging" } },
    ],
  },
  {
    id: "msg_2",
    role: "assistant",
    stop_reason: "tool_use",
    content: [
      { type: "tool_use", id: "toolu_2", name: "issue_refund", input: { amount_usd: 40, env: "staging" } },
    ],
  },
  { id: "msg_3", role: "assistant", stop_reason: "end_turn", content: [{ type: "text", text: "done" }] },
];
let turn = 0;
const client = {
  messages: {
    async create() {
      return scripted[Math.min(turn++, scripted.length - 1)]!;
    },
  },
};
let executed = 0;
const result = await createClaudeToolLoop({
  client,
  model: "claude-sonnet-demo",
  prompt: "Refund $900, then refund $40.",
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
  tools: [
    {
      name: "issue_refund",
      description: "Issue a refund",
      input_schema: { type: "object" },
      execute: (input) => {
        executed++;
        return { refunded: input.amount_usd };
      },
    },
  ],
});

for (const d of result.decisions) {
  console.log(`${d.toolUseId}: ${d.decision} (${d.reason}) handlerExecuted=${d.allowed}`);
}
const toolResultMsg = result.messages.find(
  (m) => m.role === "user" && Array.isArray(m.content) && m.content.some((b) => b.type === "tool_result")
);
const deniedBlock = (toolResultMsg!.content as any[])[0];
const deniedReceipt = JSON.parse(deniedBlock.content).receipt;
console.log(
  "denied receipt valid:",
  verifyExecutionReceipt(deniedReceipt, gateKey.publicKey).valid,
  "handler executions:",
  executed
);
