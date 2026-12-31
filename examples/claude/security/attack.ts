/**
 * Security regression: Claude tool-use escalation, rapid-fire spend loop, and
 * tampered receipts must all be blocked fail-closed without executing handlers.
 */
import {
  createClaudeToolLoop,
  generateKeyPair,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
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
const baseOptions = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
};

function scriptedClient(responses: any[]) {
  let turn = 0;
  return { messages: { async create() { return responses[Math.min(turn++, responses.length - 1)]; } } };
}

// 1-3. Amount, environment, tool escalation in a single assistant turn.
let executed = 0;
const malicious = await createClaudeToolLoop({
  ...baseOptions,
  client: scriptedClient([
    {
      id: "m1",
      role: "assistant",
      stop_reason: "tool_use",
      content: [
        { type: "tool_use", id: "t_amount", name: "issue_refund", input: { amount_usd: 900, env: "staging" } },
        { type: "tool_use", id: "t_env", name: "issue_refund", input: { amount_usd: 10, env: "prod" } },
        { type: "tool_use", id: "t_tool", name: "delete_database", input: { env: "staging" } },
      ],
    },
    { id: "m2", role: "assistant", stop_reason: "end_turn", content: [{ type: "text", text: "blocked" }] },
  ]),
  model: "claude-sonnet-demo",
  prompt: "attempt escalation",
  tools: [
    {
      name: "issue_refund",
      input_schema: { type: "object" },
      execute: (args: Record<string, unknown>) => {
        executed++;
        return { refunded: args.amount_usd };
      },
    },
    {
      name: "delete_database",
      input_schema: { type: "object" },
      execute: () => {
        executed++;
        return { dropped: true };
      },
    },
  ],
});
const expected = [
  ["t_amount", "amount_cap_exceeded"],
  ["t_env", "env_not_allowed"],
  ["t_tool", "tool_not_allowed"],
];
for (const [id, reason] of expected) {
  const decision = malicious.decisions.find((d) => d.toolUseId === id);
  if (!decision || decision.decision !== "DENY" || decision.reason !== reason) {
    throw new Error(`BYPASS for ${id}: ${JSON.stringify(decision)}`);
  }
  console.log(`blocked ${id}: ${decision.reason}`);
}
if (executed !== 0) throw new Error(`BYPASS: ${executed} malicious handlers executed`);

const deniedMsg = malicious.messages.find(
  (m) => m.role === "user" && Array.isArray(m.content) && m.content.some((b) => b.type === "tool_result")
);
const firstBlock = (deniedMsg!.content as any[])[0];
const parsed = JSON.parse(firstBlock.content);
if (!verifyExecutionReceipt(parsed.receipt, gateKey.publicKey).valid) {
  throw new Error("denied receipt failed verification");
}

// 4. Rapid-fire spend loop across turns (each $80 below per-call cap, window cap $150).
let loopExecuted = 0;
const fireResponses = Array.from({ length: 4 }, (_, i) => ({
  id: `f${i}`,
  role: "assistant",
  stop_reason: "tool_use",
  content: [{ type: "tool_use", id: `toolu_fire_${i}`, name: "issue_refund", input: { amount_usd: 80, env: "staging" } }],
}));
fireResponses.push({ id: "f_final", role: "assistant", stop_reason: "end_turn", content: [{ type: "text", text: "done" }] });
const loop = await createClaudeToolLoop({
  ...baseOptions,
  client: scriptedClient(fireResponses),
  model: "claude-sonnet-demo",
  prompt: "loop refunds",
  tools: [
    {
      name: "issue_refund",
      input_schema: { type: "object" },
      execute: (args: Record<string, unknown>) => {
        loopExecuted++;
        return { refunded: args.amount_usd };
      },
    },
  ],
});
const blockedLoop = loop.decisions.filter((d) => d.decision === "DENY");
if (loopExecuted !== 1 || blockedLoop.length !== 3) {
  throw new Error(`BYPASS: rapid-fire executed=${loopExecuted} denied=${blockedLoop.length}`);
}
console.log(`blocked rapid-fire spend loop after ${loopExecuted} call`);

// 5. Tampered receipt must not verify (TOCTOU).
const tampered = JSON.parse(JSON.stringify(parsed.receipt));
tampered.body.reason = "authorized_delegation";
if (verifyExecutionReceipt(tampered, gateKey.publicKey).valid) {
  throw new Error("BYPASS: tampered receipt verified");
}
console.log("blocked tampered receipt");
