/**
 * Security regression: Vercel AI SDK tool escalation, rapid-fire spend loop,
 * and tampered receipts must fail closed.
 */
import {
  cxpTools,
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapVercelAITool,
  type VercelAIToolLike,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type PrincipalDirectory,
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
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_vercel_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_vercel_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_vercel_attack" });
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
let executed = 0;
const baseTool: VercelAIToolLike = {
  name: "issue_refund",
  async execute(input) {
    executed++;
    const args = input as Record<string, unknown>;
    return { refunded: args.amount_usd };
  },
};
const wrapped = wrapVercelAITool(baseTool, options);

async function expectDenied(label: string, input: Record<string, unknown>, reason: string) {
  try {
    await wrapped.execute!(input, { toolCallId: label });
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
const deleteTool = wrapVercelAITool(
  {
    name: "delete_database",
    async execute() {
      executed++;
      return { ok: true };
    },
  },
  options
);
try {
  await deleteTool.execute!({ env: "staging" }, { toolCallId: "tool_escalation" });
  throw new Error("BYPASS: tool escalation was not denied");
} catch (err) {
  if (!(err instanceof CxpAdapterDeniedError) || err.reason !== "tool_not_allowed") throw err;
  console.log(`blocked tool escalation: ${err.reason}`);
}

// 4. Rapid-fire spend loop: one $80 call fits the $150 window, the next does not.
await wrapped.execute!({ amount_usd: 80, env: "staging" }, { toolCallId: "loop_0" });
await expectDenied("spend loop", { amount_usd: 80, env: "staging" }, "velocity_spend_cap_exceeded");
if (executed !== 1) throw new Error(`BYPASS: denied calls executed (${executed})`);

// 5. A tool set shares one gate across all tools.
const set = cxpTools({ issue_refund: baseTool, lookup_order: { name: "lookup_order" } }, options) as Record<
  string,
  VercelAIToolLike
>;
if (set.lookup_order.execute !== undefined) {
  throw new Error("BYPASS: tool without execute was wrapped");
}
if (typeof set.issue_refund.execute !== "function") {
  throw new Error("tool with execute was not wrapped");
}
console.log("shared tool-set gate verified");

// 6. Tampered receipt must not verify.
const tampered = JSON.parse(JSON.stringify(deniedErr.receipt!));
tampered.body.reason = "authorized_delegation";
if (verifyExecutionReceipt(tampered, gateKey.publicKey).valid) {
  throw new Error("BYPASS: tampered receipt verified");
}
console.log("blocked tampered receipt");
