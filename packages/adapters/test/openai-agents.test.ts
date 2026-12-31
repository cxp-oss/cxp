import test from "node:test";
import assert from "node:assert/strict";
import {
  buildMcpToolCallPayload,
  createAdapterGate,
  generateKeyPair,
  protectMcpServer,
  protectOpenAIAgentsHandoff,
  verifySubAgentHandoff,
  wrapOpenAIAgentsTool,
  wrapOpenAIAgentsTools,
  CxpAdapterDeniedError,
  type OpenAIAgentsHandoffLike,
  type OpenAIAgentsToolLike,
} from "../src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type PrincipalDirectory,
} from "../../gate/src/index.ts";

const NOW_MS = Date.now();
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const NOT_BEFORE = iso(NOW_MS - 60 * 60 * 1000);
const EXPIRES_AT = iso(NOW_MS + 24 * 60 * 60 * 1000);
const KEY_NB = iso(NOW_MS - 24 * 60 * 60 * 1000);
const KEY_NA = iso(NOW_MS + 365 * 24 * 60 * 60 * 1000);
const MACHINE = "hybrid-ecdsa-p256-mldsa65" as const;

function baseScope(overrides: Partial<CapabilityScope> = {}): CapabilityScope {
  return {
    allowed_tools: ["issue_refund", "lookup_order"],
    allowed_envs: ["staging"],
    max_amount_usd: 500,
    max_window_spend_usd: 1000,
    max_calls_per_window: 5,
    window_seconds: 300,
    require_human_quorum: false,
    ...overrides,
  };
}

function buildFixture(scopeOverrides: Partial<CapabilityScope> = {}) {
  const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_root_01" });
  const agent = generateKeyPair({ alg: MACHINE, kid: "agent_bot_01" });
  const child = generateKeyPair({ alg: MACHINE, kid: "agent_child_01" });
  const gateKey = generateKeyPair({ alg: MACHINE, kid: "gate_verifier_01" });
  const scope = baseScope(scopeOverrides);
  const rootGrant = createDelegationGrant(human.privateKey, {
    subjectKid: agent.publicKey.kid,
    scope,
    notBefore: NOT_BEFORE,
    expiresAt: EXPIRES_AT,
  });
  const epoch = { notBefore: KEY_NB, notAfter: KEY_NA };
  const directory: PrincipalDirectory = {
    v: "1.0",
    issuer: "https://example.test",
    updated_at: iso(NOW_MS),
    keys: [
      publicKeyToPrincipalEntry(human.publicKey, "human", epoch),
      publicKeyToPrincipalEntry(agent.publicKey, "ai-agent", epoch),
      publicKeyToPrincipalEntry(child.publicKey, "ai-agent", epoch),
      publicKeyToPrincipalEntry(gateKey.publicKey, "witness", epoch),
    ],
    circuit_breakers: [],
  };
  const adapterOptions = {
    agentPrivateKey: agent.privateKey,
    delegationChain: [rootGrant],
    directory,
    gatePrivateKey: gateKey.privateKey,
    defaultScope: scope,
  };
  return { human, agent, child, gateKey, scope, rootGrant, directory, adapterOptions };
}

function toolLike(name: string, calls: unknown[]): OpenAIAgentsToolLike {
  return {
    name,
    description: `${name} tool`,
    async invoke(_ctx: unknown, input: unknown) {
      calls.push(input);
      const args = typeof input === "string" ? JSON.parse(input) : (input as Record<string, unknown>);
      return { ok: true, amount: args.amount_usd };
    },
  };
}

test("wrapOpenAIAgentsTool denies over-cap call without executing the handler", async () => {
  const fx = buildFixture();
  const calls: unknown[] = [];
  const wrapped = wrapOpenAIAgentsTool(toolLike("issue_refund", calls), fx.adapterOptions);

  await assert.rejects(
    () => wrapped.invoke({ toolCallId: "call_deny" }, JSON.stringify({ amount_usd: 900, env: "staging" })),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "amount_cap_exceeded");
      assert.ok(err.receipt);
      const verified = verifyExecutionReceipt(
        err.receipt as never,
        fx.gateKey.publicKey as never
      ) as { valid: boolean };
      assert.equal(verified.valid, true);
      return true;
    }
  );
  assert.equal(calls.length, 0);
});

test("wrapOpenAIAgentsTool allows in-scope call and preserves raw input", async () => {
  const fx = buildFixture();
  const calls: unknown[] = [];
  const raw = JSON.stringify({ amount_usd: 40, env: "staging" });
  const wrapped = wrapOpenAIAgentsTool(toolLike("issue_refund", calls), fx.adapterOptions);

  const result = await wrapped.invoke({ toolCallId: "call_allow" }, raw);
  assert.deepEqual(result, { ok: true, amount: 40 });
  assert.equal(calls.length, 1);
  assert.equal(calls[0], raw);
});

test("wrapOpenAIAgentsTools wraps arrays and records with a shared gate", async () => {
  const fx = buildFixture();
  const refundCalls: unknown[] = [];
  const lookupCalls: unknown[] = [];
  const tools = {
    issue_refund: toolLike("issue_refund", refundCalls),
    lookup_order: toolLike("lookup_order", lookupCalls),
  };
  const wrapped = wrapOpenAIAgentsTools(tools, fx.adapterOptions);
  assert.equal(wrapped.issue_refund.name, "issue_refund");
  await wrapped.issue_refund.invoke({}, { amount_usd: 10, env: "staging" });
  assert.equal(refundCalls.length, 1);
  await assert.rejects(
    () =>
      (wrapped as Record<string, OpenAIAgentsToolLike>).lookup_order.invoke(
        {},
        { amount_usd: 10, env: "prod" }
      ),
    /CXP Gate DENY/
  );
  assert.equal(lookupCalls.length, 0);

  const arr = wrapOpenAIAgentsTools([toolLike("issue_refund", [])], fx.adapterOptions);
  assert.equal(arr.length, 1);
  assert.equal(arr[0]?.name, "issue_refund");
});

test("wrapOpenAIAgentsTool fails closed on malformed JSON string input", async () => {
  const fx = buildFixture({ allowed_envs: ["default"] });
  const calls: unknown[] = [];
  const wrapped = wrapOpenAIAgentsTool(toolLike("issue_refund", calls), fx.adapterOptions);

  await assert.rejects(
    () => wrapped.invoke({}, "{not-json"),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "adapter_extract_failed");
      assert.notEqual(err.reason, "env_not_allowed");
      assert.ok(err.receipt);
      const verified = verifyExecutionReceipt(
        err.receipt as never,
        fx.gateKey.publicKey as never
      ) as { valid: boolean };
      assert.equal(verified.valid, true);
      return true;
    }
  );
  assert.equal(calls.length, 0);
});

test("wrapOpenAIAgentsTool fails closed on expired adapter-minted mandate", async () => {
  const fx = buildFixture();
  const calls: unknown[] = [];
  let nowCalls = 0;
  const wrapped = wrapOpenAIAgentsTool(toolLike("issue_refund", calls), {
    ...fx.adapterOptions,
    now: () => (++nowCalls === 1 ? iso(NOW_MS - 3600_000) : iso(NOW_MS)),
  });

  await assert.rejects(
    () => wrapped.invoke({}, { amount_usd: 10, env: "staging" }),
    (err: unknown) => err instanceof CxpAdapterDeniedError && err.reason === "mandate_expired"
  );
  assert.equal(calls.length, 0);
});

test("protectOpenAIAgentsHandoff fails closed on malformed JSON input", async () => {
  const fx = buildFixture();
  const invoked: unknown[] = [];
  const handoff: OpenAIAgentsHandoffLike = {
    targetName: "billing_agent",
    async onInvoke(_ctx: unknown, input: unknown) {
      invoked.push(input);
      return { switched: true };
    },
  };
  const protectedHandoff = protectOpenAIAgentsHandoff(handoff, {
    ...fx.adapterOptions,
    childKid: fx.child.publicKey.kid,
    childScope: baseScope({ allowed_tools: ["issue_refund"] }),
  });

  await assert.rejects(
    () => protectedHandoff.handoff.onInvoke({}, "{not-json"),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "adapter_extract_failed");
      assert.ok(err.receipt);
      const verified = verifyExecutionReceipt(
        err.receipt as never,
        fx.gateKey.publicKey as never
      ) as { valid: boolean };
      assert.equal(verified.valid, true);
      return true;
    }
  );
  assert.equal(invoked.length, 0);
});

test("protectOpenAIAgentsHandoff rejects widening before signing and verifies narrowed chains", async () => {
  const fx = buildFixture();
  const invoked: unknown[] = [];
  const handoff: OpenAIAgentsHandoffLike = {
    targetName: "billing_agent",
    async onInvoke(_ctx: unknown, input: unknown) {
      invoked.push(input);
      return { switched: true };
    },
  };

  // Widening the child scope throws before any grant is signed.
  assert.throws(
    () =>
      protectOpenAIAgentsHandoff(handoff, {
        ...fx.adapterOptions,
        childKid: fx.child.publicKey.kid,
        childScope: baseScope({ allowed_tools: ["issue_refund", "delete_database"] }),
      }),
    /delegation_widening_violation/
  );
  assert.equal(invoked.length, 0);

  const narrowed = baseScope({
    allowed_tools: ["issue_refund"],
    max_amount_usd: 100,
    max_window_spend_usd: 200,
    max_calls_per_window: 2,
  });
  const protectedHandoff = protectOpenAIAgentsHandoff(handoff, {
    ...fx.adapterOptions,
    childKid: fx.child.publicKey.kid,
    childScope: narrowed,
  });
  assert.equal(protectedHandoff.chain.length, 2);
  assert.equal(protectedHandoff.childGrant.body.scope.max_amount_usd, 100);
  const verified = verifySubAgentHandoff(
    [fx.rootGrant],
    protectedHandoff.chain,
    fx.directory
  );
  assert.equal(verified.valid, true);

  // The handoff invocation itself is gated: handoff:billing_agent is not in scope.
  await assert.rejects(
    () => protectedHandoff.handoff.onInvoke({}, JSON.stringify({ to: "billing_agent" })),
    CxpAdapterDeniedError
  );
  assert.equal(invoked.length, 0);
});

test("openai-agents tool receipts bind the same mutation as MCP for the same call", async () => {
  const fx = buildFixture();
  const args = { amount_usd: 30, env: "staging" };

  const openaiReceipts: Array<{ receipt: { body: { mutation_sha256: string } } }> = [];
  const openaiGate = createAdapterGate({
    ...fx.adapterOptions,
    onReceipt: (r) => openaiReceipts.push(r as never),
  });
  const wrapped = wrapOpenAIAgentsTool(toolLike("issue_refund", []), fx.adapterOptions, openaiGate);
  await wrapped.invoke({ toolCallId: "same-call" }, args);

  const mcpReceipts: Array<{ receipt: { body: { mutation_sha256: string } } }> = [];
  const server = protectMcpServer(
    { issue_refund: () => ({ ok: true }) },
    { ...fx.adapterOptions, onReceipt: (r) => mcpReceipts.push(r as never) }
  );
  await server.callTool("issue_refund", args, { rpcId: "same-call" });

  const openaiMutation = openaiReceipts[0]?.receipt.body.mutation_sha256;
  assert.ok(openaiMutation);
  assert.equal(openaiMutation, mcpReceipts[0]?.receipt.body.mutation_sha256);
});

test("openai-agents adapter gate rejects a replayed signed payload", async () => {
  const fx = buildFixture();
  const gate = createAdapterGate(fx.adapterOptions);
  const payload = buildMcpToolCallPayload(
    "issue_refund",
    { amount_usd: 10, env: "staging" },
    { rpcId: "replay_call" }
  );
  const mandate = gate.mintMandate(payload);
  const first = await gate.evaluate(payload, mandate);
  assert.equal(first.allowed, true);
  const second = await gate.evaluate(payload, mandate);
  assert.equal(second.allowed, false);
  assert.equal(second.reason, "mandate_replay_detected");
});
