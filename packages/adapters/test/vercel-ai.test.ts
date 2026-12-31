import test from "node:test";
import assert from "node:assert/strict";
import {
  buildMcpToolCallPayload,
  createAdapterGate,
  generateKeyPair,
  protectMcpServer,
  wrapVercelAITool,
  wrapVercelAITools,
  cxpTools,
  CxpAdapterDeniedError,
  type VercelAIToolLike,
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
  return { human, agent, gateKey, scope, rootGrant, directory, adapterOptions };
}

function vercelTool(name: string, calls: unknown[]): VercelAIToolLike {
  return {
    name,
    description: `${name} tool`,
    async execute(input: unknown, opts?: unknown) {
      calls.push({ input, opts });
      const args = typeof input === "string" ? JSON.parse(input) : (input as Record<string, unknown>);
      return { ok: true, amount: args.amount_usd };
    },
  };
}

test("wrapVercelAITool denies over-cap call without executing the handler", async () => {
  const fx = buildFixture();
  const calls: unknown[] = [];
  const wrapped = wrapVercelAITool(vercelTool("issue_refund", calls), fx.adapterOptions);

  await assert.rejects(
    () => wrapped.execute!({ amount_usd: 900, env: "staging" }, { toolCallId: "call_deny" }) as Promise<unknown>,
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

test("wrapVercelAITool allows in-scope call and forwards input and call options", async () => {
  const fx = buildFixture();
  const calls: unknown[] = [];
  const wrapped = wrapVercelAITool(vercelTool("issue_refund", calls), fx.adapterOptions);
  const input = { amount_usd: 40, env: "staging" };
  const opts = { toolCallId: "call_allow" };

  const result = (await wrapped.execute!(input, opts)) as { ok: boolean; amount: number };
  assert.deepEqual(result, { ok: true, amount: 40 });
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0], { input, opts });
});

test("wrapVercelAITool preserves a tool without execute", () => {
  const fx = buildFixture();
  const clientTool: VercelAIToolLike = { description: "no-op client tool" };
  assert.equal(wrapVercelAITool(clientTool, fx.adapterOptions), clientTool);
});

test("cxpTools wraps records and arrays with a shared gate", async () => {
  const fx = buildFixture();
  const refundCalls: unknown[] = [];
  const lookupCalls: unknown[] = [];
  const wrapped = cxpTools(
    {
      issue_refund: vercelTool("issue_refund", refundCalls),
      lookup_order: vercelTool("lookup_order", lookupCalls),
    },
    fx.adapterOptions
  ) as Record<string, VercelAIToolLike>;

  assert.equal(wrapped.issue_refund.name, "issue_refund");
  await wrapped.issue_refund.execute!({ amount_usd: 10, env: "staging" });
  assert.equal(refundCalls.length, 1);

  await assert.rejects(
    () => wrapped.lookup_order.execute!({ amount_usd: 10, env: "prod" }) as Promise<unknown>,
    /CXP Gate DENY/
  );
  assert.equal(lookupCalls.length, 0);

  const arr = wrapVercelAITools([vercelTool("issue_refund", [])], fx.adapterOptions);
  assert.equal(arr.length, 1);
  assert.equal(arr[0]?.name, "issue_refund");
});

test("vercel-ai tool receipts bind the same mutation as MCP for the same call", async () => {
  const fx = buildFixture();
  const args = { amount_usd: 30, env: "staging" };

  const vercelReceipts: Array<{ receipt: { body: { mutation_sha256: string } } }> = [];
  const vercelGate = createAdapterGate({
    ...fx.adapterOptions,
    onReceipt: (r) => vercelReceipts.push(r as never),
  });
  const wrapped = wrapVercelAITool(vercelTool("issue_refund", []), fx.adapterOptions, vercelGate);
  await wrapped.execute!(args, { toolCallId: "same-call" });

  const mcpReceipts: Array<{ receipt: { body: { mutation_sha256: string } } }> = [];
  const server = protectMcpServer(
    { issue_refund: () => ({ ok: true }) },
    { ...fx.adapterOptions, onReceipt: (r) => mcpReceipts.push(r as never) }
  );
  await server.callTool("issue_refund", args, { rpcId: "same-call" });

  const vercelMutation = vercelReceipts[0]?.receipt.body.mutation_sha256;
  assert.ok(vercelMutation);
  assert.equal(vercelMutation, mcpReceipts[0]?.receipt.body.mutation_sha256);
});

test("vercel-ai adapter gate rejects tampered args and replayed mandates", async () => {
  const fx = buildFixture();
  const gate = createAdapterGate(fx.adapterOptions);
  const payload = buildMcpToolCallPayload(
    "issue_refund",
    { amount_usd: 10, env: "staging" },
    { rpcId: "vercel_call" }
  );
  const mandate = gate.mintMandate(payload);
  const tampered = buildMcpToolCallPayload(
    "issue_refund",
    { amount_usd: 10, env: "prod" },
    { rpcId: "vercel_call" }
  );
  const tamperedResult = await gate.evaluate(tampered, mandate);
  assert.equal(tamperedResult.allowed, false);
  assert.equal(tamperedResult.reason, "payload_hash_mismatch");

  const first = await gate.evaluate(payload, mandate);
  assert.equal(first.allowed, true);
  const replay = await gate.evaluate(payload, mandate);
  assert.equal(replay.allowed, false);
  assert.equal(replay.reason, "mandate_replay_detected");
});
