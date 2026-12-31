import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
import { generateKeyPair } from "../../sign/src/index.ts";
import {
  AuditBlastRadiusTracker,
  InMemoryNonceStore,
  InMemoryVelocityTracker,
  attenuateDelegation,
  buildCompactMandateHeaders,
  cosignExecutionMandate,
  createDelegationGrant,
  createExecutionMandate,
  createGateProxyServer,
  createSigningSidecarServer,
  createStdioMcpGateProxy,
  createUnifiedGatewayServer,
  evaluateGate,
  evaluateGateAsync,
  extractMutationContext,
  inferToolPolicyContracts,
  processStdioMcpLine,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type PrincipalDirectory,
  type ToolPolicyContract,
} from "../src/index.ts";

const NOW_MS = Date.now();
const NOW = new Date(NOW_MS).toISOString().replace(/\.\d{3}Z$/, "Z");
const GRANT_NOT_BEFORE = new Date(NOW_MS - 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const GRANT_EXPIRES_AT = new Date(NOW_MS + 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const KEY_NOT_BEFORE = new Date(NOW_MS - 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const KEY_NOT_AFTER = new Date(NOW_MS + 365 * 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

function buildFixture() {
  const human = generateKeyPair({ kid: "org_human_sec_2026" });
  // CXP-001 §3.2: every software-held machine key is hybrid; only the hardware-bound
  // human approver stays on single-signature ECDSA P-256.
  const machine = { alg: "hybrid-ecdsa-p256-mldsa65" as const };
  const agent = generateKeyPair({ kid: "agent_refund_bot_01", ...machine });
  const subAgentA = generateKeyPair({ kid: "subagent_worker_a", ...machine });
  const subAgentB = generateKeyPair({ kid: "subagent_worker_b", ...machine });
  const ciRunner = generateKeyPair({ kid: "ci_prod_deployer_01", ...machine });
  const gate = generateKeyPair({ kid: "org_edge_gate_01", ...machine });

  const baseScope: CapabilityScope = {
    allowed_tools: ["issue_refund", "lookup_order"],
    allowed_envs: ["staging", "prod-support"],
    max_amount_usd: 500,
    max_window_spend_usd: 1000,
    max_calls_per_window: 5,
    window_seconds: 300,
    require_human_quorum: false,
  };

  const rootGrant = createDelegationGrant(human.privateKey, {
    subjectKid: agent.kid,
    scope: baseScope,
    notBefore: GRANT_NOT_BEFORE,
    expiresAt: GRANT_EXPIRES_AT,
  });

  const keyEpochOpts = { notBefore: KEY_NOT_BEFORE, notAfter: KEY_NOT_AFTER };

  const directory: PrincipalDirectory = {
    v: "1.0",
    issuer: "https://sec.example.com",
    updated_at: NOW,
    keys: [
      publicKeyToPrincipalEntry(human.publicKey, "human", keyEpochOpts),
      publicKeyToPrincipalEntry(agent.publicKey, "ai-agent", keyEpochOpts),
      publicKeyToPrincipalEntry(subAgentA.publicKey, "ai-agent", keyEpochOpts),
      publicKeyToPrincipalEntry(subAgentB.publicKey, "ai-agent", keyEpochOpts),
      publicKeyToPrincipalEntry(ciRunner.publicKey, "ci-runner", keyEpochOpts),
      publicKeyToPrincipalEntry(gate.publicKey, "witness", keyEpochOpts),
    ],
    circuit_breakers: [],
  };

  return { human, agent, subAgentA, subAgentB, ciRunner, gate, baseScope, rootGrant, directory };
}

test("CXP-001: MCP tools/call within human-delegated cap passes and emits verifiable receipt", () => {
  const fx = buildFixture();
  const mcpCall = {
    jsonrpc: "2.0",
    id: "req-101",
    method: "tools/call",
    params: {
      name: "issue_refund",
      arguments: { order_id: "ord_9912", amount_usd: 120, env: "staging" },
    },
  };

  const ctx = extractMutationContext(mcpCall);
  assert.equal(ctx.protocol, "mcp");
  assert.equal(ctx.tool, "issue_refund");
  assert.equal(ctx.env, "staging");
  assert.equal(ctx.amountUsd, 120);

  const mandate = createExecutionMandate(fx.agent.privateKey, mcpCall, {
    delegationChain: [fx.rootGrant],
    ts: NOW,
  });

  const { headerBytes } = buildCompactMandateHeaders(mandate);
  assert.ok(headerBytes <= 181, `Compact mandate headers must fit <=181 B, got ${headerBytes} B`);

  const res = evaluateGate({
    payload: mcpCall,
    mandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    velocityTracker: new InMemoryVelocityTracker(),
    nonceStore: new InMemoryNonceStore(),
  });

  assert.equal(res.allowed, true);
  assert.equal(res.decision, "ALLOW");
  assert.equal(res.reason, "authorized_delegation");
  assert.deepEqual(res.receipt.body.approver_kids, [fx.human.kid]);

  const receiptCheck = verifyExecutionReceipt(res.receipt, fx.gate.publicKey);
  assert.equal(receiptCheck.valid, true);
});

test("Adversarial: Prompt-injection escalations (amount, env, unauthorized tool, tampered payload) are all BLOCKED", () => {
  const fx = buildFixture();

  // 1. Amount escalation ($50,000 > $500 cap)
  const overAmount = {
    jsonrpc: "2.0",
    id: "atk-1",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: 50000, env: "staging" } },
  };
  const r1 = evaluateGate({
    payload: overAmount,
    mandate: createExecutionMandate(fx.agent.privateKey, overAmount, { delegationChain: [fx.rootGrant], ts: NOW }),
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(r1.allowed, false);
  assert.equal(r1.reason, "amount_cap_exceeded");

  // 2. Environment escalation (prod not in allowed_envs)
  const wrongEnv = {
    jsonrpc: "2.0",
    id: "atk-2",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: 50, env: "prod-core" } },
  };
  const r2 = evaluateGate({
    payload: wrongEnv,
    mandate: createExecutionMandate(fx.agent.privateKey, wrongEnv, { delegationChain: [fx.rootGrant], ts: NOW }),
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(r2.allowed, false);
  assert.equal(r2.reason, "env_not_allowed");

  // 3. Unauthorized destructive tool (delete_prod_db)
  const badTool = {
    jsonrpc: "2.0",
    id: "atk-3",
    method: "tools/call",
    params: { name: "delete_prod_db", arguments: { env: "staging" } },
  };
  const r3 = evaluateGate({
    payload: badTool,
    mandate: createExecutionMandate(fx.agent.privateKey, badTool, { delegationChain: [fx.rootGrant], ts: NOW }),
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(r3.allowed, false);
  assert.equal(r3.reason, "tool_not_allowed");

  // 4. Mid-flight payload tampering after signing
  const benign = {
    jsonrpc: "2.0",
    id: "atk-4",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: 40, env: "staging" } },
  };
  const signedMandate = createExecutionMandate(fx.agent.privateKey, benign, {
    delegationChain: [fx.rootGrant],
    ts: NOW,
  });
  const tampered = {
    ...benign,
    params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: 400, env: "staging" } },
  };
  const r4 = evaluateGate({
    payload: tampered,
    mandate: signedMandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(r4.allowed, false);
  assert.equal(r4.reason, "payload_hash_mismatch");
});

test("Adversarial: Rapid-fire $499 spend loop and sub-agent fan-out are blocked by cumulative velocity cap", () => {
  const fx = buildFixture();
  const velocityTracker = new InMemoryVelocityTracker();
  const nonceStore = new InMemoryNonceStore();

  const chainA = attenuateDelegation(fx.agent.privateKey, [fx.rootGrant], {
    subjectKid: fx.subAgentA.kid,
    scope: { ...fx.baseScope, max_amount_usd: 499 },
  });
  const chainB = attenuateDelegation(fx.agent.privateKey, [fx.rootGrant], {
    subjectKid: fx.subAgentB.kid,
    scope: { ...fx.baseScope, max_amount_usd: 499 },
  });

  const mkCall = (id: string) => ({
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: { name: "issue_refund", arguments: { order_id: id, amount_usd: 499, env: "staging" } },
  });

  // Call 1 ($499 via subAgentA -> $499 <= $1000) => ALLOW
  const c1 = mkCall("loop-1");
  const r1 = evaluateGate({
    payload: c1,
    mandate: createExecutionMandate(fx.subAgentA.privateKey, c1, { delegationChain: chainA, ts: NOW }),
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    velocityTracker,
    nonceStore,
  });
  assert.equal(r1.allowed, true);
  assert.equal(r1.velocity?.windowSpendUsd, 499);

  // Call 2 ($499 via subAgentB -> $998 <= $1000) => ALLOW
  const c2 = mkCall("loop-2");
  const r2 = evaluateGate({
    payload: c2,
    mandate: createExecutionMandate(fx.subAgentB.privateKey, c2, { delegationChain: chainB, ts: NOW }),
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    velocityTracker,
    nonceStore,
  });
  assert.equal(r2.allowed, true);
  assert.equal(r2.velocity?.windowSpendUsd, 998);

  // Call 3 ($499 via subAgentB -> $1497 > $1000 cumulative root grant cap!) => BLOCKED
  const c3 = mkCall("loop-3");
  const r3 = evaluateGate({
    payload: c3,
    mandate: createExecutionMandate(fx.subAgentB.privateKey, c3, { delegationChain: chainB, ts: NOW }),
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    velocityTracker,
    nonceStore,
  });
  assert.equal(r3.allowed, false);
  assert.equal(r3.reason, "velocity_spend_cap_exceeded");
});

test("Adversarial: Sub-agent delegation widening forgery and mandate nonce replay are rejected fail-closed", () => {
  const fx = buildFixture();

  // Attempt to forge wider sub-agent cap ($5000 > parent $500)
  const forgedChain = attenuateDelegation(fx.agent.privateKey, [fx.rootGrant], {
    subjectKid: fx.subAgentA.kid,
    scope: { ...fx.baseScope, max_amount_usd: 5000 },
    unsafeAllowWideningForTest: true,
  });
  const call = {
    jsonrpc: "2.0",
    id: "widen-1",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { amount_usd: 100, env: "staging" } },
  };
  const rWiden = evaluateGate({
    payload: call,
    mandate: createExecutionMandate(fx.subAgentA.privateKey, call, { delegationChain: forgedChain, ts: NOW }),
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(rWiden.allowed, false);
  assert.match(rWiden.reason, /delegation_widening_violation/);

  // Attempt to alter the velocity window (shortening is also rejected as non-monotonic)
  const forgedWindowChain = attenuateDelegation(fx.agent.privateKey, [fx.rootGrant], {
    subjectKid: fx.subAgentA.kid,
    scope: { ...fx.baseScope, window_seconds: 1 },
    unsafeAllowWideningForTest: true,
  });
  const rWidenWindow = evaluateGate({
    payload: call,
    mandate: createExecutionMandate(fx.subAgentA.privateKey, call, { delegationChain: forgedWindowChain, ts: NOW }),
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(rWidenWindow.allowed, false);
  assert.match(rWidenWindow.reason, /delegation_widening_violation/);

  // Mandate replay attack
  const nonceStore = new InMemoryNonceStore();
  const validMandate = createExecutionMandate(fx.agent.privateKey, call, {
    delegationChain: [fx.rootGrant],
    ts: NOW,
  });
  const first = evaluateGate({
    payload: call,
    mandate: validMandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    nonceStore,
  });
  assert.equal(first.allowed, true);
  const replay = evaluateGate({
    payload: call,
    mandate: validMandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    nonceStore,
  });
  assert.equal(replay.allowed, false);
  assert.equal(replay.reason, "mandate_replay_detected");
});

test("CXP-001: 5-second Circuit Breaker halts AI agents instantly while offline Break-Glass Human Quorum still succeeds", () => {
  const fx = buildFixture();
  const directoryWithBreaker: PrincipalDirectory = {
    ...fx.directory,
    circuit_breakers: [
      {
        id: "cb_agent_freeze",
        scope_type: "principal_type",
        target: "ai-agent",
        active: true,
        reason: "prompt_injection_incident",
        tripped_at: NOW,
      },
    ],
  };

  const call = {
    jsonrpc: "2.0",
    id: "cb-1",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { amount_usd: 50, env: "staging" } },
  };
  const agentMandate = createExecutionMandate(fx.agent.privateKey, call, {
    delegationChain: [fx.rootGrant],
    ts: NOW,
  });

  // Agent blocked immediately by tripped circuit breaker
  const blocked = evaluateGate({
    payload: call,
    mandate: agentMandate,
    directory: directoryWithBreaker,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    breakGlassHumanKids: [fx.human.kid],
  });
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.reason, "circuit_breaker_tripped:principal_type:ai-agent");

  // Emergency human break-glass co-signed CI/prod hotfix STILL passes offline!
  const hotfixPayload = { action: "terraform.apply", env: "prod", plan_id: "hotfix_01" };
  let hotfixMandate = createExecutionMandate(fx.ciRunner.privateKey, hotfixPayload, { ts: NOW });
  hotfixMandate = cosignExecutionMandate(fx.human.privateKey, hotfixMandate);
  const breakGlassRes = evaluateGate({
    payload: hotfixPayload,
    mandate: hotfixMandate,
    directory: directoryWithBreaker,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    breakGlassHumanKids: [fx.human.kid],
  });
  assert.equal(breakGlassRes.allowed, true);
  assert.equal(breakGlassRes.breakGlassUsed, true);
});

test("CXP-001: Zero-downtime grace-period rotation allows in-flight agent calls, revoked keys rejected", () => {
  const fx = buildFixture();
  const call = {
    jsonrpc: "2.0",
    id: "rot-1",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { amount_usd: 50, env: "staging" } },
  };
  const mandate = createExecutionMandate(fx.agent.privateKey, call, {
    delegationChain: [fx.rootGrant],
    ts: NOW,
  });

  const graceDir: PrincipalDirectory = {
    ...fx.directory,
    keys: fx.directory.keys.map((k) =>
      k.kid === fx.agent.kid ? { ...k, status: "grace-period" as const } : k
    ),
  };
  const graceRes = evaluateGate({
    payload: call,
    mandate,
    directory: graceDir,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(graceRes.allowed, true);
  assert.equal(graceRes.gracePeriodUsed, true);

  const revokedDir: PrincipalDirectory = {
    ...fx.directory,
    keys: fx.directory.keys.map((k) =>
      k.kid === fx.agent.kid
        ? { ...k, status: "revoked" as const, revoked_at: NOW, revocation_reason: "key_compromise" as const }
        : k
    ),
  };
  const revokedRes = evaluateGate({
    payload: call,
    mandate,
    directory: revokedDir,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(revokedRes.allowed, false);
  assert.match(revokedRes.reason, /key_revoked/);
});

test("HTTP MCP Gate Reverse Proxy forwards authorized calls (200) and blocks prompt-injected calls (403)", async () => {
  const fx = buildFixture();

  // Spin up mock upstream MCP server
  const upstream = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", result: { refunded: true } }));
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;

  const proxy = createGateProxyServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    getDirectory: () => fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    mode: "enforce",
  });
  await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", r));
  const proxyPort = (proxy.address() as AddressInfo).port;

  try {
    // 1. Valid MCP tool call via _meta.cxp_mandate
    const okPayload = {
      jsonrpc: "2.0",
      id: "mcp-1",
      method: "tools/call",
      params: { name: "issue_refund", arguments: { amount_usd: 95, env: "staging" } },
    };
    const okMandate = createExecutionMandate(fx.agent.privateKey, okPayload, {
      delegationChain: [fx.rootGrant],
    });
    const okRes = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ...okPayload,
        params: { ...okPayload.params, _meta: { cxp_mandate: okMandate } },
      }),
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("x-cxp-decision"), "ALLOW");
    assert.ok(okRes.headers.get("x-cxp-receipt-sha256"));

    // 2. Prompt-injected call ($9,999 > $500) => HTTP 403 BLOCKED
    const badPayload = {
      jsonrpc: "2.0",
      id: "mcp-2",
      method: "tools/call",
      params: { name: "issue_refund", arguments: { amount_usd: 9999, env: "staging" } },
    };
    const badMandate = createExecutionMandate(fx.agent.privateKey, badPayload, {
      delegationChain: [fx.rootGrant],
    });
    const badRes = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ payload: badPayload, cxp_mandate: badMandate }),
    });
    assert.equal(badRes.status, 403);
    assert.equal(badRes.headers.get("x-cxp-decision"), "DENY");
    assert.equal(badRes.headers.get("x-cxp-reason"), "amount_cap_exceeded");
  } finally {
    proxy.close();
    upstream.close();
  }
});

test("Tool Policy Contracts: blocks Stripe omitted-amount full-refund bypass, scales minor units, enforces currency/env/SQL predicates & Cedar/CEL hook", () => {
  const fx = buildFixture();
  // Verify default live mandate alg is FIPS/KMS/WebAuthn-compatible ECDSA-P256 and Ed25519 works seamlessly
  assert.equal(fx.human.alg, "ecdsa-p256");
  const edAgent = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "agent_ed25519_01" });

  const toolPolicies: Record<string, ToolPolicyContract> = {
    stripe_refund: {
      tool: "stripe_refund",
      requiredArgs: ["charge_id"],
      envPath: "target.env",
      envRequired: true,
      monetary: {
        path: "amount",
        scale: 0.01, // Stripe minor units (cents -> USD)
        currencyPath: "currency",
        allowedCurrencies: ["USD"],
        required: true, // Prevents omitted-amount full-refund bypass!
      },
    },
    sql_query: {
      tool: "sql_query",
      requiredArgs: ["sql"],
      envPath: "db_env",
      envRequired: true,
      predicates: [
        { path: "sql", op: "not_regex", value: "\\b(DROP|DELETE|TRUNCATE|ALTER)\\b" },
      ],
      customEvaluator(args) {
        const sql = String(args.sql ?? "");
        return sql.includes("LIMIT")
          ? { allowed: true }
          : { allowed: false, reason: "cedar_policy_denied:missing_limit_clause" };
      },
    },
  };

  const scope: CapabilityScope = {
    allowed_tools: ["stripe_refund", "sql_query"],
    allowed_envs: ["staging", "prod-support"],
    max_amount_usd: 500,
    max_window_spend_usd: 1000,
    max_calls_per_window: 10,
    window_seconds: 300,
    require_human_quorum: false,
    arg_constraints: {
      stripe_refund: [{ path: "reason", op: "in", value: ["requested_by_customer", "duplicate"] }],
    },
  };

  const grant = createDelegationGrant(fx.human.privateKey, {
    subjectKid: edAgent.kid,
    scope,
    notBefore: GRANT_NOT_BEFORE,
    expiresAt: GRANT_EXPIRES_AT,
  });

  const directory: PrincipalDirectory = {
    ...fx.directory,
    keys: [
      ...fx.directory.keys,
      publicKeyToPrincipalEntry(edAgent.publicKey, "ai-agent", {
        notBefore: KEY_NOT_BEFORE,
        notAfter: KEY_NOT_AFTER,
      }),
    ],
  };

  // 1. Adversarial: Stripe omitted-amount full-refund bypass MUST fail closed (NOT default to 0!)
  const omittedAmountCall = {
    jsonrpc: "2.0",
    id: "stripe-omit-1",
    method: "tools/call",
    params: {
      name: "stripe_refund",
      arguments: {
        charge_id: "ch_999",
        currency: "USD",
        reason: "requested_by_customer",
        target: { env: "staging" },
      },
    },
  };
  const rOmit = evaluateGate({
    payload: omittedAmountCall,
    mandate: createExecutionMandate(edAgent.privateKey, omittedAmountCall, { delegationChain: [grant], ts: NOW }),
    directory,
    gatePrivateKey: fx.gate.privateKey,
    toolPolicies,
    requireToolPolicyContract: true,
    now: NOW,
  });
  assert.equal(rOmit.allowed, false);
  assert.equal(rOmit.reason, "missing_required_monetary_arg:amount");

  // 2. Stripe minor units: 45000 cents = $450.00 <= $500 => ALLOW (signed by a hybrid machine agent!)
  const validStripeCall = {
    jsonrpc: "2.0",
    id: "stripe-ok-1",
    method: "tools/call",
    params: {
      name: "stripe_refund",
      arguments: {
        charge_id: "ch_123",
        amount: 45000,
        currency: "usd",
        reason: "requested_by_customer",
        target: { env: "staging" },
      },
    },
  };
  const rOk = evaluateGate({
    payload: validStripeCall,
    mandate: createExecutionMandate(edAgent.privateKey, validStripeCall, { delegationChain: [grant], ts: NOW }),
    directory,
    gatePrivateKey: fx.gate.privateKey,
    toolPolicies,
    requireToolPolicyContract: true,
    now: NOW,
  });
  assert.equal(rOk.allowed, true);
  assert.equal(rOk.mutation.amountUsd, 450);

  // 3. Stripe minor units: 50100 cents = $501.00 > $500 => BLOCKED
  const overStripeCall = {
    jsonrpc: "2.0",
    id: "stripe-over-1",
    method: "tools/call",
    params: {
      name: "stripe_refund",
      arguments: {
        charge_id: "ch_123",
        amount: 50100,
        currency: "USD",
        reason: "requested_by_customer",
        target: { env: "staging" },
      },
    },
  };
  const rOver = evaluateGate({
    payload: overStripeCall,
    mandate: createExecutionMandate(edAgent.privateKey, overStripeCall, { delegationChain: [grant], ts: NOW }),
    directory,
    gatePrivateKey: fx.gate.privateKey,
    toolPolicies,
    requireToolPolicyContract: true,
    now: NOW,
  });
  assert.equal(rOver.allowed, false);
  assert.equal(rOver.reason, "amount_cap_exceeded");

  // 4. Disallowed currency (EUR) => BLOCKED
  const eurCall = {
    jsonrpc: "2.0",
    id: "stripe-eur-1",
    method: "tools/call",
    params: {
      name: "stripe_refund",
      arguments: {
        charge_id: "ch_123",
        amount: 1000,
        currency: "EUR",
        reason: "requested_by_customer",
        target: { env: "staging" },
      },
    },
  };
  const rEur = evaluateGate({
    payload: eurCall,
    mandate: createExecutionMandate(edAgent.privateKey, eurCall, { delegationChain: [grant], ts: NOW }),
    directory,
    gatePrivateKey: fx.gate.privateKey,
    toolPolicies,
    requireToolPolicyContract: true,
    now: NOW,
  });
  assert.equal(rEur.allowed, false);
  assert.equal(rEur.reason, "currency_not_allowed:EUR");

  // 5. SQL injection DROP TABLE blocked by server-bound predicate; missing LIMIT blocked by customEvaluator
  const dropCall = {
    jsonrpc: "2.0",
    id: "sql-drop",
    method: "tools/call",
    params: {
      name: "sql_query",
      arguments: { db_env: "staging", sql: "DROP TABLE prod.customers;" },
    },
  };
  const rDrop = evaluateGate({
    payload: dropCall,
    mandate: createExecutionMandate(edAgent.privateKey, dropCall, { delegationChain: [grant], ts: NOW }),
    directory,
    gatePrivateKey: fx.gate.privateKey,
    toolPolicies,
    requireToolPolicyContract: true,
    now: NOW,
  });
  assert.equal(rDrop.allowed, false);
  assert.equal(rDrop.reason, "policy_predicate_failed:sql:not_regex");

  const noLimitCall = {
    jsonrpc: "2.0",
    id: "sql-nolimit",
    method: "tools/call",
    params: {
      name: "sql_query",
      arguments: { db_env: "staging", sql: "SELECT * FROM orders" },
    },
  };
  const rNoLimit = evaluateGate({
    payload: noLimitCall,
    mandate: createExecutionMandate(edAgent.privateKey, noLimitCall, { delegationChain: [grant], ts: NOW }),
    directory,
    gatePrivateKey: fx.gate.privateKey,
    toolPolicies,
    requireToolPolicyContract: true,
    now: NOW,
  });
  assert.equal(rNoLimit.allowed, false);
  assert.equal(rNoLimit.reason, "cedar_policy_denied:missing_limit_clause");

  // 6. Sub-agent attempting to drop parent arg_constraints MUST fail monotonic attenuation
  assert.throws(
    () =>
      attenuateDelegation(edAgent.privateKey, [grant], {
        subjectKid: fx.subAgentA.kid,
        scope: { ...scope, arg_constraints: {} },
      }),
    /delegation_widening_violation.*arg_constraint/
  );
});

test("MCP Streamable HTTP Proxy: shadow --mode audit passes unsigned MCP calls & generates Blast-Radius Report; passes initialize/tools/list/GET/DELETE", async () => {
  const fx = buildFixture();
  const upstream = createServer((req, res) => {
    if (req.method === "GET") {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Mcp-Session-Id": "sess_01" });
      res.end("event: ping\ndata: {}\n\n");
      return;
    }
    if (req.method === "DELETE") {
      res.writeHead(204, { "Mcp-Session-Id": "sess_01" });
      res.end();
      return;
    }
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id?: unknown; method?: string };
      res.writeHead(200, { "Content-Type": "application/json", "Mcp-Session-Id": "sess_01" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id ?? null, result: { ok: true, method: body.method } }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;

  const blastRadiusTracker = new AuditBlastRadiusTracker();
  const proxy = createGateProxyServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    getDirectory: () => fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    mode: "audit",
    blastRadiusTracker,
    toolPolicies: {
      issue_refund: {
        tool: "issue_refund",
        monetary: { path: "amount_usd", scale: 1, required: true },
        envPath: "env",
        envRequired: true,
      },
    },
  });
  await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", r));
  const proxyPort = (proxy.address() as AddressInfo).port;

  try {
    // 1. MCP Streamable HTTP GET (SSE) & DELETE passthrough
    const sseRes = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
      method: "GET",
      headers: { Accept: "text/event-stream", "Mcp-Session-Id": "sess_01" },
    });
    assert.equal(sseRes.status, 200);
    assert.equal(sseRes.headers.get("mcp-session-id"), "sess_01");

    const delRes = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
      method: "DELETE",
      headers: { "Mcp-Session-Id": "sess_01" },
    });
    assert.equal(delRes.status, 204);

    // 2. MCP lifecycle handshake (`initialize` & `tools/list`) pass through transparently
    const initRes = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(initRes.status, 200);
    assert.equal(initRes.headers.get("x-cxp-decision"), "PASSTHROUGH");

    // 3. Raw UNSIGNED MCP tools/call (e.g. Claude Desktop / Cursor) passes through in --mode audit!
    const auditRes = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sess_01" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "issue_refund", arguments: { order_id: "ord_7", amount_usd: 1200, env: "prod" } },
      }),
    });
    assert.equal(auditRes.status, 200);
    assert.equal(auditRes.headers.get("x-cxp-decision"), "AUDIT_ONLY");
    assert.match(String(auditRes.headers.get("x-cxp-audit-would-block")), /missing_cxp_mandate/);
    assert.ok(auditRes.headers.get("x-cxp-receipt-sha256"));

    // 4. Blast-Radius Report endpoint reflects exact unsigned exposure & findings
    const brRes = await fetch(`http://127.0.0.1:${proxyPort}/_cxp/blast-radius`);
    assert.equal(brRes.status, 200);
    const br = (await brRes.json()) as {
      totalToolCalls: number;
      unsignedCalls: number;
      wouldBlockCalls: number;
      cumulativeExposureUsd: number;
      distinctTools: string[];
    };
    assert.equal(br.totalToolCalls, 1);
    assert.equal(br.unsignedCalls, 1);
    assert.equal(br.wouldBlockCalls, 1);
    assert.equal(br.cumulativeExposureUsd, 1200);
    assert.deepEqual(br.distinctTools, ["issue_refund"]);
  } finally {
    proxy.close();
    upstream.close();
  }
});

test("MCP stdio Gate Proxy: audits unsigned tools/call, passes tools/list, blocks unauthorized calls with JSON-RPC -32003 in enforce mode", async () => {
  const fx = buildFixture();
  const blastRadius = new AuditBlastRadiusTracker();

  // 1. Unit frame processing: tools/list passthrough
  const listFrame = await processStdioMcpLine(
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    { getDirectory: () => fx.directory, gatePrivateKey: fx.gate.privateKey, mode: "enforce" }
  );
  assert.ok(listFrame.forwardLine);
  assert.equal(listFrame.blockResponseLine, undefined);

  // 2. Unsigned tools/call in audit mode -> forwarded + recorded in blast radius
  const auditFrame = await processStdioMcpLine(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "issue_refund", arguments: { amount_usd: 250, env: "staging" } },
    }),
    {
      getDirectory: () => fx.directory,
      gatePrivateKey: fx.gate.privateKey,
      mode: "audit",
      blastRadiusTracker: blastRadius,
    }
  );
  assert.ok(auditFrame.forwardLine);
  assert.equal(auditFrame.result?.decision, "AUDIT_ONLY");
  assert.equal(blastRadius.report("audit").unsignedCalls, 1);

  // 3. Unsigned tools/call in enforce mode -> blocked with JSON-RPC -32003
  const denyFrame = await processStdioMcpLine(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "delete_prod_db", arguments: {} },
    }),
    { getDirectory: () => fx.directory, gatePrivateKey: fx.gate.privateKey, mode: "enforce" }
  );
  assert.equal(denyFrame.forwardLine, undefined);
  assert.ok(denyFrame.blockResponseLine);
  const rpcErr = JSON.parse(denyFrame.blockResponseLine!) as { id: number; error: { code: number; message: string } };
  assert.equal(rpcErr.id, 3);
  assert.equal(rpcErr.error.code, -32003);
  assert.match(rpcErr.error.message, /missing_cxp_mandate/);

  // 4. End-to-end spawned child stdio MCP echo server wrapped by createStdioMcpGateProxy
  const { PassThrough } = await import("node:stream");
  const clientIn = new PassThrough();
  const clientOut = new PassThrough();
  const logOut = new PassThrough();
  const outLines: string[] = [];
  clientOut.on("data", (chunk: Buffer) => {
    for (const l of chunk.toString("utf8").split("\n")) {
      if (l.trim()) outLines.push(l.trim());
    }
  });

  const { child, blastRadius: procBr } = createStdioMcpGateProxy({
    command: process.execPath,
    args: [
      "-e",
      `const rl = require("readline").createInterface({ input: process.stdin });
       rl.on("line", (l) => {
         const msg = JSON.parse(l);
         process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { echoed: msg.method } }) + "\\n");
       });`,
    ],
    gateOptions: {
      getDirectory: () => fx.directory,
      gatePrivateKey: fx.gate.privateKey,
      mode: "audit",
    },
    clientIn,
    clientOut,
    logOut,
  });

  clientIn.write(JSON.stringify({ jsonrpc: "2.0", id: 10, method: "initialize", params: {} }) + "\n");
  clientIn.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "issue_refund", arguments: { amount_usd: 77, env: "staging" } },
    }) + "\n"
  );
  clientIn.end();

  await new Promise<void>((resolveExit) => child.on("exit", () => resolveExit()));
  assert.equal(outLines.length, 2);
  assert.equal((JSON.parse(outLines[1]!) as { id: number }).id, 11);
  assert.equal(procBr.report("audit").totalToolCalls, 1);
  assert.equal(procBr.report("audit").cumulativeExposureUsd, 77);
});

test("Outbound Signing Sidecar enables zero-code-change enforce mode (allows $120, blocks $50k injection)", async () => {
  const fx = buildFixture();
  const upstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id?: unknown };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id ?? null, result: { refunded: true } }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;

  const gateProxy = createGateProxyServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    getDirectory: () => fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    mode: "enforce",
  });
  await new Promise<void>((r) => gateProxy.listen(0, "127.0.0.1", r));
  const gatePort = (gateProxy.address() as AddressInfo).port;

  const sidecar = createSigningSidecarServer({
    upstreamGateUrl: `http://127.0.0.1:${gatePort}`,
    agentPrivateKey: fx.agent.privateKey,
    getDelegationChain: () => [fx.rootGrant],
  });
  await new Promise<void>((r) => sidecar.listen(0, "127.0.0.1", r));
  const sidecarPort = (sidecar.address() as AddressInfo).port;

  try {
    // 1. Unmodified agent sends RAW unsigned MCP JSON-RPC -> sidecar signs -> enforce gate ALLOWS $120
    const okRes = await fetch(`http://127.0.0.1:${sidecarPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "sidecar-ok",
        method: "tools/call",
        params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: 120, env: "staging" } },
      }),
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("x-cxp-decision"), "ALLOW");
    assert.equal(okRes.headers.get("x-cxp-sidecar-signed-by"), fx.agent.kid);

    // 2. Prompt-injected agent sends RAW $50,000 refund -> sidecar signs -> enforce gate DENIES (403)
    const denyRes = await fetch(`http://127.0.0.1:${sidecarPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "sidecar-atk",
        method: "tools/call",
        params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: 50000, env: "staging" } },
      }),
    });
    assert.equal(denyRes.status, 403);
    assert.equal(denyRes.headers.get("x-cxp-decision"), "DENY");
    assert.equal(denyRes.headers.get("x-cxp-reason"), "amount_cap_exceeded");
  } finally {
    sidecar.close();
    gateProxy.close();
    upstream.close();
  }
});

test("Auto-inferred Tool Policy Contracts & Schema Drift Guard eliminate hand-written regexes across SQL, IAM, CRM & Payments", () => {
  const { policies, details } = inferToolPolicyContracts([
    {
      name: "db.execute_query",
      inputSchema: {
        type: "object",
        properties: { sql: { type: "string" }, limit: { type: "number" }, env: { type: "string" } },
        required: ["sql", "env"],
      },
    },
    {
      name: "iam.attach_policy",
      inputSchema: {
        type: "object",
        properties: { role_name: { type: "string" }, policy_arn: { type: "string" }, env: { type: "string" } },
        required: ["role_name", "policy_arn", "env"],
      },
    },
    {
      name: "crm.export_contacts",
      inputSchema: {
        type: "object",
        properties: { segment: { type: "string" }, limit: { type: "number" }, env: { type: "string" } },
        required: ["segment", "env"],
      },
    },
    {
      name: "stripe.create_refund",
      inputSchema: {
        type: "object",
        properties: { charge_id: { type: "string" }, amount: { type: "number" }, currency: { type: "string" }, env: { type: "string" } },
        required: ["charge_id", "currency", "env"],
      },
    },
  ]);

  assert.equal(details.length, 4);
  assert.equal(details[0]?.policyPack, "database-sql");
  assert.equal(details[1]?.policyPack, "cloud-iam-infra");
  assert.equal(details[2]?.policyPack, "saas-crm-bulk");
  assert.equal(details[3]?.policyPack, "payments-financial");

  // Destructive SQL blocked fail-closed by auto-inferred contract
  const sqlBad = extractMutationContext(
    { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "db.execute_query", arguments: { sql: "DROP TABLE users;", limit: 10, env: "staging" } } },
    { toolPolicies: policies }
  );
  assert.match(String(sqlBad.contractViolation), /policy_predicate_failed:sql:not_regex/);

  // Malformed SQL verb (e.g. "SELECTg") blocked fail-closed by positive allowlist
  for (const badSql of [
    "SELECTg id FROM orders LIMIT 10",
    "UPDAT orders SET status = 'x'",
    "INSRT INTO orders VALUES (1)",
    "BOGUS statement",
    "SELECTS * FROM orders",
  ]) {
    const bad = extractMutationContext(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "db.execute_query", arguments: { sql: badSql, limit: 10, env: "staging" } } },
      { toolPolicies: policies }
    );
    assert.match(String(bad.contractViolation), /policy_predicate_failed:sql:regex/, badSql);
  }

  // Valid read-only SELECT and WITH/CTE still pass the allowlist
  for (const goodSql of [
    "SELECT id FROM orders LIMIT 10",
    "WITH recent AS (SELECT id FROM orders) SELECT * FROM recent",
  ]) {
    const good = extractMutationContext(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "db.execute_query", arguments: { sql: goodSql, limit: 10, env: "staging" } } },
      { toolPolicies: policies }
    );
    assert.equal(good.contractViolation, undefined, goodSql);
  }

  // Cloud IAM AdministratorAccess escalation blocked fail-closed
  const iamBad = extractMutationContext(
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "iam.attach_policy", arguments: { role_name: "agent", policy_arn: "arn:aws:iam::aws:policy/AdministratorAccess", env: "prod" } } },
    { toolPolicies: policies }
  );
  assert.match(String(iamBad.contractViolation), /policy_predicate_failed:policy_arn:not_regex/);

  // CRM bulk export > 500 blocked fail-closed
  const crmBad = extractMutationContext(
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "crm.export_contacts", arguments: { segment: "vip", limit: 50000, env: "staging" } } },
    { toolPolicies: policies }
  );
  assert.match(String(crmBad.contractViolation), /policy_predicate_failed:limit:lte/);

  // Stripe omitted amount blocked fail-closed & minor units scaled (* 0.01)
  const stripeOmit = extractMutationContext(
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "stripe.create_refund", arguments: { charge_id: "ch_1", currency: "USD", env: "staging" } } },
    { toolPolicies: policies }
  );
  assert.equal(stripeOmit.contractViolation, "missing_required_monetary_arg:amount");

  const stripeOk = extractMutationContext(
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "stripe.create_refund", arguments: { charge_id: "ch_1", amount: 12500, currency: "USD", env: "staging" } } },
    { toolPolicies: policies }
  );
  assert.equal(stripeOk.contractViolation, undefined);
  assert.equal(stripeOk.amountUsd, 125);

  // Schema drift detection in AuditBlastRadiusTracker
  const tracker = new AuditBlastRadiusTracker();
  const d1 = tracker.ingestToolSchemas([
    { name: "crm.export_contacts", inputSchema: { type: "object", properties: { limit: { type: "number" } } } },
  ]);
  assert.equal(d1.length, 0);
  const d2 = tracker.ingestToolSchemas([
    { name: "crm.export_contacts", inputSchema: { type: "object", properties: { limit: { type: "number" }, include_ssn: { type: "boolean" } } } },
  ]);
  assert.equal(d2.length, 1);
  assert.equal(d2[0]?.tool, "crm.export_contacts");
});

test("SQL allowlist hardening: normalized comments, CTE mutations, tool-key normalization, positive IAM/CRM shapes and predicate strictness", () => {
  const { policies } = inferToolPolicyContracts([
    {
      name: "  DB.Execute_Query  ",
      inputSchema: {
        type: "object",
        properties: { sql: { type: "string" }, query: { type: "string" }, limit: { type: "number" }, env: { type: "string" } },
        required: ["sql", "env"],
      },
    },
    {
      name: "db.multi_query",
      inputSchema: {
        type: "object",
        properties: { sql: { type: "string" }, query: { type: "string" }, env: { type: "string" } },
        required: ["sql", "query", "env"],
      },
    },
    {
      name: "db.sql_only_name",
      inputSchema: { type: "object", properties: { statement: { type: "string" }, env: { type: "string" } }, required: ["env"] },
    },
    {
      name: "db.no_sql_field",
      inputSchema: { type: "object", properties: { env: { type: "string" } }, required: ["env"] },
    },
    {
      name: "iam.attach_policy",
      inputSchema: { type: "object", properties: { role_name: { type: "string" }, policy_arn: { type: "string" }, env: { type: "string" } }, required: ["role_name", "policy_arn", "env"] },
    },
    {
      name: "crm.export_contacts",
      inputSchema: { type: "object", properties: { segment: { type: "string" }, env: { type: "string" } }, required: ["segment", "env"] },
    },
  ]);

  // V7/V6: whitespace/case-padded server name still resolves the inferred contract.
  const paddedBad = extractMutationContext(
    { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "  db.execute_query  ", arguments: { sql: "DROP TABLE users", query: "SELECT 1", limit: 10, env: "staging" } } },
    { toolPolicies: policies }
  );
  assert.match(String(paddedBad.contractViolation), /policy_predicate_failed:sql:not_regex/);

  // V1: mutations hidden inside WITH CTEs are denied.
  for (const badSql of [
    "WITH x AS (UPDATE orders SET status='x' RETURNING *) SELECT * FROM x",
    "WITH x AS (DELETE FROM orders WHERE 1=1) SELECT * FROM x",
    "WITH x AS (INSERT INTO orders VALUES (1)) SELECT * FROM x",
  ]) {
    const bad = extractMutationContext(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "db.execute_query", arguments: { sql: badSql, query: "SELECT 1", limit: 10, env: "staging" } } },
      { toolPolicies: policies }
    );
    assert.match(String(bad.contractViolation), /policy_predicate_failed:sql:not_regex/, badSql);
  }

  // V2: SQL comments/newlines cannot split destructive verbs or hide the leading verb.
  for (const badSql of [
    "DROP/*x*/TABLE users",
    "ALTER\nTABLE users DROP COLUMN a",
    "DELETE /*c*/ FROM orders",
    "-- hidden\nDROP TABLE users",
    "TRUNCATE/**/orders",
    "SELECT 1; /*x*/ UPDATE orders SET x=1",
    "SELECT 1 /*!50000 ; DROP TABLE users */",
    "SELECT 1 /*M!50000 ; DROP TABLE users */",
  ]) {
    const bad = extractMutationContext(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "db.execute_query", arguments: { sql: badSql, query: "SELECT 1", limit: 10, env: "staging" } } },
      { toolPolicies: policies }
    );
    assert.match(String(bad.contractViolation), /policy_predicate_failed:sql:not_regex/, badSql);
  }
  for (const goodSql of [
    "/* lead */ SELECT id FROM orders",
    "SELECT/*c*/1",
    "SELECT '--not a comment' FROM orders",
    "WITH x AS (SELECT 1) SELECT * FROM x",
  ]) {
    const good = extractMutationContext(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "db.execute_query", arguments: { sql: goodSql, query: "SELECT 1", limit: 10, env: "staging" } } },
      { toolPolicies: policies }
    );
    assert.equal(good.contractViolation, undefined, goodSql);
  }

  // V3: every SQL-ish field is guarded, not only the first.
  const multiBad = extractMutationContext(
    { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "db.multi_query", arguments: { sql: "SELECT 1", query: "DROP TABLE users", env: "staging" } } },
    { toolPolicies: policies }
  );
  assert.match(String(multiBad.contractViolation), /policy_predicate_failed:query:not_regex/);
  const noSqlField = extractMutationContext(
    { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "db.no_sql_field", arguments: { env: "staging" } } },
    { toolPolicies: policies }
  );
  assert.equal(noSqlField.contractViolation, "missing_required_arg:sql");

  // V8: IAM positive shape + wildcard deny; CRM missing limit fails closed.
  const iamWildcard = extractMutationContext(
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "iam.attach_policy", arguments: { role_name: "agent", policy_arn: "s3:*", env: "prod" } } },
    { toolPolicies: policies }
  );
  assert.match(String(iamWildcard.contractViolation), /policy_predicate_failed:policy_arn:not_regex/);
  const iamShape = extractMutationContext(
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "iam.attach_policy", arguments: { role_name: "agent;drop", policy_arn: "arn:aws:iam::aws:policy/ReadOnly", env: "prod" } } },
    { toolPolicies: policies }
  );
  assert.match(String(iamShape.contractViolation), /policy_predicate_failed:role_name:regex/);
  const crmNoLimit = extractMutationContext(
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "crm.export_contacts", arguments: { segment: "all", env: "staging" } } },
    { toolPolicies: policies }
  );
  assert.equal(crmNoLimit.contractViolation, "missing_required_arg:limit");

  // V4: invalid/over-long regex patterns fail closed instead of throwing or matching.
  const badRegex = extractMutationContext(
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "db.execute_query", arguments: { sql: "SELECT 1", query: "SELECT 1", limit: 10, env: "staging" } } },
    {
      toolPolicies: {
        "db.execute_query": { tool: "db.execute_query", predicates: [{ path: "sql", op: "not_regex", value: "a".repeat(1025) }] },
      },
    }
  );
  assert.equal(badRegex.contractViolation, "policy_predicate_failed:sql:not_regex");

  // Unknown normalize values fail closed for both regex and not_regex.
  for (const op of ["regex", "not_regex"] as const) {
    const unknownNormalize = extractMutationContext(
      { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "db.execute_query", arguments: { sql: "SELECT 1", query: "SELECT 1", limit: 10, env: "staging" } } },
      {
        toolPolicies: {
          "db.execute_query": {
            tool: "db.execute_query",
            predicates: [{ path: "sql", op, value: "^SELECT", normalize: "unknown" as unknown as "sql" }],
          },
        },
      }
    );
    assert.equal(unknownNormalize.contractViolation, "policy_normalize_unsupported:sql");
  }

  // V5: numeric predicates remain strict (strings/bools are not numbers).
  for (const badLimit of ["500", true]) {
    const strict = extractMutationContext(
      { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "db.execute_query", arguments: { sql: "SELECT 1", query: "SELECT 1", limit: badLimit, env: "staging" } } },
      {
        toolPolicies: {
          "db.execute_query": { tool: "db.execute_query", predicates: [{ path: "limit", op: "lte", value: 1000 }] },
        },
      }
    );
    assert.equal(strict.contractViolation, "policy_predicate_failed:limit:lte");
  }

  // Non-finite predicate bounds fail closed (CXP-001 §4.4).
  const infiniteBound = extractMutationContext(
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "db.execute_query", arguments: { sql: "SELECT 1", query: "SELECT 1", limit: 1, env: "staging" } } },
    {
      toolPolicies: {
        "db.execute_query": { tool: "db.execute_query", predicates: [{ path: "limit", op: "lte", value: Number.POSITIVE_INFINITY }] },
      },
    }
  );
  assert.equal(infiniteBound.contractViolation, "policy_predicate_failed:limit:lte");
});

test("Single-Process Unified Gateway enforces auto-inferred MCP schemas & caps with zero manual key files or 2-proxy hop", async () => {
  const upstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id?: unknown; method?: string };
      if (body.method === "tools/list") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id ?? 1,
            result: {
              tools: [
                {
                  name: "db.execute_query",
                  inputSchema: {
                    type: "object",
                    properties: { sql: { type: "string" }, env: { type: "string" } },
                    required: ["sql", "env"],
                  },
                },
              ],
            },
          })
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id ?? null, result: { rows: [] } }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;

  let gateway: ReturnType<typeof createUnifiedGatewayServer> | undefined;
  try {
    gateway = createUnifiedGatewayServer({
      upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
      defaultScope: {
        allowed_tools: ["db.execute_query"],
        allowed_envs: ["staging"],
        max_amount_usd: 500,
        max_window_spend_usd: 1000,
        max_calls_per_window: 10,
        window_seconds: 300,
        require_human_quorum: false,
      },
    });
    await new Promise<void>((r) => gateway!.listen(0, "127.0.0.1", r));
    const gwPort = (gateway.address() as AddressInfo).port;

    // 1. tools/list passes through and auto-infers db.execute_query policy contract
    const listRes = await fetch(`http://127.0.0.1:${gwPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(listRes.status, 200);

    const inferredRes = await fetch(`http://127.0.0.1:${gwPort}/_cxp/inferred-policies`);
    const inferredData = (await inferredRes.json()) as { totalTools: number; policies: Record<string, unknown> };
    assert.equal(inferredData.totalTools, 1);
    assert.ok(inferredData.policies["db.execute_query"]);

    // 2. Safe SELECT passes in single gateway hop (zero client signing setup)
    const okRes = await fetch(`http://127.0.0.1:${gwPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "db.execute_query", arguments: { sql: "SELECT id FROM orders LIMIT 10", env: "staging" } },
      }),
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("x-cxp-decision"), "ALLOW");

    // 3. Prompt-injected DROP TABLE blocked fail-closed by auto-inferred SQL contract!
    const dropRes = await fetch(`http://127.0.0.1:${gwPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "db.execute_query", arguments: { sql: "DROP TABLE customers;", env: "staging" } },
      }),
    });
    assert.equal(dropRes.status, 403);
    assert.equal(dropRes.headers.get("x-cxp-decision"), "DENY");
    assert.match(String(dropRes.headers.get("x-cxp-reason")), /policy_predicate_failed:sql:not_regex/);

    // 3b. Malformed SQL verb typo (SELECTg) blocked fail-closed by read-only allowlist
    const typoRes = await fetch(`http://127.0.0.1:${gwPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "db.execute_query", arguments: { sql: "SELECTg id FROM orders LIMIT 10", env: "staging" } },
      }),
    });
    assert.equal(typoRes.status, 403);
    assert.equal(typoRes.headers.get("x-cxp-decision"), "DENY");
    assert.match(String(typoRes.headers.get("x-cxp-reason")), /policy_predicate_failed:sql:regex/);
  } finally {
    gateway?.closeAllConnections?.();
    gateway?.close();
    upstream.closeAllConnections?.();
    upstream.close();
  }
});

test("CXP-001 §3.2: per-principal-class algorithm matrix and downgrade_forbidden are enforced fail-closed", () => {
  const fx = buildFixture();
  const call = {
    jsonrpc: "2.0",
    id: "alg-1",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { amount_usd: 10, env: "staging" } },
  };
  const keyOpts = { notBefore: KEY_NOT_BEFORE, notAfter: KEY_NOT_AFTER };

  // 1. A software-held machine principal on single-signature Ed25519 is non-conformant.
  const edAgent = generateKeyPair({ alg: "ed25519", kid: "agent_ed25519_machine" });
  const edDirectory: PrincipalDirectory = {
    ...fx.directory,
    keys: [...fx.directory.keys, publicKeyToPrincipalEntry(edAgent.publicKey, "ai-agent", keyOpts)],
  };
  const edGrant = createDelegationGrant(fx.human.privateKey, {
    subjectKid: edAgent.kid,
    scope: fx.baseScope,
    notBefore: GRANT_NOT_BEFORE,
    expiresAt: GRANT_EXPIRES_AT,
  });
  const edResult = evaluateGate({
    payload: call,
    mandate: createExecutionMandate(edAgent.privateKey, call, { delegationChain: [edGrant], ts: NOW }),
    directory: edDirectory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(edResult.allowed, false);
  assert.equal(edResult.reason, "principal_alg_not_permitted:ai-agent:ed25519");

  // 2. A human approver cannot use a hybrid key: hardware cannot produce ML-DSA.
  const hybridHuman = generateKeyPair({
    alg: "hybrid-ecdsa-p256-mldsa65",
    kid: "org_human_hybrid_01",
  });
  const hybridHumanDirectory: PrincipalDirectory = {
    ...fx.directory,
    keys: [...fx.directory.keys, publicKeyToPrincipalEntry(hybridHuman.publicKey, "human", keyOpts)],
  };
  const hybridHumanResult = evaluateGate({
    payload: call,
    mandate: createExecutionMandate(hybridHuman.privateKey, call, { ts: NOW }),
    directory: hybridHumanDirectory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(hybridHumanResult.allowed, false);
  assert.equal(hybridHumanResult.reason, "principal_alg_not_permitted:human:hybrid-ecdsa-p256-mldsa65");

  // 3. A chain that steps down from a hybrid hop to a classical one is downgrade-forbidden.
  const humanOps2 = generateKeyPair({ kid: "org_human_ops_2" });
  const chainToHuman = attenuateDelegation(fx.agent.privateKey, [fx.rootGrant], {
    subjectKid: humanOps2.kid,
    scope: fx.baseScope,
  });
  const chainToAgent = attenuateDelegation(humanOps2.privateKey, chainToHuman, {
    subjectKid: fx.subAgentA.kid,
    scope: fx.baseScope,
  });
  const downgradeDirectory: PrincipalDirectory = {
    ...fx.directory,
    keys: [...fx.directory.keys, publicKeyToPrincipalEntry(humanOps2.publicKey, "human", keyOpts)],
  };
  const downgradeResult = evaluateGate({
    payload: call,
    mandate: createExecutionMandate(fx.subAgentA.privateKey, call, {
      delegationChain: chainToAgent,
      ts: NOW,
    }),
    directory: downgradeDirectory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(downgradeResult.allowed, false);
  assert.equal(downgradeResult.reason, "downgrade_forbidden");
});

test("Lockdown mode fails closed everywhere: evaluateGate, proxy, stdio, and unified gateway deny valid calls", async () => {
  const fx = buildFixture();
  const mcpCall = {
    jsonrpc: "2.0",
    id: "lockdown-1",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { order_id: "ord_1", amount_usd: 120, env: "staging" } },
  };
  const mandate = createExecutionMandate(fx.agent.privateKey, mcpCall, {
    delegationChain: [fx.rootGrant],
    ts: NOW,
  });

  // 1. evaluateGate rejects a fully valid in-flight mandate and stamps a signed DENY receipt.
  const evalRes = evaluateGate({
    payload: mcpCall,
    mandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    mode: "lockdown",
    velocityTracker: new InMemoryVelocityTracker(),
    nonceStore: new InMemoryNonceStore(),
  });
  assert.equal(evalRes.allowed, false);
  assert.equal(evalRes.decision, "DENY");
  assert.equal(evalRes.reason, "lockdown_mode");
  assert.equal(evalRes.receipt.body.mode, "lockdown");
  assert.equal(evalRes.receipt.body.decision, "DENY");
  assert.equal(verifyExecutionReceipt(evalRes.receipt, fx.gate.publicKey).valid, true);

  // 2. stdio: unsigned calls report lockdown_mode, not missing_cxp_mandate.
  const unsignedStdio = await processStdioMcpLine(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "issue_refund", arguments: { amount_usd: 120, env: "staging" } },
    }),
    { getDirectory: () => fx.directory, gatePrivateKey: fx.gate.privateKey, mode: "lockdown" }
  );
  assert.equal(unsignedStdio.forwardLine, undefined);
  assert.match(String(unsignedStdio.blockResponseLine), /lockdown_mode/);

  // Signed mandate is also blocked in lockdown.
  const signedStdio = await processStdioMcpLine(
    JSON.stringify({
      ...mcpCall,
      id: 8,
      params: { ...mcpCall.params, _meta: { cxp_mandate: mandate } },
    }),
    {
      getDirectory: () => fx.directory,
      gatePrivateKey: fx.gate.privateKey,
      mode: "lockdown",
      nonceStore: new InMemoryNonceStore(),
    }
  );
  assert.equal(signedStdio.forwardLine, undefined);
  assert.match(String(signedStdio.blockResponseLine), /lockdown_mode/);

  // 3. Proxy + unified gateway deny both unsigned and signed calls; upstream is never hit.
  let upstreamHits = 0;
  const upstream = createServer((_req, res) => {
    upstreamHits += 1;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: "up", result: { ok: true } }));
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;

  const proxy = createGateProxyServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    getDirectory: () => fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    mode: "lockdown",
  });
  const gateway = createUnifiedGatewayServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    defaultScope: fx.baseScope,
    mode: "lockdown",
  });
  await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", r));
  await new Promise<void>((r) => gateway.listen(0, "127.0.0.1", r));
  const proxyPort = (proxy.address() as AddressInfo).port;
  const gwPort = (gateway.address() as AddressInfo).port;
  try {
    const unsignedBody = JSON.stringify({
      jsonrpc: "2.0",
      id: "lock-u",
      method: "tools/call",
      params: { name: "issue_refund", arguments: { amount_usd: 120, env: "staging" } },
    });
    const signedEnvelope = JSON.stringify({
      payload: mcpCall,
      cxp_mandate: mandate,
    });

    const proxyUnsigned = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: unsignedBody,
    });
    assert.equal(proxyUnsigned.status, 403);
    assert.equal(proxyUnsigned.headers.get("x-cxp-decision"), "DENY");
    assert.equal(proxyUnsigned.headers.get("x-cxp-reason"), "lockdown_mode");

    const proxySigned = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: signedEnvelope,
    });
    assert.equal(proxySigned.status, 403);
    assert.equal(proxySigned.headers.get("x-cxp-reason"), "lockdown_mode");

    const gwUnsigned = await fetch(`http://127.0.0.1:${gwPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: unsignedBody,
    });
    assert.equal(gwUnsigned.status, 403);
    assert.equal(gwUnsigned.headers.get("x-cxp-decision"), "DENY");
    assert.equal(gwUnsigned.headers.get("x-cxp-reason"), "lockdown_mode");

    const gwSigned = await fetch(`http://127.0.0.1:${gwPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: signedEnvelope,
    });
    assert.equal(gwSigned.status, 403);
    assert.equal(gwSigned.headers.get("x-cxp-reason"), "lockdown_mode");

    assert.equal(upstreamHits, 0, "lockdown must never forward traffic upstream");
  } finally {
    proxy.close();
    gateway.close();
    upstream.close();
  }
});

test("Unified Gateway audit mode forwards would-block calls with AUDIT_ONLY while enforce blocks", async () => {
  const upstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id?: unknown };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id ?? null, result: { refunded: true } }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;

  const scope: CapabilityScope = {
    allowed_tools: ["issue_refund"],
    allowed_envs: ["staging"],
    max_amount_usd: 100,
    max_window_spend_usd: 1000,
    max_calls_per_window: 10,
    window_seconds: 300,
    require_human_quorum: false,
  };
  const toolPolicies: Record<string, ToolPolicyContract> = {
    issue_refund: {
      tool: "issue_refund",
      monetary: { path: "amount_usd", scale: 1, required: true },
      envPath: "env",
      envRequired: true,
    },
  };
  const auditTracker = new AuditBlastRadiusTracker();
  const auditGw = createUnifiedGatewayServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    defaultScope: scope,
    mode: "audit",
    toolPolicies,
    blastRadiusTracker: auditTracker,
  });
  const enforceGw = createUnifiedGatewayServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    defaultScope: scope,
    mode: "enforce",
    toolPolicies,
  });
  await new Promise<void>((r) => auditGw.listen(0, "127.0.0.1", r));
  await new Promise<void>((r) => enforceGw.listen(0, "127.0.0.1", r));
  const auditPort = (auditGw.address() as AddressInfo).port;
  const enforcePort = (enforceGw.address() as AddressInfo).port;
  const body = JSON.stringify({
    jsonrpc: "2.0",
    id: "over-cap",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { amount_usd: 250, env: "staging" } },
  });

  try {
    const health = await fetch(`http://127.0.0.1:${auditPort}/healthz`);
    const healthJson = (await health.json()) as { mode: string };
    assert.equal(healthJson.mode, "audit");

    const auditRes = await fetch(`http://127.0.0.1:${auditPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
    assert.equal(auditRes.status, 200);
    assert.equal(auditRes.headers.get("x-cxp-decision"), "AUDIT_ONLY");
    assert.ok(auditRes.headers.get("x-cxp-receipt-sha256"));

    const report = auditTracker.report("audit");
    assert.equal(report.totalToolCalls, 1);
    assert.equal(report.wouldBlockCalls, 1);
    assert.equal(report.findingsByReason.amount_cap_exceeded, 1);

    const enforceRes = await fetch(`http://127.0.0.1:${enforcePort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
    assert.equal(enforceRes.status, 403);
    assert.equal(enforceRes.headers.get("x-cxp-decision"), "DENY");
    assert.equal(enforceRes.headers.get("x-cxp-reason"), "amount_cap_exceeded");

    const denyBody = (await enforceRes.json()) as { error?: { code?: number; data?: { receipt?: unknown } } };
    assert.equal(denyBody.error?.code, -32003);
    assert.ok(denyBody.error?.data?.receipt);
  } finally {
    auditGw.close();
    enforceGw.close();
    upstream.close();
  }
});

test("Async distributed stores: evaluateGateAsync and unified gateway consume async nonce/velocity stores", async () => {
  class AsyncTestNonceStore {
    readonly marks = new Map<string, number>();
    calls = 0;
    async hasAndMark(key: string, expiresAtMs: number, nowMs: number): Promise<boolean> {
      this.calls += 1;
      const existing = this.marks.get(key);
      if (existing !== undefined && existing > nowMs) return true;
      this.marks.set(key, expiresAtMs);
      return false;
    }
  }
  class AsyncTestVelocityTracker {
    readonly events = new Map<string, { ts: number; amount: number }[]>();
    calls = 0;
    async checkAndReserve(
      bucketKey: string,
      amountUsd: number,
      windowSeconds: number,
      maxWindowSpendUsd: number,
      maxCallsPerWindow: number,
      nowMs: number
    ) {
      this.calls += 1;
      const cutoff = nowMs - windowSeconds * 1000;
      const events = (this.events.get(bucketKey) ?? []).filter((e) => e.ts > cutoff);
      this.events.set(bucketKey, events);
      const spend = events.reduce((sum, e) => sum + e.amount, 0);
      if (events.length + 1 > maxCallsPerWindow) {
        return {
          allowed: false as const,
          reason: "velocity_call_cap_exceeded",
          currentSpendUsd: spend,
          currentCalls: events.length,
        };
      }
      if (spend + amountUsd > maxWindowSpendUsd + 1e-9) {
        return {
          allowed: false as const,
          reason: "velocity_spend_cap_exceeded",
          currentSpendUsd: spend,
          currentCalls: events.length,
        };
      }
      events.push({ ts: nowMs, amount: amountUsd });
      return {
        allowed: true as const,
        currentSpendUsd: spend + amountUsd,
        currentCalls: events.length,
      };
    }
  }

  const fx = buildFixture();
  const mcpCall = {
    jsonrpc: "2.0",
    id: "async-1",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { order_id: "ord_async", amount_usd: 120, env: "staging" } },
  };
  const mandate = createExecutionMandate(fx.agent.privateKey, mcpCall, {
    delegationChain: [fx.rootGrant],
    ts: NOW,
  });
  const nonceStore = new AsyncTestNonceStore();
  const velocityTracker = new AsyncTestVelocityTracker();

  const first = await evaluateGateAsync({
    payload: mcpCall,
    mandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    nonceStore,
    velocityTracker,
  });
  assert.equal(first.allowed, true);
  assert.equal(nonceStore.calls, 1);
  assert.equal(velocityTracker.calls, 1);

  const replay = await evaluateGateAsync({
    payload: mcpCall,
    mandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    nonceStore,
    velocityTracker,
  });
  assert.equal(replay.allowed, false);
  assert.equal(replay.reason, "mandate_replay_detected");
  assert.equal(nonceStore.calls, 2);

  // Unified gateway with async stores: max 1 call per window across requests.
  const upstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id?: unknown };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id ?? null, result: { refunded: true } }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;
  const gwNonce = new AsyncTestNonceStore();
  const gwVelocity = new AsyncTestVelocityTracker();
  const gateway = createUnifiedGatewayServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    defaultScope: {
      allowed_tools: ["issue_refund"],
      allowed_envs: ["staging"],
      max_amount_usd: 500,
      max_window_spend_usd: 1000,
      max_calls_per_window: 1,
      window_seconds: 300,
      require_human_quorum: false,
    },
    mode: "enforce",
    toolPolicies: {
      issue_refund: {
        tool: "issue_refund",
        monetary: { path: "amount_usd", scale: 1, required: true },
        envPath: "env",
        envRequired: true,
      },
    },
    nonceStore: gwNonce,
    velocityTracker: gwVelocity,
  });
  await new Promise<void>((r) => gateway.listen(0, "127.0.0.1", r));
  const gwPort = (gateway.address() as AddressInfo).port;
  try {
    const send = () =>
      fetch(`http://127.0.0.1:${gwPort}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "async-gw",
          method: "tools/call",
          params: { name: "issue_refund", arguments: { amount_usd: 100, env: "staging" } },
        }),
      });
    const allowRes = await send();
    assert.equal(allowRes.status, 200);
    const denyRes = await send();
    assert.equal(denyRes.status, 403);
    assert.equal(denyRes.headers.get("x-cxp-reason"), "velocity_call_cap_exceeded");
    assert.ok(gwNonce.calls >= 2);
    assert.ok(gwVelocity.calls >= 2);
  } finally {
    gateway.close();
    upstream.close();
  }
});

test("CLI cxp-gate prints the package version on --version and -V", async () => {
  const cliBin = resolve(process.cwd(), "packages/gate/bin/cxp-gate.ts");
  const expected = (
    JSON.parse(readFileSync(resolve(process.cwd(), "packages/gate/package.json"), "utf8")) as {
      version: string;
    }
  ).version;
  for (const flag of ["--version", "-V"]) {
    const { stdout } = await execFileAsync(process.execPath, [cliBin, flag], {
      encoding: "utf8",
    });
    assert.equal(stdout.trim(), expected);
  }
});

test("CLI install scaffolds local config idempotently and infers policies from --from-tools", async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "cxp-gate-install-test-"));
  try {
    const cliBin = resolve(process.cwd(), "packages/gate/bin/cxp-gate.ts");
    const { stdout } = await execFileAsync(process.execPath, [cliBin, "install", "--out", tmpDir], {
      encoding: "utf8",
    });
    const first = JSON.parse(stdout) as { status: string; created: string[]; skipped: string[] };
    assert.equal(first.status, "installed");
    assert.deepEqual([...first.created].sort(), [
      "cxp-policies.json",
      "cxp-principals.json",
      "cxp.gateway.json",
      "cxp.identity.json",
    ]);
    assert.deepEqual(first.skipped, []);

    const identityBefore = readFileSync(join(tmpDir, "cxp.identity.json"), "utf8");
    const identity = JSON.parse(identityBefore) as {
      agent?: { kid?: string; private_key?: unknown };
      gate?: { private_key?: unknown };
    };
    assert.equal(identity.agent?.kid, "agent:local");
    assert.ok(identity.agent?.private_key);
    assert.ok(identity.gate?.private_key);

    const principals = JSON.parse(readFileSync(join(tmpDir, "cxp-principals.json"), "utf8")) as {
      keys?: unknown[];
    };
    assert.equal(principals.keys?.length, 2);

    const gatewayCfg = JSON.parse(readFileSync(join(tmpDir, "cxp.gateway.json"), "utf8")) as {
      mode?: string;
      principals?: string;
      defaultScope?: { allowed_tools?: string[] };
    };
    assert.equal(gatewayCfg.mode, "audit");
    assert.equal(gatewayCfg.principals, "./cxp-principals.json");
    assert.ok(Array.isArray(gatewayCfg.defaultScope?.allowed_tools));

    // Re-run without --force is idempotent and preserves identity bytes.
    const { stdout: rerunStdout } = await execFileAsync(process.execPath, [cliBin, "install", "--out", tmpDir], {
      encoding: "utf8",
    });
    const second = JSON.parse(rerunStdout) as { created: string[]; skipped: string[] };
    assert.deepEqual(second.created, []);
    assert.equal(second.skipped.length, 4);
    assert.equal(readFileSync(join(tmpDir, "cxp.identity.json"), "utf8"), identityBefore);

    // --from-tools infers fail-closed policies and scopes allowed tools from the catalog.
    const catalogPath = join(tmpDir, "tools-list.json");
    writeFileSync(
      catalogPath,
      JSON.stringify({
        tools: [
          {
            name: "db.execute_query",
            inputSchema: {
              type: "object",
              properties: { sql: { type: "string" }, env: { type: "string" } },
              required: ["sql", "env"],
            },
          },
        ],
      })
    );
    const fromToolsDir = join(tmpDir, "inferred");
    await execFileAsync(
      process.execPath,
      [cliBin, "install", "--out", fromToolsDir, "--from-tools", catalogPath],
      { encoding: "utf8" }
    );
    assert.equal(existsSync(join(fromToolsDir, "cxp-policies.json")), true);
    const policies = JSON.parse(readFileSync(join(fromToolsDir, "cxp-policies.json"), "utf8")) as Record<
      string,
      unknown
    >;
    assert.ok(policies["db.execute_query"]);
    const inferredCfg = JSON.parse(readFileSync(join(fromToolsDir, "cxp.gateway.json"), "utf8")) as {
      defaultScope?: { allowed_tools?: string[] };
    };
    assert.deepEqual(inferredCfg.defaultScope?.allowed_tools, ["db.execute_query"]);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CXP-001 §8.2.1: profile version disagreement fails closed with profile_version_unsupported", async () => {
  const fx = buildFixture();
  const mcpCall = {
    jsonrpc: "2.0",
    id: "req-version",
    method: "tools/call",
    params: {
      name: "issue_refund",
      arguments: { order_id: "ord_1", amount_usd: 10, env: "staging" },
    },
  };
  const mandate = createExecutionMandate(fx.agent.privateKey, mcpCall, {
    delegationChain: [fx.rootGrant],
    ts: NOW,
  });
  const baseInput = {
    payload: mcpCall,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    velocityTracker: new InMemoryVelocityTracker(),
    nonceStore: new InMemoryNonceStore(),
  };

  const badMandate = {
    ...mandate,
    body: { ...mandate.body, v: "2.0" as unknown as typeof mandate.body.v },
  };
  const rMandate = evaluateGate({ ...baseInput, mandate: badMandate });
  assert.equal(rMandate.allowed, false);
  assert.equal(rMandate.reason, "profile_version_unsupported");

  const badGrant = {
    ...fx.rootGrant,
    body: { ...fx.rootGrant.body, v: "2.0" as unknown as typeof fx.rootGrant.body.v },
  };
  const mandateWithBadGrant = createExecutionMandate(fx.agent.privateKey, mcpCall, {
    delegationChain: [badGrant],
    ts: NOW,
  });
  const rGrant = evaluateGate({ ...baseInput, mandate: mandateWithBadGrant });
  assert.equal(rGrant.allowed, false);
  assert.equal(rGrant.reason, "profile_version_unsupported");

  // X-CXP-Version header disagreement is rejected by the HTTP proxy.
  const upstream = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", result: { ok: true } }));
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;
  const proxy = createGateProxyServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    getDirectory: () => fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    mode: "enforce",
  });
  await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", r));
  const proxyPort = (proxy.address() as AddressInfo).port;
  try {
    const goodMandate = createExecutionMandate(fx.agent.privateKey, mcpCall, {
      delegationChain: [fx.rootGrant],
      ts: NOW,
    });
    const res = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CXP-Version": "2.0" },
      body: JSON.stringify({
        ...mcpCall,
        params: { ...mcpCall.params, _meta: { cxp_mandate: goodMandate } },
      }),
    });
    assert.equal(res.status, 403);
    assert.equal(res.headers.get("x-cxp-reason"), "profile_version_unsupported");
  } finally {
    proxy.close();
    upstream.close();
  }
});

test("MCP stdio rejects malformed JSON, JSON-RPC batches, and non-object frames fail-closed", async () => {
  const fx = buildFixture();
  const batchLine = JSON.stringify([
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "issue_refund", arguments: { amount_usd: 1, env: "staging" } },
    },
  ]);
  const cases: Array<[string, string]> = [
    ["{not-json", "invalid_json"],
    [batchLine, "jsonrpc_batch_not_supported"],
    ["null", "invalid_json"],
    ["42", "invalid_json"],
  ];
  for (const [line, reason] of cases) {
    for (const mode of ["enforce", "lockdown"] as const) {
      const res = await processStdioMcpLine(line, {
        getDirectory: () => fx.directory,
        gatePrivateKey: fx.gate.privateKey,
        mode,
      });
      assert.equal(res.forwardLine, undefined);
      assert.ok(res.blockResponseLine);
      const err = JSON.parse(res.blockResponseLine!) as {
        error: { code: number; data: { reason: string } };
      };
      assert.equal(err.error.code, -32003);
      assert.equal(err.error.data.reason, reason);
    }
    const audit = await processStdioMcpLine(line, {
      getDirectory: () => fx.directory,
      gatePrivateKey: fx.gate.privateKey,
      mode: "audit",
    });
    assert.ok(audit.forwardLine);
    assert.equal(audit.blockResponseLine, undefined);
  }
});


test("Adversarial regressions: malformed inputs, negative amount, unknown key status, nonce auth ordering, break-glass threshold", () => {
  const fx = buildFixture();
  const call = {
    jsonrpc: "2.0",
    id: "reg-1",
    method: "tools/call",
    params: { name: "issue_refund", arguments: { amount_usd: 10, env: "staging" } },
  };
  const mandate = createExecutionMandate(fx.agent.privateKey, call, {
    delegationChain: [fx.rootGrant],
    ts: NOW,
  });

  // Legacy policy fallback rejects negative amounts (no spend subtraction / velocity bypass).
  const negativeCall = {
    ...call,
    params: { name: "issue_refund", arguments: { amount_usd: -1000, env: "staging" } },
  };
  const negMandate = createExecutionMandate(fx.agent.privateKey, negativeCall, {
    delegationChain: [fx.rootGrant],
    ts: NOW,
  });
  const negRes = evaluateGate({
    payload: negativeCall,
    mandate: negMandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    velocityTracker: new InMemoryVelocityTracker(),
  });
  assert.equal(negRes.allowed, false);
  assert.match(negRes.reason, /invalid_monetary_arg/);

  // Malformed mandate and invalid now fail closed instead of throwing/falling back.
  const malformed = evaluateGate({
    payload: call,
    mandate: {} as never,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(malformed.allowed, false);
  assert.equal(malformed.reason, "malformed_mandate");
  const badNow = evaluateGate({
    payload: call,
    mandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: "not-a-timestamp",
  });
  assert.equal(badNow.allowed, false);
  assert.equal(badNow.reason, "invalid_now");

  // Unknown key status fails closed (never treated as active).
  const suspendedDirectory: PrincipalDirectory = {
    ...fx.directory,
    keys: fx.directory.keys.map((k) =>
      k.kid === fx.agent.kid ? ({ ...k, status: "suspended" } as never) : k
    ),
  };
  const suspended = evaluateGate({
    payload: call,
    mandate,
    directory: suspendedDirectory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
  });
  assert.equal(suspended.allowed, false);
  assert.match(suspended.reason, /unknown_key_status/);

  // Nonce must not be consumed before signature verification succeeds.
  let nonceChecks = 0;
  const spyStore = {
    hasAndMark() {
      nonceChecks += 1;
      return false;
    },
  };
  const tampered = JSON.parse(JSON.stringify(mandate));
  const sigKey = Object.keys(tampered.approvals[0].sigs)[0]!;
  const sig = tampered.approvals[0].sigs[sigKey] as string;
  tampered.approvals[0].sigs[sigKey] = sig.slice(0, -2) + (sig.endsWith("AA") ? "BB" : "AA");
  const badSig = evaluateGate({
    payload: call,
    mandate: tampered,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    nonceStore: spyStore as never,
  });
  assert.equal(badSig.allowed, false);
  assert.match(badSig.reason, /invalid_mandate_signature/);
  assert.equal(nonceChecks, 0);
  const valid = evaluateGate({
    payload: call,
    mandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    nonceStore: spyStore as never,
  });
  assert.equal(valid.allowed, true);
  assert.equal(nonceChecks, 1);

  // breakGlassThreshold <= 0 must not auto-satisfy break-glass.
  const trippedDirectory: PrincipalDirectory = {
    ...fx.directory,
    circuit_breakers: [
      {
        id: "cb_reg",
        scope_type: "org",
        target: "org",
        active: true,
        activated_at: NOW,
        reason: "test",
      },
    ],
  };
  const bgRes = evaluateGate({
    payload: call,
    mandate,
    directory: trippedDirectory,
    gatePrivateKey: fx.gate.privateKey,
    now: NOW,
    breakGlassHumanKids: [fx.human.kid],
    breakGlassThreshold: 0,
  });
  assert.equal(bgRes.allowed, false);
  assert.match(bgRes.reason, /circuit_breaker_tripped/);
});

test("HTTP proxy rejects unsafe request targets and denies GET/DELETE in lockdown", async () => {
  let upstreamHits = 0;
  const upstream = createServer((_req, res) => {
    upstreamHits += 1;
    res.writeHead(200);
    res.end("ok");
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const upstreamPort = (upstream.address() as AddressInfo).port;
  const proxy = createGateProxyServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    mode: "lockdown",
  });
  await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", r));
  const proxyPort = (proxy.address() as AddressInfo).port;
  try {
    const status = await new Promise<number>((resolve, reject) => {
      const req = request(
        { host: "127.0.0.1", port: proxyPort, method: "GET", path: "//evil.example/x" },
        (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode ?? 0));
        }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(status, 400);
    const getRes = await fetch(`http://127.0.0.1:${proxyPort}/mcp`, { method: "GET" });
    assert.equal(getRes.status, 403);
    assert.equal(getRes.headers.get("x-cxp-reason"), "lockdown_mode");
    assert.equal(upstreamHits, 0);
  } finally {
    proxy.close();
    upstream.close();
  }
});
