import test from "node:test";
import assert from "node:assert/strict";
import {
  attenuateSubAgentHandoff,
  buildSignedMcpToolCall,
  createAdapterGate,
  createClaudeMcpBridge,
  createClaudeToolLoop,
  createLangGraphToolNode,
  createMcpGateMiddleware,
  CxpAdapterDeniedError,
  CxpMandateSigner,
  generateKeyPair,
  isDenied,
  protectMcpServer,
  protectMcpToolHandler,
  verifySubAgentHandoff,
  wrapLangGraphTool,
  wrapLangGraphTools,
} from "../src/index.ts";
import {
  InMemoryNonceStore,
  attenuateDelegation,
  createDelegationGrant,
  createExecutionMandate,
  evaluateGateAsync,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type DelegationGrant,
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
  const gate = generateKeyPair({ alg: MACHINE, kid: "gate_verifier_01" });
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
      publicKeyToPrincipalEntry(gate.publicKey, "witness", epoch),
    ],
    circuit_breakers: [],
  };
  return { human, agent, child, gate, scope, rootGrant, directory };
}

type Fixture = ReturnType<typeof buildFixture>;

function adapterOptions(fx: Fixture, extra: Record<string, unknown> = {}) {
  return {
    agentPrivateKey: fx.agent.privateKey,
    delegationChain: [fx.rootGrant] as readonly DelegationGrant[],
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    defaultScope: fx.scope,
    ...extra,
  };
}

function mcpCall(name: string, args: Record<string, unknown>, id: string | number = "req-1") {
  return {
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: { name, arguments: args },
  };
}

test("MCP middleware allows in-scope calls with verifiable signed receipt", async () => {
  const fx = buildFixture();
  const mw = createMcpGateMiddleware(adapterOptions(fx));
  const clientGate = createAdapterGate(adapterOptions(fx));
  const signed = buildSignedMcpToolCall(
    clientGate,
    "issue_refund",
    { amount_usd: 120, env: "staging" },
    { rpcId: "in-scope-1" }
  );
  const res = await mw.intercept(signed.payload);
  assert.equal(res.action, "forward");
  assert.equal(res.result?.allowed, true);
  assert.equal(res.result?.decision, "ALLOW");
  const check = verifyExecutionReceipt(res.result!.receipt, fx.gate.publicKey);
  assert.equal(check.valid, true);
});

test("CxpMandateSigner mirrors Python: default TTL 60 and signed payloads verify", async () => {
  const fx = buildFixture();
  const signer = new CxpMandateSigner(fx.agent.privateKey, [fx.rootGrant]);
  assert.equal(signer.ttlSeconds, 60);
  const payload = signer.buildMcpCall(
    "issue_refund",
    { amount_usd: 120, env: "staging" },
    { rpcId: "signer-1" }
  );
  const params = payload.params as Record<string, any>;
  const mandate = params._meta?.cxp_mandate;
  assert.ok(mandate);
  assert.equal(mandate.body.executor_kid, fx.agent.publicKey.kid);
  const ttlMs = Date.parse(mandate.body.expires_at) - Date.parse(mandate.body.ts);
  assert.equal(ttlMs, 60_000);
  const mw = createMcpGateMiddleware(adapterOptions(fx));
  const res = await mw.intercept(payload);
  assert.equal(res.action, "forward");
  assert.equal(res.result?.decision, "ALLOW");
});

test("MCP middleware blocks amount, env, and tool escalation without invoking next", async () => {
  const fx = buildFixture();
  const mw = createMcpGateMiddleware(adapterOptions(fx));
  const clientGate = createAdapterGate(adapterOptions(fx));
  const cases = [
    { tool: "issue_refund", args: { amount_usd: 600, env: "staging" }, reason: "amount_cap_exceeded" },
    { tool: "issue_refund", args: { amount_usd: 10, env: "prod" }, reason: "env_not_allowed" },
    { tool: "delete_database", args: { env: "staging" }, reason: "tool_not_allowed" },
  ];
  for (const { tool, args, reason } of cases) {
    let forwarded = 0;
    const signed = buildSignedMcpToolCall(clientGate, tool, args, { rpcId: `deny-${reason}` });
    const response = (await mw.handle(signed.payload, () => {
      forwarded++;
      return { ok: true };
    })) as Record<string, any>;
    assert.equal(forwarded, 0);
    assert.equal(response.error.code, -32003);
    assert.equal(response.error.data.decision, "DENY");
    assert.equal(response.error.data.reason, reason);
    assert.equal(verifyExecutionReceipt(response.error.data.receipt, fx.gate.publicKey).valid, true);
  }
  let pass = 0;
  await mw.handle({ jsonrpc: "2.0", id: "init-1", method: "initialize", params: {} }, () => {
    pass++;
    return { ok: true };
  });
  assert.equal(pass, 1);
});

test("MCP middleware verifies signed mandate, strips it, and rejects replay", async () => {
  const fx = buildFixture();
  const nonceStore = new InMemoryNonceStore();
  const mw = createMcpGateMiddleware(adapterOptions(fx, { nonceStore }));
  const clientGate = createAdapterGate(adapterOptions(fx, { nonceStore }));
  const signed = buildSignedMcpToolCall(
    clientGate,
    "issue_refund",
    { amount_usd: 50, env: "staging" },
    { rpcId: "signed-1" }
  );
  const first = await mw.intercept(signed.payload);
  assert.equal(first.action, "forward");
  assert.equal(first.result?.decision, "ALLOW");
  const forwardedParams = first.message!.params as Record<string, any>;
  assert.equal(forwardedParams._meta?.cxp_mandate, undefined);
  const second = await mw.intercept(signed.payload);
  assert.equal(second.action, "deny");
  assert.equal(second.result?.reason, "mandate_replay_detected");
});

test("MCP middleware audit mode forwards would-block calls with AUDIT_ONLY receipt", async () => {
  const fx = buildFixture();
  const mw = createMcpGateMiddleware(adapterOptions(fx, { mode: "audit" }));
  let forwarded = 0;
  const res = await mw.handle(mcpCall("issue_refund", { amount_usd: 900, env: "staging" }), (msg) => {
    forwarded++;
    return msg;
  });
  assert.equal(forwarded, 1);
  assert.ok(res);
});

test("protectMcpServer and protectMcpToolHandler fail closed before handlers execute", async () => {
  const fx = buildFixture();
  let invocations = 0;
  const server = protectMcpServer(
    {
      issue_refund: (args) => {
        invocations++;
        return { refunded: args.amount_usd };
      },
    },
    adapterOptions(fx)
  );
  const missingMandate = await server.callTool("issue_refund", {
    amount_usd: 50,
    env: "staging",
  });
  assert.equal(missingMandate.isError, true);
  assert.equal(invocations, 0);
  const deniedSigned = buildSignedMcpToolCall(
    server.gate,
    "issue_refund",
    { amount_usd: 700, env: "staging" },
    { rpcId: "server-denied-1" }
  );
  const denied = await server.callTool("issue_refund", deniedSigned.payload.params!.arguments as Record<string, unknown>, {
    mandate: deniedSigned.mandate,
    rpcId: "server-denied-1",
  });
  assert.equal(denied.isError, true);
  assert.equal(invocations, 0);
  const allowedSigned = buildSignedMcpToolCall(
    server.gate,
    "issue_refund",
    { amount_usd: 50, env: "staging" },
    { rpcId: "server-allowed-1" }
  );
  const allowed = await server.callTool("issue_refund", { amount_usd: 50, env: "staging" }, {
    mandate: allowedSigned.mandate,
    rpcId: "server-allowed-1",
  });
  assert.equal(allowed.isError, undefined);
  assert.equal(invocations, 1);

  let handlerRuns = 0;
  const handler = protectMcpToolHandler(
    (request) => {
      handlerRuns++;
      return { content: [{ type: "text", text: `ok:${request.params?.name}` }] };
    },
    adapterOptions(fx)
  );
  const bad = await handler(
    { params: { name: "issue_refund", arguments: { amount_usd: 900, env: "staging" } } },
    {}
  );
  assert.equal(handlerRuns, 0);
  assert.equal(bad.isError, true);
  const goodArgs = { amount_usd: 20, env: "staging" };
  const goodPayload = {
    jsonrpc: "2.0",
    id: "mcp_tool_call",
    method: "tools/call",
    params: { name: "issue_refund", arguments: goodArgs },
  };
  const goodMandate = createExecutionMandate(fx.agent.privateKey, goodPayload, {
    delegationChain: [fx.rootGrant],
    ts: iso(NOW_MS),
  });
  const good = await handler(
    {
      params: {
        name: "issue_refund",
        arguments: goodArgs,
        _meta: { cxp_mandate: goodMandate },
      },
    },
    {}
  );
  assert.equal(handlerRuns, 1);
  assert.equal(good.isError, undefined);
});

test("Claude tool loop blocks escalation before executing the handler and verifies receipt", async () => {
  const fx = buildFixture();
  let handlerRuns = 0;
  const requests: any[] = [];
  const responses = [
    {
      id: "msg_1",
      role: "assistant",
      stop_reason: "tool_use",
      content: [
        { type: "tool_use", id: "toolu_denied", name: "issue_refund", input: { amount_usd: 900, env: "staging" } },
      ],
    },
    { id: "msg_2", role: "assistant", stop_reason: "end_turn", content: [{ type: "text", text: "blocked" }] },
  ];
  let turn = 0;
  const client = {
    messages: {
      async create(req: Record<string, unknown>) {
        requests.push(req);
        return responses[Math.min(turn++, responses.length - 1)]!;
      },
    },
  };
  const result = await createClaudeToolLoop({
    ...adapterOptions(fx),
    client,
    model: "claude-test",
    prompt: "refund 900",
    tools: [
      {
        name: "issue_refund",
        description: "refund",
        input_schema: { type: "object" },
        execute: () => {
          handlerRuns++;
          return { ok: true };
        },
      },
    ],
  });
  assert.equal(handlerRuns, 0);
  assert.equal(result.finalMessage.id, "msg_2");
  assert.equal(result.decisions.length, 1);
  assert.equal(result.decisions[0]!.decision, "DENY");
  assert.equal(result.decisions[0]!.reason, "amount_cap_exceeded");
  assert.equal(result.decisions[0]!.allowed, false);
  assert.ok(requests.length >= 2);
  const assistantToolResultMsg = result.messages.find(
    (m) => m.role === "user" && Array.isArray(m.content) && m.content.some((b) => b.type === "tool_result")
  );
  const block = (assistantToolResultMsg!.content as any[])[0];
  assert.equal(block.is_error, true);
  const parsed = JSON.parse(block.content);
  assert.equal(parsed.decision, "DENY");
  assert.equal(verifyExecutionReceipt(parsed.receipt, fx.gate.publicKey).valid, true);
});

test("Claude tool loop executes in-scope tool and records ALLOW decision", async () => {
  const fx = buildFixture();
  let handlerRuns = 0;
  let turn = 0;
  const responses = [
    {
      id: "msg_a",
      role: "assistant",
      stop_reason: "tool_use",
      content: [
        { type: "tool_use", id: "toolu_ok", name: "issue_refund", input: { amount_usd: 40, env: "staging" } },
      ],
    },
    { id: "msg_b", role: "assistant", stop_reason: "end_turn", content: [{ type: "text", text: "done" }] },
  ];
  const result = await createClaudeToolLoop({
    ...adapterOptions(fx),
    client: {
      messages: {
        async create() {
          return responses[Math.min(turn++, responses.length - 1)]!;
        },
      },
    },
    model: "claude-test",
    prompt: "refund 40",
    tools: [
      {
        name: "issue_refund",
        input_schema: { type: "object" },
        execute: () => {
          handlerRuns++;
          return { refunded: 40 };
        },
      },
    ],
  });
  assert.equal(handlerRuns, 1);
  assert.equal(result.decisions[0]!.decision, "ALLOW");
  assert.equal(result.decisions[0]!.allowed, true);
});

test("Claude tool loop mints unique deterministic rpc ids for missing or duplicate block ids", async () => {
  const fx = buildFixture();
  let turn = 0;
  const responses = [
    {
      id: "msg_dup",
      role: "assistant",
      stop_reason: "tool_use",
      content: [
        { type: "tool_use", id: "dup", name: "issue_refund", input: { amount_usd: 10, env: "staging" } },
        { type: "tool_use", id: "dup", name: "issue_refund", input: { amount_usd: 11, env: "staging" } },
        { type: "tool_use", name: "issue_refund", input: { amount_usd: 12, env: "staging" } },
      ],
    },
    { id: "msg_done", role: "assistant", stop_reason: "end_turn", content: [{ type: "text", text: "done" }] },
  ];
  const result = await createClaudeToolLoop({
    ...adapterOptions(fx),
    client: {
      messages: {
        async create() {
          return responses[Math.min(turn++, responses.length - 1)]!;
        },
      },
    },
    model: "claude-test",
    prompt: "refund three",
    tools: [
      {
        name: "issue_refund",
        input_schema: { type: "object" },
        execute: () => ({ ok: true }),
      },
    ],
  });
  assert.deepEqual(
    result.decisions.map((d) => d.toolUseId),
    ["dup", "toolu_0_1", "toolu_0_2"]
  );
  assert.equal(new Set(result.decisions.map((d) => d.toolUseId)).size, 3);
  assert.ok(result.decisions.every((d) => d.allowed));
});

test("LangGraph tool wrapper fails closed with denial error and never invokes tool", async () => {
  const fx = buildFixture();
  let invocations = 0;
  const rawTool = {
    name: "issue_refund",
    description: "refund",
    async invoke(input: Record<string, unknown>) {
      invocations++;
      return { refunded: input.amount_usd };
    },
  };
  const wrapped = wrapLangGraphTool(rawTool, adapterOptions(fx));
  await assert.rejects(
    async () => (wrapped as typeof rawTool).invoke({ amount_usd: 900, env: "staging" }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "amount_cap_exceeded");
      assert.equal(verifyExecutionReceipt(err.receipt!, fx.gate.publicKey).valid, true);
      return true;
    }
  );
  assert.equal(invocations, 0);
  const ok = await (wrapped as typeof rawTool).invoke({ amount_usd: 30, env: "staging" });
  assert.deepEqual(ok, { refunded: 30 });
  assert.equal(invocations, 1);
});

test("individually wrapped LangGraph tools share an existing gate velocity window", async () => {
  const fx = buildFixture({ max_calls_per_window: 1 });
  const gate = createAdapterGate(adapterOptions(fx));
  const refund = wrapLangGraphTool(
    async (args: Record<string, unknown>) => ({ refunded: args.amount_usd }),
    { ...adapterOptions(fx), toolName: "issue_refund" },
    gate
  ) as (args: Record<string, unknown>) => Promise<unknown>;
  const lookup = wrapLangGraphTool(
    async (args: Record<string, unknown>) => ({ order: args.order_id }),
    { ...adapterOptions(fx), toolName: "lookup_order" },
    gate
  ) as (args: Record<string, unknown>) => Promise<unknown>;
  assert.deepEqual(await refund({ amount_usd: 10, env: "staging" }), { refunded: 10 });
  await assert.rejects(
    () => lookup({ order_id: "ord_1", env: "staging" }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "velocity_call_cap_exceeded");
      return true;
    }
  );
});

test("LangGraph tool node returns error tool message for denied call and executes allowed call", async () => {
  const fx = buildFixture();
  let invocations = 0;
  function issue_refund(args: Record<string, unknown>) {
    invocations++;
    return { refunded: args.amount_usd };
  }
  const node = createLangGraphToolNode([issue_refund], {
    ...adapterOptions(fx),
    toolNames: ["issue_refund"],
  });
  const out = await node({
    messages: [
      { role: "user", content: "do both" },
      {
        role: "assistant",
        tool_calls: [
          { id: "c1", name: "issue_refund", args: { amount_usd: 900, env: "staging" } },
          { id: "c2", name: "issue_refund", args: { amount_usd: 10, env: "staging" } },
        ],
      },
    ],
  });
  assert.equal(out.messages.length, 2);
  assert.equal(out.messages[0]!.status, "error");
  assert.equal(out.messages[0]!.role, "tool");
  assert.equal(out.messages[0]!.tool_call_id, "c1");
  const deniedBody = JSON.parse(String(out.messages[0]!.content));
  assert.equal(deniedBody.decision, "DENY");
  assert.equal(verifyExecutionReceipt(deniedBody.receipt, fx.gate.publicKey).valid, true);
  assert.equal(out.messages[1]!.status, undefined);
  assert.equal(out.messages[1]!.tool_call_id, "c2");
  assert.equal(invocations, 1);
});

test("Claude/MCP bridge signs tool calls, enforces server middleware, and surfaces denials", async () => {
  const fx = buildFixture();
  let serverRuns = 0;
  const serverReceipts: any[] = [];
  const serverMw = createMcpGateMiddleware(
    adapterOptions(fx, { onReceipt: (r: any) => serverReceipts.push(r) })
  );
  const serverHandlers: Record<string, (args: Record<string, unknown>) => unknown> = {
    issue_refund: (args) => {
      serverRuns++;
      return { refunded: args.amount_usd };
    },
    lookup_order: (args) => ({ order: args.order_id }),
  };
  const transport = {
    async request(message: Record<string, unknown>) {
      return await serverMw.handle(message, async (msg) => {
        const params = msg.params as Record<string, any>;
        if (msg.method === "tools/list") {
          return {
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              tools: Object.keys(serverHandlers).map((name) => ({
                name,
                description: `${name} tool`,
                inputSchema: { type: "object" },
              })),
            },
          };
        }
        const handler = serverHandlers[params.name];
        if (!handler) {
          return { jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "unknown_tool" } };
        }
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: { content: [{ type: "text", text: JSON.stringify(handler(params.arguments)) }] },
        };
      });
    },
  };
  const bridge = createClaudeMcpBridge({ ...adapterOptions(fx), client: transport });
  const discovered = await bridge.listTools();
  assert.deepEqual(
    discovered.map((t) => t.name),
    ["issue_refund", "lookup_order"]
  );
  const tools = await bridge.claudeTools();
  assert.equal(tools.length, 2);

  const allowed = await bridge.callTool("issue_refund", { amount_usd: 25, env: "staging" });
  assert.equal(serverRuns, 1);
  assert.match(JSON.stringify(allowed), /25/);
  assert.equal(verifyExecutionReceipt(serverReceipts.at(-1).receipt, fx.gate.publicKey).valid, true);

  let deniedError: unknown;
  try {
    await bridge.callTool("issue_refund", { amount_usd: 900, env: "staging" });
  } catch (err) {
    deniedError = err;
  }
  assert.ok(deniedError instanceof CxpAdapterDeniedError);
  assert.equal((deniedError as CxpAdapterDeniedError).reason, "amount_cap_exceeded");
  assert.equal(serverRuns, 1);
  assert.equal(
    verifyExecutionReceipt((deniedError as CxpAdapterDeniedError).receipt!, fx.gate.publicKey).valid,
    true
  );

  // Claude turn discovers tools through MCP and executes only authorized calls.
  const loopBridge = createClaudeMcpBridge({ ...adapterOptions(fx), client: transport });
  const loopTools = await loopBridge.claudeTools();
  const responses = [
    {
      id: "cm1",
      role: "assistant",
      stop_reason: "tool_use",
      content: [
        { type: "tool_use", id: "toolu_ok", name: "issue_refund", input: { amount_usd: 30, env: "staging" } },
        { type: "tool_use", id: "toolu_bad", name: "issue_refund", input: { amount_usd: 900, env: "staging" } },
      ],
    },
    { id: "cm2", role: "assistant", stop_reason: "end_turn", content: [{ type: "text", text: "done" }] },
  ];
  let turn = 0;
  const result = await createClaudeToolLoop({
    ...adapterOptions(fx),
    client: { messages: { async create() { return responses[Math.min(turn++, 1)]!; } } },
    model: "claude-test",
    prompt: "refund",
    tools: loopTools,
  });
  assert.equal(result.decisions.find((d) => d.toolUseId === "toolu_ok")?.allowed, true);
  assert.equal(result.decisions.find((d) => d.toolUseId === "toolu_bad")?.reason, "amount_cap_exceeded");
  assert.equal(serverRuns, 2);
});

test("sub-agent handoff attenuates monotonically and rejects widened or extended grants", async () => {
  const fx = buildFixture();
  const childScope = baseScope({
    allowed_tools: ["issue_refund"],
    max_amount_usd: 100,
    max_window_spend_usd: 200,
    max_calls_per_window: 2,
  });
  const handoff = attenuateSubAgentHandoff({
    parentPrivateKey: fx.agent.privateKey,
    parentChain: [fx.rootGrant],
    childKid: fx.child.publicKey.kid,
    childScope,
  });
  assert.equal(handoff.chain.length, 2);
  assert.equal(handoff.childGrant.body.scope.max_amount_usd, 100);
  assert.equal(verifySubAgentHandoff([fx.rootGrant], handoff.chain, fx.directory).valid, true);

  assert.throws(
    () =>
      attenuateSubAgentHandoff({
        parentPrivateKey: fx.agent.privateKey,
        parentChain: [fx.rootGrant],
        childKid: fx.child.publicKey.kid,
        childScope: baseScope({ allowed_tools: ["issue_refund", "delete_database"] }),
      }),
    /delegation_widening_violation/
  );
  assert.throws(
    () =>
      attenuateSubAgentHandoff({
        parentPrivateKey: fx.agent.privateKey,
        parentChain: [fx.rootGrant],
        childKid: fx.child.publicKey.kid,
        childScope,
        expiresAt: iso(NOW_MS + 48 * 60 * 60 * 1000),
      }),
    /delegation_widening_violation/
  );

  const allowedCall = mcpCall("issue_refund", { amount_usd: 50, env: "staging" });
  const allowedMandate = createExecutionMandate(fx.child.privateKey, allowedCall, {
    delegationChain: handoff.chain,
    ts: iso(NOW_MS),
  });
  const allowed = await evaluateGateAsync({
    payload: allowedCall,
    mandate: allowedMandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
  });
  assert.equal(allowed.decision, "ALLOW");
  assert.equal(verifyExecutionReceipt(allowed.receipt, fx.gate.publicKey).valid, true);

  const aboveChildCapCall = mcpCall("issue_refund", { amount_usd: 150, env: "staging" });
  const aboveChildCapMandate = createExecutionMandate(fx.child.privateKey, aboveChildCapCall, {
    delegationChain: handoff.chain,
    ts: iso(NOW_MS),
  });
  const denied = await evaluateGateAsync({
    payload: aboveChildCapCall,
    mandate: aboveChildCapMandate,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
  });
  assert.equal(denied.decision, "DENY");
  assert.equal(denied.reason, "amount_cap_exceeded");

  const forged = attenuateDelegation(fx.agent.privateKey, [fx.rootGrant], {
    subjectKid: fx.child.publicKey.kid,
    scope: baseScope({ allowed_tools: ["delete_database"] }),
    unsafeAllowWideningForTest: true,
  });
  const verified = verifySubAgentHandoff([fx.rootGrant], forged, fx.directory);
  assert.equal(verified.valid, false);
  assert.match(verified.error ?? "", /delegation_widening_violation/);
});

test("MCP server-side middleware fails closed on unsigned, batch, and non-object JSON-RPC", async () => {
  const fx = buildFixture();
  const mw = createMcpGateMiddleware(adapterOptions(fx));
  let forwarded = 0;
  const next = () => {
    forwarded++;
    return { ok: true };
  };
  const unsigned = (await mw.handle(
    mcpCall("issue_refund", { amount_usd: 10, env: "staging" }),
    next
  )) as Record<string, any>;
  assert.equal(forwarded, 0);
  assert.equal(unsigned.error.code, -32003);
  assert.equal(unsigned.error.data.decision, "DENY");
  assert.equal(unsigned.error.data.reason, "missing_cxp_mandate");
  assert.equal(verifyExecutionReceipt(unsigned.error.data.receipt, fx.gate.publicKey).valid, true);

  const batch = (await mw.handle(
    [mcpCall("issue_refund", { amount_usd: 10, env: "staging" })],
    next
  )) as Record<string, any>;
  assert.equal(batch.error.code, -32003);
  assert.equal(batch.error.data.decision, "DENY");
  assert.equal(batch.error.data.reason, "jsonrpc_batch_not_supported");
  assert.equal(verifyExecutionReceipt(batch.error.data.receipt, fx.gate.publicKey).valid, true);

  for (const invalid of ["not-an-object", null, 42]) {
    const response = (await mw.handle(invalid, next)) as Record<string, any>;
    assert.equal(response.error.code, -32003);
    assert.equal(response.error.data.decision, "DENY");
    assert.equal(response.error.data.reason, "invalid_jsonrpc");
    assert.equal(verifyExecutionReceipt(response.error.data.receipt, fx.gate.publicKey).valid, true);
  }
  assert.equal(forwarded, 0);

  const auditMw = createMcpGateMiddleware(adapterOptions(fx, { mode: "audit" }));
  const audited = await auditMw.intercept(mcpCall("issue_refund", { amount_usd: 10, env: "staging" }));
  assert.equal(audited.action, "forward");
  assert.equal(audited.result?.decision, "AUDIT_ONLY");
  assert.match(audited.result?.reason ?? "", /audit_would_block:missing_cxp_mandate/);
  assert.equal(verifyExecutionReceipt(audited.result!.receipt, fx.gate.publicKey).valid, true);
});

test("protectMcpToolHandler rejects unsigned calls, strips mandates, and enforces caps", async () => {
  const fx = buildFixture();
  let runs = 0;
  let seenMeta: Record<string, unknown> | undefined;
  const handler = protectMcpToolHandler(
    (request) => {
      runs++;
      seenMeta = request.params?._meta;
      return { content: [{ type: "text", text: "ok" }] };
    },
    adapterOptions(fx)
  );
  const unsigned = await handler(
    { params: { name: "issue_refund", arguments: { amount_usd: 10, env: "staging" } } },
    {}
  );
  assert.equal(unsigned.isError, true);
  assert.equal(runs, 0);
  assert.equal((unsigned.structuredContent as any).reason, "missing_cxp_mandate");
  assert.equal(
    verifyExecutionReceipt((unsigned.structuredContent as any).receipt, fx.gate.publicKey).valid,
    true
  );

  const overArgs = { amount_usd: 900, env: "staging" };
  const overPayload = {
    jsonrpc: "2.0",
    id: "mcp_tool_call",
    method: "tools/call",
    params: { name: "issue_refund", arguments: overArgs },
  };
  const overMandate = createExecutionMandate(fx.agent.privateKey, overPayload, {
    delegationChain: [fx.rootGrant],
    ts: iso(NOW_MS),
  });
  const denied = await handler(
    {
      params: {
        name: "issue_refund",
        arguments: overArgs,
        _meta: { cxp_mandate: overMandate },
      },
    },
    {}
  );
  assert.equal(denied.isError, true);
  assert.equal((denied.structuredContent as any).reason, "amount_cap_exceeded");
  assert.equal(runs, 0);

  const goodArgs = { amount_usd: 25, env: "staging" };
  const goodPayload = {
    jsonrpc: "2.0",
    id: "mcp_tool_call",
    method: "tools/call",
    params: { name: "issue_refund", arguments: goodArgs },
  };
  const goodMandate = createExecutionMandate(fx.agent.privateKey, goodPayload, {
    delegationChain: [fx.rootGrant],
    ts: iso(NOW_MS),
  });
  const allowed = await handler(
    {
      params: {
        name: "issue_refund",
        arguments: goodArgs,
        _meta: { cxp_mandate: goodMandate, trace: "keep" },
      },
    },
    {}
  );
  assert.equal(allowed.isError, undefined);
  assert.equal(runs, 1);
  assert.equal(seenMeta?.cxp_mandate, undefined);
  assert.equal(seenMeta?.trace, "keep");
});

test("wrapLangGraphTools shares one gate/velocity state and preserves tool names", async () => {
  const fx = buildFixture({ max_calls_per_window: 1 });
  let refundRuns = 0;
  let lookupRuns = 0;
  async function function_name_must_not_win(args: Record<string, unknown>) {
    refundRuns++;
    return { refunded: args.amount_usd };
  }
  const asyncRefund = function_name_must_not_win;
  const wrapped = wrapLangGraphTools(
    {
      issue_refund: asyncRefund,
      lookup_order: async () => {
        lookupRuns++;
        return { ok: true };
      },
    },
    adapterOptions(fx)
  );
  assert.equal((wrapped.issue_refund as { name?: string }).name, "issue_refund");
  assert.equal((wrapped.lookup_order as { name?: string }).name, "lookup_order");
  const first = await (wrapped.issue_refund as (args: Record<string, unknown>) => Promise<unknown>)({
    amount_usd: 10,
    env: "staging",
  });
  assert.deepEqual(first, { refunded: 10 });
  assert.equal(refundRuns, 1);
  await assert.rejects(
    async () =>
      (wrapped.lookup_order as (args: Record<string, unknown>) => Promise<unknown>)({
        order_id: "ord_1",
        env: "staging",
      }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "velocity_call_cap_exceeded");
      return true;
    }
  );
  assert.equal(lookupRuns, 0);

  function issue_refund(args: Record<string, unknown>) {
    return { refunded: args.amount_usd };
  }
  const arrayWrapped = wrapLangGraphTools([issue_refund], adapterOptions(buildFixture()));
  assert.equal((arrayWrapped[0] as { name?: string }).name, "issue_refund");
  const out = await (arrayWrapped[0] as (args: Record<string, unknown>) => Promise<unknown>)({
    amount_usd: 5,
    env: "staging",
  });
  assert.deepEqual(out, { refunded: 5 });
});

test("protectMcpServer shares one gate between callTool and middleware", async () => {
  const fx = buildFixture({ max_calls_per_window: 1 });
  let runs = 0;
  const server = protectMcpServer(
    {
      issue_refund: (args) => {
        runs++;
        return { refunded: args.amount_usd };
      },
    },
    adapterOptions(fx)
  );
  const firstSigned = buildSignedMcpToolCall(
    server.gate,
    "issue_refund",
    { amount_usd: 10, env: "staging" },
    { rpcId: "first-call" }
  );
  const first = await server.callTool("issue_refund", { amount_usd: 10, env: "staging" }, {
    mandate: firstSigned.mandate,
    rpcId: "first-call",
  });
  assert.equal(first.isError, undefined);
  assert.equal(runs, 1);
  const clientGate = createAdapterGate(adapterOptions(fx));
  const signed = buildSignedMcpToolCall(
    clientGate,
    "issue_refund",
    { amount_usd: 10, env: "staging" },
    { rpcId: "shared-gate" }
  );
  let forwarded = 0;
  const second = (await server.middleware.handle(signed.payload, () => {
    forwarded++;
    return { ok: true };
  })) as Record<string, any>;
  assert.equal(forwarded, 0);
  assert.equal(second.error.code, -32003);
  assert.equal(second.error.data.decision, "DENY");
  assert.equal(second.error.data.reason, "velocity_call_cap_exceeded");
  assert.equal(runs, 1);
});

test("verifySubAgentHandoff requires a directory and detects tampered chains", async () => {
  const fx = buildFixture();
  const childScope = baseScope({
    allowed_tools: ["issue_refund"],
    max_amount_usd: 100,
    max_window_spend_usd: 200,
    max_calls_per_window: 2,
  });
  const handoff = attenuateSubAgentHandoff({
    parentPrivateKey: fx.agent.privateKey,
    parentChain: [fx.rootGrant],
    childKid: fx.child.publicKey.kid,
    childScope,
  });
  const missingDir = verifySubAgentHandoff([fx.rootGrant], handoff.chain);
  assert.equal(missingDir.valid, false);
  assert.equal(missingDir.error, "missing_principal_directory");

  const prefixTampered = JSON.parse(JSON.stringify(handoff.chain));
  prefixTampered[0].body.scope.max_amount_usd = 999;
  const prefixCheck = verifySubAgentHandoff([fx.rootGrant], prefixTampered, fx.directory);
  assert.equal(prefixCheck.valid, false);
  assert.equal(prefixCheck.error, "handoff_chain_prefix_mismatch");

  const hopTampered = JSON.parse(JSON.stringify(handoff.chain));
  hopTampered[1].body.scope.max_amount_usd = 50;
  const hopCheck = verifySubAgentHandoff([fx.rootGrant], hopTampered, fx.directory);
  assert.equal(hopCheck.valid, false);
  assert.match(hopCheck.error ?? "", /delegation_widening_violation|invalid_delegation_signature/);

  const sigTampered = JSON.parse(JSON.stringify(handoff.chain));
  const sig = sigTampered[1].sigs["ecdsa-p256"] as string;
  sigTampered[1].sigs["ecdsa-p256"] = `${sig.slice(0, -2)}${sig.endsWith("AA") ? "AB" : "AA"}`;
  const sigCheck = verifySubAgentHandoff([fx.rootGrant], sigTampered, fx.directory);
  assert.equal(sigCheck.valid, false);
  assert.match(sigCheck.error ?? "", /invalid_delegation_signature/);

  const noExtend = verifySubAgentHandoff([fx.rootGrant], [fx.rootGrant], fx.directory);
  assert.equal(noExtend.valid, false);
  assert.equal(noExtend.error, "handoff_did_not_extend_chain");
});


test("Adversarial adapter regressions: option typos, AUDIT_ONLY bypass, lockdown passthrough, positional args", async () => {
  const fx = buildFixture();

  // Unknown/mistyped adapter option keys must fail closed rather than be ignored.
  assert.throws(
    () => createAdapterGate(adapterOptions(fx, { gatePrivateKeyy: fx.gate.privateKey })),
    /Unknown CXP adapter gate option: gatePrivateKeyy/
  );
  assert.throws(
    () =>
      wrapLangGraphTool(
        function issue_refund() {
          return null;
        },
        { ...adapterOptions(fx), toolNames: ["issue_refund"] } as never
      ),
    /Unknown CXP adapter gate option: toolNames/
  );

  // AUDIT_ONLY results are recorded and forwarded, never treated as denials.
  const auditMw = createMcpGateMiddleware(adapterOptions(fx, { mode: "audit" }));
  let auditForwarded = 0;
  const auditRes = await auditMw.intercept(
    mcpCall("issue_refund", { amount_usd: 900, env: "staging" })
  );
  assert.equal(auditRes.action, "forward");
  assert.equal(auditRes.result?.decision, "AUDIT_ONLY");
  assert.equal(isDenied(auditRes.result!), false);
  await auditMw.handle(mcpCall("issue_refund", { amount_usd: 900, env: "staging" }), (msg) => {
    auditForwarded++;
    return msg;
  });
  assert.equal(auditForwarded, 1);

  // Lockdown middleware denies non-tools/call passthrough messages.
  const lockdownMw = createMcpGateMiddleware(adapterOptions(fx, { mode: "lockdown" }));
  let passthroughHits = 0;
  const passthrough = (await lockdownMw.handle(
    { jsonrpc: "2.0", id: "init-locked", method: "initialize", params: {} },
    () => {
      passthroughHits++;
      return { ok: true };
    }
  )) as Record<string, any>;
  assert.equal(passthroughHits, 0);
  assert.equal(passthrough.error.data.reason, "lockdown_mode");

  // Unsigned protectMcpServer calls remain denied by default.
  let serverRuns = 0;
  const server = protectMcpServer(
    {
      issue_refund: () => {
        serverRuns++;
        return { ok: true };
      },
    },
    adapterOptions(fx)
  );
  const unsigned = await server.callTool("issue_refund", { amount_usd: 10, env: "staging" });
  assert.equal(unsigned.isError, true);
  assert.equal(serverRuns, 0);

  // Positional non-object input alongside a second args object is preserved for the tool
  // while the second object drives gate evaluation.
  let seen: unknown[] = [];
  function issue_refund(input: unknown, config?: unknown) {
    seen = [input, config];
    return { input, config };
  }
  const wrapped = wrapLangGraphTool(issue_refund, {
    ...adapterOptions(fx),
    toolName: "issue_refund",
  });
  const rawInput = "raw-positional-input";
  const config = { amount_usd: 10, env: "staging" };
  const out = await wrapped(rawInput, config);
  assert.deepEqual(out, { input: rawInput, config });
  assert.deepEqual(seen, [rawInput, config]);
  await assert.rejects(
    async () => wrapped(rawInput, { amount_usd: 900, env: "staging" }),
    (err: unknown) => err instanceof CxpAdapterDeniedError && err.reason === "amount_cap_exceeded"
  );
});
