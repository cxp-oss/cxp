import test from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import {
  InMemoryNonceStore,
  InMemoryVelocityTracker,
  buildCompactMandateHeaders,
  createDelegationGrant,
  createExecutionMandate,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type DelegationGrant,
  type GateEvaluationResult,
  type PrincipalDirectory,
} from "../../gate/src/index.ts";
import {
  buildMcpToolCallPayload,
  buildProxyToolPolicies,
  CXP_PROXY_CALL_RPC_ID,
  CxpAdapterDeniedError,
  createAdapterGate,
  createCxpFetchAgent,
  createCxpProxyServer,
  defaultProxyToolName,
  generateKeyPair,
  resolveDetachedMandate,
  type ProxyRoute,
} from "../src/index.ts";

const NOW_MS = Date.now();
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const NOT_BEFORE = iso(NOW_MS - 60 * 60 * 1000);
const EXPIRES_AT = iso(NOW_MS + 24 * 60 * 60 * 1000);
const KEY_NB = iso(NOW_MS - 24 * 60 * 60 * 1000);
const KEY_NA = iso(NOW_MS + 365 * 24 * 60 * 60 * 1000);
const MACHINE = "hybrid-ecdsa-p256-mldsa65" as const;

function baseScope(overrides: Partial<CapabilityScope> = {}): CapabilityScope {
  return {
    allowed_tools: ["refund", "v1_refund", "charge", "v1_charge"],
    allowed_envs: ["unspecified", "default", "staging"],
    max_amount_usd: 500,
    max_window_spend_usd: 1000,
    max_calls_per_window: 10,
    window_seconds: 300,
    require_human_quorum: false,
    ...overrides,
  };
}

function buildFixture(scopeOverrides: Partial<CapabilityScope> = {}) {
  const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_root_01" });
  const agent = generateKeyPair({ alg: MACHINE, kid: "agent_bot_01" });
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
      publicKeyToPrincipalEntry(gate.publicKey, "witness", epoch),
    ],
    circuit_breakers: [],
  };
  return { human, agent, gate, scope, rootGrant, directory };
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as AddressInfo).port;
}

async function close(server: Server): Promise<void> {
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

function startUpstream() {
  let calls = 0;
  const bodies: string[] = [];
  const server = createServer(async (req, res) => {
    calls++;
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk as Uint8Array));
    bodies.push(Buffer.concat(chunks).toString("utf8"));
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });
  return { server, calls: () => calls, bodies };
}

function signRoute(fx: ReturnType<typeof buildFixture>, route: ProxyRoute, args: Record<string, unknown>) {
  const tool = defaultProxyToolName(route);
  const payload = buildMcpToolCallPayload(tool, args, { rpcId: CXP_PROXY_CALL_RPC_ID });
  return createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.rootGrant],
    ttlSeconds: 60,
    ts: iso(NOW_MS),
  });
}

test("compact mandate headers stay within the 181-byte transport budget", () => {
  const fx = buildFixture();
  const route: ProxyRoute = { path: "/v1/refund", kind: "raw-json", tool: "refund" };
  const mandate = signRoute(fx, route, { amount_usd: 25 });
  const built = buildCompactMandateHeaders(mandate);
  assert.ok(built.headerBytes <= 181, `headerBytes=${built.headerBytes}`);
  assert.equal(built.headers["X-CXP-Version"], "1.0");
  assert.match(built.headers["X-CXP-Mandate-SHA256"], /^[0-9a-f]{64}$/);
  assert.equal(built.headers["X-CXP-Principal"], fx.agent.publicKey.kid);
});

test("resolveDetachedMandate verifies digest, principal, version, and tampering", async () => {
  const fx = buildFixture();
  const route: ProxyRoute = { path: "/v1/refund", kind: "raw-json", tool: "refund" };
  const mandate = signRoute(fx, route, { amount_usd: 25 });
  const { headers } = buildCompactMandateHeaders(mandate);
  const resolve = async (sha: string) => (sha === headers["X-CXP-Mandate-SHA256"] ? mandate : undefined);

  const ok = await resolveDetachedMandate({ headers }, resolve);
  assert.equal(ok.mandate?.body.mandate_id, mandate.body.mandate_id);
  assert.equal(ok.reason, undefined);

  const missing = await resolveDetachedMandate({ headers: {} }, resolve);
  assert.equal(missing.reason, "missing_cxp_mandate");

  const badVersion = await resolveDetachedMandate({ headers: { ...headers, "x-cxp-version": "9.9" } }, resolve);
  assert.equal(badVersion.reason, "profile_version_unsupported");

  const tampered = { ...mandate, body: { ...mandate.body, nonce: "tampered" } };
  const mismatch = await resolveDetachedMandate({ headers }, async () => tampered);
  assert.equal(mismatch.reason, "mandate_sha256_mismatch");

  const wrongPrincipal = await resolveDetachedMandate(
    { headers: { ...headers, "x-cxp-principal": "someone_else" } },
    resolve
  );
  assert.equal(wrongPrincipal.reason, "principal_mismatch");

  const noResolver = await resolveDetachedMandate({ headers });
  assert.equal(noResolver.reason, "mandate_resolver_unavailable");
});

async function startProxy(
  fx: ReturnType<typeof buildFixture>,
  routes: readonly ProxyRoute[],
  overrides: Record<string, unknown> = {}
) {
  const upstream = startUpstream();
  const upstreamPort = await listen(upstream.server);
  const receipts: GateEvaluationResult[] = [];
  const proxy = createCxpProxyServer({
    upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
    routes,
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    agentPrivateKey: fx.agent.privateKey,
    delegationChain: [fx.rootGrant],
    nonceStore: new InMemoryNonceStore(),
    velocityTracker: new InMemoryVelocityTracker(),
    onReceipt: (r) => receipts.push(r),
    ...(overrides as object),
  });
  const port = await listen(proxy);
  return {
    upstream,
    proxy,
    receipts,
    url: `http://127.0.0.1:${port}`,
    async closeAll() {
      await close(proxy);
      await close(upstream.server);
    },
  };
}

const refundRoute: ProxyRoute = {
  path: "/v1/refund",
  kind: "raw-json",
  tool: "refund",
  contract: {
    tool: "refund",
    monetary: { path: "amount_usd", scale: 1 },
    predicates: [{ path: "amount_usd", op: "lte", value: 100 }],
  },
};

test("proxy allows a valid detached mandate and rejects replay", async () => {
  const fx = buildFixture();
  const args = { amount_usd: 25 };
  const mandate = signRoute(fx, refundRoute, args);
  const { headers } = buildCompactMandateHeaders(mandate);
  const p = await startProxy(fx, [refundRoute], {
    resolveMandate: async (sha: string) =>
      sha === headers["X-CXP-Mandate-SHA256"] ? mandate : undefined,
  });
  try {
    const send = () =>
      fetch(`${p.url}/v1/refund`, {
        method: "POST",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify(args),
      });
    const r1 = await send();
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get("x-cxp-decision"), "ALLOW");
    assert.equal(r1.headers.get("x-cxp-principal"), fx.agent.publicKey.kid);
    assert.equal(p.upstream.calls(), 1);
    assert.deepEqual(JSON.parse(p.upstream.bodies[0]), args);
    assert.equal(p.receipts.length, 1);
    assert.equal(verifyExecutionReceipt(p.receipts[0].receipt, fx.gate.publicKey).valid, true);

    const r2 = await send();
    assert.equal(r2.status, 403);
    assert.equal(r2.headers.get("x-cxp-reason"), "mandate_replay_detected");
    assert.equal(p.upstream.calls(), 1);
  } finally {
    await p.closeAll();
  }
});

test("proxy fails closed on missing mandate and predicate violation", async () => {
  const fx = buildFixture();
  const args = { amount_usd: 200 };
  const mandate = signRoute(fx, refundRoute, args);
  const { headers } = buildCompactMandateHeaders(mandate);
  const p = await startProxy(fx, [refundRoute], {
    resolveMandate: async (sha: string) =>
      sha === headers["X-CXP-Mandate-SHA256"] ? mandate : undefined,
  });
  try {
    const unsigned = await fetch(`${p.url}/v1/refund`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ amount_usd: 25 }),
    });
    assert.equal(unsigned.status, 403);
    assert.equal(unsigned.headers.get("x-cxp-reason"), "missing_cxp_mandate");
    const body = (await unsigned.json()) as Record<string, unknown>;
    assert.equal(body.decision, "DENY");
    assert.equal(typeof body.receipt_sha256, "string");

    const denied = await fetch(`${p.url}/v1/refund`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify(args),
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.headers.get("x-cxp-reason"), "policy_predicate_failed:amount_usd:lte");
    assert.equal(p.upstream.calls(), 0);
  } finally {
    await p.closeAll();
  }
});

test("audit mode forwards unsigned calls and records would-block", async () => {
  const fx = buildFixture();
  const p = await startProxy(fx, [refundRoute], { mode: "audit" });
  try {
    const res = await fetch(`${p.url}/v1/refund`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ amount_usd: 25 }),
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-cxp-decision"), "AUDIT_ONLY");
    assert.match(res.headers.get("x-cxp-audit-would-block") ?? "", /audit_would_block:missing_cxp_mandate/);
    assert.equal(p.upstream.calls(), 1);
  } finally {
    await p.closeAll();
  }
});

test("inline-meta mandate is stripped before forwarding", async () => {
  const fx = buildFixture();
  const route: ProxyRoute = { ...refundRoute, mandateLocation: "inline-meta" };
  const p = await startProxy(fx, [route]);
  try {
    const mandate = signRoute(fx, route, { amount_usd: 25, _meta: { trace: "t1" } });
    const res = await fetch(`${p.url}/v1/refund`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ amount_usd: 25, _meta: { cxp_mandate: mandate, trace: "t1" } }),
    });
    assert.equal(res.status, 200, res.headers.get("x-cxp-reason") ?? "");
    assert.equal(res.headers.get("x-cxp-decision"), "ALLOW");
    const forwarded = JSON.parse(p.upstream.bodies[0]) as Record<string, unknown>;
    assert.equal(forwarded.amount_usd, 25);
    const meta = forwarded._meta as Record<string, unknown>;
    assert.equal(meta.cxp_mandate, undefined);
    assert.equal(meta.trace, "t1");
  } finally {
    await p.closeAll();
  }
});

test("mcp route enforces tools/call and strips the mandate from the forwarded message", async () => {
  const fx = buildFixture();
  const route: ProxyRoute = { path: "/mcp", kind: "mcp" };
  const p = await startProxy(fx, [route]);
  try {
    const args = { amount_usd: 25 };
    const payload = buildMcpToolCallPayload("refund", args, { rpcId: "mcp_1" });
    const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
      delegationChain: [fx.rootGrant],
      ttlSeconds: 60,
      ts: iso(NOW_MS),
    });
    const signed = buildMcpToolCallPayload("refund", args, { rpcId: "mcp_1", mandate });
    const res = await fetch(`${p.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(signed),
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-cxp-decision"), "ALLOW");
    const forwarded = JSON.parse(p.upstream.bodies[0]) as {
      params?: { _meta?: Record<string, unknown> };
    };
    assert.equal(forwarded.params?._meta?.cxp_mandate, undefined);
  } finally {
    await p.closeAll();
  }
});

function makeFetchGate(fx: ReturnType<typeof buildFixture>, routes: readonly ProxyRoute[]) {
  return createAdapterGate({
    directory: fx.directory,
    gatePrivateKey: fx.gate.privateKey,
    agentPrivateKey: fx.agent.privateKey,
    delegationChain: [fx.rootGrant],
    nonceStore: new InMemoryNonceStore(),
    velocityTracker: new InMemoryVelocityTracker(),
    toolPolicies: buildProxyToolPolicies(routes),
  });
}

test("fetch agent gates outbound calls and throws on deny", async () => {
  const fx = buildFixture();
  const upstream = startUpstream();
  const port = await listen(upstream.server);
  const route: ProxyRoute = {
    path: "/v1/refund",
    kind: "raw-json",
    tool: "refund",
    policy: { maxAmountUsd: 100 },
  };
  const gate = makeFetchGate(fx, [route]);
  const decisions: string[] = [];
  const agent = createCxpFetchAgent(gate, { routes: [route], onDecision: (d) => decisions.push(d.decision) });
  try {
    const ok = await agent.fetch(`http://127.0.0.1:${port}/v1/refund`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ amount_usd: 25 }),
    });
    assert.equal(ok.status, 200);
    assert.equal(upstream.calls(), 1);
    assert.deepEqual(decisions, ["ALLOW"]);

    await assert.rejects(
      () =>
        agent.fetch(`http://127.0.0.1:${port}/v1/refund`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ amount_usd: 200 }),
        }),
      (err: unknown) =>
        err instanceof CxpAdapterDeniedError &&
        err.reason === "policy_predicate_failed:amount_usd:lte"
    );
    assert.equal(upstream.calls(), 1);
  } finally {
    await close(upstream.server);
  }
});

test("fetch agent stops a cumulative spend loop in one velocity window", async () => {
  const fx = buildFixture({ max_window_spend_usd: 1000 });
  const upstream = startUpstream();
  const port = await listen(upstream.server);
  const route: ProxyRoute = {
    path: "/v1/charge",
    kind: "raw-json",
    tool: "charge",
    policy: { maxAmountUsd: 500 },
  };
  const gate = makeFetchGate(fx, [route]);
  const agent = createCxpFetchAgent(gate, { routes: [route] });
  const call = () =>
    agent.fetch(`http://127.0.0.1:${port}/v1/charge`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ amount_usd: 400 }),
    });
  try {
    assert.equal((await call()).status, 200);
    assert.equal((await call()).status, 200);
    await assert.rejects(
      call,
      (err: unknown) =>
        err instanceof CxpAdapterDeniedError && err.reason === "velocity_spend_cap_exceeded"
    );
    assert.equal(upstream.calls(), 2);
  } finally {
    await close(upstream.server);
  }
});

test("fetch agent install patches and restores target fetch", async () => {
  const fx = buildFixture();
  const gate = makeFetchGate(fx, [refundRoute]);
  const agent = createCxpFetchAgent(gate, { routes: [refundRoute] });
  const original = (async () => {
    throw new Error("original_fetch");
  }) as typeof fetch;
  const target = { fetch: original };
  const restore = agent.install(target);
  assert.equal(target.fetch, agent.fetch);
  restore();
  assert.equal(target.fetch, original);
});

test("fetch agent fails closed on non-JSON body content types", async () => {
  const fx = buildFixture();
  const upstream = startUpstream();
  const port = await listen(upstream.server);
  const route: ProxyRoute = {
    path: "/v1/refund",
    kind: "raw-json",
    tool: "refund",
    policy: { maxAmountUsd: 100 },
  };
  const gate = makeFetchGate(fx, [route]);
  const agent = createCxpFetchAgent(gate, { routes: [route] });
  try {
    for (const contentType of ["text/plain", "application/x-www-form-urlencoded"]) {
      await assert.rejects(
        () =>
          agent.fetch(`http://127.0.0.1:${port}/v1/refund`, {
            method: "POST",
            headers: { "content-type": contentType },
            body: "amount_usd=25",
          }),
        (err: unknown) =>
          err instanceof CxpAdapterDeniedError && err.reason === "unsupported_content_type"
      );
    }
    assert.equal(upstream.calls(), 0);
  } finally {
    await close(upstream.server);
  }
});

test("proxy rejects traversal request targets and lockdown denies all non-health routes", async () => {
  const fx = buildFixture();
  const p = await startProxy(fx, [refundRoute], { mode: "lockdown" });
  try {
    const health = await fetch(`${p.url}/healthz`);
    assert.equal(health.status, 200);

    const rawPathStatus = (path: string) =>
      new Promise<number>((resolve, reject) => {
        const target = new URL(p.url);
        const req = httpRequest(
          {
            hostname: target.hostname,
            port: target.port,
            path,
            method: "GET",
          },
          (res) => {
            res.resume();
            res.on("end", () => resolve(res.statusCode ?? 0));
          }
        );
        req.on("error", reject);
        req.end();
      });
    for (const path of [
      "/v1/../v1/refund",
      "/v1/%2e%2e/refund",
      "/v1%2frefund",
      "/v1%5crefund",
    ]) {
      assert.equal(await rawPathStatus(path), 400, path);
    }

    for (const path of ["/v1/refund", "/_cxp/blast-radius", "/unknown"]) {
      const res = await fetch(`${p.url}${path}`, {
        method: path === "/v1/refund" ? "POST" : "GET",
        headers: { "content-type": "application/json" },
        ...(path === "/v1/refund" ? { body: JSON.stringify({ amount_usd: 25 }) } : {}),
      });
      assert.equal(res.status, 403, path);
      assert.equal(res.headers.get("x-cxp-reason"), "lockdown_mode", path);
    }
    assert.equal(p.upstream.calls(), 0);
  } finally {
    await p.closeAll();
  }
});

test("fetch agent denies unregistered routes, malformed JSON, malformed mandate header, and missing resolver", async () => {
  const fx = buildFixture();
  const upstream = startUpstream();
  const port = await listen(upstream.server);
  const route: ProxyRoute = {
    path: "/v1/refund",
    kind: "raw-json",
    tool: "refund",
    policy: { maxAmountUsd: 100 },
  };
  const gate = makeFetchGate(fx, [route]);
  const agent = createCxpFetchAgent(gate, { routes: [route] });
  const validMandate = signRoute(fx, route, { amount_usd: 25 });
  const { headers } = buildCompactMandateHeaders(validMandate);
  try {
    await assert.rejects(
      () =>
        agent.fetch(`http://127.0.0.1:${port}/v1/other`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ amount_usd: 25 }),
        }),
      (err: unknown) =>
        err instanceof CxpAdapterDeniedError && err.reason === "route_not_registered"
    );
    for (const body of [
      '{"amount_usd": 25, "amount_usd": 26}',
      '{"amount_usd": 1e400}',
      "{broken",
    ]) {
      await assert.rejects(
        () =>
          agent.fetch(`http://127.0.0.1:${port}/v1/refund`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body,
          }),
        (err: unknown) =>
          err instanceof CxpAdapterDeniedError && err.reason === "invalid_json"
      );
    }
    const noResolver = createCxpFetchAgent(gate, { routes: [route] });
    await assert.rejects(
      () =>
        noResolver.fetch(`http://127.0.0.1:${port}/v1/refund`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({ amount_usd: 25 }),
        }),
      (err: unknown) =>
        err instanceof CxpAdapterDeniedError && err.reason === "mandate_resolver_unavailable"
    );
    const resolver = async () => validMandate;
    const withResolver = createCxpFetchAgent(gate, { routes: [route], resolveMandate: resolver });
    await assert.rejects(
      () =>
        withResolver.fetch(`http://127.0.0.1:${port}/v1/refund`, {
          method: "POST",
          headers: {
            ...headers,
            "x-cxp-mandate-sha256": "not-a-sha",
            "content-type": "application/json",
          },
          body: JSON.stringify({ amount_usd: 25 }),
        }),
      (err: unknown) =>
        err instanceof CxpAdapterDeniedError && err.reason === "invalid_mandate_sha256"
    );
    assert.equal(upstream.calls(), 0);
  } finally {
    await close(upstream.server);
  }
});
