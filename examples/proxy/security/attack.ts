/**
 * Security regression: proxy transport gate must fail closed on missing and
 * tampered mandates, predicate violations, replays, and spend loops.
 */
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import {
  buildCompactMandateHeaders,
  createDelegationGrant,
  createExecutionMandate,
  InMemoryNonceStore,
  InMemoryVelocityTracker,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
  type PrincipalDirectory,
} from "../../../packages/gate/src/index.ts";
import {
  buildMcpToolCallPayload,
  buildProxyToolPolicies,
  createAdapterGate,
  createCxpFetchAgent,
  createCxpProxyServer,
  CXP_PROXY_CALL_RPC_ID,
  CxpAdapterDeniedError,
  defaultProxyToolName,
  generateKeyPair,
  type ProxyRoute,
} from "../../../packages/adapters/src/index.ts";

const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const scope: CapabilityScope = {
  allowed_tools: ["refund", "charge"],
  allowed_envs: ["unspecified", "default", "staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 1000,
  max_calls_per_window: 10,
  window_seconds: 300,
  require_human_quorum: false,
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_proxy_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_proxy_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_proxy_attack" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory: PrincipalDirectory = {
  v: "1.0",
  issuer: "https://proxy.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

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
const chargeRoute: ProxyRoute = {
  path: "/v1/charge",
  kind: "raw-json",
  tool: "charge",
  policy: { maxAmountUsd: 500 },
};

function sign(route: ProxyRoute, args: Record<string, unknown>) {
  const payload = buildMcpToolCallPayload(defaultProxyToolName(route), args, {
    rpcId: CXP_PROXY_CALL_RPC_ID,
  });
  const mandate = createExecutionMandate(agent.privateKey, payload, {
    delegationChain: [rootGrant],
    ttlSeconds: 60,
  });
  return { mandate, headers: buildCompactMandateHeaders(mandate).headers };
}

function startupstream() {
  let calls = 0;
  const server = createServer((req, res) => {
    calls++;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });
  return { server, calls: () => calls };
}

async function listen(server: ReturnType<typeof createServer>): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as AddressInfo).port;
}
const close = (server: ReturnType<typeof createServer>) =>
  new Promise<void>((resolve) => server.close(() => resolve()));

function expect(status: number, reason: string | null, label: string, got: Response) {
  const actual = got.headers.get("x-cxp-reason");
  if (got.status !== status || (reason !== null && actual !== reason)) {
    throw new Error(`BYPASS: ${label} returned ${got.status} reason=${actual}`);
  }
  console.log(`blocked ${label}: ${reason ?? "ok"}`);
}

// --- Inbound proxy checks ---
const upstream = startupstream();
const upstreamPort = await listen(upstream.server);
const validArgs = { amount_usd: 25 };
const valid = sign(refundRoute, validArgs);
const overArgs = { amount_usd: 200 };
const over = sign(refundRoute, overArgs);
const otherRoute = sign(refundRoute, { amount_usd: 10 });

const mandatesByDigest = new Map<string, typeof valid.mandate>([
  [valid.headers["X-CXP-Mandate-SHA256"], valid.mandate],
  [over.headers["X-CXP-Mandate-SHA256"], over.mandate],
  // Foreign digest resolves to the wrong mandate body -> digest mismatch.
  [otherRoute.headers["X-CXP-Mandate-SHA256"], valid.mandate],
]);
const proxy = createCxpProxyServer({
  upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
  routes: [refundRoute, chargeRoute],
  directory,
  gatePrivateKey: gateKey.privateKey,
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  nonceStore: new InMemoryNonceStore(),
  velocityTracker: new InMemoryVelocityTracker(),
  resolveMandate: async (sha) => mandatesByDigest.get(sha),
});
const proxyPort = await listen(proxy);
const base = `http://127.0.0.1:${proxyPort}`;
const post = (path: string, headers: Record<string, string>, body: unknown) =>
  fetch(`${base}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });

try {
  // 1. Missing mandate fails closed.
  expect(403, "missing_cxp_mandate", "missing mandate", await post("/v1/refund", {}, validArgs));

  // 2. Digest mismatch on a tampered/foreign detached mandate.
  expect(
    403,
    "mandate_sha256_mismatch",
    "tampered mandate",
    await post("/v1/refund", otherRoute.headers, validArgs)
  );

  // 3. Contract predicate violation (amount over route cap).
  expect(
    403,
    "policy_predicate_failed:amount_usd:lte",
    "predicate violation",
    await post("/v1/refund", over.headers, overArgs)
  );
  if (upstream.calls() !== 0) throw new Error("BYPASS: denied request reached upstream");

  // 4. Valid forced-detach call is allowed once; replay is denied.
  const allowed = await post("/v1/refund", valid.headers, validArgs);
  expect(200, null, "valid call", allowed);
  if (allowed.headers.get("x-cxp-decision") !== "ALLOW") throw new Error("BYPASS: expected ALLOW");
  expect(403, "mandate_replay_detected", "replay", await post("/v1/refund", valid.headers, validArgs));
  if (upstream.calls() !== 1) throw new Error("BYPASS: replayed request reached upstream");

  // 5. Outbound fetch agent stops a cumulative spend loop.
  const gate = createAdapterGate({
    directory,
    gatePrivateKey: gateKey.privateKey,
    agentPrivateKey: agent.privateKey,
    delegationChain: [rootGrant],
    nonceStore: new InMemoryNonceStore(),
    velocityTracker: new InMemoryVelocityTracker(),
    toolPolicies: buildProxyToolPolicies([chargeRoute]),
  });
  const fetchAgent = createCxpFetchAgent(gate, { routes: [chargeRoute] });
  const direct = () =>
    fetchAgent.fetch(`http://127.0.0.1:${upstreamPort}/v1/charge`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ amount_usd: 400 }),
    });
  const before = upstream.calls();
  await direct();
  await direct();
  let blocked = false;
  try {
    await direct();
  } catch (err) {
    if (!(err instanceof CxpAdapterDeniedError) || err.reason !== "velocity_spend_cap_exceeded") {
      throw err;
    }
    blocked = true;
    console.log(`blocked spend loop: ${err.reason}`);
  }
  if (!blocked) throw new Error("BYPASS: spend loop was not denied");
  if (upstream.calls() - before !== 2) throw new Error("BYPASS: denied spend call reached upstream");
} finally {
  await close(proxy);
  await close(upstream.server);
}
