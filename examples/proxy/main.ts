/**
 * Minimal runnable CXP transport-gate proxy example.
 *
 * The proxy enforces a detached signed mandate on a raw JSON HTTP route before
 * forwarding the request to the upstream service. Run:
 *   node examples/proxy/main.ts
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
  verifyExecutionReceipt,
  type CapabilityScope,
  type PrincipalDirectory,
} from "../../packages/gate/src/index.ts";
import {
  buildMcpToolCallPayload,
  createCxpProxyServer,
  CXP_PROXY_CALL_RPC_ID,
  defaultProxyToolName,
  generateKeyPair,
  type ProxyRoute,
} from "../../packages/adapters/src/index.ts";

const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const scope: CapabilityScope = {
  allowed_tools: ["refund"],
  allowed_envs: ["unspecified", "default", "staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 1000,
  max_calls_per_window: 10,
  window_seconds: 300,
  require_human_quorum: false,
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_proxy_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_proxy_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_proxy_demo" });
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

const route: ProxyRoute = {
  path: "/v1/refund",
  kind: "raw-json",
  tool: "refund",
  contract: {
    tool: "refund",
    monetary: { path: "amount_usd", scale: 1 },
    predicates: [{ path: "amount_usd", op: "lte", value: 100 }],
  },
};

const upstream = createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ ok: true, path: req.url }));
});

await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
const upstreamPort = (upstream.address() as AddressInfo).port;

// Sign the exact payload the proxy will reconstruct.
const args = { amount_usd: 25 };
const payload = buildMcpToolCallPayload(defaultProxyToolName(route), args, {
  rpcId: CXP_PROXY_CALL_RPC_ID,
});
const mandate = createExecutionMandate(agent.privateKey, payload, {
  delegationChain: [rootGrant],
  ttlSeconds: 60,
});
const { headers } = buildCompactMandateHeaders(mandate);
const receipts: unknown[] = [];

const proxy = createCxpProxyServer({
  upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
  routes: [route],
  directory,
  gatePrivateKey: gateKey.privateKey,
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  nonceStore: new InMemoryNonceStore(),
  velocityTracker: new InMemoryVelocityTracker(),
  resolveMandate: async (sha) => (sha === headers["X-CXP-Mandate-SHA256"] ? mandate : undefined),
  onReceipt: (r) => receipts.push(r.receipt),
});
await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
const proxyPort = (proxy.address() as AddressInfo).port;
const url = `http://127.0.0.1:${proxyPort}/v1/refund`;
const send = () =>
  fetch(url, {
    method: "POST",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify(args),
  });

const allowed = await send();
console.log("allowed:", allowed.status, allowed.headers.get("x-cxp-decision"));
const receipt = receipts[0] as Parameters<typeof verifyExecutionReceipt>[0];
console.log("receipt valid:", verifyExecutionReceipt(receipt, gateKey.publicKey).valid);

const replayed = await send();
console.log("replay:", replayed.status, replayed.headers.get("x-cxp-reason"));

await new Promise<void>((resolve) => proxy.close(() => resolve()));
await new Promise<void>((resolve) => upstream.close(() => resolve()));
