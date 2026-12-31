/**
 * Production deployment example: CXP-gated HTTP reverse proxy.
 *
 * The proxy enforces inline detached mandates on JSON routes before forwarding
 * to an upstream service. Set CXP_UPSTREAM_URL to the protected service.
 */
import { createCxpProxyServer, generateKeyPair, type ProxyRoute } from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  InMemoryNonceStore,
  InMemoryVelocityTracker,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const port = Number(process.env.PORT ?? "8787");
const upstreamUrl = process.env.CXP_UPSTREAM_URL ?? "http://127.0.0.1:9000";
const scope: CapabilityScope = {
  allowed_tools: ["refund"],
  allowed_envs: ["unspecified", "default", process.env.CXP_ENV ?? "staging"],
  max_amount_usd: Number(process.env.CXP_MAX_AMOUNT_USD ?? "500"),
  max_window_spend_usd: Number(process.env.CXP_MAX_WINDOW_SPEND_USD ?? "1000"),
  max_calls_per_window: Number(process.env.CXP_MAX_CALLS_PER_WINDOW ?? "5"),
  window_seconds: Number(process.env.CXP_WINDOW_SECONDS ?? "300"),
  require_human_quorum: false,
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_prod_01" });
const agent = generateKeyPair({ alg: machine, kid: "agent_prod_01" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_prod_01" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory = {
  v: "1.0" as const,
  issuer: "https://proxy.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};
const routes: ProxyRoute[] = [
  {
    path: "/v1/refund",
    kind: "raw-json",
    tool: "refund",
    mandateLocation: "inline-meta",
    contract: {
      tool: "refund",
      monetary: { path: "amount_usd", scale: 1 },
      predicates: [{ path: "amount_usd", op: "lte", value: scope.max_amount_usd }],
    },
  },
];

const server = createCxpProxyServer({
  upstreamUrl,
  routes,
  directory,
  gatePrivateKey: gateKey.privateKey,
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  nonceStore: new InMemoryNonceStore(),
  velocityTracker: new InMemoryVelocityTracker(),
  defaultScope: scope,
  mode: "enforce",
});
server.listen(port, "0.0.0.0", () => {
  console.log(`cxp proxy example listening on :${port} -> ${upstreamUrl}`);
});
