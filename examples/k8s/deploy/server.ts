/**
 * Production deployment example: Kubernetes request proxy protected by CXP.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapKubernetesRequest,
  type K8sRequestLike,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const port = Number(process.env.PORT ?? "8787");
const upstreamUrl = process.env.KUBERNETES_API_URL ?? "";
const scope: CapabilityScope = {
  allowed_tools: ["k8s.get", "k8s.list", "k8s.delete"],
  allowed_envs: [process.env.CXP_ENV ?? "prod"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: Number(process.env.CXP_MAX_CALLS_PER_WINDOW ?? "20"),
  window_seconds: Number(process.env.CXP_WINDOW_SECONDS ?? "300"),
  require_human_quorum: false,
  arg_constraints: {
    "k8s.delete": [{ path: "resource", op: "eq", value: "deployments" }],
  },
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_k8s_prod" });
const agent = generateKeyPair({ alg: machine, kid: "agent_k8s_prod" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_k8s_prod" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory = {
  v: "1.0" as const,
  issuer: "https://k8s.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

const dispatch = wrapKubernetesRequest(
  async (config: K8sRequestLike) => {
    if (!upstreamUrl) return { ok: true, stub: true, path: config.path };
    const response = await fetch(`${upstreamUrl}${config.path}`, {
      method: config.method ?? "GET",
      ...(config.body !== undefined ? { body: JSON.stringify(config.body) } : {}),
    });
    return { ok: response.ok, status: response.status };
  },
  {
    agentPrivateKey: agent.privateKey,
    delegationChain: [rootGrant],
    directory,
    gatePrivateKey: gateKey.privateKey,
    defaultScope: scope,
    mode: "enforce",
  }
);

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  let raw = "";
  for await (const chunk of req) raw += chunk;
  return JSON.parse(raw || "{}");
}

createServer(async (req: IncomingMessage, res: ServerResponse) => {
  if (req.method === "GET" && req.url === "/healthz") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, upstreamConfigured: upstreamUrl.length > 0 }));
    return;
  }
  if (req.method === "POST" && req.url === "/k8s/request") {
    try {
      const body = await readJson(req);
      const config: K8sRequestLike = {
        method: typeof body.method === "string" ? body.method : "GET",
        path: typeof body.path === "string" ? body.path : "",
        ...(body.body !== undefined ? { body: body.body } : {}),
      };
      const result = await dispatch(config);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ decision: "ALLOW", result }));
    } catch (err) {
      if (err instanceof CxpAdapterDeniedError) {
        res.writeHead(403, {
          "content-type": "application/json",
          "x-cxp-decision": "DENY",
          "x-cxp-reason": err.reason,
        });
        res.end(JSON.stringify({ decision: "DENY", reason: err.reason }));
        return;
      }
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    }
    return;
  }
  res.writeHead(404, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "not_found" }));
}).listen(port, "0.0.0.0", () => {
  console.log(`cxp kubernetes example listening on :${port}`);
});
