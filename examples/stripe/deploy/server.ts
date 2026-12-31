/**
 * Production deployment example: Stripe request proxy protected by CXP.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapStripeFetch,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const port = Number(process.env.PORT ?? "8789");
const upstreamUrl = process.env.STRIPE_API_URL ?? "";
const scope: CapabilityScope = {
  allowed_tools: [
    "stripe.charges.create",
    "stripe.charges.get",
    "stripe.refunds.create",
  ],
  allowed_envs: [process.env.CXP_ENV ?? "default"],
  max_amount_usd: Number(process.env.CXP_MAX_AMOUNT_USD ?? "100"),
  max_window_spend_usd: Number(process.env.CXP_MAX_WINDOW_SPEND_USD ?? "500"),
  max_calls_per_window: Number(process.env.CXP_MAX_CALLS_PER_WINDOW ?? "20"),
  window_seconds: Number(process.env.CXP_WINDOW_SECONDS ?? "300"),
  require_human_quorum: false,
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_stripe_prod" });
const agent = generateKeyPair({ alg: machine, kid: "agent_stripe_prod" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_stripe_prod" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory = {
  v: "1.0" as const,
  issuer: "https://stripe.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

const dispatch = wrapStripeFetch(
  async (input: string | URL, init?: { method?: string; body?: unknown; headers?: unknown }) => {
    if (!upstreamUrl) return { ok: true, stub: true, url: String(input) };
    const response = await fetch(`${upstreamUrl}${new URL(String(input)).pathname}`, {
      method: init?.method ?? "GET",
      ...(init?.body !== undefined
        ? {
            body:
              typeof init.body === "string" ? init.body : JSON.stringify(init.body),
          }
        : {}),
      ...(init?.headers !== undefined
        ? { headers: init.headers as Record<string, string> }
        : {}),
    });
    return { ok: response.ok, status: response.status };
  },
  {
    agentPrivateKey: agent.privateKey,
    delegationChain: [rootGrant],
    directory,
    gatePrivateKey: gateKey.privateKey,
    defaultScope: scope,
    allowedCurrencies: (process.env.CXP_ALLOWED_CURRENCIES ?? "USD")
      .split(",")
      .map((code) => code.trim().toUpperCase())
      .filter((code) => code.length > 0),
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
  if (req.method === "POST" && req.url === "/stripe/request") {
    try {
      const body = await readJson(req);
      const path = typeof body.path === "string" ? body.path : "/";
      const method = typeof body.method === "string" ? body.method : "GET";
      const result = await dispatch(`https://api.stripe.example.com${path}`, {
        method,
        ...(body.body !== undefined ? { body: body.body } : {}),
        ...(body.headers !== undefined
          ? { headers: body.headers as Record<string, string> }
          : {}),
      });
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
  console.log(`cxp stripe example listening on :${port}`);
});
