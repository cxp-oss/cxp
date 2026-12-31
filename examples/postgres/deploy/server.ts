/**
 * Production deployment example: SQL query proxy protected by CXP.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapPostgresQuery,
  type PostgresSqlMode,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const port = Number(process.env.PORT ?? "8788");
const upstreamUrl = process.env.POSTGRES_UPSTREAM_URL ?? "";
const allowSql = (process.env.CXP_ALLOW_SQL ?? "read") as PostgresSqlMode;
const scope: CapabilityScope = {
  allowed_tools: ["postgres.query"],
  allowed_envs: [process.env.CXP_ENV ?? "default"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: Number(process.env.CXP_MAX_CALLS_PER_WINDOW ?? "20"),
  window_seconds: Number(process.env.CXP_WINDOW_SECONDS ?? "300"),
  require_human_quorum: false,
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_pg_prod" });
const agent = generateKeyPair({ alg: machine, kid: "agent_pg_prod" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_pg_prod" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory = {
  v: "1.0" as const,
  issuer: "https://postgres.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

const query = wrapPostgresQuery(
  async (sql: string, params?: readonly unknown[]) => {
    if (!upstreamUrl) return { rows: [], stub: true };
    const response = await fetch(upstreamUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ sql, params: params ?? [] }),
    });
    return { ok: response.ok, status: response.status, body: await response.json() };
  },
  {
    agentPrivateKey: agent.privateKey,
    delegationChain: [rootGrant],
    directory,
    gatePrivateKey: gateKey.privateKey,
    defaultScope: scope,
    allowSql,
    maxRows: Number(process.env.CXP_MAX_ROWS ?? "100"),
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
  if (req.method === "POST" && req.url === "/postgres/query") {
    try {
      const body = await readJson(req);
      const sql = typeof body.sql === "string" ? body.sql : "";
      const params = Array.isArray(body.params) ? body.params : [];
      const result = await query(sql, params);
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
  console.log(`cxp postgres example listening on :${port}`);
});
