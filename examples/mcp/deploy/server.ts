/**
 * Production deployment example: MCP JSON-RPC server protected by CXP.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  createMcpGateMiddleware,
  generateKeyPair,
  protectMcpServer,
  type AdapterGateOptions,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const port = Number(process.env.PORT ?? "8787");
const scope: CapabilityScope = {
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: [process.env.CXP_ENV ?? "staging"],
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
  issuer: "https://mcp.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};
// In production load these keys from your KMS/HSM and use @cxp-js/gate-store.
const options: AdapterGateOptions = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
  mode: "enforce",
};
const server = protectMcpServer(
  {
    issue_refund: (args) => ({ refunded: args.amount_usd, env: args.env }),
    lookup_order: (args) => ({ order: args.order_id, status: "paid" }),
  },
  options
);
const middleware = createMcpGateMiddleware(options);

async function readJson(req: IncomingMessage): Promise<unknown> {
  let raw = "";
  for await (const chunk of req) raw += chunk;
  return JSON.parse(raw || "{}");
}

createServer(async (req: IncomingMessage, res: ServerResponse) => {
  if (req.method === "GET" && req.url === "/healthz") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, mode: "enforce" }));
    return;
  }
  if (req.method === "POST" && req.url === "/mcp") {
    try {
      const body = await readJson(req);
      const response = await middleware.handle(body, async (message) => {
        const params = message.params as { name: string; arguments: Record<string, unknown> };
        const result = await server.callTool(params.name, params.arguments);
        const ok =
          !result.isError &&
          result.structuredContent &&
          typeof result.structuredContent === "object" &&
          "receipt" in (result.structuredContent as object)
            ? verifyExecutionReceipt(
                (result.structuredContent as { receipt: any }).receipt,
                gateKey.publicKey
              ).valid
            : true;
        return { jsonrpc: "2.0", id: message.id, result, receipt_verified: ok };
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(response));
    } catch (err) {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    }
    return;
  }
  res.writeHead(404, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "not_found" }));
}).listen(port, "0.0.0.0", () => {
  console.log(`cxp mcp example listening on :${port}`);
});
