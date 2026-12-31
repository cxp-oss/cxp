/**
 * Production deployment example: CXP-gated Vercel AI SDK tool endpoint.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapVercelAITools,
  type VercelAIToolLike,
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
  issuer: "https://vercel-ai.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};
const options = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [rootGrant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
  mode: "enforce" as const,
};

const tools = wrapVercelAITools(
  {
    issue_refund: {
      name: "issue_refund",
      async execute(input) {
        const args = input as Record<string, unknown>;
        return { order_id: args.order_id, refunded_usd: args.amount_usd, status: "issued" };
      },
    },
    lookup_order: {
      name: "lookup_order",
      async execute(input) {
        const args = input as Record<string, unknown>;
        return { order_id: args.order_id, status: "paid" };
      },
    },
  } satisfies Record<string, VercelAIToolLike>,
  options
) as Record<string, VercelAIToolLike>;

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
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
  if (req.method === "POST" && req.url === "/invoke") {
    try {
      const body = await readJson(req);
      const toolName = typeof body.tool === "string" ? body.tool : "issue_refund";
      const args =
        body.args && typeof body.args === "object" && !Array.isArray(body.args)
          ? (body.args as Record<string, unknown>)
          : {};
      const tool = tools[toolName];
      if (!tool || typeof tool.execute !== "function") {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: `unknown_tool:${toolName}` }));
        return;
      }
      const result = await tool.execute(args, { toolCallId: body.toolCallId });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ result }));
    } catch (err) {
      if (err instanceof CxpAdapterDeniedError) {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: "denied",
            reason: err.reason,
            receipt_sha256: err.receiptSha256,
            receipt: err.receipt,
            receipt_verified: err.receipt
              ? verifyExecutionReceipt(err.receipt, gateKey.publicKey).valid
              : false,
          })
        );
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
  console.log(`cxp vercel-ai example listening on :${port}`);
});
