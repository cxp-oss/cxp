/**
 * Production deployment example: Claude tool loop protected by CXP.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  createClaudeToolLoop,
  generateKeyPair,
  type ClaudeMessagesClient,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const port = Number(process.env.PORT ?? "8787");
const apiKey = process.env.ANTHROPIC_API_KEY ?? "";
const model = process.env.ANTHROPIC_MODEL ?? "claude-sonnet-4-5";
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
  issuer: "https://claude.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

// Zero-dependency Anthropic Messages client. Swap for your SDK client if preferred.
const client: ClaudeMessagesClient = {
  messages: {
    async create(request: Record<string, unknown>) {
      const response = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-api-key": apiKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify(request),
      });
      if (!response.ok) {
        throw new Error(`anthropic_http_${response.status}: ${await response.text()}`);
      }
      return (await response.json()) as any;
    },
  },
};

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  let raw = "";
  for await (const chunk of req) raw += chunk;
  return JSON.parse(raw || "{}");
}

createServer(async (req: IncomingMessage, res: ServerResponse) => {
  if (req.method === "GET" && req.url === "/healthz") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, configured: apiKey.length > 0 }));
    return;
  }
  if (req.method === "POST" && req.url === "/invoke") {
    try {
      if (!apiKey) throw new Error("ANTHROPIC_API_KEY is not configured");
      const body = await readJson(req);
      const prompt = typeof body.prompt === "string" ? body.prompt : "Refund order ord_1 for $40";
      const result = await createClaudeToolLoop({
        client,
        model,
        prompt,
        agentPrivateKey: agent.privateKey,
        delegationChain: [rootGrant],
        directory,
        gatePrivateKey: gateKey.privateKey,
        defaultScope: scope,
        mode: "enforce",
        tools: [
          {
            name: "issue_refund",
            description: "Issue a refund after CXP authorization",
            input_schema: {
              type: "object",
              properties: {
                order_id: { type: "string" },
                amount_usd: { type: "number" },
                env: { type: "string" },
              },
              required: ["order_id", "amount_usd", "env"],
            },
            execute: async (input) => ({
              order_id: input.order_id,
              refunded_usd: input.amount_usd,
              status: "issued",
            }),
          },
        ],
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ finalMessage: result.finalMessage, decisions: result.decisions }));
    } catch (err) {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    }
    return;
  }
  res.writeHead(404, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "not_found" }));
}).listen(port, "0.0.0.0", () => {
  console.log(`cxp claude example listening on :${port}`);
});
