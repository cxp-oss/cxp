/**
 * Production deployment example: parent agent issues attenuated handoffs and
 * child tool calls are evaluated through the full delegation chain.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  attenuateSubAgentHandoff,
  generateKeyPair,
  verifySubAgentHandoff,
} from "../../../packages/adapters/src/index.ts";
import {
  InMemoryNonceStore,
  InMemoryVelocityTracker,
  createDelegationGrant,
  createExecutionMandate,
  evaluateGateAsync,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const port = Number(process.env.PORT ?? "8787");
const parentScope: CapabilityScope = {
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: [process.env.CXP_ENV ?? "staging"],
  max_amount_usd: Number(process.env.CXP_MAX_AMOUNT_USD ?? "500"),
  max_window_spend_usd: Number(process.env.CXP_MAX_WINDOW_SPEND_USD ?? "1000"),
  max_calls_per_window: Number(process.env.CXP_MAX_CALLS_PER_WINDOW ?? "5"),
  window_seconds: Number(process.env.CXP_WINDOW_SECONDS ?? "300"),
  require_human_quorum: false,
};
const childScope: CapabilityScope = {
  ...parentScope,
  allowed_tools: ["issue_refund"],
  max_amount_usd: Math.min(100, parentScope.max_amount_usd),
  max_window_spend_usd: Math.min(500, parentScope.max_window_spend_usd),
  max_calls_per_window: Math.min(3, parentScope.max_calls_per_window),
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_prod_01" });
const parent = generateKeyPair({ alg: machine, kid: "agent_parent_prod_01" });
const child = generateKeyPair({ alg: machine, kid: "agent_child_prod_01" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_prod_01" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: parent.publicKey.kid,
  scope: parentScope,
});
const directory = {
  v: "1.0" as const,
  issuer: "https://handoff.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(parent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(child.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};
const handoff = attenuateSubAgentHandoff({
  parentPrivateKey: parent.privateKey,
  parentChain: [rootGrant],
  childKid: child.publicKey.kid,
  childScope,
});
const nonceStore = new InMemoryNonceStore();
const velocityTracker = new InMemoryVelocityTracker();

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
  if (req.method === "POST" && req.url === "/handoff") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(
      JSON.stringify({
        child_kid: child.publicKey.kid,
        child_scope: childScope,
        chain: handoff.chain,
        verified: verifySubAgentHandoff([rootGrant], handoff.chain, directory).valid,
      })
    );
    return;
  }
  if (req.method === "POST" && req.url === "/invoke") {
    try {
      const body = await readJson(req);
      const tool = typeof body.tool === "string" ? body.tool : "issue_refund";
      const args =
        body.args && typeof body.args === "object" && !Array.isArray(body.args)
          ? (body.args as Record<string, unknown>)
          : {};
      const payload = {
        jsonrpc: "2.0",
        id: `child_${Date.now().toString(36)}`,
        method: "tools/call",
        params: { name: tool, arguments: args },
      };
      const mandate = createExecutionMandate(child.privateKey, payload, {
        delegationChain: handoff.chain,
      });
      const result = await evaluateGateAsync({
        payload,
        mandate,
        directory,
        gatePrivateKey: gateKey.privateKey,
        nonceStore,
        velocityTracker,
      });
      res.writeHead(result.decision === "DENY" ? 403 : 200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          decision: result.decision,
          reason: result.reason,
          receipt_sha256: result.receiptSha256,
          receipt: result.receipt,
          receipt_verified: verifyExecutionReceipt(result.receipt, gateKey.publicKey).valid,
        })
      );
    } catch (err) {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    }
    return;
  }
  res.writeHead(404, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "not_found" }));
}).listen(port, "0.0.0.0", () => {
  console.log(`cxp handoff example listening on :${port}`);
});
