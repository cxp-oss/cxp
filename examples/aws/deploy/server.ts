/**
 * Production deployment example: AWS SDK control-plane proxy protected by CXP.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapAwsRequest,
  type AwsCallInput,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const port = Number(process.env.PORT ?? "8791");
const envName = process.env.CXP_ENV ?? "default";
const allowedResource = process.env.CXP_ALLOWED_RESOURCE ?? "arn:aws:s3:::staging-bucket";
const scope: CapabilityScope = {
  allowed_tools: ["aws.s3.GetObject", "aws.s3.PutObject", "aws.s3.DeleteObject"],
  allowed_envs: [envName],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: Number(process.env.CXP_MAX_CALLS_PER_WINDOW ?? "20"),
  window_seconds: Number(process.env.CXP_WINDOW_SECONDS ?? "300"),
  require_human_quorum: false,
  arg_constraints: {
    "aws.s3.PutObject": [{ path: "resource", op: "eq", value: allowedResource }],
    "aws.s3.DeleteObject": [{ path: "resource", op: "eq", value: allowedResource }],
  },
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_aws_prod" });
const agent = generateKeyPair({ alg: machine, kid: "agent_aws_prod" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_aws_prod" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory = {
  v: "1.0" as const,
  issuer: "https://aws.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

const aws = wrapAwsRequest(
  async (call) => ({ ok: true, stub: true, service: call.service, operation: call.operation }),
  {
    agentPrivateKey: agent.privateKey,
    delegationChain: [rootGrant],
    directory,
    gatePrivateKey: gateKey.privateKey,
    defaultScope: scope,
    env: envName,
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
    res.end(JSON.stringify({ ok: true, allowedResource, env: envName }));
    return;
  }
  if (req.method === "POST" && req.url === "/aws/run") {
    try {
      const body = await readJson(req);
      const result = await aws(body as AwsCallInput);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ decision: "ALLOW", result }));
      return;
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
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : "bad request" }));
      return;
    }
  }
  res.writeHead(404, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "not_found" }));
}).listen(port, "0.0.0.0", () => {
  console.log(`cxp aws gate listening on :${port}`);
});
