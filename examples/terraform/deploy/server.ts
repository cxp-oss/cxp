/**
 * Production deployment example: Terraform CLI proxy protected by CXP.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapTerraformCli,
  type TerraformCallInput,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
} from "../../../packages/gate/src/index.ts";

const port = Number(process.env.PORT ?? "8790");
const envName = process.env.CXP_ENV ?? "default";
const destroyWorkspace = process.env.CXP_DESTROY_WORKSPACE ?? "staging";
const scope: CapabilityScope = {
  allowed_tools: ["terraform.plan", "terraform.apply", "terraform.destroy"],
  allowed_envs: [envName],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: Number(process.env.CXP_MAX_CALLS_PER_WINDOW ?? "20"),
  window_seconds: Number(process.env.CXP_WINDOW_SECONDS ?? "300"),
  require_human_quorum: false,
  arg_constraints: {
    "terraform.destroy": [{ path: "workspace", op: "eq", value: destroyWorkspace }],
  },
};
const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_tf_prod" });
const agent = generateKeyPair({ alg: machine, kid: "agent_tf_prod" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_tf_prod" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory = {
  v: "1.0" as const,
  issuer: "https://terraform.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

const terraform = wrapTerraformCli(
  async (args: readonly string[]) =>
    args[0] === "show"
      ? { format_version: "1.2", resource_changes: [] }
      : { exitCode: 0, stub: true, args },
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
    res.end(JSON.stringify({ ok: true, destroyWorkspace, env: envName }));
    return;
  }
  if (req.method === "POST" && req.url === "/terraform/run") {
    try {
      const body = await readJson(req);
      const args = Array.isArray(body.args)
        ? body.args.filter((arg): arg is string => typeof arg === "string")
        : [];
      const call: {
        args: string[];
        planJson?: unknown;
        workspace?: string;
        env?: string;
      } = { args };
      if (body.planJson !== undefined) call.planJson = body.planJson;
      if (typeof body.workspace === "string") call.workspace = body.workspace;
      if (typeof body.env === "string") call.env = body.env;
      const result = await terraform(call as TerraformCallInput);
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
  console.log(`cxp terraform gate listening on :${port}`);
});
