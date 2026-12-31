/**
 * Minimal runnable Terraform control-plane enforcement example.
 * Run: node examples/terraform/main.ts
 */
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapTerraformCli,
} from "../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type PrincipalDirectory,
} from "../../packages/gate/src/index.ts";

const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const scope: CapabilityScope = {
  allowed_tools: ["terraform.plan", "terraform.apply", "terraform.destroy"],
  allowed_envs: ["default"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
  arg_constraints: {
    "terraform.destroy": [{ path: "workspace", op: "eq", value: "staging" }],
  },
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_tf_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_tf_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_tf_demo" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory: PrincipalDirectory = {
  v: "1.0",
  issuer: "https://terraform.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

const planJson = {
  format_version: "1.2",
  resource_changes: [
    {
      address: "aws_s3_bucket.data",
      type: "aws_s3_bucket",
      change: { actions: ["create"] },
    },
  ],
};

// Wrap your `terraform` subprocess runner (`spawn` / `execFile` wrapper).
const terraform = wrapTerraformCli(
  async (args: readonly string[]) =>
    args[0] === "show" ? planJson : { exitCode: 0, args },
  {
    agentPrivateKey: agent.privateKey,
    delegationChain: [rootGrant],
    directory,
    gatePrivateKey: gateKey.privateKey,
    defaultScope: scope,
  }
);

const planned = await terraform(["plan", "-out=tfplan", "-workspace=staging"]);
console.log("allowed plan:", JSON.stringify(planned));

const applied = await terraform({
  args: ["apply", "tfplan"],
  planJson,
  workspace: "staging",
});
console.log("allowed apply:", JSON.stringify(applied));

try {
  await terraform(["destroy", "-workspace=prod"]);
} catch (err) {
  if (!(err instanceof CxpAdapterDeniedError)) throw err;
  console.log(
    "denied:",
    err.reason,
    "receipt valid:",
    verifyExecutionReceipt(err.receipt!, gateKey.publicKey).valid
  );
}
