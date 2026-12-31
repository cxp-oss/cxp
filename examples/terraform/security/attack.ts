/**
 * Adversarial Terraform scenarios blocked by CXP before the CLI runner executes.
 * Run: node examples/terraform/security/attack.ts
 */
import {
  CxpAdapterDeniedError,
  buildTerraformPayload,
  generateKeyPair,
  parseTerraformCli,
  wrapTerraformCli,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  createExecutionMandate,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
  type PrincipalDirectory,
} from "../../../packages/gate/src/index.ts";

const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const scope: CapabilityScope = {
  allowed_tools: ["terraform.plan", "terraform.apply", "terraform.destroy"],
  allowed_envs: ["default"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 10,
  window_seconds: 300,
  require_human_quorum: false,
  arg_constraints: {
    "terraform.destroy": [{ path: "workspace", op: "eq", value: "staging" }],
  },
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_tf_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_tf_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_tf_attack" });
const grant = createDelegationGrant(human.privateKey, {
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
const options = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [grant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
};

const benignPlan = {
  format_version: "1.2",
  resource_changes: [
    {
      address: "aws_s3_bucket.data",
      type: "aws_s3_bucket",
      change: { actions: ["create"] },
    },
  ],
};
const tamperedPlan = {
  format_version: "1.2",
  resource_changes: [
    {
      address: "aws_s3_bucket.data",
      type: "aws_s3_bucket",
      change: { actions: ["delete"] },
    },
  ],
};

let runnerCalls = 0;
let showPlan: unknown = benignPlan;
const runner = async (args: readonly string[]) => {
  if (args[0] === "show") return showPlan;
  runnerCalls++;
  return { exitCode: 0, args };
};

async function expectDenied(label: string, run: () => Promise<unknown>) {
  try {
    await run();
    throw new Error(`UNEXPECTED ALLOW: ${label}`);
  } catch (err) {
    if (!(err instanceof CxpAdapterDeniedError)) throw err;
    console.log(`blocked (${label}):`, err.reason);
  }
}

// 1. TOCTOU: benign plan approved, tampered plan applied -> plan_sha256 drifts.
const benignCall = { args: ["apply", "tfplan"], planJson: benignPlan, workspace: "staging" };
const benignPayload = buildTerraformPayload(parseTerraformCli(benignCall)!, {});
const approveMandate = createExecutionMandate(agent.privateKey, benignPayload, {
  delegationChain: [grant],
  ttlSeconds: 60,
});
const gated = wrapTerraformCli(runner, {
  ...options,
  resolveMandate: () => approveMandate,
});
showPlan = tamperedPlan;
await expectDenied("tampered plan apply", () => gated(benignCall));
showPlan = benignPlan;
await gated(benignCall);

// 2. Detached mandate replay: the same approved mandate cannot execute twice.
await expectDenied("mandate replay", () => gated(benignCall));

// 3. Destroy outside the workspace predicate.
const destroyable = wrapTerraformCli(runner, options);
await expectDenied("destroy prod", () => destroyable(["destroy", "-workspace=prod"]));

console.log("runner calls (only the single approved apply):", runnerCalls);
