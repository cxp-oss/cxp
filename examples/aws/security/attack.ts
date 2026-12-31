/**
 * Adversarial AWS control-plane scenarios blocked by CXP before the SDK runner executes.
 * Run: node examples/aws/security/attack.ts
 */
import {
  CxpAdapterDeniedError,
  buildAwsPayload,
  generateKeyPair,
  parseAwsCall,
  wrapAwsRequest,
} from "../../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  createExecutionMandate,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
  type PrincipalDirectory,
} from "../../../packages/gate/src/index.ts";

const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const BUCKET_ARN = "arn:aws:s3:::staging-bucket";
const scope: CapabilityScope = {
  allowed_tools: ["aws.s3.PutObject", "aws.s3.DeleteObject"],
  allowed_envs: ["default"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 10,
  window_seconds: 300,
  require_human_quorum: false,
  arg_constraints: {
    "aws.s3.PutObject": [{ path: "resource", op: "eq", value: BUCKET_ARN }],
    "aws.s3.DeleteObject": [{ path: "resource", op: "eq", value: BUCKET_ARN }],
  },
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_aws_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_aws_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_aws_attack" });
const grant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory: PrincipalDirectory = {
  v: "1.0",
  issuer: "https://aws.example.com",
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

const benignParams = { Bucket: "staging-bucket", Key: "data.json", Body: "hello" };
const tamperedParams = { Bucket: "staging-bucket", Key: "data.json", Body: "evil" };

let runnerCalls = 0;
const runner = async (call: unknown) => {
  runnerCalls++;
  void call;
  return { ok: true };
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

// 1. TOCTOU: benign params approved, tampered params applied -> mutation_sha256 drifts.
const benignCall = {
  service: "s3",
  operation: "PutObject",
  params: benignParams,
  resource: BUCKET_ARN,
};
const benignPayload = buildAwsPayload(parseAwsCall(benignCall)!, {});
const approveMandate = createExecutionMandate(agent.privateKey, benignPayload, {
  delegationChain: [grant],
  ttlSeconds: 60,
});
const gated = wrapAwsRequest(runner, {
  ...options,
  resolveMandate: () => approveMandate,
});
await expectDenied("tampered params apply", () =>
  gated({ ...benignCall, params: tamperedParams })
);
await gated(benignCall);

// 2. Detached mandate replay: the same approved mandate cannot execute twice.
await expectDenied("mandate replay", () => gated(benignCall));

// 3. Mutation without an explicit resource.
const guarded = wrapAwsRequest(runner, options);
await expectDenied("missing resource", () =>
  guarded({ service: "s3", operation: "PutObject", params: benignParams })
);

// 4. Mutation outside the resource predicate.
await expectDenied("delete prod bucket", () =>
  guarded({
    service: "s3",
    operation: "DeleteObject",
    params: { Bucket: "prod-bucket", Key: "data.json" },
    resource: "arn:aws:s3:::prod-bucket",
  })
);

console.log("runner calls (only the single approved apply):", runnerCalls);
