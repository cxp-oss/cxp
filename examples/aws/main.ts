/**
 * Minimal runnable AWS SDK control-plane enforcement example.
 * Run: node examples/aws/main.ts
 */
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapAwsRequest,
} from "../../packages/adapters/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type PrincipalDirectory,
} from "../../packages/gate/src/index.ts";

const machine = "hybrid-ecdsa-p256-mldsa65" as const;
const BUCKET_ARN = "arn:aws:s3:::staging-bucket";
const scope: CapabilityScope = {
  allowed_tools: ["aws.s3.GetObject", "aws.s3.PutObject", "aws.s3.DeleteObject"],
  allowed_envs: ["default"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
  arg_constraints: {
    "aws.s3.PutObject": [{ path: "resource", op: "eq", value: BUCKET_ARN }],
    "aws.s3.DeleteObject": [{ path: "resource", op: "eq", value: BUCKET_ARN }],
  },
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_aws_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_aws_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_aws_demo" });
const rootGrant = createDelegationGrant(human.privateKey, {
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

// Wrap your AWS SDK caller (`client.send(command)`, boto3 client call, etc.).
const aws = wrapAwsRequest(
  async (call) => ({ ok: true, service: call.service, operation: call.operation }),
  {
    agentPrivateKey: agent.privateKey,
    delegationChain: [rootGrant],
    directory,
    gatePrivateKey: gateKey.privateKey,
    defaultScope: scope,
  }
);

const read = await aws({
  service: "s3",
  operation: "GetObject",
  params: { Bucket: "staging-bucket", Key: "config.json" },
});
console.log("allowed read:", JSON.stringify(read));

const put = await aws({
  service: "s3",
  operation: "PutObject",
  params: { Bucket: "staging-bucket", Key: "data.json", Body: "hello" },
  resource: BUCKET_ARN,
});
console.log("allowed put:", JSON.stringify(put));

try {
  await aws({
    service: "s3",
    operation: "DeleteObject",
    params: { Bucket: "prod-bucket", Key: "data.json" },
    resource: "arn:aws:s3:::prod-bucket",
  });
} catch (err) {
  if (!(err instanceof CxpAdapterDeniedError)) throw err;
  console.log(
    "denied:",
    err.reason,
    "receipt valid:",
    verifyExecutionReceipt(err.receipt!, gateKey.publicKey).valid
  );
}
