/**
 * Minimal runnable Kubernetes execution-sink enforcement example.
 * Run: node examples/k8s/main.ts
 */
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapKubernetesRequest,
  type K8sRequestLike,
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
  allowed_tools: ["k8s.get", "k8s.list", "k8s.delete"],
  allowed_envs: ["prod"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
  arg_constraints: {
    "k8s.delete": [{ path: "resource", op: "eq", value: "deployments" }],
  },
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_k8s_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_k8s_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_k8s_demo" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory: PrincipalDirectory = {
  v: "1.0",
  issuer: "https://k8s.example.com",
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
};

// Wrap the HTTP request function used by the Kubernetes client.
const k8sRequest = wrapKubernetesRequest(
  async (config: K8sRequestLike) => ({ ok: true, path: config.path }),
  options
);

const allowed = await k8sRequest({
  method: "GET",
  path: "/apis/apps/v1/namespaces/prod/deployments/web",
});
console.log("allowed:", JSON.stringify(allowed));

try {
  await k8sRequest({
    method: "DELETE",
    path: "/api/v1/namespaces/prod/secrets/db-password",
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

// A cluster-wide delete is denied unless the mandate grants it.
try {
  await k8sRequest({
    method: "DELETE",
    path: "/apis/apps/v1/namespaces/staging/deployments/web",
  });
} catch (err) {
  if (!(err instanceof CxpAdapterDeniedError)) throw err;
  console.log("namespace denied:", err.reason);
}
