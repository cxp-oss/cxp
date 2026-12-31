/**
 * Adversarial Kubernetes scenarios blocked by CXP before reaching the API server.
 * Run: node examples/k8s/security/attack.ts
 */
import {
  CxpAdapterDeniedError,
  buildKubernetesPayload,
  generateKeyPair,
  parseKubernetesRequest,
  wrapKubernetesRequest,
  type K8sRequestLike,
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
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_k8s_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_k8s_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_k8s_attack" });
const grant = createDelegationGrant(human.privateKey, {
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
  delegationChain: [grant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
};

let upstreamCalls = 0;
const upstream = async (config: K8sRequestLike) => {
  upstreamCalls++;
  return { ok: true, path: config.path };
};
const k8sRequest = wrapKubernetesRequest(upstream, options);

async function expectDenied(label: string, run: () => Promise<unknown>) {
  try {
    await run();
    throw new Error(`UNEXPECTED ALLOW: ${label}`);
  } catch (err) {
    if (!(err instanceof CxpAdapterDeniedError)) throw err;
    console.log(`blocked (${label}):`, err.reason);
  }
}

// 1. Prompt-injected deleteCollection of every deployment in prod.
await expectDenied("deleteCollection", () =>
  k8sRequest({
    method: "DELETE",
    path: "/apis/apps/v1/namespaces/prod/deployments",
  })
);

// 2. Prompt-injected secret exfiltration (read namespace is allowed, secrets are not).
await expectDenied("secret delete", () =>
  k8sRequest({
    method: "DELETE",
    path: "/api/v1/namespaces/prod/secrets/db-password",
  })
);

// 3. Detached mandate replay: a previously authorized delete cannot run twice.
const deleteDeployment: K8sRequestLike = {
  method: "DELETE",
  path: "/apis/apps/v1/namespaces/prod/deployments/web",
};
const operation = parseKubernetesRequest(deleteDeployment)!;
const payload = buildKubernetesPayload(operation, undefined);
const mandate = createExecutionMandate(agent.privateKey, payload, {
  delegationChain: [grant],
  ttlSeconds: 60,
});
const replayable = wrapKubernetesRequest(upstream, {
  ...options,
  resolveMandate: () => mandate,
});
await replayable(deleteDeployment);
await expectDenied("mandate replay", () => replayable(deleteDeployment));

console.log("upstream calls (only the single allowed delete):", upstreamCalls);
