/**
 * Minimal runnable Stripe payments execution-sink enforcement example.
 * Run: node examples/stripe/main.ts
 */
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapStripeFetch,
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
  allowed_tools: ["stripe.charges.create", "stripe.charges.get"],
  allowed_envs: ["default"],
  max_amount_usd: 100,
  max_window_spend_usd: 1000,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_stripe_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_stripe_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_stripe_demo" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory: PrincipalDirectory = {
  v: "1.0",
  issuer: "https://stripe.example.com",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

// Wrap the fetch implementation used by your Stripe client.
const stripeFetch = wrapStripeFetch(
  async (input: string | URL, init?: { method?: string; body?: unknown }) => ({
    ok: true,
    url: String(input),
    method: init?.method ?? "GET",
  }),
  {
    agentPrivateKey: agent.privateKey,
    delegationChain: [rootGrant],
    directory,
    gatePrivateKey: gateKey.privateKey,
    defaultScope: scope,
  }
);

// $5.00 charge falls inside the per-call cap.
const allowed = await stripeFetch("https://api.stripe.example.com/v1/charges", {
  method: "POST",
  body: "amount=500&currency=usd",
});
console.log("allowed:", JSON.stringify(allowed));

try {
  // $200.00 charge exceeds the $100 per-call cap.
  await stripeFetch("https://api.stripe.example.com/v1/charges", {
    method: "POST",
    body: { amount: 20000, currency: "usd" },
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
