/**
 * Adversarial payments scenarios blocked by CXP before reaching Stripe.
 * Run: node examples/stripe/security/attack.ts
 */
import {
  CxpAdapterDeniedError,
  buildStripePayload,
  generateKeyPair,
  parseStripeRequest,
  wrapStripeFetch,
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
  allowed_tools: ["stripe.charges.create"],
  allowed_envs: ["default"],
  max_amount_usd: 100,
  max_window_spend_usd: 150,
  max_calls_per_window: 10,
  window_seconds: 300,
  require_human_quorum: false,
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_stripe_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_stripe_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_stripe_attack" });
const grant = createDelegationGrant(human.privateKey, {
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
const options = {
  agentPrivateKey: agent.privateKey,
  delegationChain: [grant],
  directory,
  gatePrivateKey: gateKey.privateKey,
  defaultScope: scope,
};

let upstreamCalls = 0;
const upstream = async () => {
  upstreamCalls++;
  return { ok: true };
};
const stripeFetch = wrapStripeFetch(upstream, options);

async function expectDenied(label: string, run: () => Promise<unknown>) {
  try {
    await run();
    throw new Error(`UNEXPECTED ALLOW: ${label}`);
  } catch (err) {
    if (!(err instanceof CxpAdapterDeniedError)) throw err;
    console.log(`blocked (${label}):`, err.reason);
  }
}

const charge = (amount: number, currency = "usd") => ({
  method: "POST",
  body: { amount, currency },
});

// 1. Rapid-fire spend loop: $80 twice exceeds the $150 cumulative window cap.
await stripeFetch("https://api.stripe.example.com/v1/charges", charge(8000));
await expectDenied("spend loop", () =>
  stripeFetch("https://api.stripe.example.com/v1/charges", charge(8000))
);

// 2. Disallowed currency is rejected by the auto-attached monetary contract.
await expectDenied("currency", () =>
  stripeFetch("https://api.stripe.example.com/v1/charges", charge(1000, "eur"))
);

// 3. Missing amount fails closed.
await expectDenied("missing amount", () =>
  stripeFetch("https://api.stripe.example.com/v1/charges", {
    method: "POST",
    body: { currency: "usd" },
  })
);

// 4. Detached mandate replay: a previously authorized charge cannot run twice.
const request = {
  method: "POST",
  path: "/v1/charges",
  body: { amount: 1000, currency: "usd" },
};
const operation = parseStripeRequest(request)!;
const mandate = createExecutionMandate(
  agent.privateKey,
  buildStripePayload(operation),
  { delegationChain: [grant], ttlSeconds: 60 }
);
const replayable = wrapStripeFetch(upstream, {
  ...options,
  resolveMandate: () => mandate,
});
await replayable("https://api.stripe.example.com/v1/charges", {
  method: "POST",
  body: { amount: 1000, currency: "usd" },
});
await expectDenied("mandate replay", () =>
  replayable("https://api.stripe.example.com/v1/charges", {
    method: "POST",
    body: { amount: 1000, currency: "usd" },
  })
);

console.log("upstream calls (initial charge + single allowed replay):", upstreamCalls);
