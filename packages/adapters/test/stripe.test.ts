import test from "node:test";
import assert from "node:assert/strict";
import {
  CxpAdapterDeniedError,
  buildStripePayload,
  createAdapterGate,
  generateKeyPair,
  parseStripeBody,
  parseStripeRequest,
  stripeToolName,
  wrapStripeFetch,
  wrapStripeSink,
} from "../src/index.ts";
import {
  createDelegationGrant,
  createExecutionMandate,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
  type CapabilityScope,
  type PrincipalDirectory,
} from "../../gate/src/index.ts";

const MACHINE = "hybrid-ecdsa-p256-mldsa65" as const;
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

function baseScope(overrides: Partial<CapabilityScope> = {}): CapabilityScope {
  return {
    allowed_tools: [
      "stripe.charges.create",
      "stripe.charges.get",
      "stripe.payment_intents.confirm",
    ],
    allowed_envs: ["default"],
    max_amount_usd: 100,
    max_window_spend_usd: 1000,
    max_calls_per_window: 20,
    window_seconds: 300,
    require_human_quorum: false,
    ...overrides,
  };
}

function buildFixture(scopeOverrides: Partial<CapabilityScope> = {}) {
  const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_stripe_01" });
  const agent = generateKeyPair({ alg: MACHINE, kid: "agent_stripe_01" });
  const gateKey = generateKeyPair({ alg: MACHINE, kid: "gate_stripe_01" });
  const scope = baseScope(scopeOverrides);
  const grant = createDelegationGrant(human.privateKey, {
    subjectKid: agent.publicKey.kid,
    scope,
  });
  const epoch = { notBefore: iso(NOW - 86400_000), notAfter: iso(NOW + 365 * 86400_000) };
  const directory: PrincipalDirectory = {
    v: "1.0",
    issuer: "https://stripe.example.test",
    updated_at: iso(NOW),
    keys: [
      publicKeyToPrincipalEntry(human.publicKey, "human", epoch),
      publicKeyToPrincipalEntry(agent.publicKey, "ai-agent", epoch),
      publicKeyToPrincipalEntry(gateKey.publicKey, "witness", epoch),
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
  return { human, agent, gateKey, scope, grant, directory, options };
}

test("parseStripeRequest derives canonical resource/action from path, method and body", () => {
  assert.deepEqual(
    parseStripeRequest({
      method: "POST",
      path: "/v1/charges",
      body: "amount=500&currency=usd",
    }),
    { resource: "charges", action: "create", id: "", body: { amount: 500, currency: "usd" } }
  );
  assert.deepEqual(
    parseStripeRequest({
      method: "GET",
      path: "https://api.stripe.com/v1/charges/ch_123",
    }),
    { resource: "charges", action: "get", id: "ch_123", body: {} }
  );
  assert.deepEqual(
    parseStripeRequest({
      method: "POST",
      path: "/v1/payment_intents/pi_123/confirm",
      body: JSON.stringify({ amount: 1000, currency: "usd" }),
    }),
    {
      resource: "payment_intents",
      action: "confirm",
      id: "pi_123",
      body: { amount: 1000, currency: "usd" },
    }
  );
  assert.equal(parseStripeRequest({ method: "GET", path: "/not-stripe" }), undefined);
  assert.equal(parseStripeRequest({ method: "GET", path: "/v1" }), undefined);
  assert.deepEqual(parseStripeBody(new URLSearchParams("amount=250&currency=usd")), {
    amount: 250,
    currency: "usd",
  });
  assert.equal(
    stripeToolName({ resource: "charges", action: "create" }),
    "stripe.charges.create"
  );
});

test("wrapStripeFetch allows an in-scope charge and records the parsed amount", async () => {
  const fx = buildFixture();
  const seen: string[] = [];
  const receipts: Array<{ tool: string; amountUsd: number; allowed: boolean }> = [];
  const wrapped = wrapStripeFetch(
    async (input: string | URL | object) => {
      seen.push(typeof input === "string" ? input : String(input));
      return { ok: true };
    },
    {
      ...fx.options,
      onReceipt: (result) => {
        receipts.push({
          tool: result.mutation.tool,
          amountUsd: result.mutation.amountUsd,
          allowed: result.allowed,
        });
      },
    }
  );
  assert.deepEqual(
    await wrapped("https://api.stripe.com/v1/charges", {
      method: "POST",
      body: "amount=500&currency=usd",
    }),
    { ok: true }
  );
  assert.equal(seen.length, 1);
  assert.deepEqual(receipts.at(-1), {
    tool: "stripe.charges.create",
    amountUsd: 5,
    allowed: true,
  });
});

test("wrapStripeFetch denies a per-call amount over the cap with a verifiable receipt", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapStripeFetch(
    async () => {
      calls++;
      return { ok: true };
    },
    fx.options
  );
  await assert.rejects(
    () =>
      wrapped("https://api.stripe.com/v1/charges", {
        method: "POST",
        body: JSON.stringify({ amount: 20000, currency: "usd" }),
      }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "amount_cap_exceeded");
      assert.ok(err.receipt);
      const verified = verifyExecutionReceipt(
        err.receipt as never,
        fx.gateKey.publicKey as never
      ) as { valid: boolean };
      assert.equal(verified.valid, true);
      return true;
    }
  );
  assert.equal(calls, 0);
});

test("wrapStripeFetch enforces cumulative velocity spend caps", async () => {
  const fx = buildFixture({ max_amount_usd: 100, max_window_spend_usd: 150 });
  const wrapped = wrapStripeFetch(async () => ({ ok: true }), fx.options);
  assert.deepEqual(
    await wrapped("https://api.stripe.com/v1/charges", {
      method: "POST",
      body: { amount: 10000, currency: "usd" },
    }),
    { ok: true }
  );
  await assert.rejects(
    () =>
      wrapped("https://api.stripe.com/v1/charges", {
        method: "POST",
        body: { amount: 10000, currency: "usd" },
      }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "velocity_spend_cap_exceeded");
      return true;
    }
  );
});

test("wrapStripeFetch fails closed on missing amount and disallowed currency", async () => {
  const fx = buildFixture();
  const wrapped = wrapStripeFetch(async () => ({ ok: true }), fx.options);
  await assert.rejects(
    () =>
      wrapped("https://api.stripe.com/v1/charges", {
        method: "POST",
        body: { currency: "usd" },
      }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "missing_required_monetary_arg:amount_cents");
      return true;
    }
  );
  await assert.rejects(
    () =>
      wrapped("https://api.stripe.com/v1/charges", {
        method: "POST",
        body: { amount: 1000, currency: "eur" },
      }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "currency_not_allowed:EUR");
      return true;
    }
  );
});

test("wrapStripeFetch denies unlisted tools and unknown paths", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapStripeFetch(
    async () => {
      calls++;
      return { ok: true };
    },
    fx.options
  );
  await assert.rejects(
    () => wrapped("https://api.stripe.com/v1/customers", { method: "GET" }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "tool_not_allowed");
      return true;
    }
  );
  await assert.rejects(
    () => wrapped("https://api.stripe.com/not-stripe", { method: "GET" }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.match(err.reason, /unknown_stripe_operation/);
      return true;
    }
  );
  assert.equal(calls, 0);
});

test("wrapStripeFetch rejects replay of a detached mandate", async () => {
  const fx = buildFixture();
  const operation = parseStripeRequest({
    method: "POST",
    path: "/v1/charges",
    body: { amount: 500, currency: "usd" },
  })!;
  const payload = buildStripePayload(operation, { env: "default" });
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
  });
  let calls = 0;
  const wrapped = wrapStripeSink(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  const init = { method: "POST", body: { amount: 500, currency: "usd" } };
  assert.deepEqual(await wrapped("https://api.stripe.com/v1/charges", init), { ok: true });
  await assert.rejects(
    () => wrapped("https://api.stripe.com/v1/charges", init),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "mandate_replay_detected");
      return true;
    }
  );
  assert.equal(calls, 1);
});

test("wrapStripeFetch fails closed when requireMandate is set", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapStripeFetch(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, requireMandate: true }
  );
  await assert.rejects(
    () => wrapped("https://api.stripe.com/v1/charges/ch_1", { method: "GET" }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.match(err.reason, /mandate/);
      return true;
    }
  );
  assert.equal(calls, 0);
});

test("stripe enforces monetary policy with an existing gate", async () => {
  const fx = buildFixture();
  const gate = createAdapterGate({ ...fx.options, toolPolicies: {} });
  let calls = 0;
  const wrapped = wrapStripeFetch(
    async () => {
      calls++;
      return { ok: true };
    },
    { monetary: true },
    gate
  );
  await assert.rejects(
    () =>
      wrapped("https://api.stripe.com/v1/charges", {
        method: "POST",
        body: { amount: 20000, currency: "usd" },
      }),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "amount_cap_exceeded"
  );
  assert.equal(calls, 0);
});

test("stripe resolveMandate returning undefined denies as missing mandate", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapStripeFetch(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, resolveMandate: () => undefined }
  );
  await assert.rejects(
    () =>
      wrapped("https://api.stripe.com/v1/charges", {
        method: "POST",
        body: { amount: 500, currency: "usd" },
      }),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "missing_cxp_mandate"
  );
  assert.equal(calls, 0);
});

test("stripe rejects malformed, non-finite, and duplicate-key bodies fail closed", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapStripeFetch(
    async () => {
      calls++;
      return { ok: true };
    },
    fx.options
  );
  const badBodies: unknown[] = [
    "{broken",
    '{"amount": NaN, "currency": "usd"}',
    '{"amount": 1e400, "currency": "usd"}',
    '{"amount": 100, "amount": 200, "currency": "usd"}',
    "amount=100&amount=200&currency=usd",
    { amount: Number.NaN, currency: "usd" },
    { amount: Number.POSITIVE_INFINITY, currency: "usd" },
    new Uint8Array([0xff, 0xfe]),
  ];
  for (const body of badBodies) {
    await assert.rejects(
      () =>
        wrapped("https://api.stripe.com/v1/charges", {
          method: "POST",
          body,
        }),
      (err: unknown) =>
        err instanceof CxpAdapterDeniedError && err.reason === "invalid_stripe_body"
    );
  }
  assert.equal(calls, 0);
});

test("stripe spend cap boundary: cap allowed, cap+1 denied", async () => {
  const fx = buildFixture({ max_amount_usd: 100, max_window_spend_usd: 10000 });
  const wrapped = wrapStripeFetch(async () => ({ ok: true }), fx.options);
  assert.deepEqual(
    await wrapped("https://api.stripe.com/v1/charges", {
      method: "POST",
      body: { amount: 10000, currency: "usd" },
    }),
    { ok: true }
  );
  await assert.rejects(
    () =>
      wrapped("https://api.stripe.com/v1/charges", {
        method: "POST",
        body: { amount: 10001, currency: "usd" },
      }),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "amount_cap_exceeded"
  );
});

test("wrapStripeFetch rejects an expired detached mandate fail-closed", async () => {
  const fx = buildFixture();
  const operation = parseStripeRequest({
    method: "POST",
    path: "/v1/charges",
    body: { amount: 500, currency: "usd" },
  })!;
  const payload = buildStripePayload(operation, { env: "default" });
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
    ts: iso(NOW - 3600_000),
  });
  let calls = 0;
  const wrapped = wrapStripeSink(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  const init = { method: "POST", body: { amount: 500, currency: "usd" } };
  await assert.rejects(
    () => wrapped("https://api.stripe.com/v1/charges", init),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "mandate_expired");
      assert.ok(err.receipt);
      assert.equal(verifyExecutionReceipt(err.receipt, fx.gateKey.publicKey).valid, true);
      return true;
    }
  );
  assert.equal(calls, 0);
});

test("wrapStripeSink rejects tampered body against a detached mandate (TOCTOU)", async () => {
  const fx = buildFixture();
  const operation = parseStripeRequest({
    method: "POST",
    path: "/v1/charges",
    body: { amount: 500, currency: "usd" },
  })!;
  const payload = buildStripePayload(operation, { env: "default" });
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
  });
  let calls = 0;
  const wrapped = wrapStripeSink(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  await assert.rejects(
    () =>
      wrapped("https://api.stripe.com/v1/charges", {
        method: "POST",
        body: { amount: 900, currency: "usd" },
      }),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "payload_hash_mismatch"
  );
  assert.equal(calls, 0);
});

test("stripe adapter fails closed with signed receipt when resolveMandate throws", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapStripeSink(
    async () => {
      calls++;
      return { ok: true };
    },
    {
      ...fx.options,
      resolveMandate: () => {
        throw new Error("resolver exploded");
      },
    }
  );
  await assert.rejects(
    () =>
      wrapped("https://api.stripe.com/v1/charges", {
        method: "POST",
        body: { amount: 500, currency: "usd" },
      }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "mandate_resolve_failed");
      assert.ok(err.receipt);
      assert.equal(verifyExecutionReceipt(err.receipt, fx.gateKey.publicKey).valid, true);
      return true;
    }
  );
  assert.equal(calls, 0);
});
