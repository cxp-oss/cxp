import test from "node:test";
import assert from "node:assert/strict";
import {
  CxpAdapterDeniedError,
  buildTerraformPayload,
  generateKeyPair,
  hashTerraformPlan,
  parseTerraformCli,
  wrapTerraformCli,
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

const BENIGN_PLAN = {
  format_version: "1.2",
  resource_changes: [
    {
      address: "aws_s3_bucket.data",
      type: "aws_s3_bucket",
      change: { actions: ["create"] },
    },
  ],
};
const TAMPERED_PLAN = {
  format_version: "1.2",
  resource_changes: [
    {
      address: "aws_s3_bucket.data",
      type: "aws_s3_bucket",
      change: { actions: ["delete"] },
    },
  ],
};

function baseScope(overrides: Partial<CapabilityScope> = {}): CapabilityScope {
  return {
    allowed_tools: ["terraform.plan", "terraform.apply", "terraform.destroy"],
    allowed_envs: ["default"],
    max_amount_usd: 0,
    max_window_spend_usd: 0,
    max_calls_per_window: 20,
    window_seconds: 300,
    require_human_quorum: false,
    arg_constraints: {
      "terraform.destroy": [{ path: "workspace", op: "eq", value: "staging" }],
    },
    ...overrides,
  };
}

function buildFixture(scopeOverrides: Partial<CapabilityScope> = {}) {
  const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_tf_01" });
  const agent = generateKeyPair({ alg: MACHINE, kid: "agent_tf_01" });
  const gateKey = generateKeyPair({ alg: MACHINE, kid: "gate_tf_01" });
  const scope = baseScope(scopeOverrides);
  const grant = createDelegationGrant(human.privateKey, {
    subjectKid: agent.publicKey.kid,
    scope,
  });
  const epoch = { notBefore: iso(NOW - 86400_000), notAfter: iso(NOW + 365 * 86400_000) };
  const directory: PrincipalDirectory = {
    v: "1.0",
    issuer: "https://terraform.example.test",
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

test("hashTerraformPlan canonicalizes full plan JSON deterministically", () => {
  const fromObject = hashTerraformPlan(BENIGN_PLAN);
  const reordered = JSON.stringify(BENIGN_PLAN, null, 2);
  assert.equal(hashTerraformPlan(reordered), fromObject);
  assert.match(fromObject, /^[0-9a-f]{64}$/);
  assert.notEqual(hashTerraformPlan(TAMPERED_PLAN), fromObject);
  assert.throws(() => hashTerraformPlan("{not json"));
  assert.throws(() => hashTerraformPlan('{"a":1,"a":2}'));
});

test("parseTerraformCli parses verbs, plan file, workspace, and plan_sha256", () => {
  const plan = parseTerraformCli(["plan", "-out=tfplan", "-workspace=staging"]);
  assert.equal(plan?.verb, "plan");
  assert.equal(plan?.planFile, "tfplan");
  assert.equal(plan?.workspace, "staging");

  const apply = parseTerraformCli({
    args: ["apply", "-auto-approve", "tfplan"],
    planJson: BENIGN_PLAN,
    workspace: "prod",
  });
  assert.equal(apply?.verb, "apply");
  assert.equal(apply?.planFile, "tfplan");
  assert.equal(apply?.workspace, "prod");
  assert.equal(apply?.planSha256, hashTerraformPlan(BENIGN_PLAN));

  assert.equal(parseTerraformCli(["destroy", "-workspace=staging"])?.verb, "destroy");
  assert.equal(parseTerraformCli(["frobnicate"]), undefined);
  assert.equal(parseTerraformCli(["-version"]), undefined);
  assert.equal(parseTerraformCli(["plan", "unexpected"]), undefined);
});

test("wrapTerraformCli allows plan and apply with matching plan", async () => {
  const fx = buildFixture();
  const seen: string[][] = [];
  const cli = wrapTerraformCli(
    async (args: readonly string[]) => {
      seen.push([...args]);
      if (args[0] === "show") return BENIGN_PLAN;
      return { exitCode: 0 };
    },
    fx.options
  );
  assert.deepEqual(await cli(["plan", "-out=tfplan"]), { exitCode: 0 });
  assert.deepEqual(await cli({ args: ["apply", "tfplan"], planJson: BENIGN_PLAN }), {
    exitCode: 0,
  });
  assert.equal(seen.length, 3);
  assert.deepEqual(seen[1], ["show", "-json", "tfplan"]);
  assert.deepEqual(seen[2], ["apply", "tfplan"]);
});

test("wrapTerraformCli denies destroy outside workspace predicate without running", async () => {
  const fx = buildFixture();
  let calls = 0;
  const cli = wrapTerraformCli(
    async () => {
      calls++;
      return { exitCode: 0 };
    },
    fx.options
  );
  await assert.rejects(
    () => cli(["destroy", "-workspace=prod"]),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "policy_predicate_failed:workspace:eq");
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
  assert.deepEqual(
    await cli(["destroy", "-workspace=staging"]),
    { exitCode: 0 }
  );
  assert.equal(calls, 1);
});

test("wrapTerraformCli denies tampered plan apply (TOCTOU) via mandate binding", async () => {
  const fx = buildFixture();
  let calls = 0;
  const benignCall = {
    args: ["apply", "tfplan"],
    planJson: BENIGN_PLAN,
    workspace: "staging",
  };
  const parsed = parseTerraformCli(benignCall)!;
  const payload = buildTerraformPayload(parsed, {});
  const mandate = createExecutionMandate(agentPrivateKey(fx), payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
  });
  let showPlan: unknown = TAMPERED_PLAN;
  const gated = wrapTerraformCli(
    async (args: readonly string[]) => {
      if (args[0] === "show") return showPlan;
      calls++;
      return { exitCode: 0 };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  await assert.rejects(
    () => gated({ ...benignCall, planJson: BENIGN_PLAN }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "payload_hash_mismatch");
      return true;
    }
  );
  assert.equal(calls, 0);
  showPlan = BENIGN_PLAN;
  assert.deepEqual(await gated(benignCall), { exitCode: 0 });
  assert.equal(calls, 1);
});

function agentPrivateKey(fx: ReturnType<typeof buildFixture>) {
  return fx.agent.privateKey;
}

test("wrapTerraformCli fails closed on unknown verb and missing/invalid plan JSON", async () => {
  const fx = buildFixture();
  const cli = wrapTerraformCli(
    async (args: readonly string[]) => {
      if (args[0] === "show") return BENIGN_PLAN;
      return { exitCode: 0 };
    },
    fx.options
  );
  await assert.rejects(
    () => cli(["destroy-all", "--yes"]),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "unknown_terraform_operation"
  );
  await assert.rejects(
    () => cli(["apply"]),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "missing_terraform_plan_json"
  );
  await assert.rejects(
    () => cli({ args: ["apply", "tfplan"], planJson: "{broken" }),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "invalid_terraform_plan_json"
  );
  const badShow = wrapTerraformCli(
    async (args: readonly string[]) => {
      if (args[0] === "show") return "{not-json";
      return { exitCode: 0 };
    },
    fx.options
  );
  await assert.rejects(
    () => badShow(["apply", "tfplan"]),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "invalid_terraform_plan_json"
  );
});

test("wrapTerraformCli rejects detached-mandate replay and missing mandate", async () => {
  const fx = buildFixture();
  const call = { args: ["apply", "tfplan"], planJson: BENIGN_PLAN };
  const parsed = parseTerraformCli(call)!;
  const payload = buildTerraformPayload(parsed, {});
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
  });
  const replayable = wrapTerraformCli(
    async (args: readonly string[]) => {
      if (args[0] === "show") return BENIGN_PLAN;
      return { exitCode: 0 };
    },
    {
      ...fx.options,
      resolveMandate: () => mandate,
    }
  );
  await replayable(call);
  await assert.rejects(
    () => replayable(call),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "mandate_replay_detected"
  );

  const strict = wrapTerraformCli(async () => ({ exitCode: 0 }), {
    ...fx.options,
    requireMandate: true,
  });
  await assert.rejects(
    () => strict(["plan"]),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "missing_cxp_mandate"
  );

  const emptyResolver = wrapTerraformCli(async () => ({ exitCode: 0 }), {
    ...fx.options,
    resolveMandate: () => undefined,
  });
  await assert.rejects(
    () => emptyResolver(["plan"]),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "missing_cxp_mandate"
  );
});

test("wrapTerraformCli rejects an expired detached mandate fail-closed", async () => {
  const fx = buildFixture();
  const call = { args: ["apply", "tfplan"], planJson: BENIGN_PLAN };
  const parsed = parseTerraformCli(call)!;
  const payload = buildTerraformPayload(parsed, {});
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
    ts: iso(NOW - 3600_000),
  });
  let calls = 0;
  const wrapped = wrapTerraformCli(
    async (args: readonly string[]) => {
      if (args[0] !== "show") calls++;
      return args[0] === "show" ? BENIGN_PLAN : { exitCode: 0 };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  await assert.rejects(
    () => wrapped(call),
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

test("terraform adapter fails closed with signed receipt when resolveMandate throws", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapTerraformCli(
    async () => {
      calls++;
      return { exitCode: 0 };
    },
    {
      ...fx.options,
      resolveMandate: () => {
        throw new Error("resolver exploded");
      },
    }
  );
  await assert.rejects(
    () => wrapped(["plan"]),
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
