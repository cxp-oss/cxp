import test from "node:test";
import assert from "node:assert/strict";
import {
  CxpAdapterDeniedError,
  buildAwsPayload,
  generateKeyPair,
  hashAwsMutation,
  isAwsMutationOperation,
  parseAwsCall,
  wrapAwsRequest,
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

const BUCKET_ARN = "arn:aws:s3:::staging-bucket";
const ROLE_ARN = "arn:aws:iam::123456789012:role/staging-role";
const BENIGN_PARAMS = { Bucket: "staging-bucket", Key: "data.json", Body: "hello" };
const TAMPERED_PARAMS = { Bucket: "prod-bucket", Key: "data.json", Body: "hello" };

function baseScope(overrides: Partial<CapabilityScope> = {}): CapabilityScope {
  return {
    allowed_tools: ["aws.s3.GetObject", "aws.s3.PutObject", "aws.iam.DeleteRole"],
    allowed_envs: ["default"],
    max_amount_usd: 0,
    max_window_spend_usd: 0,
    max_calls_per_window: 20,
    window_seconds: 300,
    require_human_quorum: false,
    arg_constraints: {
      "aws.s3.PutObject": [{ path: "resource", op: "eq", value: BUCKET_ARN }],
      "aws.iam.DeleteRole": [{ path: "resource", op: "eq", value: ROLE_ARN }],
    },
    ...overrides,
  };
}

function buildFixture(scopeOverrides: Partial<CapabilityScope> = {}) {
  const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_aws_01" });
  const agent = generateKeyPair({ alg: MACHINE, kid: "agent_aws_01" });
  const gateKey = generateKeyPair({ alg: MACHINE, kid: "gate_aws_01" });
  const scope = baseScope(scopeOverrides);
  const grant = createDelegationGrant(human.privateKey, {
    subjectKid: agent.publicKey.kid,
    scope,
  });
  const epoch = { notBefore: iso(NOW - 86400_000), notAfter: iso(NOW + 365 * 86400_000) };
  const directory: PrincipalDirectory = {
    v: "1.0",
    issuer: "https://aws.example.test",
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

test("hashAwsMutation canonicalizes params deterministically and fails closed", () => {
  const fromObject = hashAwsMutation(BENIGN_PARAMS);
  const reordered = JSON.stringify(
    { Body: "hello", Key: "data.json", Bucket: "staging-bucket" },
    null,
    2
  );
  assert.equal(hashAwsMutation(reordered), fromObject);
  assert.match(fromObject, /^[0-9a-f]{64}$/);
  assert.notEqual(hashAwsMutation(TAMPERED_PARAMS), fromObject);
  assert.throws(() => hashAwsMutation("{not json"));
  assert.throws(() => hashAwsMutation('{"a":1,"a":2}'));
  assert.throws(() => hashAwsMutation(["not", "object"]));
});

test("parseAwsCall parses service, operation, resource, and mutation_sha256", () => {
  const op = parseAwsCall({
    service: "s3",
    operation: "PutObject",
    params: BENIGN_PARAMS,
    resource: BUCKET_ARN,
    region: "us-east-1",
    env: "staging",
  });
  assert.equal(op?.service, "s3");
  assert.equal(op?.operation, "PutObject");
  assert.equal(op?.resource, BUCKET_ARN);
  assert.equal(op?.region, "us-east-1");
  assert.equal(op?.env, "staging");
  assert.equal(op?.mutationSha256, hashAwsMutation(BENIGN_PARAMS));

  assert.equal(isAwsMutationOperation("PutObject"), true);
  assert.equal(isAwsMutationOperation("DeleteRole"), true);
  assert.equal(isAwsMutationOperation("GetObject"), false);
  assert.equal(isAwsMutationOperation("ListBuckets"), false);

  assert.equal(parseAwsCall({ service: "S3", operation: "PutObject" }), undefined);
  assert.equal(parseAwsCall({ service: "s3", operation: "put_object" }), undefined);
  assert.equal(parseAwsCall({}), undefined);
});

test("wrapAwsRequest allows scoped read and mutating calls", async () => {
  const fx = buildFixture();
  const seen: Array<Record<string, unknown>> = [];
  const aws = wrapAwsRequest(async (call) => {
    seen.push(call as unknown as Record<string, unknown>);
    return { ok: true };
  }, fx.options);

  assert.deepEqual(
    await aws({ service: "s3", operation: "GetObject", params: { Bucket: "any", Key: "k" } }),
    { ok: true }
  );
  assert.deepEqual(
    await aws({
      service: "s3",
      operation: "PutObject",
      params: BENIGN_PARAMS,
      resource: BUCKET_ARN,
    }),
    { ok: true }
  );
  assert.deepEqual(
    await aws({
      service: "iam",
      operation: "DeleteRole",
      params: { RoleName: "staging-role" },
      resource: ROLE_ARN,
    }),
    { ok: true }
  );
  assert.equal(seen.length, 3);
  assert.equal(seen[1]?.resource, BUCKET_ARN);
});

test("wrapAwsRequest denies mutation outside resource predicate with verifiable receipt", async () => {
  const fx = buildFixture();
  const seen: unknown[] = [];
  const aws = wrapAwsRequest(async (call) => {
    seen.push(call);
    return { ok: true };
  }, fx.options);

  await assert.rejects(
    () =>
      aws({
        service: "s3",
        operation: "PutObject",
        params: TAMPERED_PARAMS,
        resource: "arn:aws:s3:::prod-bucket",
      }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "policy_predicate_failed:resource:eq");
      assert.equal(verifyExecutionReceipt(err.receipt!, fx.gateKey.publicKey).valid, true);
      return true;
    }
  );
  assert.equal(seen.length, 0);
});

test("wrapAwsRequest fails closed on missing resource, bad params, unknown op", async () => {
  const fx = buildFixture();
  const aws = wrapAwsRequest(async () => ({ ok: true }), fx.options);

  await assert.rejects(
    () => aws({ service: "s3", operation: "PutObject", params: BENIGN_PARAMS }),
    (err: unknown) => err instanceof CxpAdapterDeniedError && err.reason === "missing_aws_resource"
  );
  await assert.rejects(
    () =>
      aws({
        service: "s3",
        operation: "PutObject",
        params: "{broken",
        resource: BUCKET_ARN,
      }),
    (err: unknown) => err instanceof CxpAdapterDeniedError && err.reason === "invalid_aws_params"
  );
  await assert.rejects(
    () => aws({ service: "s3", operation: "drop_everything", resource: BUCKET_ARN }),
    (err: unknown) => err instanceof CxpAdapterDeniedError && err.reason === "unknown_aws_operation"
  );
});

test("wrapAwsRequest rejects tampered params against detached mandate (TOCTOU)", async () => {
  const fx = buildFixture();
  const seen: unknown[] = [];
  const benignCall = {
    service: "s3",
    operation: "PutObject",
    params: BENIGN_PARAMS,
    resource: BUCKET_ARN,
  };
  const op = parseAwsCall(benignCall)!;
  const payload = buildAwsPayload(op, {});
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
  });
  const gated = wrapAwsRequest(async (call) => {
    seen.push(call);
    return { ok: true };
  }, { ...fx.options, resolveMandate: () => mandate });

  await assert.rejects(
    () => gated({ ...benignCall, params: TAMPERED_PARAMS }),
    (err: unknown) => err instanceof CxpAdapterDeniedError && err.reason === "payload_hash_mismatch"
  );
  assert.equal(seen.length, 0);
  assert.deepEqual(await gated(benignCall), { ok: true });
  await assert.rejects(
    () => gated(benignCall),
    (err: unknown) => err instanceof CxpAdapterDeniedError && err.reason === "mandate_replay_detected"
  );
});

test("wrapAwsRequest requires a mandate when configured", async () => {
  const fx = buildFixture();
  const strict = wrapAwsRequest(async () => ({ ok: true }), {
    ...fx.options,
    requireMandate: true,
  });
  await assert.rejects(
    () => strict({ service: "s3", operation: "GetObject", params: { Bucket: "b", Key: "k" } }),
    (err: unknown) => err instanceof CxpAdapterDeniedError && err.reason === "missing_cxp_mandate"
  );
});

test("wrapAwsRequest resolveMandate returning undefined denies as missing mandate", async () => {
  const fx = buildFixture();
  let calls = 0;
  const aws = wrapAwsRequest(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, resolveMandate: () => undefined }
  );
  await assert.rejects(
    () => aws({ service: "s3", operation: "GetObject", params: { Bucket: "b", Key: "k" } }),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "missing_cxp_mandate"
  );
  assert.equal(calls, 0);
});

test("wrapAwsRequest rejects an expired detached mandate fail-closed", async () => {
  const fx = buildFixture();
  const benign = {
    service: "s3",
    operation: "GetObject",
    params: { Bucket: "staging-bucket", Key: "data.json" },
  };
  const op = parseAwsCall(benign)!;
  const payload = buildAwsPayload(op, {});
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
    ts: iso(NOW - 3600_000),
  });
  let calls = 0;
  const gated = wrapAwsRequest(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  await assert.rejects(
    () => gated(benign),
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

test("aws adapter fails closed with signed receipt when resolveMandate throws", async () => {
  const fx = buildFixture();
  let calls = 0;
  const gated = wrapAwsRequest(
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
      gated({
        service: "s3",
        operation: "GetObject",
        params: { Bucket: "staging-bucket", Key: "data.json" },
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
