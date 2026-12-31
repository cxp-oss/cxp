import test from "node:test";
import assert from "node:assert/strict";
import {
  createAdapterGate,
  generateKeyPair,
  CxpAdapterDeniedError,
  parseKubernetesRequest,
  buildKubernetesPayload,
  wrapKubernetesRequest,
  wrapKubernetesFetch,
  wrapKubernetesApi,
  k8sResourceKey,
  attenuateSubAgentHandoff,
  type K8sRequestLike,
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
    allowed_tools: ["k8s.get", "k8s.list", "k8s.delete"],
    allowed_envs: ["prod"],
    max_amount_usd: 0,
    max_window_spend_usd: 0,
    max_calls_per_window: 20,
    window_seconds: 300,
    require_human_quorum: false,
    arg_constraints: {
      "k8s.delete": [{ path: "resource", op: "eq", value: "deployments" }],
    },
    ...overrides,
  };
}

function buildFixture(scopeOverrides: Partial<CapabilityScope> = {}) {
  const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_k8s_01" });
  const agent = generateKeyPair({ alg: MACHINE, kid: "agent_k8s_01" });
  const gateKey = generateKeyPair({ alg: MACHINE, kid: "gate_k8s_01" });
  const scope = baseScope(scopeOverrides);
  const grant = createDelegationGrant(human.privateKey, {
    subjectKid: agent.publicKey.kid,
    scope,
  });
  const epoch = { notBefore: iso(NOW - 86400_000), notAfter: iso(NOW + 365 * 86400_000) };
  const directory: PrincipalDirectory = {
    v: "1.0",
    issuer: "https://k8s.example.test",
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

const GET_DEPLOYMENT: K8sRequestLike = {
  method: "GET",
  path: "/apis/apps/v1/namespaces/prod/deployments/web",
};
const DELETE_SECRET: K8sRequestLike = {
  method: "DELETE",
  path: "/api/v1/namespaces/prod/secrets/db-password",
};
const DELETE_DEPLOYMENT: K8sRequestLike = {
  method: "DELETE",
  path: "/apis/apps/v1/namespaces/prod/deployments/web",
};

test("parseKubernetesRequest derives canonical verb/group/resource/namespace", () => {
  assert.deepEqual(parseKubernetesRequest(GET_DEPLOYMENT), {
    verb: "get",
    group: "apps",
    resource: "deployments",
    namespace: "prod",
    name: "web",
  });
  assert.deepEqual(parseKubernetesRequest({ method: "GET", path: "/api/v1/pods" }), {
    verb: "list",
    group: "",
    resource: "pods",
    namespace: "*",
    name: "",
  });
  assert.deepEqual(
    parseKubernetesRequest({
      method: "POST",
      path: "/api/v1/namespaces/prod/pods/web/exec",
    }),
    {
      verb: "exec",
      group: "",
      resource: "pods",
      namespace: "prod",
      name: "web",
      subresource: "exec",
    }
  );
  assert.equal(
    k8sResourceKey({
      verb: "delete",
      group: "apps",
      resource: "deployments",
      namespace: "prod",
    }),
    "delete/apps/deployments/prod"
  );
});

test("wrapKubernetesRequest allows in-scope get and forwards the request", async () => {
  const fx = buildFixture();
  const seen: K8sRequestLike[] = [];
  const wrapped = wrapKubernetesRequest(
    async (config: K8sRequestLike) => {
      seen.push(config);
      return { ok: true };
    },
    fx.options
  );
  const res = await wrapped(GET_DEPLOYMENT);
  assert.deepEqual(res, { ok: true });
  assert.equal(seen.length, 1);
});

test("wrapKubernetesRequest denies delete of a disallowed resource without forwarding", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapKubernetesRequest(
    async () => {
      calls++;
      return { ok: true };
    },
    fx.options
  );
  await assert.rejects(
    () => wrapped(DELETE_SECRET),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.decision, "DENY");
      assert.ok(err.receipt);
      const verified = verifyExecutionReceipt(err.receipt as never, fx.gateKey.publicKey as never) as {
        valid: boolean;
      };
      assert.equal(verified.valid, true);
      return true;
    }
  );
  assert.equal(calls, 0);

  // Allowed delete of a permitted resource in the permitted namespace.
  const allowed = wrapKubernetesRequest(async () => ({ ok: true }), fx.options);
  assert.deepEqual(await allowed(DELETE_DEPLOYMENT), { ok: true });
});

test("wrapKubernetesRequest denies an out-of-scope namespace", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapKubernetesRequest(
    async () => {
      calls++;
      return { ok: true };
    },
    fx.options
  );
  await assert.rejects(
    () =>
      wrapped({
        method: "GET",
        path: "/apis/apps/v1/namespaces/staging/deployments/web",
      }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "env_not_allowed");
      return true;
    }
  );
  assert.equal(calls, 0);
});

test("wrapKubernetesRequest fails closed on an unknown path", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapKubernetesRequest(
    async () => {
      calls++;
      return { ok: true };
    },
    fx.options
  );
  await assert.rejects(
    () => wrapped({ method: "GET", path: "/not-a-k8s-path" }),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.match(err.reason, /unknown_k8s_operation/);
      return true;
    }
  );
  assert.equal(calls, 0);
});

test("wrapKubernetesRequest fails closed when requireMandate is set", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapKubernetesRequest(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, requireMandate: true }
  );
  await assert.rejects(
    () => wrapped(GET_DEPLOYMENT),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.match(err.reason, /mandate/);
      return true;
    }
  );
  assert.equal(calls, 0);
});

test("k8s adapter rejects replay of a detached mandate", async () => {
  const fx = buildFixture();
  const operation = parseKubernetesRequest(DELETE_DEPLOYMENT)!;
  const payload = buildKubernetesPayload(operation, undefined);
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
  });
  let calls = 0;
  const wrapped = wrapKubernetesRequest(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  assert.deepEqual(await wrapped(DELETE_DEPLOYMENT), { ok: true });
  await assert.rejects(
    () => wrapped(DELETE_DEPLOYMENT),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "mandate_replay_detected");
      return true;
    }
  );
  assert.equal(calls, 1);
});

test("sub-agent delegation cannot widen k8s resource constraints", () => {
  const fx = buildFixture();
  assert.throws(() =>
    attenuateSubAgentHandoff({
      parentPrivateKey: fx.agent.privateKey,
      parentChain: [fx.grant],
      childKid: "k8s_child_01",
      childScope: baseScope({ arg_constraints: {} }),
    })
  );
  const narrowed = attenuateSubAgentHandoff({
    parentPrivateKey: fx.agent.privateKey,
    parentChain: [fx.grant],
    childKid: "k8s_child_02",
    childScope: baseScope({
      allowed_tools: ["k8s.get"],
      arg_constraints: {},
    }),
  });
  assert.equal(narrowed.childGrant.body.scope.allowed_tools.length, 1);
});

test("wrapKubernetesApi parses generated client methods and gates them", async () => {
  const fx = buildFixture();
  const calls: string[] = [];
  const api = {
    async readNamespacedDeployment(name: string, namespace: string) {
      calls.push(`read:${namespace}/${name}`);
      return { ok: true };
    },
    async deleteNamespacedSecret(name: string, namespace: string) {
      calls.push(`secret:${namespace}/${name}`);
      return { ok: true };
    },
    async deleteNamespacedDeployment(name: string, namespace: string) {
      calls.push(`deploy:${namespace}/${name}`);
      return { ok: true };
    },
  };
  const wrapped = wrapKubernetesApi(api, fx.options);
  assert.deepEqual(await wrapped.readNamespacedDeployment("web", "prod"), { ok: true });
  await assert.rejects(
    () => wrapped.deleteNamespacedSecret("db", "prod"),
    CxpAdapterDeniedError
  );
  assert.deepEqual(await wrapped.deleteNamespacedDeployment("web", "prod"), { ok: true });
  assert.deepEqual(calls, ["read:prod/web", "deploy:prod/web"]);
});

test("wrapKubernetesApi fails closed for an unknown method", async () => {
  const fx = buildFixture();
  const wrapped = wrapKubernetesApi({ async getAPIResources() { return {}; } }, fx.options);
  await assert.rejects(
    () => wrapped.getAPIResources(),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.match(err.reason, /unknown_k8s_operation/);
      return true;
    }
  );
});

test("wrapKubernetesFetch gates fetch-like calls before forwarding", async () => {
  const fx = buildFixture();
  const seen: string[] = [];
  const fetchFn = async (input: string | URL | K8sRequestLike) => {
    seen.push(typeof input === "string" ? input : (input as K8sRequestLike).path ?? String(input));
    return { ok: true };
  };
  const wrapped = wrapKubernetesFetch(fetchFn, fx.options);
  assert.deepEqual(
    await wrapped(
      "https://cluster.example.test/apis/apps/v1/namespaces/prod/deployments/web"
    ),
    { ok: true }
  );
  await assert.rejects(
    () =>
      wrapped("https://cluster.example.test/api/v1/namespaces/prod/secrets/db", {
        method: "DELETE",
      }),
    CxpAdapterDeniedError
  );
  assert.equal(seen.length, 1);
});

test("k8s resolveMandate returning undefined denies as missing mandate", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapKubernetesRequest(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, resolveMandate: () => undefined }
  );
  await assert.rejects(
    () => wrapped(GET_DEPLOYMENT),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "missing_cxp_mandate"
  );
  assert.equal(calls, 0);
});

test("k8s adapter rejects an expired detached mandate fail-closed", async () => {
  const fx = buildFixture();
  const operation = parseKubernetesRequest(GET_DEPLOYMENT)!;
  const payload = buildKubernetesPayload(operation, undefined);
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
    ts: iso(NOW - 3600_000),
  });
  let calls = 0;
  const wrapped = wrapKubernetesRequest(
    async () => {
      calls++;
      return { ok: true };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  await assert.rejects(
    () => wrapped(GET_DEPLOYMENT),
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

test("k8s adapter fails closed with signed receipt when resolveMandate throws", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapKubernetesRequest(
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
    () => wrapped(GET_DEPLOYMENT),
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

test("k8s adapter fails closed with signed receipt when operationResolver throws", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapKubernetesRequest(
    async () => {
      calls++;
      return { ok: true };
    },
    {
      ...fx.options,
      operationResolver: () => {
        throw new Error("bad parser");
      },
    }
  );
  await assert.rejects(
    () => wrapped(GET_DEPLOYMENT),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "adapter_extract_failed");
      assert.ok(err.receipt);
      assert.equal(verifyExecutionReceipt(err.receipt, fx.gateKey.publicKey).valid, true);
      return true;
    }
  );
  assert.equal(calls, 0);
});
