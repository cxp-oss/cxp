import test from "node:test";
import assert from "node:assert/strict";
import {
  CxpAdapterDeniedError,
  buildPostgresPayload,
  buildPostgresToolPolicy,
  createAdapterGate,
  generateKeyPair,
  wrapPostgresClient,
  wrapPostgresQuery,
  type PostgresClientLike,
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
    allowed_tools: ["postgres.query"],
    allowed_envs: ["default"],
    max_amount_usd: 0,
    max_window_spend_usd: 0,
    max_calls_per_window: 20,
    window_seconds: 300,
    require_human_quorum: false,
    ...overrides,
  };
}

function buildFixture(scopeOverrides: Partial<CapabilityScope> = {}) {
  const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_pg_01" });
  const agent = generateKeyPair({ alg: MACHINE, kid: "agent_pg_01" });
  const gateKey = generateKeyPair({ alg: MACHINE, kid: "gate_pg_01" });
  const scope = baseScope(scopeOverrides);
  const grant = createDelegationGrant(human.privateKey, {
    subjectKid: agent.publicKey.kid,
    scope,
  });
  const epoch = { notBefore: iso(NOW - 86400_000), notAfter: iso(NOW + 365 * 86400_000) };
  const directory: PrincipalDirectory = {
    v: "1.0",
    issuer: "https://pg.example.test",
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
    allowSql: "read" as const,
  };
  return { human, agent, gateKey, scope, grant, directory, options };
}

test("buildPostgresToolPolicy maps allowSql modes to normalized SQL predicates", () => {
  const read = buildPostgresToolPolicy("postgres.query", "read");
  assert.equal(read.tool, "postgres.query");
  assert.equal(read.predicates?.length, 3);
  const write = buildPostgresToolPolicy("postgres.query", "write");
  assert.equal(write.predicates?.length, 3);
  const ddl = buildPostgresToolPolicy("postgres.query", "ddl");
  assert.equal(ddl.predicates, undefined);
  assert.throws(() => buildPostgresToolPolicy("postgres.query", "bogus" as never));
});

test("wrapPostgresQuery allows SELECT and forwards to the driver", async () => {
  const fx = buildFixture();
  const seen: string[] = [];
  const wrapped = wrapPostgresQuery(
    async (sql: string) => {
      seen.push(sql);
      return { rows: [{ id: 1 }] };
    },
    fx.options
  );
  assert.deepEqual(await wrapped("SELECT * FROM users WHERE id = $1", [1]), {
    rows: [{ id: 1 }],
  });
  assert.deepEqual(seen, ["SELECT * FROM users WHERE id = $1"]);
});

test("wrapPostgresQuery read mode denies INSERT/DROP and never calls driver", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapPostgresQuery(
    async () => {
      calls++;
      return { rows: [] };
    },
    fx.options
  );
  for (const sql of [
    "INSERT INTO users (name) VALUES ($1)",
    "DROP TABLE users",
    "SELECT 1; DROP TABLE users",
  ]) {
    await assert.rejects(
      () => wrapped(sql),
      (err: unknown) => {
        assert.ok(err instanceof CxpAdapterDeniedError);
        assert.equal(err.decision, "DENY");
        assert.ok(err.receipt);
        const verified = verifyExecutionReceipt(
          err.receipt as never,
          fx.gateKey.publicKey as never
        ) as { valid: boolean };
        assert.equal(verified.valid, true);
        return true;
      }
    );
  }
  assert.equal(calls, 0);
});

test("wrapPostgresQuery denies out-of-scope env", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapPostgresQuery(
    async () => {
      calls++;
      return { rows: [] };
    },
    { ...fx.options, env: "prod" }
  );
  await assert.rejects(
    () => wrapped("SELECT 1"),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "env_not_allowed");
      return true;
    }
  );
  assert.equal(calls, 0);
});

test("wrapPostgresQuery write mode allows INSERT but denies DDL", async () => {
  const fx = buildFixture();
  const wrapped = wrapPostgresQuery(
    async () => ({ rows: [] }),
    { ...fx.options, allowSql: "write" }
  );
  assert.deepEqual(await wrapped("INSERT INTO users (name) VALUES ($1)", ["a"]), {
    rows: [],
  });
  await assert.rejects(() => wrapped("DROP TABLE users"), CxpAdapterDeniedError);
});

test("wrapPostgresClient guards query, transaction callbacks, and caps rows", async () => {
  const fx = buildFixture({ allowed_tools: ["postgres.query"], allowed_envs: ["default"] });
  const executed: string[] = [];
  const client: PostgresClientLike = {
    async query(sql: string) {
      executed.push(sql);
      return { rows: [{ id: 1 }, { id: 2 }, { id: 3 }] };
    },
    async transaction(fn: (q: (sql: string, params?: readonly unknown[]) => unknown) => unknown) {
      const q = async (sql: string) => {
        executed.push(sql);
        return { rows: [{ id: 1 }] };
      };
      return fn(q);
    },
  };
  const wrapped = wrapPostgresClient(client, { ...fx.options, maxRows: 2 });
  const result = (await wrapped.query("SELECT * FROM t")) as { rows: unknown[] };
  assert.equal(result.rows.length, 2);
  const tx = (await wrapped.transaction(async (q) => q("SELECT 1"))) as {
    rows: unknown[];
  };
  assert.equal(tx.rows.length, 1);
  await assert.rejects(
    () =>
      wrapped.transaction(async (q) => {
        await q("DELETE FROM users");
        return { rows: [] };
      }),
    CxpAdapterDeniedError
  );
  assert.deepEqual(executed, ["SELECT * FROM t", "SELECT 1"]);
});

test("postgres adapter rejects replay of a detached mandate", async () => {
  const fx = buildFixture();
  const payload = buildPostgresPayload(
    { sql: "SELECT 1", params: [] },
    { env: "default" }
  );
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
  });
  let calls = 0;
  const wrapped = wrapPostgresQuery(
    async () => {
      calls++;
      return { rows: [] };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  assert.deepEqual(await wrapped("SELECT 1"), { rows: [] });
  await assert.rejects(
    () => wrapped("SELECT 1"),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.equal(err.reason, "mandate_replay_detected");
      return true;
    }
  );
  assert.equal(calls, 1);
});

test("postgres adapter fails closed when requireMandate is set", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapPostgresQuery(
    async () => {
      calls++;
      return { rows: [] };
    },
    { ...fx.options, requireMandate: true }
  );
  await assert.rejects(
    () => wrapped("SELECT 1"),
    (err: unknown) => {
      assert.ok(err instanceof CxpAdapterDeniedError);
      assert.match(err.reason, /mandate/);
      return true;
    }
  );
  assert.equal(calls, 0);
});

test("postgres existingGate merges allowSql policy and fails closed without toolPolicies", async () => {
  const fx = buildFixture();
  const { allowSql: _allowSql, ...gateOptions } = fx.options;
  const mergedGate = createAdapterGate({ ...gateOptions, toolPolicies: {} });
  const calls: string[] = [];
  const wrapped = wrapPostgresQuery(
    async (sql: string) => {
      calls.push(sql);
      return { rows: [] };
    },
    { allowSql: "read" },
    mergedGate
  );
  await assert.rejects(() => wrapped("INSERT INTO users VALUES (1)"), CxpAdapterDeniedError);
  assert.deepEqual(await wrapped("SELECT 1"), { rows: [] });
  assert.deepEqual(calls, ["SELECT 1"]);

  const missingGate = createAdapterGate(gateOptions);
  assert.throws(
    () => wrapPostgresQuery(async () => ({ rows: [] }), { allowSql: "read" }, missingGate),
    /toolPolicies/
  );
});

test("postgres configured resolveMandate returning undefined denies as missing mandate", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapPostgresQuery(
    async () => {
      calls++;
      return { rows: [] };
    },
    { ...fx.options, resolveMandate: () => undefined }
  );
  await assert.rejects(
    () => wrapped("SELECT 1"),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "missing_cxp_mandate"
  );
  assert.equal(calls, 0);
});

test("postgres adapter rejects an expired detached mandate fail-closed", async () => {
  const fx = buildFixture();
  const payload = buildPostgresPayload(
    { sql: "SELECT 1", params: [] },
    { env: "default" }
  );
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
    ts: iso(NOW - 3600_000),
  });
  let calls = 0;
  const wrapped = wrapPostgresQuery(
    async () => {
      calls++;
      return { rows: [] };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  await assert.rejects(
    () => wrapped("SELECT 1"),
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

test("postgres read/write policies deny stacked statements and DO blocks", async () => {
  for (const allowSql of ["read", "write"] as const) {
    const fx = buildFixture();
    let calls = 0;
    const wrapped = wrapPostgresQuery(
      async () => {
        calls++;
        return { rows: [] };
      },
      { ...fx.options, allowSql }
    );
    for (const sql of [
      "SELECT 1; SELECT 2",
      "SELECT 1; DO $$ BEGIN PERFORM 1; END $$;",
      "PREPARE q AS SELECT 1",
    ]) {
      await assert.rejects(
        () => wrapped(sql),
        (err: unknown) =>
          err instanceof CxpAdapterDeniedError &&
          err.reason === "policy_predicate_failed:sql:not_regex"
      );
    }
    assert.equal(calls, 0);
  }
});

test("postgres adapter rejects tampered SQL against a detached mandate (TOCTOU)", async () => {
  const fx = buildFixture();
  const payload = buildPostgresPayload(
    { sql: "SELECT 1", params: [] },
    { env: "default" }
  );
  const mandate = createExecutionMandate(fx.agent.privateKey, payload, {
    delegationChain: [fx.grant],
    ttlSeconds: 60,
  });
  let calls = 0;
  const wrapped = wrapPostgresQuery(
    async () => {
      calls++;
      return { rows: [] };
    },
    { ...fx.options, resolveMandate: () => mandate }
  );
  await assert.rejects(
    () => wrapped("SELECT 2"),
    (err: unknown) =>
      err instanceof CxpAdapterDeniedError && err.reason === "payload_hash_mismatch"
  );
  assert.equal(calls, 0);
});

test("postgres adapter fails closed with signed receipt when resolveMandate throws", async () => {
  const fx = buildFixture();
  let calls = 0;
  const wrapped = wrapPostgresQuery(
    async () => {
      calls++;
      return { rows: [] };
    },
    {
      ...fx.options,
      resolveMandate: () => {
        throw new Error("resolver exploded");
      },
    }
  );
  await assert.rejects(
    () => wrapped("SELECT 1"),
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
