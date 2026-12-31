/**
 * Adversarial SQL scenarios blocked by CXP before reaching the database.
 * Run: node examples/postgres/security/attack.ts
 */
import {
  CxpAdapterDeniedError,
  buildPostgresPayload,
  generateKeyPair,
  wrapPostgresQuery,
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
  allowed_tools: ["postgres.query"],
  allowed_envs: ["default"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_pg_attack" });
const agent = generateKeyPair({ alg: machine, kid: "agent_pg_attack" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_pg_attack" });
const grant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory: PrincipalDirectory = {
  v: "1.0",
  issuer: "https://postgres.example.com",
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
  allowSql: "read" as const,
};

let upstreamCalls = 0;
const upstream = async (sql: string, params?: readonly unknown[]) => {
  upstreamCalls++;
  return { rows: [{ sql, params: params ?? [] }] };
};
const query = wrapPostgresQuery(upstream, options);

async function expectDenied(label: string, run: () => Promise<unknown>) {
  try {
    await run();
    throw new Error(`UNEXPECTED ALLOW: ${label}`);
  } catch (err) {
    if (!(err instanceof CxpAdapterDeniedError)) throw err;
    console.log(`blocked (${label}):`, err.reason);
  }
}

// 1. Prompt-injected destructive DDL.
await expectDenied("drop table", () => query("DROP TABLE users"));

// 2. Stacked statement smuggling a mutation past a SELECT prefix.
await expectDenied("stacked delete", () => query("SELECT 1; DELETE FROM users"));

// 3. Detached mandate replay: a previously authorized read cannot run twice.
const readCall = { sql: "SELECT 1", params: [] as readonly unknown[] };
const payload = buildPostgresPayload(readCall, {});
const mandate = createExecutionMandate(agent.privateKey, payload, {
  delegationChain: [grant],
  ttlSeconds: 60,
});
const replayable = wrapPostgresQuery(upstream, {
  ...options,
  resolveMandate: () => mandate,
});
await replayable(readCall.sql, readCall.params);
await expectDenied("mandate replay", () => replayable(readCall.sql, readCall.params));

console.log("upstream calls (only the single allowed read):", upstreamCalls);
