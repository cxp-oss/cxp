/**
 * Minimal runnable PostgreSQL / SQL execution-sink enforcement example.
 * Run: node examples/postgres/main.ts
 */
import {
  CxpAdapterDeniedError,
  generateKeyPair,
  wrapPostgresQuery,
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
  allowed_tools: ["postgres.query"],
  allowed_envs: ["default"],
  max_amount_usd: 0,
  max_window_spend_usd: 0,
  max_calls_per_window: 5,
  window_seconds: 300,
  require_human_quorum: false,
};
const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_pg_demo" });
const agent = generateKeyPair({ alg: machine, kid: "agent_pg_demo" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_pg_demo" });
const rootGrant = createDelegationGrant(human.privateKey, {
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

// Wrap the `query(sql, params)` function used by your SQL driver.
const query = wrapPostgresQuery(
  async (sql: string, params?: readonly unknown[]) => ({
    rows: [{ id: 1, sql, params: params ?? [] }],
  }),
  {
    agentPrivateKey: agent.privateKey,
    delegationChain: [rootGrant],
    directory,
    gatePrivateKey: gateKey.privateKey,
    defaultScope: scope,
    allowSql: "read",
  }
);

const allowed = await query("SELECT id FROM users WHERE id = $1", [1]);
console.log("allowed:", JSON.stringify(allowed));

try {
  await query("INSERT INTO users (email) VALUES ($1)", ["agent@example.com"]);
} catch (err) {
  if (!(err instanceof CxpAdapterDeniedError)) throw err;
  console.log(
    "denied:",
    err.reason,
    "receipt valid:",
    verifyExecutionReceipt(err.receipt!, gateKey.publicKey).valid
  );
}
