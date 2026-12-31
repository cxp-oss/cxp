import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { protectMcpServer, verifySubAgentHandoff } from "../src/index.ts";
import { verifyExecutionReceipt } from "../../gate/src/index.ts";
import { verifyTreeHead } from "../../merkle/src/index.ts";
import { hasNativeMlDsa65, hasNativeMlDsa87 } from "../../sign/src/index.ts";

test("guard denies $5000 refund against budgetUsd:50 and never invokes handler", async () => {
  let calls = 0;
  const server = await protectMcpServer(
    {
      refund: (args) => {
        calls++;
        return { refunded: args.amount_usd };
      },
      db: (args) => ({ rows: [] }),
    },
    {
      store: "memory",
      pqMode: "compliance",
      budgetUsd: 50,
      tools: { refund: { maxAmountUsd: 50 }, db: { allowSql: "read" } },
    }
  );
  const denied = await server.callTool("refund", { amount_usd: 5000 });
  assert.equal(denied.decision, "DENY");
  assert.equal(denied.isError, true);
  assert.equal(denied.reason, "amount_cap_exceeded");
  assert.equal(typeof denied.receipt_sha256, "string");
  assert.equal(calls, 0);
  const verified = verifyExecutionReceipt(denied.receipt!, server.gate.gatePublicKey!);
  assert.equal(verified.valid, true);

  const allowed = await server.callTool("refund", { amount_usd: 25 });
  assert.equal(allowed.decision, "ALLOW");
  assert.equal(allowed.isError, undefined);
  assert.equal(calls, 1);
  assert.deepEqual(allowed.content, [{ type: "text", text: JSON.stringify({ refunded: 25 }) }]);
});

test("guard allowSql read denies DROP TABLE and allows SELECT", async () => {
  let calls = 0;
  const server = await protectMcpServer(
    {
      db: (args) => {
        calls++;
        return { ok: true, sql: args.sql };
      },
    },
    {
      store: "memory",
      budgetUsd: 50,
      tools: { db: { allowSql: "read" } },
    }
  );
  const denied = await server.callTool("db", { sql: "DROP TABLE users" });
  assert.equal(denied.decision, "DENY");
  assert.match(denied.reason, /policy_predicate_failed:sql/);
  assert.equal(calls, 0);

  const allowed = await server.callTool("db", { sql: "SELECT * FROM users" });
  assert.equal(allowed.decision, "ALLOW");
  assert.equal(calls, 1);
});

test("guard allowSql write permits DML and denies DDL", async () => {
  const server = await protectMcpServer(
    { db: () => ({ ok: true }) },
    { store: "memory", tools: { db: { allowSql: "write" } } }
  );
  const update = await server.callTool("db", { sql: "UPDATE users SET name='a'" });
  assert.equal(update.decision, "ALLOW");
  const write = await server.callTool("db", { sql: "INSERT INTO logs VALUES (1)" });
  assert.equal(write.decision, "ALLOW");
  const ddl = await server.callTool("db", { sql: "DROP TABLE logs" });
  assert.equal(ddl.decision, "DENY");
});

test("guard roles predicate fails closed and enforces allowed roles", async () => {
  const server = await protectMcpServer(
    { admin: () => ({ ok: true }) },
    { store: "memory", tools: { admin: { roles: ["ops", "admin"] } } }
  );
  const missing = await server.callTool("admin", {});
  assert.equal(missing.decision, "DENY");
  const denied = await server.callTool("admin", { role: "viewer" });
  assert.equal(denied.decision, "DENY");
  const allowed = await server.callTool("admin", { role: "ops" });
  assert.equal(allowed.decision, "ALLOW");
});

test("guard store resolution fails closed for unreachable redis and invalid DSN", async () => {
  await assert.rejects(
    protectMcpServer({ t: () => 1 }, { store: "redis://127.0.0.1:1" }),
    /store unreachable/
  );
  await assert.rejects(
    protectMcpServer({ t: () => 1 }, { store: "bogus://x" as "memory" }),
    /Unsupported CXP guard store DSN/
  );
  await assert.rejects(
    protectMcpServer({ t: () => 1 }, { store: "memory", pqMode: "classical" }),
    /requires hybrid/
  );
});

test("guard requireMandate fails closed on unsigned calls", async () => {
  let calls = 0;
  const server = await protectMcpServer(
    {
      ping: () => {
        calls++;
        return { pong: true };
      },
    },
    { store: "memory", requireMandate: true }
  );
  const denied = await server.callTool("ping", {});
  assert.equal(denied.decision, "DENY");
  assert.equal(denied.reason, "missing_cxp_mandate");
  assert.equal(calls, 0);
});

test("guard supports cnsa20, unawaited callTool facade, and velocity spend caps", async () => {
  const server = protectMcpServer(
    { pay: (args) => ({ paid: args.amount_usd }) },
    {
      store: "memory",
      pqMode: "cnsa20",
      budgetUsd: 50,
      windowSeconds: 60,
      tools: { pay: { maxAmountUsd: 40 } },
    }
  );
  const first = await server.callTool("pay", { amount_usd: 30, env: "default" });
  assert.equal(first.decision, "ALLOW");
  const second = await server.callTool("pay", { amount_usd: 30, env: "default" });
  assert.equal(second.decision, "DENY");
  assert.equal(second.reason, "velocity_spend_cap_exceeded");
  const verified = verifyExecutionReceipt(second.receipt!, server.gate.gatePublicKey!);
  assert.equal(verified.valid, true);
  await server.close();
});

test("guard validates tool policy and scope configuration fail-closed", async () => {
  await assert.rejects(
    protectMcpServer({}, { store: "memory" }),
    /requires at least one tool handler/
  );
  await assert.rejects(
    protectMcpServer({ t: () => 1 }, { store: "memory", pqMode: "bogus" as "memory" }),
    /Unknown CXP guard pqMode/
  );
  await assert.rejects(
    protectMcpServer({ t: () => 1 }, { store: "memory", windowSeconds: 0 }),
    /windowSeconds must be a positive integer/
  );
  await assert.rejects(
    protectMcpServer(
      { t: () => 1 },
      { store: "memory", tools: { t: { allowSql: "bogus" as "read" } } }
    ),
    /Invalid CXP guard allowSql mode/
  );
  await assert.rejects(
    protectMcpServer(
      { t: () => 1 },
      { store: "memory", tools: { t: { roles: "admin" as unknown as string[] } } }
    ),
    /roles must be an array/
  );
  await assert.rejects(
    protectMcpServer({ t: () => 1 }, { store: "memory", budgetUsd: -1 }),
    /non-negative finite number/
  );
});

test("guard exports signed Merkle batches and narrows sub-agent scopes", async () => {
  const server = await protectMcpServer(
    {
      refund: (args) => ({ refunded: args.amount_usd }),
      run_sql: () => ({ ok: true }),
    },
    {
      store: "memory",
      budgetUsd: 50,
      tools: { refund: { maxAmountUsd: 25 }, run_sql: { allowSql: "read" } },
    }
  );
  await server.callTool("refund", { amount_usd: 10 });
  await server.callTool("refund", { amount_usd: 5000 });
  const batch = server.exportMerkleBatch({ ledgerId: "test-ledger" });
  assert.equal(batch.receiptCount, 2);
  assert.equal(batch.tree.treeSize, 2);
  assert.equal(verifyTreeHead(batch.sth, server.gate.gatePublicKey!).valid, true);
  assert.equal(typeof server.mlDsa65Backend, "string");

  const parentScope = server.gate.options.defaultScope!;
  const childScope = {
    ...parentScope,
    allowed_tools: ["refund"],
    max_amount_usd: 10,
    max_window_spend_usd: 10,
  };
  const handoff = server.attenuate("child-agent", childScope);
  assert.equal(handoff.childGrant.body.scope.allowed_tools.length, 1);
  assert.throws(() =>
    server.attenuate("child-agent", {
      ...childScope,
      max_amount_usd: 999,
      max_window_spend_usd: 999,
    })
  );
  const child = await server.childGate(childScope, { childKid: "child-gate" });
  const verified = verifySubAgentHandoff(
    server.gate.delegationChain,
    child.delegationChain,
    child.directory
  );
  assert.equal(verified.valid, true);
  await server.close();
});

function runGuardSubprocess(pqMode: "compliance" | "cnsa20", debug?: string) {
  const entry = new URL("../src/index.ts", import.meta.url).href;
  const script = `const { protectMcpServer } = await import(${JSON.stringify(entry)});
const server = await protectMcpServer({ ping: () => ({ ok: true }) }, { store: "memory", pqMode: ${JSON.stringify(pqMode)} });
await server.close();`;
  const env = { ...process.env };
  if (debug === undefined) delete env.CXP_DEBUG;
  else env.CXP_DEBUG = debug;
  return spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    env,
    encoding: "utf8",
  });
}

test("guard keeps default stderr silent and CXP_DEBUG=1 labels the active ML-DSA backend", () => {
  const silent = runGuardSubprocess("compliance");
  assert.equal(silent.status, 0, silent.stderr);
  assert.equal(silent.stderr, "");

  const debug65 = runGuardSubprocess("compliance", "1");
  assert.equal(debug65.status, 0, debug65.stderr);
  assert.match(debug65.stderr, /^\[cxp\] ML-DSA-65 backend: (native|pure-JS)\n$/);

  const debug87 = runGuardSubprocess("cnsa20", "1");
  assert.equal(debug87.status, 0, debug87.stderr);
  assert.match(debug87.stderr, /^\[cxp\] ML-DSA-87 backend: (native|pure-JS)\n$/);
});

test("guard requireNativePq fails closed unless the active ML-DSA backend is native", async () => {
  if (!hasNativeMlDsa65()) {
    await assert.rejects(
      protectMcpServer(
        { ping: () => ({ ok: true }) },
        { store: "memory", pqMode: "compliance", requireNativePq: true }
      ),
      /requireNativePq requires a native ML-DSA-65 binding/
    );
  } else {
    const server = await protectMcpServer(
      { ping: () => ({ ok: true }) },
      { store: "memory", pqMode: "compliance", requireNativePq: true }
    );
    assert.equal(server.mlDsa65Backend, "native");
    await server.close();
  }
  if (!hasNativeMlDsa87()) {
    await assert.rejects(
      protectMcpServer(
        { ping: () => ({ ok: true }) },
        { store: "memory", pqMode: "cnsa20", requireNativePq: true }
      ),
      /requireNativePq requires a native ML-DSA-87 binding/
    );
  } else {
    const server = await protectMcpServer(
      { ping: () => ({ ok: true }) },
      { store: "memory", pqMode: "cnsa20", requireNativePq: true }
    );
    assert.equal(typeof server.mlDsa65Backend, "string");
    await server.close();
  }
});
