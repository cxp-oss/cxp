/**
 * 15-line guard quickstart: a $5,000 refund and DROP TABLE are denied before
 * either handler runs, with signed receipts you can verify offline.
 *
 * Run from the repository root with Node 22:
 *   node examples/quickstart-ts/main.ts
 */
import { protectMcpServer } from "../../packages/adapters/src/index.ts";
import { verifyExecutionReceipt } from "../../packages/gate/src/index.ts";

const server = await protectMcpServer(
  {
    refund: (args) => ({ refunded: args.amount_usd }),
    run_sql: (args) => ({ rows: [{ ok: true, sql: args.sql }] }),
  },
  {
    store: "memory",
    pqMode: "compliance",
    budgetUsd: 50,
    tools: { refund: { maxAmountUsd: 50 }, run_sql: { allowSql: "read" } },
  }
);

const denied = await server.callTool("refund", { amount_usd: 5000, env: "default" });
const sqlDenied = await server.callTool("run_sql", { sql: "DROP TABLE users", env: "default" });
const allowed = await server.callTool("run_sql", { sql: "SELECT 1", env: "default" });

console.log("refund:", denied.decision, denied.reason, denied.receipt_sha256);
console.log("sql:", sqlDenied.decision, sqlDenied.reason);
console.log("select:", allowed.decision);
const gateKey = server.gate.gatePublicKey;
if (!gateKey) throw new Error("gate public key unavailable");
console.log("receipt valid:", verifyExecutionReceipt(denied.receipt!, gateKey).valid);
await server.close();
