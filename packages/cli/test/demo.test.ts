import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import test from "node:test";

const BIN = join(import.meta.dirname, "..", "bin", "cxp-proxy.js");
const NODE = process.execPath;

function run(args: string[], env: NodeJS.ProcessEnv = {}) {
  return spawnSync(NODE, [BIN, ...args], {
    encoding: "utf8",
    timeout: 60000,
    env: { ...process.env, ...env },
  });
}

test("cxp demo emits clean NDJSON allow/deny/verify transcript", () => {
  const res = run(["demo", "--fast", "--no-color", "--json"], { CXP_DEBUG: "" });
  assert.equal(res.status, 0, res.stderr);
  assert.doesNotMatch(res.stdout, /\[cxp\] ML-DSA/);
  assert.doesNotMatch(res.stderr, /\[cxp\] ML-DSA/);
  const records = res.stdout
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as any);
  assert.equal(records[0].type, "header");
  assert.equal(records[0].pq, "compliance");
  assert.equal(records[0].algorithm, "hybrid-ecdsa-p256-mldsa65");

  const calls = records.filter((r) => r.type === "call");
  assert.equal(calls.length, 3);
  const allowed = calls.find((c) => c.act === 1);
  assert.equal(allowed.tool, "run_sql");
  assert.equal(allowed.decision, "ALLOW");
  assert.equal(allowed.handler_executed, true);
  assert.ok(allowed.receipt_sha256);
  assert.ok(allowed.receipt);

  const denied = calls.filter((c) => c.act === 2);
  assert.equal(denied.length, 2);
  const refund = denied.find((c) => c.tool === "refund");
  assert.equal(refund.decision, "DENY");
  assert.equal(refund.reason, "amount_cap_exceeded");
  assert.equal(refund.handler_executed, false);
  const sql = denied.find((c) => c.tool === "run_sql");
  assert.equal(sql.decision, "DENY");
  assert.equal(sql.reason, "policy_predicate_failed:sql:not_regex");
  assert.equal(sql.handler_executed, false);

  const verifies = records.filter((r) => r.type === "verify");
  assert.equal(verifies.find((v) => v.label === "allow_receipt").valid, true);
  assert.equal(verifies.find((v) => v.label === "deny_receipt").valid, true);
  assert.equal(verifies.find((v) => v.label === "tampered_receipt").valid, false);

  const summary = records.find((r) => r.type === "summary");
  assert.equal(summary.ok, true);
  assert.equal(summary.verified, true);
  assert.equal(summary.tamper_rejected, true);
});

test("cxp demo human output works without banner and rejects invalid pq", () => {
  const res = run(["demo", "--fast", "--no-color"], { CXP_DEBUG: "" });
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stdout, /\[1\/3\] Legitimate agent call/);
  assert.match(res.stdout, /\[2\/3\] Prompt-injection attack/);
  assert.match(res.stdout, /\[3\/3\] Offline cryptographic verification/);
  assert.doesNotMatch(res.stdout + res.stderr, /\[cxp\] ML-DSA/);

  const bad = run(["demo", "--fast", "--no-color", "--pq", "classical"]);
  assert.notEqual(bad.status, 0);
  assert.match(bad.stderr, /Invalid --pq|legal values/);
});
