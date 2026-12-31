#!/usr/bin/env node
/**
 * Reproducible CXP yardstick sink: measures the properties the docs compare
 * against adjacent layers (wire budget, decision latency, receipt verification).
 *
 * Zero third-party dependencies. Run with Node 22:
 *   node scripts/bench/yardstick.mjs
 *
 * Emits a JSON snapshot. Pass --md for a Markdown table.
 */
import {
  buildCompactMandateHeaders,
  createDelegationGrant,
  createExecutionMandate,
  evaluateGate,
  generateKeyPair,
  publicKeyToPrincipalEntry,
  verifyExecutionReceipt,
} from "../../packages/gate/src/index.ts";

const iterations = Number(process.env.CXP_BENCH_ITERATIONS ?? "50");
const machine = "hybrid-ecdsa-p256-mldsa65";
const scope = {
  allowed_tools: ["issue_refund", "lookup_order"],
  allowed_envs: ["staging"],
  max_amount_usd: 500,
  max_window_spend_usd: 100000,
  max_calls_per_window: 100000,
  window_seconds: 300,
  require_human_quorum: false,
};

const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_bench" });
const agent = generateKeyPair({ alg: machine, kid: "agent_bench" });
const gateKey = generateKeyPair({ alg: machine, kid: "gate_bench" });
const rootGrant = createDelegationGrant(human.privateKey, {
  subjectKid: agent.publicKey.kid,
  scope,
});
const directory = {
  v: "1.0",
  issuer: "https://cxp.dev",
  updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  keys: [
    publicKeyToPrincipalEntry(human.publicKey, "human"),
    publicKeyToPrincipalEntry(agent.publicKey, "ai-agent"),
    publicKeyToPrincipalEntry(gateKey.publicKey, "witness"),
  ],
  circuit_breakers: [],
};

function payload(amount) {
  return {
    jsonrpc: "2.0",
    id: "bench_1",
    method: "tools/call",
    params: {
      name: "issue_refund",
      arguments: { order_id: "ord_bench", amount_usd: amount, env: "staging" },
    },
  };
}

function percentile(sorted, p) {
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function nsToMs(ns) {
  return Number((Number(ns) / 1e6).toFixed(3));
}

// Warm up JIT and native crypto paths before measuring.
for (let i = 0; i < 5; i++) {
  const p = payload(10);
  const m = createExecutionMandate(agent.privateKey, p, { delegationChain: [rootGrant] });
  evaluateGate({
    payload: p,
    mandate: m,
    directory,
    gatePrivateKey: gateKey.privateKey,
    mode: "enforce",
  });
}

const allowSamples = [];
let lastReceipt;
let lastMandate;
for (let i = 0; i < iterations; i++) {
  const p = payload(10 + (i % 10));
  const start = process.hrtime.bigint();
  const mandate = createExecutionMandate(agent.privateKey, p, { delegationChain: [rootGrant] });
  const result = evaluateGate({
    payload: p,
    mandate,
    directory,
    gatePrivateKey: gateKey.privateKey,
    mode: "enforce",
  });
  const elapsed = process.hrtime.bigint() - start;
  if (result.decision !== "ALLOW" || !result.receipt) {
    throw new Error(`benchmark allow path failed: ${result.decision}/${result.reason}`);
  }
  allowSamples.push(Number(elapsed));
  lastReceipt = result.receipt;
  lastMandate = mandate;
}

const denySamples = [];
for (let i = 0; i < iterations; i++) {
  const p = payload(9000);
  const start = process.hrtime.bigint();
  const mandate = createExecutionMandate(agent.privateKey, p, { delegationChain: [rootGrant] });
  const result = evaluateGate({
    payload: p,
    mandate,
    directory,
    gatePrivateKey: gateKey.privateKey,
    mode: "enforce",
  });
  const elapsed = process.hrtime.bigint() - start;
  if (result.decision !== "DENY" || result.reason !== "amount_cap_exceeded") {
    throw new Error(`benchmark deny path failed: ${result.decision}/${result.reason}`);
  }
  denySamples.push(Number(elapsed));
}

const verifySamples = [];
for (let i = 0; i < iterations; i++) {
  const start = process.hrtime.bigint();
  const verified = verifyExecutionReceipt(lastReceipt, gateKey.publicKey);
  const elapsed = process.hrtime.bigint() - start;
  if (!verified.valid) throw new Error("benchmark receipt verification failed");
  verifySamples.push(Number(elapsed));
}

allowSamples.sort((a, b) => a - b);
denySamples.sort((a, b) => a - b);
verifySamples.sort((a, b) => a - b);

const headerBytes = buildCompactMandateHeaders(lastMandate).headerBytes;
const receiptBytes = Buffer.byteLength(JSON.stringify(lastReceipt), "utf8");
const allowP50 = nsToMs(percentile(allowSamples, 50));
const allowP95 = nsToMs(percentile(allowSamples, 95));
const denyP50 = nsToMs(percentile(denySamples, 50));
const verifyP50us = Number((nsToMs(percentile(verifySamples, 50)) * 1000).toFixed(1));

const snapshot = {
  v: "1.0",
  generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  node: process.version,
  iterations,
  algorithms: {
    human: human.privateKey.alg,
    agent: agent.privateKey.alg,
    gate: gateKey.privateKey.alg,
  },
  wire: {
    compact_header_budget_bytes: 181,
    measured_compact_header_bytes: headerBytes,
    receipt_bytes: receiptBytes,
  },
  latency_ms: {
    allow_end_to_end_p50: allowP50,
    allow_end_to_end_p95: allowP95,
    deny_end_to_end_p50: denyP50,
  },
  receipt_verify_us_p50: verifyP50us,
  allow_ops_per_sec: Number((1000 / allowP50).toFixed(1)),
};

if (process.argv.includes("--md")) {
  console.log(`| Metric | Measured |`);
  console.log(`| --- | --- |`);
  console.log(`| Compact mandate headers | ${headerBytes} B (limit 181 B) |`);
  console.log(`| Signed hybrid receipt | ${receiptBytes} B |`);
  console.log(`| ALLOW end-to-end (mandate + gate + receipt) | ${allowP50} ms p50 / ${allowP95} ms p95 |`);
  console.log(`| DENY end-to-end | ${denyP50} ms p50 |`);
  console.log(`| Offline receipt verification | ${verifyP50us} µs p50 |`);
  console.log(`| ALLOW throughput (single core) | ${snapshot.allow_ops_per_sec} ops/s |`);
} else {
  console.log(JSON.stringify(snapshot, null, 2));
}
