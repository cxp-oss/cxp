import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import test from "node:test";
import { generateKeyPair } from "../../sign/src/index.ts";
import { createFrameSigner, resolveWrapStore } from "../src/index.ts";

test("frame signer signs tools/call, passes lifecycle, and preserves existing mandate", async () => {
  const kp = generateKeyPair({
    alg: "hybrid-ecdsa-p256-mldsa65",
    kid: "ts_wrap_agent",
  });
  process.env.CXP_TEST_TS_WRAP_KEY = JSON.stringify({ privateKey: kp.privateKey });
  try {
    const signer = await createFrameSigner({ key: "env:CXP_TEST_TS_WRAP_KEY" });
    const init = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    assert.equal(signer.signLine(init), undefined);
    const call = JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "issue_refund", arguments: { amount_usd: 10 } },
    });
    const signed = signer.signLine(call);
    assert.ok(signed);
    const frame = JSON.parse(signed) as any;
    const mandate = frame.params._meta.cxp_mandate;
    assert.equal(mandate.body.executor_kid, "ts_wrap_agent");
    assert.ok(mandate.approvals[0].sigs["ml-dsa-65"]);
    assert.equal(signer.signLine(signed), undefined);
  } finally {
    delete process.env.CXP_TEST_TS_WRAP_KEY;
  }
});

test("frame signer and store resolution fail closed", async () => {
  await assert.rejects(() => createFrameSigner({ pq: "classical" }), /hybrid/);
  await assert.rejects(
    () => createFrameSigner({ key: "env:CXP_TEST_TS_MISSING_KEY" }),
    /not set/
  );
  await assert.rejects(() => resolveWrapStore("mysql://example.invalid/db"), /Unsupported/);
  await assert.rejects(() => resolveWrapStore("redis://127.0.0.1:1/0"), /unreachable/);
});

test("frame signer loads key file paths, enforces TTL, and supports cnsa20", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cxp-ts-wrap-"));
  try {
    const kp = generateKeyPair({
      alg: "hybrid-ecdsa-p384-mldsa87",
      kid: "ts_wrap_cnsa",
    });
    const keyPath = join(dir, "key.json");
    writeFileSync(keyPath, JSON.stringify({ privateKey: kp.privateKey }));
    const signer = await createFrameSigner({
      pq: "cnsa20",
      key: keyPath,
      ttlSeconds: 30,
    });
    const line = JSON.stringify({
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: { name: "lookup_order", arguments: { id: "1" } },
    });
    const signed = signer.signLine(line);
    assert.ok(signed);
    const mandate = JSON.parse(signed).params._meta.cxp_mandate;
    assert.equal(mandate.body.executor_kid, "ts_wrap_cnsa");
    assert.ok(mandate.approvals[0].sigs["ml-dsa-87"]);
    assert.equal(
      Date.parse(mandate.body.expires_at) - Date.parse(mandate.body.ts),
      30_000
    );
    await assert.rejects(
      () => createFrameSigner({ key: join(dir, "missing.json") }),
      /not found/
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cxp-proxy wrap signs over stdio end-to-end", () => {
  const bin = join(import.meta.dirname, "..", "bin", "cxp-proxy.js");
  const fake = [
    "let buf='';",
    "process.stdin.setEncoding('utf8');",
    "process.stdin.on('data', c => { buf += c; let i; while ((i = buf.indexOf('\\n')) >= 0) {",
    "  const line = buf.slice(0, i); buf = buf.slice(i + 1); if (!line.trim()) continue;",
    "  const obj = JSON.parse(line);",
    "  const out = obj.id === undefined ? { jsonrpc: '2.0', result: { received: obj } } : { jsonrpc: '2.0', id: obj.id, result: { received: obj } };",
    "  process.stdout.write(JSON.stringify(out) + '\\n');",
    "} });",
  ].join("\n");
  const frames = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "lookup_order", arguments: { order_id: "o1" } },
    },
    { jsonrpc: "2.0", method: "notifications/initialized" },
  ];
  const proc = spawnSync(
    process.execPath,
    [bin, "wrap", "--store", "memory", "--pq", "compliance", "--", process.execPath, "-e", fake],
    {
      cwd: fileURLToPath(new URL("../../..", import.meta.url)),
      input: frames.map((f) => JSON.stringify(f)).join("\n") + "\n",
      encoding: "utf8",
      timeout: 20000,
    }
  );
  assert.equal(proc.status, 0, proc.stderr);
  const outputs = proc.stdout.trim().split("\n").map((line) => JSON.parse(line));
  assert.equal(outputs.length, 3);
  assert.equal(outputs[0].result.received.params._meta, undefined);
  assert.ok(outputs[1].result.received.params._meta.cxp_mandate);
  assert.equal(outputs[2].result.received.params?._meta, undefined);
});
