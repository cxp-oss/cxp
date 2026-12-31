import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { generateKeyPair } from "../../sign/src/index.ts";
import {
  createDelegationGrant,
  publicKeyToPrincipalEntry,
  type CapabilityScope,
  type PrincipalDirectory,
} from "../../gate/src/index.ts";
import {
  buildMcpToolCallPayload,
  createAdapterGate,
} from "../../adapters/src/index.ts";

const BIN = join(import.meta.dirname, "..", "bin", "cxp-proxy.js");
const NODE = process.execPath;

function run(args: string[], cwd: string) {
  return spawnSync(NODE, [BIN, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 20000,
  });
}

test("cxp init, inspect, and sign golden path", () => {
  const dir = mkdtempSync(join(tmpdir(), "cxp-cli-"));
  try {
    const keyPath = join(dir, "key.json");
    const init = run(["init", "--pq", "compliance", "--kid", "cli_agent", "--out", keyPath], dir);
    assert.equal(init.status, 0, init.stderr);
    assert.equal(statSync(keyPath).mode & 0o777, 0o600);
    const initOut = JSON.parse(init.stdout) as any;
    assert.equal(initOut.kid, "cli_agent");
    assert.equal(initOut.alg, "hybrid-ecdsa-p256-mldsa65");
    const keyFile = JSON.parse(readFileSync(keyPath, "utf8")) as any;
    assert.equal(keyFile.privateKey.kid, "cli_agent");

    const inspect = run(["inspect", "--key", keyPath], dir);
    assert.equal(inspect.status, 0, inspect.stderr);
    const info = JSON.parse(inspect.stdout) as any;
    assert.equal(info.hybrid, true);
    assert.equal(info.principalClass, "machine");

    const sign = run(
      ["sign", "--key", keyPath, "--tool", "issue_refund", "--args", '{"amount_usd":10}', "--ttl-seconds", "45"],
      dir
    );
    assert.equal(sign.status, 0, sign.stderr);
    const signed = JSON.parse(sign.stdout) as any;
    const mandate = signed.params._meta.cxp_mandate;
    assert.equal(mandate.body.executor_kid, "cli_agent");
    assert.equal(
      Date.parse(mandate.body.expires_at) - Date.parse(mandate.body.ts),
      45_000
    );

    const defaultSign = run(
      ["sign", "--key", keyPath, "--tool", "issue_refund", "--args", '{"amount_usd":10}'],
      dir
    );
    assert.equal(defaultSign.status, 0, defaultSign.stderr);
    const defaultMandate = (JSON.parse(defaultSign.stdout) as any).params._meta.cxp_mandate;
    assert.equal(
      Date.parse(defaultMandate.body.expires_at) - Date.parse(defaultMandate.body.ts),
      60_000
    );

    const badArgs = run(
      ["sign", "--key", keyPath, "--tool", "issue_refund", "--args", "[1,2]"],
      dir
    );
    assert.equal(badArgs.status, 1);
    assert.match(badArgs.stderr, /--args JSON must be an object/);

    const version = run(["--version"], dir);
    assert.equal(version.status, 0, version.stderr);
    assert.match(version.stdout, /0\.5\.0/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cxp verify receipt delegates to @cxp-js/verify and inspect summarizes receipts", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cxp-cli-verify-"));
  try {
    const nowMs = Date.now();
    const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    const human = generateKeyPair({ alg: "ecdsa-p256", kid: "human_root" });
    const agent = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "cli_agent" });
    const gate = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "gate_verifier" });
    const scope: CapabilityScope = {
      allowed_tools: ["issue_refund"],
      allowed_envs: ["staging"],
      max_amount_usd: 500,
      max_window_spend_usd: 1000,
      max_calls_per_window: 5,
      window_seconds: 300,
      require_human_quorum: false,
    };
    const rootGrant = createDelegationGrant(human.privateKey, {
      subjectKid: agent.publicKey.kid,
      scope,
      notBefore: iso(nowMs - 60_000),
      expiresAt: iso(nowMs + 24 * 60 * 60 * 1000),
    });
    const epoch = {
      notBefore: iso(nowMs - 24 * 60 * 60 * 1000),
      notAfter: iso(nowMs + 365 * 24 * 60 * 60 * 1000),
    };
    const directory: PrincipalDirectory = {
      v: "1.0",
      issuer: "https://example.test",
      updated_at: iso(nowMs),
      keys: [
        publicKeyToPrincipalEntry(human.publicKey, "human", epoch),
        publicKeyToPrincipalEntry(agent.publicKey, "ai-agent", epoch),
        publicKeyToPrincipalEntry(gate.publicKey, "witness", epoch),
      ],
      circuit_breakers: [],
    };
    const ctx = createAdapterGate({
      agentPrivateKey: agent.privateKey,
      delegationChain: [rootGrant],
      directory,
      gatePrivateKey: gate.privateKey,
      defaultScope: scope,
    });
    const result = await ctx.evaluate(
      buildMcpToolCallPayload("issue_refund", { amount_usd: 10, env: "staging" })
    );
    assert.equal(result.decision, "ALLOW");

    const receiptPath = join(dir, "receipt.json");
    const principalsPath = join(dir, "principals.json");
    writeFileSync(receiptPath, JSON.stringify(result.receipt));
    writeFileSync(principalsPath, JSON.stringify(directory));

    const verify = run(
      ["verify", "receipt", "--receipt", receiptPath, "--principals", principalsPath, "--mode", "live"],
      dir
    );
    assert.equal(verify.status, 0, verify.stderr);
    assert.equal((JSON.parse(verify.stdout) as any).valid, true);

    const inspect = run(["inspect", "--receipt", receiptPath], dir);
    assert.equal(inspect.status, 0, inspect.stderr);
    const summary = JSON.parse(inspect.stdout) as any;
    assert.equal(summary.kind, "receipt");
    assert.equal(summary.decision, "ALLOW");
    assert.equal(summary.tool, "issue_refund");

    // Negative: tamper the decision and ensure the verifier rejects (exit 1).
    const tampered = JSON.parse(readFileSync(receiptPath, "utf8")) as any;
    tampered.body.reason = "tampered";
    const tamperedPath = join(dir, "tampered.json");
    writeFileSync(tamperedPath, JSON.stringify(tampered));
    const bad = run(
      ["verify", "receipt", "--receipt", tamperedPath, "--principals", principalsPath, "--mode", "live"],
      dir
    );
    assert.equal(bad.status, 1);

    const unknown = run(["verify", "bogus"], dir);
    assert.equal(unknown.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cxp diagnostics and CLI polish: pq help, inspect errors, denial hints", () => {
  const dir = mkdtempSync(join(tmpdir(), "cxp-cli-diagnostics-"));
  try {
    const help = run(["--help"], dir);
    assert.equal(help.status, 0, help.stderr);
    assert.match(help.stdout, /compliance\|cnsa20/);
    assert.match(help.stdout, /legal values: compliance or cnsa20/);

    const classical = run(["init", "--pq", "classical"], dir);
    assert.equal(classical.status, 1);
    assert.match(classical.stderr, /legal values: compliance, cnsa20/);

    const bogus = run(["init", "--pq", "bogus"], dir);
    assert.equal(bogus.status, 1);
    assert.match(bogus.stderr, /Unknown CXP wrap pq mode: bogus \(legal values: compliance, cnsa20\)/);

    const missing = run(["inspect", "--receipt", join(dir, "missing.json")], dir);
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /could not read receipt file/);
    assert.match(missing.stderr, /\(check the path\)/);

    const wrongShapePath = join(dir, "wrong-shape.json");
    writeFileSync(wrongShapePath, JSON.stringify({ not: "a receipt" }));
    const wrongShape = run(["inspect", "--receipt", wrongShapePath], dir);
    assert.equal(wrongShape.status, 1);
    assert.match(wrongShape.stderr, /different shape/);

    const denyPath = join(dir, "deny.json");
    writeFileSync(
      denyPath,
      JSON.stringify({
        body: {
          receipt_id: "rcpt_deny_1",
          decision: "DENY",
          reason: "amount_cap_exceeded",
          tool: "issue_refund",
          env: "staging",
          executor_kid: "agent_1",
          executor_type: "ai-agent",
          approver_kids: ["human_1"],
          mutation_sha256: "0".repeat(64),
          mandate_sha256: "0".repeat(64),
          gate_kid: "gate_1",
          ts: "2026-12-20T12:00:00Z",
        },
      })
    );
    const deny = run(["inspect", "--receipt", denyPath], dir);
    assert.equal(deny.status, 0, deny.stderr);
    assert.equal((JSON.parse(deny.stdout) as any).decision, "DENY");
    assert.match(deny.stderr, /denied: amount_cap_exceeded/);
    assert.match(deny.stderr, /→ .*max_amount_usd/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cxp wrap fails closed and never forwards a frame when signing throws", () => {
  const dir = mkdtempSync(join(tmpdir(), "cxp-cli-wrap-failclosed-"));
  try {
    const keyPath = join(dir, "bad-key.json");
    writeFileSync(
      keyPath,
      JSON.stringify({
        privateKey: {
          v: "1.0",
          kid: "bad_key",
          alg: "hybrid-ecdsa-p256-mldsa65",
          ecdsaP256: "not-base64",
          mlDsa65: "not-base64",
        },
      })
    );
    const fake = [
      "let buf='';",
      "process.stdin.setEncoding('utf8');",
      "process.stdin.on('data', c => { buf += c; let i; while ((i = buf.indexOf('\\n')) >= 0) {",
      "  const line = buf.slice(0, i); buf = buf.slice(i + 1); if (!line.trim()) continue;",
      "  const obj = JSON.parse(line);",
      "  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', received: obj }) + '\\n');",
      "} });",
    ].join("\n");
    const frame = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "issue_refund", arguments: { amount_usd: 10 } },
    });
    const proc = spawnSync(
      NODE,
      [
        BIN,
        "wrap",
        "--store",
        "memory",
        "--pq",
        "compliance",
        "--key",
        keyPath,
        "--",
        NODE,
        "-e",
        fake,
      ],
      {
        cwd: dir,
        input: `${frame}\n`,
        encoding: "utf8",
        timeout: 20000,
      }
    );
    assert.equal(proc.status, 0, proc.stderr);
    assert.match(proc.stderr, /failed to sign frame/);
    assert.equal(proc.stdout.trim(), "");
    assert.doesNotMatch(proc.stdout, /issue_refund/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
