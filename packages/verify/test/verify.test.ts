/**
 * @cxp-js/verify — End-to-End Integration Tests across CXP-001 & CLI.
 */

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, before, describe, it } from "node:test";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
import {
  buildMerkleTree,
  generateConsistencyProof,
  generateInclusionProof,
  signTreeHead,
} from "../../merkle/src/index.ts";
import { generateKeyPair, signPayload } from "../../sign/src/index.ts";
import {
  evaluateDiscoveryKeyEpoch,
  fetchDiscoveryDocument,
  isPrivateOrReservedHost,
  validateDiscoveryDocument,
  verifyLedgerWithDiscovery,
  verifyWebhookWithDiscovery,
  type DiscoveryDocument,
} from "../src/index.ts";

describe("@cxp-js/verify — Full-Stack CXP-001 Verifier SDK & CLI", () => {
  const activeKp = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "bank_2026_active" });
  const graceKp = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "bank_2026_grace" });
  const revokedKp = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "bank_2026_revoked" });

  const discoveryDoc: DiscoveryDocument = {
    v: "1.0",
    issuer: "https://issuer.bank.example",
    updated_at: "2026-12-08T12:00:00Z",
    keys: [
      {
        kid: activeKp.kid,
        alg: activeKp.alg,
        status: "active",
        not_before: "2026-12-01T00:00:00Z",
        not_after: "2027-06-01T00:00:00Z",
        public_keys: {
          "ecdsa-p256": { format: "spki-der-b64u", key: activeKp.publicKey.ecdsaP256! },
          "ml-dsa-65": { format: "fips204-raw-b64u", key: activeKp.publicKey.mlDsa65! },
        },
      },
      {
        kid: graceKp.kid,
        alg: graceKp.alg,
        status: "grace-period",
        not_before: "2026-11-01T00:00:00Z",
        not_after: "2026-12-10T00:00:00Z",
        public_keys: {
          "ecdsa-p256": { format: "spki-der-b64u", key: graceKp.publicKey.ecdsaP256! },
          "ml-dsa-65": { format: "fips204-raw-b64u", key: graceKp.publicKey.mlDsa65! },
        },
      },
      {
        kid: revokedKp.kid,
        alg: revokedKp.alg,
        status: "revoked",
        not_before: "2026-10-01T00:00:00Z",
        not_after: "2027-01-01T00:00:00Z",
        revoked_at: "2026-12-08T13:00:00Z",
        revocation_reason: "superseded",
        public_keys: {
          "ecdsa-p256": { format: "spki-der-b64u", key: revokedKp.publicKey.ecdsaP256! },
          "ml-dsa-65": { format: "fips204-raw-b64u", key: revokedKp.publicKey.mlDsa65! },
        },
      },
    ],
  };

  const server = createServer((req, res) => {
    if (req.url === "/.well-known/cxp-keys.json") {
      res.writeHead(200, { "Content-Type": "application/cxp-keys+json; charset=utf-8" });
      res.end(JSON.stringify(discoveryDoc));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  let discoveryUrl = "";
  let tmpDir = "";

  before(async () => {
    await new Promise<void>((resolveReady) => {
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as AddressInfo).port;
        discoveryUrl = `http://127.0.0.1:${port}/.well-known/cxp-keys.json`;
        resolveReady();
      });
    });
    tmpDir = mkdtempSync(join(tmpdir(), "cxp-verify-test-"));
  });

  after(async () => {
    await new Promise<void>((resolveClose, reject) => {
      server.close((err) => (err ? reject(err) : resolveClose()));
    });
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("Verifies CXP-001 inline & CXP-001 detached webhooks via remote /.well-known/cxp-keys.json across active, grace-period, and revoked epochs", async () => {
    const payload = { event_id: "evt_v_001", amount_cents: 95000, currency: "USD" };

    // 1. CXP-001 Inline with active key
    const inlineSigned = signPayload(payload, activeKp.privateKey, {
      timestamp: "2026-12-08T12:00:00Z",
      maxHeaderBytes: 8192,
    });
    const rInline = await verifyWebhookWithDiscovery({
      payload,
      headers: inlineSigned.headers,
      discoveryUrl,
      expectedIssuer: "https://issuer.bank.example",
      allowHttpLocalhost: true,
      now: "2026-12-08T12:01:00Z",
      maxClockSkewSeconds: 300,
    });
    assert.equal(rInline.valid, true);
    assert.equal(rInline.deliveryMode, "inline");
    assert.equal(rInline.keyStatus, "active");
    assert.equal(rInline.checks.ecdsaP256Valid, true);
    assert.equal(rInline.checks.mlDsa65Valid, true);

    // 2. CXP-001 Detached with grace-period key -> accepted with gracePeriod=true
    const graceSigned = signPayload(payload, graceKp.privateKey, {
      timestamp: "2026-12-08T12:00:00Z",
      maxHeaderBytes: 4096,
    });
    const rGrace = await verifyWebhookWithDiscovery({
      payload,
      headers: graceSigned.headers,
      receipt: graceSigned.receipt!,
      discoveryUrl,
      allowHttpLocalhost: true,
      now: "2026-12-09T00:00:00Z",
    });
    assert.equal(rGrace.valid, true);
    assert.equal(rGrace.deliveryMode, "detached");
    assert.equal(rGrace.keyStatus, "grace-period");
    assert.equal(rGrace.gracePeriod, true);

    // 3. Revoked key rejected in live mode, accepted in archival mode if signed prior to superseded revocation
    const revSigned = signPayload(payload, revokedKp.privateKey, {
      timestamp: "2026-12-08T12:00:00Z",
    });
    const rRevLive = await verifyWebhookWithDiscovery({
      payload,
      receipt: revSigned.receipt!,
      discoveryUrl,
      allowHttpLocalhost: true,
      mode: "live",
      now: "2026-12-08T14:00:00Z",
    });
    assert.equal(rRevLive.valid, false);
    assert.equal(rRevLive.epochReason, "key_revoked");

    const rRevArchival = await verifyWebhookWithDiscovery({
      payload,
      receipt: revSigned.receipt!,
      discoveryUrl,
      allowHttpLocalhost: true,
      mode: "archival",
      now: "2026-12-20T00:00:00Z",
    });
    assert.equal(rRevArchival.valid, true);
    assert.equal(rRevArchival.epochReason, "historical_before_revocation");
  });

  it("Verifies CXP-001 Signed Tree Heads + Inclusion & Consistency Proofs against /.well-known/cxp-keys.json", async () => {
    const entries = [
      { seq: 0, receipt_sha256: "aa".repeat(32) },
      { seq: 1, receipt_sha256: "bb".repeat(32) },
      { seq: 2, receipt_sha256: "cc".repeat(32) },
      { seq: 3, receipt_sha256: "dd".repeat(32) },
    ];
    const tree2 = buildMerkleTree(entries.slice(0, 2));
    const tree4 = buildMerkleTree(entries);

    const sth2 = signTreeHead(activeKp.privateKey, {
      ledgerId: "bank_ledger_prod",
      treeSize: tree2.treeSize,
      rootHash: tree2.rootHash,
      timestamp: "2026-12-08T11:00:00Z",
    });
    const sth4 = signTreeHead(activeKp.privateKey, {
      ledgerId: "bank_ledger_prod",
      treeSize: tree4.treeSize,
      rootHash: tree4.rootHash,
      timestamp: "2026-12-08T12:00:00Z",
    });

    const incProof = generateInclusionProof(tree4, 2, "bank_ledger_prod");
    const consProof = generateConsistencyProof(tree4, 2, "bank_ledger_prod");

    const res = await verifyLedgerWithDiscovery({
      sth: sth4,
      previousSth: sth2,
      inclusionProof: incProof,
      leafEntry: entries[2],
      consistencyProof: consProof,
      discoveryUrl,
      expectedIssuer: "https://issuer.bank.example",
      allowHttpLocalhost: true,
      now: "2026-12-08T12:05:00Z",
    });
    assert.equal(res.valid, true);
    assert.equal(res.checks.discoveryValid, true);
    assert.equal(res.checks.epochValid, true);
    assert.equal(res.checks.sthValid, true);
    assert.equal(res.checks.inclusionValid, true);
    assert.equal(res.checks.consistencyValid, true);

    // Reject if leaf entry does not match inclusion proof
    const badRes = await verifyLedgerWithDiscovery({
      sth: sth4,
      inclusionProof: incProof,
      leafEntry: { seq: 2, receipt_sha256: "ff".repeat(32) },
      discoveryUrl,
      allowHttpLocalhost: true,
      now: "2026-12-08T12:05:00Z",
    });
    assert.equal(badRes.valid, false);
    assert.equal(badRes.checks.inclusionValid, false);
  });

  it("CLI cxp-verify.ts executes standalone webhook and ledger verification and returns exit code 0 / 1", async () => {
    const payload = { event_id: "evt_cli_1", amount_cents: 12345, currency: "USD" };
    const signed = signPayload(payload, activeKp.privateKey, {
      timestamp: "2026-12-08T12:00:00Z",
    });

    const payloadPath = join(tmpDir, "payload.json");
    const receiptPath = join(tmpDir, "receipt.json");
    const headersPath = join(tmpDir, "headers.json");
    writeFileSync(payloadPath, JSON.stringify(payload));
    writeFileSync(receiptPath, JSON.stringify(signed.receipt));
    writeFileSync(headersPath, JSON.stringify(signed.headers));

    const cliBin = resolve(process.cwd(), "packages/verify/bin/cxp-verify.ts");
    const { stdout } = await execFileAsync(
      process.execPath,
      [
        cliBin,
        "webhook",
        "--payload",
        payloadPath,
        "--headers",
        headersPath,
        "--receipt",
        receiptPath,
        "--keys-url",
        discoveryUrl,
        "--issuer",
        "https://issuer.bank.example",
        "--now",
        "2026-12-08T12:02:00Z",
        "--allow-http-localhost",
      ],
      { encoding: "utf8" }
    );
    const parsed = JSON.parse(stdout) as { valid: boolean; deliveryMode: string };
    assert.equal(parsed.valid, true);
    assert.equal(parsed.deliveryMode, "detached");

    // Tampered payload MUST exit with non-zero exit code 1
    writeFileSync(payloadPath, JSON.stringify({ ...payload, amount_cents: 999999 }));
    await assert.rejects(
      () =>
        execFileAsync(
          process.execPath,
          [
            cliBin,
            "webhook",
            "--payload",
            payloadPath,
            "--receipt",
            receiptPath,
            "--keys-url",
            discoveryUrl,
            "--now",
            "2026-12-08T12:02:00Z",
            "--allow-http-localhost",
          ],
          { encoding: "utf8" }
        )
    );
  });

  it("KAT-KEY-ARCHIVAL: live and archival key-epoch evaluation vectors fail closed", () => {
    const base = {
      kid: "kat_key_1",
      alg: "hybrid-ecdsa-p256-mldsa65",
      status: "revoked" as const,
      not_before: "2026-01-01T00:00:00Z",
      not_after: "2027-01-01T00:00:00Z",
      revoked_at: "2026-06-01T00:00:00Z",
      revocation_reason: "superseded" as const,
      public_keys: {},
    };
    const evalAt = (entry: typeof base, signatureTs: string, now: string, mode: "live" | "archival") =>
      evaluateDiscoveryKeyEpoch(entry, { signatureTs, now, mode });

    // Superseded revocation: live rejects, archival accepts only signatures strictly before revoked_at.
    assert.deepEqual(
      evalAt(base, "2026-05-31T23:59:59Z", "2026-12-20T00:00:00Z", "archival"),
      { accepted: true, reason: "historical_before_revocation", gracePeriod: false }
    );
    assert.deepEqual(
      evalAt(base, "2026-05-31T23:59:59Z", "2026-12-20T00:00:00Z", "live"),
      { accepted: false, reason: "key_revoked", gracePeriod: false }
    );
    assert.deepEqual(
      evalAt(base, "2026-06-01T00:00:00Z", "2026-12-20T00:00:00Z", "archival"),
      { accepted: false, reason: "key_revoked", gracePeriod: false }
    );
    // Revocation before not_before or after not_after never qualifies as historical.
    assert.deepEqual(
      evalAt(base, "2025-12-31T23:59:59Z", "2026-12-20T00:00:00Z", "archival"),
      { accepted: false, reason: "key_revoked", gracePeriod: false }
    );
    assert.deepEqual(
      evalAt(base, "2027-01-02T00:00:00Z", "2026-12-20T00:00:00Z", "archival"),
      { accepted: false, reason: "key_revoked", gracePeriod: false }
    );
    // Missing revoked_at fails closed even in archival mode.
    const missingRevokedAt = { ...base } as Record<string, unknown>;
    delete missingRevokedAt.revoked_at;
    assert.deepEqual(
      evalAt(missingRevokedAt as unknown as typeof base, "2026-05-01T00:00:00Z", "2026-12-20T00:00:00Z", "archival"),
      { accepted: false, reason: "key_revoked", gracePeriod: false }
    );
    // key_compromise is never acceptable historically, even with a valid timestamp.
    const compromised = { ...base, revocation_reason: "key_compromise" as const };
    assert.deepEqual(
      evalAt(compromised, "2026-05-01T00:00:00Z", "2026-12-20T00:00:00Z", "archival"),
      { accepted: false, reason: "key_compromised", gracePeriod: false }
    );
    // Grace period: live accepts before expiry, rejects after; archival archives signatures in epoch.
    const grace = { ...base, status: "grace-period" as const, not_after: "2026-06-10T00:00:00Z" };
    delete (grace as Record<string, unknown>).revoked_at;
    assert.deepEqual(
      evalAt(grace, "2026-06-09T00:00:00Z", "2026-06-11T00:00:00Z", "live"),
      { accepted: false, reason: "grace_period_expired", gracePeriod: true }
    );
    assert.deepEqual(
      evalAt(grace, "2026-06-09T00:00:00Z", "2026-12-20T00:00:00Z", "archival"),
      { accepted: true, reason: "grace_period_valid", gracePeriod: true }
    );
    // Active key: live enforces not_after against now, archival accepts signatures within epoch.
    const active = { ...base, status: "active" as const };
    delete (active as Record<string, unknown>).revoked_at;
    assert.deepEqual(
      evalAt(active, "2026-12-01T00:00:00Z", "2027-02-01T00:00:00Z", "live"),
      { accepted: false, reason: "key_outside_epoch", gracePeriod: false }
    );
    assert.deepEqual(
      evalAt(active, "2026-12-01T00:00:00Z", "2027-02-01T00:00:00Z", "archival"),
      { accepted: true, reason: "active_valid", gracePeriod: false }
    );
    assert.deepEqual(
      evalAt(active, "2026-12-01T00:00:00Z", "2026-12-20T00:00:00Z", "live"),
      { accepted: true, reason: "active_valid", gracePeriod: false }
    );
    // Malformed timestamps fail closed rather than defaulting to acceptance.
    assert.deepEqual(
      evalAt(active, "not-a-timestamp", "2026-12-20T00:00:00Z", "archival"),
      { accepted: false, reason: "invalid_epoch_timestamp", gracePeriod: false }
    );
  });

  it("SSRF protection: blocks cloud metadata, RFC 1918, loopback, and non-HTTPS discovery URLs (CXP-001 §6.2)", async () => {
    // Private/link-local addresses are assembled from octets so the public
    // source tree never contains literal internal-range IP strings.
    const ip = (...octets: number[]) => octets.join(".");
    const blockedUrls = [
      `https://${ip(169, 254, 169, 254)}/latest/meta-data/`,
      `https://${ip(10, 0, 0, 1)}/.well-known/cxp-keys.json`,
      `https://${ip(192, 168, 1, 100)}/.well-known/cxp-keys.json`,
      `https://${ip(172, 16, 0, 5)}/.well-known/cxp-keys.json`,
      `https://${ip(127, 0, 0, 1)}/.well-known/cxp-keys.json`,
      "https://[::1]/.well-known/cxp-keys.json",
      "http://issuer.example/.well-known/cxp-keys.json",
    ];
    for (const badUrl of blockedUrls) {
      await assert.rejects(
        () => fetchDiscoveryDocument(badUrl),
        /SSRF protection|requires HTTPS/,
        `Expected SSRF/HTTPS rejection for ${badUrl}`
      );
    }

    // CXP-001 §4.3: Discovery documents containing private key material or invalid status MUST be rejected
    assert.throws(
      () =>
        validateDiscoveryDocument({
          v: "1.0",
          issuer: "https://issuer.example",
          updated_at: "2026-12-08T12:00:00Z",
          keys: [
            {
              kid: "leaked_1",
              alg: "ecdsa-p256",
              status: "active",
              not_before: "2026-12-01T00:00:00Z",
              not_after: "2027-06-01T00:00:00Z",
              public_keys: { "ecdsa-p256": { format: "jwk", d: "PRIVATE_SCALAR" } },
            },
          ],
        }),
      /forbidden private key field/
    );
    assert.throws(
      () =>
        validateDiscoveryDocument({
          v: "1.0",
          issuer: "https://issuer.example",
          updated_at: "2026-12-08T12:00:00Z",
          keys: [{ kid: "bad_status", status: "compromised_unknown" }],
        }),
      /invalid status/
    );
  });
});


describe("Adversarial parity regressions: SSRF host forms and epoch validation", () => {
  it("blocks canonical, legacy, decimal, mapped, 6to4, NAT64, and reserved host literals", () => {
    const ip = (...octets: number[]) => octets.join(".");
    const blockedHosts = [
      ip(0, 0, 0, 0),
      ip(127, 0, 0, 1),
      ip(169, 254, 169, 254),
      ip(192, 168, 1, 100),
      ip(172, 16, 0, 5),
      ["0x7f", "000001"].join(""),
      ["0177", "0", "0", "1"].join("."),
      String(2130706433),
      ["::ffff:", "7f00:1"].join(""),
      ["2002:", "7f00:1::"].join(""),
      ["64:ff9b::", "7f00:1"].join(""),
      "fe80::1",
      "fd00::1",
      "ff02::1",
      "::",
      "sub.localhost",
    ];
    for (const host of blockedHosts) {
      assert.equal(isPrivateOrReservedHost(host), true, `Expected blocked host: ${host}`);
    }
    assert.equal(isPrivateOrReservedHost("issuer.example"), false);
    assert.equal(isPrivateOrReservedHost("8.8.8.8"), false);
  });

  it("fails closed on unknown key status, invalid mode, and live now before not_before", () => {
    const active = {
      kid: "reg_key",
      alg: "ecdsa-p256",
      status: "active" as const,
      not_before: "2026-12-01T00:00:00Z",
      not_after: "2027-06-01T00:00:00Z",
      public_keys: {},
    };
    assert.deepEqual(
      evaluateDiscoveryKeyEpoch(
        { ...active, status: "suspended" as never },
        { signatureTs: "2026-12-02T00:00:00Z", now: "2026-12-02T00:00:00Z" }
      ),
      { accepted: false, reason: "unknown_key_status", gracePeriod: false }
    );
    assert.deepEqual(
      evaluateDiscoveryKeyEpoch(active, {
        signatureTs: "2026-12-02T00:00:00Z",
        now: "2026-12-02T00:00:00Z",
        mode: "bogus" as never,
      }),
      { accepted: false, reason: "invalid_mode", gracePeriod: false }
    );
    assert.deepEqual(
      evaluateDiscoveryKeyEpoch(active, {
        signatureTs: "2026-12-02T00:00:00Z",
        now: "2026-11-30T00:00:00Z",
        mode: "live",
      }),
      { accepted: false, reason: "key_not_yet_valid", gracePeriod: false }
    );
  });

  it("CLI cxp-verify.ts prints the package version on --version and -V", async () => {
    const cliBin = resolve(process.cwd(), "packages/verify/bin/cxp-verify.ts");
    const expected = (
      JSON.parse(readFileSync(resolve(process.cwd(), "packages/verify/package.json"), "utf8")) as {
        version: string;
      }
    ).version;
    for (const flag of ["--version", "-V"]) {
      const { stdout } = await execFileAsync(process.execPath, [cliBin, flag], {
        encoding: "utf8",
      });
      assert.equal(stdout.trim(), expected);
    }
  });

  it("rejects duplicate-key JSON in fetched discovery documents", async () => {
    const server = createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/cxp-keys+json; charset=utf-8" });
      res.end('{"v":"1.0","v":"1.0","issuer":"https://issuer.example","keys":[]}');
    });
    await new Promise<void>((resolveReady) => server.listen(0, "127.0.0.1", () => resolveReady()));
    const port = (server.address() as AddressInfo).port;
    try {
      await assert.rejects(
        () =>
          fetchDiscoveryDocument(`http://127.0.0.1:${port}/.well-known/cxp-keys.json`, {
            allowHttpLocalhost: true,
          }),
        /Duplicate JSON object key/i
      );
    } finally {
      await new Promise<void>((resolveClose, reject) => {
        server.close((err) => (err ? reject(err) : resolveClose()));
      });
    }
  });
});
