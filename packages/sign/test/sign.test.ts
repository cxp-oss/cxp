/**
 * @cxp-js/sign — Reference SDK Unit Tests & Known Answer Test (KAT) Suite
 *
 * Verifies:
 *  - NIST FIPS 204 ML-DSA-65 deterministic KeyGen / Sign / Verify KAT vectors & SPKI DER encoding
 *  - CXP-001 Algorithm-Agile Dual-Signed Webhook Headers (`X-CXP-Sig`, `X-CXP-Key-Id`, `X-CXP-Alg`)
 *  - CXP-001 Compact Detached JSON Receipt Envelope & 4KB–8KB HTTP Header-Bloat Mitigation
 *  - RFC 8785 canonicalization invariance & parity with @cxp-js/canonicalize
 *  - Adversarial security invariants (strict hybrid AND semantics, downgrade/replay/mode confusion)
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { canonicalize as pkgCanonicalize } from "../../canonicalize/src/index.ts";
import {
  CXP_DEFAULT_ALG,
  CXP_PQ_COMPLIANCE_ALG,
  CXP_VERSION,
  DEFAULT_MAX_HEADER_BYTES,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SECRET_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SECRET_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  computePayloadHash,
  computeSigningInput,
  decodeMlDsa65Spki,
  decodeMlDsa87Spki,
  encodeMlDsa65Spki,
  encodeMlDsa87Spki,
  generateKeyPair,
  measureHeadersBytes,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
  mlDsa87KeyGen,
  mlDsa87Sign,
  mlDsa87Verify,
  parseCxpSigHeader,
  sdkInfo,
  signCanonicalObject,
  signPayload,
  verifyCanonicalObject,
  verifyPayload,
  type CxpDetachedReceipt,
} from "../src/index.ts";

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function flipLastBase64UrlChar(b64u: string): string {
  const bytes = Buffer.from(b64u, "base64url");
  bytes[bytes.length - 1] = (bytes[bytes.length - 1]! ^ 0x01) & 0xff;
  return bytes.toString("base64url");
}

const SAMPLE_FINANCIAL_PAYLOAD = {
  event_id: "evt_01J9X8Z2Q4W6E8R0T2Y4U6I8O0",
  type: "ach.settlement.completed",
  amount_cents: 250000,
  currency: "USD",
  accounts: {
    destination: "acct_dest_9921",
    source: "acct_src_1044",
  },
  metadata: {
    retry: false,
    note: "Payroll batch #42",
  },
};

const DETERMINISTIC_SEED = Uint8Array.from(
  { length: 32 },
  (_, i) => i
);
const ZERO_RND = new Uint8Array(32);

describe("@cxp-js/sign — CXP/1.0 Hybrid Dual-Signing & Header-Bloat Mitigation", () => {
  it("KAT-PQ-01: NIST FIPS 204 ML-DSA-65 deterministic KeyGen, Sign, Verify & SPKI DER round-trip", () => {
    const kp = mlDsa65KeyGen(DETERMINISTIC_SEED);
    assert.equal(kp.publicKey.length, ML_DSA_65_PUBLIC_KEY_BYTES);
    assert.equal(kp.secretKey.length, ML_DSA_65_SECRET_KEY_BYTES);

    // Pinned deterministic NIST FIPS 204 KeyGen KAT digests for seed 000102...1f
    assert.equal(
      sha256Hex(kp.publicKey),
      "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"
    );
    assert.equal(
      sha256Hex(kp.secretKey),
      "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063"
    );
    assert.equal(
      Buffer.from(kp.publicKey.subarray(0, 16)).toString("hex"),
      "48683d91978e31eb3dddb8b0473482d2"
    );

    // SPKI DER (OID 2.16.840.1.101.3.4.3.18) wrap/unwrap round-trip
    const spki = encodeMlDsa65Spki(kp.publicKey);
    assert.equal(spki.length, 1974);
    const decoded = decodeMlDsa65Spki(spki);
    assert.deepEqual(decoded, kp.publicKey);

    // Deterministic signing with CXP-1.0 context and verification
    const ctx = new TextEncoder().encode("CXP-1.0");
    const msg = new TextEncoder().encode(
      'CXP/1.0\n{"alg":"hybrid-ecdsa-p256-mldsa65","kid":"cxp_kat_2026_01","mode":"detached","nonce":"cxp_nonce_kat_0000000000000001","payload_sha256":"b4b48008d28aff9069e8d562e52939721ffb9152586cdd87dba49ebf9a0b8db3","ts":"2026-12-08T12:00:00Z","v":"1.0"}'
    );
    const sig = mlDsa65Sign(kp.secretKey, msg, { context: ctx, rnd: ZERO_RND });
    assert.equal(sig.length, ML_DSA_65_SIGNATURE_BYTES);
    assert.equal(
      sha256Hex(sig),
      "f178e41a218e7218f7564b3e1426aa006f1695d1ee1f658153362ff4cc3a5400"
    );
    assert.equal(
      Buffer.from(sig.subarray(0, 16)).toString("hex"),
      "f10f94ad59bc6ecfa06a2c1b4c685be2"
    );
    assert.equal(mlDsa65Verify(kp.publicKey, msg, sig, ctx), true);

    // Wrong context MUST fail
    assert.equal(
      mlDsa65Verify(kp.publicKey, msg, sig, new TextEncoder().encode("WRONG")),
      false
    );

    // Single-bit flip in message MUST fail
    const badMsg = new Uint8Array(msg);
    badMsg[badMsg.length - 1] ^= 0x01;
    assert.equal(mlDsa65Verify(kp.publicKey, badMsg, sig, ctx), false);

    // Single-bit flip in signature MUST fail
    const badSig = new Uint8Array(sig);
    badSig[100] ^= 0x80;
    assert.equal(mlDsa65Verify(kp.publicKey, msg, badSig, ctx), false);
  });

  it("KAT-CXP-01: Default ECDSA-P256 fits inline (<512 B); opt-in PQ Compliance Tier triggers automatic detached fallback under 4096 B", () => {
    // 1. Default live mandate profile: ECDSA-P256 (WebAuthn / KMS / FIPS 140-3 compatible)
    const defaultKp = generateKeyPair({ kid: "cxp_default_ec256" });
    assert.equal(defaultKp.alg, CXP_DEFAULT_ALG);
    assert.equal(defaultKp.alg, "ecdsa-p256");
    const defaultSigned = signPayload(SAMPLE_FINANCIAL_PAYLOAD, defaultKp.privateKey);
    assert.equal(defaultSigned.mode, "inline");
    assert.ok(defaultSigned.headerBytes < 512);
    assert.equal(
      verifyPayload(SAMPLE_FINANCIAL_PAYLOAD, { headers: defaultSigned.headers }, defaultKp.publicKey).valid,
      true
    );

    // 2. Opt-in Enterprise PQ Compliance Tier: hybrid-ecdsa-p256-mldsa65
    const kp = generateKeyPair({
      alg: CXP_PQ_COMPLIANCE_ALG,
      kid: "cxp_kat_2026_01",
      createdAt: "2026-12-08T00:00:00Z",
      mlDsa65Seed: DETERMINISTIC_SEED,
    });

    assert.equal(kp.alg, CXP_PQ_COMPLIANCE_ALG);
    assert.equal(kp.publicKey.v, CXP_VERSION);
    assert.ok(kp.publicKey.ecdsaP256);
    assert.ok(kp.publicKey.mlDsa65);

    const signed = signPayload(SAMPLE_FINANCIAL_PAYLOAD, kp.privateKey, {
      timestamp: "2026-12-08T12:00:00Z",
      nonce: "cxp_nonce_kat_0000000000000001",
      mlDsa65Rnd: ZERO_RND,
    });

    // Hybrid ML-DSA-65 inline headers (~4749 B) exceed default 4096 B limit -> detached fallback!
    assert.equal(signed.mode, "detached");
    assert.equal(signed.headerFallbackTriggered, true);
    assert.ok(signed.headerBytes < 256, `Expected compact detached headers < 256 B, got ${signed.headerBytes}`);
    assert.ok(signed.headerBytes <= DEFAULT_MAX_HEADER_BYTES);
    assert.ok(signed.receipt);
    assert.ok(signed.receiptSha256);

    // Verify exact canonical payload digest and deterministic ML-DSA-65 signature digest
    assert.equal(
      signed.payloadSha256,
      "b4b48008d28aff9069e8d562e52939721ffb9152586cdd87dba49ebf9a0b8db3"
    );
    assert.equal(
      sha256Hex(Buffer.from(signed.receipt.sigs["ml-dsa-65"]!, "base64url")),
      "f178e41a218e7218f7564b3e1426aa006f1695d1ee1f658153362ff4cc3a5400"
    );

    // Verify both with companion headers AND standalone receipt
    const resWithHeaders = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { headers: signed.headers, receipt: signed.receipt },
      kp.publicKey,
      { maxClockSkewSeconds: 300, nowMs: Date.parse("2026-12-08T12:01:00Z") }
    );
    assert.equal(resWithHeaders.valid, true);
    assert.equal(resWithHeaders.mode, "detached");
    assert.equal(resWithHeaders.checks.payloadHashValid, true);
    assert.equal(resWithHeaders.checks.receiptHashValid, true);
    assert.equal(resWithHeaders.checks.ecdsaP256Valid, true);
    assert.equal(resWithHeaders.checks.mlDsa65Valid, true);

    const resReceiptOnly = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { receipt: signed.receipt },
      kp.publicKey
    );
    assert.equal(resReceiptOnly.valid, true);
  });

  it("KAT-CXP-02: CXP-001 inline dual-signed headers succeed when maxHeaderBytes allows 8192 B", () => {
    const kp = generateKeyPair({
      alg: CXP_PQ_COMPLIANCE_ALG,
      kid: "cxp_inline_2026_01",
      mlDsa65Seed: DETERMINISTIC_SEED,
    });

    const signed = signPayload(SAMPLE_FINANCIAL_PAYLOAD, kp.privateKey, {
      timestamp: "2026-12-08T12:00:00Z",
      nonce: "cxp_nonce_inline_0001",
      maxHeaderBytes: 8192,
      mlDsa65Rnd: ZERO_RND,
    });

    assert.equal(signed.mode, "inline");
    assert.equal(signed.headerFallbackTriggered, false);
    assert.equal(signed.receipt, undefined);
    assert.ok(signed.headerBytes > 4096 && signed.headerBytes < 8192);
    assert.equal(measureHeadersBytes(signed.headers), signed.headerBytes);

    // Reordered JSON keys MUST still verify identically via RFC 8785 JCS
    const reorderedPayload = {
      metadata: { note: "Payroll batch #42", retry: false },
      currency: "USD",
      amount_cents: 250000.0,
      accounts: { source: "acct_src_1044", destination: "acct_dest_9921" },
      type: "ach.settlement.completed",
      event_id: "evt_01J9X8Z2Q4W6E8R0T2Y4U6I8O0",
    };

    const verified = verifyPayload(
      reorderedPayload,
      { headers: signed.headers },
      kp.publicKey
    );
    assert.equal(verified.valid, true);
    assert.equal(verified.mode, "inline");
    assert.equal(verified.checks.ecdsaP256Valid, true);
    assert.equal(verified.checks.mlDsa65Valid, true);
  });

  it("Supports single-algorithm profiles (ecdsa-p256, ed25519 inline & mldsa65 PQ-only)", () => {
    const ecKp = generateKeyPair({ alg: "ecdsa-p256", kid: "cxp_ec_only" });
    const ecSigned = signPayload(SAMPLE_FINANCIAL_PAYLOAD, ecKp.privateKey);
    assert.equal(ecSigned.mode, "inline");
    assert.equal(ecSigned.headerFallbackTriggered, false);
    assert.ok(ecSigned.headerBytes < 512);
    const ecRes = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { headers: ecSigned.headers },
      ecKp.publicKey
    );
    assert.equal(ecRes.valid, true);
    assert.equal(ecRes.checks.ecdsaP256Valid, true);
    assert.equal(ecRes.checks.mlDsa65Valid, undefined);

    const edKp = generateKeyPair({ alg: "ed25519", kid: "cxp_ed_only" });
    const edSigned = signPayload(SAMPLE_FINANCIAL_PAYLOAD, edKp.privateKey);
    assert.equal(edSigned.mode, "inline");
    assert.ok(edSigned.headerBytes < 512);
    const edRes = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { headers: edSigned.headers },
      edKp.publicKey
    );
    assert.equal(edRes.valid, true);
    assert.equal(edRes.checks.ed25519Valid, true);
    assert.equal(edRes.checks.ecdsaP256Valid, undefined);

    const pqKp = generateKeyPair({ alg: "mldsa65", kid: "cxp_pq_only" });
    const pqSigned = signPayload(SAMPLE_FINANCIAL_PAYLOAD, pqKp.privateKey);
    assert.equal(pqSigned.mode, "detached");
    assert.equal(pqSigned.headerFallbackTriggered, true);
    const pqRes = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { headers: pqSigned.headers, receipt: pqSigned.receipt },
      pqKp.publicKey
    );
    assert.equal(pqRes.valid, true);
    assert.equal(pqRes.checks.mlDsa65Valid, true);
    assert.equal(pqRes.checks.ecdsaP256Valid, undefined);
  });

  it("KAT-PQ-02: CNSA 2.0 / NIST Category 5 hybrid-ecdsa-p384-mldsa87 deterministic KAT & strict AND verification", () => {
    const ml87 = mlDsa87KeyGen(DETERMINISTIC_SEED);
    assert.equal(ml87.publicKey.length, ML_DSA_87_PUBLIC_KEY_BYTES);
    assert.equal(ml87.secretKey.length, ML_DSA_87_SECRET_KEY_BYTES);
    assert.equal(
      sha256Hex(ml87.publicKey),
      "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd"
    );
    assert.equal(
      sha256Hex(ml87.secretKey),
      "764d3e223ed90c07bc91a0ab6ecd170e5c66ffe39f7039298596039a36005435"
    );
    const spki87 = encodeMlDsa87Spki(ml87.publicKey);
    assert.equal(spki87.length, 2614);
    assert.deepEqual(decodeMlDsa87Spki(spki87), ml87.publicKey);

    const kp = generateKeyPair({
      alg: "hybrid-ecdsa-p384-mldsa87",
      kid: "cxp_kat_cnsa_2026",
      mlDsa87Seed: DETERMINISTIC_SEED,
    });
    const signed = signPayload(SAMPLE_FINANCIAL_PAYLOAD, kp.privateKey, {
      timestamp: "2026-12-08T12:00:00Z",
      nonce: "cxp_nonce_kat_0000000000000001",
      mlDsa87Rnd: ZERO_RND,
    });
    assert.equal(signed.mode, "detached");
    assert.equal(signed.headerFallbackTriggered, true);
    assert.ok(signed.headerBytes < 256);

    const pq87SigBytes = Buffer.from(signed.receipt!.sigs["ml-dsa-87"]!, "base64url");
    assert.equal(pq87SigBytes.length, ML_DSA_87_SIGNATURE_BYTES);
    assert.equal(
      sha256Hex(pq87SigBytes),
      "3c242e415f3b940801b9ef2f7a6db49b7d0aef0e111a275c9cf2057a079ee800"
    );

    const verified = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { headers: signed.headers, receipt: signed.receipt },
      kp.publicKey
    );
    assert.equal(verified.valid, true);
    assert.equal(verified.checks.ecdsaP384Valid, true);
    assert.equal(verified.checks.mlDsa87Valid, true);

    // Corrupting ONLY ML-DSA-87 MUST fail even when ECDSA-P384 is valid
    const badPq87: CxpDetachedReceipt = {
      ...signed.receipt!,
      sigs: {
        ...signed.receipt!.sigs,
        "ml-dsa-87": flipLastBase64UrlChar(signed.receipt!.sigs["ml-dsa-87"]!),
      },
    };
    const badRes = verifyPayload(SAMPLE_FINANCIAL_PAYLOAD, { receipt: badPq87 }, kp.publicKey);
    assert.equal(badRes.valid, false);
    assert.equal(badRes.checks.ecdsaP384Valid, true);
    assert.equal(badRes.checks.mlDsa87Valid, false);
  });

  it("Adversarial security: strict hybrid AND semantics reject partial forgery of either ECDSA or ML-DSA-65", () => {
    const kp = generateKeyPair({ alg: CXP_PQ_COMPLIANCE_ALG, kid: "cxp_sec_hybrid" });
    const signed = signPayload(SAMPLE_FINANCIAL_PAYLOAD, kp.privateKey);
    const origReceipt = signed.receipt!;

    // Forge/corrupt ONLY ECDSA-P256 while ML-DSA-65 remains 100% valid
    const badEcReceipt: CxpDetachedReceipt = {
      ...origReceipt,
      sigs: {
        ...origReceipt.sigs,
        "ecdsa-p256": flipLastBase64UrlChar(origReceipt.sigs["ecdsa-p256"]!),
      },
    };
    const resBadEc = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { receipt: badEcReceipt },
      kp.publicKey
    );
    assert.equal(resBadEc.valid, false);
    assert.equal(resBadEc.checks.ecdsaP256Valid, false);
    assert.equal(resBadEc.checks.mlDsa65Valid, true);

    // Forge/corrupt ONLY ML-DSA-65 while ECDSA-P256 remains 100% valid
    const badPqReceipt: CxpDetachedReceipt = {
      ...origReceipt,
      sigs: {
        ...origReceipt.sigs,
        "ml-dsa-65": flipLastBase64UrlChar(origReceipt.sigs["ml-dsa-65"]!),
      },
    };
    const resBadPq = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { receipt: badPqReceipt },
      kp.publicKey
    );
    assert.equal(resBadPq.valid, false);
    assert.equal(resBadPq.checks.ecdsaP256Valid, true);
    assert.equal(resBadPq.checks.mlDsa65Valid, false);
  });

  it("Adversarial security: rejects payload tampering, algorithm downgrade, mode confusion, replay, and receipt hash mismatch", () => {
    const kp = generateKeyPair({ alg: CXP_PQ_COMPLIANCE_ALG, kid: "cxp_sec_adv" });
    const signed = signPayload(SAMPLE_FINANCIAL_PAYLOAD, kp.privateKey, {
      timestamp: "2026-12-08T12:00:00Z",
      nonce: "cxp_nonce_unique_42",
    });

    // 1. Payload tampering (+1 cent)
    const tamperedPayload = { ...SAMPLE_FINANCIAL_PAYLOAD, amount_cents: 250001 };
    const resTampered = verifyPayload(
      tamperedPayload,
      { headers: signed.headers, receipt: signed.receipt },
      kp.publicKey
    );
    assert.equal(resTampered.valid, false);
    assert.equal(resTampered.checks.payloadHashValid, false);

    // 2. Algorithm downgrade attack (claiming ecdsa-p256 against a hybrid public key)
    const downgradedReceipt: CxpDetachedReceipt = {
      ...signed.receipt!,
      alg: "ecdsa-p256",
      sigs: { "ecdsa-p256": signed.receipt!.sigs["ecdsa-p256"]! },
    };
    const resDowngrade = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { receipt: downgradedReceipt },
      kp.publicKey
    );
    assert.equal(resDowngrade.valid, false);
    assert.match(resDowngrade.error!, /Algorithm mismatch/);

    // 3. Inline vs Detached mode confusion attack (repackaging detached sigs as inline headers)
    const r = signed.receipt!;
    const forgedInlineHeaders = {
      "X-CXP-Key-Id": r.kid,
      "X-CXP-Alg": r.alg,
      "X-CXP-Sig":
        `v=1.0;ts=${r.ts};nonce=${r.nonce};sha256=${r.payload_sha256}` +
        `;sig.ecdsa-p256=${r.sigs["ecdsa-p256"]!};sig.ml-dsa-65=${r.sigs["ml-dsa-65"]!}`,
    };
    const resModeConfusion = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { headers: forgedInlineHeaders },
      kp.publicKey
    );
    assert.equal(resModeConfusion.valid, false);
    assert.equal(resModeConfusion.checks.ecdsaP256Valid, false);
    assert.equal(resModeConfusion.checks.mlDsa65Valid, false);

    // 4. Receipt hash mismatch in X-CXP-Sig companion header
    const tamperedHeaders = {
      ...signed.headers,
      "X-CXP-Sig": "v=1.0;mode=detached;receipt_sha256=" + "0".repeat(64),
    };
    const resBadReceiptHash = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { headers: tamperedHeaders, receipt: signed.receipt },
      kp.publicKey
    );
    assert.equal(resBadReceiptHash.valid, false);
    assert.equal(resBadReceiptHash.checks.receiptHashValid, false);

    // 5. Clock skew & replay nonce enforcement
    const resStale = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { receipt: signed.receipt },
      kp.publicKey,
      { maxClockSkewSeconds: 60, nowMs: Date.parse("2026-12-08T12:15:00Z") }
    );
    assert.equal(resStale.valid, false);
    assert.match(resStale.error!, /Timestamp skew/);

    const seenNonces = new Set<string>(["cxp_nonce_unique_42"]);
    const resReplay = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { receipt: signed.receipt },
      kp.publicKey,
      { isReplayNonce: (n) => seenNonces.has(n) }
    );
    assert.equal(resReplay.valid, false);
    assert.match(resReplay.error!, /Replay detected/);

    // 6. Prototype pollution keys in X-CXP-Sig MUST be rejected
    assert.throws(() => parseCxpSigHeader("__proto__=polluted;v=1.0"), /Invalid X-CXP-Sig parameter key/);
    assert.throws(() => parseCxpSigHeader("constructor=bad;v=1.0"), /Invalid X-CXP-Sig parameter key/);

    // 7. Header injection (CRLF / semicolon) and invalid RFC 3339 timestamps rejected on sign
    assert.throws(
      () => signPayload(SAMPLE_FINANCIAL_PAYLOAD, kp.privateKey, { nonce: "bad;nonce\r\nX-Evil: 1" }),
      RangeError
    );
    assert.throws(
      () => signPayload(SAMPLE_FINANCIAL_PAYLOAD, kp.privateKey, { timestamp: "Dec 8 2026" }),
      RangeError
    );

    // 8. Detached verification with partial/stripped companion headers MUST fail
    const resPartialHdr = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      { headers: { "X-CXP-Key-Id": kp.kid }, receipt: signed.receipt },
      kp.publicKey
    );
    assert.equal(resPartialHdr.valid, false);
    assert.match(resPartialHdr.error!, /Missing required detached CXP headers/);

    // 9. Extra unexpected sig.ml-dsa-65 component on ecdsa-p256 inline header MUST fail (CXP-001 §3.2.3)
    const ecOnly = generateKeyPair({ alg: "ecdsa-p256", kid: "cxp_ec_strict" });
    const ecSigned = signPayload(SAMPLE_FINANCIAL_PAYLOAD, ecOnly.privateKey);
    const resExtraSig = verifyPayload(
      SAMPLE_FINANCIAL_PAYLOAD,
      {
        headers: {
          ...ecSigned.headers,
          "X-CXP-Sig": ecSigned.headers["X-CXP-Sig"] + ";sig.ml-dsa-65=AAAA",
        },
      },
      ecOnly.publicKey
    );
    assert.equal(resExtraSig.valid, false);
    assert.match(resExtraSig.error!, /Unexpected ml-dsa-65 signature/);
  });

  it("Parity check: @cxp-js/sign internal JCS canonicalizer is byte-identical to @cxp-js/canonicalize", () => {
    const vectors: unknown[] = [
      SAMPLE_FINANCIAL_PAYLOAD,
      {
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "1": "One",
        "\u0080": "Control",
        "\ud83d\ude00": "Emoji: Grinning Face",
        "\u00f6": "Latin Small Letter O With Diaeresis",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
      },
      { numbers: [333333333.33333329, 1e30, 4.5, 2e-3, 1e-27, -0] },
    ];
    for (const v of vectors) {
      assert.equal(computePayloadHash(v).canonicalPayload, pkgCanonicalize(v));
    }
    const ctx = {
      alg: CXP_PQ_COMPLIANCE_ALG,
      kid: "cxp_kat_2026_01",
      mode: "detached" as const,
      nonce: "cxp_nonce_kat_0000000000000001",
      payload_sha256: "b4b48008d28aff9069e8d562e52939721ffb9152586cdd87dba49ebf9a0b8db3",
      ts: "2026-12-08T12:00:00Z",
      v: CXP_VERSION,
    };
    const si = computeSigningInput(ctx);
    assert.equal(
      sha256Hex(si.signingInput),
      "654a3935a8107755ffae73e7d935e1bfd57ffe5a1e55beb548321f6687067dc9"
    );
    assert.equal(sdkInfo.version, "1.0");
  });
});


describe("Adversarial parity regressions: strict signature sets, curves, canonicalization", () => {
  const payload = { event_id: "evt_sign_reg", amount_cents: 4200 };

  it("rejects unknown/malformed signature components and fails closed on detached canonicalization errors", () => {
    const kp = generateKeyPair({ alg: "ecdsa-p256", kid: "cxp_reg_detached" });
    const signed = signPayload(payload, kp.privateKey, { forceDetached: true });
    assert.ok(signed.receipt);

    const unknownSig = {
      ...signed.receipt!,
      sigs: { ...signed.receipt!.sigs, "rsa-pss": "AAAA" },
    };
    const unknownRes = verifyPayload(payload, { receipt: unknownSig }, kp.publicKey);
    assert.equal(unknownRes.valid, false);
    assert.match(unknownRes.error!, /Unexpected rsa-pss signature/);

    const malformed = { ...signed.receipt!, sigs: null as never };
    const malformedRes = verifyPayload(payload, { receipt: malformed }, kp.publicKey);
    assert.equal(malformedRes.valid, false);
    assert.match(malformedRes.error!, /Invalid detached receipt signature set/);

    const circular: Record<string, unknown> = { ...signed.receipt! };
    circular.self = circular;
    const canonRes = verifyPayload(
      payload,
      { headers: signed.headers, receipt: circular as never },
      kp.publicKey
    );
    assert.equal(canonRes.valid, false);
    assert.match(canonRes.error!, /canonicalization failed/i);
  });

  it("rejects wrong-curve public keys for ECDSA-P256 and ECDSA-P384", () => {
    const ecKp = generateKeyPair({ alg: "ecdsa-p256", kid: "cxp_reg_ec" });
    const p384Kp = generateKeyPair({ alg: "hybrid-ecdsa-p384-mldsa87", kid: "cxp_reg_p384" });
    const body = { hello: "world" };
    const sigs = signCanonicalObject("CXP/1.0\n", body, ecKp.privateKey);
    const swappedP256 = { ...ecKp.publicKey, ecdsaP256: p384Kp.publicKey.ecdsaP384! };
    const canonicalRes = verifyCanonicalObject("CXP/1.0\n", body, sigs, swappedP256);
    assert.equal(canonicalRes.valid, false);
    assert.match(canonicalRes.error!, /ECDSA-P256/i);

    const signed = signPayload(payload, ecKp.privateKey, { forceDetached: true });
    const payloadRes = verifyPayload(payload, { receipt: signed.receipt! }, swappedP256);
    assert.equal(payloadRes.valid, false);
    assert.equal(payloadRes.checks.ecdsaP256Valid, false);

    // P-256 key material is also rejected when claiming the P-384 algorithm.
    const swappedP384 = {
      ...p384Kp.publicKey,
      alg: "hybrid-ecdsa-p384-mldsa87" as const,
      ecdsaP384: ecKp.publicKey.ecdsaP256!,
    };
    const p384Sigs = signCanonicalObject("CXP/1.0\n", body, p384Kp.privateKey);
    const p384Res = verifyCanonicalObject("CXP/1.0\n", body, p384Sigs, swappedP384);
    assert.equal(p384Res.valid, false);
    assert.match(p384Res.error!, /ECDSA-P384/i);
  });

  it("invokes the replay callback only after all signature checks pass", () => {
    const kp = generateKeyPair({ alg: "hybrid-ecdsa-p256-mldsa65", kid: "cxp_reg_replay" });
    const signed = signPayload(payload, kp.privateKey, { forceDetached: true });
    assert.ok(signed.receipt);

    const forgedReceipt = {
      ...signed.receipt!,
      sigs: {
        ...signed.receipt!.sigs,
        "ecdsa-p256": flipLastBase64UrlChar(signed.receipt!.sigs["ecdsa-p256"]!),
      },
    };
    let replayCalls = 0;
    const badRes = verifyPayload(
      payload,
      { receipt: forgedReceipt },
      kp.publicKey,
      {
        isReplayNonce: () => {
          replayCalls += 1;
          return true;
        },
      }
    );
    assert.equal(badRes.valid, false);
    assert.equal(replayCalls, 0);
    assert.doesNotMatch(String(badRes.error ?? ""), /Replay detected/);

    const goodRes = verifyPayload(
      payload,
      { receipt: signed.receipt! },
      kp.publicKey,
      {
        isReplayNonce: () => {
          replayCalls += 1;
          return false;
        },
      }
    );
    assert.equal(goodRes.valid, true);
    assert.equal(replayCalls, 1);
  });
});
