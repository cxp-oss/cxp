/**
 * @cxp-js/sign — CXP/1.0 hybrid dual-signing reference SDK with no third-party runtime dependencies.
 *
 * Implements:
 * - CXP-001: Algorithm-Agile Dual-Signed Webhook Headers (`X-CXP-Sig`, `X-CXP-Key-Id`, `X-CXP-Alg`)
 * - CXP-001: Compact Detached JSON Receipt Envelope & 4KB–8KB HTTP Header-Bloat Mitigation
 * - CXP/1.0 Default Profile: Hybrid ECDSA-P256 (IEEE P1363) + NIST FIPS 204 ML-DSA-65
 * - Mandatory RFC 8785 (JCS) canonicalization prior to every hash and signature
 *
 * Runtime dependencies: none ("dependencies": {}).
 * SPDX-License-Identifier: MIT
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as nodeSign,
  timingSafeEqual,
  verify as nodeVerify,
} from 'node:crypto';
import { canonicalize, canonicalizeToBytes } from './canonicalize.ts';
import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SECRET_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  getMlDsa65Backend,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
} from './ml-dsa-65.ts';
import {
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SECRET_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  mlDsa87KeyGen,
  mlDsa87Sign,
  mlDsa87Verify,
} from './ml-dsa-87.ts';

export {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SECRET_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  decodeMlDsa65Spki,
  encodeMlDsa65Spki,
  getMlDsa65Backend,
  hasNativeMlDsa65,
  mlDsa65KeyGen,
  mlDsa65Sign,
  mlDsa65Verify,
} from './ml-dsa-65.ts';
export {
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SECRET_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  decodeMlDsa87Spki,
  encodeMlDsa87Spki,
  hasNativeMlDsa87,
  mlDsa87KeyGen,
  mlDsa87Sign,
  mlDsa87Verify,
} from './ml-dsa-87.ts';

export const CXP_VERSION = '1.0' as const;
/**
 * Default algorithm for live Execution Mandates: ECDSA P-256 (FIPS 186-5 / FIPS 140-3,
 * natively supported by WebAuthn/Passkeys, YubiKey, AWS KMS, GCP KMS, and Azure Key Vault).
 */
export const CXP_DEFAULT_ALG = 'ecdsa-p256' as const;
/** Opt-in Enterprise CNSA 2.0 / Post-Quantum Compliance Tier (Archival Receipts & Sovereign). */
export const CXP_PQ_COMPLIANCE_ALG = 'hybrid-ecdsa-p256-mldsa65' as const;
export const CXP_CNSA20_ALG = 'hybrid-ecdsa-p384-mldsa87' as const;
export const DEFAULT_MAX_HEADER_BYTES = 4096;
export const MAX_ALLOWED_HEADER_BYTES = 8192;
export const CXP_SIGNING_DOMAIN_PREFIX = 'CXP/1.0\n';

const textEncoder = new TextEncoder();
const CXP_ML_DSA_CONTEXT = textEncoder.encode('CXP-1.0');
const ECDSA_P256_SIG_BYTES = 64; // IEEE P1363 fixed r || s
const ECDSA_P384_SIG_BYTES = 96; // IEEE P1363 fixed r || s
const ED25519_SIG_BYTES = 64; // RFC 8032 fixed 64-byte signature

export type CxpAlgorithm =
  | 'ecdsa-p256'
  | 'ed25519'
  | 'hybrid-ecdsa-p256-mldsa65'
  | 'hybrid-ecdsa-p384-mldsa87'
  | 'mldsa65'
  | 'mldsa87';

export type CxpMode = 'inline' | 'detached';

export interface CxpPublicKey {
  readonly v: typeof CXP_VERSION;
  readonly kid: string;
  readonly alg: CxpAlgorithm;
  readonly createdAt: string;
  /** Base64url-encoded SPKI DER for NIST P-256 (present when alg includes ecdsa-p256). */
  readonly ecdsaP256?: string;
  /** Base64url-encoded SPKI DER for Ed25519 (present when alg is ed25519). */
  readonly ed25519?: string;
  /** Base64url-encoded SPKI DER for NIST P-384 (present when alg includes ecdsa-p384). */
  readonly ecdsaP384?: string;
  /** Base64url-encoded 1952-byte FIPS 204 ML-DSA-65 public key (present when alg includes mldsa65). */
  readonly mlDsa65?: string;
  /** Base64url-encoded 2592-byte FIPS 204 ML-DSA-87 public key (present when alg includes mldsa87). */
  readonly mlDsa87?: string;
}

export interface CxpPrivateKey {
  readonly v: typeof CXP_VERSION;
  readonly kid: string;
  readonly alg: CxpAlgorithm;
  readonly createdAt: string;
  /** Base64url-encoded PKCS#8 DER for NIST P-256 (present when alg includes ecdsa-p256). */
  readonly ecdsaP256?: string;
  /** Base64url-encoded PKCS#8 DER for Ed25519 (present when alg is ed25519). */
  readonly ed25519?: string;
  /** Base64url-encoded PKCS#8 DER for NIST P-384 (present when alg includes ecdsa-p384). */
  readonly ecdsaP384?: string;
  /** Base64url-encoded 4032-byte FIPS 204 ML-DSA-65 secret key (present when alg includes mldsa65). */
  readonly mlDsa65?: string;
  /** Base64url-encoded 4896-byte FIPS 204 ML-DSA-87 secret key (present when alg includes mldsa87). */
  readonly mlDsa87?: string;
}

export interface CxpKeyPair {
  readonly kid: string;
  readonly alg: CxpAlgorithm;
  readonly publicKey: CxpPublicKey;
  readonly privateKey: CxpPrivateKey;
}

export interface GenerateKeyPairOptions {
  readonly alg?: CxpAlgorithm;
  readonly kid?: string;
  readonly createdAt?: string;
  /** Optional 32-byte deterministic seed for ML-DSA-65 KAT reproducibility. */
  readonly mlDsa65Seed?: Uint8Array;
  /** Optional 32-byte deterministic seed for ML-DSA-87 KAT reproducibility. */
  readonly mlDsa87Seed?: Uint8Array;
}

export interface CxpSigningContext {
  readonly alg: CxpAlgorithm;
  readonly kid: string;
  readonly mode: CxpMode;
  readonly nonce: string;
  readonly payload_sha256: string;
  readonly ts: string;
  readonly v: typeof CXP_VERSION;
}

export interface CxpSignatureSet {
  readonly 'ecdsa-p256'?: string;
  readonly 'ed25519'?: string;
  readonly 'ecdsa-p384'?: string;
  readonly 'ml-dsa-65'?: string;
  readonly 'ml-dsa-87'?: string;
}

export interface CxpDetachedReceipt {
  readonly v: typeof CXP_VERSION;
  readonly mode: 'detached';
  readonly alg: CxpAlgorithm;
  readonly kid: string;
  readonly ts: string;
  readonly nonce: string;
  readonly payload_sha256: string;
  readonly sigs: CxpSignatureSet;
}

export interface CxpHeaders {
  readonly 'X-CXP-Key-Id': string;
  readonly 'X-CXP-Alg': CxpAlgorithm;
  readonly 'X-CXP-Sig': string;
}

export interface SignPayloadOptions {
  /** RFC 3339 UTC timestamp override (defaults to current UTC second). */
  readonly timestamp?: string;
  /** Unique replay-prevention nonce override (defaults to random 96-bit hex). */
  readonly nonce?: string;
  /**
   * Maximum serialized CXP HTTP header bytes before automatic fallback to CXP-001 detached receipt.
   * Defaults to 4096 bytes; hard ceiling is 8192 bytes.
   */
  readonly maxHeaderBytes?: number;
  /** Force CXP-001 detached receipt delivery regardless of header size. */
  readonly forceDetached?: boolean;
  /** Optional 32-byte ML-DSA-65 signing randomness (pass 32 zero bytes for deterministic KATs). */
  readonly mlDsa65Rnd?: Uint8Array;
  /** Optional 32-byte ML-DSA-87 signing randomness (pass 32 zero bytes for deterministic KATs). */
  readonly mlDsa87Rnd?: Uint8Array;
}

export interface CxpSignedResult {
  readonly v: typeof CXP_VERSION;
  readonly mode: CxpMode;
  readonly alg: CxpAlgorithm;
  readonly kid: string;
  readonly ts: string;
  readonly nonce: string;
  readonly payloadSha256: string;
  readonly canonicalPayload: string;
  readonly headers: CxpHeaders;
  readonly headerBytes: number;
  readonly headerFallbackTriggered: boolean;
  readonly receipt?: CxpDetachedReceipt;
  readonly receiptSha256?: string;
}

export interface CxpVerificationInput {
  readonly headers?: Record<string, string>;
  readonly receipt?: CxpDetachedReceipt;
}

export interface VerifyPayloadOptions {
  /** Maximum permitted clock skew in seconds when validating RFC 3339 `ts`. */
  readonly maxClockSkewSeconds?: number;
  /** Current timestamp in ms for deterministic clock-skew tests (defaults to Date.now()). */
  readonly nowMs?: number;
  /** Optional replay cache hook: return true if `(nonce, kid)` was already seen. */
  readonly isReplayNonce?: (nonce: string, kid: string) => boolean;
}

export interface CxpVerificationChecks {
  readonly payloadHashValid: boolean;
  readonly receiptHashValid?: boolean;
  readonly ecdsaP256Valid?: boolean;
  readonly ed25519Valid?: boolean;
  readonly ecdsaP384Valid?: boolean;
  readonly mlDsa65Valid?: boolean;
  readonly mlDsa87Valid?: boolean;
}

export interface CxpVerificationResult {
  readonly valid: boolean;
  readonly mode?: CxpMode;
  readonly alg?: CxpAlgorithm;
  readonly kid?: string;
  readonly ts?: string;
  readonly nonce?: string;
  readonly payloadSha256?: string;
  readonly checks: CxpVerificationChecks;
  readonly error?: string;
}

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function fromBase64Url(b64u: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+(?![\s\S])/.test(b64u)) {
    throw new RangeError('Invalid base64url characters');
  }
  const buf = Buffer.from(b64u, 'base64url');
  if (buf.toString('base64url') !== b64u) {
    throw new RangeError('Non-canonical base64url encoding');
  }
  return new Uint8Array(buf);
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function isSupportedAlg(alg: string): alg is CxpAlgorithm {
  return (
    alg === 'ecdsa-p256' ||
    alg === 'ed25519' ||
    alg === 'hybrid-ecdsa-p256-mldsa65' ||
    alg === 'hybrid-ecdsa-p384-mldsa87' ||
    alg === 'mldsa65' ||
    alg === 'mldsa87'
  );
}

function algRequiresEcdsaP256(alg: CxpAlgorithm): boolean {
  return alg === 'hybrid-ecdsa-p256-mldsa65' || alg === 'ecdsa-p256';
}

function algRequiresEd25519(alg: CxpAlgorithm): boolean {
  return alg === 'ed25519';
}

function algRequiresEcdsaP384(alg: CxpAlgorithm): boolean {
  return alg === 'hybrid-ecdsa-p384-mldsa87';
}

function algRequiresMlDsa65(alg: CxpAlgorithm): boolean {
  return alg === 'hybrid-ecdsa-p256-mldsa65' || alg === 'mldsa65';
}

function algRequiresMlDsa87(alg: CxpAlgorithm): boolean {
  return alg === 'hybrid-ecdsa-p384-mldsa87' || alg === 'mldsa87';
}

function assertEcCurve(
  keyObj: ReturnType<typeof createPrivateKey>,
  expectedCurve: 'prime256v1' | 'secp384r1',
  label: string
): void {
  if (
    keyObj.asymmetricKeyType !== 'ec' ||
    keyObj.asymmetricKeyDetails?.namedCurve !== expectedCurve
  ) {
    throw new RangeError(
      `${label} key must be an EC key on curve ${expectedCurve}`
    );
  }
}

function expectedSignatureKeys(alg: CxpAlgorithm): Set<string> {
  if (alg === 'ecdsa-p256') return new Set(['ecdsa-p256']);
  if (alg === 'ed25519') return new Set(['ed25519']);
  if (alg === 'ecdsa-p384') return new Set(['ecdsa-p384']);
  if (alg === 'mldsa65') return new Set(['ml-dsa-65']);
  if (alg === 'mldsa87') return new Set(['ml-dsa-87']);
  if (alg === 'hybrid-ecdsa-p256-mldsa65') return new Set(['ecdsa-p256', 'ml-dsa-65']);
  if (alg === 'hybrid-ecdsa-p384-mldsa87') return new Set(['ecdsa-p384', 'ml-dsa-87']);
  return new Set();
}

function getHeaderCaseInsensitive(headers: Record<string, string>, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return v;
    }
  }
  return undefined;
}

/**
 * Measures serialized HTTP/1.1 header byte length (`Name: Value\r\n` per header).
 *
 * Generic over the header bag so that a typed record such as `CxpHeaders`
 * (which has named members and no index signature) can be measured directly.
 */
export function measureHeadersBytes(headers: object): number {
  let total = 0;
  for (const [k, v] of Object.entries(headers)) {
    total += Buffer.byteLength(`${k}: ${v}\r\n`, 'utf8');
  }
  return total;
}

function estimateInlineHeaderBytes(
  kid: string,
  alg: CxpAlgorithm,
  ts: string,
  nonce: string,
  payloadSha256: string
): number {
  let sigValue = `v=${CXP_VERSION};ts=${ts};nonce=${nonce};sha256=${payloadSha256}`;
  if (algRequiresEcdsaP256(alg)) {
    // 64 bytes -> 86 base64url chars
    sigValue += `;sig.ecdsa-p256=${'A'.repeat(86)}`;
  }
  if (algRequiresEd25519(alg)) {
    // 64 bytes -> 86 base64url chars
    sigValue += `;sig.ed25519=${'A'.repeat(86)}`;
  }
  if (algRequiresEcdsaP384(alg)) {
    // 96 bytes -> 128 base64url chars
    sigValue += `;sig.ecdsa-p384=${'A'.repeat(128)}`;
  }
  if (algRequiresMlDsa65(alg)) {
    // 3309 bytes -> 4412 base64url chars
    sigValue += `;sig.ml-dsa-65=${'A'.repeat(4412)}`;
  }
  if (algRequiresMlDsa87(alg)) {
    // 4627 bytes -> 6170 base64url chars
    sigValue += `;sig.ml-dsa-87=${'A'.repeat(6170)}`;
  }
  return measureHeadersBytes({
    'X-CXP-Key-Id': kid,
    'X-CXP-Alg': alg,
    'X-CXP-Sig': sigValue,
  });
}

const RFC3339_UTC_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z(?![\s\S])/;
const SAFE_TOKEN_REGEX = /^[A-Za-z0-9._-]{1,128}(?![\s\S])/;
const FORBIDDEN_HEADER_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function parseStrictRfc3339UtcMs(ts: string): number | null {
  if (!RFC3339_UTC_REGEX.test(ts)) {
    return null;
  }
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? ms : null;
}

/**
 * Parses the structured semicolon-delimited `X-CXP-Sig` header value into a null-prototype map.
 * Rejects duplicate keys, prototype-pollution keys, empty tokens, or whitespace-injected parameters.
 */
export function parseCxpSigHeader(headerValue: string): Record<string, string> {
  const out = Object.create(null) as Record<string, string>;
  const segments = headerValue.split(';');
  for (const segment of segments) {
    const eqIdx = segment.indexOf('=');
    if (eqIdx <= 0 || eqIdx === segment.length - 1) {
      throw new SyntaxError(`Invalid X-CXP-Sig parameter segment: "${segment}"`);
    }
    const key = segment.slice(0, eqIdx);
    const val = segment.slice(eqIdx + 1);
    if (!/^[A-Za-z0-9._-]{1,64}(?![\s\S])/.test(key) || FORBIDDEN_HEADER_KEYS.has(key)) {
      throw new SyntaxError(`Invalid X-CXP-Sig parameter key: "${key}"`);
    }
    if (/\s/.test(val)) {
      throw new SyntaxError(`Whitespace forbidden in X-CXP-Sig value for "${key}"`);
    }
    if (Object.prototype.hasOwnProperty.call(out, key)) {
      throw new SyntaxError(`Duplicate X-CXP-Sig parameter key: "${key}"`);
    }
    out[key] = val;
  }
  return out;
}

/**
 * Canonicalizes a payload via RFC 8785 (JCS) and computes its lowercase hex SHA-256 digest.
 */
export function computePayloadHash(payload: unknown): {
  canonicalPayload: string;
  canonicalBytes: Uint8Array;
  payloadSha256: string;
} {
  const canonicalPayload = canonicalize(payload);
  const canonicalBytes = textEncoder.encode(canonicalPayload);
  const payloadSha256 = sha256Hex(canonicalBytes);
  return { canonicalPayload, canonicalBytes, payloadSha256 };
}

/**
 * Constructs the normative CXP/1.0 domain-separated Signing Input:
 * `UTF8("CXP/1.0\n") || JCS_UTF8(context)`.
 */
export function computeSigningInput(context: CxpSigningContext): {
  canonicalContext: string;
  signingInput: Uint8Array;
} {
  const canonicalContext = canonicalize(context);
  const prefixBytes = textEncoder.encode(CXP_SIGNING_DOMAIN_PREFIX);
  const ctxBytes = textEncoder.encode(canonicalContext);
  const signingInput = new Uint8Array(prefixBytes.length + ctxBytes.length);
  signingInput.set(prefixBytes, 0);
  signingInput.set(ctxBytes, prefixBytes.length);
  return { canonicalContext, signingInput };
}

/**
 * Generates a CXP/1.0 key pair. Defaults to `ecdsa-p256` (WebAuthn/Passkey/YubiKey/AWS KMS/FIPS 140-3 compatible).
 * Pass `{ alg: 'ed25519' }` for lightweight EdDSA or `{ alg: 'hybrid-ecdsa-p256-mldsa65' }` for the
 * opt-in Enterprise Post-Quantum / CNSA 2.0 Compliance Tier.
 */
export function generateKeyPair(options: GenerateKeyPairOptions = {}): CxpKeyPair {
  const alg = options.alg ?? CXP_DEFAULT_ALG;
  const kid = options.kid ?? `cxp_${randomBytes(8).toString('hex')}`;
  const createdAt = options.createdAt ?? new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

  let ecdsa256PubB64: string | undefined;
  let ecdsa256PrivB64: string | undefined;
  let ed25519PubB64: string | undefined;
  let ed25519PrivB64: string | undefined;
  let ecdsa384PubB64: string | undefined;
  let ecdsa384PrivB64: string | undefined;
  let mlDsa65PubB64: string | undefined;
  let mlDsa65PrivB64: string | undefined;
  let mlDsa87PubB64: string | undefined;
  let mlDsa87PrivB64: string | undefined;

  if (algRequiresEcdsaP256(alg)) {
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    ecdsa256PubB64 = toBase64Url(ec.publicKey.export({ format: 'der', type: 'spki' }));
    ecdsa256PrivB64 = toBase64Url(ec.privateKey.export({ format: 'der', type: 'pkcs8' }));
  }

  if (algRequiresEd25519(alg)) {
    const ed = generateKeyPairSync('ed25519');
    ed25519PubB64 = toBase64Url(ed.publicKey.export({ format: 'der', type: 'spki' }));
    ed25519PrivB64 = toBase64Url(ed.privateKey.export({ format: 'der', type: 'pkcs8' }));
  }

  if (algRequiresEcdsaP384(alg)) {
    const ec = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    ecdsa384PubB64 = toBase64Url(ec.publicKey.export({ format: 'der', type: 'spki' }));
    ecdsa384PrivB64 = toBase64Url(ec.privateKey.export({ format: 'der', type: 'pkcs8' }));
  }

  if (algRequiresMlDsa65(alg)) {
    const ml = mlDsa65KeyGen(options.mlDsa65Seed);
    mlDsa65PubB64 = toBase64Url(ml.publicKey);
    mlDsa65PrivB64 = toBase64Url(ml.secretKey);
  }

  if (algRequiresMlDsa87(alg)) {
    const ml = mlDsa87KeyGen(options.mlDsa87Seed);
    mlDsa87PubB64 = toBase64Url(ml.publicKey);
    mlDsa87PrivB64 = toBase64Url(ml.secretKey);
  }

  const publicKey: CxpPublicKey = {
    v: CXP_VERSION,
    kid,
    alg,
    createdAt,
    ...(ecdsa256PubB64 !== undefined ? { ecdsaP256: ecdsa256PubB64 } : {}),
    ...(ed25519PubB64 !== undefined ? { ed25519: ed25519PubB64 } : {}),
    ...(ecdsa384PubB64 !== undefined ? { ecdsaP384: ecdsa384PubB64 } : {}),
    ...(mlDsa65PubB64 !== undefined ? { mlDsa65: mlDsa65PubB64 } : {}),
    ...(mlDsa87PubB64 !== undefined ? { mlDsa87: mlDsa87PubB64 } : {}),
  };

  const privateKey: CxpPrivateKey = {
    v: CXP_VERSION,
    kid,
    alg,
    createdAt,
    ...(ecdsa256PrivB64 !== undefined ? { ecdsaP256: ecdsa256PrivB64 } : {}),
    ...(ed25519PrivB64 !== undefined ? { ed25519: ed25519PrivB64 } : {}),
    ...(ecdsa384PrivB64 !== undefined ? { ecdsaP384: ecdsa384PrivB64 } : {}),
    ...(mlDsa65PrivB64 !== undefined ? { mlDsa65: mlDsa65PrivB64 } : {}),
    ...(mlDsa87PrivB64 !== undefined ? { mlDsa87: mlDsa87PrivB64 } : {}),
  };

  return { kid, alg, publicKey, privateKey };
}

/**
 * Signs a JSON payload using CXP/1.0 (RFC 8785 JCS + hybrid ECDSA-P256 / ML-DSA-65).
 * Automatically falls back from CXP-001 inline HTTP headers to a CXP-001 compact detached
 * JSON receipt envelope whenever inline headers would exceed `maxHeaderBytes` (default 4096 B).
 */
export function signPayload(
  payload: unknown,
  privateKey: CxpPrivateKey,
  options: SignPayloadOptions = {}
): CxpSignedResult {
  if (privateKey.v !== CXP_VERSION) {
    throw new RangeError(`Unsupported CXP key version: ${String(privateKey.v)}`);
  }
  if (!isSupportedAlg(privateKey.alg)) {
    throw new RangeError(`Unsupported CXP algorithm: ${String(privateKey.alg)}`);
  }

  const maxHeaderBytes = options.maxHeaderBytes ?? DEFAULT_MAX_HEADER_BYTES;
  if (maxHeaderBytes <= 0 || maxHeaderBytes > MAX_ALLOWED_HEADER_BYTES) {
    throw new RangeError(
      `maxHeaderBytes must be between 1 and ${MAX_ALLOWED_HEADER_BYTES} bytes (got ${maxHeaderBytes})`
    );
  }

  const ts = options.timestamp ?? new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  if (parseStrictRfc3339UtcMs(ts) === null) {
    throw new RangeError(`Invalid RFC 3339 UTC timestamp: "${ts}"`);
  }
  if (!SAFE_TOKEN_REGEX.test(privateKey.kid)) {
    throw new RangeError(`Invalid CXP key identifier (kid): "${privateKey.kid}"`);
  }
  const nonce = options.nonce ?? `cxp_nonce_${randomBytes(12).toString('hex')}`;
  if (!SAFE_TOKEN_REGEX.test(nonce) || nonce.length < 8) {
    throw new RangeError(`Invalid CXP nonce (must be 8-128 safe ASCII characters): "${nonce}"`);
  }
  const { canonicalPayload, payloadSha256 } = computePayloadHash(payload);

  const estimatedInlineBytes = estimateInlineHeaderBytes(
    privateKey.kid,
    privateKey.alg,
    ts,
    nonce,
    payloadSha256
  );
  const headerFallbackTriggered = options.forceDetached === true || estimatedInlineBytes > maxHeaderBytes;
  const mode: CxpMode = headerFallbackTriggered ? 'detached' : 'inline';

  const context: CxpSigningContext = {
    alg: privateKey.alg,
    kid: privateKey.kid,
    mode,
    nonce,
    payload_sha256: payloadSha256,
    ts,
    v: CXP_VERSION,
  };
  const { signingInput } = computeSigningInput(context);

  let ecdsa256SigB64: string | undefined;
  let ed25519SigB64: string | undefined;
  let ecdsa384SigB64: string | undefined;
  let mlDsa65SigB64: string | undefined;
  let mlDsa87SigB64: string | undefined;

  if (algRequiresEcdsaP256(privateKey.alg)) {
    if (!privateKey.ecdsaP256) {
      throw new Error(`Private key missing ecdsaP256 material for algorithm ${privateKey.alg}`);
    }
    const keyObj = createPrivateKey({
      key: Buffer.from(fromBase64Url(privateKey.ecdsaP256)),
      format: 'der',
      type: 'pkcs8',
    });
    assertEcCurve(keyObj, 'prime256v1', 'ECDSA-P256 private');
    const rawSig = nodeSign('sha256', Buffer.from(signingInput), {
      key: keyObj,
      dsaEncoding: 'ieee-p1363',
    });
    if (rawSig.length !== ECDSA_P256_SIG_BYTES) {
      throw new Error(`Unexpected ECDSA-P256 signature length: ${rawSig.length}`);
    }
    ecdsa256SigB64 = toBase64Url(rawSig);
  }

  if (algRequiresEd25519(privateKey.alg)) {
    if (!privateKey.ed25519) {
      throw new Error(`Private key missing ed25519 material for algorithm ${privateKey.alg}`);
    }
    const keyObj = createPrivateKey({
      key: Buffer.from(fromBase64Url(privateKey.ed25519)),
      format: 'der',
      type: 'pkcs8',
    });
    const rawSig = nodeSign(null, Buffer.from(signingInput), keyObj);
    if (rawSig.length !== ED25519_SIG_BYTES) {
      throw new Error(`Unexpected Ed25519 signature length: ${rawSig.length}`);
    }
    ed25519SigB64 = toBase64Url(rawSig);
  }

  if (algRequiresEcdsaP384(privateKey.alg)) {
    if (!privateKey.ecdsaP384) {
      throw new Error(`Private key missing ecdsaP384 material for algorithm ${privateKey.alg}`);
    }
    const keyObj = createPrivateKey({
      key: Buffer.from(fromBase64Url(privateKey.ecdsaP384)),
      format: 'der',
      type: 'pkcs8',
    });
    assertEcCurve(keyObj, 'secp384r1', 'ECDSA-P384 private');
    const rawSig = nodeSign('sha384', Buffer.from(signingInput), {
      key: keyObj,
      dsaEncoding: 'ieee-p1363',
    });
    if (rawSig.length !== ECDSA_P384_SIG_BYTES) {
      throw new Error(`Unexpected ECDSA-P384 signature length: ${rawSig.length}`);
    }
    ecdsa384SigB64 = toBase64Url(rawSig);
  }

  if (algRequiresMlDsa65(privateKey.alg)) {
    if (!privateKey.mlDsa65) {
      throw new Error(`Private key missing mlDsa65 material for algorithm ${privateKey.alg}`);
    }
    const skBytes = fromBase64Url(privateKey.mlDsa65);
    if (skBytes.length !== ML_DSA_65_SECRET_KEY_BYTES) {
      throw new RangeError(`Invalid ML-DSA-65 secret key length: ${skBytes.length}`);
    }
    const mlSig = mlDsa65Sign(skBytes, signingInput, {
      context: CXP_ML_DSA_CONTEXT,
      ...(options.mlDsa65Rnd !== undefined ? { rnd: options.mlDsa65Rnd } : {}),
    });
    mlDsa65SigB64 = toBase64Url(mlSig);
  }

  if (algRequiresMlDsa87(privateKey.alg)) {
    if (!privateKey.mlDsa87) {
      throw new Error(`Private key missing mlDsa87 material for algorithm ${privateKey.alg}`);
    }
    const skBytes = fromBase64Url(privateKey.mlDsa87);
    if (skBytes.length !== ML_DSA_87_SECRET_KEY_BYTES) {
      throw new RangeError(`Invalid ML-DSA-87 secret key length: ${skBytes.length}`);
    }
    const mlSig = mlDsa87Sign(skBytes, signingInput, {
      context: CXP_ML_DSA_CONTEXT,
      ...(options.mlDsa87Rnd !== undefined ? { rnd: options.mlDsa87Rnd } : {}),
    });
    mlDsa87SigB64 = toBase64Url(mlSig);
  }

  if (mode === 'inline') {
    let sigHeader = `v=${CXP_VERSION};ts=${ts};nonce=${nonce};sha256=${payloadSha256}`;
    if (ecdsa256SigB64 !== undefined) {
      sigHeader += `;sig.ecdsa-p256=${ecdsa256SigB64}`;
    }
    if (ed25519SigB64 !== undefined) {
      sigHeader += `;sig.ed25519=${ed25519SigB64}`;
    }
    if (ecdsa384SigB64 !== undefined) {
      sigHeader += `;sig.ecdsa-p384=${ecdsa384SigB64}`;
    }
    if (mlDsa65SigB64 !== undefined) {
      sigHeader += `;sig.ml-dsa-65=${mlDsa65SigB64}`;
    }
    if (mlDsa87SigB64 !== undefined) {
      sigHeader += `;sig.ml-dsa-87=${mlDsa87SigB64}`;
    }
    const headers: CxpHeaders = {
      'X-CXP-Key-Id': privateKey.kid,
      'X-CXP-Alg': privateKey.alg,
      'X-CXP-Sig': sigHeader,
    };
    const headerBytes = measureHeadersBytes(headers);
    if (headerBytes > maxHeaderBytes) {
      throw new Error(`Inline headers (${headerBytes} B) exceeded maxHeaderBytes (${maxHeaderBytes} B)`);
    }
    return {
      v: CXP_VERSION,
      mode: 'inline',
      alg: privateKey.alg,
      kid: privateKey.kid,
      ts,
      nonce,
      payloadSha256,
      canonicalPayload,
      headers,
      headerBytes,
      headerFallbackTriggered: false,
    };
  }

  // CXP-001 Detached Receipt Envelope
  const sigs: CxpSignatureSet = {
    ...(ecdsa256SigB64 !== undefined ? { 'ecdsa-p256': ecdsa256SigB64 } : {}),
    ...(ed25519SigB64 !== undefined ? { ed25519: ed25519SigB64 } : {}),
    ...(ecdsa384SigB64 !== undefined ? { 'ecdsa-p384': ecdsa384SigB64 } : {}),
    ...(mlDsa65SigB64 !== undefined ? { 'ml-dsa-65': mlDsa65SigB64 } : {}),
    ...(mlDsa87SigB64 !== undefined ? { 'ml-dsa-87': mlDsa87SigB64 } : {}),
  };

  const receipt: CxpDetachedReceipt = {
    v: CXP_VERSION,
    mode: 'detached',
    alg: privateKey.alg,
    kid: privateKey.kid,
    ts,
    nonce,
    payload_sha256: payloadSha256,
    sigs,
  };

  const receiptSha256 = sha256Hex(canonicalizeToBytes(receipt));
  const headers: CxpHeaders = {
    'X-CXP-Key-Id': privateKey.kid,
    'X-CXP-Alg': privateKey.alg,
    'X-CXP-Sig': `v=${CXP_VERSION};mode=detached;receipt_sha256=${receiptSha256}`,
  };
  const headerBytes = measureHeadersBytes(headers);

  return {
    v: CXP_VERSION,
    mode: 'detached',
    alg: privateKey.alg,
    kid: privateKey.kid,
    ts,
    nonce,
    payloadSha256,
    canonicalPayload,
    headers,
    headerBytes,
    headerFallbackTriggered: true,
    receipt,
    receiptSha256,
  };
}

/**
 * Verifies a CXP/1.0 signed payload from either CXP-001 inline HTTP headers or a
 * CXP-001 detached JSON receipt envelope (optionally cross-checked against HTTP headers).
 *
 * Security invariants:
 * - Fail-closed on any missing/malformed field, algorithm mismatch, or partial signature failure.
 * - Hybrid suites enforce strict AND semantics (BOTH ECDSA-P256 AND ML-DSA-65 MUST verify).
 */
export function verifyPayload(
  payload: unknown,
  input: CxpVerificationInput,
  publicKey: CxpPublicKey,
  options: VerifyPayloadOptions = {}
): CxpVerificationResult {
  const fail = (
    error: string,
    checks: CxpVerificationChecks = { payloadHashValid: false }
  ): CxpVerificationResult => ({
    valid: false,
    checks,
    error,
  });

  if (publicKey.v !== CXP_VERSION) {
    return fail(`Unsupported public key CXP version: ${String(publicKey.v)}`);
  }
  if (!isSupportedAlg(publicKey.alg)) {
    return fail(`Unsupported public key algorithm: ${String(publicKey.alg)}`);
  }

  let computedPayloadSha256: string;
  try {
    computedPayloadSha256 = computePayloadHash(payload).payloadSha256;
  } catch (err) {
    return fail(`Payload RFC 8785 canonicalization failed: ${(err as Error).message}`);
  }

  const headers = input.headers;
  const receipt = input.receipt;

  let mode: CxpMode;
  let alg: CxpAlgorithm;
  let kid: string;
  let ts: string;
  let nonce: string;
  let claimedPayloadSha256: string;
  let ecdsa256SigB64: string | undefined;
  let ed25519SigB64: string | undefined;
  let ecdsa384SigB64: string | undefined;
  let mlDsa65SigB64: string | undefined;
  let mlDsa87SigB64: string | undefined;
  let receiptHashValid: boolean | undefined;

  if (receipt !== undefined) {
    if (receipt.v !== CXP_VERSION) {
      return fail(`Unsupported receipt version: ${String(receipt.v)}`);
    }
    if (receipt.mode !== 'detached') {
      return fail(`Invalid detached receipt mode: ${String(receipt.mode)}`);
    }
    if (!isSupportedAlg(receipt.alg)) {
      return fail(`Unsupported receipt algorithm: ${String(receipt.alg)}`);
    }
    mode = 'detached';
    alg = receipt.alg;
    kid = receipt.kid;
    ts = receipt.ts;
    nonce = receipt.nonce;
    claimedPayloadSha256 = receipt.payload_sha256;
    if (
      receipt.sigs === null ||
      typeof receipt.sigs !== 'object' ||
      Array.isArray(receipt.sigs)
    ) {
      return fail('Invalid detached receipt signature set');
    }
    const allowedReceiptSigs = expectedSignatureKeys(alg);
    for (const sigKey of Object.keys(receipt.sigs)) {
      if (!allowedReceiptSigs.has(sigKey)) {
        return fail(`Unexpected ${sigKey} signature for algorithm ${alg}`);
      }
    }
    ecdsa256SigB64 = receipt.sigs?.['ecdsa-p256'];
    ed25519SigB64 = receipt.sigs?.['ed25519'];
    ecdsa384SigB64 = receipt.sigs?.['ecdsa-p384'];
    mlDsa65SigB64 = receipt.sigs?.['ml-dsa-65'];
    mlDsa87SigB64 = receipt.sigs?.['ml-dsa-87'];

    if (headers !== undefined) {
      const hdrKid = getHeaderCaseInsensitive(headers, 'X-CXP-Key-Id');
      const hdrAlg = getHeaderCaseInsensitive(headers, 'X-CXP-Alg');
      const hdrSig = getHeaderCaseInsensitive(headers, 'X-CXP-Sig');
      if (!hdrKid || !hdrAlg || !hdrSig) {
        return fail('Missing required detached CXP headers (X-CXP-Key-Id, X-CXP-Alg, X-CXP-Sig)');
      }
      if (hdrKid !== kid) {
        return fail(`Header X-CXP-Key-Id (${hdrKid}) does not match receipt kid (${kid})`);
      }
      if (hdrAlg !== alg) {
        return fail(`Header X-CXP-Alg (${hdrAlg}) does not match receipt alg (${alg})`);
      }
      let parsed: Record<string, string>;
      try {
        parsed = parseCxpSigHeader(hdrSig);
      } catch (err) {
        return fail(`Malformed X-CXP-Sig header: ${(err as Error).message}`);
      }
      if (parsed.v !== CXP_VERSION || parsed.mode !== 'detached' || !parsed.receipt_sha256) {
        return fail('X-CXP-Sig header does not declare v=1.0 and detached receipt_sha256');
      }
      let computedReceiptHash: string;
      try {
        computedReceiptHash = sha256Hex(canonicalizeToBytes(receipt));
      } catch (err) {
        return fail(`Detached receipt canonicalization failed: ${(err as Error).message}`);
      }
      receiptHashValid = constantTimeStringEqual(parsed.receipt_sha256, computedReceiptHash);
      if (!receiptHashValid) {
        return fail('Detached receipt SHA-256 does not match X-CXP-Sig receipt_sha256', {
          payloadHashValid: false,
          receiptHashValid: false,
        });
      }
    }
  } else if (headers !== undefined) {
    const hdrKid = getHeaderCaseInsensitive(headers, 'X-CXP-Key-Id');
    const hdrAlg = getHeaderCaseInsensitive(headers, 'X-CXP-Alg');
    const hdrSig = getHeaderCaseInsensitive(headers, 'X-CXP-Sig');
    if (!hdrKid || !hdrAlg || !hdrSig) {
      return fail('Missing required CXP-001 headers (X-CXP-Key-Id, X-CXP-Alg, X-CXP-Sig)');
    }
    if (!isSupportedAlg(hdrAlg)) {
      return fail(`Unsupported X-CXP-Alg header: ${hdrAlg}`);
    }
    let parsed: Record<string, string>;
    try {
      parsed = parseCxpSigHeader(hdrSig);
    } catch (err) {
      return fail(`Malformed X-CXP-Sig header: ${(err as Error).message}`);
    }
    if (parsed.v !== CXP_VERSION) {
      return fail(`Unsupported X-CXP-Sig version: ${String(parsed.v)}`);
    }
    if (parsed.mode === 'detached') {
      return fail('X-CXP-Sig indicates mode=detached, but no CXP-001 detached receipt was provided');
    }
    if (!parsed.ts || !parsed.nonce || !parsed.sha256) {
      return fail('Missing required parameters (ts, nonce, sha256) in X-CXP-Sig header');
    }
    const allowedHeaderSigs = expectedSignatureKeys(hdrAlg);
    for (const paramKey of Object.keys(parsed)) {
      if (paramKey.startsWith('sig.') && !allowedHeaderSigs.has(paramKey.slice(4))) {
        return fail(`Unexpected ${paramKey.slice(4)} signature for algorithm ${hdrAlg}`);
      }
    }
    mode = 'inline';
    alg = hdrAlg;
    kid = hdrKid;
    ts = parsed.ts;
    nonce = parsed.nonce;
    claimedPayloadSha256 = parsed.sha256;
    ecdsa256SigB64 = parsed['sig.ecdsa-p256'];
    ed25519SigB64 = parsed['sig.ed25519'];
    ecdsa384SigB64 = parsed['sig.ecdsa-p384'];
    mlDsa65SigB64 = parsed['sig.ml-dsa-65'];
    mlDsa87SigB64 = parsed['sig.ml-dsa-87'];
  } else {
    return fail('Verification requires either CXP-001 headers or a CXP-001 detached receipt');
  }

  if (alg !== publicKey.alg) {
    return fail(`Algorithm mismatch: message claims ${alg}, key is bound to ${publicKey.alg}`);
  }
  if (kid !== publicKey.kid) {
    return fail(`Key ID mismatch: message claims ${kid}, public key is ${publicKey.kid}`);
  }

  // Enforce CXP-001 §3.2.3: unexpected signature components MUST NOT accompany any suite
  if (!algRequiresEcdsaP256(alg) && ecdsa256SigB64 !== undefined) {
    return fail(`Unexpected ecdsa-p256 signature present for algorithm ${alg}`);
  }
  if (!algRequiresEd25519(alg) && ed25519SigB64 !== undefined) {
    return fail(`Unexpected ed25519 signature present for algorithm ${alg}`);
  }
  if (!algRequiresEcdsaP384(alg) && ecdsa384SigB64 !== undefined) {
    return fail(`Unexpected ecdsa-p384 signature present for algorithm ${alg}`);
  }
  if (!algRequiresMlDsa65(alg) && mlDsa65SigB64 !== undefined) {
    return fail(`Unexpected ml-dsa-65 signature present for algorithm ${alg}`);
  }
  if (!algRequiresMlDsa87(alg) && mlDsa87SigB64 !== undefined) {
    return fail(`Unexpected ml-dsa-87 signature present for algorithm ${alg}`);
  }

  const parsedTs = parseStrictRfc3339UtcMs(ts);
  if (parsedTs === null) {
    return fail(`Invalid RFC 3339 UTC timestamp: ${ts}`);
  }
  if (options.maxClockSkewSeconds !== undefined) {
    const nowMs = options.nowMs ?? Date.now();
    const skewSec = Math.abs(nowMs - parsedTs) / 1000;
    if (skewSec > options.maxClockSkewSeconds) {
      return fail(`Timestamp skew (${skewSec.toFixed(1)}s) exceeds maxClockSkewSeconds (${options.maxClockSkewSeconds}s)`);
    }
  }
  const payloadHashValid = constantTimeStringEqual(claimedPayloadSha256, computedPayloadSha256);
  if (!payloadHashValid) {
    return fail('Payload SHA-256 mismatch (payload was modified or canonicalization diverged)', {
      payloadHashValid: false,
      ...(receiptHashValid !== undefined ? { receiptHashValid } : {}),
    });
  }

  const context: CxpSigningContext = {
    alg,
    kid,
    mode,
    nonce,
    payload_sha256: claimedPayloadSha256,
    ts,
    v: CXP_VERSION,
  };
  let signingInput: Uint8Array;
  try {
    signingInput = computeSigningInput(context).signingInput;
  } catch (err) {
    return fail(`Signing input canonicalization failed: ${(err as Error).message}`, {
      payloadHashValid: true,
      ...(receiptHashValid !== undefined ? { receiptHashValid } : {}),
    });
  }

  let ecdsaP256Valid: boolean | undefined;
  let ed25519Valid: boolean | undefined;
  let ecdsaP384Valid: boolean | undefined;
  let mlDsa65Valid: boolean | undefined;
  let mlDsa87Valid: boolean | undefined;

  if (algRequiresEcdsaP256(alg)) {
    if (!publicKey.ecdsaP256 || !ecdsa256SigB64) {
      return fail('Missing ECDSA-P256 public key or signature component', {
        payloadHashValid: true,
        ...(receiptHashValid !== undefined ? { receiptHashValid } : {}),
        ecdsaP256Valid: false,
      });
    }
    try {
      const sigBytes = fromBase64Url(ecdsa256SigB64);
      if (sigBytes.length !== ECDSA_P256_SIG_BYTES) {
        ecdsaP256Valid = false;
      } else {
        const keyObj = createPublicKey({
          key: Buffer.from(fromBase64Url(publicKey.ecdsaP256)),
          format: 'der',
          type: 'spki',
        });
        assertEcCurve(keyObj, 'prime256v1', 'ECDSA-P256 public');
        ecdsaP256Valid = nodeVerify(
          'sha256',
          Buffer.from(signingInput),
          { key: keyObj, dsaEncoding: 'ieee-p1363' },
          Buffer.from(sigBytes)
        );
      }
    } catch {
      ecdsaP256Valid = false;
    }
  }

  if (algRequiresEd25519(alg)) {
    if (!publicKey.ed25519 || !ed25519SigB64) {
      return fail('Missing Ed25519 public key or signature component', {
        payloadHashValid: true,
        ...(receiptHashValid !== undefined ? { receiptHashValid } : {}),
        ed25519Valid: false,
      });
    }
    try {
      const sigBytes = fromBase64Url(ed25519SigB64);
      if (sigBytes.length !== ED25519_SIG_BYTES) {
        ed25519Valid = false;
      } else {
        const keyObj = createPublicKey({
          key: Buffer.from(fromBase64Url(publicKey.ed25519)),
          format: 'der',
          type: 'spki',
        });
        ed25519Valid = nodeVerify(null, Buffer.from(signingInput), keyObj, Buffer.from(sigBytes));
      }
    } catch {
      ed25519Valid = false;
    }
  }

  if (algRequiresEcdsaP384(alg)) {
    if (!publicKey.ecdsaP384 || !ecdsa384SigB64) {
      return fail('Missing ECDSA-P384 public key or signature component', {
        payloadHashValid: true,
        ...(receiptHashValid !== undefined ? { receiptHashValid } : {}),
        ecdsaP384Valid: false,
      });
    }
    try {
      const sigBytes = fromBase64Url(ecdsa384SigB64);
      if (sigBytes.length !== ECDSA_P384_SIG_BYTES) {
        ecdsaP384Valid = false;
      } else {
        const keyObj = createPublicKey({
          key: Buffer.from(fromBase64Url(publicKey.ecdsaP384)),
          format: 'der',
          type: 'spki',
        });
        assertEcCurve(keyObj, 'secp384r1', 'ECDSA-P384 public');
        ecdsaP384Valid = nodeVerify(
          'sha384',
          Buffer.from(signingInput),
          { key: keyObj, dsaEncoding: 'ieee-p1363' },
          Buffer.from(sigBytes)
        );
      }
    } catch {
      ecdsaP384Valid = false;
    }
  }

  if (algRequiresMlDsa65(alg)) {
    if (!publicKey.mlDsa65 || !mlDsa65SigB64) {
      return fail('Missing ML-DSA-65 public key or signature component', {
        payloadHashValid: true,
        ...(receiptHashValid !== undefined ? { receiptHashValid } : {}),
        ...(ecdsaP256Valid !== undefined ? { ecdsaP256Valid } : {}),
        mlDsa65Valid: false,
      });
    }
    try {
      const pkBytes = fromBase64Url(publicKey.mlDsa65);
      const sigBytes = fromBase64Url(mlDsa65SigB64);
      if (pkBytes.length !== ML_DSA_65_PUBLIC_KEY_BYTES || sigBytes.length !== ML_DSA_65_SIGNATURE_BYTES) {
        mlDsa65Valid = false;
      } else {
        mlDsa65Valid = mlDsa65Verify(pkBytes, signingInput, sigBytes, CXP_ML_DSA_CONTEXT);
      }
    } catch {
      mlDsa65Valid = false;
    }
  }

  if (algRequiresMlDsa87(alg)) {
    if (!publicKey.mlDsa87 || !mlDsa87SigB64) {
      return fail('Missing ML-DSA-87 public key or signature component', {
        payloadHashValid: true,
        ...(receiptHashValid !== undefined ? { receiptHashValid } : {}),
        ...(ecdsaP384Valid !== undefined ? { ecdsaP384Valid } : {}),
        mlDsa87Valid: false,
      });
    }
    try {
      const pkBytes = fromBase64Url(publicKey.mlDsa87);
      const sigBytes = fromBase64Url(mlDsa87SigB64);
      if (pkBytes.length !== ML_DSA_87_PUBLIC_KEY_BYTES || sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES) {
        mlDsa87Valid = false;
      } else {
        mlDsa87Valid = mlDsa87Verify(pkBytes, signingInput, sigBytes, CXP_ML_DSA_CONTEXT);
      }
    } catch {
      mlDsa87Valid = false;
    }
  }

  const checks: CxpVerificationChecks = {
    payloadHashValid: true,
    ...(receiptHashValid !== undefined ? { receiptHashValid } : {}),
    ...(ecdsaP256Valid !== undefined ? { ecdsaP256Valid } : {}),
    ...(ed25519Valid !== undefined ? { ed25519Valid } : {}),
    ...(ecdsaP384Valid !== undefined ? { ecdsaP384Valid } : {}),
    ...(mlDsa65Valid !== undefined ? { mlDsa65Valid } : {}),
    ...(mlDsa87Valid !== undefined ? { mlDsa87Valid } : {}),
  };

  const allValid =
    (ecdsaP256Valid === undefined || ecdsaP256Valid) &&
    (ed25519Valid === undefined || ed25519Valid) &&
    (ecdsaP384Valid === undefined || ecdsaP384Valid) &&
    (mlDsa65Valid === undefined || mlDsa65Valid) &&
    (mlDsa87Valid === undefined || mlDsa87Valid);

  if (allValid && options.isReplayNonce !== undefined && options.isReplayNonce(nonce, kid)) {
    return {
      valid: false,
      mode,
      alg,
      kid,
      ts,
      nonce,
      payloadSha256: claimedPayloadSha256,
      checks,
      error: `Replay detected: nonce ${nonce} already consumed for kid ${kid}`,
    };
  }

  if (!allValid) {
    const failedParts: string[] = [];
    if (ecdsaP256Valid === false) failedParts.push('ecdsa-p256');
    if (ed25519Valid === false) failedParts.push('ed25519');
    if (ecdsaP384Valid === false) failedParts.push('ecdsa-p384');
    if (mlDsa65Valid === false) failedParts.push('ml-dsa-65');
    if (mlDsa87Valid === false) failedParts.push('ml-dsa-87');
    return {
      valid: false,
      mode,
      alg,
      kid,
      ts,
      nonce,
      payloadSha256: claimedPayloadSha256,
      checks,
      error: `Signature verification failed for component(s): ${failedParts.join(', ')}`,
    };
  }

  return {
    valid: true,
    mode,
    alg,
    kid,
    ts,
    nonce,
    payloadSha256: claimedPayloadSha256,
    checks,
  };
}

export interface CxpSigner {
  readonly kid: string;
  readonly alg: CxpAlgorithm;
  signBytes(signingInput: Uint8Array): Promise<CxpSignatureSet>;
}

/**
 * Signs an arbitrary JSON object under an explicit CXP/1.0 ASCII domain separator
 * (e.g. "CXP-DELEGATION/1.0\\n", "CXP-MANDATE/1.0\\n", "CXP-RECEIPT/1.0\\n")
 * using RFC 8785 (JCS) canonicalization and strict hybrid dual-signing.
 */
export function signCanonicalObject(
  domainPrefix: string,
  body: unknown,
  privateKey: CxpPrivateKey
): { readonly canonical: string; readonly sha256: string; readonly sigs: CxpSignatureSet } {
  if (!domainPrefix || !domainPrefix.endsWith('\n')) {
    throw new RangeError('domainPrefix must be a non-empty string ending with "\\n"');
  }
  if (!isSupportedAlg(privateKey.alg)) {
    throw new RangeError(`Unsupported algorithm: ${String(privateKey.alg)}`);
  }
  const canonical = canonicalize(body);
  const bodyBytes = textEncoder.encode(canonical);
  const sha256 = sha256Hex(bodyBytes);
  const prefixBytes = textEncoder.encode(domainPrefix);
  const signingInput = new Uint8Array(prefixBytes.length + bodyBytes.length);
  signingInput.set(prefixBytes, 0);
  signingInput.set(bodyBytes, prefixBytes.length);

  let ecdsa256SigB64: string | undefined;
  let ed25519SigB64: string | undefined;
  let ecdsa384SigB64: string | undefined;
  let mlDsa65SigB64: string | undefined;
  let mlDsa87SigB64: string | undefined;

  if (algRequiresEcdsaP256(privateKey.alg)) {
    if (!privateKey.ecdsaP256) {
      throw new Error(`Private key missing ecdsaP256 material for algorithm ${privateKey.alg}`);
    }
    const keyObj = createPrivateKey({
      key: Buffer.from(fromBase64Url(privateKey.ecdsaP256)),
      format: 'der',
      type: 'pkcs8',
    });
    assertEcCurve(keyObj, 'prime256v1', 'ECDSA-P256 private');
    const sigBuf = nodeSign('sha256', Buffer.from(signingInput), {
      key: keyObj,
      dsaEncoding: 'ieee-p1363',
    });
    ecdsa256SigB64 = toBase64Url(sigBuf);
  }

  if (algRequiresEd25519(privateKey.alg)) {
    if (!privateKey.ed25519) {
      throw new Error(`Private key missing ed25519 material for algorithm ${privateKey.alg}`);
    }
    const keyObj = createPrivateKey({
      key: Buffer.from(fromBase64Url(privateKey.ed25519)),
      format: 'der',
      type: 'pkcs8',
    });
    const sigBuf = nodeSign(null, Buffer.from(signingInput), keyObj);
    ed25519SigB64 = toBase64Url(sigBuf);
  }

  if (algRequiresEcdsaP384(privateKey.alg)) {
    if (!privateKey.ecdsaP384) {
      throw new Error(`Private key missing ecdsaP384 material for algorithm ${privateKey.alg}`);
    }
    const keyObj = createPrivateKey({
      key: Buffer.from(fromBase64Url(privateKey.ecdsaP384)),
      format: 'der',
      type: 'pkcs8',
    });
    assertEcCurve(keyObj, 'secp384r1', 'ECDSA-P384 private');
    const sigBuf = nodeSign('sha384', Buffer.from(signingInput), {
      key: keyObj,
      dsaEncoding: 'ieee-p1363',
    });
    ecdsa384SigB64 = toBase64Url(sigBuf);
  }

  if (algRequiresMlDsa65(privateKey.alg)) {
    if (!privateKey.mlDsa65) {
      throw new Error(`Private key missing mlDsa65 material for algorithm ${privateKey.alg}`);
    }
    const skBytes = fromBase64Url(privateKey.mlDsa65);
    const mlSig = mlDsa65Sign(skBytes, signingInput, { context: CXP_ML_DSA_CONTEXT });
    mlDsa65SigB64 = toBase64Url(mlSig);
  }

  if (algRequiresMlDsa87(privateKey.alg)) {
    if (!privateKey.mlDsa87) {
      throw new Error(`Private key missing mlDsa87 material for algorithm ${privateKey.alg}`);
    }
    const skBytes = fromBase64Url(privateKey.mlDsa87);
    const mlSig = mlDsa87Sign(skBytes, signingInput, { context: CXP_ML_DSA_CONTEXT });
    mlDsa87SigB64 = toBase64Url(mlSig);
  }

  const sigs: CxpSignatureSet = {
    ...(ecdsa256SigB64 !== undefined ? { 'ecdsa-p256': ecdsa256SigB64 } : {}),
    ...(ed25519SigB64 !== undefined ? { ed25519: ed25519SigB64 } : {}),
    ...(ecdsa384SigB64 !== undefined ? { 'ecdsa-p384': ecdsa384SigB64 } : {}),
    ...(mlDsa65SigB64 !== undefined ? { 'ml-dsa-65': mlDsa65SigB64 } : {}),
    ...(mlDsa87SigB64 !== undefined ? { 'ml-dsa-87': mlDsa87SigB64 } : {}),
  };

  return { canonical, sha256, sigs };
}

/**
 * Verifies a domain-separated canonical signature set under strict logical AND.
 */
export function verifyCanonicalObject(
  domainPrefix: string,
  body: unknown,
  sigs: CxpSignatureSet,
  publicKey: CxpPublicKey
): { readonly valid: boolean; readonly sha256?: string; readonly error?: string } {
  if (!domainPrefix || !domainPrefix.endsWith('\n')) {
    return { valid: false, error: 'Invalid domainPrefix' };
  }
  if (!isSupportedAlg(publicKey.alg)) {
    return { valid: false, error: `Unsupported algorithm: ${String(publicKey.alg)}` };
  }

  let bodyBytes: Uint8Array;
  let sha256: string;
  try {
    bodyBytes = canonicalizeToBytes(body);
    sha256 = sha256Hex(bodyBytes);
  } catch (err) {
    return { valid: false, error: `Canonicalization failed: ${(err as Error).message}` };
  }

  if (sigs === null || typeof sigs !== 'object' || Array.isArray(sigs)) {
    return { valid: false, sha256, error: 'Invalid signature set' };
  }
  const allowedSigs = expectedSignatureKeys(publicKey.alg);
  for (const sigKey of Object.keys(sigs)) {
    if (!allowedSigs.has(sigKey)) {
      return { valid: false, sha256, error: `Unexpected ${sigKey} signature for ${publicKey.alg}` };
    }
  }
  for (const sigKey of allowedSigs) {
    if (sigs[sigKey as keyof CxpSignatureSet] === undefined) {
      return { valid: false, sha256, error: `Missing ${sigKey} signature for ${publicKey.alg}` };
    }
  }

  // Strict extraneous-component rejection
  if (!algRequiresEcdsaP256(publicKey.alg) && sigs['ecdsa-p256'] !== undefined) {
    return { valid: false, sha256, error: `Unexpected ecdsa-p256 signature for ${publicKey.alg}` };
  }
  if (!algRequiresEd25519(publicKey.alg) && sigs['ed25519'] !== undefined) {
    return { valid: false, sha256, error: `Unexpected ed25519 signature for ${publicKey.alg}` };
  }
  if (!algRequiresEcdsaP384(publicKey.alg) && sigs['ecdsa-p384'] !== undefined) {
    return { valid: false, sha256, error: `Unexpected ecdsa-p384 signature for ${publicKey.alg}` };
  }
  if (!algRequiresMlDsa65(publicKey.alg) && sigs['ml-dsa-65'] !== undefined) {
    return { valid: false, sha256, error: `Unexpected ml-dsa-65 signature for ${publicKey.alg}` };
  }
  if (!algRequiresMlDsa87(publicKey.alg) && sigs['ml-dsa-87'] !== undefined) {
    return { valid: false, sha256, error: `Unexpected ml-dsa-87 signature for ${publicKey.alg}` };
  }

  const prefixBytes = textEncoder.encode(domainPrefix);
  const signingInput = new Uint8Array(prefixBytes.length + bodyBytes.length);
  signingInput.set(prefixBytes, 0);
  signingInput.set(bodyBytes, prefixBytes.length);

  if (algRequiresEcdsaP256(publicKey.alg)) {
    if (!publicKey.ecdsaP256 || !sigs['ecdsa-p256']) {
      return { valid: false, sha256, error: 'Missing ECDSA-P256 public key or signature' };
    }
    try {
      const sigBytes = fromBase64Url(sigs['ecdsa-p256']);
      if (sigBytes.length !== ECDSA_P256_SIG_BYTES) {
        return { valid: false, sha256, error: 'Invalid ECDSA-P256 signature length' };
      }
      const keyObj = createPublicKey({
        key: Buffer.from(fromBase64Url(publicKey.ecdsaP256)),
        format: 'der',
        type: 'spki',
      });
      assertEcCurve(keyObj, 'prime256v1', 'ECDSA-P256 public');
      const ok = nodeVerify(
        'sha256',
        Buffer.from(signingInput),
        { key: keyObj, dsaEncoding: 'ieee-p1363' },
        Buffer.from(sigBytes)
      );
      if (!ok) return { valid: false, sha256, error: 'ECDSA-P256 signature invalid' };
    } catch {
      return { valid: false, sha256, error: 'ECDSA-P256 signature verification threw' };
    }
  }

  if (algRequiresEd25519(publicKey.alg)) {
    if (!publicKey.ed25519 || !sigs['ed25519']) {
      return { valid: false, sha256, error: 'Missing Ed25519 public key or signature' };
    }
    try {
      const sigBytes = fromBase64Url(sigs['ed25519']);
      if (sigBytes.length !== ED25519_SIG_BYTES) {
        return { valid: false, sha256, error: 'Invalid Ed25519 signature length' };
      }
      const keyObj = createPublicKey({
        key: Buffer.from(fromBase64Url(publicKey.ed25519)),
        format: 'der',
        type: 'spki',
      });
      const ok = nodeVerify(null, Buffer.from(signingInput), keyObj, Buffer.from(sigBytes));
      if (!ok) return { valid: false, sha256, error: 'Ed25519 signature invalid' };
    } catch {
      return { valid: false, sha256, error: 'Ed25519 signature verification threw' };
    }
  }

  if (algRequiresEcdsaP384(publicKey.alg)) {
    if (!publicKey.ecdsaP384 || !sigs['ecdsa-p384']) {
      return { valid: false, sha256, error: 'Missing ECDSA-P384 public key or signature' };
    }
    try {
      const sigBytes = fromBase64Url(sigs['ecdsa-p384']);
      if (sigBytes.length !== ECDSA_P384_SIG_BYTES) {
        return { valid: false, sha256, error: 'Invalid ECDSA-P384 signature length' };
      }
      const keyObj = createPublicKey({
        key: Buffer.from(fromBase64Url(publicKey.ecdsaP384)),
        format: 'der',
        type: 'spki',
      });
      assertEcCurve(keyObj, 'secp384r1', 'ECDSA-P384 public');
      const ok = nodeVerify(
        'sha384',
        Buffer.from(signingInput),
        { key: keyObj, dsaEncoding: 'ieee-p1363' },
        Buffer.from(sigBytes)
      );
      if (!ok) return { valid: false, sha256, error: 'ECDSA-P384 signature invalid' };
    } catch {
      return { valid: false, sha256, error: 'ECDSA-P384 signature verification threw' };
    }
  }

  if (algRequiresMlDsa65(publicKey.alg)) {
    if (!publicKey.mlDsa65 || !sigs['ml-dsa-65']) {
      return { valid: false, sha256, error: 'Missing ML-DSA-65 public key or signature' };
    }
    try {
      const pkBytes = fromBase64Url(publicKey.mlDsa65);
      const sigBytes = fromBase64Url(sigs['ml-dsa-65']);
      if (pkBytes.length !== ML_DSA_65_PUBLIC_KEY_BYTES || sigBytes.length !== ML_DSA_65_SIGNATURE_BYTES) {
        return { valid: false, sha256, error: 'Invalid ML-DSA-65 key or signature length' };
      }
      if (!mlDsa65Verify(pkBytes, signingInput, sigBytes, CXP_ML_DSA_CONTEXT)) {
        return { valid: false, sha256, error: 'ML-DSA-65 signature invalid' };
      }
    } catch {
      return { valid: false, sha256, error: 'ML-DSA-65 signature verification threw' };
    }
  }

  if (algRequiresMlDsa87(publicKey.alg)) {
    if (!publicKey.mlDsa87 || !sigs['ml-dsa-87']) {
      return { valid: false, sha256, error: 'Missing ML-DSA-87 public key or signature' };
    }
    try {
      const pkBytes = fromBase64Url(publicKey.mlDsa87);
      const sigBytes = fromBase64Url(sigs['ml-dsa-87']);
      if (pkBytes.length !== ML_DSA_87_PUBLIC_KEY_BYTES || sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES) {
        return { valid: false, sha256, error: 'Invalid ML-DSA-87 key or signature length' };
      }
      if (!mlDsa87Verify(pkBytes, signingInput, sigBytes, CXP_ML_DSA_CONTEXT)) {
        return { valid: false, sha256, error: 'ML-DSA-87 signature invalid' };
      }
    } catch {
      return { valid: false, sha256, error: 'ML-DSA-87 signature verification threw' };
    }
  }

  return { valid: true, sha256 };
}

/**
 * Wraps an in-memory CxpPrivateKey as an async CxpSigner (drop-in compatible with
 * future AWS KMS, GCP KMS, PKCS#11 HSM, or WebAuthn hardware-key signers).
 */
export function createLocalSigner(privateKey: CxpPrivateKey): CxpSigner {
  if (privateKey.v !== CXP_VERSION) {
    throw new RangeError(`Unsupported CXP key version: ${String(privateKey.v)}`);
  }
  if (!isSupportedAlg(privateKey.alg)) {
    throw new RangeError(`Unsupported CXP algorithm: ${String(privateKey.alg)}`);
  }
  return {
    kid: privateKey.kid,
    alg: privateKey.alg,
    async signBytes(signingInput: Uint8Array): Promise<CxpSignatureSet> {
      let ecdsa256SigB64: string | undefined;
      let ed25519SigB64: string | undefined;
      let ecdsa384SigB64: string | undefined;
      let mlDsa65SigB64: string | undefined;
      let mlDsa87SigB64: string | undefined;

      if (algRequiresEcdsaP256(privateKey.alg) && privateKey.ecdsaP256) {
        const keyObj = createPrivateKey({
          key: Buffer.from(fromBase64Url(privateKey.ecdsaP256)),
          format: 'der',
          type: 'pkcs8',
        });
        assertEcCurve(keyObj, 'prime256v1', 'ECDSA-P256 private');
        ecdsa256SigB64 = toBase64Url(
          nodeSign('sha256', Buffer.from(signingInput), { key: keyObj, dsaEncoding: 'ieee-p1363' })
        );
      }
      if (algRequiresEd25519(privateKey.alg) && privateKey.ed25519) {
        const keyObj = createPrivateKey({
          key: Buffer.from(fromBase64Url(privateKey.ed25519)),
          format: 'der',
          type: 'pkcs8',
        });
        ed25519SigB64 = toBase64Url(nodeSign(null, Buffer.from(signingInput), keyObj));
      }
      if (algRequiresEcdsaP384(privateKey.alg) && privateKey.ecdsaP384) {
        const keyObj = createPrivateKey({
          key: Buffer.from(fromBase64Url(privateKey.ecdsaP384)),
          format: 'der',
          type: 'pkcs8',
        });
        assertEcCurve(keyObj, 'secp384r1', 'ECDSA-P384 private');
        ecdsa384SigB64 = toBase64Url(
          nodeSign('sha384', Buffer.from(signingInput), { key: keyObj, dsaEncoding: 'ieee-p1363' })
        );
      }
      if (algRequiresMlDsa65(privateKey.alg) && privateKey.mlDsa65) {
        mlDsa65SigB64 = toBase64Url(
          mlDsa65Sign(fromBase64Url(privateKey.mlDsa65), signingInput, { context: CXP_ML_DSA_CONTEXT })
        );
      }
      if (algRequiresMlDsa87(privateKey.alg) && privateKey.mlDsa87) {
        mlDsa87SigB64 = toBase64Url(
          mlDsa87Sign(fromBase64Url(privateKey.mlDsa87), signingInput, { context: CXP_ML_DSA_CONTEXT })
        );
      }

      return {
        ...(ecdsa256SigB64 !== undefined ? { 'ecdsa-p256': ecdsa256SigB64 } : {}),
        ...(ed25519SigB64 !== undefined ? { ed25519: ed25519SigB64 } : {}),
        ...(ecdsa384SigB64 !== undefined ? { 'ecdsa-p384': ecdsa384SigB64 } : {}),
        ...(mlDsa65SigB64 !== undefined ? { 'ml-dsa-65': mlDsa65SigB64 } : {}),
        ...(mlDsa87SigB64 !== undefined ? { 'ml-dsa-87': mlDsa87SigB64 } : {}),
      };
    },
  };
}

export const sdkInfo = {
  version: CXP_VERSION,
  defaultAlg: CXP_DEFAULT_ALG,
  mlDsa65Backend: getMlDsa65Backend(),
} as const;
