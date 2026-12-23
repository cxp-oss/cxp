/**
 * @cxp-js/merkle — CXP-001 Verifiable Ledger Merkle Proofs & Signed Tree Heads with no third-party runtime dependencies.
 *
 * Implements:
 * - RFC 6962 / RFC 9162 domain-separated SHA-256 Merkle trees:
 *     Empty tree:   SHA-256("")
 *     Leaf hash:    SHA-256(0x00 || JCS_UTF8(entry))
 *     Node hash:    SHA-256(0x01 || left || right)
 * - Merkle Inclusion Proofs (`generateInclusionProof`, `verifyInclusionProof`)
 * - Merkle Consistency Proofs (`generateConsistencyProof`, `verifyConsistencyProof`)
 * - Hybrid CXP/1.0 Signed Tree Heads (`signTreeHead`, `verifyTreeHead`) using
 *   ECDSA-P256 (IEEE P1363) + NIST FIPS 204 ML-DSA-65 with explicit domain separation (`CXP-STH/1.0\n`).
 *
 * Runtime dependencies: none ("dependencies": {}).
 * SPDX-License-Identifier: MIT
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as nodeSign,
  timingSafeEqual,
  verify as nodeVerify,
} from "node:crypto";
import { canonicalize, canonicalizeToBytes } from "../../canonicalize/src/index.ts";
import {
  CXP_VERSION,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SECRET_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  mlDsa65Sign,
  mlDsa65Verify,
  signCanonicalObject,
  verifyCanonicalObject,
  type CxpAlgorithm,
  type CxpPrivateKey,
  type CxpPublicKey,
  type CxpSignatureSet,
} from "../../sign/src/index.ts";

export const CXP_STH_TYPE = "cxp.ledger.sth" as const;
export const CXP_INCLUSION_PROOF_TYPE = "cxp.ledger.inclusion_proof" as const;
export const CXP_CONSISTENCY_PROOF_TYPE = "cxp.ledger.consistency_proof" as const;
export const CXP_STH_DOMAIN_PREFIX = "CXP-STH/1.0\n" as const;

/** SHA-256("") per RFC 6962 §2.1 */
export const EMPTY_MERKLE_ROOT_HEX =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const LEAF_PREFIX = Uint8Array.from([0x00]);
const NODE_PREFIX = Uint8Array.from([0x01]);
const EMPTY_MERKLE_ROOT_BYTES = Buffer.from(EMPTY_MERKLE_ROOT_HEX, "hex");
const HEX_64_REGEX = /^[0-9a-f]{64}(?![\s\S])/;
const B64URL_REGEX = /^[A-Za-z0-9_-]+(?![\s\S])/;
const RFC3339_UTC_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z(?![\s\S])/;
const ECDSA_P256_SIG_BYTES = 64;
const ED25519_SIG_BYTES = 64;
const MAX_SAFE_TREE_SIZE = 0x7fffffff; // 2^31 - 1 safe bit-shift bound

const textEncoder = new TextEncoder();
const CXP_ML_DSA_CONTEXT = textEncoder.encode("CXP-1.0");

export interface MerkleTree {
  readonly treeSize: number;
  readonly rootHash: string;
  readonly leafHashes: readonly string[];
}

export interface MerkleInclusionProof {
  readonly v: typeof CXP_VERSION;
  readonly type: typeof CXP_INCLUSION_PROOF_TYPE;
  readonly ledger_id: string;
  readonly tree_size: number;
  readonly leaf_index: number;
  readonly leaf_hash: string;
  readonly root_hash: string;
  readonly audit_path: readonly string[];
}

export interface MerkleConsistencyProof {
  readonly v: typeof CXP_VERSION;
  readonly type: typeof CXP_CONSISTENCY_PROOF_TYPE;
  readonly ledger_id: string;
  readonly first_size: number;
  readonly second_size: number;
  readonly first_root: string;
  readonly second_root: string;
  readonly consistency_path: readonly string[];
}

export interface SignedTreeHeadBody {
  readonly alg: CxpAlgorithm;
  readonly kid: string;
  readonly ledger_id: string;
  readonly root_hash: string;
  readonly tree_size: number;
  readonly ts: string;
  readonly type: typeof CXP_STH_TYPE;
  readonly v: typeof CXP_VERSION;
}

export interface SignedTreeHead extends SignedTreeHeadBody {
  readonly sigs: CxpSignatureSet;
}

export interface SignTreeHeadOptions {
  readonly ledgerId: string;
  readonly treeSize: number;
  readonly rootHash: string;
  readonly timestamp?: string;
  /** Optional 32-byte deterministic ML-DSA-65 randomness for KAT generation. */
  readonly mlDsa65Rnd?: Uint8Array;
}

export interface VerifyTreeHeadResult {
  readonly valid: boolean;
  readonly alg?: CxpAlgorithm;
  readonly kid?: string;
  readonly ledgerId?: string;
  readonly treeSize?: number;
  readonly rootHash?: string;
  readonly checks: {
    readonly ecdsaP256Valid?: boolean;
    readonly ed25519Valid?: boolean;
    readonly mlDsa65Valid?: boolean;
  };
  readonly error?: string;
}

// ---------------------------------------------------------------------------
// Low-Level Domain-Separated Hash & Power-of-Two Helpers
// ---------------------------------------------------------------------------

function sha256(parts: readonly Uint8Array[]): Buffer {
  const hash = createHash("sha256");
  for (let i = 0; i < parts.length; i++) {
    hash.update(parts[i]!);
  }
  return hash.digest();
}

function hashNodeBytes(left: Uint8Array, right: Uint8Array): Buffer {
  return sha256([NODE_PREFIX, left, right]);
}

function parseHex32(hex: string): Buffer | null {
  if (!HEX_64_REGEX.test(hex)) {
    return null;
  }
  return Buffer.from(hex, "hex");
}

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function assertP256KeyCurve(keyObj: import("node:crypto").KeyObject, label: string): void {
  if (
    keyObj.asymmetricKeyType !== "ec" ||
    keyObj.asymmetricKeyDetails?.namedCurve !== "prime256v1"
  ) {
    throw new RangeError(`${label} key must be an EC key on curve prime256v1`);
  }
}

function fromBase64UrlStrict(encoded: string): Uint8Array | null {
  if (encoded.length === 0 || !B64URL_REGEX.test(encoded)) {
    return null;
  }
  const buf = Buffer.from(encoded, "base64url");
  if (buf.toString("base64url") !== encoded) {
    return null;
  }
  return new Uint8Array(buf);
}

/**
 * Largest power of two strictly less than `n` (requires `n >= 2`).
 */
function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;
  while ((k << 1) < n) {
    k <<= 1;
  }
  return k;
}

function isPowerOfTwo(n: number): boolean {
  return n > 0 && (n & (n - 1)) === 0;
}

function algRequiresEcdsa(alg: CxpAlgorithm): boolean {
  return alg === "hybrid-ecdsa-p256-mldsa65" || alg === "ecdsa-p256";
}

function algRequiresEd25519(alg: CxpAlgorithm): boolean {
  return alg === "ed25519";
}

function algRequiresMlDsa65(alg: CxpAlgorithm): boolean {
  return alg === "hybrid-ecdsa-p256-mldsa65" || alg === "mldsa65";
}

function isSupportedAlg(alg: string): alg is CxpAlgorithm {
  return alg === "ecdsa-p256" || alg === "ed25519" || alg === "hybrid-ecdsa-p256-mldsa65" || alg === "mldsa65";
}

// ---------------------------------------------------------------------------
// Core Merkle Tree Construction (RFC 6962 / RFC 9162)
// ---------------------------------------------------------------------------

/**
 * Computes the domain-separated CXP-001 Merkle Leaf Hash:
 *   leaf_hash = SHA-256(0x00 || JCS_UTF8(entry))
 *
 * When `entry` is already a `Uint8Array`, hashes `0x00 || entry` directly.
 */
export function computeLeafHash(entry: unknown): string {
  const bytes = entry instanceof Uint8Array ? entry : canonicalizeToBytes(entry);
  return sha256([LEAF_PREFIX, bytes]).toString("hex");
}

/**
 * Computes the domain-separated CXP-001 interior node hash:
 *   node_hash = SHA-256(0x01 || left || right)
 */
export function computeNodeHash(leftHex: string, rightHex: string): string {
  const left = parseHex32(leftHex);
  const right = parseHex32(rightHex);
  if (!left || !right) {
    throw new RangeError("Node hash inputs MUST be 64-character lowercase hex SHA-256 digests");
  }
  return hashNodeBytes(left, right).toString("hex");
}

/**
 * Computes the Merkle Tree Hash (MTH) over a slice of pre-computed 32-byte leaf hashes.
 */
function computeMthBytes(leaves: readonly Buffer[], start: number, end: number): Buffer {
  const n = end - start;
  if (n === 0) {
    return EMPTY_MERKLE_ROOT_BYTES;
  }
  if (n === 1) {
    return leaves[start]!;
  }
  const k = largestPowerOfTwoLessThan(n);
  const left = computeMthBytes(leaves, start, start + k);
  const right = computeMthBytes(leaves, start + k, end);
  return hashNodeBytes(left, right);
}

/**
 * Builds an immutable RFC 6962/9162 Merkle tree from JSON ledger entries (or pre-computed leaf hashes
 * when `options.prehashed === true`).
 */
export function buildMerkleTree(
  entries: readonly unknown[],
  options: { readonly prehashed?: boolean } = {}
): MerkleTree {
  const leafHashes: string[] = new Array(entries.length);
  const leafBuffers: Buffer[] = new Array(entries.length);

  for (let i = 0; i < entries.length; i++) {
    if (options.prehashed) {
      const hex = String(entries[i]);
      const buf = parseHex32(hex);
      if (!buf) {
        throw new RangeError(`Invalid prehashed leaf digest at index ${i}: ${hex}`);
      }
      leafHashes[i] = hex;
      leafBuffers[i] = buf;
    } else {
      const hex = computeLeafHash(entries[i]);
      leafHashes[i] = hex;
      leafBuffers[i] = Buffer.from(hex, "hex");
    }
  }

  const rootBytes = computeMthBytes(leafBuffers, 0, leafBuffers.length);
  return {
    treeSize: leafHashes.length,
    rootHash: rootBytes.toString("hex"),
    leafHashes,
  };
}

// ---------------------------------------------------------------------------
// Merkle Inclusion Proofs (RFC 6962 §2.1.1 / RFC 9162 §2.1.3)
// ---------------------------------------------------------------------------

function buildAuditPath(
  leafIndex: number,
  leaves: readonly Buffer[],
  start: number,
  end: number
): string[] {
  const n = end - start;
  if (n <= 1) {
    return [];
  }
  const k = largestPowerOfTwoLessThan(n);
  if (leafIndex < k) {
    const sub = buildAuditPath(leafIndex, leaves, start, start + k);
    sub.push(computeMthBytes(leaves, start + k, end).toString("hex"));
    return sub;
  }
  const sub = buildAuditPath(leafIndex - k, leaves, start + k, end);
  sub.push(computeMthBytes(leaves, start, start + k).toString("hex"));
  return sub;
}

/**
 * Generates a CXP-001 Merkle Inclusion Proof for `leafIndex` in `tree`.
 */
export function generateInclusionProof(
  tree: MerkleTree,
  leafIndex: number,
  ledgerId = "default"
): MerkleInclusionProof {
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= tree.treeSize) {
    throw new RangeError(
      `leafIndex (${leafIndex}) out of bounds for treeSize (${tree.treeSize})`
    );
  }
  const leafBuffers = tree.leafHashes.map((h) => Buffer.from(h, "hex"));
  const auditPath = buildAuditPath(leafIndex, leafBuffers, 0, leafBuffers.length);

  return {
    v: CXP_VERSION,
    type: CXP_INCLUSION_PROOF_TYPE,
    ledger_id: ledgerId,
    tree_size: tree.treeSize,
    leaf_index: leafIndex,
    leaf_hash: tree.leafHashes[leafIndex]!,
    root_hash: tree.rootHash,
    audit_path: auditPath,
  };
}

/**
 * Verifies a CXP-001 Merkle Inclusion Proof per RFC 9162 §2.1.3.2.
 * Optionally cross-checks `expectedRootHash` and/or raw `leafEntry` (canonicalized via RFC 8785).
 */
export function verifyInclusionProof(
  proof: MerkleInclusionProof,
  options: {
    readonly expectedRootHash?: string;
    readonly leafEntry?: unknown;
  } = {}
): boolean {
  if (
    proof.v !== CXP_VERSION ||
    proof.type !== CXP_INCLUSION_PROOF_TYPE ||
    !Number.isInteger(proof.tree_size) ||
    !Number.isInteger(proof.leaf_index) ||
    proof.tree_size <= 0 ||
    proof.tree_size > MAX_SAFE_TREE_SIZE ||
    proof.leaf_index < 0 ||
    proof.leaf_index >= proof.tree_size
  ) {
    return false;
  }

  const leafBuf = parseHex32(proof.leaf_hash);
  const rootBuf = parseHex32(proof.root_hash);
  if (!leafBuf || !rootBuf) {
    return false;
  }

  if (options.leafEntry !== undefined) {
    const computedLeaf = Buffer.from(computeLeafHash(options.leafEntry), "hex");
    if (!timingSafeEqual(computedLeaf, leafBuf)) {
      return false;
    }
  }

  if (options.expectedRootHash !== undefined) {
    const expectedRoot = parseHex32(options.expectedRootHash);
    if (!expectedRoot || !timingSafeEqual(expectedRoot, rootBuf)) {
      return false;
    }
  }

  let fn = proof.leaf_index;
  let sn = proof.tree_size - 1;
  let r: Buffer = leafBuf;

  for (let i = 0; i < proof.audit_path.length; i++) {
    if (sn === 0) {
      return false;
    }
    const p = parseHex32(proof.audit_path[i]!);
    if (!p) {
      return false;
    }
    if ((fn & 1) === 1 || fn === sn) {
      r = hashNodeBytes(p, r);
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>>= 1;
        sn >>>= 1;
      }
    } else {
      r = hashNodeBytes(r, p);
    }
    fn >>>= 1;
    sn >>>= 1;
  }

  return sn === 0 && timingSafeEqual(r, rootBuf);
}

// ---------------------------------------------------------------------------
// Merkle Consistency Proofs (RFC 6962 §2.1.2 / RFC 9162 §2.1.4)
// ---------------------------------------------------------------------------

function buildSubproof(
  m: number,
  leaves: readonly Buffer[],
  start: number,
  end: number,
  completeSubtree: boolean
): string[] {
  const n = end - start;
  if (m === n) {
    if (completeSubtree) {
      return [];
    }
    return [computeMthBytes(leaves, start, end).toString("hex")];
  }
  const k = largestPowerOfTwoLessThan(n);
  if (m <= k) {
    const sub = buildSubproof(m, leaves, start, start + k, completeSubtree);
    sub.push(computeMthBytes(leaves, start + k, end).toString("hex"));
    return sub;
  }
  const sub = buildSubproof(m - k, leaves, start + k, end, false);
  sub.push(computeMthBytes(leaves, start, start + k).toString("hex"));
  return sub;
}

/**
 * Generates a CXP-001 Merkle Consistency Proof proving that the prefix tree of size
 * `firstSize` is an append-only prefix of `tree` (size `tree.treeSize`).
 */
export function generateConsistencyProof(
  tree: MerkleTree,
  firstSize: number,
  ledgerId = "default"
): MerkleConsistencyProof {
  if (!Number.isInteger(firstSize) || firstSize < 0 || firstSize > tree.treeSize) {
    throw new RangeError(
      `firstSize (${firstSize}) must be an integer in [0, ${tree.treeSize}]`
    );
  }
  const leafBuffers = tree.leafHashes.map((h) => Buffer.from(h, "hex"));
  const firstRoot = computeMthBytes(leafBuffers, 0, firstSize).toString("hex");
  const consistencyPath =
    firstSize === 0 || firstSize === tree.treeSize
      ? []
      : buildSubproof(firstSize, leafBuffers, 0, leafBuffers.length, true);

  return {
    v: CXP_VERSION,
    type: CXP_CONSISTENCY_PROOF_TYPE,
    ledger_id: ledgerId,
    first_size: firstSize,
    second_size: tree.treeSize,
    first_root: firstRoot,
    second_root: tree.rootHash,
    consistency_path: consistencyPath,
  };
}

/**
 * Verifies a CXP-001 Merkle Consistency Proof per RFC 9162 §2.1.4.2.
 */
export function verifyConsistencyProof(
  proof: MerkleConsistencyProof,
  options: {
    readonly expectedFirstRoot?: string;
    readonly expectedSecondRoot?: string;
  } = {}
): boolean {
  if (
    proof.v !== CXP_VERSION ||
    proof.type !== CXP_CONSISTENCY_PROOF_TYPE ||
    !Number.isInteger(proof.first_size) ||
    !Number.isInteger(proof.second_size) ||
    proof.first_size < 0 ||
    proof.second_size < proof.first_size ||
    proof.second_size > MAX_SAFE_TREE_SIZE
  ) {
    return false;
  }

  const firstRoot = parseHex32(proof.first_root);
  const secondRoot = parseHex32(proof.second_root);
  if (!firstRoot || !secondRoot) {
    return false;
  }

  if (options.expectedFirstRoot !== undefined) {
    const exp1 = parseHex32(options.expectedFirstRoot);
    if (!exp1 || !timingSafeEqual(exp1, firstRoot)) {
      return false;
    }
  }
  if (options.expectedSecondRoot !== undefined) {
    const exp2 = parseHex32(options.expectedSecondRoot);
    if (!exp2 || !timingSafeEqual(exp2, secondRoot)) {
      return false;
    }
  }

  if (proof.first_size === 0) {
    return (
      proof.consistency_path.length === 0 &&
      timingSafeEqual(firstRoot, EMPTY_MERKLE_ROOT_BYTES)
    );
  }

  if (proof.first_size === proof.second_size) {
    return (
      proof.consistency_path.length === 0 && timingSafeEqual(firstRoot, secondRoot)
    );
  }

  if (proof.consistency_path.length === 0) {
    return false;
  }

  const pathBuffers: Buffer[] = [];
  for (let i = 0; i < proof.consistency_path.length; i++) {
    const buf = parseHex32(proof.consistency_path[i]!);
    if (!buf) {
      return false;
    }
    pathBuffers.push(buf);
  }

  let fn = proof.first_size - 1;
  let sn = proof.second_size - 1;
  while ((fn & 1) === 1) {
    fn >>>= 1;
    sn >>>= 1;
  }

  let fr: Buffer;
  let sr: Buffer;
  let startIndex: number;

  if (isPowerOfTwo(proof.first_size)) {
    fr = firstRoot;
    sr = firstRoot;
    startIndex = 0;
  } else {
    fr = pathBuffers[0]!;
    sr = pathBuffers[0]!;
    startIndex = 1;
  }

  for (let i = startIndex; i < pathBuffers.length; i++) {
    if (sn === 0) {
      return false;
    }
    const c = pathBuffers[i]!;
    if ((fn & 1) === 1 || fn === sn) {
      fr = hashNodeBytes(c, fr);
      sr = hashNodeBytes(c, sr);
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>>= 1;
        sn >>>= 1;
      }
    } else {
      sr = hashNodeBytes(sr, c);
    }
    fn >>>= 1;
    sn >>>= 1;
  }

  return (
    sn === 0 &&
    timingSafeEqual(fr, firstRoot) &&
    timingSafeEqual(sr, secondRoot)
  );
}

// ---------------------------------------------------------------------------
// Signed Tree Heads (STH) — Hybrid ECDSA-P256 + ML-DSA-65
// ---------------------------------------------------------------------------

/**
 * Constructs the domain-separated CXP-001 Signed Tree Head signing input:
 *   UTF8("CXP-STH/1.0\n") || UTF8(JCS(sthBody))
 */
export function computeSthSigningInput(body: SignedTreeHeadBody): {
  readonly canonicalBody: string;
  readonly signingInput: Uint8Array;
} {
  const canonicalBody = canonicalize(body);
  const prefixBytes = textEncoder.encode(CXP_STH_DOMAIN_PREFIX);
  const bodyBytes = textEncoder.encode(canonicalBody);
  const signingInput = new Uint8Array(prefixBytes.length + bodyBytes.length);
  signingInput.set(prefixBytes, 0);
  signingInput.set(bodyBytes, prefixBytes.length);
  return { canonicalBody, signingInput };
}

/**
 * Signs a CXP-001 Signed Tree Head (STH) using the provided CXP/1.0 private key
 * (default: hybrid `ECDSA-P256` + NIST FIPS 204 `ML-DSA-65`).
 */
export function signTreeHead(
  privateKey: CxpPrivateKey,
  options: SignTreeHeadOptions
): SignedTreeHead {
  if (privateKey.v !== CXP_VERSION) {
    throw new RangeError(`Unsupported CXP private key version: ${String(privateKey.v)}`);
  }
  if (!isSupportedAlg(privateKey.alg)) {
    throw new RangeError(`Unsupported CXP algorithm: ${String(privateKey.alg)}`);
  }
  if (!Number.isInteger(options.treeSize) || options.treeSize < 0) {
    throw new RangeError(`Invalid treeSize: ${options.treeSize}`);
  }
  if (!parseHex32(options.rootHash)) {
    throw new RangeError(`Invalid rootHash: ${options.rootHash}`);
  }
  if (!options.ledgerId || options.ledgerId.trim().length === 0) {
    throw new RangeError("ledgerId is required");
  }

  const ts = options.timestamp ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const body: SignedTreeHeadBody = {
    v: CXP_VERSION,
    type: CXP_STH_TYPE,
    ledger_id: options.ledgerId,
    tree_size: options.treeSize,
    root_hash: options.rootHash,
    ts,
    kid: privateKey.kid,
    alg: privateKey.alg,
  };

  const { signingInput } = computeSthSigningInput(body);

  let ecdsaSigB64: string | undefined;
  let ed25519SigB64: string | undefined;
  let mlDsaSigB64: string | undefined;

  if (algRequiresEcdsa(privateKey.alg)) {
    if (!privateKey.ecdsaP256) {
      throw new Error(`Private key missing ecdsaP256 material for ${privateKey.alg}`);
    }
    const skBytes = fromBase64UrlStrict(privateKey.ecdsaP256);
    if (!skBytes) {
      throw new RangeError("Invalid base64url ecdsaP256 private key");
    }
    const keyObj = createPrivateKey({
      key: Buffer.from(skBytes),
      format: "der",
      type: "pkcs8",
    });
    assertP256KeyCurve(keyObj, "ECDSA-P256 private");
    const rawSig = nodeSign("sha256", Buffer.from(signingInput), {
      key: keyObj,
      dsaEncoding: "ieee-p1363",
    });
    if (rawSig.length !== ECDSA_P256_SIG_BYTES) {
      throw new Error(`Unexpected ECDSA-P256 signature length: ${rawSig.length}`);
    }
    ecdsaSigB64 = toBase64Url(rawSig);
  }

  if (algRequiresEd25519(privateKey.alg)) {
    if (!privateKey.ed25519) {
      throw new Error(`Private key missing ed25519 material for ${privateKey.alg}`);
    }
    const skBytes = fromBase64UrlStrict(privateKey.ed25519);
    if (!skBytes) {
      throw new RangeError("Invalid base64url ed25519 private key");
    }
    const keyObj = createPrivateKey({
      key: Buffer.from(skBytes),
      format: "der",
      type: "pkcs8",
    });
    const rawSig = nodeSign(null, Buffer.from(signingInput), keyObj);
    if (rawSig.length !== ED25519_SIG_BYTES) {
      throw new Error(`Unexpected Ed25519 signature length: ${rawSig.length}`);
    }
    ed25519SigB64 = toBase64Url(rawSig);
  }

  if (algRequiresMlDsa65(privateKey.alg)) {
    if (!privateKey.mlDsa65) {
      throw new Error(`Private key missing mlDsa65 material for ${privateKey.alg}`);
    }
    const skBytes = fromBase64UrlStrict(privateKey.mlDsa65);
    if (!skBytes || skBytes.length !== ML_DSA_65_SECRET_KEY_BYTES) {
      throw new RangeError("Invalid ML-DSA-65 secret key material");
    }
    const mlSig = mlDsa65Sign(skBytes, signingInput, {
      context: CXP_ML_DSA_CONTEXT,
      ...(options.mlDsa65Rnd !== undefined ? { rnd: options.mlDsa65Rnd } : {}),
    });
    mlDsaSigB64 = toBase64Url(mlSig);
  }

  return {
    ...body,
    sigs: {
      ...(ecdsaSigB64 !== undefined ? { "ecdsa-p256": ecdsaSigB64 } : {}),
      ...(ed25519SigB64 !== undefined ? { ed25519: ed25519SigB64 } : {}),
      ...(mlDsaSigB64 !== undefined ? { "ml-dsa-65": mlDsaSigB64 } : {}),
    },
  };
}

/**
 * Verifies a CXP-001 Signed Tree Head (STH) under strict hybrid AND semantics.
 */
export function verifyTreeHead(
  sth: SignedTreeHead,
  publicKey: CxpPublicKey
): VerifyTreeHeadResult {
  const fail = (
    error: string,
    checks: VerifyTreeHeadResult["checks"] = {}
  ): VerifyTreeHeadResult => ({
    valid: false,
    checks,
    error,
  });

  if (sth.v !== CXP_VERSION || sth.type !== CXP_STH_TYPE) {
    return fail("Invalid STH version or type");
  }
  if (publicKey.v !== CXP_VERSION || !isSupportedAlg(publicKey.alg)) {
    return fail("Invalid or unsupported public key");
  }
  if (sth.alg !== publicKey.alg) {
    return fail(`Algorithm mismatch: STH claims ${sth.alg}, key is bound to ${publicKey.alg}`);
  }
  if (sth.kid !== publicKey.kid) {
    return fail(`Key ID mismatch: STH claims ${sth.kid}, key is ${publicKey.kid}`);
  }
  if (!Number.isInteger(sth.tree_size) || sth.tree_size < 0 || sth.tree_size > MAX_SAFE_TREE_SIZE || !parseHex32(sth.root_hash)) {
    return fail("Malformed STH tree_size or root_hash");
  }
  if (!sth.ledger_id || sth.ledger_id.trim().length === 0) {
    return fail("Missing STH ledger_id");
  }
  if (!RFC3339_UTC_REGEX.test(sth.ts) || Number.isNaN(Date.parse(sth.ts))) {
    return fail(`Invalid STH RFC 3339 UTC timestamp: ${String(sth.ts)}`);
  }
  const rawSigs = sth.sigs as unknown;
  if (rawSigs === null || typeof rawSigs !== "object" || Array.isArray(rawSigs)) {
    return fail("Missing or malformed STH sigs");
  }
  const sigs = rawSigs as Record<string, unknown>;
  const allowedSigKeys = new Set(["ecdsa-p256", "ed25519", "ml-dsa-65"]);
  for (const sigKey of Object.keys(sigs)) {
    if (!allowedSigKeys.has(sigKey)) {
      return fail(`Unexpected signature component in STH sigs: ${sigKey}`);
    }
  }
  if (!algRequiresEcdsa(publicKey.alg) && sigs["ecdsa-p256"] !== undefined) {
    return fail(`Unexpected ecdsa-p256 signature on STH for algorithm ${publicKey.alg}`);
  }
  if (!algRequiresEd25519(publicKey.alg) && sigs["ed25519"] !== undefined) {
    return fail(`Unexpected ed25519 signature on STH for algorithm ${publicKey.alg}`);
  }
  if (!algRequiresMlDsa65(publicKey.alg) && sigs["ml-dsa-65"] !== undefined) {
    return fail(`Unexpected ml-dsa-65 signature on STH for algorithm ${publicKey.alg}`);
  }

  const body: SignedTreeHeadBody = {
    v: sth.v,
    type: sth.type,
    ledger_id: sth.ledger_id,
    tree_size: sth.tree_size,
    root_hash: sth.root_hash,
    ts: sth.ts,
    kid: sth.kid,
    alg: sth.alg,
  };
  let signingInput: Uint8Array;
  try {
    signingInput = computeSthSigningInput(body).signingInput;
  } catch (err) {
    return fail(`STH canonicalization failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  let ecdsaP256Valid: boolean | undefined;
  let ed25519Valid: boolean | undefined;
  let mlDsa65Valid: boolean | undefined;

  if (algRequiresEcdsa(publicKey.alg)) {
    ecdsaP256Valid = false;
    const rawPub = publicKey.ecdsaP256;
    const rawSig =
      typeof sigs["ecdsa-p256"] === "string" ? (sigs["ecdsa-p256"] as string) : undefined;
    if (rawPub && rawSig) {
      const pubBytes = fromBase64UrlStrict(rawPub);
      const sigBytes = fromBase64UrlStrict(rawSig);
      if (pubBytes && sigBytes && sigBytes.length === ECDSA_P256_SIG_BYTES) {
        try {
          const keyObj = createPublicKey({
            key: Buffer.from(pubBytes),
            format: "der",
            type: "spki",
          });
          assertP256KeyCurve(keyObj, "ECDSA-P256 public");
          ecdsaP256Valid = nodeVerify(
            "sha256",
            Buffer.from(signingInput),
            { key: keyObj, dsaEncoding: "ieee-p1363" },
            Buffer.from(sigBytes)
          );
        } catch {
          ecdsaP256Valid = false;
        }
      }
    }
  }

  if (algRequiresEd25519(publicKey.alg)) {
    ed25519Valid = false;
    const rawPub = publicKey.ed25519;
    const rawSig =
      typeof sigs["ed25519"] === "string" ? (sigs["ed25519"] as string) : undefined;
    if (rawPub && rawSig) {
      const pubBytes = fromBase64UrlStrict(rawPub);
      const sigBytes = fromBase64UrlStrict(rawSig);
      if (pubBytes && sigBytes && sigBytes.length === ED25519_SIG_BYTES) {
        try {
          const keyObj = createPublicKey({
            key: Buffer.from(pubBytes),
            format: "der",
            type: "spki",
          });
          ed25519Valid = nodeVerify(null, Buffer.from(signingInput), keyObj, Buffer.from(sigBytes));
        } catch {
          ed25519Valid = false;
        }
      }
    }
  }

  if (algRequiresMlDsa65(publicKey.alg)) {
    mlDsa65Valid = false;
    const rawPub = publicKey.mlDsa65;
    const rawSig =
      typeof sigs["ml-dsa-65"] === "string" ? (sigs["ml-dsa-65"] as string) : undefined;
    if (rawPub && rawSig) {
      const pubBytes = fromBase64UrlStrict(rawPub);
      const sigBytes = fromBase64UrlStrict(rawSig);
      if (
        pubBytes &&
        sigBytes &&
        pubBytes.length === ML_DSA_65_PUBLIC_KEY_BYTES &&
        sigBytes.length === ML_DSA_65_SIGNATURE_BYTES
      ) {
        mlDsa65Valid = mlDsa65Verify(pubBytes, signingInput, sigBytes, CXP_ML_DSA_CONTEXT);
      }
    }
  }

  const checks = {
    ...(ecdsaP256Valid !== undefined ? { ecdsaP256Valid } : {}),
    ...(ed25519Valid !== undefined ? { ed25519Valid } : {}),
    ...(mlDsa65Valid !== undefined ? { mlDsa65Valid } : {}),
  };

  const allValid =
    (ecdsaP256Valid === undefined || ecdsaP256Valid) &&
    (ed25519Valid === undefined || ed25519Valid) &&
    (mlDsa65Valid === undefined || mlDsa65Valid);

  if (!allValid) {
    return {
      valid: false,
      alg: sth.alg,
      kid: sth.kid,
      ledgerId: sth.ledger_id,
      treeSize: sth.tree_size,
      rootHash: sth.root_hash,
      checks,
      error: "STH signature verification failed",
    };
  }

  return {
    valid: true,
    alg: sth.alg,
    kid: sth.kid,
    ledgerId: sth.ledger_id,
    treeSize: sth.tree_size,
    rootHash: sth.root_hash,
    checks,
  };
}

// ---------------------------------------------------------------------------
// STH witness co-signatures (CXP-001 §7 witness quorum) & split-view detection
// ---------------------------------------------------------------------------

/** Default witness quorum: 2-of-3, configurable, fail closed (CXP profile Q4). */
export const CXP_DEFAULT_WITNESS_QUORUM = 2 as const;

const WITNESS_HYBRID_ALGS: readonly CxpAlgorithm[] = [
  "hybrid-ecdsa-p256-mldsa65",
  "hybrid-ecdsa-p384-mldsa87",
];

/**
 * A witness co-signature over a gate-signed STH body. It covers the exact same
 * domain-separated bytes as the gate signature
 * (`CXP-STH/1.0\n || JCS(sth_body)`) so it attests that specific tree head;
 * role separation is enforced by requiring a witness `kid` distinct from the
 * gate `kid` and a hybrid algorithm.
 */
export interface SthWitnessCoSignature {
  readonly kid: string;
  readonly alg: CxpAlgorithm;
  readonly sigs: CxpSignatureSet;
}

export interface VerifySthWithWitnessesInput {
  readonly sth: SignedTreeHead;
  /** Gate public key that signed `sth` (already resolved from discovery or pinned). */
  readonly gateKey: CxpPublicKey;
  readonly witnesses?: readonly SthWitnessCoSignature[];
  /** Trusted witness public keys, looked up by `kid`. */
  readonly witnessKeys?: readonly CxpPublicKey[];
  /** Witness quorum required. Defaults to {@link CXP_DEFAULT_WITNESS_QUORUM}. */
  readonly requiredWitnesses?: number;
  /**
   * A second STH the verifier (or a witness) has seen for the same ledger. Same
   * `tree_size` with a different root is equivocation: split view.
   */
  readonly conflictingSth?: SignedTreeHead;
  /** Co-signatures published with `conflictingSth`, if any. */
  readonly conflictingWitnesses?: readonly SthWitnessCoSignature[];
}

/**
 * One side of a split-view comparison: a signed head plus the witness
 * co-signatures that were published with it. `sth_sha256` is the SHA-256 of the
 * domain-separated signing input (`CXP-STH/1.0\n || JCS(sth_body)`), i.e. the
 * exact bytes the gate and every witness signed.
 */
export interface SthSplitViewView {
  readonly sth: SignedTreeHead;
  readonly sth_sha256: string;
  readonly cosignatures: readonly SthWitnessCoSignature[];
}

/**
 * Portable evidence that a ledger showed two different roots at one tree size.
 * It carries both heads, their digests, and the co-signers of each, so a client
 * holding one view can hand a third party proof of misbehaviour by the other.
 */
export interface SthSplitViewEvidence {
  readonly detected: boolean;
  readonly ledgerId: string;
  readonly treeSize: number;
  /** Both views, present only when `detected` is true. */
  readonly views?: readonly [SthSplitViewView, SthSplitViewView];
  /**
   * Witness kids that co-signed *both* roots at this tree size. A non-empty
   * list is direct equivocation by those witnesses, not merely by the gate.
   */
  readonly equivocatingWitnesses: readonly string[];
}

export interface VerifySthWithWitnessesResult {
  readonly valid: boolean;
  readonly sthValid: boolean;
  readonly witnessQuorumMet: boolean;
  readonly witnessesValid: number;
  readonly requiredWitnesses: number;
  readonly splitViewDetected: boolean;
  /** The full evidence bundle, present whenever `conflictingSth` was supplied. */
  readonly splitViewEvidence?: SthSplitViewEvidence;
  readonly checks: {
    readonly sth: boolean;
    readonly witnessSignatures: boolean;
    readonly noSplitView: boolean;
  };
  readonly error?: string;
}

function toSthBody(sth: SignedTreeHead): SignedTreeHeadBody {
  return {
    v: sth.v,
    type: sth.type,
    ledger_id: sth.ledger_id,
    tree_size: sth.tree_size,
    root_hash: sth.root_hash,
    ts: sth.ts,
    kid: sth.kid,
    alg: sth.alg,
  };
}

function sha256HexOf(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Normalises a head-plus-cosignatures pair for split-view comparison. */
function toSplitViewView(
  input: SignedTreeHead | SthSplitViewView
): SthSplitViewView {
  if ("sth" in input) {
    return input;
  }
  const { signingInput } = computeSthSigningInput(toSthBody(input));
  return {
    sth: input,
    sth_sha256: sha256HexOf(signingInput),
    cosignatures: [],
  };
}

/**
 * Compares two tree heads and returns a portable evidence bundle. A split view
 * is identical `ledger_id` and `tree_size` with different `root_hash`; growth on
 * the same ledger is NOT a split view (consistency proofs cover that case).
 *
 * Both inputs may be bare STHs or {@link SthSplitViewView}s carrying the witness
 * co-signatures published with each head. Witness kids appearing on both sides
 * are reported in `equivocatingWitnesses`: they signed two roots at one size.
 */
export function detectSthSplitView(
  a: SignedTreeHead | SthSplitViewView,
  b: SignedTreeHead | SthSplitViewView
): SthSplitViewEvidence {
  const viewA = toSplitViewView(a);
  const viewB = toSplitViewView(b);
  const detected =
    viewA.sth.ledger_id === viewB.sth.ledger_id &&
    viewA.sth.tree_size === viewB.sth.tree_size &&
    viewA.sth.root_hash !== viewB.sth.root_hash;

  if (!detected) {
    return {
      detected: false,
      ledgerId: viewA.sth.ledger_id,
      treeSize: viewA.sth.tree_size,
      equivocatingWitnesses: [],
    };
  }

  const kidsB = new Set(viewB.cosignatures.map((c) => c.kid));
  const seen = new Set<string>();
  const equivocatingWitnesses: string[] = [];
  for (const co of viewA.cosignatures) {
    if (kidsB.has(co.kid) && !seen.has(co.kid)) {
      seen.add(co.kid);
      equivocatingWitnesses.push(co.kid);
    }
  }

  return {
    detected: true,
    ledgerId: viewA.sth.ledger_id,
    treeSize: viewA.sth.tree_size,
    views: [viewA, viewB],
    equivocatingWitnesses,
  };
}

/**
 * Produces a witness co-signature over an existing gate-signed STH. The witness
 * MUST use a hybrid algorithm and MUST NOT reuse the gate `kid`.
 */
export function coSignTreeHead(
  sth: SignedTreeHead,
  witnessPrivateKey: CxpPrivateKey
): SthWitnessCoSignature {
  if (!WITNESS_HYBRID_ALGS.includes(witnessPrivateKey.alg)) {
    throw new RangeError(
      `principal_alg_not_permitted:witness:${witnessPrivateKey.alg}`
    );
  }
  if (witnessPrivateKey.kid === sth.kid) {
    throw new RangeError(
      `Witness kid "${witnessPrivateKey.kid}" must differ from the gate kid`
    );
  }
  const { sigs } = signCanonicalObject(
    CXP_STH_DOMAIN_PREFIX,
    toSthBody(sth),
    witnessPrivateKey
  );
  return { kid: witnessPrivateKey.kid, alg: witnessPrivateKey.alg, sigs };
}

/**
 * Verifies a gate-signed STH plus independent witness co-signatures under a
 * quorum, and fails closed on split-view equivocation.
 *
 * Split view is checked first: a quorum of witnesses that signed two different
 * roots for the same `tree_size` is evidence of equivocation, not consensus.
 */
export function verifySthWithWitnesses(
  input: VerifySthWithWitnessesInput
): VerifySthWithWitnessesResult {
  const requiredWitnesses =
    input.requiredWitnesses ?? CXP_DEFAULT_WITNESS_QUORUM;
  const witnesses = input.witnesses ?? [];
  const witnessKeys = input.witnessKeys ?? [];

  const sthRes = verifyTreeHead(input.sth, input.gateKey);
  const sthValid = sthRes.valid;

  const splitViewEvidence =
    input.conflictingSth !== undefined
      ? detectSthSplitView(
          { sth: input.sth, sth_sha256: sha256HexOf(computeSthSigningInput(toSthBody(input.sth)).signingInput), cosignatures: witnesses },
          {
            sth: input.conflictingSth,
            sth_sha256: sha256HexOf(computeSthSigningInput(toSthBody(input.conflictingSth)).signingInput),
            cosignatures: input.conflictingWitnesses ?? [],
          }
        )
      : undefined;
  const splitViewDetected = splitViewEvidence?.detected === true;

  if (splitViewDetected && splitViewEvidence) {
    return {
      valid: false,
      sthValid,
      witnessQuorumMet: false,
      witnessesValid: 0,
      requiredWitnesses,
      splitViewDetected: true,
      splitViewEvidence,
      checks: { sth: sthValid, witnessSignatures: false, noSplitView: false },
      error: `sth_split_view_detected: same ledger and tree_size with differing root_hash${
        splitViewEvidence.equivocatingWitnesses.length > 0
          ? ` (co-signed by ${splitViewEvidence.equivocatingWitnesses.join(", ")})`
          : ""
      }`,
    };
  }

  if (!Number.isInteger(requiredWitnesses) || requiredWitnesses < 1) {
    return {
      valid: false,
      sthValid,
      witnessQuorumMet: false,
      witnessesValid: 0,
      requiredWitnesses,
      splitViewDetected: false,
      ...(splitViewEvidence !== undefined ? { splitViewEvidence } : {}),
      checks: { sth: sthValid, witnessSignatures: false, noSplitView: true },
      error: `Invalid witness quorum: ${String(requiredWitnesses)}`,
    };
  }

  if (!sthValid) {
    return {
      valid: false,
      sthValid: false,
      witnessQuorumMet: false,
      witnessesValid: 0,
      requiredWitnesses,
      splitViewDetected: false,
      ...(splitViewEvidence !== undefined ? { splitViewEvidence } : {}),
      checks: { sth: false, witnessSignatures: false, noSplitView: true },
      error: `sth_signature_invalid: ${sthRes.error ?? "STH verification failed"}`,
    };
  }

  const body = toSthBody(input.sth);
  const seen = new Set<string>();
  const problems: string[] = [];
  let witnessesValid = 0;

  for (const co of witnesses) {
    if (co.kid === input.sth.kid) {
      problems.push(`witness_kid_reuses_gate_kid:${co.kid}`);
      continue;
    }
    if (seen.has(co.kid)) {
      problems.push(`witness_kid_duplicated:${co.kid}`);
      continue;
    }
    seen.add(co.kid);

    if (!WITNESS_HYBRID_ALGS.includes(co.alg)) {
      problems.push(`principal_alg_not_permitted:witness:${co.alg}`);
      continue;
    }

    const key = witnessKeys.find((k) => k.kid === co.kid);
    if (!key) {
      problems.push(`unknown_witness_key:${co.kid}`);
      continue;
    }
    if (key.alg !== co.alg) {
      problems.push(`signer_alg_mismatch:${co.alg}`);
      continue;
    }

    const res = verifyCanonicalObject(
      CXP_STH_DOMAIN_PREFIX,
      body,
      co.sigs,
      key
    );
    if (!res.valid) {
      problems.push(`sth_witness_signature_invalid:${co.kid}`);
      continue;
    }
    witnessesValid += 1;
  }

  const witnessQuorumMet = witnessesValid >= requiredWitnesses;
  const checks = {
    sth: sthValid,
    witnessSignatures: witnessQuorumMet,
    noSplitView: true,
  };

  if (!witnessQuorumMet) {
    return {
      valid: false,
      sthValid,
      witnessQuorumMet,
      witnessesValid,
      requiredWitnesses,
      splitViewDetected: false,
      ...(splitViewEvidence !== undefined ? { splitViewEvidence } : {}),
      checks,
      error: `witness_quorum_unmet: ${witnessesValid}/${requiredWitnesses}${
        problems.length > 0 ? ` (${problems.join(", ")})` : ""
      }`,
    };
  }

  return {
    valid: true,
    sthValid,
    witnessQuorumMet,
    witnessesValid,
    requiredWitnesses,
    splitViewDetected: false,
    ...(splitViewEvidence !== undefined ? { splitViewEvidence } : {}),
    checks,
  };
}
