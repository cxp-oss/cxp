/**
 * @cxp-js/verify — CXP/1.0 End-to-End Verifier SDK with no third-party runtime dependencies.
 *
 * Unifies:
 * - CXP-001: Algorithm-Agile Dual-Signed Webhook Headers
 * - CXP-001: Compact Detached JSON Receipt Envelopes
 * - CXP-001: Verifiable Ledger Signed Tree Heads, Inclusion & Consistency Proofs
 * - CXP-001: /.well-known/cxp-keys.json Discovery & Key-Epoch Lifecycle Enforcement
 *
 * Runtime dependencies: none ("dependencies": {}).
 * SPDX-License-Identifier: MIT
 */

import { lookup as dnsLookup } from "node:dns/promises";
import { canonicalizeJson } from "../../canonicalize/src/index.ts";
import {
  verifyExecutionReceipt,
  type ExecutionReceipt,
} from "../../gate/src/index.ts";
import {
  verifyConsistencyProof,
  verifyInclusionProof,
  verifyTreeHead,
  verifySthWithWitnesses,
  detectSthSplitView,
  coSignTreeHead,
  CXP_DEFAULT_WITNESS_QUORUM,
  type MerkleConsistencyProof,
  type MerkleInclusionProof,
  type SignedTreeHead,
  type SthWitnessCoSignature,
  type SthSplitViewView,
  type SthSplitViewEvidence,
  type VerifySthWithWitnessesInput,
  type VerifySthWithWitnessesResult,
} from "../../merkle/src/index.ts";

export {
  verifySthWithWitnesses,
  detectSthSplitView,
  coSignTreeHead,
  CXP_DEFAULT_WITNESS_QUORUM,
};
export type {
  SthWitnessCoSignature,
  SthSplitViewView,
  SthSplitViewEvidence,
  VerifySthWithWitnessesInput,
  VerifySthWithWitnessesResult,
};
import {
  CXP_VERSION,
  parseCxpSigHeader,
  verifyPayload,
  type CxpAlgorithm,
  type CxpDetachedReceipt,
  type CxpPublicKey,
} from "../../sign/src/index.ts";

export type KeyEpochStatus = "active" | "grace-period" | "revoked";
export type RevocationReason =
  | "key_compromise"
  | "superseded"
  | "cessation_of_operation"
  | "administrative";

export interface DiscoveryKeyEntry {
  readonly kid: string;
  readonly alg: CxpAlgorithm;
  readonly status: KeyEpochStatus;
  readonly not_before: string;
  readonly not_after: string;
  readonly revoked_at?: string | null;
  readonly revocation_reason?: RevocationReason | null;
  readonly public_keys: {
    readonly "ecdsa-p256"?: { readonly format: string; readonly key: string };
    readonly "ed25519"?: { readonly format: string; readonly key: string };
    readonly "ecdsa-p384"?: { readonly format: string; readonly key: string };
    readonly "ml-dsa-65"?: { readonly format: string; readonly key: string };
    readonly "ml-dsa-87"?: { readonly format: string; readonly key: string };
  };
}

export interface DiscoveryDocument {
  readonly v: "1.0";
  readonly issuer: string;
  readonly updated_at: string;
  readonly keys: readonly DiscoveryKeyEntry[];
}

export interface FetchDiscoveryOptions {
  readonly expectedIssuer?: string;
  /** Permits http://127.0.0.1 or http://localhost ONLY for local tests/dev. */
  readonly allowHttpLocalhost?: boolean;
  readonly timeoutMs?: number;
}

export interface EpochCheckResult {
  readonly accepted: boolean;
  readonly reason: string;
  readonly gracePeriod: boolean;
}

export interface VerifyWebhookWithDiscoveryInput {
  readonly payload: unknown;
  readonly headers?: Partial<Record<string, string>>;
  readonly receipt?: CxpDetachedReceipt;
  readonly discoveryDocument?: DiscoveryDocument;
  readonly discoveryUrl?: string;
  readonly expectedIssuer?: string;
  readonly allowHttpLocalhost?: boolean;
  readonly mode?: "live" | "archival";
  readonly now?: string;
  readonly maxClockSkewSeconds?: number;
  readonly isReplayNonce?: (nonce: string, kid: string) => boolean;
}

export interface VerifyWebhookWithDiscoveryResult {
  readonly valid: boolean;
  readonly kid?: string;
  readonly alg?: CxpAlgorithm;
  readonly issuer?: string;
  readonly keyStatus?: KeyEpochStatus;
  readonly gracePeriod?: boolean;
  readonly epochReason?: string;
  readonly deliveryMode?: "inline" | "detached";
  readonly checks: {
    readonly discoveryValid: boolean;
    readonly epochValid: boolean;
    readonly payloadHashValid: boolean;
    readonly receiptHashValid?: boolean;
    readonly ecdsaP256Valid?: boolean;
    readonly ed25519Valid?: boolean;
    readonly mlDsa65Valid?: boolean;
  };
  readonly error?: string;
}

export interface VerifyLedgerWithDiscoveryInput {
  readonly sth: SignedTreeHead;
  readonly inclusionProof?: MerkleInclusionProof;
  readonly leafEntry?: unknown;
  readonly consistencyProof?: MerkleConsistencyProof;
  readonly previousSth?: SignedTreeHead;
  readonly discoveryDocument?: DiscoveryDocument;
  readonly discoveryUrl?: string;
  readonly expectedIssuer?: string;
  readonly allowHttpLocalhost?: boolean;
  readonly mode?: "live" | "archival";
  readonly now?: string;
}

export interface VerifyLedgerWithDiscoveryResult {
  readonly valid: boolean;
  readonly kid?: string;
  readonly alg?: CxpAlgorithm;
  readonly issuer?: string;
  readonly keyStatus?: KeyEpochStatus;
  readonly gracePeriod?: boolean;
  readonly checks: {
    readonly discoveryValid: boolean;
    readonly epochValid: boolean;
    readonly sthValid: boolean;
    readonly inclusionValid?: boolean;
    readonly consistencyValid?: boolean;
  };
  readonly error?: string;
}

function nowIso(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function parseIsoMs(ts: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z(?![\s\S])/.test(ts)) {
    return null;
  }
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? ms : null;
}

function getHeaderCaseInsensitive(
  headers: Partial<Record<string, string>>,
  name: string
): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}

const FORBIDDEN_DISCOVERY_FIELDS = new Set([
  "privatekey",
  "private_key",
  "secretkey",
  "secret_key",
  "pkcs8",
  "sk",
  "d",
  "seed",
  "xi",
]);

function assertNoPrivateMaterialInDiscovery(val: unknown): void {
  if (val === null || typeof val !== "object") return;
  if (Array.isArray(val)) {
    for (const item of val) assertNoPrivateMaterialInDiscovery(item);
    return;
  }
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    if (FORBIDDEN_DISCOVERY_FIELDS.has(k.toLowerCase())) {
      throw new Error(`CXP-001 security violation: discovery document contains forbidden private key field "${k}"`);
    }
    if (typeof v === "string" && v.includes("BEGIN PRIVATE KEY")) {
      throw new Error(`CXP-001 security violation: discovery document contains PEM private key material`);
    }
    assertNoPrivateMaterialInDiscovery(v);
  }
}

/**
 * Validates the structural integrity of a CXP-001 Discovery Document.
 */
export function validateDiscoveryDocument(
  raw: unknown,
  expectedIssuer?: string
): DiscoveryDocument {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("CXP-001 discovery document must be a JSON object");
  }
  assertNoPrivateMaterialInDiscovery(raw);
  const doc = raw as Record<string, unknown>;
  if (doc.v !== CXP_VERSION) {
    throw new Error(`Unsupported CXP-001 discovery version: ${String(doc.v)}`);
  }
  if (typeof doc.issuer !== "string" || doc.issuer.length === 0) {
    throw new Error("CXP-001 discovery document missing issuer");
  }
  if (expectedIssuer !== undefined && doc.issuer !== expectedIssuer) {
    throw new Error(
      `CXP-001 issuer mismatch: expected "${expectedIssuer}", got "${doc.issuer}"`
    );
  }
  if (!Array.isArray(doc.keys)) {
    throw new Error("CXP-001 discovery document missing keys array");
  }

  const validStatuses = new Set(["active", "grace-period", "revoked"]);
  const seenKids = new Set<string>();
  for (const k of doc.keys) {
    if (!k || typeof k !== "object") {
      throw new Error("CXP-001 key entry must be an object");
    }
    const rec = k as Record<string, unknown>;
    const kid = rec.kid;
    if (typeof kid !== "string" || kid.length === 0) {
      throw new Error("CXP-001 key entry missing kid");
    }
    if (typeof rec.status !== "string" || !validStatuses.has(rec.status)) {
      throw new Error(`CXP-001 key "${kid}" has invalid status: ${String(rec.status)}`);
    }
    if (seenKids.has(kid)) {
      throw new Error(`CXP-001 duplicate kid rejected: ${kid}`);
    }
    seenKids.add(kid);
  }

  return doc as unknown as DiscoveryDocument;
}

const MAX_DISCOVERY_BYTES = 1024 * 1024; // 1 MB strict cap per CXP-001 DoS mitigation

function parseLegacyIpv4(host: string): number | null {
  const parts = host.split(".");
  if (parts.length < 1 || parts.length > 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (part.length === 0) return null;
    let val: number;
    if (/^0x[0-9a-f]+(?![\s\S])/i.test(part)) {
      val = Number.parseInt(part.slice(2), 16);
    } else if (part.length > 1 && part.startsWith("0")) {
      if (!/^[0-7]+(?![\s\S])/.test(part)) return null;
      val = Number.parseInt(part, 8);
    } else {
      if (!/^[0-9]+(?![\s\S])/.test(part)) return null;
      val = Number.parseInt(part, 10);
    }
    if (!Number.isFinite(val) || val < 0) return null;
    nums.push(val);
  }
  if (nums.length === 4) {
    if (nums.some((n) => n > 255)) return null;
    return ((nums[0]! << 24) | (nums[1]! << 16) | (nums[2]! << 8) | nums[3]!) >>> 0;
  }
  if (nums.length === 3) {
    if (nums[0]! > 255 || nums[1]! > 255 || nums[2]! > 0xffff) return null;
    return ((nums[0]! << 24) | (nums[1]! << 16) | nums[2]!) >>> 0;
  }
  if (nums.length === 2) {
    if (nums[0]! > 255 || nums[1]! > 0xffffff) return null;
    return ((nums[0]! << 24) | nums[1]!) >>> 0;
  }
  if (nums[0]! > 0xffffffff) return null;
  return nums[0]! >>> 0;
}

function isReservedIpv4(ip: number): boolean {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  const c = (ip >>> 8) & 0xff;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6Words(host: string): number[] | null {
  if (host.includes("%")) return null;
  const doubleIdx = host.indexOf("::");
  if (doubleIdx !== -1 && host.indexOf("::", doubleIdx + 2) !== -1) return null;
  const split = doubleIdx === -1 ? [host] : [host.slice(0, doubleIdx), host.slice(doubleIdx + 2)];
  const parseGroups = (part: string): number[] | null => {
    if (part.length === 0) return [];
    const raw = part.split(":");
    const out: number[] = [];
    for (let i = 0; i < raw.length; i++) {
      const g = raw[i]!;
      if (g.length === 0) return null;
      if (g.includes(".")) {
        if (i !== raw.length - 1) return null;
        const v4 = parseLegacyIpv4(g);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}(?![\s\S])/i.test(g)) return null;
        out.push(Number.parseInt(g, 16));
      }
    }
    return out;
  };
  const left = parseGroups(split[0]!);
  const right = split.length === 2 ? parseGroups(split[1]!) : [];
  if (left === null || right === null) return null;
  if (split.length === 2) {
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    return [...left, ...new Array<number>(missing).fill(0), ...right];
  }
  return left.length === 8 ? left : null;
}

function isReservedIpv4Low32(low: number): boolean {
  return isReservedIpv4(low >>> 0);
}

function isReservedIpv6(words: readonly number[]): boolean {
  const w = (i: number) => words[i]!;
  const low32 = ((w(6) << 16) | w(7)) >>> 0;
  const mapped = w(0) === 0 && w(1) === 0 && w(2) === 0 && w(3) === 0 && w(4) === 0 && w(5) === 0xffff;
  if (mapped) return isReservedIpv4Low32(low32);
  const sixtofour = w(0) === 0x2002;
  if (sixtofour) {
    const embedded = ((w(1) << 16) | w(2)) >>> 0;
    if (isReservedIpv4Low32(embedded)) return true;
  }
  const teredo = w(0) === 0x2001 && w(1) === 0x0000;
  if (teredo) {
    const server = ((w(2) << 16) | w(3)) >>> 0;
    const client = (((w(6) << 16) | w(7)) ^ 0xffffffff) >>> 0;
    if (isReservedIpv4Low32(server) || isReservedIpv4Low32(client)) return true;
  }
  const nat64 =
    w(0) === 0x0064 && w(1) === 0xff9b && w(2) === 0 && w(3) === 0 && w(4) === 0 && w(5) === 0;
  if (nat64) return isReservedIpv4Low32(low32);
  if (w(0) === 0 && w(1) === 0 && w(2) === 0 && w(3) === 0 && w(4) === 0 && w(5) === 0 && w(6) === 0) {
    return w(7) === 0 || w(7) === 1;
  }
  const first = w(0);
  if ((first & 0xfe00) === 0xfc00) return true; // ULA
  if ((first & 0xffc0) === 0xfe80) return true; // link-local
  if ((first & 0xffc0) === 0xfec0) return true; // site-local
  if ((first & 0xff00) === 0xff00) return true; // multicast
  if ((first & 0xe000) !== 0x2000) return true; // outside global unicast
  if (first === 0x100) return true; // discard-only (already outside 2000::/3, kept for clarity)
  if (first === 0x2001 && w(1) === 0x0db8) return true; // documentation
  if (first === 0x2001 && w(1) === 0x0002 && w(2) === 0) return true; // benchmarking
  if (first === 0x2001 && (w(1) & 0xfff0) === 0x0010) return true; // ORCHID
  if (first === 0x2001 && (w(1) & 0xfff0) === 0x0020) return true; // ORCHIDv2
  return false;
}

/**
 * Rejects loopback, private, reserved, link-local/metadata, CGNAT and multicast host literals
 * to mitigate SSRF (CXP-001 §6.2).
 */
export function isPrivateOrReservedHost(hostname: string): boolean {
  if (typeof hostname !== "string") return true;
  const h = hostname.trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  if (h.includes(":")) {
    const words = parseIpv6Words(h);
    if (words === null) return true;
    return isReservedIpv6(words);
  }
  const ip = parseLegacyIpv4(h);
  if (ip === null) return false;
  return isReservedIpv4(ip);
}

/**
 * Fetches and validates a CXP-001 `/.well-known/cxp-keys.json` document.
 * Enforces HTTPS, SSRF IP-range blocking, 1 MB response cap, and no cross-origin redirects per CXP-001 §3.1 & §6.2.
 */
async function readBoundedDiscoveryBody(res: Response, maxBytes: number): Promise<Buffer> {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value !== undefined) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new Error(`CXP-001 discovery document exceeds ${maxBytes} byte limit`);
        }
        chunks.push(Buffer.from(value));
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

export async function fetchDiscoveryDocument(
  urlStr: string,
  options: FetchDiscoveryOptions = {}
): Promise<DiscoveryDocument> {
  const url = new URL(urlStr);
  const hostname = url.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  const isLocalhost = hostname === "127.0.0.1" || hostname === "localhost" || hostname === "::1";

  if (url.protocol !== "https:") {
    if (!(options.allowHttpLocalhost && url.protocol === "http:" && isLocalhost)) {
      throw new Error(
        `CXP-001 requires HTTPS for key discovery (refused ${url.protocol}//${url.host})`
      );
    }
  }

  if (isPrivateOrReservedHost(url.hostname)) {
    if (!(options.allowHttpLocalhost && isLocalhost)) {
      throw new Error(
        `CXP-001 SSRF protection blocked private or reserved discovery host: ${url.hostname}`
      );
    }
  } else {
    // Defense against DNS-rebinding / private-IP DNS alias SSRF (CXP-001 §6.2)
    let resolved: readonly { address: string; family: number }[];
    try {
      resolved = await dnsLookup(url.hostname, { all: true });
    } catch {
      throw new Error(`CXP-001 SSRF protection failed to resolve discovery host "${url.hostname}"`);
    }
    if (!Array.isArray(resolved) || resolved.length === 0) {
      throw new Error(
        `CXP-001 SSRF protection resolved no addresses for discovery host "${url.hostname}"`
      );
    }
    for (const entry of resolved) {
      if (isPrivateOrReservedHost(entry.address)) {
        throw new Error(
          `CXP-001 SSRF protection blocked hostname "${url.hostname}" resolving to private IP ${entry.address}`
        );
      }
    }
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 5000);
  try {
    const res = await fetch(url, {
      method: "GET",
      redirect: "error",
      headers: { Accept: "application/cxp-principals+json, application/cxp-keys+json, application/json" },
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`Failed to fetch CXP-001 discovery document: HTTP ${res.status}`);
    }
    const contentLen = Number(res.headers.get("content-length") ?? "0");
    if (Number.isFinite(contentLen) && contentLen > MAX_DISCOVERY_BYTES) {
      throw new Error(`CXP-001 discovery document exceeds ${MAX_DISCOVERY_BYTES} byte limit`);
    }
    const buf = await readBoundedDiscoveryBody(res, MAX_DISCOVERY_BYTES);
    if (buf.byteLength > MAX_DISCOVERY_BYTES) {
      throw new Error(`CXP-001 discovery document exceeds ${MAX_DISCOVERY_BYTES} byte limit`);
    }
    let json: unknown;
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
      canonicalizeJson(text);
      json = JSON.parse(text);
    } catch (err) {
      throw new Error(
        `Invalid CXP-001 discovery document JSON: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    return validateDiscoveryDocument(json, options.expectedIssuer);
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Evaluates CXP-001 Section 5.2 normative key-epoch lifecycle rules.
 */
export function evaluateDiscoveryKeyEpoch(
  entry: DiscoveryKeyEntry,
  options: {
    readonly signatureTs: string;
    readonly now?: string;
    readonly mode?: "live" | "archival";
  }
): EpochCheckResult {
  const mode = options.mode ?? "live";
  const tsMs = parseIsoMs(options.signatureTs);
  const nowMs = parseIsoMs(options.now ?? nowIso());
  const nbfMs = parseIsoMs(entry.not_before);
  const expMs = parseIsoMs(entry.not_after);

  if (mode !== "live" && mode !== "archival") {
    return { accepted: false, reason: "invalid_mode", gracePeriod: false };
  }
  if (tsMs === null || nowMs === null || nbfMs === null || expMs === null) {
    return { accepted: false, reason: "invalid_epoch_timestamp", gracePeriod: false };
  }
  if (entry.status !== "active" && entry.status !== "grace-period" && entry.status !== "revoked") {
    return { accepted: false, reason: "unknown_key_status", gracePeriod: false };
  }

  if (entry.status === "revoked") {
    if (mode === "live") {
      return { accepted: false, reason: "key_revoked", gracePeriod: false };
    }
    if (entry.revocation_reason === "key_compromise") {
      return { accepted: false, reason: "key_compromised", gracePeriod: false };
    }
    if (!entry.revoked_at) {
      return { accepted: false, reason: "key_revoked", gracePeriod: false };
    }
    const revMs = parseIsoMs(entry.revoked_at);
    if (revMs !== null && tsMs >= nbfMs && tsMs < revMs && tsMs <= expMs) {
      return { accepted: true, reason: "historical_before_revocation", gracePeriod: false };
    }
    return { accepted: false, reason: "key_revoked", gracePeriod: false };
  }

  if (tsMs < nbfMs || tsMs > expMs) {
    return { accepted: false, reason: "key_outside_epoch", gracePeriod: false };
  }
  if (mode === "live" && nowMs < nbfMs) {
    return { accepted: false, reason: "key_not_yet_valid", gracePeriod: false };
  }

  if (entry.status === "grace-period") {
    if (mode === "live" && nowMs > expMs) {
      return { accepted: false, reason: "grace_period_expired", gracePeriod: true };
    }
    return { accepted: true, reason: "grace_period_valid", gracePeriod: true };
  }

  if (mode === "live" && nowMs > expMs) {
    return { accepted: false, reason: "key_outside_epoch", gracePeriod: false };
  }
  return { accepted: true, reason: "active_valid", gracePeriod: false };
}

/**
 * Converts a CXP-001 Discovery Key Entry into a `@cxp-js/sign` `CxpPublicKey`.
 */
export function discoveryKeyToPublicKey(entry: DiscoveryKeyEntry): CxpPublicKey {
  const ec256 = entry.public_keys["ecdsa-p256"]?.key;
  const ed25519 = entry.public_keys["ed25519"]?.key;
  const ec384 = entry.public_keys["ecdsa-p384"]?.key;
  const pq65 = entry.public_keys["ml-dsa-65"]?.key;
  const pq87 = entry.public_keys["ml-dsa-87"]?.key;
  return {
    v: CXP_VERSION,
    kid: entry.kid,
    alg: entry.alg,
    createdAt: entry.not_before,
    ...(ec256 !== undefined ? { ecdsaP256: ec256 } : {}),
    ...(ed25519 !== undefined ? { ed25519 } : {}),
    ...(ec384 !== undefined ? { ecdsaP384: ec384 } : {}),
    ...(pq65 !== undefined ? { mlDsa65: pq65 } : {}),
    ...(pq87 !== undefined ? { mlDsa87: pq87 } : {}),
  };
}

async function resolveDiscoveryDocument(input: {
  readonly discoveryDocument?: DiscoveryDocument;
  readonly discoveryUrl?: string;
  readonly expectedIssuer?: string;
  readonly allowHttpLocalhost?: boolean;
}): Promise<DiscoveryDocument> {
  if (input.discoveryDocument !== undefined) {
    return validateDiscoveryDocument(input.discoveryDocument, input.expectedIssuer);
  }
  if (input.discoveryUrl !== undefined) {
    return fetchDiscoveryDocument(input.discoveryUrl, {
      ...(input.expectedIssuer !== undefined ? { expectedIssuer: input.expectedIssuer } : {}),
      ...(input.allowHttpLocalhost !== undefined
        ? { allowHttpLocalhost: input.allowHttpLocalhost }
        : {}),
    });
  }
  throw new Error("Either discoveryDocument or discoveryUrl must be supplied");
}

/**
 * End-to-end verification of a CXP-001 inline webhook or CXP-001 detached receipt
 * against a CXP-001 `/.well-known/cxp-keys.json` discovery document.
 */
export async function verifyWebhookWithDiscovery(
  input: VerifyWebhookWithDiscoveryInput
): Promise<VerifyWebhookWithDiscoveryResult> {
  let doc: DiscoveryDocument;
  try {
    doc = await resolveDiscoveryDocument(input);
  } catch (err) {
    return {
      valid: false,
      checks: { discoveryValid: false, epochValid: false, payloadHashValid: false },
      error: err instanceof Error ? err.message : String(err),
    };
  }

  let kid: string | undefined;
  let signatureTs: string | undefined;

  if (input.receipt !== undefined) {
    kid = input.receipt.kid;
    signatureTs = input.receipt.ts;
  } else if (input.headers !== undefined) {
    kid = getHeaderCaseInsensitive(input.headers, "X-CXP-Key-Id");
    const sigHdr = getHeaderCaseInsensitive(input.headers, "X-CXP-Sig");
    if (sigHdr) {
      try {
        signatureTs = parseCxpSigHeader(sigHdr).ts;
      } catch {
        signatureTs = undefined;
      }
    }
  }

  if (!kid || !signatureTs) {
    return {
      valid: false,
      issuer: doc.issuer,
      checks: { discoveryValid: true, epochValid: false, payloadHashValid: false },
      error: "Unable to extract kid and timestamp from CXP headers or receipt",
    };
  }

  const keyEntry = doc.keys.find((k) => k.kid === kid);
  if (!keyEntry) {
    return {
      valid: false,
      kid,
      issuer: doc.issuer,
      checks: { discoveryValid: true, epochValid: false, payloadHashValid: false },
      error: `Key ID "${kid}" not found in CXP-001 discovery document for ${doc.issuer}`,
    };
  }

  const nowStr = input.now ?? nowIso();
  const epoch = evaluateDiscoveryKeyEpoch(keyEntry, {
    signatureTs,
    now: nowStr,
    mode: input.mode ?? "live",
  });
  if (!epoch.accepted) {
    return {
      valid: false,
      kid: keyEntry.kid,
      alg: keyEntry.alg,
      issuer: doc.issuer,
      keyStatus: keyEntry.status,
      gracePeriod: epoch.gracePeriod,
      epochReason: epoch.reason,
      checks: { discoveryValid: true, epochValid: false, payloadHashValid: false },
      error: `CXP-001 key-epoch rejected "${kid}": ${epoch.reason}`,
    };
  }

  const publicKey = discoveryKeyToPublicKey(keyEntry);
  const nowMs = Date.parse(nowStr);
  const verifyRes = verifyPayload(
    input.payload,
    {
      ...(input.headers !== undefined ? { headers: input.headers } : {}),
      ...(input.receipt !== undefined ? { receipt: input.receipt } : {}),
    },
    publicKey,
    {
      nowMs,
      ...(input.maxClockSkewSeconds !== undefined
        ? { maxClockSkewSeconds: input.maxClockSkewSeconds }
        : {}),
      ...(input.isReplayNonce !== undefined ? { isReplayNonce: input.isReplayNonce } : {}),
    }
  );

  return {
    valid: verifyRes.valid,
    kid: keyEntry.kid,
    alg: keyEntry.alg,
    issuer: doc.issuer,
    keyStatus: keyEntry.status,
    gracePeriod: epoch.gracePeriod,
    epochReason: epoch.reason,
    ...(verifyRes.mode !== undefined ? { deliveryMode: verifyRes.mode } : {}),
    checks: {
      discoveryValid: true,
      epochValid: true,
      payloadHashValid: verifyRes.checks.payloadHashValid,
      ...(verifyRes.checks.receiptHashValid !== undefined
        ? { receiptHashValid: verifyRes.checks.receiptHashValid }
        : {}),
      ...(verifyRes.checks.ecdsaP256Valid !== undefined
        ? { ecdsaP256Valid: verifyRes.checks.ecdsaP256Valid }
        : {}),
      ...(verifyRes.checks.ed25519Valid !== undefined
        ? { ed25519Valid: verifyRes.checks.ed25519Valid }
        : {}),
      ...(verifyRes.checks.mlDsa65Valid !== undefined
        ? { mlDsa65Valid: verifyRes.checks.mlDsa65Valid }
        : {}),
    },
    ...(verifyRes.error !== undefined ? { error: verifyRes.error } : {}),
  };
}

/**
 * End-to-end verification of a CXP-001 Signed Tree Head (STH), optional Merkle Inclusion Proof,
 * and optional Merkle Consistency Proof against a CXP-001 discovery document.
 */
export async function verifyLedgerWithDiscovery(
  input: VerifyLedgerWithDiscoveryInput
): Promise<VerifyLedgerWithDiscoveryResult> {
  let doc: DiscoveryDocument;
  try {
    doc = await resolveDiscoveryDocument(input);
  } catch (err) {
    return {
      valid: false,
      checks: { discoveryValid: false, epochValid: false, sthValid: false },
      error: err instanceof Error ? err.message : String(err),
    };
  }

  const keyEntry = doc.keys.find((k) => k.kid === input.sth.kid);
  if (!keyEntry) {
    return {
      valid: false,
      kid: input.sth.kid,
      issuer: doc.issuer,
      checks: { discoveryValid: true, epochValid: false, sthValid: false },
      error: `STH key ID "${input.sth.kid}" not found in CXP-001 discovery document`,
    };
  }

  const epoch = evaluateDiscoveryKeyEpoch(keyEntry, {
    signatureTs: input.sth.ts,
    now: input.now ?? nowIso(),
    mode: input.mode ?? "live",
  });
  if (!epoch.accepted) {
    return {
      valid: false,
      kid: keyEntry.kid,
      alg: keyEntry.alg,
      issuer: doc.issuer,
      keyStatus: keyEntry.status,
      gracePeriod: epoch.gracePeriod,
      checks: { discoveryValid: true, epochValid: false, sthValid: false },
      error: `CXP-001 key-epoch rejected STH key "${keyEntry.kid}": ${epoch.reason}`,
    };
  }

  const publicKey = discoveryKeyToPublicKey(keyEntry);
  const sthRes = verifyTreeHead(input.sth, publicKey);
  if (!sthRes.valid) {
    return {
      valid: false,
      kid: keyEntry.kid,
      alg: keyEntry.alg,
      issuer: doc.issuer,
      keyStatus: keyEntry.status,
      gracePeriod: epoch.gracePeriod,
      checks: { discoveryValid: true, epochValid: true, sthValid: false },
      error: sthRes.error ?? "STH signature verification failed",
    };
  }

  let inclusionValid: boolean | undefined;
  if (input.inclusionProof !== undefined) {
    const matchesTree =
      input.inclusionProof.ledger_id === input.sth.ledger_id &&
      input.inclusionProof.tree_size === input.sth.tree_size;
    inclusionValid =
      matchesTree &&
      verifyInclusionProof(input.inclusionProof, {
        expectedRootHash: input.sth.root_hash,
        ...(input.leafEntry !== undefined ? { leafEntry: input.leafEntry } : {}),
      });
  }

  let consistencyValid: boolean | undefined;
  if (input.consistencyProof !== undefined) {
    const matchesSecond =
      input.consistencyProof.ledger_id === input.sth.ledger_id &&
      input.consistencyProof.second_size === input.sth.tree_size;
    const matchesFirst =
      input.previousSth === undefined ||
      (input.consistencyProof.first_size === input.previousSth.tree_size &&
        input.consistencyProof.ledger_id === input.previousSth.ledger_id);
    consistencyValid =
      matchesSecond &&
      matchesFirst &&
      verifyConsistencyProof(input.consistencyProof, {
        ...(input.previousSth !== undefined
          ? { expectedFirstRoot: input.previousSth.root_hash }
          : {}),
        expectedSecondRoot: input.sth.root_hash,
      });
  }

  const allValid =
    (inclusionValid === undefined || inclusionValid) &&
    (consistencyValid === undefined || consistencyValid);

  return {
    valid: allValid,
    kid: keyEntry.kid,
    alg: keyEntry.alg,
    issuer: doc.issuer,
    keyStatus: keyEntry.status,
    gracePeriod: epoch.gracePeriod,
    checks: {
      discoveryValid: true,
      epochValid: true,
      sthValid: true,
      ...(inclusionValid !== undefined ? { inclusionValid } : {}),
      ...(consistencyValid !== undefined ? { consistencyValid } : {}),
    },
    ...(!allValid
      ? {
          error:
            inclusionValid === false
              ? "Merkle inclusion proof verification failed"
              : "Merkle consistency proof verification failed",
        }
      : {}),
  };
}

/**
 * Verifies a CXP-001 Gate Execution Receipt offline or against a CXP-001
 * `/.well-known/cxp-principals.json` discovery document (supporting archival forensics).
 */
export async function verifyExecutionReceiptWithDiscovery(input: {
  readonly receipt: ExecutionReceipt;
  readonly discoveryDocument?: DiscoveryDocument;
  readonly discoveryUrl?: string;
  readonly expectedIssuer?: string;
  readonly allowHttpLocalhost?: boolean;
  readonly mode?: "live" | "archival";
  readonly now?: string;
}): Promise<{
  readonly valid: boolean;
  readonly decision?: string;
  readonly tool?: string;
  readonly env?: string;
  readonly gateKid?: string;
  readonly receiptSha256?: string;
  readonly error?: string;
}> {
  let doc: DiscoveryDocument;
  try {
    doc = await resolveDiscoveryDocument(input);
  } catch (err) {
    return { valid: false, error: err instanceof Error ? err.message : String(err) };
  }

  const keyEntry = doc.keys.find((k) => k.kid === input.receipt.body.gate_kid);
  if (!keyEntry) {
    return {
      valid: false,
      gateKid: input.receipt.body.gate_kid,
      error: `Gate key "${input.receipt.body.gate_kid}" not found in principal directory`,
    };
  }

  const epoch = evaluateDiscoveryKeyEpoch(keyEntry, {
    signatureTs: input.receipt.body.ts,
    now: input.now ?? nowIso(),
    mode: input.mode ?? "archival",
  });
  if (!epoch.accepted) {
    return {
      valid: false,
      gateKid: keyEntry.kid,
      error: `Gate key epoch rejected "${keyEntry.kid}": ${epoch.reason}`,
    };
  }

  const ver = verifyExecutionReceipt(input.receipt, discoveryKeyToPublicKey(keyEntry));
  return {
    valid: ver.valid,
    decision: input.receipt.body.decision,
    tool: input.receipt.body.tool,
    env: input.receipt.body.env,
    gateKid: keyEntry.kid,
    ...(ver.receiptSha256 !== undefined ? { receiptSha256: ver.receiptSha256 } : {}),
    ...(ver.error !== undefined ? { error: ver.error } : {}),
  };
}
