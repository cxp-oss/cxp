/**
 * @cxp-js/gate — Zero-Dependency CXP/1.0 Cryptographic Authorization Gate
 * for MCP (`tools/call`), Autonomous AI Agents, and Production API/CI Mutations.
 *
 * Implements:
 * - CXP-001: Payload-bound Execution Mandates, Strictly Monotonic Delegation Chains
 *   (child_scope ⊆ parent_scope), Multi-Party Quorums, and Compact <=181 B Headers.
 * - CXP-001: Typed Principal Keys (human | ai-agent | ci-runner | external-saas | witness),
 *   Zero-Downtime Key Epochs, Surgical 5-Second Circuit Breakers, Offline Break-Glass
 *   Human Quorum, Cumulative Spend/Velocity Guards, and Verifiable Execution Receipts.
 *
 * Runtime dependencies: none ("dependencies": {}).
 * SPDX-License-Identifier: MIT
 */

import { spawn, type ChildProcess } from "node:child_process";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { canonicalizeJson, canonicalizeToBytes } from "../../canonicalize/src/index.ts";
import {
  CXP_VERSION,
  generateKeyPair,
  signCanonicalObject,
  verifyCanonicalObject,
  type CxpAlgorithm,
  type CxpPrivateKey,
  type CxpPublicKey,
  type CxpSignatureSet,
} from "../../sign/src/index.ts";

export { CXP_VERSION, generateKeyPair } from "../../sign/src/index.ts";

export const CXP_DELEGATION_DOMAIN = "CXP-DELEGATION/1.0\n";
export const CXP_MANDATE_DOMAIN = "CXP-MANDATE/1.0\n";
export const CXP_RECEIPT_DOMAIN = "CXP-RECEIPT/1.0\n";
export const MAX_DELEGATION_DEPTH = 8;

const MACHINE_PRINCIPAL_TYPES: ReadonlySet<PrincipalType> = new Set([
  "ai-agent",
  "ci-runner",
  "external-saas",
]);

const HYBRID_ALGORITHMS: ReadonlySet<CxpAlgorithm> = new Set([
  "hybrid-ecdsa-p256-mldsa65",
  "hybrid-ecdsa-p384-mldsa87",
]);

/** True for the hybrid classical+PQ algorithm identifiers. */
export function isHybridAlgorithm(alg: CxpAlgorithm): boolean {
  return HYBRID_ALGORITHMS.has(alg);
}

/**
 * CXP-001 §3.2: the required profile is keyed on the principal class, not global.
 * Machine principals and witnesses are software-held and must be hybrid; human
 * approval is hardware-bound and cannot produce ML-DSA, so it is `ecdsa-p256` only.
 */
export function isAlgorithmPermittedForPrincipal(
  principalType: PrincipalType | "unknown",
  alg: CxpAlgorithm
): boolean {
  if (principalType === "human") {
    return alg === "ecdsa-p256";
  }
  if (principalType === "witness" || MACHINE_PRINCIPAL_TYPES.has(principalType as PrincipalType)) {
    return isHybridAlgorithm(alg);
  }
  return false;
}

/** Total order over signatures, weakest first; used only for non-downgrade comparison. */
export function algorithmStrength(alg: CxpAlgorithm): number {
  switch (alg) {
    case "ed25519":
    case "mldsa65":
      return 1;
    case "ecdsa-p256":
      return 2;
    case "hybrid-ecdsa-p256-mldsa65":
      return 3;
    case "mldsa87":
      return 4;
    case "hybrid-ecdsa-p384-mldsa87":
      return 5;
    default:
      return 0;
  }
}

/** Returns the denial reason when a signer key violates the matrix, else null. */
export function principalAlgorithmViolation(entry: PrincipalKeyEntry): string | null {
  return isAlgorithmPermittedForPrincipal(entry.principal_type, entry.alg)
    ? null
    : `principal_alg_not_permitted:${entry.principal_type}:${entry.alg}`;
}

export type PrincipalType = "human" | "ai-agent" | "ci-runner" | "external-saas" | "witness";
export type KeyEpochStatus = "active" | "grace-period" | "revoked";
export type RevocationReason =
  | "key_compromise"
  | "superseded"
  | "cessation_of_operation"
  | "administrative";

export type GateMode = "enforce" | "audit" | "lockdown";
export type GateDecision = "ALLOW" | "DENY" | "AUDIT_ONLY";

export type PolicyPredicateOp =
  | "eq"
  | "neq"
  | "in"
  | "not_in"
  | "lte"
  | "lt"
  | "gte"
  | "gt"
  | "regex"
  | "not_regex"
  | "exists";

export interface ArgumentPredicate {
  /** Dot-path into the canonical tool arguments object (e.g. "amount", "currency", "target.env", "sql"). */
  readonly path: string;
  readonly op: PolicyPredicateOp;
  readonly value?: unknown;
  /** If true (default), a missing/undefined path fails closed. */
  readonly required?: boolean;
  /** Optional canonicalization applied before regex/not_regex evaluation. */
  readonly normalize?: "sql";
}

export interface MonetaryExtractorContract {
  /** Explicit dot-path to the numeric amount field (e.g. "amount" or "amount_cents"). */
  readonly path: string;
  /** Scale factor to convert raw unit into USD/base currency units (e.g. 0.01 for Stripe cents, 1 for USD). */
  readonly scale: number;
  /** Optional dot-path to ISO-4217 currency code (e.g. "currency"). */
  readonly currencyPath?: string;
  /** Allowed currencies (case-insensitive, e.g. ["USD"]). Fails closed if omitted or disallowed. */
  readonly allowedCurrencies?: readonly string[];
}

export interface ToolPolicyContract {
  readonly tool: string;
  /** Required argument dot-paths that MUST be present (non-null/non-undefined); fails closed if omitted. */
  readonly requiredArgs?: readonly string[];
  /** Explicit dot-path to environment/target identifier. */
  readonly envPath?: string;
  /** If true (default when envPath is set), missing environment fails closed rather than defaulting to "default". */
  readonly envRequired?: boolean;
  /** Explicit monetary extractor (never guesses units or defaults omitted amounts to 0). */
  readonly monetary?: MonetaryExtractorContract;
  /** Deterministic argument predicates evaluated against canonical tool arguments. */
  readonly predicates?: readonly ArgumentPredicate[];
  /** Optional pluggable policy-engine hook (e.g. AWS Cedar, CEL, or Datalog evaluator). */
  readonly customEvaluator?: (
    args: Record<string, unknown>,
    payload: unknown
  ) => { readonly allowed: boolean; readonly reason?: string };
}

export interface CapabilityScope {
  readonly allowed_tools: readonly string[];
  readonly allowed_envs: readonly string[];
  readonly max_amount_usd: number;
  readonly max_window_spend_usd: number;
  readonly max_calls_per_window: number;
  readonly window_seconds: number;
  readonly require_human_quorum: boolean;
  /** Optional per-tool canonical argument predicates (preserved/tightened monotonically across hops). */
  readonly arg_constraints?: Readonly<Record<string, readonly ArgumentPredicate[]>>;
}

export interface DelegationGrantBody {
  readonly v: typeof CXP_VERSION;
  readonly grant_id: string;
  readonly issuer_kid: string;
  readonly subject_kid: string;
  readonly parent_grant_sha256: string | null;
  readonly scope: CapabilityScope;
  readonly not_before: string;
  readonly expires_at: string;
}

export interface DelegationGrant {
  readonly body: DelegationGrantBody;
  readonly alg: CxpAlgorithm;
  readonly sigs: CxpSignatureSet;
}

export interface MandateSignature {
  readonly kid: string;
  readonly alg: CxpAlgorithm;
  readonly sigs: CxpSignatureSet;
}

export interface ExecutionMandateBody {
  readonly v: typeof CXP_VERSION;
  readonly mandate_id: string;
  readonly executor_kid: string;
  readonly mutation_sha256: string;
  readonly nonce: string;
  readonly ts: string;
  readonly expires_at: string;
}

export interface ExecutionMandate {
  readonly body: ExecutionMandateBody;
  readonly delegation_chain?: readonly DelegationGrant[];
  readonly approvals: readonly MandateSignature[];
}

export interface PrincipalKeyEntry {
  readonly kid: string;
  readonly principal_type: PrincipalType;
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

export type CircuitBreakerScopeType = "org" | "principal_type" | "kid" | "tool";

export interface CircuitBreakerRule {
  readonly id: string;
  readonly scope_type: CircuitBreakerScopeType;
  readonly target: string;
  readonly active: boolean;
  readonly reason?: string | null;
  readonly tripped_at?: string | null;
}

export interface PrincipalDirectory {
  readonly v: typeof CXP_VERSION;
  readonly issuer: string;
  readonly updated_at: string;
  readonly keys: readonly PrincipalKeyEntry[];
  readonly circuit_breakers?: readonly CircuitBreakerRule[];
}

export interface ExtractedMutationContext {
  readonly protocol: "mcp" | "json-api";
  readonly tool: string;
  readonly env: string;
  readonly amountUsd: number;
  readonly currency?: string;
  readonly args: Record<string, unknown>;
  readonly mutationSha256: string;
  readonly contractApplied: boolean;
  readonly contractViolation?: string;
}

export interface ExecutionReceiptBody {
  readonly v: typeof CXP_VERSION;
  readonly receipt_id: string;
  readonly ts: string;
  readonly decision: GateDecision;
  readonly reason: string;
  readonly mode: GateMode;
  readonly tool: string;
  readonly env: string;
  readonly amount_usd: number;
  readonly executor_kid: string;
  readonly executor_type: PrincipalType | "unknown";
  readonly approver_kids: readonly string[];
  readonly mutation_sha256: string;
  readonly mandate_sha256: string;
  readonly gate_kid: string;
  readonly break_glass_used: boolean;
}

export interface ExecutionReceipt {
  readonly body: ExecutionReceiptBody;
  readonly alg: CxpAlgorithm;
  readonly sigs: CxpSignatureSet;
}

export interface VelocityRecord {
  readonly tsMs: number;
  readonly amountUsd: number;
}

export interface VelocityCheckResult {
  readonly allowed: boolean;
  readonly reason?: "velocity_spend_cap_exceeded" | "velocity_call_cap_exceeded";
  readonly currentSpendUsd: number;
  readonly currentCalls: number;
}

export interface VelocityTracker {
  checkAndReserve(
    bucketKey: string,
    amountUsd: number,
    windowSeconds: number,
    maxWindowSpendUsd: number,
    maxCallsPerWindow: number,
    nowMs: number
  ): VelocityCheckResult;
}

export interface AsyncVelocityTracker {
  checkAndReserve(
    bucketKey: string,
    amountUsd: number,
    windowSeconds: number,
    maxWindowSpendUsd: number,
    maxCallsPerWindow: number,
    nowMs: number
  ): Promise<VelocityCheckResult>;
}

export interface NonceStore {
  hasAndMark(key: string, expiresAtMs: number, nowMs: number): boolean;
}

export interface AsyncNonceStore {
  hasAndMark(key: string, expiresAtMs: number, nowMs: number): Promise<boolean>;
}

export type GateNonceStore = NonceStore | AsyncNonceStore;
export type GateVelocityTracker = VelocityTracker | AsyncVelocityTracker;

export class InMemoryVelocityTracker implements VelocityTracker {
  private readonly buckets = new Map<string, VelocityRecord[]>();

  checkAndReserve(
    bucketKey: string,
    amountUsd: number,
    windowSeconds: number,
    maxWindowSpendUsd: number,
    maxCallsPerWindow: number,
    nowMs: number
  ): {
    readonly allowed: boolean;
    readonly reason?: "velocity_spend_cap_exceeded" | "velocity_call_cap_exceeded";
    readonly currentSpendUsd: number;
    readonly currentCalls: number;
  } {
    const cutoff = nowMs - windowSeconds * 1000;
    const existing = (this.buckets.get(bucketKey) ?? []).filter((r) => r.tsMs > cutoff);
    const currentSpendUsd = existing.reduce((sum, r) => sum + r.amountUsd, 0);
    const currentCalls = existing.length;

    if (currentCalls + 1 > maxCallsPerWindow) {
      this.buckets.set(bucketKey, existing);
      return {
        allowed: false,
        reason: "velocity_call_cap_exceeded",
        currentSpendUsd,
        currentCalls,
      };
    }

    if (currentSpendUsd + amountUsd > maxWindowSpendUsd + 1e-9) {
      this.buckets.set(bucketKey, existing);
      return {
        allowed: false,
        reason: "velocity_spend_cap_exceeded",
        currentSpendUsd,
        currentCalls,
      };
    }

    existing.push({ tsMs: nowMs, amountUsd });
    this.buckets.set(bucketKey, existing);
    return {
      allowed: true,
      currentSpendUsd: currentSpendUsd + amountUsd,
      currentCalls: currentCalls + 1,
    };
  }

  reset(): void {
    this.buckets.clear();
  }
}

export class InMemoryNonceStore implements NonceStore {
  private readonly seen = new Map<string, number>();

  hasAndMark(key: string, expiresAtMs: number, nowMs: number): boolean {
    if (this.seen.size > 50_000) {
      for (const [k, exp] of this.seen.entries()) {
        if (exp <= nowMs) this.seen.delete(k);
      }
    }
    const existingExp = this.seen.get(key);
    if (existingExp !== undefined && existingExp > nowMs) {
      return true;
    }
    this.seen.set(key, expiresAtMs);
    return false;
  }

  reset(): void {
    this.seen.clear();
  }
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function parseJsonStrict(text: string): unknown {
  canonicalizeJson(text);
  return JSON.parse(text);
}

function isSafeRequestTarget(reqUrl: string): boolean {
  if (!reqUrl.startsWith("/")) return false;
  if (reqUrl.startsWith("//") || reqUrl.includes("@") || reqUrl.includes("\\")) return false;
  for (let i = 0; i < reqUrl.length; i++) {
    const code = reqUrl.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}

function sanitizeHeaderValue(value: unknown): string {
  return String(value).replace(/[\r\n\x00]/g, "");
}

async function readBoundedResponseBytes(res: Response, maxBytes: number): Promise<Buffer> {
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
          throw new Error("upstream_response_too_large");
        }
        chunks.push(Buffer.from(value));
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

function constantTimeEqualStr(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

const STRICT_RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z(?![\s\S])/;

function parseUtcMs(ts: string): number | null {
  if (!STRICT_RFC3339_UTC.test(ts)) return null;
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? ms : null;
}

function validateScope(scope: CapabilityScope): void {
  if (!Array.isArray(scope.allowed_tools) || scope.allowed_tools.length === 0) {
    throw new RangeError("scope.allowed_tools must be a non-empty array");
  }
  if (!Array.isArray(scope.allowed_envs) || scope.allowed_envs.length === 0) {
    throw new RangeError("scope.allowed_envs must be a non-empty array");
  }
  if (!Number.isFinite(scope.max_amount_usd) || scope.max_amount_usd < 0) {
    throw new RangeError("scope.max_amount_usd must be a non-negative finite number");
  }
  if (!Number.isFinite(scope.max_window_spend_usd) || scope.max_window_spend_usd < 0) {
    throw new RangeError("scope.max_window_spend_usd must be a non-negative finite number");
  }
  if (!Number.isInteger(scope.max_calls_per_window) || scope.max_calls_per_window < 1) {
    throw new RangeError("scope.max_calls_per_window must be a positive integer");
  }
  if (!Number.isInteger(scope.window_seconds) || scope.window_seconds < 1) {
    throw new RangeError("scope.window_seconds must be a positive integer");
  }
}

export function principalEntryToPublicKey(entry: PrincipalKeyEntry): CxpPublicKey {
  return {
    v: CXP_VERSION,
    kid: entry.kid,
    alg: entry.alg,
    createdAt: entry.not_before,
    ...(entry.public_keys["ecdsa-p256"]?.key !== undefined
      ? { ecdsaP256: entry.public_keys["ecdsa-p256"].key }
      : {}),
    ...(entry.public_keys["ed25519"]?.key !== undefined
      ? { ed25519: entry.public_keys["ed25519"].key }
      : {}),
    ...(entry.public_keys["ecdsa-p384"]?.key !== undefined
      ? { ecdsaP384: entry.public_keys["ecdsa-p384"].key }
      : {}),
    ...(entry.public_keys["ml-dsa-65"]?.key !== undefined
      ? { mlDsa65: entry.public_keys["ml-dsa-65"].key }
      : {}),
    ...(entry.public_keys["ml-dsa-87"]?.key !== undefined
      ? { mlDsa87: entry.public_keys["ml-dsa-87"].key }
      : {}),
  };
}

export function publicKeyToPrincipalEntry(
  publicKey: CxpPublicKey,
  principalType: PrincipalType,
  options: {
    readonly status?: KeyEpochStatus;
    readonly notBefore?: string;
    readonly notAfter?: string;
    readonly revokedAt?: string | null;
    readonly revocationReason?: RevocationReason | null;
  } = {}
): PrincipalKeyEntry {
  return {
    kid: publicKey.kid,
    principal_type: principalType,
    alg: publicKey.alg,
    status: options.status ?? "active",
    not_before: options.notBefore ?? "2026-01-01T00:00:00Z",
    not_after: options.notAfter ?? "2028-01-01T00:00:00Z",
    ...(options.revokedAt !== undefined ? { revoked_at: options.revokedAt } : {}),
    ...(options.revocationReason !== undefined ? { revocation_reason: options.revocationReason } : {}),
    public_keys: {
      ...(publicKey.ecdsaP256 !== undefined
        ? { "ecdsa-p256": { format: "spki-der-b64u", key: publicKey.ecdsaP256 } }
        : {}),
      ...(publicKey.ed25519 !== undefined
        ? { ed25519: { format: "spki-der-b64u", key: publicKey.ed25519 } }
        : {}),
      ...(publicKey.ecdsaP384 !== undefined
        ? { "ecdsa-p384": { format: "spki-der-b64u", key: publicKey.ecdsaP384 } }
        : {}),
      ...(publicKey.mlDsa65 !== undefined
        ? { "ml-dsa-65": { format: "fips204-raw-b64u", key: publicKey.mlDsa65 } }
        : {}),
      ...(publicKey.mlDsa87 !== undefined
        ? { "ml-dsa-87": { format: "fips204-raw-b64u", key: publicKey.mlDsa87 } }
        : {}),
    },
  };
}

const FORBIDDEN_PATH_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_PREDICATE_REGEX_LENGTH = 1024;

function compilePredicateRegex(pattern: string): RegExp | null {
  if (pattern.length > MAX_PREDICATE_REGEX_LENGTH) return null;
  try {
    // Always non-global/non-sticky so .test() is stateless and deterministic.
    return new RegExp(pattern, "i");
  } catch {
    return null;
  }
}

/**
 * Canonicalizes SQL for policy checks only: strips line/block comments (respecting
 * quoted literals and identifiers) and collapses whitespace so comment-splitting
 * cannot evade verb allowlists or destructive-keyword denials.
 */
export function normalizeSqlForPolicy(sql: string): string {
  let out = "";
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const ch = sql[i]!;
    const next = sql[i + 1];
    if (ch === "'" || ch === '"' || ch === "`") {
      const q = ch;
      out += ch;
      i += 1;
      while (i < n) {
        const c = sql[i]!;
        if (c === "\\" && i + 1 < n) {
          out += c + sql[i + 1]!;
          i += 2;
          continue;
        }
        if (c === q) {
          out += c;
          i += 1;
          if (sql[i] === q) {
            out += sql[i]!;
            i += 1;
            continue;
          }
          break;
        }
        out += c;
        i += 1;
      }
      continue;
    }
    if (ch === "$") {
      const tagMatch = /^(\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$)/.exec(sql.slice(i));
      if (tagMatch) {
        const tag = tagMatch[1]!;
        const endIdx = sql.indexOf(tag, i + tag.length);
        if (endIdx !== -1) {
          out += sql.slice(i, endIdx + tag.length);
          i = endIdx + tag.length;
          continue;
        }
      }
    }
    if (ch === "-" && next === "-") {
      i += 2;
      while (i < n && sql[i] !== "\n" && sql[i] !== "\r") i += 1;
      out += " ";
      continue;
    }
    if (ch === "/" && next === "*") {
      // MySQL/MariaDB executable comments (/*! ... */, /*M! ... */) run their
      // contents as SQL. Keep them verbatim so destructive verbs cannot hide.
      const executable =
        sql[i + 2] === "!" || (sql[i + 2] === "M" && sql[i + 3] === "!");
      if (executable) {
        const close = sql.indexOf("*/", i + 2);
        if (close === -1) {
          out += sql.slice(i);
          i = n;
        } else {
          out += sql.slice(i, close + 2);
          i = close + 2;
        }
        continue;
      }
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (sql[i] === "/" && sql[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (sql[i] === "*" && sql[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      out += " ";
      continue;
    }
    out += ch;
    i += 1;
  }
  return out.replace(/\s+/g, " ").trim();
}

/**
 * Safely resolves a dot-separated path (e.g. "target.env") inside a canonical arguments object.
 * Blocks prototype-chain traversal.
 */
export function getPathValue(obj: Record<string, unknown>, dotPath: string): unknown {
  const parts = dotPath.split(".");
  let cur: unknown = obj;
  for (const part of parts) {
    if (!part || FORBIDDEN_PATH_SEGMENTS.has(part)) return undefined;
    if (cur === null || typeof cur !== "object" || Array.isArray(cur)) return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

/**
 * Evaluates a single deterministic ArgumentPredicate against canonical tool arguments.
 * Fails closed on missing required paths or type mismatches.
 */
export function evaluateArgumentPredicate(
  args: Record<string, unknown>,
  predicate: ArgumentPredicate
): { readonly passed: boolean; readonly reason?: string } {
  const val = getPathValue(args, predicate.path);
  const isMissing = val === undefined || val === null;

  if (predicate.op === "exists") {
    return isMissing
      ? { passed: false, reason: `policy_predicate_failed:${predicate.path}:exists` }
      : { passed: true };
  }

  if (isMissing) {
    if (predicate.required === false) {
      return { passed: true };
    }
    return { passed: false, reason: `missing_required_arg:${predicate.path}` };
  }

  switch (predicate.op) {
    case "eq":
      return val === predicate.value
        ? { passed: true }
        : { passed: false, reason: `policy_predicate_failed:${predicate.path}:eq` };
    case "neq":
      return val !== predicate.value
        ? { passed: true }
        : { passed: false, reason: `policy_predicate_failed:${predicate.path}:neq` };
    case "in":
      return Array.isArray(predicate.value) && predicate.value.includes(val)
        ? { passed: true }
        : { passed: false, reason: `policy_predicate_failed:${predicate.path}:in` };
    case "not_in":
      return Array.isArray(predicate.value) && !predicate.value.includes(val)
        ? { passed: true }
        : { passed: false, reason: `policy_predicate_failed:${predicate.path}:not_in` };
    case "lte":
      return typeof val === "number" &&
        Number.isFinite(val) &&
        typeof predicate.value === "number" &&
        Number.isFinite(predicate.value) &&
        val <= predicate.value + 1e-9
        ? { passed: true }
        : { passed: false, reason: `policy_predicate_failed:${predicate.path}:lte` };
    case "lt":
      return typeof val === "number" &&
        Number.isFinite(val) &&
        typeof predicate.value === "number" &&
        Number.isFinite(predicate.value) &&
        val < predicate.value
        ? { passed: true }
        : { passed: false, reason: `policy_predicate_failed:${predicate.path}:lt` };
    case "gte":
      return typeof val === "number" &&
        Number.isFinite(val) &&
        typeof predicate.value === "number" &&
        Number.isFinite(predicate.value) &&
        val >= predicate.value - 1e-9
        ? { passed: true }
        : { passed: false, reason: `policy_predicate_failed:${predicate.path}:gte` };
    case "gt":
      return typeof val === "number" &&
        Number.isFinite(val) &&
        typeof predicate.value === "number" &&
        Number.isFinite(predicate.value) &&
        val > predicate.value
        ? { passed: true }
        : { passed: false, reason: `policy_predicate_failed:${predicate.path}:gt` };
    case "regex": {
      if (predicate.normalize !== undefined && predicate.normalize !== "sql") {
        return { passed: false, reason: `policy_normalize_unsupported:${predicate.path}` };
      }
      if (typeof val !== "string" || typeof predicate.value !== "string") {
        return { passed: false, reason: `policy_predicate_failed:${predicate.path}:regex` };
      }
      const re = compilePredicateRegex(predicate.value);
      if (!re) return { passed: false, reason: `policy_predicate_failed:${predicate.path}:regex` };
      const target = predicate.normalize === "sql" ? normalizeSqlForPolicy(val) : val;
      return re.test(target)
        ? { passed: true }
        : { passed: false, reason: `policy_predicate_failed:${predicate.path}:regex` };
    }
    case "not_regex": {
      if (predicate.normalize !== undefined && predicate.normalize !== "sql") {
        return { passed: false, reason: `policy_normalize_unsupported:${predicate.path}` };
      }
      if (typeof val !== "string" || typeof predicate.value !== "string") {
        return { passed: false, reason: `policy_predicate_failed:${predicate.path}:not_regex` };
      }
      const re = compilePredicateRegex(predicate.value);
      if (!re) return { passed: false, reason: `policy_predicate_failed:${predicate.path}:not_regex` };
      const target = predicate.normalize === "sql" ? normalizeSqlForPolicy(val) : val;
      return !re.test(target)
        ? { passed: true }
        : { passed: false, reason: `policy_predicate_failed:${predicate.path}:not_regex` };
    }
    default:
      return { passed: false, reason: `policy_predicate_unsupported:${predicate.path}` };
  }
}

/**
 * Extracts deterministic tool, environment, spend amount, canonical args, and RFC 8785 SHA-256 digest
 * from either an MCP JSON-RPC `tools/call` payload or a generic JSON API/CI mutation.
 *
 * When a server-bound `ToolPolicyContract` is supplied (recommended for all production gates),
 * extraction strictly obeys the contract and FAILS CLOSED on omitted monetary/environment/required fields
 * (preventing omitted-amount full-refund bypasses and minor-unit confusion).
 */
export function normalizeToolPolicyKey(name: string): string {
  return name.trim().toLowerCase();
}

export function lookupToolPolicyContract(
  policies: Readonly<Record<string, ToolPolicyContract>> | undefined,
  tool: string
): ToolPolicyContract | undefined {
  if (!policies) return undefined;
  if (Object.prototype.hasOwnProperty.call(policies, tool)) return policies[tool];
  const key = normalizeToolPolicyKey(tool);
  if (Object.prototype.hasOwnProperty.call(policies, key)) return policies[key];
  for (const [candidate, contract] of Object.entries(policies)) {
    if (normalizeToolPolicyKey(candidate) === key) return contract;
  }
  return undefined;
}

export function extractMutationContext(
  payload: unknown,
  options: {
    readonly toolPolicies?: Readonly<Record<string, ToolPolicyContract>>;
    readonly requireToolPolicyContract?: boolean;
  } = {}
): ExtractedMutationContext {
  const bytes = canonicalizeToBytes(payload);
  const mutationSha256 = sha256Hex(bytes);

  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    throw new TypeError("Mutation payload must be a JSON object");
  }
  const obj = payload as Record<string, unknown>;

  let protocol: "mcp" | "json-api";
  let tool: string;
  let args: Record<string, unknown>;

  // MCP JSON-RPC 2.0 tools/call envelope
  if (obj.jsonrpc === "2.0" && obj.method === "tools/call" && obj.params && typeof obj.params === "object") {
    const params = obj.params as Record<string, unknown>;
    protocol = "mcp";
    tool = typeof params.name === "string" && params.name.trim().length > 0 ? params.name.trim() : "unknown_tool";
    args =
      params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};
  } else {
    // Generic JSON API / CI infrastructure mutation payload
    protocol = "json-api";
    const toolRaw = obj.tool ?? obj.action ?? obj.type ?? "unknown_action";
    tool = typeof toolRaw === "string" && toolRaw.trim().length > 0 ? toolRaw.trim() : "unknown_action";
    args = obj;
  }

  const contract = lookupToolPolicyContract(options.toolPolicies, tool);
  if (!contract && options.requireToolPolicyContract) {
    return {
      protocol,
      tool,
      env: "uncontracted",
      amountUsd: 0,
      args,
      mutationSha256,
      contractApplied: false,
      contractViolation: `unregistered_tool_contract:${tool}`,
    };
  }

  if (contract) {
    // 1. Required argument presence check (fail-closed)
    for (const reqPath of contract.requiredArgs ?? []) {
      const val = getPathValue(args, reqPath);
      if (val === undefined || val === null || (typeof val === "string" && val.trim().length === 0)) {
        return {
          protocol,
          tool,
          env: "unspecified",
          amountUsd: 0,
          args,
          mutationSha256,
          contractApplied: true,
          contractViolation: `missing_required_arg:${reqPath}`,
        };
      }
    }

    // 2. Explicit environment extraction (no silent fallback to "default" when envPath is configured)
    let env = "unspecified";
    if (contract.envPath) {
      const envVal = getPathValue(args, contract.envPath);
      if (typeof envVal === "string" && envVal.trim().length > 0) {
        env = envVal.trim();
      } else if (contract.envRequired !== false) {
        return {
          protocol,
          tool,
          env: "unspecified",
          amountUsd: 0,
          args,
          mutationSha256,
          contractApplied: true,
          contractViolation: `missing_required_env_arg:${contract.envPath}`,
        };
      }
    } else {
      const legacyEnvRaw = args.env ?? args.environment;
      if (typeof legacyEnvRaw === "string" && legacyEnvRaw.trim().length > 0) {
        env = legacyEnvRaw.trim();
      }
    }

    // 3. Explicit monetary extraction (strict unit scaling + currency check + no omitted-amount=0 bypass!)
    let amountUsd = 0;
    let currency: string | undefined;
    if (contract.monetary) {
      const m = contract.monetary;
      const rawAmount = getPathValue(args, m.path);
      if (rawAmount === undefined || rawAmount === null) {
        // CXP-001 §4.6.1: an omitted amount is never zero and never unbounded.
        return {
          protocol,
          tool,
          env,
          amountUsd: 0,
          args,
          mutationSha256,
          contractApplied: true,
          contractViolation: `missing_required_monetary_arg:${m.path}`,
        };
      } else if (typeof rawAmount !== "number" || !Number.isFinite(rawAmount) || rawAmount < 0) {
        return {
          protocol,
          tool,
          env,
          amountUsd: 0,
          args,
          mutationSha256,
          contractApplied: true,
          contractViolation: `invalid_monetary_arg:${m.path}`,
        };
      } else {
        amountUsd = rawAmount * m.scale;
      }

      if (m.currencyPath) {
        const rawCur = getPathValue(args, m.currencyPath);
        if (typeof rawCur !== "string" || rawCur.trim().length === 0) {
          if (m.allowedCurrencies && m.allowedCurrencies.length > 0) {
            return {
              protocol,
              tool,
              env,
              amountUsd,
              args,
              mutationSha256,
              contractApplied: true,
              contractViolation: `missing_required_currency_arg:${m.currencyPath}`,
            };
          }
        } else {
          currency = rawCur.trim().toUpperCase();
          if (
            m.allowedCurrencies &&
            m.allowedCurrencies.length > 0 &&
            !m.allowedCurrencies.map((c) => c.toUpperCase()).includes(currency)
          ) {
            return {
              protocol,
              tool,
              env,
              amountUsd,
              currency,
              args,
              mutationSha256,
              contractApplied: true,
              contractViolation: `currency_not_allowed:${currency}`,
            };
          }
        }
      }
    }

    // 4. Deterministic server-bound argument predicates
    for (const pred of contract.predicates ?? []) {
      const pRes = evaluateArgumentPredicate(args, pred);
      if (!pRes.passed) {
        return {
          protocol,
          tool,
          env,
          amountUsd,
          ...(currency !== undefined ? { currency } : {}),
          args,
          mutationSha256,
          contractApplied: true,
          contractViolation: pRes.reason ?? `policy_predicate_failed:${pred.path}`,
        };
      }
    }

    // 5. Optional pluggable policy engine (e.g. Cedar / CEL / Datalog)
    if (contract.customEvaluator) {
      const customRes = contract.customEvaluator(args, payload);
      if (!customRes.allowed) {
        return {
          protocol,
          tool,
          env,
          amountUsd,
          ...(currency !== undefined ? { currency } : {}),
          args,
          mutationSha256,
          contractApplied: true,
          contractViolation: customRes.reason ?? `custom_policy_denied:${tool}`,
        };
      }
    }

    return {
      protocol,
      tool,
      env,
      amountUsd,
      ...(currency !== undefined ? { currency } : {}),
      args,
      mutationSha256,
      contractApplied: true,
    };
  }

  // Legacy uncontracted fallback (preserved for backward compatibility when no ToolPolicyContract is supplied)
  const envRaw = args.env ?? args.environment ?? "default";
  const env = typeof envRaw === "string" && envRaw.trim().length > 0 ? envRaw.trim() : "default";
  const legacy = extractAmountUsd(args);
  if (legacy.invalidKey !== undefined) {
    return {
      protocol,
      tool,
      env,
      amountUsd: 0,
      args,
      mutationSha256,
      contractApplied: false,
      contractViolation: `invalid_monetary_arg:${legacy.invalidKey}`,
    };
  }
  return { protocol, tool, env, amountUsd: legacy.amountUsd, args, mutationSha256, contractApplied: false };
}

function extractAmountUsd(record: Record<string, unknown>): {
  readonly amountUsd: number;
  readonly invalidKey?: string;
} {
  if (typeof record.amount_usd === "number" && Number.isFinite(record.amount_usd)) {
    if (record.amount_usd < 0) return { amountUsd: 0, invalidKey: "amount_usd" };
    return { amountUsd: record.amount_usd };
  }
  if (typeof record.amount_cents === "number" && Number.isFinite(record.amount_cents)) {
    if (record.amount_cents < 0) return { amountUsd: 0, invalidKey: "amount_cents" };
    return { amountUsd: record.amount_cents / 100 };
  }
  if (typeof record.amount === "number" && Number.isFinite(record.amount)) {
    if (record.amount < 0) return { amountUsd: 0, invalidKey: "amount" };
    return { amountUsd: record.amount };
  }
  if (
    (typeof record.amount_usd === "number" && !Number.isFinite(record.amount_usd)) ||
    (typeof record.amount_cents === "number" && !Number.isFinite(record.amount_cents)) ||
    (typeof record.amount === "number" && !Number.isFinite(record.amount))
  ) {
    const key =
      typeof record.amount_usd === "number" && !Number.isFinite(record.amount_usd)
        ? "amount_usd"
        : typeof record.amount_cents === "number" && !Number.isFinite(record.amount_cents)
          ? "amount_cents"
          : "amount";
    return { amountUsd: 0, invalidKey: key };
  }
  return { amountUsd: 0 };
}

/**
 * Checks whether `child` is strictly monotonic (child ⊆ parent) per CXP-001 §5.3.
 */
export function checkMonotonicAttenuation(
  parent: DelegationGrantBody,
  child: DelegationGrantBody
): { readonly valid: boolean; readonly error?: string } {
  const parentTools = new Set(parent.scope.allowed_tools);
  for (const t of child.scope.allowed_tools) {
    if (!parentTools.has(t)) {
      return { valid: false, error: `delegation_widening_violation: tool '${t}' not permitted by parent grant` };
    }
  }
  const parentEnvs = new Set(parent.scope.allowed_envs);
  for (const e of child.scope.allowed_envs) {
    if (!parentEnvs.has(e)) {
      return { valid: false, error: `delegation_widening_violation: env '${e}' not permitted by parent grant` };
    }
  }
  if (child.scope.max_amount_usd > parent.scope.max_amount_usd) {
    return {
      valid: false,
      error: `delegation_widening_violation: max_amount_usd (${child.scope.max_amount_usd}) exceeds parent (${parent.scope.max_amount_usd})`,
    };
  }
  if (child.scope.max_window_spend_usd > parent.scope.max_window_spend_usd) {
    return {
      valid: false,
      error: `delegation_widening_violation: max_window_spend_usd (${child.scope.max_window_spend_usd}) exceeds parent (${parent.scope.max_window_spend_usd})`,
    };
  }
  if (child.scope.max_calls_per_window > parent.scope.max_calls_per_window) {
    return {
      valid: false,
      error: `delegation_widening_violation: max_calls_per_window (${child.scope.max_calls_per_window}) exceeds parent (${parent.scope.max_calls_per_window})`,
    };
  }
  if (
    !Number.isInteger(child.scope.window_seconds) ||
    child.scope.window_seconds <= 0
  ) {
    return {
      valid: false,
      error: "delegation_widening_violation: window_seconds must be a positive integer",
    };
  }
  if (child.scope.window_seconds < parent.scope.window_seconds) {
    return {
      valid: false,
      error: `delegation_widening_violation: window_seconds (${child.scope.window_seconds}) shorter than parent (${parent.scope.window_seconds})`,
    };
  }
  const pNb = parseUtcMs(parent.not_before);
  const pExp = parseUtcMs(parent.expires_at);
  const cNb = parseUtcMs(child.not_before);
  const cExp = parseUtcMs(child.expires_at);
  if (pNb === null || pExp === null || cNb === null || cExp === null) {
    return { valid: false, error: "delegation_invalid_timestamps" };
  }
  if (cNb < pNb || cExp > pExp) {
    return {
      valid: false,
      error: "delegation_widening_violation: child validity window extends outside parent grant",
    };
  }
  if (parent.scope.require_human_quorum && !child.scope.require_human_quorum) {
    return {
      valid: false,
      error: "delegation_widening_violation: child cannot disable require_human_quorum",
    };
  }
  // Monotonic arg_constraints: every parent predicate on a retained tool MUST be preserved verbatim by child
  if (parent.scope.arg_constraints) {
    const childConstraints = child.scope.arg_constraints ?? {};
    for (const tool of child.scope.allowed_tools) {
      const parentPreds = parent.scope.arg_constraints[tool];
      if (!parentPreds || parentPreds.length === 0) continue;
      const childPreds = childConstraints[tool] ?? [];
      const childSerialized = new Set(childPreds.map((p) => JSON.stringify(p)));
      for (const pp of parentPreds) {
        if (!childSerialized.has(JSON.stringify(pp))) {
          return {
            valid: false,
            error: `delegation_widening_violation: child dropped parent arg_constraint on tool '${tool}' (${pp.path} ${pp.op})`,
          };
        }
      }
    }
  }
  return { valid: true };
}

export function createDelegationGrant(
  issuerPrivateKey: CxpPrivateKey,
  input: {
    readonly subjectKid: string;
    readonly scope: CapabilityScope;
    readonly grantId?: string;
    readonly notBefore?: string;
    readonly expiresAt?: string;
  }
): DelegationGrant {
  validateScope(input.scope);
  const now = new Date();
  const notBefore = input.notBefore ?? now.toISOString().replace(/\.\d{3}Z$/, "Z");
  const expiresAt =
    input.expiresAt ?? new Date(now.getTime() + 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const body: DelegationGrantBody = {
    v: CXP_VERSION,
    grant_id: input.grantId ?? `grt_${randomBytes(12).toString("hex")}`,
    issuer_kid: issuerPrivateKey.kid,
    subject_kid: input.subjectKid,
    parent_grant_sha256: null,
    scope: input.scope,
    not_before: notBefore,
    expires_at: expiresAt,
  };
  const { sigs } = signCanonicalObject(CXP_DELEGATION_DOMAIN, body, issuerPrivateKey);
  return { body, alg: issuerPrivateKey.alg, sigs };
}

export function attenuateDelegation(
  parentSubjectPrivateKey: CxpPrivateKey,
  parentChain: readonly DelegationGrant[],
  input: {
    readonly subjectKid: string;
    readonly scope: CapabilityScope;
    readonly grantId?: string;
    readonly notBefore?: string;
    readonly expiresAt?: string;
    /** Set true ONLY in adversarial tests to craft a widening forgery for gate rejection testing. */
    readonly unsafeAllowWideningForTest?: boolean;
  }
): readonly DelegationGrant[] {
  if (parentChain.length === 0) {
    throw new RangeError("parentChain must contain at least one DelegationGrant");
  }
  if (parentChain.length >= MAX_DELEGATION_DEPTH) {
    throw new RangeError(`Delegation chain exceeds max depth (${MAX_DELEGATION_DEPTH})`);
  }
  validateScope(input.scope);
  const parent = parentChain[parentChain.length - 1]!;
  if (parent.body.subject_kid !== parentSubjectPrivateKey.kid) {
    throw new Error(
      `Signer kid (${parentSubjectPrivateKey.kid}) does not match parent subject_kid (${parent.body.subject_kid})`
    );
  }
  const parentSha256 = sha256Hex(canonicalizeToBytes(parent));
  const body: DelegationGrantBody = {
    v: CXP_VERSION,
    grant_id: input.grantId ?? `grt_${randomBytes(12).toString("hex")}`,
    issuer_kid: parentSubjectPrivateKey.kid,
    subject_kid: input.subjectKid,
    parent_grant_sha256: parentSha256,
    scope: input.scope,
    not_before: input.notBefore ?? parent.body.not_before,
    expires_at: input.expiresAt ?? parent.body.expires_at,
  };
  if (!input.unsafeAllowWideningForTest) {
    const check = checkMonotonicAttenuation(parent.body, body);
    if (!check.valid) {
      throw new Error(check.error);
    }
  }
  const { sigs } = signCanonicalObject(CXP_DELEGATION_DOMAIN, body, parentSubjectPrivateKey);
  return [...parentChain, { body, alg: parentSubjectPrivateKey.alg, sigs }];
}

/** Canonical SHA-256 digest of a DelegationGrant (body + alg + sigs). */
export function delegationGrantSha256(grant: DelegationGrant): string {
  return sha256Hex(canonicalizeToBytes(grant));
}

/**
 * Full cryptographic verification of a signed delegation chain: root human,
 * parent-hash linkage, monotonic attenuation, algorithm downgrade protection,
 * key epochs, validity windows, and every hop's signature.
 */
export function verifyDelegationChain(
  chain: readonly DelegationGrant[],
  directory: PrincipalDirectory,
  options: { readonly now?: string } = {}
): { readonly valid: boolean; readonly error?: string } {
  if (chain.length === 0) return { valid: false, error: "missing_delegation_chain" };
  if (chain.length > MAX_DELEGATION_DEPTH) return { valid: false, error: "delegation_chain_too_deep" };
  const nowStr = options.now ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const nowMs = parseUtcMs(nowStr) ?? Date.now();
  const keyMap = new Map<string, PrincipalKeyEntry>();
  for (const k of directory.keys) keyMap.set(k.kid, k);
  let previousIssuerEntry: PrincipalKeyEntry | undefined;
  for (let i = 0; i < chain.length; i++) {
    const grant = chain[i]!;
    if (!grant || typeof grant !== "object" || !grant.body || typeof grant.body !== "object") {
      return { valid: false, error: "invalid_delegation_grant" };
    }
    if (grant.body.v !== CXP_VERSION) return { valid: false, error: "profile_version_unsupported" };
    const issuerEntry = keyMap.get(grant.body.issuer_kid);
    if (!issuerEntry) return { valid: false, error: `unknown_delegation_issuer:${grant.body.issuer_kid}` };
    const algViolation = principalAlgorithmViolation(issuerEntry);
    if (algViolation !== null) return { valid: false, error: algViolation };
    if (grant.alg !== issuerEntry.alg) {
      return { valid: false, error: `delegation_alg_mismatch:${issuerEntry.kid}` };
    }
    if (previousIssuerEntry !== undefined) {
      if (
        algorithmStrength(issuerEntry.alg) < algorithmStrength(previousIssuerEntry.alg) ||
        (isHybridAlgorithm(previousIssuerEntry.alg) && !isHybridAlgorithm(issuerEntry.alg))
      ) {
        return { valid: false, error: "downgrade_forbidden" };
      }
    }
    previousIssuerEntry = issuerEntry;
    if (i === 0) {
      if (issuerEntry.principal_type !== "human") {
        return { valid: false, error: "delegation_root_must_be_human" };
      }
      if (grant.body.parent_grant_sha256 !== null) {
        return { valid: false, error: "delegation_root_invalid_parent" };
      }
    } else {
      const parent = chain[i - 1]!;
      const expectedParentHash = delegationGrantSha256(parent);
      if (
        grant.body.parent_grant_sha256 === null ||
        !constantTimeEqualStr(grant.body.parent_grant_sha256, expectedParentHash)
      ) {
        return { valid: false, error: "delegation_parent_hash_mismatch" };
      }
      if (grant.body.issuer_kid !== parent.body.subject_kid) {
        return { valid: false, error: "delegation_subject_chain_broken" };
      }
      const mono = checkMonotonicAttenuation(parent.body, grant.body);
      if (!mono.valid) return { valid: false, error: mono.error ?? "delegation_widening_violation" };
    }
    const epoch = evaluatePrincipalEpoch(issuerEntry, nowMs, "live", nowMs);
    if (!epoch.accepted) return { valid: false, error: `delegation_issuer_${epoch.reason}:${issuerEntry.kid}` };
    const gNb = parseUtcMs(grant.body.not_before);
    const gExp = parseUtcMs(grant.body.expires_at);
    if (gNb === null || gExp === null || nowMs < gNb || nowMs > gExp) {
      return { valid: false, error: "delegation_expired_or_not_yet_valid" };
    }
    const pubKey = principalEntryToPublicKey(issuerEntry);
    const ver = verifyCanonicalObject(CXP_DELEGATION_DOMAIN, grant.body, grant.sigs, pubKey);
    if (!ver.valid) return { valid: false, error: `invalid_delegation_signature:${issuerEntry.kid}` };
  }
  const leafBody = chain[chain.length - 1]?.body;
  if (!leafBody || typeof leafBody !== "object") {
    return { valid: false, error: "invalid_delegation_grant" };
  }
  const leafIssuer = keyMap.get(leafBody.issuer_kid);
  const leafSubject = keyMap.get(leafBody.subject_kid);
  if (leafSubject !== undefined) {
    const subjViolation = principalAlgorithmViolation(leafSubject);
    if (subjViolation !== null) return { valid: false, error: subjViolation };
    if (leafIssuer !== undefined) {
      if (
        algorithmStrength(leafSubject.alg) < algorithmStrength(leafIssuer.alg) ||
        (isHybridAlgorithm(leafIssuer.alg) && !isHybridAlgorithm(leafSubject.alg))
      ) {
        return { valid: false, error: "downgrade_forbidden" };
      }
    }
  }
  return { valid: true };
}

export function createExecutionMandate(
  executorPrivateKey: CxpPrivateKey,
  payload: unknown,
  options: {
    readonly delegationChain?: readonly DelegationGrant[];
    readonly ttlSeconds?: number;
    readonly ts?: string;
    readonly nonce?: string;
    readonly mandateId?: string;
  } = {}
): ExecutionMandate {
  const { mutationSha256 } = extractMutationContext(payload);
  const ts = options.ts ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const tsMs = parseUtcMs(ts);
  if (tsMs === null) {
    throw new RangeError(`Invalid RFC 3339 UTC ts: ${ts}`);
  }
  const ttlSeconds = options.ttlSeconds ?? 120;
  const expiresAt = new Date(tsMs + ttlSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const body: ExecutionMandateBody = {
    v: CXP_VERSION,
    mandate_id: options.mandateId ?? `mnd_${randomBytes(12).toString("hex")}`,
    executor_kid: executorPrivateKey.kid,
    mutation_sha256: mutationSha256,
    nonce: options.nonce ?? randomBytes(16).toString("base64url"),
    ts,
    expires_at: expiresAt,
  };
  const { sigs } = signCanonicalObject(CXP_MANDATE_DOMAIN, body, executorPrivateKey);
  return {
    body,
    ...(options.delegationChain !== undefined ? { delegation_chain: options.delegationChain } : {}),
    approvals: [{ kid: executorPrivateKey.kid, alg: executorPrivateKey.alg, sigs }],
  };
}

export function cosignExecutionMandate(
  approverPrivateKey: CxpPrivateKey,
  mandate: ExecutionMandate
): ExecutionMandate {
  const { sigs } = signCanonicalObject(CXP_MANDATE_DOMAIN, mandate.body, approverPrivateKey);
  const nextApproval: MandateSignature = {
    kid: approverPrivateKey.kid,
    alg: approverPrivateKey.alg,
    sigs,
  };
  return {
    ...mandate,
    approvals: [...mandate.approvals.filter((a) => a.kid !== approverPrivateKey.kid), nextApproval],
  };
}

/**
 * Builds 4 KB-safe compact HTTP pointer headers (<= 181 B) for carrying a CXP Execution Mandate.
 */
export function buildCompactMandateHeaders(mandate: ExecutionMandate): {
  readonly headers: {
    readonly "X-CXP-Version": typeof CXP_VERSION;
    readonly "X-CXP-Mandate-SHA256": string;
    readonly "X-CXP-Principal": string;
  };
  readonly headerBytes: number;
} {
  const mandateSha256 = sha256Hex(canonicalizeToBytes(mandate));
  const headers = {
    "X-CXP-Version": CXP_VERSION,
    "X-CXP-Mandate-SHA256": mandateSha256,
    "X-CXP-Principal": mandate.body.executor_kid,
  } as const;
  const headerBytes = Object.entries(headers).reduce(
    (sum, [k, v]) => sum + Buffer.byteLength(`${k}: ${v}\r\n`, "utf8"),
    0
  );
  return { headers, headerBytes };
}

function evaluatePrincipalEpoch(
  entry: PrincipalKeyEntry,
  nowMs: number,
  mode: "live" | "archival",
  sigTsMs: number
): { readonly accepted: boolean; readonly reason: string; readonly gracePeriod: boolean } {
  const nb = parseUtcMs(entry.not_before);
  const na = parseUtcMs(entry.not_after);
  if (nb === null || na === null) {
    return { accepted: false, reason: "invalid_key_epoch_window", gracePeriod: false };
  }
  if (
    entry.status !== "active" &&
    entry.status !== "grace-period" &&
    entry.status !== "revoked"
  ) {
    return { accepted: false, reason: "unknown_key_status", gracePeriod: false };
  }
  if (entry.status === "revoked") {
    if (mode === "live") {
      return { accepted: false, reason: "key_revoked", gracePeriod: false };
    }
    const revMs = entry.revoked_at ? parseUtcMs(entry.revoked_at) : null;
    if (entry.revocation_reason === "key_compromise") {
      return { accepted: false, reason: "key_compromised", gracePeriod: false };
    }
    if (revMs !== null && sigTsMs >= nb && sigTsMs <= revMs) {
      return { accepted: true, reason: "accepted_archival_superseded", gracePeriod: false };
    }
    return { accepted: false, reason: "key_revoked_archival", gracePeriod: false };
  }
  if (nowMs < nb) return { accepted: false, reason: "key_not_yet_valid", gracePeriod: false };
  if (nowMs > na) return { accepted: false, reason: "key_expired", gracePeriod: false };
  if (entry.status === "grace-period") {
    return { accepted: true, reason: "accepted_grace_period", gracePeriod: true };
  }
  return { accepted: true, reason: "accepted_active", gracePeriod: false };
}

export interface EvaluateGateInput {
  readonly payload: unknown;
  readonly mandate: ExecutionMandate;
  readonly directory: PrincipalDirectory;
  readonly gatePrivateKey: CxpPrivateKey;
  readonly mode?: GateMode;
  readonly now?: string;
  readonly velocityTracker?: GateVelocityTracker;
  readonly nonceStore?: GateNonceStore;
  /** Server-bound Tool Policy Contracts (explicit argument extractors, required fields, predicates & Cedar/CEL hooks). */
  readonly toolPolicies?: Readonly<Record<string, ToolPolicyContract>>;
  /** When true, rejects any tool lacking an explicit server-bound ToolPolicyContract (recommended for production). */
  readonly requireToolPolicyContract?: boolean;
  /** Locally pinned human kids that can bypass org/agent circuit breakers offline (break-glass). */
  readonly breakGlassHumanKids?: readonly string[];
  readonly breakGlassThreshold?: number;
  /** Require a human co-signer even when no delegation chain is present (e.g. direct CI/SaaS apply). */
  readonly requireHumanQuorumByDefault?: boolean;
}

export interface GateEvaluationResult {
  readonly allowed: boolean;
  readonly decision: GateDecision;
  readonly reason: string;
  readonly gracePeriodUsed: boolean;
  readonly breakGlassUsed: boolean;
  readonly mutation: ExtractedMutationContext;
  readonly effectiveScope?: CapabilityScope;
  readonly velocity?: {
    readonly windowSpendUsd: number;
    readonly windowCalls: number;
  };
  readonly receipt: ExecutionReceipt;
  readonly receiptSha256: string;
}

export interface EvaluateGateAsyncInput extends Omit<EvaluateGateInput, "velocityTracker" | "nonceStore"> {
  readonly velocityTracker?: GateVelocityTracker;
  readonly nonceStore?: GateNonceStore;
}

type GateStoreOp =
  | { readonly kind: "nonce"; readonly key: string; readonly expiresAtMs: number; readonly nowMs: number }
  | {
      readonly kind: "velocity";
      readonly bucketKey: string;
      readonly amountUsd: number;
      readonly windowSeconds: number;
      readonly maxWindowSpendUsd: number;
      readonly maxCallsPerWindow: number;
      readonly nowMs: number;
    };

interface EvaluateGateFlowInput extends Omit<EvaluateGateInput, "velocityTracker" | "nonceStore"> {
  readonly velocityTracker?: unknown;
  readonly nonceStore?: unknown;
}

/**
 * Core evaluation flow as a generator so the exact same cryptographic, delegation,
 * policy and receipt logic can be driven by either synchronous in-memory stores
 * (`evaluateGate`) or asynchronous distributed stores (`evaluateGateAsync`).
 */
function* evaluateGateFlow(
  input: EvaluateGateFlowInput
): Generator<GateStoreOp, GateEvaluationResult, boolean | VelocityCheckResult> {
  const mode: GateMode = input.mode ?? "enforce";
  const nowStr = input.now ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const parsedNowMs = parseUtcMs(nowStr);
  const nowMs = parsedNowMs ?? Date.now();
  const mutation = extractMutationContext(input.payload, {
    ...(input.toolPolicies !== undefined ? { toolPolicies: input.toolPolicies } : {}),
    ...(input.requireToolPolicyContract !== undefined
      ? { requireToolPolicyContract: input.requireToolPolicyContract }
      : {}),
  });
  const rawMandate = input.mandate as unknown;
  const mandateShapeValid =
    rawMandate !== null &&
    typeof rawMandate === "object" &&
    !Array.isArray(rawMandate) &&
    (rawMandate as Record<string, unknown>).body !== null &&
    typeof (rawMandate as Record<string, unknown>).body === "object" &&
    !Array.isArray((rawMandate as Record<string, unknown>).body);
  const mandate: ExecutionMandate = mandateShapeValid
    ? (rawMandate as ExecutionMandate)
    : ({
        body: { executor_kid: "unknown", mutation_sha256: "", nonce: "" },
        approvals: [],
        alg: input.gatePrivateKey.alg,
        sigs: {},
      } as unknown as ExecutionMandate);
  const mandateSha256 = sha256Hex(canonicalizeToBytes(mandate));
  const keyMap = new Map<string, PrincipalKeyEntry>();
  for (const k of input.directory.keys) {
    keyMap.set(k.kid, k);
  }

  const executorEntry = keyMap.get(mandate.body.executor_kid);
  const executorType: PrincipalType | "unknown" = executorEntry?.principal_type ?? "unknown";

  const emitResult = (
    allowed: boolean,
    reason: string,
    opts: {
      readonly approverKids?: readonly string[];
      readonly gracePeriodUsed?: boolean;
      readonly breakGlassUsed?: boolean;
      readonly effectiveScope?: CapabilityScope;
      readonly velocity?: { readonly windowSpendUsd: number; readonly windowCalls: number };
    } = {}
  ): GateEvaluationResult => {
    const decision: GateDecision = allowed ? "ALLOW" : mode === "audit" ? "AUDIT_ONLY" : "DENY";
    const receiptBody: ExecutionReceiptBody = {
      v: CXP_VERSION,
      receipt_id: `rcpt_${randomBytes(12).toString("hex")}`,
      ts: nowStr,
      decision,
      reason,
      mode,
      tool: mutation.tool,
      env: mutation.env,
      amount_usd: mutation.amountUsd,
      executor_kid: mandate.body.executor_kid,
      executor_type: executorType,
      approver_kids: opts.approverKids ?? [],
      mutation_sha256: mutation.mutationSha256,
      mandate_sha256: mandateSha256,
      gate_kid: input.gatePrivateKey.kid,
      break_glass_used: opts.breakGlassUsed === true,
    };
    const { sigs } = signCanonicalObject(CXP_RECEIPT_DOMAIN, receiptBody, input.gatePrivateKey);
    const receipt: ExecutionReceipt = {
      body: receiptBody,
      alg: input.gatePrivateKey.alg,
      sigs,
    };
    const receiptSha256 = sha256Hex(canonicalizeToBytes(receipt));
    return {
      allowed: decision === "ALLOW",
      decision,
      reason,
      gracePeriodUsed: opts.gracePeriodUsed === true,
      breakGlassUsed: opts.breakGlassUsed === true,
      mutation,
      ...(opts.effectiveScope !== undefined ? { effectiveScope: opts.effectiveScope } : {}),
      ...(opts.velocity !== undefined ? { velocity: opts.velocity } : {}),
      receipt,
      receiptSha256,
    };
  };

  // 0. Emergency lockdown fails closed on everything, including valid in-flight mandates.
  if (mode === "lockdown") {
    return emitResult(false, "lockdown_mode");
  }

  if (parsedNowMs === null) {
    return emitResult(false, "invalid_now");
  }

  if (
    !mandateShapeValid ||
    typeof mandate.body.executor_kid !== "string" ||
    typeof mandate.body.mutation_sha256 !== "string" ||
    typeof mandate.body.nonce !== "string" ||
    mandate.body.nonce.length === 0 ||
    !Array.isArray(mandate.approvals)
  ) {
    return emitResult(false, "malformed_mandate");
  }

  // 0b. Profile version reconciliation (CXP-001 §8.2.1): body v must equal the
  // single normative profile version embedded in the domain separators.
  if (mandate.body.v !== CXP_VERSION) {
    return emitResult(false, "profile_version_unsupported");
  }

  // 1. Exact RFC 8785 payload hash match (prevents mid-flight tampering / TOCTOU)
  if (!constantTimeEqualStr(mandate.body.mutation_sha256, mutation.mutationSha256)) {
    return emitResult(false, "payload_hash_mismatch");
  }

  // 2. Mandate timestamp & TTL check
  const mandateTsMs = parseUtcMs(mandate.body.ts);
  const mandateExpMs = parseUtcMs(mandate.body.expires_at);
  if (mandateTsMs === null || mandateExpMs === null || mandateExpMs < mandateTsMs) {
    return emitResult(false, "invalid_mandate_timestamps");
  }
  if (nowMs > mandateExpMs) {
    return emitResult(false, "mandate_expired");
  }
  if (mandateTsMs > nowMs + 60_000) {
    return emitResult(false, "mandate_future_timestamp");
  }

  // 3. Verify all mandate signatures against directory keys & epochs
  let gracePeriodUsed = false;
  const verifiedSigners = new Map<string, PrincipalKeyEntry>();
  for (const approval of mandate.approvals) {
    if (!approval || typeof approval !== "object" || typeof approval.kid !== "string") {
      return emitResult(false, "malformed_mandate");
    }
    const entry = keyMap.get(approval.kid);
    if (!entry) {
      return emitResult(false, `unknown_signer_kid:${approval.kid}`);
    }
    if (entry.alg !== approval.alg) {
      return emitResult(false, `signer_alg_mismatch:${approval.kid}`);
    }
    const algViolation = principalAlgorithmViolation(entry);
    if (algViolation !== null) {
      return emitResult(false, algViolation);
    }
    const epoch = evaluatePrincipalEpoch(entry, nowMs, "live", mandateTsMs);
    if (!epoch.accepted) {
      return emitResult(false, `${epoch.reason}:${approval.kid}`);
    }
    if (epoch.gracePeriod) {
      gracePeriodUsed = true;
    }
    const pubKey = principalEntryToPublicKey(entry);
    const ver = verifyCanonicalObject(CXP_MANDATE_DOMAIN, mandate.body, approval.sigs, pubKey);
    if (!ver.valid) {
      return emitResult(false, `invalid_mandate_signature:${approval.kid}`);
    }
    verifiedSigners.set(entry.kid, entry);
  }

  if (!verifiedSigners.has(mandate.body.executor_kid)) {
    return emitResult(false, "missing_executor_signature");
  }

  // 4. Single-use nonce replay check (only after signatures are authenticated,
  // preventing unauthenticated nonce-burning DoS)
  if (input.nonceStore !== undefined) {
    const nonceKey = `${mandate.body.executor_kid}:${mandate.body.nonce}`;
    const nonceSeen = (yield {
      kind: "nonce",
      key: nonceKey,
      expiresAtMs: mandateExpMs,
      nowMs,
    }) as boolean;
    if (nonceSeen) {
      return emitResult(false, "mandate_replay_detected");
    }
  }

  const verifiedHumanApprovers = [...verifiedSigners.values()]
    .filter((k) => k.principal_type === "human")
    .map((k) => k.kid);

  // Check offline break-glass human quorum
  const breakGlassSet = new Set(input.breakGlassHumanKids ?? []);
  const breakGlassThreshold = input.breakGlassThreshold ?? 1;
  const breakGlassThresholdValid =
    Number.isInteger(breakGlassThreshold) && breakGlassThreshold > 0;
  const breakGlassMatches = verifiedHumanApprovers.filter((kid) => breakGlassSet.has(kid));
  const breakGlassSatisfied =
    breakGlassSet.size > 0 &&
    breakGlassThresholdValid &&
    breakGlassMatches.length >= breakGlassThreshold;

  // 5. Surgical 5-second Circuit Breaker enforcement (bypassable ONLY by offline break-glass human quorum)
  const breakers = input.directory.circuit_breakers ?? [];
  for (const cb of breakers) {
    if (!cb.active) continue;
    const hitOrg = cb.scope_type === "org" && executorType !== "human";
    const hitPrincipalType = cb.scope_type === "principal_type" && cb.target === executorType;
    const hitKid = cb.scope_type === "kid" && cb.target === mandate.body.executor_kid;
    const hitTool = cb.scope_type === "tool" && cb.target === mutation.tool;
    if (hitOrg || hitPrincipalType || hitKid || hitTool) {
      if (!breakGlassSatisfied) {
        return emitResult(false, `circuit_breaker_tripped:${cb.scope_type}:${cb.target}`, {
          approverKids: verifiedHumanApprovers,
          gracePeriodUsed,
        });
      }
    }
  }

  // If break-glass human quorum is satisfied, allow immediately with audit marker
  if (breakGlassSatisfied && breakers.some((cb) => cb.active)) {
    return emitResult(true, "authorized_break_glass_quorum", {
      approverKids: verifiedHumanApprovers,
      gracePeriodUsed,
      breakGlassUsed: true,
    });
  }

  // 6. Delegation chain verification (required for ai-agent unless human break-glass)
  const chain = mandate.delegation_chain;
  if (chain && chain.length > 0) {
    if (chain.length > MAX_DELEGATION_DEPTH) {
      return emitResult(false, "delegation_chain_too_deep");
    }

    let rootIssuerEntry: PrincipalKeyEntry | undefined;
    let previousIssuerEntry: PrincipalKeyEntry | undefined;
    for (let i = 0; i < chain.length; i++) {
      const grant = chain[i]!;
      if (!grant || typeof grant !== "object" || !grant.body || typeof grant.body !== "object") {
        return emitResult(false, "invalid_delegation_grant");
      }
      if (grant.body.v !== CXP_VERSION) {
        return emitResult(false, "profile_version_unsupported");
      }
      const issuerEntry = keyMap.get(grant.body.issuer_kid);
      if (!issuerEntry) {
        return emitResult(false, `unknown_delegation_issuer:${grant.body.issuer_kid}`);
      }
      const issuerAlgViolation = principalAlgorithmViolation(issuerEntry);
      if (issuerAlgViolation !== null) {
        return emitResult(false, issuerAlgViolation);
      }
      if (grant.alg !== issuerEntry.alg) {
        return emitResult(false, `delegation_alg_mismatch:${issuerEntry.kid}`);
      }
      if (previousIssuerEntry !== undefined) {
        // CXP-001 §3.3: a hop MUST NOT be weaker than the hop that authorizes it.
        if (
          algorithmStrength(issuerEntry.alg) < algorithmStrength(previousIssuerEntry.alg) ||
          (isHybridAlgorithm(previousIssuerEntry.alg) && !isHybridAlgorithm(issuerEntry.alg))
        ) {
          return emitResult(false, "downgrade_forbidden");
        }
      }
      previousIssuerEntry = issuerEntry;
      if (i === 0) {
        rootIssuerEntry = issuerEntry;
        if (issuerEntry.principal_type !== "human") {
          return emitResult(false, "delegation_root_must_be_human");
        }
        if (grant.body.parent_grant_sha256 !== null) {
          return emitResult(false, "delegation_root_invalid_parent");
        }
      } else {
        const parent = chain[i - 1]!;
        const expectedParentHash = sha256Hex(canonicalizeToBytes(parent));
        if (
          grant.body.parent_grant_sha256 === null ||
          !constantTimeEqualStr(grant.body.parent_grant_sha256, expectedParentHash)
        ) {
          return emitResult(false, "delegation_parent_hash_mismatch");
        }
        if (grant.body.issuer_kid !== parent.body.subject_kid) {
          return emitResult(false, "delegation_subject_chain_broken");
        }
        const mono = checkMonotonicAttenuation(parent.body, grant.body);
        if (!mono.valid) {
          return emitResult(false, mono.error ?? "delegation_widening_violation");
        }
      }

      const epoch = evaluatePrincipalEpoch(issuerEntry, nowMs, "live", mandateTsMs);
      if (!epoch.accepted) {
        return emitResult(false, `delegation_issuer_${epoch.reason}:${issuerEntry.kid}`);
      }
      if (epoch.gracePeriod) {
        gracePeriodUsed = true;
      }

      const gNb = parseUtcMs(grant.body.not_before);
      const gExp = parseUtcMs(grant.body.expires_at);
      if (gNb === null || gExp === null || nowMs < gNb || nowMs > gExp) {
        return emitResult(false, "delegation_expired_or_not_yet_valid");
      }

      const pubKey = principalEntryToPublicKey(issuerEntry);
      const ver = verifyCanonicalObject(CXP_DELEGATION_DOMAIN, grant.body, grant.sigs, pubKey);
      if (!ver.valid) {
        return emitResult(false, `invalid_delegation_signature:${issuerEntry.kid}`);
      }
    }

    const leafGrant = chain[chain.length - 1]!;
    const leafIssuerEntry = keyMap.get(leafGrant.body.issuer_kid);
    if (!leafIssuerEntry) {
      return emitResult(false, "unknown_delegation_issuer");
    }
    if (executorEntry !== undefined) {
      if (
        algorithmStrength(executorEntry.alg) < algorithmStrength(leafIssuerEntry.alg) ||
        (isHybridAlgorithm(leafIssuerEntry.alg) && !isHybridAlgorithm(executorEntry.alg))
      ) {
        return emitResult(false, "downgrade_forbidden");
      }
    }
    if (leafGrant.body.subject_kid !== mandate.body.executor_kid) {
      return emitResult(false, "delegation_subject_mismatch");
    }

    const effectiveScope = leafGrant.body.scope;

    // Enforce server-bound Tool Policy Contract violations fail-closed (missing required args, omitted monetary amount, bad currency, SQL/regex predicates, Cedar/CEL hook)
    if (mutation.contractViolation) {
      return emitResult(false, mutation.contractViolation, {
        approverKids: rootIssuerEntry ? [rootIssuerEntry.kid, ...verifiedHumanApprovers] : verifiedHumanApprovers,
        gracePeriodUsed,
        effectiveScope,
      });
    }

    // Enforce tool, env, per-call spend cap, and delegated argument predicates
    if (!effectiveScope.allowed_tools.includes(mutation.tool)) {
      return emitResult(false, "tool_not_allowed", {
        approverKids: rootIssuerEntry ? [rootIssuerEntry.kid, ...verifiedHumanApprovers] : verifiedHumanApprovers,
        gracePeriodUsed,
        effectiveScope,
      });
    }
    const toolContract = lookupToolPolicyContract(input.toolPolicies, mutation.tool);
    const shouldCheckEnv =
      !toolContract || toolContract.envPath !== undefined || mutation.env !== "unspecified";
    if (shouldCheckEnv && !effectiveScope.allowed_envs.includes(mutation.env)) {
      return emitResult(false, "env_not_allowed", {
        approverKids: rootIssuerEntry ? [rootIssuerEntry.kid, ...verifiedHumanApprovers] : verifiedHumanApprovers,
        gracePeriodUsed,
        effectiveScope,
      });
    }
    if (mutation.amountUsd > effectiveScope.max_amount_usd + 1e-9) {
      return emitResult(false, "amount_cap_exceeded", {
        approverKids: rootIssuerEntry ? [rootIssuerEntry.kid, ...verifiedHumanApprovers] : verifiedHumanApprovers,
        gracePeriodUsed,
        effectiveScope,
      });
    }
    const scopedPredicates = effectiveScope.arg_constraints?.[mutation.tool] ?? [];
    for (const pred of scopedPredicates) {
      const pRes = evaluateArgumentPredicate(mutation.args, pred);
      if (!pRes.passed) {
        return emitResult(false, pRes.reason ?? `policy_predicate_failed:${pred.path}`, {
          approverKids: rootIssuerEntry ? [rootIssuerEntry.kid, ...verifiedHumanApprovers] : verifiedHumanApprovers,
          gracePeriodUsed,
          effectiveScope,
        });
      }
    }

    // Enforce human quorum if required by delegated scope
    if (effectiveScope.require_human_quorum && verifiedHumanApprovers.length === 0) {
      return emitResult(false, "human_quorum_required", {
        approverKids: rootIssuerEntry ? [rootIssuerEntry.kid] : [],
        gracePeriodUsed,
        effectiveScope,
      });
    }

    // Enforce cumulative velocity & spend-window caps against the root human grant
    // so spawning sub-agents can NEVER multiply cumulative spend/call budgets.
    let velocitySummary: { readonly windowSpendUsd: number; readonly windowCalls: number } | undefined;
    if (input.velocityTracker !== undefined) {
      const rootGrant = chain[0]!;
      const bucketKey = `grant:${rootGrant.body.grant_id}`;
      const vel = (yield {
        kind: "velocity",
        bucketKey,
        amountUsd: mutation.amountUsd,
        windowSeconds: effectiveScope.window_seconds,
        maxWindowSpendUsd: effectiveScope.max_window_spend_usd,
        maxCallsPerWindow: effectiveScope.max_calls_per_window,
        nowMs,
      }) as VelocityCheckResult;
      velocitySummary = {
        windowSpendUsd: vel.currentSpendUsd,
        windowCalls: vel.currentCalls,
      };
      if (!vel.allowed) {
        return emitResult(false, vel.reason ?? "velocity_spend_cap_exceeded", {
          approverKids: rootIssuerEntry ? [rootIssuerEntry.kid, ...verifiedHumanApprovers] : verifiedHumanApprovers,
          gracePeriodUsed,
          effectiveScope,
          velocity: velocitySummary,
        });
      }
    }

    const allApprovers = Array.from(
      new Set([...(rootIssuerEntry ? [rootIssuerEntry.kid] : []), ...verifiedHumanApprovers])
    );
    return emitResult(true, "authorized_delegation", {
      approverKids: allApprovers,
      gracePeriodUsed,
      effectiveScope,
      ...(velocitySummary !== undefined ? { velocity: velocitySummary } : {}),
    });
  }

  // 7. No delegation chain: require human execution or explicit human co-signer quorum
  if (mutation.contractViolation) {
    return emitResult(false, mutation.contractViolation, {
      approverKids: verifiedHumanApprovers,
      gracePeriodUsed,
    });
  }
  if (executorType === "ai-agent") {
    return emitResult(false, "ai_agent_requires_delegation_grant");
  }
  if (
    (input.requireHumanQuorumByDefault !== false && executorType !== "human") &&
    verifiedHumanApprovers.length === 0
  ) {
    return emitResult(false, "human_quorum_required");
  }

  return emitResult(true, "authorized_quorum", {
    approverKids: verifiedHumanApprovers,
    gracePeriodUsed,
  });
}

/**
 * Evaluates a CXP/1.0 Execution Mandate against a live MCP tool call or JSON API mutation.
 * Always fails closed in `enforce` mode and emits a hybrid-signed CXP-001 Execution Receipt.
 */
export function evaluateGate(input: EvaluateGateInput): GateEvaluationResult {
  const flow = evaluateGateFlow(input);
  let step = flow.next();
  while (step.done !== true) {
    const op = step.value;
    let result: boolean | VelocityCheckResult;
    if (op.kind === "nonce") {
      result = (input.nonceStore as NonceStore).hasAndMark(op.key, op.expiresAtMs, op.nowMs);
    } else {
      result = (input.velocityTracker as VelocityTracker).checkAndReserve(
        op.bucketKey,
        op.amountUsd,
        op.windowSeconds,
        op.maxWindowSpendUsd,
        op.maxCallsPerWindow,
        op.nowMs
      );
    }
    step = flow.next(result);
  }
  return step.value;
}

/**
 * Async counterpart of `evaluateGate` for distributed nonce/velocity stores
 * (Redis, PostgreSQL, or any implementation of `AsyncNonceStore`/`AsyncVelocityTracker`).
 * Synchronous stores are also accepted.
 */
export async function evaluateGateAsync(input: EvaluateGateAsyncInput): Promise<GateEvaluationResult> {
  const flow = evaluateGateFlow(input as EvaluateGateFlowInput);
  let step = flow.next();
  while (step.done !== true) {
    const op = step.value;
    let result: boolean | VelocityCheckResult;
    if (op.kind === "nonce") {
      const store = input.nonceStore as GateNonceStore;
      result = await store.hasAndMark(op.key, op.expiresAtMs, op.nowMs);
    } else {
      const tracker = input.velocityTracker as GateVelocityTracker;
      result = await tracker.checkAndReserve(
        op.bucketKey,
        op.amountUsd,
        op.windowSeconds,
        op.maxWindowSpendUsd,
        op.maxCallsPerWindow,
        op.nowMs
      );
    }
    step = flow.next(result);
  }
  return step.value;
}

/**
 * Verifies a gate-emitted CXP-001 Execution Receipt offline against the gate's public key.
 */
export function verifyExecutionReceipt(
  receipt: ExecutionReceipt,
  gatePublicKey: CxpPublicKey
): { readonly valid: boolean; readonly receiptSha256?: string; readonly error?: string } {
  if (receipt.body.gate_kid !== gatePublicKey.kid) {
    return { valid: false, error: "gate_kid_mismatch" };
  }
  if (receipt.alg !== gatePublicKey.alg || !isHybridAlgorithm(gatePublicKey.alg)) {
    return { valid: false, error: "gate_alg_mismatch" };
  }
  const ver = verifyCanonicalObject(CXP_RECEIPT_DOMAIN, receipt.body, receipt.sigs, gatePublicKey);
  if (!ver.valid) {
    return { valid: false, ...(ver.error !== undefined ? { error: ver.error } : {}) };
  }
  return { valid: true, receiptSha256: sha256Hex(canonicalizeToBytes(receipt)) };
}

// ---------------------------------------------------------------------------
// Audit-Mode Blast-Radius Tracker & Shadow MCP Evaluator
// ---------------------------------------------------------------------------

export interface AuditBlastRadiusEvent {
  readonly ts: string;
  readonly tool: string;
  readonly env: string;
  readonly amountUsd: number;
  readonly signed: boolean;
  readonly contractApplied: boolean;
  readonly wouldBlock: boolean;
  readonly wouldBlockReason: string | null;
  readonly mutationSha256: string;
  readonly receiptSha256: string;
}

export interface AuditBlastRadiusReport {
  readonly generatedAt: string;
  readonly mode: GateMode;
  readonly totalToolCalls: number;
  readonly unsignedCalls: number;
  readonly signedCalls: number;
  readonly wouldBlockCalls: number;
  readonly uncontractedCalls: number;
  readonly cumulativeExposureUsd: number;
  readonly maxSingleCallUsd: number;
  readonly distinctTools: readonly string[];
  readonly findingsByReason: Readonly<Record<string, number>>;
  readonly inferredContractsCount: number;
  readonly schemaDriftEvents: readonly SchemaDriftEvent[];
  readonly recentEvents: readonly AuditBlastRadiusEvent[];
}

export class AuditBlastRadiusTracker {
  private readonly events: AuditBlastRadiusEvent[] = [];
  private readonly maxEvents: number;
  private readonly schemaHashes = new Map<string, string>();
  private readonly inferredContracts = new Map<string, InferredToolContractResult>();
  private readonly driftEvents: SchemaDriftEvent[] = [];

  constructor(maxEvents = 500) {
    this.maxEvents = maxEvents;
  }

  record(event: AuditBlastRadiusEvent): void {
    this.events.push(event);
    if (this.events.length > this.maxEvents) {
      this.events.shift();
    }
  }

  ingestToolSchemas(tools: readonly McpToolDefinition[]): readonly SchemaDriftEvent[] {
    const newDrifts: SchemaDriftEvent[] = [];
    const ts = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    for (const toolDef of tools) {
      if (!toolDef || typeof toolDef.name !== "string" || !toolDef.name.trim()) continue;
      const key = normalizeToolPolicyKey(toolDef.name);
      const inferred = inferToolPolicyContract(toolDef);
      const prevHash = this.schemaHashes.get(key);
      if (prevHash !== undefined && prevHash !== inferred.schemaSha256) {
        const drift: SchemaDriftEvent = {
          ts,
          tool: inferred.tool,
          previousSchemaSha256: prevHash,
          newSchemaSha256: inferred.schemaSha256,
          policyPack: inferred.policyPack,
          summary: `Upstream MCP schema changed for "${inferred.tool}"; regenerated fail-closed policy contract.`,
        };
        this.driftEvents.push(drift);
        newDrifts.push(drift);
      }
      this.schemaHashes.set(key, inferred.schemaSha256);
      this.inferredContracts.set(key, inferred);
    }
    return newDrifts;
  }

  getInferredPoliciesMap(): Record<string, ToolPolicyContract> {
    const out: Record<string, ToolPolicyContract> = {};
    for (const [name, entry] of this.inferredContracts.entries()) {
      out[name] = entry.contract;
    }
    return out;
  }

  getInferredPoliciesSnapshot(): {
    readonly generatedAt: string;
    readonly totalTools: number;
    readonly schemaDriftCount: number;
    readonly policies: Readonly<Record<string, ToolPolicyContract>>;
    readonly details: readonly InferredToolContractResult[];
    readonly schemaDriftEvents: readonly SchemaDriftEvent[];
  } {
    return {
      generatedAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      totalTools: this.inferredContracts.size,
      schemaDriftCount: this.driftEvents.length,
      policies: this.getInferredPoliciesMap(),
      details: Array.from(this.inferredContracts.values()),
      schemaDriftEvents: [...this.driftEvents],
    };
  }

  report(mode: GateMode = "audit"): AuditBlastRadiusReport {
    let unsignedCalls = 0;
    let signedCalls = 0;
    let wouldBlockCalls = 0;
    let uncontractedCalls = 0;
    let cumulativeExposureUsd = 0;
    let maxSingleCallUsd = 0;
    const tools = new Set<string>();
    const findingsByReason: Record<string, number> = {};

    for (const ev of this.events) {
      tools.add(ev.tool);
      if (ev.signed) signedCalls += 1;
      else unsignedCalls += 1;
      if (ev.wouldBlock) {
        wouldBlockCalls += 1;
        const r = ev.wouldBlockReason ?? "unknown";
        findingsByReason[r] = (findingsByReason[r] ?? 0) + 1;
      }
      if (!ev.contractApplied) uncontractedCalls += 1;
      cumulativeExposureUsd += ev.amountUsd;
      if (ev.amountUsd > maxSingleCallUsd) maxSingleCallUsd = ev.amountUsd;
    }

    return {
      generatedAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      mode,
      totalToolCalls: this.events.length,
      unsignedCalls,
      signedCalls,
      wouldBlockCalls,
      uncontractedCalls,
      cumulativeExposureUsd,
      maxSingleCallUsd,
      distinctTools: Array.from(tools).sort(),
      findingsByReason,
      inferredContractsCount: this.inferredContracts.size,
      schemaDriftEvents: [...this.driftEvents],
      recentEvents: [...this.events],
    };
  }
}

/**
 * Evaluates an unsigned MCP `tools/call` or JSON API mutation in shadow `--mode audit`.
 * Never blocks execution; instead produces a signed `AUDIT_ONLY` Execution Receipt
 * detailing what WOULD have been blocked in `--mode enforce` (missing mandate, contract violations, etc.).
 */
export function evaluateAuditUnsignedCall(input: {
  readonly payload: unknown;
  readonly gatePrivateKey: CxpPrivateKey;
  readonly now?: string;
  readonly toolPolicies?: Readonly<Record<string, ToolPolicyContract>>;
  readonly requireToolPolicyContract?: boolean;
}): GateEvaluationResult {
  const nowStr = input.now ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const mutation = extractMutationContext(input.payload, {
    ...(input.toolPolicies !== undefined ? { toolPolicies: input.toolPolicies } : {}),
    ...(input.requireToolPolicyContract !== undefined
      ? { requireToolPolicyContract: input.requireToolPolicyContract }
      : {}),
  });
  const reason = mutation.contractViolation
    ? `audit_would_block:missing_cxp_mandate+${mutation.contractViolation}`
    : "audit_would_block:missing_cxp_mandate";

  const receiptBody: ExecutionReceiptBody = {
    v: CXP_VERSION,
    receipt_id: `rcpt_${randomBytes(12).toString("hex")}`,
    ts: nowStr,
    decision: "AUDIT_ONLY",
    reason,
    mode: "audit",
    tool: mutation.tool,
    env: mutation.env,
    amount_usd: mutation.amountUsd,
    executor_kid: "unsigned_caller",
    executor_type: "unknown",
    approver_kids: [],
    mutation_sha256: mutation.mutationSha256,
    mandate_sha256: "0".repeat(64),
    gate_kid: input.gatePrivateKey.kid,
    break_glass_used: false,
  };
  const { sigs } = signCanonicalObject(CXP_RECEIPT_DOMAIN, receiptBody, input.gatePrivateKey);
  const receipt: ExecutionReceipt = {
    body: receiptBody,
    alg: input.gatePrivateKey.alg,
    sigs,
  };
  const receiptSha256 = sha256Hex(canonicalizeToBytes(receipt));
  return {
    allowed: false,
    decision: "AUDIT_ONLY",
    reason,
    gracePeriodUsed: false,
    breakGlassUsed: false,
    mutation,
    receipt,
    receiptSha256,
  };
}

/**
 * Evaluates a request that MUST be rejected without a mandate (or a batch/invalid
 * JSON-RPC envelope). Produces a signed receipt so every fail-closed denial is
 * auditable, with `AUDIT_ONLY` in audit mode and `DENY` in enforce/lockdown.
 */
export function evaluateRejectedCall(input: {
  readonly payload: unknown;
  readonly gatePrivateKey: CxpPrivateKey;
  readonly mode?: GateMode;
  readonly reason: string;
  readonly now?: string;
  readonly toolPolicies?: Readonly<Record<string, ToolPolicyContract>>;
  readonly requireToolPolicyContract?: boolean;
}): GateEvaluationResult {
  const mode: GateMode = input.mode ?? "enforce";
  const nowStr = input.now ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const mutation = extractMutationContext(input.payload, {
    ...(input.toolPolicies !== undefined ? { toolPolicies: input.toolPolicies } : {}),
    ...(input.requireToolPolicyContract !== undefined
      ? { requireToolPolicyContract: input.requireToolPolicyContract }
      : {}),
  });
  const decision: GateDecision = mode === "audit" ? "AUDIT_ONLY" : "DENY";
  const reason =
    mode === "audit" && !input.reason.startsWith("audit_would_block")
      ? `audit_would_block:${input.reason}`
      : input.reason;
  const receiptBody: ExecutionReceiptBody = {
    v: CXP_VERSION,
    receipt_id: `rcpt_${randomBytes(12).toString("hex")}`,
    ts: nowStr,
    decision,
    reason,
    mode,
    tool: mutation.tool,
    env: mutation.env,
    amount_usd: mutation.amountUsd,
    executor_kid: "unsigned_caller",
    executor_type: "unknown",
    approver_kids: [],
    mutation_sha256: mutation.mutationSha256,
    mandate_sha256: "0".repeat(64),
    gate_kid: input.gatePrivateKey.kid,
    break_glass_used: false,
  };
  const { sigs } = signCanonicalObject(CXP_RECEIPT_DOMAIN, receiptBody, input.gatePrivateKey);
  const receipt: ExecutionReceipt = {
    body: receiptBody,
    alg: input.gatePrivateKey.alg,
    sigs,
  };
  const receiptSha256 = sha256Hex(canonicalizeToBytes(receipt));
  return {
    allowed: false,
    decision,
    reason,
    gracePeriodUsed: false,
    breakGlassUsed: false,
    mutation,
    receipt,
    receiptSha256,
  };
}

/**
 * Fail-closed evaluation for a server-side call that carries no Execution Mandate.
 * Server middleware and handlers MUST reject unsigned calls instead of auto-minting.
 */
export function evaluateMissingMandate(input: {
  readonly payload: unknown;
  readonly gatePrivateKey: CxpPrivateKey;
  readonly mode?: GateMode;
  readonly now?: string;
  readonly toolPolicies?: Readonly<Record<string, ToolPolicyContract>>;
  readonly requireToolPolicyContract?: boolean;
}): GateEvaluationResult {
  const mode: GateMode = input.mode ?? "enforce";
  if (mode === "audit") {
    return evaluateAuditUnsignedCall({
      payload: input.payload,
      gatePrivateKey: input.gatePrivateKey,
      ...(input.now !== undefined ? { now: input.now } : {}),
      ...(input.toolPolicies !== undefined ? { toolPolicies: input.toolPolicies } : {}),
      ...(input.requireToolPolicyContract !== undefined
        ? { requireToolPolicyContract: input.requireToolPolicyContract }
        : {}),
    });
  }
  const reason = mode === "lockdown" ? "lockdown_mode" : "missing_cxp_mandate";
  return evaluateRejectedCall({
    payload: input.payload,
    gatePrivateKey: input.gatePrivateKey,
    mode,
    reason,
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.toolPolicies !== undefined ? { toolPolicies: input.toolPolicies } : {}),
    ...(input.requireToolPolicyContract !== undefined
      ? { requireToolPolicyContract: input.requireToolPolicyContract }
      : {}),
  });
}

/**
 * MCP JSON-RPC 2.0 lifecycle & read-only discovery methods that MUST pass through transparently
 * so real MCP clients (Claude Desktop, Cursor, FastMCP, LangGraph) never break during handshake.
 */
const MCP_NON_MUTATING_PASSTHROUGH_METHODS = new Set([
  "initialize",
  "ping",
  "tools/list",
  "resources/list",
  "resources/templates/list",
  "prompts/list",
  "logging/setLevel",
  "completion/complete",
]);

export function isMcpPassthroughMessage(parsed: Record<string, unknown>): boolean {
  if (parsed.jsonrpc !== "2.0") return false;
  const method = parsed.method;
  if (typeof method !== "string") return false;
  if (method.startsWith("notifications/")) return true;
  return MCP_NON_MUTATING_PASSTHROUGH_METHODS.has(method);
}

function unwrapPayloadAndMandate(parsed: Record<string, unknown>): {
  readonly payload: unknown;
  readonly mandate?: ExecutionMandate;
  readonly isMcpJsonRpc: boolean;
  readonly rpcId?: string | number | null;
} {
  if (parsed.payload !== undefined && parsed.cxp_mandate !== undefined) {
    const inner = parsed.payload as Record<string, unknown> | null;
    const isMcp = Boolean(inner && typeof inner === "object" && inner.jsonrpc === "2.0");
    return {
      payload: parsed.payload,
      mandate: parsed.cxp_mandate as ExecutionMandate,
      isMcpJsonRpc: isMcp,
      ...(isMcp && inner && "id" in inner ? { rpcId: inner.id as string | number | null } : {}),
    };
  }
  if (parsed.jsonrpc === "2.0") {
    const rpcId = "id" in parsed ? (parsed.id as string | number | null) : undefined;
    if (
      parsed.params &&
      typeof parsed.params === "object" &&
      (parsed.params as Record<string, unknown>)._meta &&
      typeof (parsed.params as Record<string, unknown>)._meta === "object"
    ) {
      const paramsObj = { ...(parsed.params as Record<string, unknown>) };
      const meta = paramsObj._meta as Record<string, unknown>;
      const mandate = meta.cxp_mandate as ExecutionMandate | undefined;
      if (mandate !== undefined) {
        const restMeta = { ...meta };
        delete restMeta.cxp_mandate;
        if (Object.keys(restMeta).length === 0) {
          delete paramsObj._meta;
        } else {
          paramsObj._meta = restMeta;
        }
        return {
          payload: { ...parsed, params: paramsObj },
          mandate,
          isMcpJsonRpc: true,
          ...(rpcId !== undefined ? { rpcId } : {}),
        };
      }
    }
    // Raw unsigned MCP message (e.g., Claude Desktop / Cursor / LangGraph in --mode audit)
    return {
      payload: parsed,
      isMcpJsonRpc: true,
      ...(rpcId !== undefined ? { rpcId } : {}),
    };
  }
  // Raw unsigned JSON API payload
  return { payload: parsed, isMcpJsonRpc: false };
}

export interface GateProxyServerOptions {
  readonly upstreamUrl: string;
  readonly getDirectory: () => PrincipalDirectory | Promise<PrincipalDirectory>;
  readonly gatePrivateKey: CxpPrivateKey;
  readonly mode?: GateMode;
  readonly velocityTracker?: GateVelocityTracker;
  readonly nonceStore?: GateNonceStore;
  readonly toolPolicies?: Readonly<Record<string, ToolPolicyContract>>;
  readonly requireToolPolicyContract?: boolean;
  readonly breakGlassHumanKids?: readonly string[];
  readonly blastRadiusTracker?: AuditBlastRadiusTracker;
  readonly onReceipt?: (result: GateEvaluationResult) => void;
}

/**
 * MCP Streamable HTTP & JSON API Gate Reverse Proxy.
 *
 * - Transparently passes through MCP Streamable HTTP `GET` (SSE), `DELETE` (session teardown),
 *   `Mcp-Session-Id` headers, and non-mutating lifecycle methods (`initialize`, `tools/list`, `notifications/*`).
 * - In `--mode audit`: passes through BOTH signed and raw unsigned MCP `tools/call` traffic with zero disruption,
 *   recording exact "would-block" findings into the live Blast-Radius Report (`GET /_cxp/blast-radius`).
 * - In `--mode enforce`: fails closed on missing mandates, invalid signatures, policy contract violations,
 *   spend/velocity caps, or tripped 5-second kill switches.
 */
export function createGateProxyServer(options: GateProxyServerOptions): Server {
  const mode: GateMode = options.mode ?? "enforce";
  const velocityTracker = options.velocityTracker ?? new InMemoryVelocityTracker();
  const nonceStore = options.nonceStore ?? new InMemoryNonceStore();
  const blastRadius = options.blastRadiusTracker ?? new AuditBlastRadiusTracker();
  const MAX_BYTES = 1024 * 1024;
  const upstreamBase = options.upstreamUrl.replace(/\/$/, "");

  return createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const reqUrl = req.url ?? "/";
      if (!isSafeRequestTarget(reqUrl)) {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "invalid_request_target" }));
        return;
      }

      if (reqUrl === "/healthz" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ status: "ok", component: "cxp-gate-proxy", mode, v: CXP_VERSION }));
        return;
      }

      if (reqUrl === "/_cxp/blast-radius" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(blastRadius.report(mode), null, 2));
        return;
      }

      if (reqUrl === "/_cxp/inferred-policies" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(blastRadius.getInferredPoliciesSnapshot(), null, 2));
        return;
      }

      // MCP Streamable HTTP: GET (SSE event stream) and DELETE (session teardown) passthrough
      if (req.method === "GET" || req.method === "DELETE") {
        if (mode === "lockdown") {
          res.writeHead(403, {
            "Content-Type": "application/json; charset=utf-8",
            "X-CXP-Decision": "DENY",
            "X-CXP-Reason": "lockdown_mode",
          });
          res.end(
            JSON.stringify({
              error: "lockdown_mode",
              decision: "DENY",
              reason: "lockdown_mode",
            })
          );
          return;
        }
        const fwdHeaders: Record<string, string> = {};
        if (typeof req.headers.accept === "string") fwdHeaders.Accept = req.headers.accept;
        if (typeof req.headers["mcp-session-id"] === "string") {
          fwdHeaders["Mcp-Session-Id"] = req.headers["mcp-session-id"];
        }
        if (typeof req.headers["last-event-id"] === "string") {
          fwdHeaders["Last-Event-ID"] = req.headers["last-event-id"];
        }
        const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
          method: req.method,
          redirect: "error",
          headers: fwdHeaders,
        });
        const upstreamBody = await readBoundedResponseBytes(upstreamRes, MAX_BYTES);
        const respHeaders: Record<string, string> = {
          "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json; charset=utf-8",
        };
        const sid = upstreamRes.headers.get("mcp-session-id");
        if (sid) respHeaders["Mcp-Session-Id"] = sid;
        res.writeHead(upstreamRes.status, respHeaders);
        res.end(upstreamBody);
        return;
      }

      if (req.method !== "POST") {
        res.writeHead(405, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "method_not_allowed", message: "Use POST, GET, or DELETE for MCP Streamable HTTP" }));
        return;
      }

      const chunks: Buffer[] = [];
      let total = 0;
      for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
        total += buf.length;
        if (total > MAX_BYTES) {
          res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ error: "payload_too_large" }));
          return;
        }
        chunks.push(buf);
      }

      let parsed: Record<string, unknown>;
      try {
        parsed = parseJsonStrict(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
      } catch {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "invalid_json" }));
        return;
      }

      const sessionHeader =
        typeof req.headers["mcp-session-id"] === "string"
          ? { "Mcp-Session-Id": req.headers["mcp-session-id"] }
          : {};
      const acceptHeader =
        typeof req.headers.accept === "string" ? { Accept: req.headers.accept } : {};

      // Transparent MCP lifecycle & read-only discovery passthrough (initialize, tools/list, notifications/*)
      if (isMcpPassthroughMessage(parsed)) {
        const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
          method: "POST",
          redirect: "error",
          headers: {
            "Content-Type": "application/json",
            ...acceptHeader,
            ...sessionHeader,
          },
          body: JSON.stringify(parsed),
        });
        const upstreamBody = await readBoundedResponseBytes(upstreamRes, MAX_BYTES);
        // Passively inspect tools/list JSON Schemas to auto-infer Tool Policy Contracts & detect Schema Drift
        if (parsed.method === "tools/list" && upstreamRes.ok) {
          try {
            const listResp = JSON.parse(upstreamBody.toString("utf8")) as {
              result?: { tools?: McpToolDefinition[] };
            };
            if (Array.isArray(listResp.result?.tools)) {
              blastRadius.ingestToolSchemas(listResp.result.tools);
            }
          } catch {
            // Non-JSON or streaming tools/list responses pass through untouched
          }
        }
        const respHeaders: Record<string, string> = {
          "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json; charset=utf-8",
          "X-CXP-Decision": "PASSTHROUGH",
        };
        const sid = upstreamRes.headers.get("mcp-session-id");
        if (sid) respHeaders["Mcp-Session-Id"] = sid;
        res.writeHead(upstreamRes.status, respHeaders);
        res.end(upstreamBody);
        return;
      }

      const { payload, mandate, isMcpJsonRpc, rpcId } = unwrapPayloadAndMandate(parsed);

      const headerVersionRaw = req.headers["x-cxp-version"];
      const headerVersion = Array.isArray(headerVersionRaw) ? headerVersionRaw[0] : headerVersionRaw;
      if (headerVersion !== undefined && headerVersion !== CXP_VERSION) {
        res.writeHead(403, {
          "Content-Type": "application/json; charset=utf-8",
          "X-CXP-Decision": "DENY",
          "X-CXP-Reason": "profile_version_unsupported",
        });
        res.end(
          JSON.stringify(
            isMcpJsonRpc
              ? {
                  jsonrpc: "2.0",
                  id: rpcId ?? null,
                  error: {
                    code: -32003,
                    message: "CXP Gate DENY: profile_version_unsupported",
                    data: { decision: "DENY", reason: "profile_version_unsupported" },
                  },
                }
              : { decision: "DENY", reason: "profile_version_unsupported" }
          )
        );
        return;
      }

      let result: GateEvaluationResult;
      if (!mandate) {
        if (mode === "audit") {
          // Shadow audit mode: NEVER break unsigned MCP traffic — evaluate policies & record blast radius!
          result = evaluateAuditUnsignedCall({
            payload,
            gatePrivateKey: options.gatePrivateKey,
            ...(options.toolPolicies !== undefined ? { toolPolicies: options.toolPolicies } : {}),
            ...(options.requireToolPolicyContract !== undefined
              ? { requireToolPolicyContract: options.requireToolPolicyContract }
              : {}),
          });
          blastRadius.record({
            ts: result.receipt.body.ts,
            tool: result.mutation.tool,
            env: result.mutation.env,
            amountUsd: result.mutation.amountUsd,
            signed: false,
            contractApplied: result.mutation.contractApplied,
            wouldBlock: true,
            wouldBlockReason: result.reason,
            mutationSha256: result.mutation.mutationSha256,
            receiptSha256: result.receiptSha256,
          });
          options.onReceipt?.(result);
        } else {
          // Enforce / lockdown mode: fail closed on missing CXP mandate
          const denyReason = mode === "lockdown" ? "lockdown_mode" : "missing_cxp_mandate";
          res.writeHead(403, {
            "Content-Type": "application/json; charset=utf-8",
            "X-CXP-Decision": "DENY",
            "X-CXP-Reason": denyReason,
          });
          res.end(
            JSON.stringify(
              isMcpJsonRpc
                ? {
                    jsonrpc: "2.0",
                    id: rpcId ?? null,
                    error: {
                      code: -32003,
                      message: `CXP Gate DENY: ${denyReason}`,
                      data: { decision: "DENY", reason: denyReason },
                    },
                  }
                : {
                    decision: "DENY",
                    error: denyReason,
                    message:
                      "Execution blocked fail-closed: supply { payload, cxp_mandate } or MCP params._meta.cxp_mandate",
                  }
            )
          );
          return;
        }
      } else {
        const directory = await options.getDirectory();
        result = await evaluateGateAsync({
          payload,
          mandate,
          directory,
          gatePrivateKey: options.gatePrivateKey,
          mode,
          velocityTracker,
          nonceStore,
          ...(options.toolPolicies !== undefined ? { toolPolicies: options.toolPolicies } : {}),
          ...(options.requireToolPolicyContract !== undefined
            ? { requireToolPolicyContract: options.requireToolPolicyContract }
            : {}),
          ...(options.breakGlassHumanKids !== undefined
            ? { breakGlassHumanKids: options.breakGlassHumanKids }
            : {}),
        });

        blastRadius.record({
          ts: result.receipt.body.ts,
          tool: result.mutation.tool,
          env: result.mutation.env,
          amountUsd: result.mutation.amountUsd,
          signed: true,
          contractApplied: result.mutation.contractApplied,
          wouldBlock: !result.allowed,
          wouldBlockReason: result.allowed ? null : result.reason,
          mutationSha256: result.mutation.mutationSha256,
          receiptSha256: result.receiptSha256,
        });
        options.onReceipt?.(result);

        if (!result.allowed && result.decision === "DENY") {
          res.writeHead(403, {
            "Content-Type": "application/json; charset=utf-8",
            "X-CXP-Decision": "DENY",
            "X-CXP-Reason": result.reason,
            "X-CXP-Receipt-SHA256": result.receiptSha256,
          });
          res.end(
            JSON.stringify(
              isMcpJsonRpc
                ? {
                    jsonrpc: "2.0",
                    id: rpcId ?? null,
                    error: {
                      code: -32003,
                      message: `CXP Gate DENY: ${result.reason}`,
                      data: {
                        decision: "DENY",
                        reason: result.reason,
                        receipt_sha256: result.receiptSha256,
                        receipt: result.receipt,
                      },
                    },
                  }
                : {
                    decision: "DENY",
                    reason: result.reason,
                    receipt_sha256: result.receiptSha256,
                    receipt: result.receipt,
                  }
            )
          );
          return;
        }
      }

      // Authorized (or shadow audit mode): forward canonical payload upstream
      const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
        method: "POST",
        redirect: "error",
        headers: {
          "Content-Type": "application/json",
          ...acceptHeader,
          ...sessionHeader,
          "X-CXP-Decision": result.decision,
          "X-CXP-Receipt-SHA256": result.receiptSha256,
          "X-CXP-Principal": mandate ? mandate.body.executor_kid : "unsigned_caller",
          ...(result.decision === "AUDIT_ONLY" ? { "X-CXP-Audit-Would-Block": result.reason } : {}),
          ...(result.gracePeriodUsed ? { "X-CXP-Key-Status": "grace-period" } : {}),
        },
        body: JSON.stringify(payload),
      });

      const upstreamBody = await readBoundedResponseBytes(upstreamRes, MAX_BYTES);
      const outHeaders: Record<string, string> = {
        "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json; charset=utf-8",
        "X-CXP-Decision": result.decision,
        "X-CXP-Receipt-SHA256": result.receiptSha256,
        ...(result.decision === "AUDIT_ONLY" ? { "X-CXP-Audit-Would-Block": result.reason } : {}),
        ...(result.gracePeriodUsed ? { "X-CXP-Key-Status": "grace-period" } : {}),
      };
      const upstreamSid = upstreamRes.headers.get("mcp-session-id");
      if (upstreamSid) outHeaders["Mcp-Session-Id"] = upstreamSid;
      res.writeHead(upstreamRes.status, outHeaders);
      res.end(upstreamBody);
    } catch (err) {
      res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end(
        JSON.stringify({
          error: "gate_internal_error",
          message: "internal_error",
        })
      );
    }
  });
}

// ---------------------------------------------------------------------------
// MCP `stdio` Transport Gate Wrapper (for Claude Desktop, Cursor, FastMCP, etc.)
// ---------------------------------------------------------------------------

export interface StdioMcpGateOptions {
  readonly getDirectory: () => PrincipalDirectory | Promise<PrincipalDirectory>;
  readonly gatePrivateKey: CxpPrivateKey;
  readonly mode?: GateMode;
  readonly velocityTracker?: GateVelocityTracker;
  readonly nonceStore?: GateNonceStore;
  readonly toolPolicies?: Readonly<Record<string, ToolPolicyContract>>;
  readonly requireToolPolicyContract?: boolean;
  readonly breakGlassHumanKids?: readonly string[];
  readonly blastRadiusTracker?: AuditBlastRadiusTracker;
  readonly onReceipt?: (result: GateEvaluationResult) => void;
}

export interface StdioFrameDecision {
  readonly forwardLine?: string;
  readonly blockResponseLine?: string;
  readonly result?: GateEvaluationResult;
}

/**
 * Evaluates a single newline-delimited MCP JSON-RPC 2.0 `stdio` frame.
 * Passes through lifecycle/discovery messages transparently; audits unsigned `tools/call` frames in `audit` mode;
 * blocks unauthorized `tools/call` frames with JSON-RPC error `-32003` in `enforce` mode.
 */
export async function processStdioMcpLine(
  line: string,
  options: StdioMcpGateOptions
): Promise<StdioFrameDecision> {
  const trimmed = line.trim();
  if (!trimmed) return {};
  const mode: GateMode = options.mode ?? "audit";
  const rejectEnvelope = (reason: string): StdioFrameDecision => ({
    blockResponseLine: JSON.stringify({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32003,
        message: `CXP Gate DENY: ${reason}`,
        data: { decision: "DENY", reason },
      },
    }),
  });
  let raw: unknown;
  try {
    raw = parseJsonStrict(trimmed);
  } catch {
    if (mode === "audit") return { forwardLine: line };
    return rejectEnvelope("invalid_json");
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    if (mode === "audit") {
      return { forwardLine: typeof raw === "object" ? JSON.stringify(raw) : line };
    }
    return rejectEnvelope(Array.isArray(raw) ? "jsonrpc_batch_not_supported" : "invalid_json");
  }
  const parsed = raw as Record<string, unknown>;

  if (isMcpPassthroughMessage(parsed) || parsed.method !== "tools/call") {
    if (mode === "lockdown") {
      return rejectEnvelope("lockdown_mode");
    }
    return { forwardLine: JSON.stringify(parsed) };
  }

  const { payload, mandate, rpcId } = unwrapPayloadAndMandate(parsed);

  if (!mandate) {
    if (mode === "audit") {
      const result = evaluateAuditUnsignedCall({
        payload,
        gatePrivateKey: options.gatePrivateKey,
        ...(options.toolPolicies !== undefined ? { toolPolicies: options.toolPolicies } : {}),
        ...(options.requireToolPolicyContract !== undefined
          ? { requireToolPolicyContract: options.requireToolPolicyContract }
          : {}),
      });
      options.blastRadiusTracker?.record({
        ts: result.receipt.body.ts,
        tool: result.mutation.tool,
        env: result.mutation.env,
        amountUsd: result.mutation.amountUsd,
        signed: false,
        contractApplied: result.mutation.contractApplied,
        wouldBlock: true,
        wouldBlockReason: result.reason,
        mutationSha256: result.mutation.mutationSha256,
        receiptSha256: result.receiptSha256,
      });
      options.onReceipt?.(result);
      return { forwardLine: JSON.stringify(payload), result };
    }
    const denyReason = mode === "lockdown" ? "lockdown_mode" : "missing_cxp_mandate";
    return {
      blockResponseLine: JSON.stringify({
        jsonrpc: "2.0",
        id: rpcId ?? null,
        error: {
          code: -32003,
          message: `CXP Gate DENY: ${denyReason}`,
          data: { decision: "DENY", reason: denyReason },
        },
      }),
    };
  }

  const directory = await options.getDirectory();
  const result = await evaluateGateAsync({
    payload,
    mandate,
    directory,
    gatePrivateKey: options.gatePrivateKey,
    mode,
    ...(options.velocityTracker !== undefined ? { velocityTracker: options.velocityTracker } : {}),
    ...(options.nonceStore !== undefined ? { nonceStore: options.nonceStore } : {}),
    ...(options.toolPolicies !== undefined ? { toolPolicies: options.toolPolicies } : {}),
    ...(options.requireToolPolicyContract !== undefined
      ? { requireToolPolicyContract: options.requireToolPolicyContract }
      : {}),
    ...(options.breakGlassHumanKids !== undefined
      ? { breakGlassHumanKids: options.breakGlassHumanKids }
      : {}),
  });

  options.blastRadiusTracker?.record({
    ts: result.receipt.body.ts,
    tool: result.mutation.tool,
    env: result.mutation.env,
    amountUsd: result.mutation.amountUsd,
    signed: true,
    contractApplied: result.mutation.contractApplied,
    wouldBlock: !result.allowed,
    wouldBlockReason: result.allowed ? null : result.reason,
    mutationSha256: result.mutation.mutationSha256,
    receiptSha256: result.receiptSha256,
  });
  options.onReceipt?.(result);

  if (!result.allowed && result.decision === "DENY") {
    return {
      blockResponseLine: JSON.stringify({
        jsonrpc: "2.0",
        id: rpcId ?? null,
        error: {
          code: -32003,
          message: `CXP Gate DENY: ${result.reason}`,
          data: {
            decision: "DENY",
            reason: result.reason,
            receipt_sha256: result.receiptSha256,
            receipt: result.receipt,
          },
        },
      }),
      result,
    };
  }

  return { forwardLine: JSON.stringify(payload), result };
}

/**
 * Spawns a local MCP `stdio` server and transparently gates all newline-delimited JSON-RPC 2.0 traffic
 * between `clientIn`/`clientOut` and the child server process.
 */
export function createStdioMcpGateProxy(input: {
  readonly command: string;
  readonly args: readonly string[];
  readonly gateOptions: StdioMcpGateOptions;
  readonly clientIn?: Readable;
  readonly clientOut?: Writable;
  readonly logOut?: Writable;
}): {
  readonly child: ChildProcess;
  readonly blastRadius: AuditBlastRadiusTracker;
} {
  const blastRadius = input.gateOptions.blastRadiusTracker ?? new AuditBlastRadiusTracker();
  const velocityTracker = input.gateOptions.velocityTracker ?? new InMemoryVelocityTracker();
  const nonceStore = input.gateOptions.nonceStore ?? new InMemoryNonceStore();
  const clientIn = input.clientIn ?? process.stdin;
  const clientOut = input.clientOut ?? process.stdout;
  const logOut = input.logOut ?? process.stderr;

  const child = spawn(input.command, [...input.args], {
    stdio: ["pipe", "pipe", "pipe"],
  });

  child.stdout?.pipe(clientOut);
  child.stderr?.pipe(logOut);

  const rl = createInterface({ input: clientIn, crlfDelay: Infinity });
  rl.on("line", (line) => {
    void processStdioMcpLine(line, {
      ...input.gateOptions,
      velocityTracker,
      nonceStore,
      blastRadiusTracker: blastRadius,
    })
      .then((decision) => {
        if (decision.blockResponseLine) {
          clientOut.write(`${decision.blockResponseLine}\n`);
        } else if (decision.forwardLine) {
          child.stdin?.write(`${decision.forwardLine}\n`);
        }
      })
      .catch((err: unknown) => {
        logOut.write(
          `[cxp-gate stdio] error: ${err instanceof Error ? err.message : String(err)}\n`
        );
      });
  });

  rl.on("close", () => {
    child.stdin?.end();
  });

  return { child, blastRadius };
}

// ---------------------------------------------------------------------------
// Outbound Signing Sidecar & 5-Line Client SDK Helpers (Zero-Code Enforce Path)
// ---------------------------------------------------------------------------

/**
 * Wraps an MCP JSON-RPC 2.0 `tools/call` or JSON API mutation with a signed CXP-001 Execution Mandate.
 * For MCP payloads, attaches the mandate at `params._meta.cxp_mandate` without altering the tool call args.
 */
export function attachMandateToPayload(
  executorPrivateKey: CxpPrivateKey,
  payload: unknown,
  options: {
    readonly delegationChain?: readonly DelegationGrant[];
    readonly ttlSeconds?: number;
  } = {}
): {
  readonly signedBody: Record<string, unknown>;
  readonly mandate: ExecutionMandate;
  readonly compactHeaders: Readonly<Record<string, string>>;
  readonly headerBytes: number;
} {
  const mandate = createExecutionMandate(executorPrivateKey, payload, {
    ...(options.delegationChain !== undefined ? { delegationChain: options.delegationChain } : {}),
    ...(options.ttlSeconds !== undefined ? { ttlSeconds: options.ttlSeconds } : {}),
  });
  const { headers: compactHeaders, headerBytes } = buildCompactMandateHeaders(mandate);

  if (
    payload !== null &&
    typeof payload === "object" &&
    !Array.isArray(payload) &&
    (payload as Record<string, unknown>).jsonrpc === "2.0"
  ) {
    const obj = payload as Record<string, unknown>;
    const params =
      obj.params && typeof obj.params === "object" && !Array.isArray(obj.params)
        ? { ...(obj.params as Record<string, unknown>) }
        : {};
    const existingMeta =
      params._meta && typeof params._meta === "object" && !Array.isArray(params._meta)
        ? { ...(params._meta as Record<string, unknown>) }
        : {};
    params._meta = { ...existingMeta, cxp_mandate: mandate };
    return {
      signedBody: { ...obj, params },
      mandate,
      compactHeaders,
      headerBytes,
    };
  }

  return {
    signedBody: { payload, cxp_mandate: mandate },
    mandate,
    compactHeaders,
    headerBytes,
  };
}

export interface SigningSidecarServerOptions {
  /** Downstream CXP Gate proxy URL running in `--mode enforce` (e.g. http://127.0.0.1:8787). */
  readonly upstreamGateUrl: string;
  /** Local agent private key used to sign outbound CXP-001 mandates (never leaves host/pod). */
  readonly agentPrivateKey: CxpPrivateKey;
  /** Human-signed root delegation chain (or dynamic loader for short-lived IdP/Slack grants). */
  readonly getDelegationChain: () => readonly DelegationGrant[] | Promise<readonly DelegationGrant[]>;
  readonly ttlSeconds?: number;
}

/**
 * Outbound Signing Sidecar HTTP Proxy.
 *
 * Runs locally beside an unmodified AI agent runtime (e.g., localhost pod sidecar).
 * Accepts raw unsigned MCP Streamable HTTP / JSON API calls, signs each mutating call with
 * the agent's local key + human delegation grant, attaches compact <=181 B CXP headers + mandate,
 * and forwards to the downstream `cxp-gate proxy --mode enforce` — enabling true zero-code-change enforce mode.
 */
export function createSigningSidecarServer(options: SigningSidecarServerOptions): Server {
  const MAX_BYTES = 1024 * 1024;
  const upstreamBase = options.upstreamGateUrl.replace(/\/$/, "");

  return createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const reqUrl = req.url ?? "/";
      if (!isSafeRequestTarget(reqUrl)) {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "invalid_request_target" }));
        return;
      }

      if (reqUrl === "/healthz" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(
          JSON.stringify({
            status: "ok",
            component: "cxp-signing-sidecar",
            agent_kid: options.agentPrivateKey.kid,
            alg: options.agentPrivateKey.alg,
            v: CXP_VERSION,
          })
        );
        return;
      }

      if (req.method === "GET" || req.method === "DELETE") {
        const fwdHeaders: Record<string, string> = {};
        if (typeof req.headers.accept === "string") fwdHeaders.Accept = req.headers.accept;
        if (typeof req.headers["mcp-session-id"] === "string") {
          fwdHeaders["Mcp-Session-Id"] = req.headers["mcp-session-id"];
        }
        const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
          method: req.method,
          redirect: "error",
          headers: fwdHeaders,
        });
        const upstreamBody = await readBoundedResponseBytes(upstreamRes, MAX_BYTES);
        const outHeaders: Record<string, string> = {
          "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json; charset=utf-8",
        };
        const sid = upstreamRes.headers.get("mcp-session-id");
        if (sid) outHeaders["Mcp-Session-Id"] = sid;
        res.writeHead(upstreamRes.status, outHeaders);
        res.end(upstreamBody);
        return;
      }

      if (req.method !== "POST") {
        res.writeHead(405, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "method_not_allowed" }));
        return;
      }

      const chunks: Buffer[] = [];
      let total = 0;
      for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
        total += buf.length;
        if (total > MAX_BYTES) {
          res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ error: "payload_too_large" }));
          return;
        }
        chunks.push(buf);
      }

      let parsed: Record<string, unknown>;
      try {
        parsed = parseJsonStrict(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
      } catch {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "invalid_json" }));
        return;
      }

      const sessionHeader =
        typeof req.headers["mcp-session-id"] === "string"
          ? { "Mcp-Session-Id": req.headers["mcp-session-id"] }
          : {};
      const acceptHeader =
        typeof req.headers.accept === "string" ? { Accept: req.headers.accept } : {};

      // Non-mutating MCP handshake/discovery methods pass through untouched
      if (isMcpPassthroughMessage(parsed)) {
        const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
          method: "POST",
          redirect: "error",
          headers: { "Content-Type": "application/json", ...acceptHeader, ...sessionHeader },
          body: JSON.stringify(parsed),
        });
        const upstreamBody = await readBoundedResponseBytes(upstreamRes, MAX_BYTES);
        res.writeHead(upstreamRes.status, {
          "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json; charset=utf-8",
          "X-CXP-Sidecar": "passthrough",
        });
        res.end(upstreamBody);
        return;
      }

      const delegationChain = await options.getDelegationChain();
      const { signedBody, compactHeaders } = attachMandateToPayload(
        options.agentPrivateKey,
        parsed,
        {
          delegationChain,
          ...(options.ttlSeconds !== undefined ? { ttlSeconds: options.ttlSeconds } : {}),
        }
      );

      const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
        method: "POST",
        redirect: "error",
        headers: {
          "Content-Type": "application/json",
          ...acceptHeader,
          ...sessionHeader,
          ...compactHeaders,
        },
        body: JSON.stringify(signedBody),
      });

      const upstreamBody = await readBoundedResponseBytes(upstreamRes, MAX_BYTES);
      const outHeaders: Record<string, string> = {
        "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json; charset=utf-8",
        "X-CXP-Sidecar-Signed-By": options.agentPrivateKey.kid,
      };
      const decision = upstreamRes.headers.get("x-cxp-decision");
      if (decision) outHeaders["X-CXP-Decision"] = decision;
      const reason = upstreamRes.headers.get("x-cxp-reason");
      if (reason) outHeaders["X-CXP-Reason"] = reason;
      const receiptSha = upstreamRes.headers.get("x-cxp-receipt-sha256");
      if (receiptSha) outHeaders["X-CXP-Receipt-SHA256"] = receiptSha;
      const sid = upstreamRes.headers.get("mcp-session-id");
      if (sid) outHeaders["Mcp-Session-Id"] = sid;

      res.writeHead(upstreamRes.status, outHeaders);
      res.end(upstreamBody);
    } catch (err) {
      res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end(
        JSON.stringify({
          error: "sidecar_internal_error",
          message: "internal_error",
        })
      );
    }
  });
}

// ---------------------------------------------------------------------------
// Auto-Inferred Tool Policy Contracts (MCP tools/list & OpenAPI Schema Engine)
// ---------------------------------------------------------------------------

export interface McpToolDefinition {
  readonly name: string;
  readonly description?: string;
  readonly inputSchema?: {
    readonly type?: string;
    readonly properties?: Readonly<Record<string, { readonly type?: string; readonly description?: string; readonly enum?: readonly unknown[] }>>;
    readonly required?: readonly string[];
  };
}

export type PolicyPackId =
  | "payments-financial"
  | "database-sql"
  | "cloud-iam-infra"
  | "saas-crm-bulk"
  | "generic-schema";

export interface InferredToolContractResult {
  readonly tool: string;
  readonly policyPack: PolicyPackId;
  readonly riskLevel: "critical" | "high" | "medium" | "low";
  readonly schemaSha256: string;
  readonly rationale: string;
  readonly contract: ToolPolicyContract;
}

export interface SchemaDriftEvent {
  readonly ts: string;
  readonly tool: string;
  readonly previousSchemaSha256: string;
  readonly newSchemaSha256: string;
  readonly policyPack: PolicyPackId;
  readonly summary: string;
}

/**
 * Automatically infers a fail-closed CXP ToolPolicyContract directly from an MCP `tools/list`
 * JSON Schema definition and curated enterprise policy packs (Payments/Treasury, SQL/Warehouse,
 * Cloud IAM/Infra, and CRM/SaaS bulk operations) — eliminating hand-written regexes and dot-paths.
 */
export function inferToolPolicyContract(toolDef: McpToolDefinition): InferredToolContractResult {
  const name = toolDef.name.trim();
  const lower = name.toLowerCase();
  const desc = (toolDef.description ?? "").toLowerCase();
  const schema = toolDef.inputSchema ?? {};
  const props = schema.properties ?? {};
  const propKeys = Object.keys(props);
  const schemaRequired = Array.isArray(schema.required) ? schema.required : [];
  const schemaSha256 = sha256Hex(canonicalizeToBytes({ name, inputSchema: schema }));

  const envPath = propKeys.find((k) =>
    ["env", "environment", "db_env", "target_env", "cluster_env", "stage"].includes(k.toLowerCase())
  );

  // 1. Payments & Financial Policy Pack
  const isFinancial =
    /(refund|payout|transfer|wire|charge|invoice|payment|credit|billing|stripe|treasury)/.test(lower) ||
    propKeys.some((k) => /(amount_usd|amount_cents|payout_amount|refund_amount)/.test(k.toLowerCase()));

  if (isFinancial) {
    const amountKey =
      propKeys.find((k) => /(amount_cents|cents)/.test(k.toLowerCase())) ??
      propKeys.find((k) => /(amount_usd|amount|total|value)/.test(k.toLowerCase())) ??
      "amount";
    const isMinorUnit =
      /cents/.test(amountKey.toLowerCase()) ||
      /stripe/.test(lower) ||
      /cents|minor unit/.test((props[amountKey]?.description ?? desc).toLowerCase());
    const currencyKey = propKeys.find((k) => /(currency|iso_currency)/.test(k.toLowerCase()));
    const requiredArgs = Array.from(
      new Set(schemaRequired.filter((r) => r !== amountKey))
    );

    const contract: ToolPolicyContract = {
      tool: name,
      ...(requiredArgs.length > 0 ? { requiredArgs } : {}),
      ...(envPath ? { envPath, envRequired: true } : {}),
      monetary: {
        path: amountKey,
        scale: isMinorUnit ? 0.01 : 1,
        ...(currencyKey ? { currencyPath: currencyKey, allowedCurrencies: ["USD"] } : {}),
      },
    };
    return {
      tool: name,
      policyPack: "payments-financial",
      riskLevel: "critical",
      schemaSha256,
      rationale: isMinorUnit
        ? `Auto-bound minor-unit financial extractor (${amountKey} * 0.01, fail-closed if omitted).`
        : `Auto-bound required monetary extractor (${amountKey}, fail-closed if omitted).`,
      contract,
    };
  }

  // 2. Production Data & SQL Warehouse Policy Pack
  const sqlKeys = propKeys.filter((k) =>
    ["sql", "query", "statement", "ddl", "dml", "command"].includes(k.toLowerCase())
  );
  const isSqlTool = /(sql|query|postgres|snowflake|bigquery|warehouse|database|db_)/.test(lower) || sqlKeys.length > 0;
  if (isSqlTool) {
    const targetSqlKeys = sqlKeys.length > 0 ? sqlKeys : ["sql"];
    const limitKey = propKeys.find((k) => ["limit", "max_rows", "row_limit"].includes(k.toLowerCase()));
    const predicates: ArgumentPredicate[] = [];
    for (const targetSqlKey of targetSqlKeys) {
      predicates.push(
        {
          path: targetSqlKey,
          op: "not_regex",
          value: "\\b(DROP|TRUNCATE|DELETE|UPDATE|INSERT|MERGE|ALTER|GRANT|REVOKE|CREATE|REPLACE|UPSERT)\\b",
          required: true,
          normalize: "sql",
        },
        {
          path: targetSqlKey,
          op: "regex",
          value: "^(SELECT|WITH)\\s",
          required: true,
          normalize: "sql",
        }
      );
    }
    if (limitKey) {
      predicates.push({ path: limitKey, op: "lte", value: 1000, required: true });
    }
    const contract: ToolPolicyContract = {
      tool: name,
      requiredArgs: Array.from(new Set([...targetSqlKeys, ...schemaRequired])),
      ...(envPath ? { envPath, envRequired: true } : {}),
      predicates,
    };
    return {
      tool: name,
      policyPack: "database-sql",
      riskLevel: "critical",
      schemaSha256,
      rationale: `Auto-bound normalized read-only verb allowlist (SELECT/WITH) + destructive DDL/DML guard on "${targetSqlKeys.join(", ")}"${limitKey ? ` + row cap (${limitKey} <= 1000)` : ""}.`,
      contract,
    };
  }

  // 3. Cloud IAM & Infrastructure Policy Pack
  const isInfra = /(iam|policy|role|k8s|kube|cluster|deploy|terraform|delete_prod|scale|dns|firewall)/.test(lower);
  if (isInfra) {
    const policyKeys = propKeys.filter((k) =>
      /(policy|permission|action|arn|scope|role)/.test(k.toLowerCase())
    );
    const predicates: ArgumentPredicate[] = [];
    for (const pk of policyKeys) {
      predicates.push(
        {
          path: pk,
          op: "not_regex",
          value: "(AdministratorAccess|PowerUserAccess|cluster-admin|\\*|\\?)",
          required: true,
        },
        {
          path: pk,
          op: "regex",
          value: "^[A-Za-z0-9:/.+=,@_-]{1,512}$",
          required: true,
        }
      );
    }
    const contract: ToolPolicyContract = {
      tool: name,
      ...(schemaRequired.length > 0 ? { requiredArgs: schemaRequired } : {}),
      ...(envPath ? { envPath, envRequired: true } : {}),
      ...(predicates.length > 0 ? { predicates } : {}),
    };
    return {
      tool: name,
      policyPack: "cloud-iam-infra",
      riskLevel: "critical",
      schemaSha256,
      rationale:
        policyKeys.length > 0
          ? `Auto-bound wildcard privilege-escalation guard on ${policyKeys.join(", ")} + environment boundary.`
          : "Auto-bound infrastructure mutation required arguments & environment boundary.",
      contract,
    };
  }

  // 4. Enterprise SaaS & CRM Bulk-Export / Bulk-Delete Policy Pack
  const bulkKey = propKeys.find((k) =>
    ["limit", "batch_size", "max_records", "record_count", "count"].includes(k.toLowerCase())
  );
  const isSaasBulk =
    /(export|bulk|salesforce|hubspot|zendesk|crm|contacts|leads|customers|pii|email|send)/.test(lower) ||
    Boolean(bulkKey);
  if (isSaasBulk) {
    const effectiveBulkKey = bulkKey ?? "limit";
    const predicates: ArgumentPredicate[] = [
      { path: effectiveBulkKey, op: "lte", value: 500, required: true },
    ];
    const contract: ToolPolicyContract = {
      tool: name,
      requiredArgs: Array.from(new Set([effectiveBulkKey, ...schemaRequired])),
      ...(envPath ? { envPath, envRequired: true } : {}),
      predicates,
    };
    return {
      tool: name,
      policyPack: "saas-crm-bulk",
      riskLevel: /(delete|export|pii)/.test(lower) ? "high" : "medium",
      schemaSha256,
      rationale: `Auto-bound bulk-record exfiltration cap (${effectiveBulkKey} <= 500, fail-closed if omitted).`,
      contract,
    };
  }

  // 5. Generic fail-closed required-field contract from JSON Schema
  const contract: ToolPolicyContract = {
    tool: name,
    ...(schemaRequired.length > 0 ? { requiredArgs: schemaRequired } : {}),
    ...(envPath ? { envPath, envRequired: true } : {}),
  };
  return {
    tool: name,
    policyPack: "generic-schema",
    riskLevel: "low",
    schemaSha256,
    rationale: "Auto-derived required arguments and environment boundary from MCP JSON Schema.",
    contract,
  };
}

/**
 * Batch-infers fail-closed ToolPolicyContracts for an entire MCP server `tools/list` catalog.
 */
export function inferToolPolicyContracts(
  tools: readonly McpToolDefinition[]
): {
  readonly policies: Readonly<Record<string, ToolPolicyContract>>;
  readonly details: readonly InferredToolContractResult[];
} {
  const policies: Record<string, ToolPolicyContract> = {};
  const details: InferredToolContractResult[] = [];
  for (const t of tools) {
    if (!t || typeof t.name !== "string" || !t.name.trim()) continue;
    const res = inferToolPolicyContract(t);
    policies[normalizeToolPolicyKey(t.name)] = res.contract;
    details.push(res);
  }
  return { policies, details };
}

// ---------------------------------------------------------------------------
// Unified Single-Process Enterprise Gateway (Eliminates 2-Proxy :8786+:8787 Hop)
// ---------------------------------------------------------------------------

export interface UnifiedGatewayServerOptions {
  /** Upstream MCP Streamable HTTP server or internal REST tool API. */
  readonly upstreamUrl: string;
  /** Default execution scope enforced for workloads without an explicit incoming CXP mandate. */
  readonly defaultScope: CapabilityScope;
  /** Optional explicit ToolPolicyContracts (merged with auto-inferred MCP tools/list schemas). */
  readonly toolPolicies?: Readonly<Record<string, ToolPolicyContract>>;
  /** Optional external PrincipalDirectory loader (for live 5-second kill switches). */
  readonly getDirectory?: () => PrincipalDirectory | Promise<PrincipalDirectory>;
  /** Automatically apply ToolPolicyContracts inferred from upstream MCP `tools/list` responses. Default: true. */
  readonly autoInferSchemas?: boolean;
  /** Enforcement mode. Default: "enforce". `audit` records would-block findings, `lockdown` denies all. */
  readonly mode?: GateMode;
  readonly velocityTracker?: GateVelocityTracker;
  readonly nonceStore?: GateNonceStore;
  readonly blastRadiusTracker?: AuditBlastRadiusTracker;
  readonly requireToolPolicyContract?: boolean;
  readonly breakGlassHumanKids?: readonly string[];
  readonly onReceipt?: (result: GateEvaluationResult) => void;
}

/**
 * Single-Process Unified CXP Gateway (`cxp-gate gateway`).
 *
 * Eliminates the 2-proxy (`sidecar :8786` + `proxy :8787`) deployment burden and manual keypair/grant
 * file management for zero-code enterprise rollouts:
 *  1. Auto-bootstraps ephemeral workload & authority keypairs in memory (zero key JSON files on disk).
 *  2. Passively intercepts MCP `tools/list` responses to auto-infer fail-closed ToolPolicyContracts
 *     and detect Schema Drift.
 *  3. Accepts raw unsigned MCP / REST tool calls (or pre-signed CXP mandates), mints a short-lived
 *     ephemeral workload mandate under the configured CapabilityScope, evaluates all CXP-001
 *     invariants (policy contracts, spend/action velocity, 5s kill switches), and stamps verifiable receipts.
 */
export function createUnifiedGatewayServer(options: UnifiedGatewayServerOptions): Server {
  const autoInfer = options.autoInferSchemas !== false;
  const mode: GateMode = options.mode ?? "enforce";
  const velocityTracker = options.velocityTracker ?? new InMemoryVelocityTracker();
  const nonceStore = options.nonceStore ?? new InMemoryNonceStore();
  const blastRadius = options.blastRadiusTracker ?? new AuditBlastRadiusTracker();
  const MAX_BYTES = 1024 * 1024;
  const upstreamBase = options.upstreamUrl.replace(/\/$/, "");

  const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const notBefore = new Date(Date.now() - 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const notAfter = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

  const gatewayAuthority = generateKeyPair({
    alg: "ecdsa-p256",
    kid: "cxp_gateway_authority_ephemeral",
    createdAt: nowIso,
  });
  const gatewayWorkload = generateKeyPair({
    alg: "hybrid-ecdsa-p256-mldsa65",
    kid: "cxp_gateway_workload_ephemeral",
    createdAt: nowIso,
  });
  const gatewayGate = generateKeyPair({
    alg: "hybrid-ecdsa-p256-mldsa65",
    kid: "cxp_gateway_verifier_ephemeral",
    createdAt: nowIso,
  });

  const localRootGrant = createDelegationGrant(gatewayAuthority.privateKey, {
    subjectKid: gatewayWorkload.publicKey.kid,
    scope: options.defaultScope,
    notBefore,
    expiresAt: notAfter,
  });

  const localKeys: PrincipalKeyEntry[] = [
    publicKeyToPrincipalEntry(gatewayAuthority.publicKey, "human", { notBefore, notAfter }),
    publicKeyToPrincipalEntry(gatewayWorkload.publicKey, "ai-agent", { notBefore, notAfter }),
  ];

  async function resolveDirectory(): Promise<PrincipalDirectory> {
    if (!options.getDirectory) {
      return {
        v: CXP_VERSION,
        issuer: "cxp-unified-gateway",
        updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
        keys: localKeys,
        circuit_breakers: [],
      };
    }
    const remote = await options.getDirectory();
    const existingKids = new Set(remote.keys.map((k) => k.kid));
    const mergedKeys = [...remote.keys, ...localKeys.filter((k) => !existingKids.has(k.kid))];
    return {
      ...remote,
      keys: mergedKeys,
    };
  }

  return createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const reqUrl = req.url ?? "/";
      if (!isSafeRequestTarget(reqUrl)) {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "invalid_request_target" }));
        return;
      }

      if (reqUrl === "/healthz" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(
          JSON.stringify({
            status: "ok",
            component: "cxp-unified-gateway",
            mode,
            auto_infer_schemas: autoInfer,
            inferred_tools: blastRadius.getInferredPoliciesSnapshot().totalTools,
            v: CXP_VERSION,
          })
        );
        return;
      }

      if (reqUrl === "/_cxp/blast-radius" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(blastRadius.report(mode), null, 2));
        return;
      }

      if (reqUrl === "/_cxp/inferred-policies" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(blastRadius.getInferredPoliciesSnapshot(), null, 2));
        return;
      }

      if (req.method === "GET" || req.method === "DELETE") {
        if (mode === "lockdown") {
          res.writeHead(403, {
            "Content-Type": "application/json; charset=utf-8",
            "X-CXP-Decision": "DENY",
            "X-CXP-Reason": "lockdown_mode",
          });
          res.end(
            JSON.stringify({
              error: "lockdown_mode",
              decision: "DENY",
              reason: "lockdown_mode",
            })
          );
          return;
        }
        const fwdHeaders: Record<string, string> = {};
        if (typeof req.headers.accept === "string") fwdHeaders.Accept = req.headers.accept;
        if (typeof req.headers["mcp-session-id"] === "string") {
          fwdHeaders["Mcp-Session-Id"] = req.headers["mcp-session-id"];
        }
        const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
          method: req.method,
          redirect: "error",
          headers: fwdHeaders,
        });
        const upstreamBody = await readBoundedResponseBytes(upstreamRes, MAX_BYTES);
        const outHeaders: Record<string, string> = {
          "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json; charset=utf-8",
        };
        const sid = upstreamRes.headers.get("mcp-session-id");
        if (sid) outHeaders["Mcp-Session-Id"] = sid;
        res.writeHead(upstreamRes.status, outHeaders);
        res.end(upstreamBody);
        return;
      }

      if (req.method !== "POST") {
        res.writeHead(405, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "method_not_allowed" }));
        return;
      }

      const chunks: Buffer[] = [];
      let total = 0;
      for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
        total += buf.length;
        if (total > MAX_BYTES) {
          res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ error: "payload_too_large" }));
          return;
        }
        chunks.push(buf);
      }

      let parsed: Record<string, unknown>;
      try {
        parsed = parseJsonStrict(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
      } catch {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "invalid_json" }));
        return;
      }

      const sessionHeader =
        typeof req.headers["mcp-session-id"] === "string"
          ? { "Mcp-Session-Id": req.headers["mcp-session-id"] }
          : {};
      const acceptHeader =
        typeof req.headers.accept === "string" ? { Accept: req.headers.accept } : {};

      if (isMcpPassthroughMessage(parsed)) {
        const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
          method: "POST",
          redirect: "error",
          headers: { "Content-Type": "application/json", ...acceptHeader, ...sessionHeader },
          body: JSON.stringify(parsed),
        });
        const upstreamBody = await readBoundedResponseBytes(upstreamRes, MAX_BYTES);
        if (autoInfer && parsed.method === "tools/list" && upstreamRes.ok) {
          try {
            const listResp = JSON.parse(upstreamBody.toString("utf8")) as {
              result?: { tools?: McpToolDefinition[] };
            };
            if (Array.isArray(listResp.result?.tools)) {
              blastRadius.ingestToolSchemas(listResp.result.tools);
            }
          } catch {
            // ignore non-JSON tools/list responses
          }
        }
        res.writeHead(upstreamRes.status, {
          "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json; charset=utf-8",
          "X-CXP-Decision": "PASSTHROUGH",
        });
        res.end(upstreamBody);
        return;
      }

      const { payload, mandate: incomingMandate, isMcpJsonRpc, rpcId } = unwrapPayloadAndMandate(parsed);

      const headerVersionRaw = req.headers["x-cxp-version"];
      const headerVersion = Array.isArray(headerVersionRaw) ? headerVersionRaw[0] : headerVersionRaw;
      if (headerVersion !== undefined && headerVersion !== CXP_VERSION) {
        res.writeHead(403, {
          "Content-Type": "application/json; charset=utf-8",
          "X-CXP-Decision": "DENY",
          "X-CXP-Reason": "profile_version_unsupported",
        });
        res.end(
          JSON.stringify(
            isMcpJsonRpc
              ? {
                  jsonrpc: "2.0",
                  id: rpcId ?? null,
                  error: {
                    code: -32003,
                    message: "CXP Gate DENY: profile_version_unsupported",
                    data: { decision: "DENY", reason: "profile_version_unsupported" },
                  },
                }
              : { decision: "DENY", reason: "profile_version_unsupported" }
          )
        );
        return;
      }

      const effectiveMandate =
        incomingMandate ??
        createExecutionMandate(gatewayWorkload.privateKey, payload, {
          delegationChain: [localRootGrant],
          ttlSeconds: 60,
        });

      const mergedPolicies: Record<string, ToolPolicyContract> = {
        ...(autoInfer ? blastRadius.getInferredPoliciesMap() : {}),
        ...(options.toolPolicies ?? {}),
      };

      const directory = await resolveDirectory();
      const result = await evaluateGateAsync({
        payload,
        mandate: effectiveMandate,
        directory,
        gatePrivateKey: gatewayGate.privateKey,
        mode,
        velocityTracker,
        nonceStore,
        ...(Object.keys(mergedPolicies).length > 0 ? { toolPolicies: mergedPolicies } : {}),
        ...(options.requireToolPolicyContract !== undefined
          ? { requireToolPolicyContract: options.requireToolPolicyContract }
          : {}),
        ...(options.breakGlassHumanKids !== undefined
          ? { breakGlassHumanKids: options.breakGlassHumanKids }
          : {}),
      });

      blastRadius.record({
        ts: result.receipt.body.ts,
        tool: result.mutation.tool,
        env: result.mutation.env,
        amountUsd: result.mutation.amountUsd,
        signed: true,
        contractApplied: result.mutation.contractApplied,
        wouldBlock: !result.allowed,
        wouldBlockReason: result.allowed ? null : result.reason,
        mutationSha256: result.mutation.mutationSha256,
        receiptSha256: result.receiptSha256,
      });
      options.onReceipt?.(result);

      if (!result.allowed && result.decision === "DENY") {
        res.writeHead(403, {
          "Content-Type": "application/json; charset=utf-8",
          "X-CXP-Decision": "DENY",
          "X-CXP-Reason": result.reason,
          "X-CXP-Receipt-SHA256": result.receiptSha256,
        });
        res.end(
          JSON.stringify(
            isMcpJsonRpc
              ? {
                  jsonrpc: "2.0",
                  id: rpcId ?? null,
                  error: {
                    code: -32003,
                    message: `CXP Gateway DENY: ${result.reason}`,
                    data: {
                      decision: "DENY",
                      reason: result.reason,
                      receipt_sha256: result.receiptSha256,
                      receipt: result.receipt,
                    },
                  },
                }
              : {
                  decision: "DENY",
                  reason: result.reason,
                  receipt_sha256: result.receiptSha256,
                  receipt: result.receipt,
                }
          )
        );
        return;
      }

      const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
        method: "POST",
        redirect: "error",
        headers: {
          "Content-Type": "application/json",
          ...acceptHeader,
          ...sessionHeader,
          "X-CXP-Decision": result.decision,
          "X-CXP-Receipt-SHA256": result.receiptSha256,
          "X-CXP-Principal": effectiveMandate.body.executor_kid,
        },
        body: JSON.stringify(payload),
      });
      const upstreamBody = await readBoundedResponseBytes(upstreamRes, MAX_BYTES);
      const outHeaders: Record<string, string> = {
        "Content-Type": upstreamRes.headers.get("content-type") ?? "application/json; charset=utf-8",
        "X-CXP-Decision": result.decision,
        "X-CXP-Receipt-SHA256": result.receiptSha256,
      };
      const sid = upstreamRes.headers.get("mcp-session-id");
      if (sid) outHeaders["Mcp-Session-Id"] = sid;
      res.writeHead(upstreamRes.status, outHeaders);
      res.end(upstreamBody);
    } catch (err) {
      res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end(
        JSON.stringify({
          error: "gateway_internal_error",
          message: "internal_error",
        })
      );
    }
  });
}

export * from "./tool-gate.ts";
