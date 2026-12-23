/**
 * @cxp-js/gate — Execution-Time Gate Decisions (draft-chambers-agent-tool-gate-00)
 *
 * A distinct decision layer alongside `evaluateGate`: it consumes a canonical
 * authorization view, a tool contract, a live-state snapshot, and a gate
 * configuration (all exact JSON text), runs the ordered 11-step procedure, and
 * emits the gate-00 receipt shape. It verifies no signatures and does not
 * receive a delegation chain.
 *
 * Runtime dependencies: none. SPDX-License-Identifier: MIT
 */

import { createHash, randomBytes } from "node:crypto";
import { canonicalize } from "../../canonicalize/src/index.ts";

const MAX_JSON_DEPTH = 128;
const MAX_SAFE_INT = 9007199254740991; // 2^53 - 1

export type GateDisposition = "enforce" | "audit_only";
export type GateDecision = "allow" | "deny";
export type GateCheckResult = "pass" | "fail" | "not_run";

export interface GateReasonStep {
  readonly step: number;
  readonly result: GateCheckResult;
  readonly reason_code: string | null;
}

export interface GateCallBinding {
  readonly tool: string | null;
  readonly caller: string | null;
  readonly audience: string | null;
  readonly call_digest: string | null;
}

export interface GateReceipt {
  readonly version: 0;
  readonly receipt_id: string;
  readonly evaluation_time: string;
  readonly disposition: GateDisposition;
  readonly decision: GateDecision;
  readonly reason_code: string;
  readonly action_taken: "blocked" | "forwarded";
  readonly call_binding: GateCallBinding;
  readonly view_sha256: string | null;
  readonly contract_id: string | null;
  readonly state: unknown | null;
  readonly checks: readonly GateReasonStep[];
  readonly reservation: { readonly id: string; readonly state: "committed" | "released" } | null;
}

export interface GateDecisionResult {
  readonly decision: GateDecision;
  readonly reason_code: string;
  readonly action_taken: "blocked" | "forwarded";
  readonly receipt: GateReceipt;
  /** True when the call must be dispatched (allow + enforce, or any audit_only call). */
  readonly dispatch: boolean;
}

// ---------------------------------------------------------------------------
// Strict JSON parsing (draft §4)
// ---------------------------------------------------------------------------

export class StrictJsonError extends Error {}

function canonicalDecimal(token: string): string | null {
  const m = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(token);
  if (!m) return null;
  const sign = m[1] === "-" ? "-" : "";
  const intPart = m[2]!;
  const fracPart = m[3] ?? "";
  const expRaw = m[4];
  let exp = expRaw === undefined ? 0 : Number(expRaw);
  if (!Number.isSafeInteger(exp)) return null;
  let digits = (intPart + fracPart).replace(/^0+/, "");
  exp -= fracPart.length;
  if (digits.length === 0) return "0";
  const trimmed = digits.replace(/0+$/, "");
  exp += digits.length - trimmed.length;
  digits = trimmed;
  return `${sign}${digits}e${exp}`;
}

function numberTokenAdmissible(token: string): boolean {
  const parsed = Number(token);
  if (!Number.isFinite(parsed)) return false;
  if (parsed === 0) {
    const c = canonicalDecimal(token);
    return c === "0";
  }
  const a = canonicalDecimal(token);
  const b = canonicalDecimal(parsed.toString());
  return a !== null && b !== null && a === b;
}

function assertWellFormedUtf16(value: string): void {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      if (i + 1 >= value.length) throw new StrictJsonError("lone high surrogate");
      const low = value.charCodeAt(i + 1);
      if (low < 0xdc00 || low > 0xdfff) throw new StrictJsonError("lone high surrogate");
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new StrictJsonError("lone low surrogate");
    }
  }
}

/** Decodes exact input text/bytes: valid UTF-8, no BOM, no trailing content. */
function inputToString(input: string | Uint8Array): string {
  let text: string;
  if (input instanceof Uint8Array) {
    if (input.length >= 3 && input[0] === 0xef && input[1] === 0xbb && input[2] === 0xbf) {
      throw new StrictJsonError("UTF-8 BOM rejected");
    }
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(input);
    } catch {
      throw new StrictJsonError("invalid UTF-8");
    }
  } else {
    text = input;
  }
  if (text.charCodeAt(0) === 0xfeff) throw new StrictJsonError("BOM rejected");
  return text;
}

/**
 * Parses exact JSON text under draft §4: valid UTF-8, no BOM, no trailing
 * content, duplicate member names rejected after unescaping, uncanonicalizable
 * strings rejected, and every number token checked for admissibility.
 */
export function parseStrictJson(input: string | Uint8Array): unknown {
  const text = inputToString(input);
  let pos = 0;
  const len = text.length;

  const fail = (msg: string): never => {
    throw new StrictJsonError(msg);
  };
  const ws = (): void => {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos++;
      else break;
    }
  };

  const parseString = (): string => {
    if (text.charCodeAt(pos) !== 0x22) fail("expected string");
    pos++;
    let out = "";
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        pos++;
        assertWellFormedUtf16(out);
        return out;
      }
      if (c < 0x20) fail("unescaped control character");
      if (c === 0x5c) {
        pos++;
        if (pos >= len) fail("unterminated escape");
        const e = text[pos]!;
        pos++;
        switch (e) {
          case '"': out += '"'; break;
          case "\\": out += "\\"; break;
          case "/": out += "/"; break;
          case "b": out += "\b"; break;
          case "f": out += "\f"; break;
          case "n": out += "\n"; break;
          case "r": out += "\r"; break;
          case "t": out += "\t"; break;
          case "u": {
            const hex = text.slice(pos, pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("invalid unicode escape");
            out += String.fromCharCode(parseInt(hex, 16));
            pos += 4;
            break;
          }
          default:
            fail("invalid escape");
        }
        continue;
      }
      out += text[pos]!;
      pos++;
    }
    return fail("unterminated string");
  };

  const parseNumber = (): number => {
    const start = pos;
    if (text[pos] === "-") pos++;
    if (pos >= len) fail("invalid number");
    if (text[pos] === "0") {
      pos++;
      if (pos < len && text[pos]! >= "0" && text[pos]! <= "9") fail("leading zero");
    } else if (text[pos]! >= "1" && text[pos]! <= "9") {
      while (pos < len && text[pos]! >= "0" && text[pos]! <= "9") pos++;
    } else {
      fail("invalid number");
    }
    if (text[pos] === ".") {
      pos++;
      if (!(pos < len && text[pos]! >= "0" && text[pos]! <= "9")) fail("invalid fraction");
      while (pos < len && text[pos]! >= "0" && text[pos]! <= "9") pos++;
    }
    if (text[pos] === "e" || text[pos] === "E") {
      pos++;
      if (text[pos] === "+" || text[pos] === "-") pos++;
      if (!(pos < len && text[pos]! >= "0" && text[pos]! <= "9")) fail("invalid exponent");
      while (pos < len && text[pos]! >= "0" && text[pos]! <= "9") pos++;
    }
    const token = text.slice(start, pos);
    if (!numberTokenAdmissible(token)) fail("inadmissible number");
    return Number(token);
  };

  const parseValue = (depth: number): unknown => {
    if (depth > MAX_JSON_DEPTH) fail("nesting depth exceeded");
    ws();
    if (pos >= len) fail("unexpected end");
    const c = text[pos]!;
    if (c === "{") {
      pos++;
      ws();
      const obj: Record<string, unknown> = {};
      const seen = new Set<string>();
      if (text[pos] === "}") {
        pos++;
        return obj;
      }
      for (;;) {
        ws();
        const key = parseString();
        if (seen.has(key)) fail("duplicate member name");
        seen.add(key);
        ws();
        if (text[pos] !== ":") fail("expected ':'");
        pos++;
        const val = parseValue(depth + 1);
        Object.defineProperty(obj, key, { value: val, enumerable: true, writable: true, configurable: true });
        ws();
        if (text[pos] === ",") {
          pos++;
          continue;
        }
        if (text[pos] === "}") {
          pos++;
          return obj;
        }
        fail("expected ',' or '}'");
      }
    }
    if (c === "[") {
      pos++;
      ws();
      const arr: unknown[] = [];
      if (text[pos] === "]") {
        pos++;
        return arr;
      }
      for (;;) {
        arr.push(parseValue(depth + 1));
        ws();
        if (text[pos] === ",") {
          pos++;
          continue;
        }
        if (text[pos] === "]") {
          pos++;
          return arr;
        }
        fail("expected ',' or ']'");
      }
    }
    if (c === '"') return parseString();
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    return parseNumber();
  };

  const value = parseValue(0);
  ws();
  if (pos !== len) fail("trailing content");
  // RFC 8785 canonicalizability of all strings is enforced by the parser and
  // re-checked here so any uncanonicalizable value fails closed.
  try {
    canonicalize(value);
  } catch {
    fail("uncanonicalizable value");
  }
  return value;
}

export function sha256HexUtf8(text: string): string {
  return createHash("sha256").update(new TextEncoder().encode(text)).digest("hex");
}

export function canonicalDigest(value: unknown): string {
  return sha256HexUtf8(canonicalize(value));
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function hasExactKeys(obj: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): boolean {
  const keys = Object.keys(obj);
  for (const k of required) if (!Object.prototype.hasOwnProperty.call(obj, k)) return false;
  for (const k of keys) if (!required.includes(k) && !optional.includes(k)) return false;
  return true;
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.length > 0;
}

function isMissingString(v: unknown): boolean {
  return v === undefined || v === null || (typeof v === "string" && v.trim().length === 0);
}

function isSafeInteger(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= -MAX_SAFE_INT && v <= MAX_SAFE_INT;
}

const LH64 = /^[0-9a-f]{64}$/;

const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z(?![\s\S])/;

function parseTimestampMs(v: unknown): number | null {
  if (typeof v !== "string") return null;
  if (!TIMESTAMP_RE.test(v)) return null;
  const ms = Date.parse(v);
  if (!Number.isFinite(ms)) return null;
  // Reject impossible calendar dates that Date.parse rolls over (e.g. Feb 30).
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?Z(?![\s\S])/.exec(v);
  if (!m) return null;
  if (new Date(ms).toISOString().slice(0, 19) !== m[1]) return null;
  return ms;
}

function isArgumentsPath(v: unknown): v is string {
  return typeof v === "string" && (v === "arguments" || v.startsWith("arguments."));
}

const FORBIDDEN_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

function pathHasForbiddenSegment(path: string): boolean {
  return path.split(".").some((seg) => FORBIDDEN_SEGMENTS.has(seg));
}

function parseTimestampToEpochMs(v: unknown): number | null {
  return parseTimestampMs(v);
}

// ---------------------------------------------------------------------------
// Gate configuration (draft §9)
// ---------------------------------------------------------------------------

export interface GateMaxAge {
  readonly key: number;
  readonly revocation: number;
  readonly breakers: number;
  readonly replay: number;
  readonly velocity: number;
}

export interface GateConfig {
  readonly trusted_issuers: readonly string[];
  readonly max_age: GateMaxAge;
  readonly constraint_set: { readonly id: "cxp-gate-1"; readonly version: "1" };
  readonly reservation_ttl: number;
  readonly side_effect_tools: readonly string[];
}

export class GateConfigError extends Error {}

/** Parses and validates gate configuration at load. Invalid config is non-conforming. */
export function parseGateConfig(input: string | Uint8Array): GateConfig {
  let parsed: unknown;
  try {
    parsed = parseStrictJson(input);
  } catch (e) {
    throw new GateConfigError(`invalid gate configuration: ${(e as Error).message}`);
  }
  if (!isPlainObject(parsed)) throw new GateConfigError("configuration must be an object");
  if (
    !hasExactKeys(parsed, ["trusted_issuers", "max_age", "constraint_set", "reservation_ttl", "side_effect_tools"])
  ) {
    throw new GateConfigError("configuration closed-schema violation");
  }
  const ti = parsed.trusted_issuers;
  if (!Array.isArray(ti) || ti.length === 0 || !ti.every(isNonEmptyString) || new Set(ti).size !== ti.length) {
    throw new GateConfigError("trusted_issuers must be a non-empty array of distinct non-empty strings");
  }
  const ma = parsed.max_age;
  if (
    !isPlainObject(ma) ||
    !hasExactKeys(ma, ["key", "revocation", "breakers", "replay", "velocity"])
  ) {
    throw new GateConfigError("max_age invalid");
  }
  for (const k of ["key", "revocation", "breakers", "replay", "velocity"] as const) {
    const v = ma[k];
    if (!isSafeInteger(v) || v < 0) throw new GateConfigError("max_age values must be non-negative integers");
  }
  const cs = parsed.constraint_set;
  if (!isPlainObject(cs) || !hasExactKeys(cs, ["id", "version"]) || cs.id !== "cxp-gate-1" || cs.version !== "1") {
    throw new GateConfigError("constraint_set must be exactly cxp-gate-1 version 1");
  }
  const rttl = parsed.reservation_ttl;
  if (!isSafeInteger(rttl) || rttl <= 0) throw new GateConfigError("reservation_ttl must be a positive integer");
  const st = parsed.side_effect_tools;
  if (!Array.isArray(st) || !st.every((x) => typeof x === "string")) {
    throw new GateConfigError("side_effect_tools must be an array of strings");
  }
  return {
    trusted_issuers: ti as string[],
    max_age: {
      key: ma.key as number,
      revocation: ma.revocation as number,
      breakers: ma.breakers as number,
      replay: ma.replay as number,
      velocity: ma.velocity as number,
    },
    constraint_set: { id: "cxp-gate-1", version: "1" },
    reservation_ttl: rttl,
    side_effect_tools: st as string[],
  };
}

// ---------------------------------------------------------------------------
// Canonical authorization view (draft §6)
// ---------------------------------------------------------------------------

export interface ViewKeyRef {
  readonly kid: string;
  readonly epoch: number;
}

export interface ViewConstraint {
  readonly constraint_type: string;
  readonly path: string;
  readonly value?: unknown;
  readonly min?: number;
  readonly max?: number;
}

export interface ViewLimitCalls {
  readonly id: string;
  readonly kind: "calls";
  readonly limit: number;
  readonly window_seconds: number;
}

export interface ViewLimitSpend {
  readonly id: string;
  readonly kind: "spend";
  readonly limit: number;
  readonly extractor: string;
  readonly unit_extractor: string;
  readonly unit: string;
  readonly window_seconds: number;
}

export type ViewLimit = ViewLimitCalls | ViewLimitSpend;

export interface AuthorizationView {
  readonly version: 0;
  readonly issuer: string;
  readonly caller: string;
  readonly audience: string;
  readonly valid_from: string;
  readonly valid_until: string;
  readonly key_refs: readonly ViewKeyRef[];
  readonly tools: readonly string[];
  readonly constraints: readonly ViewConstraint[];
  readonly limits: readonly ViewLimit[];
  readonly call_digest: string;
  readonly proof: { readonly id: string };
  readonly artifact_sha256?: string;
}

const VIEW_REQUIRED = [
  "version",
  "issuer",
  "caller",
  "audience",
  "valid_from",
  "valid_until",
  "key_refs",
  "tools",
  "constraints",
  "limits",
  "call_digest",
  "proof",
] as const;

function validConstraintShape(c: unknown): c is ViewConstraint {
  if (!isPlainObject(c)) return false;
  if (!hasExactKeys(c, ["constraint_type", "path"], ["value", "min", "max"])) return false;
  if (typeof c.constraint_type !== "string") return false;
  if (!isArgumentsPath(c.path)) return false;
  const type = c.constraint_type;
  if (type === "exact") {
    if (!Object.prototype.hasOwnProperty.call(c, "value")) return false;
    if (Object.prototype.hasOwnProperty.call(c, "min") || Object.prototype.hasOwnProperty.call(c, "max")) return false;
    return true;
  }
  if (type === "range") {
    if (Object.prototype.hasOwnProperty.call(c, "value")) return false;
    if (typeof c.min !== "number" || !Number.isFinite(c.min)) return false;
    if (typeof c.max !== "number" || !Number.isFinite(c.max)) return false;
    return c.min <= c.max;
  }
  return true;
}

function validLimitShape(l: unknown): l is ViewLimit {
  if (!isPlainObject(l)) return false;
  if (!isNonEmptyString(l.id)) return false;
  if (l.kind === "calls") {
    if (!hasExactKeys(l, ["id", "kind", "limit", "window_seconds"])) return false;
    if (!isSafeInteger(l.limit) || l.limit < 0) return false;
    return isSafeInteger(l.window_seconds) && l.window_seconds > 0;
  }
  if (l.kind === "spend") {
    if (
      !hasExactKeys(l, ["id", "kind", "limit", "extractor", "unit_extractor", "unit", "window_seconds"])
    ) return false;
    if (typeof l.limit !== "number" || !Number.isFinite(l.limit) || l.limit < 0) return false;
    if (!isArgumentsPath(l.extractor) || !isArgumentsPath(l.unit_extractor)) return false;
    if (!isNonEmptyString(l.unit)) return false;
    return isSafeInteger(l.window_seconds) && l.window_seconds > 0;
  }
  return false;
}

/** Validates the view closed schema; returns the typed view or null. */
export function validateView(parsed: unknown): AuthorizationView | null {
  if (!isPlainObject(parsed)) return null;
  if (!hasExactKeys(parsed, VIEW_REQUIRED, ["artifact_sha256"])) return null;
  if (parsed.version !== 0) return null;
  if (!isNonEmptyString(parsed.issuer)) return null;
  if (!isNonEmptyString(parsed.caller)) return null;
  if (!isNonEmptyString(parsed.audience)) return null;
  if (parseTimestampMs(parsed.valid_from) === null) return null;
  if (parseTimestampMs(parsed.valid_until) === null) return null;
  if (typeof parsed.call_digest !== "string" || !LH64.test(parsed.call_digest)) return null;
  if (parsed.artifact_sha256 !== undefined && (typeof parsed.artifact_sha256 !== "string" || !LH64.test(parsed.artifact_sha256))) {
    return null;
  }

  if (!Array.isArray(parsed.key_refs) || parsed.key_refs.length === 0) return null;
  const seenKids = new Set<string>();
  for (const kr of parsed.key_refs) {
    if (!isPlainObject(kr) || !hasExactKeys(kr, ["kid", "epoch"])) return null;
    if (!isNonEmptyString(kr.kid) || !isSafeInteger(kr.epoch)) return null;
    if (seenKids.has(kr.kid)) return null;
    seenKids.add(kr.kid);
  }

  if (!Array.isArray(parsed.tools)) return null;
  const seenTools = new Set<string>();
  for (const t of parsed.tools) {
    if (typeof t !== "string" || seenTools.has(t)) return null;
    seenTools.add(t);
  }

  if (!Array.isArray(parsed.constraints)) return null;
  for (const c of parsed.constraints) if (!validConstraintShape(c)) return null;

  if (!Array.isArray(parsed.limits)) return null;
  const seenLimitIds = new Set<string>();
  for (const l of parsed.limits) {
    if (!validLimitShape(l)) return null;
    if (seenLimitIds.has(l.id)) return null;
    seenLimitIds.add(l.id);
  }

  if (!isPlainObject(parsed.proof) || !hasExactKeys(parsed.proof, ["id"])) return null;
  if (!isNonEmptyString(parsed.proof.id)) return null;

  return parsed as unknown as AuthorizationView;
}

// ---------------------------------------------------------------------------
// Tool contract (draft §7)
// ---------------------------------------------------------------------------

export interface ContractExtractor {
  readonly path: string;
  readonly type: string;
}

export interface ToolContract {
  readonly version: 0;
  readonly contract_id: string;
  readonly tool: string;
  readonly constraint_set: { readonly id: string; readonly version: string };
  readonly allowed_paths: readonly string[];
  readonly extractors: readonly ContractExtractor[];
}

function validateContract(
  parsed: unknown,
  callTool: string,
  config: GateConfig,
  view: AuthorizationView
): ToolContract | null {
  if (!isPlainObject(parsed)) return null;
  if (
    !hasExactKeys(parsed, [
      "version",
      "contract_id",
      "tool",
      "constraint_set",
      "allowed_paths",
      "extractors",
    ])
  ) return null;
  if (parsed.version !== 0) return null;
  if (!isNonEmptyString(parsed.contract_id)) return null;
  if (typeof parsed.tool !== "string" || parsed.tool !== callTool) return null;
  const cs = parsed.constraint_set;
  if (
    !isPlainObject(cs) ||
    !hasExactKeys(cs, ["id", "version"]) ||
    cs.id !== config.constraint_set.id ||
    cs.version !== config.constraint_set.version
  ) return null;
  if (!Array.isArray(parsed.allowed_paths)) return null;
  const allowed = new Set<string>();
  for (const p of parsed.allowed_paths) {
    if (!isArgumentsPath(p) || allowed.has(p) || pathHasForbiddenSegment(p)) return null;
    allowed.add(p);
  }
  if (!Array.isArray(parsed.extractors)) return null;
  const seenExtractors = new Set<string>();
  for (const ex of parsed.extractors) {
    if (!isPlainObject(ex) || !hasExactKeys(ex, ["path", "type"])) return null;
    if (!isArgumentsPath(ex.path) || !allowed.has(ex.path)) return null;
    if (typeof ex.type !== "string") return null;
    if (seenExtractors.has(ex.path)) return null;
    seenExtractors.add(ex.path);
  }
  for (const c of view.constraints) {
    if (!allowed.has(c.path)) return null;
  }
  return parsed as unknown as ToolContract;
}

/** Captures contract_id from parsed contract text when present (receipt null rule). */
function extractContractId(parsed: unknown): string | null {
  if (isPlainObject(parsed) && typeof parsed.contract_id === "string" && parsed.contract_id.length > 0) {
    return parsed.contract_id;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Live-state snapshot (draft §8)
// ---------------------------------------------------------------------------

export interface SnapshotKeyEntry {
  readonly kid: string;
  readonly epoch: number;
  readonly status: "active" | "grace" | "revoked";
  readonly not_before: string;
  readonly not_after: string;
  readonly grace_until?: string;
}

export interface SnapshotVelocityWindow {
  readonly id: string;
  readonly kind: "calls" | "spend";
  readonly committed: number;
  readonly reserved: number;
}

export interface ParsedSnapshot {
  readonly version: 0;
  readonly snapshot_id: string;
  readonly observed_at: string;
  readonly key: { readonly as_of: string; readonly entries: readonly SnapshotKeyEntry[] };
  readonly revocation: { readonly as_of: string; readonly complete: boolean; readonly authorization_status: "valid" | "revoked" };
  readonly breakers: {
    readonly as_of: string;
    readonly complete: boolean;
    readonly entries: readonly { readonly scope: string; readonly target: string; readonly active: boolean; readonly effective_at: string }[];
  };
  readonly replay?: {
    readonly as_of: string;
    readonly complete: boolean;
    readonly proof_id: string;
    readonly status: "unseen" | "seen";
  };
  readonly velocity: { readonly as_of: string; readonly store_id: string; readonly windows: readonly SnapshotVelocityWindow[] };
}

type SnapshotError = "missing" | "invalid" | "stale";

interface SnapshotCheckOutcome {
  readonly snapshot: ParsedSnapshot | null;
  readonly error: SnapshotError | null;
}

const TOP_LEVEL_REQUIRED = ["version", "snapshot_id", "observed_at", "key", "revocation", "breakers", "velocity"];
const TOP_LEVEL_OPTIONAL = ["replay"];

function parseSnapshot(
  raw: unknown,
  view: AuthorizationView,
  config: GateConfig,
  evalMs: number,
  sideEffectTool: boolean
): SnapshotCheckOutcome {
  const fail = (error: SnapshotError): SnapshotCheckOutcome => ({ snapshot: null, error });

  // 5.1: parse and closed schema; version equals 0.
  if (!isPlainObject(raw)) return fail("invalid");
  for (const k of Object.keys(raw)) {
    if (!TOP_LEVEL_REQUIRED.includes(k) && !TOP_LEVEL_OPTIONAL.includes(k)) return fail("invalid");
  }
  if (!Object.prototype.hasOwnProperty.call(raw, "version")) return fail("invalid");
  if (raw.version !== 0) return fail("invalid");

  // 5.2: required top-level components present (missing => live_state_missing).
  for (const k of TOP_LEVEL_REQUIRED) {
    if (!Object.prototype.hasOwnProperty.call(raw, k)) return fail("missing");
  }
  if (!isNonEmptyString(raw.snapshot_id)) return fail("invalid");
  if (parseTimestampMs(raw.observed_at) === null) return fail("invalid");
  const observedMs = parseTimestampMs(raw.observed_at)!;
  if (observedMs > evalMs) return fail("invalid");

  const key = raw.key;
  if (!isPlainObject(key)) return fail("invalid");
  if (!hasExactKeys(key, ["as_of", "entries"])) return fail("invalid");
  if (parseTimestampMs(key.as_of) === null) return fail("invalid");
  if (!Array.isArray(key.entries)) return fail("invalid");
  if (parseTimestampMs(key.as_of)! > observedMs) return fail("invalid");

  const revocation = raw.revocation;
  if (!isPlainObject(revocation)) return fail("invalid");
  if (!hasExactKeys(revocation, ["as_of", "complete", "authorization_status"])) return fail("invalid");
  if (parseTimestampMs(revocation.as_of) === null) return fail("invalid");
  if (parseTimestampMs(revocation.as_of)! > observedMs) return fail("invalid");
  if (typeof revocation.complete !== "boolean") return fail("invalid");
  if (revocation.authorization_status !== "valid" && revocation.authorization_status !== "revoked") return fail("invalid");

  const breakers = raw.breakers;
  if (!isPlainObject(breakers)) return fail("invalid");
  if (!hasExactKeys(breakers, ["as_of", "complete", "entries"])) return fail("invalid");
  if (parseTimestampMs(breakers.as_of) === null) return fail("invalid");
  if (parseTimestampMs(breakers.as_of)! > observedMs) return fail("invalid");
  if (typeof breakers.complete !== "boolean") return fail("invalid");
  if (!Array.isArray(breakers.entries)) return fail("invalid");
  for (const be of breakers.entries) {
    if (!isPlainObject(be) || !hasExactKeys(be, ["scope", "target", "active", "effective_at"])) return fail("invalid");
    if (!["caller", "tool", "audience", "key"].includes(be.scope as string)) return fail("invalid");
    if (!isNonEmptyString(be.target)) return fail("invalid");
    if (typeof be.active !== "boolean") return fail("invalid");
    if (parseTimestampMs(be.effective_at) === null) return fail("invalid");
  }

  const velocity = raw.velocity;
  if (!isPlainObject(velocity)) return fail("invalid");
  if (!hasExactKeys(velocity, ["as_of", "store_id", "windows"])) return fail("invalid");
  if (parseTimestampMs(velocity.as_of) === null) return fail("invalid");
  if (parseTimestampMs(velocity.as_of)! > observedMs) return fail("invalid");
  if (!isNonEmptyString(velocity.store_id)) return fail("invalid");
  if (!Array.isArray(velocity.windows)) return fail("invalid");

  let replay: ParsedSnapshot["replay"];
  if (Object.prototype.hasOwnProperty.call(raw, "replay")) {
    const rr = raw.replay;
    if (!isPlainObject(rr) || !hasExactKeys(rr, ["as_of", "complete", "proof_id", "status"])) return fail("invalid");
    if (parseTimestampMs(rr.as_of) === null) return fail("invalid");
    if (parseTimestampMs(rr.as_of)! > observedMs) return fail("invalid");
    if (typeof rr.complete !== "boolean") return fail("invalid");
    if (!isNonEmptyString(rr.proof_id)) return fail("invalid");
    if (rr.status !== "unseen" && rr.status !== "seen") return fail("invalid");
    if (rr.proof_id !== view.proof.id) return fail("invalid");
    replay = rr as unknown as NonNullable<ParsedSnapshot["replay"]>;
  } else if (sideEffectTool) {
    return fail("missing");
  }

  // Key entry structural validation.
  const seenKids = new Set<string>();
  for (const ke of key.entries) {
    if (!isPlainObject(ke)) return fail("invalid");
    if (!hasExactKeys(ke, ["kid", "epoch", "status", "not_before", "not_after"], ["grace_until"])) return fail("invalid");
    if (!isNonEmptyString(ke.kid) || seenKids.has(ke.kid)) return fail("invalid");
    seenKids.add(ke.kid);
    if (!isSafeInteger(ke.epoch)) return fail("invalid");
    if (ke.status !== "active" && ke.status !== "grace" && ke.status !== "revoked") return fail("invalid");
    if (parseTimestampMs(ke.not_before) === null || parseTimestampMs(ke.not_after) === null) return fail("invalid");
    if (ke.grace_until !== undefined) {
      if (parseTimestampMs(ke.grace_until) === null) return fail("invalid");
      if (ke.status !== "grace") return fail("invalid");
    }
  }

  // Required key entries, limit windows (5.2 missing).
  for (const kr of view.key_refs) {
    if (!key.entries.some((ke) => isPlainObject(ke) && ke.kid === kr.kid)) return fail("missing");
  }
  const viewLimitIds = new Set(view.limits.map((l) => l.id));
  const seenWindowIds = new Set<string>();
  for (const w of velocity.windows) {
    if (!isPlainObject(w) || !hasExactKeys(w, ["id", "kind", "committed", "reserved"])) return fail("invalid");
    if (!isNonEmptyString(w.id) || seenWindowIds.has(w.id)) return fail("invalid");
    seenWindowIds.add(w.id);
    if (w.kind !== "calls" && w.kind !== "spend") return fail("invalid");
    if (!viewLimitIds.has(w.id)) return fail("invalid");
  }
  for (const l of view.limits) {
    if (!seenWindowIds.has(l.id)) return fail("missing");
  }

  // 5.3: semantic validity.
  if (revocation.complete !== true) return fail("invalid");
  if (breakers.complete !== true) return fail("invalid");
  if (replay && replay.complete !== true) return fail("invalid");

  const limitById = new Map(view.limits.map((l) => [l.id, l]));
  for (const w of velocity.windows) {
    if (!isPlainObject(w)) return fail("invalid");
    const lim = limitById.get(w.id as string)!;
    if (w.kind !== lim.kind) return fail("invalid");
    if (w.kind === "calls") {
      if (!isSafeInteger(w.committed) || w.committed < 0) return fail("invalid");
      if (!isSafeInteger(w.reserved) || w.reserved < 0) return fail("invalid");
    } else {
      if (typeof w.committed !== "number" || !Number.isFinite(w.committed) || w.committed < 0) return fail("invalid");
      if (typeof w.reserved !== "number" || !Number.isFinite(w.reserved) || w.reserved < 0) return fail("invalid");
    }
  }

  // 5.4: freshness in component order.
  const stale = (asOf: unknown, maxAge: number): boolean => {
    const ms = parseTimestampMs(asOf);
    if (ms === null) return true;
    if (ms > evalMs) return true;
    return evalMs - ms > maxAge * 1000;
  };
  if (stale(key.as_of, config.max_age.key)) return fail("stale");
  if (stale(revocation.as_of, config.max_age.revocation)) return fail("stale");
  if (stale(breakers.as_of, config.max_age.breakers)) return fail("stale");
  if (replay && stale(replay.as_of, config.max_age.replay)) return fail("stale");
  if (stale(velocity.as_of, config.max_age.velocity)) return fail("stale");

  return { snapshot: raw as unknown as ParsedSnapshot, error: null };
}

// ---------------------------------------------------------------------------
// Store interfaces (draft §10, §11)
// ---------------------------------------------------------------------------

export interface ReserveLimitInput {
  readonly id: string;
  readonly kind: "calls" | "spend";
  readonly limit: number;
  readonly requested_amount: number;
  readonly window_seconds: number;
  readonly committed: number;
  readonly reserved: number;
}

export interface ReserveRequest {
  readonly evaluation_time: string;
  readonly reservation_ttl: number;
  readonly create_reservation: boolean;
  readonly limits: readonly ReserveLimitInput[];
}

export type CreationConfirmation = "none" | "confirmed" | "unknown";

export type ReserveOutcome =
  | { readonly outcome: "available"; readonly reservation_id?: string }
  | { readonly outcome: "exhausted"; readonly limit_ids: readonly string[] }
  | {
      readonly outcome: "failure";
      readonly reservation_id?: string | null;
      readonly creation: CreationConfirmation;
    }
  | {
      readonly outcome: "unknown";
      readonly reservation_id?: string | null;
      readonly creation: CreationConfirmation;
    };

export type ProofMarkOutcome =
  | { readonly outcome: "marked" }
  | { readonly outcome: "already_consumed" }
  | { readonly outcome: "failure" }
  | { readonly outcome: "unknown" };

export interface ReleaseOutcome {
  readonly confirmed: boolean;
}

export interface ToolGateStore {
  /** Atomically checks all limits and, when create_reservation, reserves all. */
  checkAndReserve(request: ReserveRequest): ReserveOutcome;
  releaseReservation(reservationId: string, at: string): ReleaseOutcome;
  commitReservation(reservationId: string, at: string): void;
  markProof(proofId: string, at: string): ProofMarkOutcome;
}

/**
 * Async counterpart of `ToolGateStore` for distributed backends (Redis,
 * PostgreSQL, or any implementation of this interface).
 */
export interface AsyncToolGateStore {
  checkAndReserve(request: ReserveRequest): Promise<ReserveOutcome>;
  releaseReservation(reservationId: string, at: string): Promise<ReleaseOutcome>;
  commitReservation(reservationId: string, at: string): Promise<void>;
  markProof(proofId: string, at: string): Promise<ProofMarkOutcome>;
}

export type GateToolGateStore = ToolGateStore | AsyncToolGateStore;

export interface InMemoryStoreOptions {
  /** Initial window usage keyed by window id. */
  readonly windows?: Record<string, { committed: number; reserved: number }>;
  /** Initial proof statuses. */
  readonly proofs?: Record<string, "unseen" | "seen">;
}

/** Zero-dependency reference store used by KATs and local tests. */
export class InMemoryToolGateStore implements ToolGateStore {
  private readonly windows = new Map<string, { committed: number; reserved: number }>();
  private readonly proofs = new Map<string, "unseen" | "seen">();
  private readonly reservations = new Map<string, ReserveLimitInput[]>();
  private seq = 0;

  constructor(options: InMemoryStoreOptions = {}) {
    for (const [id, w] of Object.entries(options.windows ?? {})) {
      this.windows.set(id, { committed: w.committed, reserved: w.reserved });
    }
    for (const [id, s] of Object.entries(options.proofs ?? {})) {
      this.proofs.set(id, s);
    }
  }

  checkAndReserve(request: ReserveRequest): ReserveOutcome {
    const exhausted: string[] = [];
    for (const l of request.limits) {
      const current = this.windows.get(l.id) ?? { committed: l.committed, reserved: l.reserved };
      const usage = current.committed + current.reserved;
      if (usage + l.requested_amount > l.limit) {
        exhausted.push(l.id);
      }
    }
    if (exhausted.length > 0) {
      return { outcome: "exhausted", limit_ids: exhausted };
    }
    if (!request.create_reservation) {
      return { outcome: "available" };
    }
    const reservationId = `res-${++this.seq}`;
    const stored: ReserveLimitInput[] = [];
    for (const l of request.limits) {
      const current = this.windows.get(l.id) ?? { committed: l.committed, reserved: l.reserved };
      this.windows.set(l.id, { committed: current.committed, reserved: current.reserved + l.requested_amount });
      stored.push(l);
    }
    this.reservations.set(reservationId, stored);
    return { outcome: "available", reservation_id: reservationId };
  }

  releaseReservation(reservationId: string, _at: string): ReleaseOutcome {
    const limits = this.reservations.get(reservationId);
    if (!limits) return { confirmed: false };
    for (const l of limits) {
      const current = this.windows.get(l.id);
      if (current) {
        current.reserved = Math.max(0, current.reserved - l.requested_amount);
      }
    }
    this.reservations.delete(reservationId);
    return { confirmed: true };
  }

  commitReservation(reservationId: string, _at: string): void {
    const limits = this.reservations.get(reservationId);
    if (!limits) return;
    for (const l of limits) {
      const current = this.windows.get(l.id);
      if (current) {
        current.reserved = Math.max(0, current.reserved - l.requested_amount);
        current.committed += l.requested_amount;
      }
    }
    this.reservations.delete(reservationId);
  }

  markProof(proofId: string, _at: string): ProofMarkOutcome {
    if (this.proofs.get(proofId) === "seen") {
      return { outcome: "already_consumed" };
    }
    this.proofs.set(proofId, "seen");
    return { outcome: "marked" };
  }
}

// ---------------------------------------------------------------------------
// Call validation and digest (draft §5)
// ---------------------------------------------------------------------------

export interface ParsedCall {
  readonly tool: string;
  readonly caller: string;
  readonly audience: string;
  readonly arguments: Record<string, unknown>;
}

function validateCall(parsed: unknown): ParsedCall | null {
  if (!isPlainObject(parsed)) return null;
  if (!hasExactKeys(parsed, ["tool", "caller", "audience", "arguments"])) return null;
  if (typeof parsed.tool !== "string") return null;
  if (typeof parsed.caller !== "string") return null;
  if (typeof parsed.audience !== "string") return null;
  if (!isPlainObject(parsed.arguments)) return null;
  return parsed as unknown as ParsedCall;
}

// Step 9 helpers
function isPlainObjectValue(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
function enumerateLeafPaths(obj: Record<string, unknown>, prefix: string): string[] {
  const out: string[] = [];
  for (const key of Object.keys(obj)) {
    const path = `${prefix}.${key}`;
    const value = obj[key];
    if (isPlainObjectValue(value)) out.push(...enumerateLeafPaths(value, path));
    else out.push(path);
  }
  return out;
}
type ExtractionResult =
  | { readonly kind: "value"; readonly value: unknown }
  | { readonly kind: "missing" }
  | { readonly kind: "type_mismatch" };
function resolveArgument(
  argsObj: Record<string, unknown>,
  path: string
): ExtractionResult {
  const segs = path.split(".");
  if (segs[0] !== "arguments") return { kind: "type_mismatch" };
  let cur: unknown = argsObj;
  for (let i = 1; i < segs.length; i++) {
    const seg = segs[i]!;
    if (FORBIDDEN_SEGMENTS.has(seg)) return { kind: "type_mismatch" };
    if (Array.isArray(cur)) return { kind: "type_mismatch" };
    if (!isPlainObjectValue(cur)) return { kind: "missing" };
    if (!Object.prototype.hasOwnProperty.call(cur, seg)) return { kind: "missing" };
    cur = cur[seg];
  }
  if (cur === null || cur === undefined) return { kind: "missing" };
  if (typeof cur === "string" && cur.trim().length === 0) return { kind: "missing" };
  return { kind: "value", value: cur };
}
const EXTRACTOR_TYPES = new Set(["string", "number", "boolean"]);
function valueMatchesExtractorType(v: unknown, type: string): boolean {
  if (type === "string") return typeof v === "string";
  if (type === "number") return typeof v === "number" && Number.isFinite(v);
  if (type === "boolean") return typeof v === "boolean";
  return false;
}
function jsonTypeOf(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  const t = typeof v;
  return t;
}
function canonicalStringEq(a: unknown, b: unknown): boolean {
  if (jsonTypeOf(a) !== jsonTypeOf(b)) return false;
  try {
    return canonicalize(a) === canonicalize(b);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Evaluation API
// ---------------------------------------------------------------------------

export type GateDispatchStatus = "confirmed" | "pre_dispatch_failure" | "unknown" | "expired";
export interface GateDispatchOutcome { readonly status: GateDispatchStatus; }

export interface ToolGateInput {
  /** Call exact JSON text or bytes. */
  readonly call: string | Uint8Array;
  /** Provider view exact text/bytes. Caller views are never accepted. */
  readonly view?: string | Uint8Array | null;
  readonly callerView?: string | Uint8Array | null;
  /** Selected contract text for the call tool, or a map by exact tool. */
  readonly contract?: string | Uint8Array | null;
  readonly contracts?: ReadonlyMap<string, string | Uint8Array> | Record<string, string | Uint8Array>;
  /** Provider snapshot exact text/bytes. Caller snapshots are ignored. */
  readonly snapshot?: string | Uint8Array | null;
  readonly callerSnapshot?: string | Uint8Array | null;
  readonly config: GateConfig | string | Uint8Array;
  readonly evaluationTime: string;
  readonly disposition: GateDisposition;
  readonly store: ToolGateStore;
  /** Optional dispatch behavior; default is confirmed dispatch. */
  readonly dispatch?: () => GateDispatchOutcome;
}

export interface ToolGateAsyncInput extends Omit<ToolGateInput, "store"> {
  readonly store: GateToolGateStore;
}

export class GateInputError extends Error {}

type ToolGateStoreOp =
  | { readonly kind: "release"; readonly reservationId: string; readonly at: string }
  | { readonly kind: "reserve"; readonly request: ReserveRequest }
  | { readonly kind: "proof"; readonly proofId: string; readonly at: string }
  | { readonly kind: "commit"; readonly reservationId: string; readonly at: string };

function buildChecks(failedStep: number | null, reason: string | null): GateReasonStep[] {
  return Array.from({ length: 11 }, (_, i) => {
    const step = i + 1;
    if (failedStep === null || step < failedStep) {
      return { step, result: "pass" as GateCheckResult, reason_code: null };
    }
    if (step === failedStep) {
      return { step, result: "fail" as GateCheckResult, reason_code: reason };
    }
    return { step, result: "not_run" as GateCheckResult, reason_code: null };
  });
}

/**
 * Core decision flow as a generator so the exact same check order and receipt
 * logic drives both synchronous in-memory stores (`evaluateToolGate`) and
 * asynchronous distributed stores (`evaluateToolGateAsync`).
 */
function* evaluateToolGateFlow(
  input: Omit<ToolGateInput, "store">
): Generator<ToolGateStoreOp, GateDecisionResult, unknown> {
  const config =
    typeof input.config === "string" || input.config instanceof Uint8Array
      ? parseGateConfig(input.config)
      : input.config;
  if (config.constraint_set.id !== "cxp-gate-1" || config.constraint_set.version !== "1") {
    throw new GateConfigError("invalid constraint_set");
  }
  const evalMs = parseTimestampMs(input.evaluationTime);
  if (evalMs === null) throw new GateInputError("invalid evaluation_time");
  if (input.disposition !== "enforce" && input.disposition !== "audit_only") {
    throw new GateInputError("invalid disposition");
  }
  const disposition = input.disposition;
  const enforce = disposition === "enforce";
  let parsedCall: ParsedCall | null = null;
  let callDigest: string | null = null;
  let view: AuthorizationView | null = null;
  let viewSha: string | null = null;
  let contractId: string | null = null;
  let stateValue: unknown | null = null;
  let snapshot: ParsedSnapshot | null = null;
  let contract: ToolContract | null = null;
  let createdReservationId: string | null = null;
  let reservationFinal: "committed" | "released" | null = null;
  let allowDispatch = true;
  const finish = (
    failedStep: number | null,
    reason: string,
    options: { readonly dispatch?: boolean } = {}
  ): GateDecisionResult => {
    const decision: GateDecision = reason === "allowed" ? "allow" : "deny";
    const action_taken = enforce && decision === "deny" ? "blocked" : "forwarded";
    const call_binding: GateCallBinding =
      parsedCall === null
        ? { tool: null, caller: null, audience: null, call_digest: null }
        : {
            tool: parsedCall.tool,
            caller: parsedCall.caller,
            audience: parsedCall.audience,
            call_digest: callDigest,
          };
    const reservation =
      createdReservationId === null
        ? null
        : { id: createdReservationId, state: reservationFinal ?? "committed" };
    const receipt: GateReceipt = {
      version: 0,
      receipt_id: `rec-${randomBytes(12).toString("hex")}`,
      evaluation_time: input.evaluationTime,
      disposition,
      decision,
      reason_code: reason,
      action_taken,
      call_binding,
      view_sha256: viewSha,
      contract_id: contractId,
      state: stateValue,
      checks: buildChecks(failedStep, failedStep === null ? null : reason),
      reservation,
    };
    const dispatch =
      options.dispatch ?? (disposition === "audit_only" ? true : decision === "allow" && allowDispatch);
    return { decision, reason_code: reason, action_taken, receipt, dispatch };
  };

  // Step 1: parse call bytes and compute digest.
  try {
    const rawCall = parseStrictJson(input.call);
    parsedCall = validateCall(rawCall);
  } catch {
    parsedCall = null;
  }
  if (parsedCall === null) return finish(1, "call_malformed");
  callDigest = canonicalDigest(parsedCall);

  // Step 2: validate provider view and compute digest.
  if (input.view === undefined || input.view === null) {
    return finish(2, "authorization_view_invalid");
  }
  try {
    const rawView = parseStrictJson(input.view);
    view = validateView(rawView);
    if (view !== null) viewSha = canonicalDigest(rawView);
  } catch {
    view = null;
  }
  if (view === null || viewSha === null) return finish(2, "authorization_view_invalid");

  // Step 3: bind view to call.
  if (!config.trusted_issuers.includes(view.issuer)) {
    return finish(3, "authorization_issuer_untrusted");
  }
  if (view.caller !== parsedCall.caller) return finish(3, "authorization_caller_mismatch");
  if (view.audience !== parsedCall.audience) return finish(3, "authorization_audience_mismatch");
  const validFromMs = parseTimestampMs(view.valid_from)!;
  const validUntilMs = parseTimestampMs(view.valid_until)!;
  if (evalMs < validFromMs) return finish(3, "authorization_not_yet_valid");
  if (evalMs >= validUntilMs) return finish(3, "authorization_expired");
  if (!view.tools.includes(parsedCall.tool)) return finish(3, "tool_not_allowed");
  if (view.call_digest !== callDigest) return finish(3, "call_binding_mismatch");

  // Step 4: select and validate contract.
  let contractRaw: string | Uint8Array | null | undefined;
  if (input.contracts !== undefined) {
    if (input.contracts instanceof Map) {
      contractRaw = input.contracts.get(parsedCall.tool);
    } else {
      const rec = input.contracts as Record<string, string | Uint8Array>;
      contractRaw = Object.prototype.hasOwnProperty.call(rec, parsedCall.tool)
        ? rec[parsedCall.tool]
        : undefined;
    }
  } else {
    contractRaw = input.contract;
  }
  if (contractRaw === undefined || contractRaw === null) {
    return finish(4, "unregistered_tool_contract");
  }
  if (
    (typeof contractRaw === "string" ? contractRaw.length === 0 : contractRaw.length === 0)
  ) {
    return finish(4, "unregistered_tool_contract");
  }
  let contractParsed: unknown;
  try {
    contractParsed = parseStrictJson(contractRaw);
  } catch {
    return finish(4, "contract_invalid");
  }
  contractId = extractContractId(contractParsed);
  contract = validateContract(contractParsed, parsedCall.tool, config, view);
  if (contract === null) return finish(4, "contract_invalid");

  // Step 5: load and validate provider snapshot (caller snapshot ignored).
  const sideEffectTool = config.side_effect_tools.includes(parsedCall.tool);
  if (input.snapshot === undefined || input.snapshot === null) {
    return finish(5, "live_state_missing");
  }
  let rawSnapshot: unknown;
  try {
    rawSnapshot = parseStrictJson(input.snapshot);
  } catch {
    return finish(5, "live_state_invalid");
  }
  stateValue = rawSnapshot;
  const snapOutcome = parseSnapshot(rawSnapshot, view, config, evalMs, sideEffectTool);
  if (snapOutcome.error !== null || snapOutcome.snapshot === null) {
    const why =
      snapOutcome.error === "missing"
        ? "live_state_missing"
        : snapOutcome.error === "stale"
          ? "live_state_stale"
          : "live_state_invalid";
    return finish(5, why);
  }
  snapshot = snapOutcome.snapshot;

  // Step 6: keys and revocation.
  for (const kr of view.key_refs) {
    const ke = snapshot.key.entries.find((e) => e.kid === kr.kid)!;
    if (ke.epoch !== kr.epoch) return finish(6, "key_epoch_mismatch");
    if (ke.status === "revoked") return finish(6, "key_revoked");
    const nb = parseTimestampMs(ke.not_before)!;
    const na = parseTimestampMs(ke.not_after)!;
    if (!(nb <= evalMs && evalMs < na)) return finish(6, "key_not_valid");
    if (ke.status === "grace") {
      if (ke.grace_until === undefined) return finish(6, "key_not_valid");
      const gu = parseTimestampMs(ke.grace_until)!;
      if (!(evalMs < gu)) return finish(6, "key_not_valid");
    }
  }
  if (snapshot.revocation.authorization_status === "revoked") {
    return finish(6, "authorization_revoked");
  }

  // Step 7: circuit breakers.
  for (const be of snapshot.breakers.entries) {
    const applies =
      (be.scope === "caller" && be.target === parsedCall.caller) ||
      (be.scope === "tool" && be.target === parsedCall.tool) ||
      (be.scope === "audience" && be.target === parsedCall.audience) ||
      (be.scope === "key" && view.key_refs.some((kr) => kr.kid === be.target));
    if (applies && be.active && parseTimestampMs(be.effective_at)! <= evalMs) {
      return finish(7, "circuit_breaker_active");
    }
  }

  // Step 8: replay state.
  if (sideEffectTool) {
    if (snapshot.replay && snapshot.replay.status === "seen") {
      return finish(8, "proof_replayed");
    }
  }

  // Step 9.1: surface enumeration.
  const allowedSet = new Set(contract.allowed_paths);
  for (const leaf of enumerateLeafPaths(parsedCall.arguments, "arguments")) {
    if (!allowedSet.has(leaf)) return finish(9, "unexpected_argument");
  }

  // Step 9.2: extractor recognition.
  const extractorByPath = new Map(contract.extractors.map((e) => [e.path, e]));
  for (const ex of contract.extractors) {
    if (!EXTRACTOR_TYPES.has(ex.type)) return finish(9, "unknown_extractor");
  }
  for (const lim of view.limits) {
    if (lim.kind !== "spend") continue;
    if (!extractorByPath.has(lim.extractor)) return finish(9, "unknown_extractor");
    if (!extractorByPath.has(lim.unit_extractor)) return finish(9, "unknown_extractor");
  }
  for (const c of view.constraints) {
    if (!extractorByPath.has(c.path)) return finish(9, "unknown_extractor");
  }

  // Step 9.3: extraction.
  const extractedValues = new Map<string, unknown>();
  for (const ex of contract.extractors) {
    const r = resolveArgument(parsedCall.arguments, ex.path);
    if (r.kind === "missing") return finish(9, "missing_required_argument");
    if (r.kind === "type_mismatch") return finish(9, "argument_type_mismatch");
    if (!valueMatchesExtractorType(r.value, ex.type)) return finish(9, "argument_type_mismatch");
    extractedValues.set(ex.path, r.value);
  }

  // Step 9.4: constraint typing and spend extractor types.
  for (const c of view.constraints) {
    if (c.constraint_type !== "exact" && c.constraint_type !== "range") {
      return finish(9, "unknown_constraint_type");
    }
    if (c.constraint_type === "range") {
      if (extractorByPath.get(c.path)!.type !== "number") {
        return finish(9, "argument_type_mismatch");
      }
    }
  }
  for (const lim of view.limits) {
    if (lim.kind !== "spend") continue;
    if (extractorByPath.get(lim.extractor)!.type !== "number") {
      return finish(9, "argument_type_mismatch");
    }
    if (extractorByPath.get(lim.unit_extractor)!.type !== "string") {
      return finish(9, "argument_type_mismatch");
    }
  }

  // Step 9.5: spend units.
  for (const lim of view.limits) {
    if (lim.kind !== "spend") continue;
    const unit = extractedValues.get(lim.unit_extractor);
    if (unit !== lim.unit) return finish(9, "spend_unit_mismatch");
  }

  // Step 9.6: predicates and non-negative spend amount.
  for (const c of view.constraints) {
    const v = extractedValues.get(c.path);
    if (c.constraint_type === "exact") {
      if (!canonicalStringEq(v, c.value)) return finish(9, "argument_constraint_failed");
    } else {
      if (typeof v !== "number" || !(c.min! <= v && v <= c.max!)) {
        return finish(9, "argument_constraint_failed");
      }
    }
  }
  for (const lim of view.limits) {
    if (lim.kind !== "spend") continue;
    const amt = extractedValues.get(lim.extractor);
    if (typeof amt !== "number" || amt < 0) return finish(9, "argument_constraint_failed");
  }

  // Step 10: velocity check and reserve.
  const releaseConfirmed = function* (
    id: string
  ): Generator<ToolGateStoreOp, "released" | "committed", unknown> {
    try {
      const r = (yield {
        kind: "release",
        reservationId: id,
        at: input.evaluationTime,
      }) as ReleaseOutcome;
      return r.confirmed === true ? "released" : "committed";
    } catch {
      return "committed";
    }
  };
  const windowById = new Map(snapshot.velocity.windows.map((w) => [w.id, w]));
  const reserveLimits: ReserveLimitInput[] = [];
  for (const lim of view.limits) {
    const w = windowById.get(lim.id)!;
    const requested = lim.kind === "calls" ? 1 : (extractedValues.get(lim.extractor) as number);
    if (w.committed + w.reserved + requested > lim.limit) {
      return finish(10, lim.kind === "calls" ? "call_rate_exceeded" : "spend_limit_exceeded");
    }
    reserveLimits.push({
      id: lim.id,
      kind: lim.kind,
      limit: lim.limit,
      requested_amount: requested,
      window_seconds: lim.window_seconds,
      committed: w.committed,
      reserved: w.reserved,
    });
  }

  if (reserveLimits.length > 0) {
    let outcome: ReserveOutcome;
    try {
      outcome = (yield {
        kind: "reserve",
        request: {
          evaluation_time: input.evaluationTime,
          reservation_ttl: config.reservation_ttl,
          create_reservation: enforce,
          limits: reserveLimits,
        },
      }) as ReserveOutcome;
    } catch {
      outcome = { outcome: "unknown", creation: "unknown" };
    }
    if (outcome.outcome === "exhausted") {
      const exhaustedSet = new Set(outcome.limit_ids);
      const first = reserveLimits.find((l) => exhaustedSet.has(l.id)) ?? reserveLimits[0]!;
      return finish(
        10,
        first.kind === "calls" ? "call_rate_exceeded" : "spend_limit_exceeded"
      );
    }
    if (outcome.outcome === "failure" || outcome.outcome === "unknown") {
      if (enforce) {
        const rid = outcome.reservation_id;
        if (outcome.creation === "none") {
          // Confirmed no reservation created: receipt stays null.
        } else if (outcome.creation === "confirmed" && typeof rid === "string" && rid.length > 0) {
          createdReservationId = rid;
          reservationFinal = yield* releaseConfirmed(rid);
        } else {
          createdReservationId =
            typeof rid === "string" && rid.length > 0
              ? rid
              : `res-unconfirmed-${randomBytes(8).toString("hex")}`;
          reservationFinal = "committed";
        }
      }
      return finish(10, "velocity_reservation_failed");
    }
    if (outcome.outcome === "available") {
      if (enforce) {
        if (typeof outcome.reservation_id === "string" && outcome.reservation_id.length > 0) {
          createdReservationId = outcome.reservation_id;
        } else {
          createdReservationId = `res-unconfirmed-${randomBytes(8).toString("hex")}`;
          reservationFinal = "committed";
          return finish(10, "velocity_reservation_failed");
        }
      }
    }
  }

  // Step 11: mark proof, decide, commit or release.
  if (enforce && sideEffectTool) {
    let markOutcome: ProofMarkOutcome;
    try {
      markOutcome = (yield {
        kind: "proof",
        proofId: view.proof.id,
        at: input.evaluationTime,
      }) as ProofMarkOutcome;
    } catch {
      markOutcome = { outcome: "unknown" };
    }
    if (markOutcome.outcome === "already_consumed") {
      if (createdReservationId) reservationFinal = yield* releaseConfirmed(createdReservationId);
      return finish(11, "proof_replayed");
    }
    if (markOutcome.outcome === "failure" || markOutcome.outcome === "unknown") {
      if (createdReservationId) reservationFinal = yield* releaseConfirmed(createdReservationId);
      return finish(11, "replay_consume_failed");
    }
  }
  if (enforce) {
    let disp: GateDispatchOutcome = { status: "confirmed" };
    if (input.dispatch) {
      try {
        disp = input.dispatch();
      } catch {
        disp = { status: "unknown" };
      }
    }
    if (disp.status === "pre_dispatch_failure") {
      if (createdReservationId) reservationFinal = yield* releaseConfirmed(createdReservationId);
      return finish(null, "allowed", { dispatch: false });
    }
    if (disp.status === "confirmed") {
      if (createdReservationId) {
        reservationFinal = "committed";
        try {
          yield { kind: "commit", reservationId: createdReservationId, at: input.evaluationTime };
        } catch {
          // Reservation remains committed in the receipt.
        }
      }
      return finish(null, "allowed", { dispatch: true });
    }
    if (createdReservationId) reservationFinal = "committed";
    return finish(null, "allowed", { dispatch: disp.status === "unknown" });
  }
  return finish(null, "allowed", { dispatch: true });
}

/**
 * Evaluates one exact agent tool call against a synchronous `ToolGateStore`,
 * following the CXP gate-00 decision procedure in fixed step order.
 */
export function evaluateToolGate(input: ToolGateInput): GateDecisionResult {
  const store = input.store;
  const flow = evaluateToolGateFlow(input);
  let step = flow.next();
  while (step.done !== true) {
    const op = step.value;
    let result: unknown;
    try {
      switch (op.kind) {
        case "release":
          result = store.releaseReservation(op.reservationId, op.at);
          break;
        case "reserve":
          result = store.checkAndReserve(op.request);
          break;
        case "proof":
          result = store.markProof(op.proofId, op.at);
          break;
        case "commit":
          result = store.commitReservation(op.reservationId, op.at);
          break;
      }
      step = flow.next(result);
    } catch (err) {
      step = flow.throw(err);
    }
  }
  return step.value;
}

/**
 * Async counterpart of `evaluateToolGate` for distributed reservation and
 * proof-mark stores (Redis, PostgreSQL, or any `AsyncToolGateStore`).
 * Synchronous stores are also accepted.
 */
export async function evaluateToolGateAsync(input: ToolGateAsyncInput): Promise<GateDecisionResult> {
  const store = input.store;
  const flow = evaluateToolGateFlow(input);
  let step = flow.next();
  while (step.done !== true) {
    const op = step.value;
    let result: unknown;
    try {
      switch (op.kind) {
        case "release":
          result = await store.releaseReservation(op.reservationId, op.at);
          break;
        case "reserve":
          result = await store.checkAndReserve(op.request);
          break;
        case "proof":
          result = await store.markProof(op.proofId, op.at);
          break;
        case "commit":
          result = await store.commitReservation(op.reservationId, op.at);
          break;
      }
      step = flow.next(result);
    } catch (err) {
      step = flow.throw(err);
    }
  }
  return step.value;
}
