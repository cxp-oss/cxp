/**
 * Stripe payments execution-sink enforcement.
 *
 * No `stripe` package import is required. CXP wraps a fetch-like
 * `(input, init)` implementation and derives a deterministic
 * `stripe.<resource>.<action>` operation from the REST path, method and body
 * before the request leaves the process. Denied calls throw
 * `CxpAdapterDeniedError` and never reach Stripe.
 */
import { canonicalizeJson, canonicalizeToBytes } from "../../canonicalize/src/index.ts";
import type {
  ExecutionMandate,
  GateEvaluationResult,
  ToolPolicyContract,
} from "../../gate/src/index.ts";
import { lookupToolPolicyContract } from "../../gate/src/index.ts";
import {
  assertKnownAdapterOptions,
  buildMcpToolCallPayload,
  createAdapterGate,
  CxpAdapterDeniedError,
  isDenied,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";

export const CXP_STRIPE_CALL_RPC_ID = "cxp_stripe_call";
export const DEFAULT_STRIPE_TOOL_PREFIX = "stripe";

export interface StripeRequestLike {
  readonly url?: string;
  readonly path?: string;
  readonly method?: string;
  readonly body?: unknown;
  readonly headers?: unknown;
  readonly [key: string]: unknown;
}

export interface StripeInitLike {
  readonly method?: string;
  readonly body?: unknown;
  readonly headers?: unknown;
  readonly [key: string]: unknown;
}

export interface StripeOperation {
  readonly resource: string;
  readonly action: string;
  readonly id: string;
  readonly body: Record<string, unknown>;
}

export interface StripePayloadOptions {
  readonly toolNamePrefix?: string;
  readonly env?: string;
}

export const FINANCIAL_STRIPE_RESOURCES: ReadonlySet<string> = new Set([
  "charges",
  "payment_intents",
  "refunds",
  "payouts",
  "transfers",
  "invoices",
  "subscriptions",
]);

export const FINANCIAL_STRIPE_ACTIONS: ReadonlySet<string> = new Set([
  "create",
  "update",
  "capture",
  "confirm",
]);

export function stripeToolName(
  operation: Pick<StripeOperation, "resource" | "action">,
  prefix: string = DEFAULT_STRIPE_TOOL_PREFIX
): string {
  return `${prefix}.${operation.resource}.${operation.action}`;
}

export function isFinancialStripeOperation(operation: Pick<StripeOperation, "resource" | "action">): boolean {
  return (
    FINANCIAL_STRIPE_RESOURCES.has(operation.resource) &&
    FINANCIAL_STRIPE_ACTIONS.has(operation.action)
  );
}

export function buildStripeMonetaryPolicy(
  tool: string,
  allowedCurrencies: readonly string[] = ["USD"]
): ToolPolicyContract {
  return {
    tool,
    monetary: {
      path: "amount_cents",
      scale: 0.01,
      currencyPath: "currency",
      allowedCurrencies: [...allowedCurrencies],
    },
  };
}

const NUMERIC_FIELDS = new Set(["amount", "amount_cents", "unit_amount", "unit_amount_decimal"]);

function coerceNumeric(key: string, value: unknown): unknown {
  if (
    typeof value === "string" &&
    (NUMERIC_FIELDS.has(key) || key.endsWith("_amount")) &&
    /^-?\d+$/.test(value.trim())
  ) {
    return Number(value);
  }
  return value;
}

function normalizeBody(record: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    out[key] = coerceNumeric(key, value);
  }
  return out;
}

export class StripeBodyError extends Error {
  readonly reason = "invalid_stripe_body";
  constructor(detail: string) {
    super(`invalid_stripe_body: ${detail}`);
    this.name = "StripeBodyError";
  }
}

function failStripeBody(detail: string): never {
  throw new StripeBodyError(detail);
}

function validateStripeBodyValue(value: unknown): void {
  try {
    canonicalizeToBytes(value);
  } catch (err) {
    failStripeBody(err instanceof Error ? err.message : "invalid body");
  }
}

function normalizeStrictBody(record: Record<string, unknown>): Record<string, unknown> {
  validateStripeBodyValue(record);
  const normalized = normalizeBody(record);
  validateStripeBodyValue(normalized);
  return normalized;
}

function parseFormBody(body: string): Record<string, unknown> {
  if (typeof URLSearchParams === "undefined") {
    failStripeBody("form parser unavailable");
  }
  const params = new URLSearchParams(body);
  const out: Record<string, unknown> = {};
  const seen = new Set<string>();
  for (const [key, value] of params.entries()) {
    if (seen.has(key)) failStripeBody(`duplicate form key: ${key}`);
    seen.add(key);
    out[key] = value;
  }
  return normalizeStrictBody(out);
}

/** Parses a Stripe request body (strict JSON, form-encoded, object, or URLSearchParams). */
export function parseStripeBody(body: unknown): Record<string, unknown> {
  if (body === undefined || body === null) return {};
  if (body instanceof Uint8Array) {
    let decoded: string;
    try {
      decoded = new TextDecoder("utf-8", { fatal: true }).decode(body);
    } catch {
      failStripeBody("invalid UTF-8");
    }
    return parseStripeBody(decoded);
  }
  if (typeof body === "string") {
    const trimmed = body.trim();
    if (trimmed.length === 0) return {};
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      let parsed: unknown;
      try {
        canonicalizeJson(trimmed);
        parsed = JSON.parse(trimmed);
      } catch (err) {
        failStripeBody(err instanceof Error ? err.message : "malformed JSON");
      }
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        failStripeBody("JSON body must be an object");
      }
      return normalizeStrictBody(parsed as Record<string, unknown>);
    }
    return parseFormBody(body);
  }
  if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
    const out: Record<string, unknown> = {};
    const seen = new Set<string>();
    for (const [key, value] of body.entries()) {
      if (seen.has(key)) failStripeBody(`duplicate form key: ${key}`);
      seen.add(key);
      out[key] = value;
    }
    return normalizeStrictBody(out);
  }
  if (typeof body === "object" && !Array.isArray(body)) {
    return normalizeStrictBody(body as Record<string, unknown>);
  }
  failStripeBody("unsupported body type");
}

const SEGMENT_RE = /^[A-Za-z0-9_]+$/;

/** Parses a Stripe REST path + HTTP method into a canonical operation. */
export function parseStripeRequest(input: StripeRequestLike): StripeOperation | undefined {
  const raw = input.path ?? input.url;
  if (typeof raw !== "string" || raw.length === 0) return undefined;
  let path = raw;
  if (/^https?:\/\//i.test(path)) {
    try {
      path = new URL(path).pathname;
    } catch {
      return undefined;
    }
  }
  const hashIndex = path.indexOf("#");
  if (hashIndex >= 0) path = path.slice(0, hashIndex);
  const queryIndex = path.indexOf("?");
  if (queryIndex >= 0) path = path.slice(0, queryIndex);
  const segments = path.split("/").filter((segment) => segment.length > 0);
  if (segments.length < 2 || !/^v[12]$/.test(segments[0]!)) return undefined;
  const rest = segments.slice(1);
  const resource = rest[0]!;
  if (!SEGMENT_RE.test(resource)) return undefined;
  const id = rest[1] ?? "";
  if (id.length > 0 && !SEGMENT_RE.test(id)) return undefined;
  if (rest.length > 3) return undefined;
  if (rest.length === 3 && !SEGMENT_RE.test(rest[2]!)) return undefined;

  const method = (input.method ?? "GET").toUpperCase();
  let action: string;
  if (method === "GET" || method === "HEAD") {
    if (rest.length === 1) action = "list";
    else if (rest.length === 2) action = "get";
    else action = rest[2]!;
  } else if (method === "POST") {
    if (rest.length === 1) action = "create";
    else if (rest.length === 2) action = "update";
    else action = rest[2]!;
  } else if (method === "DELETE") {
    action = "delete";
  } else if (method === "PUT" || method === "PATCH") {
    action = "update";
  } else {
    return undefined;
  }

  return { resource, action, id, body: parseStripeBody(input.body) };
}

/** Builds a deterministic MCP tool-call payload for a Stripe operation. */
export function buildStripePayload(
  operation: StripeOperation,
  options: StripePayloadOptions = {}
): Record<string, unknown> {
  const tool = stripeToolName(operation, options.toolNamePrefix);
  const args: Record<string, unknown> = {
    ...operation.body,
    resource: operation.resource,
    action: operation.action,
    env: options.env ?? "default",
  };
  if (operation.id.length > 0) args.id = operation.id;
  if (
    typeof args.amount_cents !== "number" &&
    typeof args.amount === "number" &&
    Number.isFinite(args.amount)
  ) {
    args.amount_cents = args.amount;
  }
  return buildMcpToolCallPayload(tool, args, { rpcId: CXP_STRIPE_CALL_RPC_ID });
}

export interface StripeAdapterOptions extends AdapterGateOptions, StripePayloadOptions {
  /** Allowed ISO-4217 currencies for auto-attached monetary contracts. Default: ["USD"]. */
  readonly allowedCurrencies?: readonly string[];
  /** Attach a monetary contract to financial writes. Default: true. */
  readonly monetary?: boolean;
  /** Resolve a detached mandate for this call. */
  readonly resolveMandate?: (
    request: StripeRequestLike,
    operation: StripeOperation
  ) => ExecutionMandate | undefined | Promise<ExecutionMandate | undefined>;
}

interface StripeRuntime {
  readonly gate: AdapterGateContext;
  readonly payloadOptions: StripePayloadOptions;
  readonly resolveMandate?: StripeAdapterOptions["resolveMandate"];
  readonly policies?: Record<string, ToolPolicyContract>;
  readonly allowedCurrencies: readonly string[];
  readonly autoMonetary: boolean;
}

function buildRuntime(
  options: StripeAdapterOptions,
  existingGate?: AdapterGateContext
): StripeRuntime {
  const {
    toolNamePrefix,
    env,
    allowedCurrencies = ["USD"],
    monetary = true,
    resolveMandate,
    ...gateOptions
  } = options;
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  const payloadOptions: StripePayloadOptions = {
    ...(toolNamePrefix !== undefined ? { toolNamePrefix } : {}),
    ...(env !== undefined ? { env } : {}),
  };
  if (existingGate) {
    const existingPolicies = existingGate.options.toolPolicies;
    const policies: Record<string, ToolPolicyContract> = { ...(existingPolicies ?? {}) };
    try {
      (
        existingGate.options as { toolPolicies?: Readonly<Record<string, ToolPolicyContract>> }
      ).toolPolicies = policies;
    } catch {
      throw new Error(
        "Stripe adapter monetary policy could not merge into existingGate toolPolicies"
      );
    }
    return {
      gate: existingGate,
      payloadOptions,
      resolveMandate,
      policies,
      allowedCurrencies,
      autoMonetary: monetary,
    };
  }
  const policies: Record<string, ToolPolicyContract> = { ...(gateOptions.toolPolicies ?? {}) };
  const gate = createAdapterGate({ ...gateOptions, toolPolicies: policies });
  return {
    gate,
    payloadOptions,
    resolveMandate,
    policies,
    allowedCurrencies,
    autoMonetary: monetary,
  };
}

function ensureStripeMonetaryPolicy(runtime: StripeRuntime, operation: StripeOperation): void {
  const tool = stripeToolName(operation, runtime.payloadOptions.toolNamePrefix);
  if (
    runtime.autoMonetary &&
    runtime.policies &&
    isFinancialStripeOperation(operation) &&
    lookupToolPolicyContract(runtime.policies, tool) === undefined
  ) {
    runtime.policies[tool] = buildStripeMonetaryPolicy(tool, runtime.allowedCurrencies);
  }
}

async function evaluateStripe(
  runtime: StripeRuntime,
  operation: StripeOperation,
  incomingMandate?: ExecutionMandate
): Promise<GateEvaluationResult> {
  ensureStripeMonetaryPolicy(runtime, operation);
  return runtime.gate.evaluate(
    buildStripePayload(operation, runtime.payloadOptions),
    incomingMandate
  );
}

/** Evaluates a parsed Stripe operation through a CXP gate without throwing on DENY. */
export async function evaluateStripeOperation(
  operation: StripeOperation,
  gate: AdapterGateContext,
  options: StripePayloadOptions = {},
  incomingMandate?: ExecutionMandate
): Promise<GateEvaluationResult> {
  return gate.evaluate(buildStripePayload(operation, options), incomingMandate);
}

function headerValue(headers: unknown, name: string): string | undefined {
  if (!headers) return undefined;
  if (typeof (headers as { get?: unknown }).get === "function") {
    const value = (headers as { get(n: string): string | null }).get(name);
    return value ?? undefined;
  }
  if (Array.isArray(headers)) {
    for (const entry of headers) {
      if (Array.isArray(entry) && typeof entry[0] === "string" && entry[0].toLowerCase() === name) {
        return typeof entry[1] === "string" ? entry[1] : undefined;
      }
    }
    return undefined;
  }
  if (typeof headers === "object") {
    for (const [key, value] of Object.entries(headers as Record<string, unknown>)) {
      if (key.toLowerCase() === name && typeof value === "string") return value;
    }
  }
  return undefined;
}

function buildRequestLike(
  input: string | URL | StripeRequestLike,
  init?: StripeInitLike
): StripeRequestLike {
  if (typeof input === "string" || input instanceof URL) {
    return {
      path: String(input),
      method: init?.method ?? "GET",
      ...(init?.body !== undefined ? { body: init.body } : {}),
      ...(init?.headers !== undefined ? { headers: init.headers } : {}),
    };
  }
  const method = init?.method ?? input.method ?? "GET";
  const body = init?.body !== undefined ? init.body : input.body;
  const headers = init?.headers !== undefined ? init.headers : input.headers;
  return {
    ...(input.path !== undefined ? { path: input.path } : {}),
    ...(input.url !== undefined ? { url: input.url } : {}),
    method,
    ...(body !== undefined ? { body } : {}),
    ...(headers !== undefined ? { headers } : {}),
  };
}

/**
 * Wraps a fetch-like `(input, init)` implementation so Stripe API traffic is
 * gated before it leaves the process. Unknown paths fail closed.
 */
export function wrapStripeFetch<TResult>(
  fetchFn: (input: string | URL | StripeRequestLike, init?: StripeInitLike) => TResult | Promise<TResult>,
  options: StripeAdapterOptions,
  existingGate?: AdapterGateContext
): (input: string | URL | StripeRequestLike, init?: StripeInitLike) => Promise<TResult> {
  const runtime = buildRuntime(options, existingGate);
  return async (
    input: string | URL | StripeRequestLike,
    init?: StripeInitLike
  ): Promise<TResult> => {
    const requestLike = buildRequestLike(input, init);
    const safeRequest = {
      path: typeof requestLike.path === "string" ? requestLike.path : "",
      method: typeof requestLike.method === "string" ? requestLike.method : "",
    };
    let operation: StripeOperation | undefined;
    try {
      operation = parseStripeRequest(requestLike);
    } catch (err) {
      const rejected = await runtime.gate.evaluateRejected(
        { tool: "stripe.unknown", request: safeRequest },
        err instanceof StripeBodyError ? "invalid_stripe_body" : "adapter_extract_failed"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    if (!operation) {
      const rejected = await runtime.gate.evaluateRejected(
        { tool: "stripe.unknown", request: safeRequest },
        "unknown_stripe_operation"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    if (operation.id.length > 0) {
      const idem = headerValue(requestLike.headers, "idempotency-key");
      if (idem !== undefined && operation.body.idempotency_key === undefined) {
        operation.body.idempotency_key = idem;
      }
    }
    const hasResolver = runtime.resolveMandate !== undefined;
    let mandate: ExecutionMandate | undefined;
    if (hasResolver) {
      try {
        mandate = await runtime.resolveMandate!(requestLike, operation);
      } catch {
        const rejected = await runtime.gate.evaluateRejected(
          { tool: "stripe.unknown", request: safeRequest },
          "mandate_resolve_failed"
        );
        throw new CxpAdapterDeniedError(rejected);
      }
    }
    let result: GateEvaluationResult;
    if (hasResolver && mandate == null) {
      ensureStripeMonetaryPolicy(runtime, operation);
      result = await runtime.gate.evaluateMissingMandate(
        buildStripePayload(operation, runtime.payloadOptions)
      );
    } else {
      result = await evaluateStripe(runtime, operation, mandate);
    }
    if (isDenied(result)) throw new CxpAdapterDeniedError(result);
    return fetchFn(input, init);
  };
}

/** Alias for `wrapStripeFetch`. */
export const wrapStripeSink = wrapStripeFetch;
