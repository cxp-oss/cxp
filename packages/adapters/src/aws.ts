/**
 * AWS SDK control-plane execution-sink enforcement.
 *
 * No `@aws-sdk/*` / boto3 package import is required. CXP sits at the SDK
 * request choke point, evaluating a deterministic `aws.<service>.<operation>`
 * operation before the call can mutate cloud infrastructure. Denied calls
 * throw `CxpAdapterDeniedError` and never reach the runner.
 *
 * Mutation sealing: the full request `params` are RFC 8785-canonicalized and
 * SHA-256 hashed into `mutation_sha256`, which is bound into the operation
 * payload (and therefore into a detached mandate's `mutation_sha256`).
 * Mutating operations must supply an explicit `resource` (ARN, bucket, role,
 * …) — CXP never guesses resources from provider-specific params.
 *
 * Scope mapping reuses existing CXP capability-scope primitives:
 *   - `allowed_tools`   → operation gate (`aws.s3.PutObject`, …)
 *   - `allowed_envs`    → environment gate (`default`, `prod`, …)
 *   - `arg_constraints` → service / operation / region / resource / mutation_sha256 predicates
 */
import { createHash } from "node:crypto";
import { canonicalizeJson, canonicalizeToBytes } from "../../canonicalize/src/index.ts";
import type { ExecutionMandate, GateEvaluationResult } from "../../gate/src/index.ts";
import {
  assertKnownAdapterOptions,
  buildMcpToolCallPayload,
  createAdapterGate,
  CxpAdapterDeniedError,
  isDenied,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";

export const CXP_AWS_CALL_RPC_ID = "cxp_aws_call";
export const DEFAULT_AWS_TOOL_PREFIX = "aws";

const SERVICE_PATTERN = /^[a-z][a-z0-9-]*$/;
const OPERATION_PATTERN = /^[A-Z][A-Za-z0-9]*$/;
const READ_OPERATION_PREFIXES: readonly string[] = [
  "Get",
  "List",
  "Describe",
  "Head",
  "Query",
  "Scan",
  "Lookup",
  "Search",
  "BatchGet",
  "Check",
  "Validate",
  "Preview",
  "Test",
];

export interface AwsCall {
  readonly service: string;
  readonly operation: string;
  readonly params?: unknown;
  readonly resource?: string;
  readonly region?: string;
  readonly env?: string;
}

export type AwsCallInput = AwsCall | Record<string, unknown>;

export type AwsRunner<TResult = unknown> = (call: AwsCall) => TResult | Promise<TResult>;

export interface AwsOperation {
  readonly service: string;
  readonly operation: string;
  readonly params: Record<string, unknown>;
  readonly resource?: string;
  readonly region?: string;
  readonly env?: string;
  readonly mutationSha256: string;
}

export interface AwsPayloadOptions {
  readonly env?: string;
  readonly region?: string;
  readonly toolNamePrefix?: string;
}

export interface AwsAdapterOptions extends AdapterGateOptions, AwsPayloadOptions {
  /**
   * Resolve a detached CXP mandate for this invocation (e.g. a human-approved
   * mutation bound to a specific resource and `mutation_sha256`). When omitted
   * the adapter mints a mandate from the configured agent key. Replays return
   * `mandate_replay_detected`.
   */
  readonly resolveMandate?: (
    call: AwsCall,
    operation: AwsOperation
  ) => ExecutionMandate | undefined | Promise<ExecutionMandate | undefined>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeAwsParams(raw: unknown): Record<string, unknown> {
  if (raw === undefined) return {};
  if (typeof raw === "string" || raw instanceof Uint8Array) {
    const text = typeof raw === "string" ? raw : new TextDecoder().decode(raw);
    const canonical = canonicalizeJson(text);
    const parsed: unknown = JSON.parse(canonical);
    if (!isPlainObject(parsed)) {
      throw new Error("AWS params must be a JSON object");
    }
    return parsed;
  }
  if (!isPlainObject(raw)) {
    throw new Error("AWS params must be a JSON object");
  }
  canonicalizeToBytes(raw);
  return raw;
}

/** RFC 8785 canonical SHA-256 of AWS request params. */
export function hashAwsMutation(params: unknown): string {
  const normalized = normalizeAwsParams(params);
  return createHash("sha256").update(canonicalizeToBytes(normalized)).digest("hex");
}

/**
 * Any operation that is not a known read-only verb is treated as mutating
 * (fail-closed). Mutating operations require an explicit `resource`.
 */
export function isAwsMutationOperation(operation: string): boolean {
  return !READ_OPERATION_PREFIXES.some((prefix) => operation.startsWith(prefix));
}

function normalizeAwsCall(input: AwsCallInput | undefined): {
  service: string;
  operation: string;
  params?: unknown;
  resource?: string;
  region?: string;
  env?: string;
} {
  if (!isPlainObject(input)) return { service: "", operation: "" };
  const service = typeof input.service === "string" ? input.service : "";
  const operation = typeof input.operation === "string" ? input.operation : "";
  const out: {
    service: string;
    operation: string;
    params?: unknown;
    resource?: string;
    region?: string;
    env?: string;
  } = { service, operation };
  if (input.params !== undefined) out.params = input.params;
  if (typeof input.resource === "string" && input.resource.trim().length > 0) {
    out.resource = input.resource;
  }
  if (typeof input.region === "string" && input.region.length > 0) out.region = input.region;
  if (typeof input.env === "string" && input.env.length > 0) out.env = input.env;
  return out;
}

/**
 * Parses an AWS SDK-style invocation into a canonical operation. Unknown or
 * malformed service/operation names fail closed (`undefined`); malformed
 * params throw so the wrapper can emit `invalid_aws_params`.
 */
export function parseAwsCall(input: AwsCallInput): AwsOperation | undefined {
  const call = normalizeAwsCall(input);
  if (!SERVICE_PATTERN.test(call.service)) return undefined;
  if (!OPERATION_PATTERN.test(call.operation)) return undefined;
  const params = normalizeAwsParams(call.params);
  const mutationSha256 = createHash("sha256")
    .update(canonicalizeToBytes(params))
    .digest("hex");
  return {
    service: call.service,
    operation: call.operation,
    params,
    mutationSha256,
    ...(call.resource !== undefined ? { resource: call.resource } : {}),
    ...(call.region !== undefined ? { region: call.region } : {}),
    ...(call.env !== undefined ? { env: call.env } : {}),
  };
}

/** Builds a deterministic MCP tool-call payload for an AWS operation. */
export function buildAwsPayload(
  operation: AwsOperation,
  options: AwsPayloadOptions = {}
): Record<string, unknown> {
  if (!operation.mutationSha256) {
    throw new Error("AWS payload requires mutation_sha256 from canonicalized params");
  }
  if (isAwsMutationOperation(operation.operation) && operation.resource === undefined) {
    throw new Error("AWS mutating operation payload requires an explicit resource");
  }
  const prefix = options.toolNamePrefix ?? DEFAULT_AWS_TOOL_PREFIX;
  const args: Record<string, unknown> = {
    service: operation.service,
    operation: operation.operation,
    region: operation.region ?? options.region ?? "default",
    env: operation.env ?? options.env ?? "default",
    mutation_sha256: operation.mutationSha256,
  };
  if (operation.resource !== undefined) args.resource = operation.resource;
  return buildMcpToolCallPayload(
    `${prefix}.${operation.service}.${operation.operation}`,
    args,
    { rpcId: CXP_AWS_CALL_RPC_ID }
  );
}

/** Evaluates an AWS operation through a CXP gate without throwing on DENY. */
export async function evaluateAwsOperation(
  operation: AwsOperation,
  gate: AdapterGateContext,
  options: AwsPayloadOptions = {},
  incomingMandate?: ExecutionMandate
): Promise<GateEvaluationResult> {
  return gate.evaluate(buildAwsPayload(operation, options), incomingMandate);
}

interface AwsRuntime {
  readonly gate: AdapterGateContext;
  readonly payloadOptions: AwsPayloadOptions;
  readonly resolveMandate?: AwsAdapterOptions["resolveMandate"];
}

function buildRuntime(
  options: AwsAdapterOptions,
  existingGate?: AdapterGateContext
): AwsRuntime {
  const { env, region, toolNamePrefix, resolveMandate, ...gateOptions } = options;
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  const payloadOptions: AwsPayloadOptions = {
    ...(env !== undefined ? { env } : {}),
    ...(region !== undefined ? { region } : {}),
    ...(toolNamePrefix !== undefined ? { toolNamePrefix } : {}),
  };
  if (existingGate) {
    return { gate: existingGate, payloadOptions, resolveMandate };
  }
  const gate = createAdapterGate(gateOptions);
  return { gate, payloadOptions, resolveMandate };
}

/**
 * Wraps an AWS SDK-style callable `(call) => result` so every control-plane
 * operation is gated before it executes. Mutating operations require an
 * explicit `resource`; missing/malformed params and unknown operations fail
 * closed.
 */
export function wrapAwsRequest<TResult>(
  run: AwsRunner<TResult>,
  options: AwsAdapterOptions,
  existingGate?: AdapterGateContext
): (input: AwsCallInput) => Promise<TResult> {
  const runtime = buildRuntime(options, existingGate);
  return async (input: AwsCallInput): Promise<TResult> => {
    const call = normalizeAwsCall(input);

    let operation: AwsOperation | undefined;
    try {
      operation = parseAwsCall(input);
    } catch {
      const rejected = await runtime.gate.evaluateRejected(
        { tool: "aws.unknown", args: { service: call.service, operation: call.operation } },
        "invalid_aws_params"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    if (!operation) {
      const rejected = await runtime.gate.evaluateRejected(
        { tool: "aws.unknown", args: { service: call.service, operation: call.operation } },
        "unknown_aws_operation"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    if (isAwsMutationOperation(operation.operation) && operation.resource === undefined) {
      const rejected = await runtime.gate.evaluateRejected(
        {
          tool: `${runtime.payloadOptions.toolNamePrefix ?? DEFAULT_AWS_TOOL_PREFIX}.${operation.service}.${operation.operation}`,
          args: {
            service: operation.service,
            operation: operation.operation,
            region: operation.region ?? runtime.payloadOptions.region ?? "default",
            env: operation.env ?? runtime.payloadOptions.env ?? "default",
          },
        },
        "missing_aws_resource"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    const payload = buildAwsPayload(operation, runtime.payloadOptions);
    const hasResolver = runtime.resolveMandate !== undefined;
    let mandate: ExecutionMandate | undefined;
    if (hasResolver) {
      try {
        mandate = await runtime.resolveMandate!(call, operation);
      } catch {
        const rejected = await runtime.gate.evaluateRejected(
          payload,
          "mandate_resolve_failed"
        );
        throw new CxpAdapterDeniedError(rejected);
      }
    }
    const result =
      hasResolver && mandate == null
        ? await runtime.gate.evaluateMissingMandate(payload)
        : await runtime.gate.evaluate(payload, mandate);
    if (isDenied(result)) throw new CxpAdapterDeniedError(result);
    return run({
      service: operation.service,
      operation: operation.operation,
      params: operation.params,
      ...(operation.resource !== undefined ? { resource: operation.resource } : {}),
      ...(operation.region !== undefined ? { region: operation.region } : {}),
      ...(operation.env !== undefined ? { env: operation.env } : {}),
    });
  };
}

/** Alias for `wrapAwsRequest`. */
export const wrapAwsSink = wrapAwsRequest;
